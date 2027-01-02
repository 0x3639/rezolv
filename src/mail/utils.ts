// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import {
  computeBlindIndex,
  computeBlindIndexCandidates,
  encodeHex,
  toArrayBufferBytes,
  type Keyring,
} from "../crypto";

const MAIL_SUPPRESSION_BLIND_INDEX = {
  tableName: "mail_suppressions",
  columnName: "address",
} as const;

const MAX_MESSAGE_ID_LENGTH = 998;
export const MAX_HEADER_REFERENCES = 20;

const MAIL_RETRY_BACKOFF_MS: readonly number[] = [
  60_000, // attempt 1 -> 1 min
  5 * 60_000, // attempt 2 -> 5 min
  15 * 60_000, // attempt 3 -> 15 min
  60 * 60_000, // attempt 4 -> 1 hour
  4 * 60 * 60_000, // attempt 5 -> 4 hours
];

/** Multiple of 3 (so chunks concatenate without padding) that stays below the call-argument limit. */
const BASE64_CHUNK_BYTES = 24_576;

const SIGNED_REPLY_TAG_RE = /^t([1-9][0-9]{0,11})\.([a-z2-7]{16})$/i;
const SUBJECT_TICKET_NUMBER_RE = /\[#([1-9][0-9]{0,11})\]/;

const DISALLOWED_ATTACHMENT_MIME_TYPES = new Set<string>([
  "text/html",
  "application/xhtml+xml",
  "image/svg+xml",
  "application/javascript",
  "text/javascript",
  "application/x-javascript",
  "application/ecmascript",
  "text/ecmascript",
  "application/xml",
  "text/xml",
  "application/x-msdownload",
  "application/x-executable",
  "application/x-sh",
]);

const DISALLOWED_ATTACHMENT_EXTENSIONS = new Set<string>([
  ".html",
  ".htm",
  ".xhtml",
  ".svg",
  ".svgz",
  ".js",
  ".mjs",
  ".cjs",
  ".xml",
  ".exe",
  ".dll",
  ".bat",
  ".cmd",
  ".com",
  ".msi",
  ".ps1",
  ".sh",
  ".vbs",
  ".scr",
]);

/** Returns `true` when `value` holds ASCII control characters (CR/LF header injection). */
export function hasHeaderControlChars(value: string): boolean {
  // eslint-disable-next-line no-control-regex
  return /[\u0000-\u001f\u007f]/.test(value);
}

/** Turns control characters (e.g. the TAB of a folded header) into single spaces. */
export function cleanHeaderText(value: string): string {
  return value.replace(/\p{Cc}+/gu, " ").trim();
}

/** Typed rows of one statement of a `d1.batch()` call. */
export function batchRows<T>(result: D1Result | undefined): readonly T[] {
  return (result?.results ?? []) as T[];
}

/**
 * Normalizes an RFC 5322 Message-ID or provider message identifier into canonical
 * angle-bracketed `<id>` form, trimmed and capped at 998 characters.
 * Returns `null` for empty or control-character-corrupted inputs.
 */
export function normalizeMessageId(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") {
    return null;
  }
  const cleaned = raw.replace(/[\r\n\t]+/g, " ").trim();
  if (cleaned.length === 0) {
    return null;
  }

  let candidate = cleaned;
  const openIdx = candidate.indexOf("<");
  const closeIdx = candidate.indexOf(">", openIdx + 1);
  if (openIdx !== -1 && closeIdx !== -1) {
    candidate = candidate.slice(openIdx + 1, closeIdx).trim();
  } else {
    candidate = candidate.replace(/^<+/, "").replace(/>+$/, "").trim();
  }

  if (candidate.length === 0 || hasHeaderControlChars(candidate) || /\s/.test(candidate)) {
    return null;
  }

  const maxInner = MAX_MESSAGE_ID_LENGTH - 2;
  const bounded = candidate.length > maxInner ? candidate.slice(0, maxInner) : candidate;
  return `<${bounded}>`;
}

/**
 * Parses an RFC 5322 `References` (or `In-Reply-To`) header value into deduplicated,
 * normalized `<id>` tokens in appearance order.
 */
export function parseMessageIdList(raw: string | null | undefined): string[] {
  const text = raw?.trim() ?? "";
  const tokens = text.match(/<[^<>\s]+>/g) ?? text.split(/\s+/);
  return [...new Set(tokens.map(normalizeMessageId).filter((id) => id !== null))];
}

export interface CanonicalEmailRecipient {
  readonly raw: string;
  readonly bare: string;
  readonly localPart: string;
  readonly bareLocalPart: string;
  readonly plusTag: string | null;
  readonly domain: string;
}

/**
 * Canonicalizes a recipient or sender email address:
 * - Lowercases and extracts `local@domain` (handling optional `<addr>` wrappers)
 * - Strips any `+tag` suffix from local-part to yield `bare` (`support@rezolv.help`),
 *   preventing plus-address inbox shadowing while preserving `plusTag` for signed reply routing.
 */
export function canonicalizeRecipientAddress(
  raw: string | null | undefined,
): CanonicalEmailRecipient | null {
  if (typeof raw !== "string") {
    return null;
  }
  let candidate = raw.trim();
  if (candidate.length === 0 || hasHeaderControlChars(candidate)) {
    return null;
  }

  const lt = candidate.lastIndexOf("<");
  const gt = candidate.lastIndexOf(">");
  if (lt !== -1 && gt > lt) {
    candidate = candidate.slice(lt + 1, gt).trim();
  }

  const normalized = candidate.toLowerCase();
  const atIdx = normalized.lastIndexOf("@");
  if (atIdx <= 0 || atIdx === normalized.length - 1) {
    return null;
  }

  const localPart = normalized.slice(0, atIdx);
  const domain = normalized.slice(atIdx + 1);
  if (localPart.includes(" ") || domain.includes(" ") || !domain.includes(".")) {
    return null;
  }

  const plusIdx = localPart.indexOf("+");
  const bareLocalPart = plusIdx === -1 ? localPart : localPart.slice(0, plusIdx);
  const plusTag = plusIdx === -1 ? null : localPart.slice(plusIdx + 1);

  if (bareLocalPart.length === 0) {
    return null;
  }

  return {
    raw: normalized,
    bare: `${bareLocalPart}@${domain}`,
    localPart,
    bareLocalPart,
    plusTag: plusTag && plusTag.length > 0 ? plusTag : null,
    domain,
  };
}

export function extractDomainFromEmail(email: string | null | undefined): string | null {
  const parsed = canonicalizeRecipientAddress(email);
  return parsed ? parsed.domain : null;
}

export interface ParsedSignedReplyTag {
  readonly ticketNumber: number;
  readonly signature: string;
}

/**
 * Parses a plus-address reply tag in canonical `t<ticketNumber>.<16-char-base32-sig>` format.
 */
export function parseSignedReplyPlusTag(
  plusTag: string | null | undefined,
): ParsedSignedReplyTag | null {
  if (typeof plusTag !== "string" || plusTag.length === 0) {
    return null;
  }
  const match = SIGNED_REPLY_TAG_RE.exec(plusTag.trim());
  if (!match) {
    return null;
  }
  const ticketNumber = Number(match[1]);
  const signature = match[2]!.toLowerCase();
  if (!Number.isSafeInteger(ticketNumber) || ticketNumber <= 0) {
    return null;
  }
  return { ticketNumber, signature };
}

/**
 * Constructs a signed plus-address Reply-To header (`support+t1001.<tag>@rezolv.help`).
 */
export function formatSignedReplyToAddress(
  inboxEmail: string,
  ticketNumber: number,
  signatureTag: string,
): string {
  const parsed = canonicalizeRecipientAddress(inboxEmail);
  if (!parsed) {
    return inboxEmail;
  }
  return `${parsed.bareLocalPart}+t${ticketNumber}.${signatureTag}@${parsed.domain}`;
}

/**
 * Extracts a `[#<number>]` ticket number tag from an email subject line.
 */
export function extractSubjectTicketNumber(subject: string | null | undefined): number | null {
  if (typeof subject !== "string" || subject.length === 0) {
    return null;
  }
  const match = SUBJECT_TICKET_NUMBER_RE.exec(subject);
  if (!match) {
    return null;
  }
  const num = Number(match[1]);
  return Number.isSafeInteger(num) && num > 0 ? num : null;
}

/** Encodes raw bytes to standard RFC 4648 Base64 in bounded chunks. */
export function encodeBase64Standard(bytes: Uint8Array): string {
  const chunks: string[] = [];
  for (let i = 0; i < bytes.byteLength; i += BASE64_CHUNK_BYTES) {
    chunks.push(btoa(String.fromCharCode(...bytes.subarray(i, i + BASE64_CHUNK_BYTES))));
  }
  return chunks.join("");
}

/**
 * Decodes standard or URL-safe Base64 (with or without padding) into a `Uint8Array<ArrayBuffer>`.
 */
export function decodeBase64Standard(input: string): Uint8Array<ArrayBuffer> {
  const cleaned = input.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const padded = cleaned.padEnd(Math.ceil(cleaned.length / 4) * 4, "=");
  return Uint8Array.from(atob(padded), (char) => char.charCodeAt(0));
}

/**
 * Computes lowercase hex SHA-256 digest of a byte buffer via Web Crypto.
 */
export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", toArrayBufferBytes(bytes));
  return encodeHex(new Uint8Array(digest));
}

/**
 * Computes the domain-separated HMAC-SHA-256 blind index for `mail_suppressions.address_blind_idx`.
 */
export async function computeMailSuppressionBlindIndex(
  keyring: Keyring,
  organizationId: string,
  email: string,
  keyId?: string,
): Promise<string> {
  return computeBlindIndex(keyring, {
    keyId,
    organizationId,
    ...MAIL_SUPPRESSION_BLIND_INDEX,
    value: email,
  });
}

/**
 * Computes active + retired blind index candidates for `mail_suppressions.address_blind_idx`.
 */
export async function computeMailSuppressionBlindIndexCandidates(
  keyring: Keyring,
  organizationId: string,
  email: string,
): Promise<string[]> {
  return computeBlindIndexCandidates(keyring, {
    organizationId,
    ...MAIL_SUPPRESSION_BLIND_INDEX,
    value: email,
  });
}

/**
 * Exponential retry backoff schedule for transient mail delivery errors (within 23h window).
 */
export function computeMailRetryBackoffMs(attempts: number): number {
  const idx = Math.max(0, Math.min(attempts - 1, MAIL_RETRY_BACKOFF_MS.length - 1));
  return MAIL_RETRY_BACKOFF_MS[idx] ?? 4 * 60 * 60_000;
}

/**
 * Sanitizes an inbound attachment filename to a safe basename without path separators or control chars.
 */
export function sanitizeAttachmentFilename(
  raw: string | null | undefined,
  fallbackIndex: number,
): string {
  const base = (raw ?? "")
    .replace(/[\r\n\0]/g, "")
    .split(/[\\/]/)
    .pop()
    ?.trim();
  if (!base || base === "." || base === "..") {
    return `attachment-${fallbackIndex + 1}.bin`;
  }
  return base.slice(0, 255);
}

/**
 * Validates that an inbound attachment MIME type, filename extension, and leading magic bytes
 * are not active executable / HTML / SVG / XML / JavaScript content (Spec 02 §4.4).
 */
export function isSafeInboundAttachment(
  contentType: string,
  filename: string,
  bytes: Uint8Array,
): boolean {
  const mime = contentType.split(";")[0]?.trim().toLowerCase() ?? "";
  if (DISALLOWED_ATTACHMENT_MIME_TYPES.has(mime)) {
    return false;
  }
  if (mime.endsWith("+xml") || mime.endsWith("/xml")) {
    return false;
  }

  const lowerName = filename.toLowerCase();
  const dotIdx = lowerName.lastIndexOf(".");
  if (dotIdx !== -1) {
    const ext = lowerName.slice(dotIdx);
    if (DISALLOWED_ATTACHMENT_EXTENSIONS.has(ext)) {
      return false;
    }
  }

  // Inspect up to 1024 leading bytes for disguised HTML/SVG/XML/script polyglots.
  // Never let NUL bytes (e.g. UTF-16 or NUL-prefixed polyglots) bypass markup sniffing!
  const sample = String.fromCharCode(
    ...bytes.subarray(0, 1024).filter((byte) => byte > 0 && byte < 128),
  );
  return !/^\s*<\?xml|<(?:!doctype html|html|svg|script)/i.test(sample);
}

/**
 * Reads a `ReadableStream<Uint8Array>` with a strict byte limit, cancelling the stream immediately
 * if the limit is exceeded (preventing OOM / spoofed-length DoS).
 */
export async function readStreamWithLimit(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number,
): Promise<
  | { readonly exceeded: true }
  | { readonly exceeded: false; readonly bytes: Uint8Array<ArrayBuffer> }
> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value || value.byteLength === 0) {
        continue;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { exceeded: true };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { exceeded: false, bytes: out };
}
