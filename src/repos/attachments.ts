// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import {
  deriveR2SsecKey,
  encodeHex,
  isR2SsecEnabled,
  signUploadIntentToken,
  toArrayBufferBytes,
  verifyUploadIntentToken,
  type Keyring,
} from "../crypto";
import type { Env } from "../env";
import {
  ConflictError,
  ERROR_CODES,
  NotFoundError,
  PayloadTooLargeError,
  ValidationError,
} from "../shared/errors";
import { generateId, ID_PREFIXES, isPrefixedId } from "../shared/ids";
import type { Principal } from "../shared/types";
import { assertInboxAllowedOrNotFound, buildTicketInboxClause } from "./shared";

export type AttachmentRepoEnv = Pick<Env, "R2_SSEC_ENABLED">;

export const MIN_ATTACHMENT_BYTES = 1;
export const MAX_ATTACHMENT_BYTES = 15 * 1024 * 1024; // 15 MiB
export const UPLOAD_INTENT_TTL_MS = 15 * 60_000; // 15 minutes
export const PLAIN_R2_ENC_VERSION = "plain";

const MAGIC_SNIFF_BYTES = 512;

const BLOCKED_CONTENT_TYPES = new Set<string>([
  "text/html",
  "application/xhtml+xml",
  "image/svg+xml",
  "text/javascript",
  "application/javascript",
  "application/x-javascript",
  "text/ecmascript",
  "application/ecmascript",
  "text/xml",
  "application/xml",
]);

const BLOCKED_EXTENSIONS = new Set<string>([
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
  ".bat",
  ".cmd",
  ".sh",
  ".ps1",
  ".msi",
  ".dll",
  ".scr",
  ".pif",
  ".com",
  ".vbs",
]);

const DANGEROUS_MAGIC_SNIFF_RE =
  /^\s*(?:<!doctype\s+html|<html\b|<head\b|<body\b|<script\b|<svg\b|<iframe\b|<\?xml\b)/i;

const DANGEROUS_EMBEDDED_MARKUP_RE =
  /(?:<!doctype\s+html|<html\b|<script\b|<svg\b|<iframe\b|<\?xml\b)/i;

export interface AttachmentRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly ticketId: string;
  readonly messageId: string | null;
  readonly filename: string;
  readonly contentType: string;
  readonly size: number;
  readonly checksum: string;
  readonly encKeyVersion: string;
  readonly uploadedByUserId: string | null;
  readonly createdAt: number;
}

export interface CreateUploadIntentInput {
  readonly ticketId: string;
  readonly filename: string;
  readonly contentType: string;
  readonly size: number;
  readonly nowMs?: number;
}

export interface UploadIntentResult {
  readonly intentId: string;
  readonly attachmentId: string;
  readonly uploadToken: string;
  readonly uploadUrl: string;
  readonly objectKey: string;
  readonly expiresAt: number;
  readonly maxBytes: number;
}

export interface CompleteUploadIntentInput {
  readonly token: string;
  readonly body: Uint8Array;
  readonly filename: string;
  readonly contentType: string;
  readonly nowMs?: number;
}

export interface DownloadAttachmentResult {
  readonly attachment: AttachmentRecord;
  readonly object: R2ObjectBody;
  readonly contentDisposition: string;
}

interface AttachmentJoinRow {
  readonly id: string;
  readonly organization_id: string;
  readonly ticket_id: string;
  readonly message_id: string | null;
  readonly object_key: string;
  readonly filename: string;
  readonly content_type: string;
  readonly size: number;
  readonly checksum: string;
  readonly enc_key_version: string;
  readonly uploaded_by_user_id: string | null;
  readonly created_at: number;
  readonly ticket_inbox_id: string | null;
}

/**
 * Strips path separators and control characters from an attachment filename and caps length at 255.
 */
export function sanitizeAttachmentFilename(raw: string): string {
  const cleaned = raw
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001f\u007f/\\]+/g, "_")
    .replace(/["<>:|?*]+/g, "_")
    .trim();
  if (cleaned.length === 0 || cleaned === "." || cleaned === "..") {
    return "attachment.bin";
  }
  return cleaned.slice(0, 255);
}

/**
 * Normalizes a MIME content-type (`type/subtype`, discarding parameters) and rejects
 * active/executable web types (`text/html`, `image/svg+xml`, `javascript`, `xml`).
 */
export function validateAttachmentTypeAndName(
  filename: string,
  contentType: string,
): { readonly filename: string; readonly contentType: string } {
  const safeName = sanitizeAttachmentFilename(filename);
  const dotIdx = safeName.lastIndexOf(".");
  if (dotIdx >= 0) {
    const ext = safeName.slice(dotIdx).toLowerCase();
    if (BLOCKED_EXTENSIONS.has(ext)) {
      throw new ValidationError(`File extension "${ext}" is not permitted for security reasons.`);
    }
  }

  const baseMime = (contentType.split(";")[0] ?? "").trim().toLowerCase();
  const normalizedMime =
    baseMime.length > 0 && /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/.test(baseMime)
      ? baseMime
      : "application/octet-stream";

  if (BLOCKED_CONTENT_TYPES.has(normalizedMime)) {
    throw new ValidationError(`Content-Type "${normalizedMime}" is not permitted for uploads.`);
  }

  return { filename: safeName, contentType: normalizedMime };
}

/**
 * Fail-fast magic-byte inspection on the first 512 bytes rejecting HTML/SVG/XML/script polyglots
 * (Spec 02 §4.4). Strips UTF-8/UTF-16 BOMs and NUL (`0x00`) bytes so NUL-prefixed or UTF-16
 * encoded `<svg>`/`<html>`/`<script>` payloads can NEVER bypass markup detection.
 */
export function assertSafeAttachmentMagicBytes(bytes: Uint8Array): void {
  const head = bytes.subarray(0, Math.min(bytes.byteLength, MAGIC_SNIFF_BYTES));
  let startOffset = 0;
  if (head.byteLength >= 3 && head[0] === 0xef && head[1] === 0xbb && head[2] === 0xbf) {
    startOffset = 3; // UTF-8 BOM
  } else if (
    head.byteLength >= 2 &&
    ((head[0] === 0xff && head[1] === 0xfe) || (head[0] === 0xfe && head[1] === 0xff))
  ) {
    startOffset = 2; // UTF-16 LE/BE BOM
  }

  let asciiPrefix = "";
  for (let i = startOffset; i < head.byteLength; i++) {
    const b = head[i]!;
    if (b === 0) {
      // Strip NUL bytes rather than short-circuiting so `\0<svg>` and UTF-16 `<s\0v\0g\0>` are caught!
      continue;
    }
    asciiPrefix += String.fromCharCode(b);
  }
  if (
    DANGEROUS_MAGIC_SNIFF_RE.test(asciiPrefix) ||
    DANGEROUS_EMBEDDED_MARKUP_RE.test(asciiPrefix)
  ) {
    throw new ValidationError(
      "Uploaded file content matches a blocked markup/script signature (HTML, SVG, XML, or script).",
    );
  }
}

/**
 * Builds an RFC 6266 `Content-Disposition: attachment` header with ASCII fallback and UTF-8 `filename*`.
 */
export function buildAttachmentContentDisposition(filename: string): string {
  const safe = sanitizeAttachmentFilename(filename);
  const asciiFallback = safe.replace(/[^\x20-\x7e]/g, "_").replace(/["\\]/g, "_");
  const encodedStar = encodeURIComponent(safe);
  return `attachment; filename="${asciiFallback}"; filename*=UTF-8''${encodedStar}`;
}

/**
 * Reads a streaming request body up to `maxBytes`, aborting immediately with `413 payload_too_large`
 * if the stream exceeds `maxBytes` (Spec 02 §4.4).
 */
export async function readBodyWithByteLimit(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
): Promise<Uint8Array<ArrayBuffer>> {
  if (!body) {
    return new Uint8Array(0);
  }

  const reader = body.getReader();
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
        await reader.cancel().catch(() => undefined);
        throw new PayloadTooLargeError(
          `Attachment exceeds the maximum allowed size of ${maxBytes} bytes.`,
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

/**
 * Creates a single-use, 15-minute signed attachment upload intent (`aui_`), strictly verifying
 * that `ticketId` exists within `principal.organizationId` AND `principal.inboxes` (`404` out-of-scope).
 */
export async function createUploadIntent(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  input: CreateUploadIntentInput,
): Promise<UploadIntentResult> {
  if (!Number.isInteger(input.size) || input.size < MIN_ATTACHMENT_BYTES) {
    throw new ValidationError("Attachment size must be at least 1 byte.");
  }
  if (input.size > MAX_ATTACHMENT_BYTES) {
    throw new PayloadTooLargeError(
      `Attachment size exceeds the maximum limit of ${MAX_ATTACHMENT_BYTES} bytes (15 MiB).`,
    );
  }

  validateAttachmentTypeAndName(input.filename, input.contentType);

  const inboxClause = buildTicketInboxClause(principal, "t");
  const ticketRow = await d1
    .prepare(
      `SELECT t.id, t.inbox_id
       FROM tickets t
       WHERE t.organization_id = ?
         AND t.id = ?
         AND ${inboxClause.sql}
       LIMIT 1`,
    )
    .bind(principal.organizationId, input.ticketId, ...inboxClause.params)
    .first<{ id: string; inbox_id: string | null }>();

  if (!ticketRow) {
    throw new NotFoundError("Ticket not found.");
  }
  assertInboxAllowedOrNotFound(principal, ticketRow.inbox_id, "Ticket not found.");

  const nowMs = input.nowMs ?? Date.now();
  const expiresAt = nowMs + UPLOAD_INTENT_TTL_MS;
  const intentId = generateId(ID_PREFIXES.attachmentUploadIntent);
  const attachmentId = generateId(ID_PREFIXES.attachment);
  const objectKey = `${principal.organizationId}/uploads/${attachmentId}`;

  await d1
    .prepare(
      `INSERT INTO attachment_upload_intents (
         id, object_key, organization_id, user_id, ticket_id,
         expires_at, consumed_at, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)`,
    )
    .bind(
      intentId,
      objectKey,
      principal.organizationId,
      principal.userId,
      input.ticketId,
      expiresAt,
      nowMs,
    )
    .run();

  const uploadToken = await signUploadIntentToken(keyring, {
    intentId,
    organizationId: principal.organizationId,
    ticketId: input.ticketId,
    userId: principal.userId,
    objectKey,
    expiresAt,
  });

  return {
    intentId,
    attachmentId,
    uploadToken,
    uploadUrl: `/api/attachments/upload/${uploadToken}`,
    objectKey,
    expiresAt,
    maxBytes: MAX_ATTACHMENT_BYTES,
  };
}

/**
 * Atomically claims a single-use upload intent (`consumed_at IS NULL AND expires_at > now`),
 * validates size & magic bytes, writes to R2 (`<orgId>/uploads/<attId>`) with SSE-C when
 * `R2_SSEC_ENABLED` is enabled, computes SHA-256 checksum, and persists `attachments`.
 */
export async function completeUploadIntent(
  d1: D1Database,
  r2: R2Bucket,
  keyring: Keyring,
  env: AttachmentRepoEnv,
  principal: Principal,
  input: CompleteUploadIntentInput,
): Promise<AttachmentRecord> {
  const nowMs = input.nowMs ?? Date.now();
  const payload = await verifyUploadIntentToken(keyring, input.token, nowMs);
  if (!payload) {
    throw new NotFoundError("Upload intent is invalid or expired.");
  }

  if (payload.organizationId !== principal.organizationId || payload.userId !== principal.userId) {
    throw new NotFoundError("Upload intent not found.");
  }

  // Re-verify ticket exists in org + InboxLattice at upload completion time
  const inboxClause = buildTicketInboxClause(principal, "t");
  const ticketRow = await d1
    .prepare(
      `SELECT t.id, t.inbox_id
       FROM tickets t
       WHERE t.organization_id = ?
         AND t.id = ?
         AND ${inboxClause.sql}
       LIMIT 1`,
    )
    .bind(principal.organizationId, payload.ticketId, ...inboxClause.params)
    .first<{ id: string; inbox_id: string | null }>();

  if (!ticketRow) {
    throw new NotFoundError("Ticket not found.");
  }
  assertInboxAllowedOrNotFound(principal, ticketRow.inbox_id, "Ticket not found.");

  const byteLength = input.body.byteLength;
  if (byteLength < MIN_ATTACHMENT_BYTES) {
    throw new ValidationError("Uploaded file must not be empty.");
  }
  if (byteLength > MAX_ATTACHMENT_BYTES) {
    throw new PayloadTooLargeError(
      `Uploaded file exceeds the maximum limit of ${MAX_ATTACHMENT_BYTES} bytes (15 MiB).`,
    );
  }

  const { filename, contentType } = validateAttachmentTypeAndName(
    input.filename,
    input.contentType,
  );
  assertSafeAttachmentMagicBytes(input.body);

  // Validate object key structure (`<orgId>/uploads/<attId>`)
  const expectedPrefix = `${principal.organizationId}/uploads/`;
  if (!payload.objectKey.startsWith(expectedPrefix)) {
    throw new ValidationError("Upload intent object key is invalid.");
  }
  const attachmentId = payload.objectKey.slice(expectedPrefix.length);
  if (!isPrefixedId(attachmentId, ID_PREFIXES.attachment)) {
    throw new ValidationError("Upload intent attachment ID is invalid.");
  }

  // Atomic single-use claim (`consumed_at IS NULL AND expires_at > nowMs`)
  const claimed = await d1
    .prepare(
      `UPDATE attachment_upload_intents
       SET consumed_at = ?
       WHERE id = ?
         AND organization_id = ?
         AND user_id = ?
         AND ticket_id = ?
         AND object_key = ?
         AND consumed_at IS NULL
         AND expires_at > ?
       RETURNING id`,
    )
    .bind(
      nowMs,
      payload.intentId,
      principal.organizationId,
      principal.userId,
      payload.ticketId,
      payload.objectKey,
      nowMs,
    )
    .first<{ id: string }>();

  if (!claimed) {
    throw new ConflictError(
      ERROR_CODES.CONFLICT,
      "Upload intent has already been consumed or expired.",
    );
  }

  const normalizedBytes = toArrayBufferBytes(input.body);
  const digest = await crypto.subtle.digest("SHA-256", normalizedBytes);
  const checksum = encodeHex(new Uint8Array(digest));

  const useSsec = isR2SsecEnabled(env.R2_SSEC_ENABLED);
  const encKeyVersion = useSsec ? keyring.activeKeyId : PLAIN_R2_ENC_VERSION;

  const putOptions: R2PutOptions = {
    httpMetadata: {
      contentType,
      contentDisposition: buildAttachmentContentDisposition(filename),
    },
    customMetadata: {
      organizationId: principal.organizationId,
      ticketId: payload.ticketId,
      sha256: checksum,
    },
  };

  if (useSsec) {
    const ssecKeyBytes = await deriveR2SsecKey(
      keyring,
      keyring.activeKeyId,
      principal.organizationId,
    );
    putOptions.ssecKey = ssecKeyBytes.buffer;
  }

  await r2.put(payload.objectKey, normalizedBytes, putOptions);

  try {
    await d1
      .prepare(
        `INSERT INTO attachments (
           id, organization_id, ticket_id, message_id, object_key,
           filename, content_type, size, checksum, enc_key_version,
           uploaded_by_user_id, cleanup_claimed_at, created_at
         ) VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
      )
      .bind(
        attachmentId,
        principal.organizationId,
        payload.ticketId,
        payload.objectKey,
        filename,
        contentType,
        byteLength,
        checksum,
        encKeyVersion,
        principal.userId,
        nowMs,
      )
      .run();
  } catch (err: unknown) {
    await r2.delete(payload.objectKey).catch(() => undefined);
    throw err;
  }

  return {
    id: attachmentId,
    organizationId: principal.organizationId,
    ticketId: payload.ticketId,
    messageId: null,
    filename,
    contentType,
    size: byteLength,
    checksum,
    encKeyVersion,
    uploadedByUserId: principal.userId,
    createdAt: nowMs,
  };
}

/**
 * Loads an attachment strictly scoped by BOTH `organization_id` AND `InboxLattice`
 * (joining `tickets.inbox_id` -> `404` out-of-scope!), and fetches the object from R2
 * with native SSE-C decryption using `row.enc_key_version`.
 */
export async function getAttachmentForDownload(
  d1: D1Database,
  r2: R2Bucket,
  keyring: Keyring,
  env: AttachmentRepoEnv,
  principal: Principal,
  attachmentId: string,
): Promise<DownloadAttachmentResult> {
  const inboxClause = buildTicketInboxClause(principal, "t");
  const row = await d1
    .prepare(
      `SELECT
         a.id,
         a.organization_id,
         a.ticket_id,
         a.message_id,
         a.object_key,
         a.filename,
         a.content_type,
         a.size,
         a.checksum,
         a.enc_key_version,
         a.uploaded_by_user_id,
         a.created_at,
         t.inbox_id AS ticket_inbox_id
       FROM attachments a
       INNER JOIN tickets t
         ON t.id = a.ticket_id AND t.organization_id = a.organization_id
       WHERE a.id = ?
         AND a.organization_id = ?
         AND ${inboxClause.sql}
       LIMIT 1`,
    )
    .bind(attachmentId, principal.organizationId, ...inboxClause.params)
    .first<AttachmentJoinRow>();

  if (!row) {
    throw new NotFoundError("Attachment not found.");
  }
  assertInboxAllowedOrNotFound(principal, row.ticket_inbox_id, "Attachment not found.");

  // M8: Always follow the stored `row.enc_key_version` on read regardless of current `env.R2_SSEC_ENABLED`
  // so toggling R2_SSEC_ENABLED off never makes previously SSE-C encrypted objects unreadable.
  void env;
  const useSsecForObject =
    typeof row.enc_key_version === "string" &&
    row.enc_key_version.length > 0 &&
    row.enc_key_version !== PLAIN_R2_ENC_VERSION;

  let object: R2ObjectBody | null;
  if (useSsecForObject) {
    const ssecKeyBytes = await deriveR2SsecKey(
      keyring,
      row.enc_key_version,
      principal.organizationId,
    );
    object = await r2.get(row.object_key, { ssecKey: ssecKeyBytes.buffer });
  } else {
    object = await r2.get(row.object_key);
  }

  if (!object) {
    throw new NotFoundError("Attachment content not found.");
  }

  return {
    attachment: {
      id: row.id,
      organizationId: row.organization_id,
      ticketId: row.ticket_id,
      messageId: row.message_id,
      filename: row.filename,
      contentType: row.content_type,
      size: row.size,
      checksum: row.checksum,
      encKeyVersion: row.enc_key_version,
      uploadedByUserId: row.uploaded_by_user_id,
      createdAt: row.created_at,
    },
    object,
    contentDisposition: buildAttachmentContentDisposition(row.filename),
  };
}
