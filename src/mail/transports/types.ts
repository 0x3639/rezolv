// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { MailProviderId } from "../../shared/types";
import { hasHeaderControlChars, normalizeMessageId } from "../utils";

export const CLOUDFLARE_MAX_RAW_ATTACHMENT_BYTES = 20 * 1024 * 1024; // 20 MiB raw Uint8Array
export const HTTP_MAX_RAW_ATTACHMENT_BYTES = 10 * 1024 * 1024; // 10 MiB raw (JSON-Base64 safe cap)
const MAX_OUTGOING_ATTACHMENTS = 32;
const MAX_OUTGOING_SUBJECT_CHARS = 998;
const MAX_CUSTOM_HEADERS_BYTES = 16 * 1024;

const AUTO_GENERATED_FORBIDDEN_HEADERS = new Set<string>([
  "date",
  "message-id",
  "dkim-signature",
  "return-path",
  "received",
  "mime-version",
  "content-type",
  "content-transfer-encoding",
]);

const API_FIELD_FORBIDDEN_HEADERS = new Set<string>([
  "from",
  "to",
  "cc",
  "bcc",
  "subject",
  "reply-to",
]);

export interface OutgoingMailAttachment {
  readonly filename: string;
  readonly contentType: string;
  readonly content: Uint8Array;
  readonly checksumSha256?: string;
}

export interface OutgoingMailMessage {
  readonly from: string;
  readonly to: string;
  readonly subject: string;
  readonly text: string;
  readonly html?: string;
  readonly replyTo?: string;
  /** Optional deterministic RFC 5322 Message-ID emitted ONLY by non-assigning transports (`!assignsMessageId`). */
  readonly messageId?: string;
  readonly inReplyTo?: string;
  readonly references?: readonly string[];
  readonly headers?: Readonly<Record<string, string>>;
  readonly attachments?: readonly OutgoingMailAttachment[];
}

export interface OutgoingMailResult {
  readonly providerMessageId: string;
}

export type OutgoingMailFailureClass =
  "retryable_throttle" | "permanent_rejected" | "delivery_uncertain";

export interface OutgoingMailSendOptions {
  readonly idempotencyKey?: string;
  readonly organizationId?: string | null;
}

export interface OutgoingMailTransport {
  readonly id: MailProviderId;
  readonly supportsIdempotencyKey: boolean;
  readonly assignsMessageId: boolean;
  readonly maxRawAttachmentBytes: number;
  precheck(msg: OutgoingMailMessage): void;
  send(msg: OutgoingMailMessage, opts?: OutgoingMailSendOptions): Promise<OutgoingMailResult>;
}

/**
 * Structured, PII-free transport error carrying exact failure classification and symbolic code.
 */
export class OutgoingMailTransportError extends Error {
  readonly failureClass: OutgoingMailFailureClass;
  readonly symbolicCode: string;
  readonly statusCode?: number;

  constructor(
    failureClass: OutgoingMailFailureClass,
    symbolicCode: string,
    message: string,
    statusCode?: number,
  ) {
    super(message);
    this.name = "OutgoingMailTransportError";
    this.failureClass = failureClass;
    this.symbolicCode = symbolicCode;
    this.statusCode = statusCode;
  }
}

function reject(symbolicCode: string, message: string): never {
  throw new OutgoingMailTransportError("permanent_rejected", symbolicCode, message);
}

function isAddressHeader(value: unknown): value is string {
  return typeof value === "string" && value.trim().includes("@") && !hasHeaderControlChars(value);
}

/**
 * Validates outbound message invariants synchronously BEFORE setting `send_attempted_at`.
 * Throws `OutgoingMailTransportError("permanent_rejected", ...)` on any violation.
 */
export function precheckOutgoingMessage(
  msg: OutgoingMailMessage,
  maxRawAttachmentBytes: number,
): void {
  if (!isAddressHeader(msg.from)) {
    reject("invalid_sender", "Outgoing mail requires a valid sender address.");
  }
  if (!isAddressHeader(msg.to)) {
    reject("invalid_recipient", "Outgoing mail requires a valid recipient address.");
  }
  if (
    typeof msg.subject !== "string" ||
    msg.subject.trim().length === 0 ||
    hasHeaderControlChars(msg.subject) ||
    msg.subject.length > MAX_OUTGOING_SUBJECT_CHARS
  ) {
    reject(
      "invalid_subject",
      `Outgoing mail subject must be 1-${MAX_OUTGOING_SUBJECT_CHARS} chars without control characters.`,
    );
  }
  if (typeof msg.text !== "string") {
    reject("invalid_body", "Outgoing mail requires a text body.");
  }
  if (hasHeaderControlChars(msg.replyTo ?? "")) {
    reject("invalid_reply_to", "Outgoing mail Reply-To contains invalid control characters.");
  }
  if (hasHeaderControlChars(`${msg.messageId ?? ""}${msg.inReplyTo ?? ""}`)) {
    reject("invalid_threading_header", "Message-ID or In-Reply-To contains control characters.");
  }

  let totalHeaderBytes = 0;
  for (const [rawName, rawValue] of Object.entries(msg.headers ?? {})) {
    const lower = rawName.trim().toLowerCase();
    if (lower.length === 0 || hasHeaderControlChars(rawName) || hasHeaderControlChars(rawValue)) {
      reject("E_HEADER_NOT_ALLOWED", "Custom header name or value contains invalid characters.");
    }
    if (AUTO_GENERATED_FORBIDDEN_HEADERS.has(lower)) {
      reject("E_HEADER_NOT_ALLOWED", `Header "${rawName}" is auto-generated.`);
    }
    if (API_FIELD_FORBIDDEN_HEADERS.has(lower)) {
      reject("E_HEADER_USE_API_FIELD", `Header "${rawName}" must use the dedicated API field.`);
    }
    totalHeaderBytes += rawName.length + rawValue.length + 4;
  }
  if (totalHeaderBytes > MAX_CUSTOM_HEADERS_BYTES) {
    reject("headers_too_large", "Custom headers exceed the 16 KiB limit.");
  }

  const attachments = msg.attachments ?? [];
  let totalBytes = 0;
  for (const att of attachments) {
    if (
      typeof att.filename !== "string" ||
      att.filename.trim().length === 0 ||
      hasHeaderControlChars(att.filename) ||
      !(att.content instanceof Uint8Array)
    ) {
      reject("invalid_attachment", "Attachment needs a clean filename and raw Uint8Array content.");
    }
    totalBytes += att.content.byteLength;
  }
  if (attachments.length > MAX_OUTGOING_ATTACHMENTS || totalBytes > maxRawAttachmentBytes) {
    reject(
      "attachments_too_large",
      `Attachments exceed ${MAX_OUTGOING_ATTACHMENTS} files or ${maxRawAttachmentBytes} raw bytes.`,
    );
  }
}

/**
 * Merges custom headers with the normalized threading headers. The dedicated message fields win
 * over a custom header of the same name (any case), so no header is emitted twice.
 */
export function buildMailHeaders(msg: OutgoingMailMessage): Record<string, string> {
  const references = (msg.references ?? [])
    .map((ref) => normalizeMessageId(ref))
    .filter((ref) => ref !== null);
  const managed = Object.entries({
    "Message-ID": normalizeMessageId(msg.messageId),
    "In-Reply-To": normalizeMessageId(msg.inReplyTo),
    References: references.length > 0 ? references.join(" ") : null,
  }).filter((entry): entry is [string, string] => entry[1] !== null);

  const managedNames = new Set(managed.map(([name]) => name.toLowerCase()));
  const custom = Object.entries(msg.headers ?? {}).filter(
    ([name]) => !managedNames.has(name.trim().toLowerCase()),
  );
  return Object.fromEntries([...custom, ...managed]);
}
