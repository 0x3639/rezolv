// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { MailProviderId } from "../../shared/types";
import { hasHeaderControlChars } from "../utils";

export const CLOUDFLARE_MAX_RAW_ATTACHMENT_BYTES = 20 * 1024 * 1024; // 20 MiB raw Uint8Array
export const HTTP_MAX_RAW_ATTACHMENT_BYTES = 10 * 1024 * 1024; // 10 MiB raw (JSON-Base64 safe cap)
export const MAX_OUTGOING_ATTACHMENTS = 32;
export const MAX_OUTGOING_SUBJECT_CHARS = 998;
export const MAX_CUSTOM_HEADERS_BYTES = 16 * 1024;

export const AUTO_GENERATED_FORBIDDEN_HEADERS = new Set<string>([
  "date",
  "message-id",
  "dkim-signature",
  "return-path",
  "received",
  "mime-version",
  "content-type",
  "content-transfer-encoding",
]);

export const API_FIELD_FORBIDDEN_HEADERS = new Set<string>([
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

/**
 * Validates outbound message invariants synchronously BEFORE setting `send_attempted_at`.
 * Throws `OutgoingMailTransportError("permanent_rejected", ...)` on any violation.
 */
export function precheckOutgoingMessage(
  msg: OutgoingMailMessage,
  maxRawAttachmentBytes: number,
): void {
  if (typeof msg.from !== "string" || msg.from.trim().length === 0 || !msg.from.includes("@")) {
    throw new OutgoingMailTransportError(
      "permanent_rejected",
      "invalid_sender",
      "Outgoing mail requires a valid sender address.",
    );
  }
  if (hasHeaderControlChars(msg.from)) {
    throw new OutgoingMailTransportError(
      "permanent_rejected",
      "invalid_sender",
      "Outgoing mail sender contains invalid control characters.",
    );
  }

  if (typeof msg.to !== "string" || msg.to.trim().length === 0 || !msg.to.includes("@")) {
    throw new OutgoingMailTransportError(
      "permanent_rejected",
      "invalid_recipient",
      "Outgoing mail requires a valid recipient address.",
    );
  }
  if (hasHeaderControlChars(msg.to)) {
    throw new OutgoingMailTransportError(
      "permanent_rejected",
      "invalid_recipient",
      "Outgoing mail recipient contains invalid control characters.",
    );
  }

  if (typeof msg.subject !== "string" || msg.subject.trim().length === 0) {
    throw new OutgoingMailTransportError(
      "permanent_rejected",
      "invalid_subject",
      "Outgoing mail requires a non-empty subject.",
    );
  }
  if (hasHeaderControlChars(msg.subject) || msg.subject.length > MAX_OUTGOING_SUBJECT_CHARS) {
    throw new OutgoingMailTransportError(
      "permanent_rejected",
      "invalid_subject",
      `Outgoing mail subject must be <= ${MAX_OUTGOING_SUBJECT_CHARS} chars without control characters.`,
    );
  }

  if (typeof msg.text !== "string") {
    throw new OutgoingMailTransportError(
      "permanent_rejected",
      "invalid_body",
      "Outgoing mail requires a text body.",
    );
  }

  if (msg.replyTo !== undefined && hasHeaderControlChars(msg.replyTo)) {
    throw new OutgoingMailTransportError(
      "permanent_rejected",
      "invalid_reply_to",
      "Outgoing mail Reply-To contains invalid control characters.",
    );
  }

  if (msg.messageId !== undefined && hasHeaderControlChars(msg.messageId)) {
    throw new OutgoingMailTransportError(
      "permanent_rejected",
      "invalid_threading_header",
      "Message-ID contains invalid control characters.",
    );
  }

  if (msg.inReplyTo !== undefined && hasHeaderControlChars(msg.inReplyTo)) {
    throw new OutgoingMailTransportError(
      "permanent_rejected",
      "invalid_threading_header",
      "In-Reply-To header contains invalid control characters.",
    );
  }

  let totalHeaderBytes = 0;
  if (msg.headers) {
    for (const [rawName, rawValue] of Object.entries(msg.headers)) {
      const lower = rawName.trim().toLowerCase();
      if (lower.length === 0 || hasHeaderControlChars(rawName) || hasHeaderControlChars(rawValue)) {
        throw new OutgoingMailTransportError(
          "permanent_rejected",
          "E_HEADER_NOT_ALLOWED",
          "Custom header name or value contains invalid characters.",
        );
      }
      if (AUTO_GENERATED_FORBIDDEN_HEADERS.has(lower)) {
        throw new OutgoingMailTransportError(
          "permanent_rejected",
          "E_HEADER_NOT_ALLOWED",
          `Header "${rawName}" is auto-generated and cannot be set manually.`,
        );
      }
      if (API_FIELD_FORBIDDEN_HEADERS.has(lower)) {
        throw new OutgoingMailTransportError(
          "permanent_rejected",
          "E_HEADER_USE_API_FIELD",
          `Header "${rawName}" must be supplied via the dedicated API field.`,
        );
      }
      totalHeaderBytes += rawName.length + rawValue.length + 4;
    }
  }
  if (totalHeaderBytes > MAX_CUSTOM_HEADERS_BYTES) {
    throw new OutgoingMailTransportError(
      "permanent_rejected",
      "headers_too_large",
      "Custom headers exceed the 16 KiB limit.",
    );
  }

  if (msg.attachments && msg.attachments.length > 0) {
    if (msg.attachments.length > MAX_OUTGOING_ATTACHMENTS) {
      throw new OutgoingMailTransportError(
        "permanent_rejected",
        "attachments_too_large",
        `Attachment count exceeds maximum of ${MAX_OUTGOING_ATTACHMENTS}.`,
      );
    }

    let totalBytes = 0;
    for (const att of msg.attachments) {
      if (
        typeof att.filename !== "string" ||
        att.filename.trim().length === 0 ||
        hasHeaderControlChars(att.filename)
      ) {
        throw new OutgoingMailTransportError(
          "permanent_rejected",
          "invalid_attachment",
          "Attachment filename is missing or contains invalid characters.",
        );
      }
      if (!(att.content instanceof Uint8Array)) {
        throw new OutgoingMailTransportError(
          "permanent_rejected",
          "invalid_attachment",
          "Attachment content must be a raw Uint8Array.",
        );
      }
      totalBytes += att.content.byteLength;
      if (totalBytes > maxRawAttachmentBytes) {
        throw new OutgoingMailTransportError(
          "permanent_rejected",
          "attachments_too_large",
          `Total raw attachment bytes exceed the ${maxRawAttachmentBytes}-byte transport ceiling.`,
        );
      }
    }
  }
}
