// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { normalizeMessageId } from "../utils";
import {
  buildMailHeaders,
  CLOUDFLARE_MAX_RAW_ATTACHMENT_BYTES,
  OutgoingMailTransportError,
  precheckOutgoingMessage,
  type OutgoingMailMessage,
  type OutgoingMailResult,
  type OutgoingMailTransport,
} from "./types";

const CLOUDFLARE_SEND_TIMEOUT_MS = 15_000;

const RETRYABLE_CF_CODES: readonly string[] = ["E_RATE_LIMIT_EXCEEDED", "E_DAILY_LIMIT_EXCEEDED"];

const PERMANENT_CF_CODES: readonly string[] = [
  "E_DOMAIN_NOT_VERIFIED",
  "E_SENDER_NOT_VERIFIED",
  "E_RECIPIENT_PLAN_RESTRICTED",
  "E_HEADER_NOT_ALLOWED",
  "E_HEADER_USE_API_FIELD",
];

interface SendErrorDetails {
  readonly code: string;
  readonly message: string;
  readonly status: number | undefined;
}

/** Collects the first `code` / `status` and every message along the error's `cause` chain. */
function extractErrorDetails(err: unknown, depth = 0): SendErrorDetails {
  if (typeof err === "string") {
    return { code: "", message: err, status: undefined };
  }
  if (typeof err !== "object" || err === null || depth >= 4) {
    return { code: "", message: "", status: undefined };
  }
  const { code, status, message, cause } = err as Readonly<Record<string, unknown>>;
  const inner = extractErrorDetails(cause, depth + 1);
  return {
    code: typeof code === "string" && code.length > 0 ? code : inner.code,
    message: `${typeof message === "string" ? message : ""} | ${inner.message}`,
    status: typeof status === "number" ? status : inner.status,
  };
}

/**
 * Classifies errors returned by Cloudflare `send_email` binding into exact PII-free symbolic codes:
 * - `E_RATE_LIMIT_EXCEEDED`, `E_DAILY_LIMIT_EXCEEDED`, HTTP 429 -> `retryable_throttle`
 * - `E_DOMAIN_NOT_VERIFIED`, `E_SENDER_NOT_VERIFIED`, `E_RECIPIENT_PLAN_RESTRICTED`,
 *   `E_HEADER_NOT_ALLOWED`, `E_HEADER_USE_API_FIELD` -> `permanent_rejected`
 * - Timeout or unknown mid-flight error -> `delivery_uncertain`
 */
export function classifyCloudflareSendError(err: unknown): OutgoingMailTransportError {
  if (err instanceof OutgoingMailTransportError) {
    return err;
  }

  const { code, message, status } = extractErrorDetails(err);
  const combined = `${code} ${message}`;
  const isRateLimited =
    status === 429 || /\b429\b/.test(combined) || /rate[\s_-]?limit/i.test(combined);

  const retryCode =
    RETRYABLE_CF_CODES.find((known) => combined.includes(known)) ??
    (isRateLimited ? "E_RATE_LIMIT_EXCEEDED" : undefined);
  if (retryCode) {
    return new OutgoingMailTransportError(
      "retryable_throttle",
      retryCode,
      `Cloudflare Email Sending throttled request (${retryCode}).`,
      status ?? 429,
    );
  }

  const permanentCode = PERMANENT_CF_CODES.find((known) => combined.includes(known));
  if (permanentCode) {
    return new OutgoingMailTransportError(
      "permanent_rejected",
      permanentCode,
      `Cloudflare Email Sending rejected request (${permanentCode}).`,
      status ?? 400,
    );
  }

  return new OutgoingMailTransportError(
    "delivery_uncertain",
    "delivery_uncertain",
    "Cloudflare Email Sending outcome could not be confirmed.",
    status,
  );
}

/** Builds the typed binding payload; raw `Uint8Array` attachments need no base64 round-trip. */
function buildCloudflareEmailMessage(msg: OutgoingMailMessage): EmailMessageBuilder {
  // The platform assigns the Message-ID itself and rejects one supplied by the caller.
  const headers = buildMailHeaders({ ...msg, messageId: undefined });
  const attachments = (msg.attachments ?? []).map((att): EmailAttachment => ({
    disposition: "attachment",
    filename: att.filename,
    type: att.contentType,
    content: att.content,
  }));
  return {
    from: msg.from,
    to: msg.to,
    subject: msg.subject,
    text: msg.text,
    ...(msg.html !== undefined ? { html: msg.html } : {}),
    ...(msg.replyTo !== undefined ? { replyTo: msg.replyTo } : {}),
    ...(Object.keys(headers).length > 0 ? { headers } : {}),
    ...(attachments.length > 0 ? { attachments } : {}),
  };
}

/**
 * First-class native Cloudflare Email Sending (`send_email` binding) transport.
 * - Non-idempotent (`supportsIdempotencyKey = false`)
 * - Platform-assigned RFC 5322 Message-ID (`assignsMessageId = true`)
 * - Raw `Uint8Array` attachments up to 20 MiB with `disposition: "attachment"`
 * - 15-second timeout race attaching `.catch(() => {})` on the dangling binding promise
 */
export class CloudflareEmailTransport implements OutgoingMailTransport {
  readonly id = "cloudflare";
  readonly supportsIdempotencyKey = false;
  readonly assignsMessageId = true;
  readonly maxRawAttachmentBytes = CLOUDFLARE_MAX_RAW_ATTACHMENT_BYTES;

  private readonly binding: SendEmail;
  private readonly timeoutMs: number;

  constructor(binding: SendEmail, timeoutMs: number = CLOUDFLARE_SEND_TIMEOUT_MS) {
    this.binding = binding;
    this.timeoutMs = timeoutMs;
  }

  precheck(msg: OutgoingMailMessage): void {
    precheckOutgoingMessage(msg, this.maxRawAttachmentBytes);
  }

  async send(msg: OutgoingMailMessage): Promise<OutgoingMailResult> {
    this.precheck(msg);
    const builder = buildCloudflareEmailMessage(msg);

    let timer: ReturnType<typeof setTimeout> | undefined;
    const sendPromise = this.binding.send(builder);
    // Spec 01 §1.3 & Spec 05 §1.3.3: attach rejection handler so late binding rejections
    // after a timeout race never trigger unhandled-rejection Worker isolate failures.
    sendPromise.catch(() => {});

    const timeoutPromise = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        reject(
          new OutgoingMailTransportError(
            "delivery_uncertain",
            "send_timeout",
            `Cloudflare Email Sending binding timed out after ${this.timeoutMs}ms.`,
          ),
        );
      }, this.timeoutMs);
    });

    try {
      const result = await Promise.race([sendPromise, timeoutPromise]);
      const normalizedId = normalizeMessageId(result?.messageId);
      if (!normalizedId) {
        throw new OutgoingMailTransportError(
          "delivery_uncertain",
          "missing_message_id",
          "Cloudflare Email Sending returned an empty or malformed messageId.",
        );
      }
      return { providerMessageId: normalizedId };
    } catch (err: unknown) {
      throw classifyCloudflareSendError(err);
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
    }
  }
}
