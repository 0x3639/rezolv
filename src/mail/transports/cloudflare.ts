// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { normalizeMessageId } from "../utils";
import {
  CLOUDFLARE_MAX_RAW_ATTACHMENT_BYTES,
  OutgoingMailTransportError,
  precheckOutgoingMessage,
  type OutgoingMailMessage,
  type OutgoingMailResult,
  type OutgoingMailTransport,
} from "./types";

export const CLOUDFLARE_SEND_TIMEOUT_MS = 15_000;

const RETRYABLE_CF_CODES: readonly string[] = ["E_RATE_LIMIT_EXCEEDED", "E_DAILY_LIMIT_EXCEEDED"];

const PERMANENT_CF_CODES: readonly string[] = [
  "E_DOMAIN_NOT_VERIFIED",
  "E_SENDER_NOT_VERIFIED",
  "E_RECIPIENT_PLAN_RESTRICTED",
  "E_HEADER_NOT_ALLOWED",
  "E_HEADER_USE_API_FIELD",
];

function extractErrorDetails(err: unknown): {
  readonly code: string;
  readonly message: string;
  readonly status: number | undefined;
} {
  const messageParts: string[] = [];
  let extractedCode = "";
  let extractedStatus: number | undefined;
  let current: unknown = err;

  for (let depth = 0; depth < 4 && current !== null && current !== undefined; depth += 1) {
    if (typeof current === "string") {
      messageParts.push(current);
      break;
    }
    if (typeof current === "object") {
      if ("code" in current && typeof current.code === "string" && extractedCode.length === 0) {
        extractedCode = current.code;
      }
      if (
        "status" in current &&
        typeof current.status === "number" &&
        extractedStatus === undefined
      ) {
        extractedStatus = current.status;
      }
      if ("message" in current && typeof current.message === "string") {
        messageParts.push(current.message);
      }
      current = "cause" in current ? current.cause : undefined;
    } else {
      break;
    }
  }

  return {
    code: extractedCode,
    message: messageParts.join(" | "),
    status: extractedStatus,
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

  for (const retryCode of RETRYABLE_CF_CODES) {
    if (code === retryCode || combined.includes(retryCode)) {
      return new OutgoingMailTransportError(
        "retryable_throttle",
        retryCode,
        `Cloudflare Email Sending throttled request (${retryCode}).`,
        status ?? 429,
      );
    }
  }

  if (status === 429 || /\b429\b/.test(combined) || /rate[\s_-]?limit/i.test(combined)) {
    return new OutgoingMailTransportError(
      "retryable_throttle",
      "E_RATE_LIMIT_EXCEEDED",
      "Cloudflare Email Sending rate-limited request (429).",
      429,
    );
  }

  for (const permCode of PERMANENT_CF_CODES) {
    if (code === permCode || combined.includes(permCode)) {
      return new OutgoingMailTransportError(
        "permanent_rejected",
        permCode,
        `Cloudflare Email Sending rejected request (${permCode}).`,
        status ?? 400,
      );
    }
  }

  return new OutgoingMailTransportError(
    "delivery_uncertain",
    "delivery_uncertain",
    "Cloudflare Email Sending outcome could not be confirmed.",
    status,
  );
}

/**
 * Constructs a strictly typed `EmailMessageBuilder` payload with ZERO `as` type casts:
 * - Passes raw `Uint8Array` directly in `attachments[].content` (no base64 round-trips)
 * - Always populates required `disposition: "attachment"`
 * - Normalizes allowlisted `In-Reply-To` and `References` headers
 */
export function buildCloudflareEmailMessage(msg: OutgoingMailMessage): EmailMessageBuilder {
  const headers: Record<string, string> = {};
  if (msg.headers) {
    for (const [k, v] of Object.entries(msg.headers)) {
      headers[k] = v;
    }
  }
  if (msg.inReplyTo) {
    const normalized = normalizeMessageId(msg.inReplyTo);
    if (normalized) {
      headers["In-Reply-To"] = normalized;
    }
  }
  if (msg.references && msg.references.length > 0) {
    const normalizedRefs: string[] = [];
    for (const ref of msg.references) {
      const normalized = normalizeMessageId(ref);
      if (normalized) {
        normalizedRefs.push(normalized);
      }
    }
    if (normalizedRefs.length > 0) {
      headers["References"] = normalizedRefs.join(" ");
    }
  }

  const attachments: EmailAttachment[] | undefined =
    msg.attachments && msg.attachments.length > 0
      ? msg.attachments.map((att): EmailAttachment => ({
          disposition: "attachment",
          filename: att.filename,
          type: att.contentType,
          content: att.content,
        }))
      : undefined;

  const builder: EmailMessageBuilder = {
    from: msg.from,
    to: msg.to,
    subject: msg.subject,
    text: msg.text,
    ...(msg.html !== undefined ? { html: msg.html } : {}),
    ...(msg.replyTo !== undefined ? { replyTo: msg.replyTo } : {}),
    ...(Object.keys(headers).length > 0 ? { headers } : {}),
    ...(attachments !== undefined ? { attachments } : {}),
  };

  return builder;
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
