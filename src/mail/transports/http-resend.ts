// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { encodeBase64Standard, normalizeMessageId } from "../utils";
import {
  HTTP_MAX_RAW_ATTACHMENT_BYTES,
  OutgoingMailTransportError,
  precheckOutgoingMessage,
  type OutgoingMailMessage,
  type OutgoingMailResult,
  type OutgoingMailSendOptions,
  type OutgoingMailTransport,
} from "./types";

export const RESEND_API_ENDPOINT = "https://api.resend.com/emails";
export const RESEND_TIMEOUT_MS = 10_000;

const defaultFetch: typeof fetch = (input, init) => fetch(input, init);

export interface ResendHttpTransportOptions {
  readonly fetchFn?: typeof fetch;
  readonly endpoint?: string;
  readonly timeoutMs?: number;
}

/**
 * Pluggable Resend REST HTTP mail transport:
 * - Supports provider-level `Idempotency-Key` (`supportsIdempotencyKey = true`)
 * - 10 MiB raw attachment cap (Base64 JSON encoding)
 * - 10-second `AbortSignal.timeout`
 */
export class ResendHttpTransport implements OutgoingMailTransport {
  readonly id = "http-resend";
  readonly supportsIdempotencyKey = true;
  readonly assignsMessageId = false;
  readonly maxRawAttachmentBytes = HTTP_MAX_RAW_ATTACHMENT_BYTES;

  private readonly apiKey: string;
  private readonly fetchFn: typeof fetch;
  private readonly endpoint: string;
  private readonly timeoutMs: number;

  constructor(apiKey: string, options: ResendHttpTransportOptions = {}) {
    this.apiKey = apiKey;
    this.fetchFn = options.fetchFn ?? defaultFetch;
    this.endpoint = options.endpoint ?? RESEND_API_ENDPOINT;
    this.timeoutMs = options.timeoutMs ?? RESEND_TIMEOUT_MS;
  }

  precheck(msg: OutgoingMailMessage): void {
    precheckOutgoingMessage(msg, this.maxRawAttachmentBytes);
  }

  async send(
    msg: OutgoingMailMessage,
    opts?: OutgoingMailSendOptions,
  ): Promise<OutgoingMailResult> {
    this.precheck(msg);

    const customHeaders: Record<string, string> = {};
    if (msg.headers) {
      for (const [k, v] of Object.entries(msg.headers)) {
        const lower = k.trim().toLowerCase();
        if (
          (lower === "message-id" && msg.messageId) ||
          (lower === "in-reply-to" && msg.inReplyTo) ||
          (lower === "references" && msg.references && msg.references.length > 0)
        ) {
          continue;
        }
        customHeaders[k] = v;
      }
    }
    if (msg.messageId) {
      const normalized = normalizeMessageId(msg.messageId);
      if (normalized) {
        customHeaders["Message-ID"] = normalized;
      }
    }
    if (msg.inReplyTo) {
      const normalized = normalizeMessageId(msg.inReplyTo);
      if (normalized) {
        customHeaders["In-Reply-To"] = normalized;
      }
    }
    if (msg.references && msg.references.length > 0) {
      const normalizedRefs = msg.references
        .map((r) => normalizeMessageId(r))
        .filter((r): r is string => r !== null);
      if (normalizedRefs.length > 0) {
        customHeaders["References"] = normalizedRefs.join(" ");
      }
    }

    const payload: Record<string, unknown> = {
      from: msg.from,
      to: [msg.to],
      subject: msg.subject,
      text: msg.text,
    };
    if (msg.html !== undefined) {
      payload.html = msg.html;
    }
    if (msg.replyTo !== undefined) {
      payload.reply_to = msg.replyTo;
    }
    if (Object.keys(customHeaders).length > 0) {
      payload.headers = customHeaders;
    }
    if (msg.attachments && msg.attachments.length > 0) {
      payload.attachments = msg.attachments.map((att) => ({
        filename: att.filename,
        content: encodeBase64Standard(att.content),
        content_type: att.contentType,
      }));
    }

    const requestHeaders: Record<string, string> = {
      Authorization: `Bearer ${this.apiKey}`,
      "Content-Type": "application/json",
    };
    if (opts?.idempotencyKey) {
      requestHeaders["Idempotency-Key"] = opts.idempotencyKey;
    }

    let response: Response;
    const doFetch = this.fetchFn;
    try {
      response = await doFetch(this.endpoint, {
        method: "POST",
        headers: requestHeaders,
        body: JSON.stringify(payload),
        redirect: "manual",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err: unknown) {
      const isTimeout =
        err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError");
      throw new OutgoingMailTransportError(
        "delivery_uncertain",
        isTimeout ? "send_timeout" : "network_error",
        isTimeout ? "Resend API request timed out." : "Resend API network request failed.",
      );
    }

    if (response.status === 429 || response.status >= 500) {
      await response.body?.cancel().catch(() => {});
      throw new OutgoingMailTransportError(
        "retryable_throttle",
        response.status === 429 ? "http_429" : `http_${response.status}`,
        `Resend API returned retryable HTTP ${response.status}.`,
        response.status,
      );
    }

    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel().catch(() => {});
      throw new OutgoingMailTransportError(
        "permanent_rejected",
        `redirect_blocked_${response.status}`,
        `Resend API returned unexpected redirect HTTP ${response.status}.`,
        response.status,
      );
    }

    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      throw new OutgoingMailTransportError(
        "permanent_rejected",
        `http_${response.status}`,
        `Resend API rejected message with HTTP ${response.status}.`,
        response.status,
      );
    }

    let parsed: unknown;
    try {
      parsed = await response.json();
    } catch {
      throw new OutgoingMailTransportError(
        "delivery_uncertain",
        "invalid_provider_response",
        "Resend API returned malformed JSON.",
      );
    }

    const rawId =
      parsed !== null &&
      typeof parsed === "object" &&
      "id" in parsed &&
      typeof (parsed as { id?: unknown }).id === "string"
        ? (parsed as { id: string }).id
        : null;
    const normalizedId = normalizeMessageId(rawId);
    if (!normalizedId) {
      throw new OutgoingMailTransportError(
        "delivery_uncertain",
        "missing_message_id",
        "Resend API response did not include a valid message id.",
      );
    }

    return { providerMessageId: normalizedId };
  }
}
