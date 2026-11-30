// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { encodeBase64Standard, normalizeMessageId } from "../utils";
import {
  HTTP_MAX_RAW_ATTACHMENT_BYTES,
  OutgoingMailTransportError,
  precheckOutgoingMessage,
  type OutgoingMailMessage,
  type OutgoingMailResult,
  type OutgoingMailTransport,
} from "./types";

export const POSTMARK_API_ENDPOINT = "https://api.postmarkapp.com/email";
export const POSTMARK_TIMEOUT_MS = 10_000;

const defaultFetch: typeof fetch = (input, init) => fetch(input, init);

export interface PostmarkHttpTransportOptions {
  readonly fetchFn?: typeof fetch;
  readonly endpoint?: string;
  readonly timeoutMs?: number;
}

/**
 * Pluggable Postmark REST HTTP mail transport:
 * - Non-idempotent (`supportsIdempotencyKey = false`)
 * - 10 MiB raw attachment cap (Base64 JSON encoding)
 * - 10-second `AbortSignal.timeout`
 */
export class PostmarkHttpTransport implements OutgoingMailTransport {
  readonly id = "http-postmark";
  readonly supportsIdempotencyKey = false;
  readonly assignsMessageId = false;
  readonly maxRawAttachmentBytes = HTTP_MAX_RAW_ATTACHMENT_BYTES;

  private readonly serverToken: string;
  private readonly fetchFn: typeof fetch;
  private readonly endpoint: string;
  private readonly timeoutMs: number;

  constructor(serverToken: string, options: PostmarkHttpTransportOptions = {}) {
    this.serverToken = serverToken;
    this.fetchFn = options.fetchFn ?? defaultFetch;
    this.endpoint = options.endpoint ?? POSTMARK_API_ENDPOINT;
    this.timeoutMs = options.timeoutMs ?? POSTMARK_TIMEOUT_MS;
  }

  precheck(msg: OutgoingMailMessage): void {
    precheckOutgoingMessage(msg, this.maxRawAttachmentBytes);
  }

  async send(msg: OutgoingMailMessage): Promise<OutgoingMailResult> {
    this.precheck(msg);

    const headerEntries: Array<{ Name: string; Value: string }> = [];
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
        headerEntries.push({ Name: k, Value: v });
      }
    }
    if (msg.messageId) {
      const normalized = normalizeMessageId(msg.messageId);
      if (normalized) {
        headerEntries.push({ Name: "Message-ID", Value: normalized });
      }
    }
    if (msg.inReplyTo) {
      const normalized = normalizeMessageId(msg.inReplyTo);
      if (normalized) {
        headerEntries.push({ Name: "In-Reply-To", Value: normalized });
      }
    }
    if (msg.references && msg.references.length > 0) {
      const normalizedRefs = msg.references
        .map((r) => normalizeMessageId(r))
        .filter((r): r is string => r !== null);
      if (normalizedRefs.length > 0) {
        headerEntries.push({ Name: "References", Value: normalizedRefs.join(" ") });
      }
    }

    const payload: Record<string, unknown> = {
      From: msg.from,
      To: msg.to,
      Subject: msg.subject,
      TextBody: msg.text,
    };
    if (msg.html !== undefined) {
      payload.HtmlBody = msg.html;
    }
    if (msg.replyTo !== undefined) {
      payload.ReplyTo = msg.replyTo;
    }
    if (headerEntries.length > 0) {
      payload.Headers = headerEntries;
    }
    if (msg.attachments && msg.attachments.length > 0) {
      payload.Attachments = msg.attachments.map((att) => ({
        Name: att.filename,
        Content: encodeBase64Standard(att.content),
        ContentType: att.contentType,
      }));
    }

    let response: Response;
    const doFetch = this.fetchFn;
    try {
      response = await doFetch(this.endpoint, {
        method: "POST",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-Postmark-Server-Token": this.serverToken,
        },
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
        isTimeout ? "Postmark API request timed out." : "Postmark API network request failed.",
      );
    }

    if (response.status === 429) {
      await response.body?.cancel().catch(() => {});
      throw new OutgoingMailTransportError(
        "retryable_throttle",
        "http_429",
        "Postmark API returned retryable HTTP 429.",
        429,
      );
    }

    if (response.status >= 500) {
      await response.body?.cancel().catch(() => {});
      // M5: Postmark is non-idempotent; HTTP 5xx after transmission is delivery_uncertain!
      throw new OutgoingMailTransportError(
        "delivery_uncertain",
        `http_${response.status}`,
        `Postmark API returned uncertain HTTP ${response.status}.`,
        response.status,
      );
    }

    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel().catch(() => {});
      throw new OutgoingMailTransportError(
        "permanent_rejected",
        `redirect_blocked_${response.status}`,
        `Postmark API returned unexpected redirect HTTP ${response.status}.`,
        response.status,
      );
    }

    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      throw new OutgoingMailTransportError(
        "permanent_rejected",
        `http_${response.status}`,
        `Postmark API rejected message with HTTP ${response.status}.`,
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
        "Postmark API returned malformed JSON.",
      );
    }

    const rawId =
      parsed !== null &&
      typeof parsed === "object" &&
      "MessageID" in parsed &&
      typeof (parsed as { MessageID?: unknown }).MessageID === "string"
        ? (parsed as { MessageID: string }).MessageID
        : null;
    const normalizedId = normalizeMessageId(rawId);
    if (!normalizedId) {
      throw new OutgoingMailTransportError(
        "delivery_uncertain",
        "missing_message_id",
        "Postmark API response did not include a valid MessageID.",
      );
    }

    return { providerMessageId: normalizedId };
  }
}
