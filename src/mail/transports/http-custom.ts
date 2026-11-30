// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { signWebhookPayload } from "../../crypto";
import { assertSafeWebhookDestination, SsrfBlockedError } from "../../security";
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

export const CUSTOM_HTTP_TIMEOUT_MS = 10_000;

const defaultFetch: typeof fetch = (input, init) => fetch(input, init);

export interface CustomHttpTransportOptions {
  readonly endpoint: string;
  readonly apiKey: string;
  readonly webhookSecret?: string;
  readonly selfHosts?: readonly string[];
  readonly appUrl?: string;
  readonly additionalSelfHosts?: string;
  readonly appEnv?: string;
  readonly allowLocalWebhooks?: boolean;
  readonly allowTestDomains?: boolean;
  readonly fetchFn?: typeof fetch;
  readonly dohFetchFn?: typeof fetch;
  readonly timeoutMs?: number;
}

/**
 * Pluggable generic HTTP/webhook mail relay transport:
 * - SSRF-checked via `assertSafeWebhookDestination` BEFORE every `fetch()`
 * - `redirect: "manual"`, 10s timeout, Bearer auth + optional `X-Rezolv-Signature` + `Idempotency-Key`
 * - 10 MiB raw attachment ceiling (Base64 JSON encoding)
 */
export class CustomHttpTransport implements OutgoingMailTransport {
  readonly id = "http-custom";
  readonly supportsIdempotencyKey = true;
  readonly assignsMessageId = false;
  readonly maxRawAttachmentBytes = HTTP_MAX_RAW_ATTACHMENT_BYTES;

  private readonly options: CustomHttpTransportOptions;
  private readonly fetchFn: typeof fetch;
  private readonly dohFetchFn: typeof fetch;
  private readonly timeoutMs: number;

  constructor(options: CustomHttpTransportOptions) {
    this.options = options;
    this.fetchFn = options.fetchFn ?? defaultFetch;
    this.dohFetchFn = options.dohFetchFn ?? options.fetchFn ?? defaultFetch;
    this.timeoutMs = options.timeoutMs ?? CUSTOM_HTTP_TIMEOUT_MS;
  }

  precheck(msg: OutgoingMailMessage): void {
    precheckOutgoingMessage(msg, this.maxRawAttachmentBytes);
  }

  async send(
    msg: OutgoingMailMessage,
    opts?: OutgoingMailSendOptions,
  ): Promise<OutgoingMailResult> {
    this.precheck(msg);

    let verifiedUrl: string;
    try {
      const verified = await assertSafeWebhookDestination(this.options.endpoint, {
        selfHosts: this.options.selfHosts,
        appUrl: this.options.appUrl,
        additionalSelfHosts: this.options.additionalSelfHosts,
        appEnv: this.options.appEnv,
        allowLocalWebhooks: this.options.allowLocalWebhooks,
        allowTestDomains: this.options.allowTestDomains,
        fetchFn: this.dohFetchFn,
      });
      verifiedUrl = verified.normalizedUrl;
    } catch (err: unknown) {
      if (err instanceof SsrfBlockedError) {
        if (err.reason === "dns_resolution_failed") {
          // M11: Transient pre-send DoH outage — zero bytes left the Worker, safe to retry!
          throw new OutgoingMailTransportError(
            "retryable_throttle",
            "dns_resolution_failed",
            err.message,
          );
        }
        throw new OutgoingMailTransportError(
          "permanent_rejected",
          `ssrf_blocked:${err.reason}`,
          err.message,
          400,
        );
      }
      throw new OutgoingMailTransportError(
        "permanent_rejected",
        "ssrf_blocked",
        "Custom HTTP mail destination failed SSRF validation.",
        400,
      );
    }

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

    const bodyJson = JSON.stringify({
      from: msg.from,
      to: msg.to,
      subject: msg.subject,
      text: msg.text,
      ...(msg.html !== undefined ? { html: msg.html } : {}),
      ...(msg.replyTo !== undefined ? { replyTo: msg.replyTo } : {}),
      ...(Object.keys(customHeaders).length > 0 ? { headers: customHeaders } : {}),
      ...(msg.attachments && msg.attachments.length > 0
        ? {
            attachments: msg.attachments.map((att) => ({
              filename: att.filename,
              contentType: att.contentType,
              content: encodeBase64Standard(att.content),
            })),
          }
        : {}),
    });

    const requestHeaders: Record<string, string> = {
      Authorization: `Bearer ${this.options.apiKey}`,
      "Content-Type": "application/json",
    };
    if (opts?.idempotencyKey) {
      requestHeaders["Idempotency-Key"] = opts.idempotencyKey;
    }
    if (this.options.webhookSecret && this.options.webhookSecret.length > 0) {
      const tsSec = Math.floor(Date.now() / 1_000);
      requestHeaders["X-Rezolv-Signature"] = await signWebhookPayload(
        this.options.webhookSecret,
        tsSec,
        bodyJson,
      );
    }

    let response: Response;
    const doFetch = this.fetchFn;
    try {
      response = await doFetch(verifiedUrl, {
        method: "POST",
        headers: requestHeaders,
        body: bodyJson,
        redirect: "manual",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err: unknown) {
      const isTimeout =
        err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError");
      throw new OutgoingMailTransportError(
        "delivery_uncertain",
        isTimeout ? "send_timeout" : "network_error",
        isTimeout
          ? "Custom HTTP mail endpoint timed out."
          : "Custom HTTP mail endpoint network request failed.",
      );
    }

    if (response.status === 429 || response.status >= 500) {
      await response.body?.cancel().catch(() => {});
      throw new OutgoingMailTransportError(
        "retryable_throttle",
        response.status === 429 ? "http_429" : `http_${response.status}`,
        `Custom HTTP mail endpoint returned retryable HTTP ${response.status}.`,
        response.status,
      );
    }

    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel().catch(() => {});
      throw new OutgoingMailTransportError(
        "permanent_rejected",
        `redirect_blocked_${response.status}`,
        `Custom HTTP mail endpoint attempted redirect HTTP ${response.status}.`,
        response.status,
      );
    }

    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      throw new OutgoingMailTransportError(
        "permanent_rejected",
        `http_${response.status}`,
        `Custom HTTP mail endpoint rejected message with HTTP ${response.status}.`,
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
        "Custom HTTP mail endpoint returned malformed JSON.",
      );
    }

    const rawId =
      parsed !== null && typeof parsed === "object"
        ? typeof (parsed as { messageId?: unknown }).messageId === "string"
          ? (parsed as { messageId: string }).messageId
          : typeof (parsed as { id?: unknown }).id === "string"
            ? (parsed as { id: string }).id
            : null
        : null;

    const normalizedId = normalizeMessageId(rawId);
    if (!normalizedId) {
      throw new OutgoingMailTransportError(
        "delivery_uncertain",
        "missing_message_id",
        "Custom HTTP mail endpoint response did not include a valid messageId.",
      );
    }

    return { providerMessageId: normalizedId };
  }
}
