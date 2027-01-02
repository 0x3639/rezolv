// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { MailProviderId } from "../../shared/types";
import { normalizeMessageId } from "../utils";
import {
  HTTP_MAX_RAW_ATTACHMENT_BYTES,
  OutgoingMailTransportError,
  precheckOutgoingMessage,
  type OutgoingMailMessage,
  type OutgoingMailResult,
  type OutgoingMailSendOptions,
  type OutgoingMailTransport,
} from "./types";

const HTTP_MAIL_TIMEOUT_MS = 10_000;

export const defaultFetch: typeof fetch = (input, init) => fetch(input, init);

export interface HttpMailTransportOptions {
  readonly fetchFn?: typeof fetch;
  readonly endpoint?: string;
  readonly timeoutMs?: number;
}

/**
 * Shared base of the JSON-over-HTTP mail transports: 10 MiB raw attachment cap (Base64 JSON
 * encoding), `redirect: "manual"`, 10 s timeout and one classification of provider answers.
 */
export abstract class HttpMailTransport implements OutgoingMailTransport {
  abstract readonly id: MailProviderId;
  abstract readonly supportsIdempotencyKey: boolean;
  readonly assignsMessageId = false;
  readonly maxRawAttachmentBytes = HTTP_MAX_RAW_ATTACHMENT_BYTES;

  /** Name used in error messages. */
  protected abstract readonly label: string;
  /** Response fields that may carry the provider message id, in order of preference. */
  protected abstract readonly idFields: readonly string[];

  private readonly fetchFn: typeof fetch;
  private readonly timeoutMs: number;

  constructor(options: HttpMailTransportOptions) {
    this.fetchFn = options.fetchFn ?? defaultFetch;
    this.timeoutMs = options.timeoutMs ?? HTTP_MAIL_TIMEOUT_MS;
  }

  abstract send(
    msg: OutgoingMailMessage,
    opts?: OutgoingMailSendOptions,
  ): Promise<OutgoingMailResult>;

  precheck(msg: OutgoingMailMessage): void {
    precheckOutgoingMessage(msg, this.maxRawAttachmentBytes);
  }

  protected async post(
    url: string,
    headers: Record<string, string>,
    body: string,
  ): Promise<OutgoingMailResult> {
    const { fetchFn, label } = this;
    let response: Response;
    try {
      response = await fetchFn(url, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...headers },
        body,
        redirect: "manual",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err: unknown) {
      const isTimeout =
        err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError");
      throw new OutgoingMailTransportError(
        "delivery_uncertain",
        isTimeout ? "send_timeout" : "network_error",
        `${label} request ${isTimeout ? "timed out" : "failed"}.`,
      );
    }

    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      throw this.classifyHttpError(response.status);
    }

    const parsed: unknown = await response.json().catch(() => undefined);
    if (parsed === undefined) {
      throw new OutgoingMailTransportError(
        "delivery_uncertain",
        "invalid_provider_response",
        `${label} returned malformed JSON.`,
      );
    }
    const fields = (parsed ?? {}) as Readonly<Record<string, unknown>>;
    const rawId = this.idFields
      .map((name) => fields[name])
      .find((value): value is string => typeof value === "string");
    const providerMessageId = normalizeMessageId(rawId);
    if (!providerMessageId) {
      throw new OutgoingMailTransportError(
        "delivery_uncertain",
        "missing_message_id",
        `${label} response did not include a valid message id.`,
      );
    }
    return { providerMessageId };
  }

  private classifyHttpError(status: number): OutgoingMailTransportError {
    const message = `${this.label} answered with HTTP ${status}.`;
    if (status >= 300 && status < 400) {
      const code = `redirect_blocked_${status}`;
      return new OutgoingMailTransportError("permanent_rejected", code, message, status);
    }
    const code = `http_${status}`;
    if (status === 429) {
      return new OutgoingMailTransportError("retryable_throttle", code, message, status);
    }
    if (status === 409 && this.supportsIdempotencyKey) {
      // The key is in use: an earlier attempt reached the provider, so it may have been delivered.
      return new OutgoingMailTransportError("delivery_uncertain", code, message, status);
    }
    if (status >= 500) {
      // M5: without an idempotency key, HTTP 5xx after transmission leaves the outcome unknown.
      const failureClass = this.supportsIdempotencyKey
        ? "retryable_throttle"
        : "delivery_uncertain";
      return new OutgoingMailTransportError(failureClass, code, message, status);
    }
    return new OutgoingMailTransportError("permanent_rejected", code, message, status);
  }
}
