// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { signWebhookPayload } from "../../crypto";
import { assertSafeWebhookDestination, SsrfBlockedError } from "../../security";
import { encodeBase64Standard } from "../utils";
import { defaultFetch, HttpMailTransport } from "./http";
import {
  buildMailHeaders,
  OutgoingMailTransportError,
  type OutgoingMailMessage,
  type OutgoingMailResult,
  type OutgoingMailSendOptions,
} from "./types";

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
 * Generic HTTP mail relay transport:
 * - SSRF-checked via `assertSafeWebhookDestination` BEFORE every `fetch()`
 * - Bearer auth + `Idempotency-Key` + optional `X-Rezolv-Signature`
 */
export class CustomHttpTransport extends HttpMailTransport {
  readonly id = "http-custom";
  readonly supportsIdempotencyKey = true;
  protected readonly label = "Custom HTTP mail endpoint";
  protected readonly idFields = ["messageId", "id"];

  private readonly options: CustomHttpTransportOptions;

  constructor(options: CustomHttpTransportOptions) {
    super(options);
    this.options = options;
  }

  async send(
    msg: OutgoingMailMessage,
    opts?: OutgoingMailSendOptions,
  ): Promise<OutgoingMailResult> {
    this.precheck(msg);
    const verifiedUrl = await this.verifyDestination();
    const headers = buildMailHeaders(msg);
    // `undefined` fields are dropped by JSON.stringify.
    const body = JSON.stringify({
      from: msg.from,
      to: msg.to,
      subject: msg.subject,
      text: msg.text,
      html: msg.html,
      replyTo: msg.replyTo,
      headers: Object.keys(headers).length > 0 ? headers : undefined,
      attachments: msg.attachments?.map((att) => ({
        filename: att.filename,
        contentType: att.contentType,
        content: encodeBase64Standard(att.content),
      })),
    });

    const requestHeaders: Record<string, string> = {
      Authorization: `Bearer ${this.options.apiKey}`,
    };
    if (opts?.idempotencyKey) {
      requestHeaders["Idempotency-Key"] = opts.idempotencyKey;
    }
    if (this.options.webhookSecret) {
      requestHeaders["X-Rezolv-Signature"] = await signWebhookPayload(
        this.options.webhookSecret,
        Math.floor(Date.now() / 1_000),
        body,
      );
    }
    return this.post(verifiedUrl, requestHeaders, body);
  }

  private async verifyDestination(): Promise<string> {
    const { options } = this;
    try {
      const verified = await assertSafeWebhookDestination(options.endpoint, {
        selfHosts: options.selfHosts,
        appUrl: options.appUrl,
        additionalSelfHosts: options.additionalSelfHosts,
        appEnv: options.appEnv,
        allowLocalWebhooks: options.allowLocalWebhooks,
        allowTestDomains: options.allowTestDomains,
        fetchFn: options.dohFetchFn ?? options.fetchFn ?? defaultFetch,
      });
      return verified.normalizedUrl;
    } catch (err: unknown) {
      if (!(err instanceof SsrfBlockedError)) {
        throw new OutgoingMailTransportError(
          "permanent_rejected",
          "ssrf_blocked",
          "Custom HTTP mail destination failed SSRF validation.",
          400,
        );
      }
      if (err.reason === "dns_resolution_failed") {
        // M11: Transient pre-send DoH outage — zero bytes left the Worker, safe to retry!
        throw new OutgoingMailTransportError("retryable_throttle", err.reason, err.message);
      }
      const code = `ssrf_blocked:${err.reason}`;
      throw new OutgoingMailTransportError("permanent_rejected", code, err.message, 400);
    }
  }
}
