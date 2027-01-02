// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { encodeBase64Standard } from "../utils";
import { HttpMailTransport, type HttpMailTransportOptions } from "./http";
import {
  buildMailHeaders,
  type OutgoingMailMessage,
  type OutgoingMailResult,
  type OutgoingMailSendOptions,
} from "./types";

const RESEND_API_ENDPOINT = "https://api.resend.com/emails";

/** Resend REST transport; deduplicates on the provider-level `Idempotency-Key`. */
export class ResendHttpTransport extends HttpMailTransport {
  readonly id = "http-resend";
  readonly supportsIdempotencyKey = true;
  protected readonly label = "Resend API";
  protected readonly idFields = ["id"];

  private readonly apiKey: string;
  private readonly endpoint: string;

  constructor(apiKey: string, options: HttpMailTransportOptions = {}) {
    super(options);
    this.apiKey = apiKey;
    this.endpoint = options.endpoint ?? RESEND_API_ENDPOINT;
  }

  async send(
    msg: OutgoingMailMessage,
    opts?: OutgoingMailSendOptions,
  ): Promise<OutgoingMailResult> {
    this.precheck(msg);
    const headers = buildMailHeaders(msg);
    // `undefined` fields are dropped by JSON.stringify.
    const body = JSON.stringify({
      from: msg.from,
      to: [msg.to],
      subject: msg.subject,
      text: msg.text,
      html: msg.html,
      reply_to: msg.replyTo,
      headers: Object.keys(headers).length > 0 ? headers : undefined,
      attachments: msg.attachments?.map((att) => ({
        filename: att.filename,
        content: encodeBase64Standard(att.content),
        content_type: att.contentType,
      })),
    });
    return this.post(
      this.endpoint,
      {
        Authorization: `Bearer ${this.apiKey}`,
        ...(opts?.idempotencyKey ? { "Idempotency-Key": opts.idempotencyKey } : {}),
      },
      body,
    );
  }
}
