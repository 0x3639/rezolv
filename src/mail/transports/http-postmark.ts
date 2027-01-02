// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { encodeBase64Standard } from "../utils";
import { HttpMailTransport, type HttpMailTransportOptions } from "./http";
import { buildMailHeaders, type OutgoingMailMessage, type OutgoingMailResult } from "./types";

const POSTMARK_API_ENDPOINT = "https://api.postmarkapp.com/email";

/** Postmark REST transport; the API has no idempotency key, so sends are non-idempotent. */
export class PostmarkHttpTransport extends HttpMailTransport {
  readonly id = "http-postmark";
  readonly supportsIdempotencyKey = false;
  protected readonly label = "Postmark API";
  protected readonly idFields = ["MessageID"];

  private readonly serverToken: string;
  private readonly endpoint: string;

  constructor(serverToken: string, options: HttpMailTransportOptions = {}) {
    super(options);
    this.serverToken = serverToken;
    this.endpoint = options.endpoint ?? POSTMARK_API_ENDPOINT;
  }

  async send(msg: OutgoingMailMessage): Promise<OutgoingMailResult> {
    this.precheck(msg);
    const headers = Object.entries(buildMailHeaders(msg));
    // `undefined` fields are dropped by JSON.stringify.
    const body = JSON.stringify({
      From: msg.from,
      To: msg.to,
      Subject: msg.subject,
      TextBody: msg.text,
      HtmlBody: msg.html,
      ReplyTo: msg.replyTo,
      Headers: headers.length > 0 ? headers.map(([Name, Value]) => ({ Name, Value })) : undefined,
      Attachments: msg.attachments?.map((att) => ({
        Name: att.filename,
        Content: encodeBase64Standard(att.content),
        ContentType: att.contentType,
      })),
    });
    return this.post(
      this.endpoint,
      { Accept: "application/json", "X-Postmark-Server-Token": this.serverToken },
      body,
    );
  }
}
