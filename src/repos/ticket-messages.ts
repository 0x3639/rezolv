// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { buildThreadReferences, extractPlainText, sanitizeHtml } from "../core";
import { encryptField, signReplyToTag, type Keyring } from "../crypto";
import { ValidationError } from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import type { BodyFormat } from "../shared/types";
import type { TicketRecord } from "./tickets";

const MAX_PREVIEW_CHARS = 160;

export interface MessageBodyInput {
  readonly body?: string;
  readonly bodyText?: string;
  readonly bodyHtml?: string | null;
  readonly bodyFormat?: BodyFormat;
}

export interface MessageBody {
  readonly bodyFormat: BodyFormat;
  readonly bodyText: string;
  readonly bodyHtml: string | null;
}

/** Sanitizes HTML bodies and derives their plain text; rejects bodies without any content. */
export function normalizeMessageBody(input: MessageBodyInput): MessageBody {
  const isHtml = input.bodyFormat
    ? input.bodyFormat === "html"
    : typeof input.bodyHtml === "string";
  const bodyHtml = isHtml
    ? sanitizeHtml(input.bodyHtml ?? input.body ?? input.bodyText ?? "")
    : null;
  const bodyText =
    bodyHtml === null
      ? (input.bodyText ?? input.body ?? "")
      : input.bodyText?.trim()
        ? input.bodyText
        : extractPlainText(bodyHtml);
  if (bodyText.trim().length === 0 && (bodyHtml ?? "").trim().length === 0) {
    throw new ValidationError("Message body cannot be empty.");
  }
  return { bodyFormat: isHtml ? "html" : "plain", bodyText, bodyHtml };
}

export function buildMessagePreview(plainText: string): string {
  const collapsed = plainText.replace(/\s+/g, " ").trim();
  // Cutting between the two halves of an emoji would leave a broken character at the end.
  return collapsed.slice(0, MAX_PREVIEW_CHARS).replace(/[\uD800-\uDBFF]$/, "");
}

export interface OutboundMailEnvelopeAttachmentRef {
  readonly attachmentId?: string;
  readonly objectKey: string;
  readonly filename: string;
  readonly contentType: string;
  readonly size: number;
  readonly checksum: string;
  readonly encKeyVersion?: string;
}

export interface OutboundMailEnvelopePayload {
  readonly from: string;
  readonly to: string;
  readonly subject: string;
  readonly text: string;
  readonly html?: string | null;
  readonly replyTo?: string | null;
  readonly inboxEmail?: string | null;
  readonly ticketId?: string | null;
  readonly ticketNumber?: number | null;
  readonly customerId?: string | null;
  readonly includeCsatPrompt?: boolean;
  readonly wantsCsat?: boolean;
  readonly attachments?: readonly OutboundMailEnvelopeAttachmentRef[];
  readonly headers?: Readonly<Record<string, string>>;
}

async function buildSignedReplyToAddress(
  keyring: Keyring,
  replyTokenSetting: string | undefined,
  ticket: TicketRecord,
  inboxEmail: string,
): Promise<string | null> {
  // M12: Honor `OUTBOUND_REPLY_TOKEN=disabled` so replies never emit `+t...` plus-addresses
  // when catch-all plus-address routing is disabled.
  if (replyTokenSetting?.trim().toLowerCase() === "disabled") {
    return null;
  }
  const atIdx = inboxEmail.indexOf("@");
  if (atIdx <= 0 || atIdx >= inboxEmail.length - 1) {
    return inboxEmail;
  }
  const signature = await signReplyToTag(keyring, ticket.organizationId, ticket.id);
  return `${inboxEmail.slice(0, atIdx)}+t${ticket.number}.${signature}${inboxEmail.slice(atIdx)}`;
}

/** Threading headers of a reply, from the `Message-ID`s of its ticket (newest first). */
export function buildThreadHeaders(rfcMessageIds: readonly string[]): Record<string, string> {
  const [latest, ...older] = rfcMessageIds.filter((id) => id.length > 0);
  if (latest === undefined) {
    return {};
  }
  const { references } = buildThreadReferences(older.reverse(), latest);
  return {
    "In-Reply-To": latest,
    ...(references.length > 0 ? { References: references.join(" ") } : {}),
  };
}

export interface OutboundMail {
  readonly ticket: TicketRecord;
  readonly messageId: string;
  readonly body: MessageBody;
  readonly inboxEmail: string;
  readonly customerEmail: string;
  readonly subjectPrefix?: string;
  readonly includeCsatPrompt: boolean;
  readonly attachments?: readonly OutboundMailEnvelopeAttachmentRef[];
  readonly headers?: Readonly<Record<string, string>>;
  readonly replyTokenSetting: string | undefined;
}

/** `outbound_mail_jobs` row that makes the mail worker send a message to the customer. */
export async function buildOutboundJob(keyring: Keyring, mail: OutboundMail, nowMs: number) {
  const { ticket, body, inboxEmail, headers = {} } = mail;
  const { organizationId } = ticket;
  const id = generateId(ID_PREFIXES.outboundMailJob);
  const replyTo = await buildSignedReplyToAddress(
    keyring,
    mail.replyTokenSetting,
    ticket,
    inboxEmail,
  );
  const envelope: OutboundMailEnvelopePayload = {
    from: inboxEmail,
    to: mail.customerEmail,
    subject: `${mail.subjectPrefix ?? ""}[#${ticket.number}] ${ticket.subject}`,
    text: body.bodyText,
    html: body.bodyHtml,
    ...(replyTo !== null ? { replyTo } : {}),
    inboxEmail,
    ticketId: ticket.id,
    ticketNumber: ticket.number,
    customerId: ticket.customerId,
    ...(mail.includeCsatPrompt ? { includeCsatPrompt: true } : {}),
    attachments: mail.attachments ?? [],
    ...(Object.keys(headers).length > 0 ? { headers } : {}),
  };
  return {
    id,
    organizationId,
    messageId: mail.messageId,
    idempotencyKey: `omj:${mail.messageId}`,
    status: "pending",
    attempts: 0,
    nextAttemptAt: nowMs,
    leaseUntil: 0,
    dispatchUntil: 0,
    generation: 1,
    envelope: await encryptField(
      keyring,
      { organizationId, tableName: "outbound_mail_jobs", rowId: id, columnName: "envelope" },
      JSON.stringify(envelope),
    ),
    encKeyVersion: keyring.activeKeyId,
    createdAt: nowMs,
    updatedAt: nowMs,
  };
}
