// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { generateId, ID_PREFIXES } from "../../shared/ids";
import { normalizeMessageId } from "../utils";
import {
  CLOUDFLARE_MAX_RAW_ATTACHMENT_BYTES,
  OutgoingMailTransportError,
  precheckOutgoingMessage,
  type OutgoingMailMessage,
  type OutgoingMailResult,
  type OutgoingMailSendOptions,
  type OutgoingMailTransport,
} from "./types";

/**
 * Local development & E2E capture transport writing outgoing messages into D1 `mail_captures`.
 * - Idempotent (`supportsIdempotencyKey = true`)
 * - 20 MiB raw attachment ceiling (matches native Cloudflare limit)
 */
export class LocalCaptureTransport implements OutgoingMailTransport {
  readonly id = "capture";
  readonly supportsIdempotencyKey = true;
  readonly assignsMessageId = false;
  readonly maxRawAttachmentBytes = CLOUDFLARE_MAX_RAW_ATTACHMENT_BYTES;

  private readonly d1: D1Database | null;
  private readonly defaultOrganizationId: string | null;

  constructor(d1: D1Database | null, organizationId: string | null = null) {
    this.d1 = d1;
    this.defaultOrganizationId = organizationId;
  }

  precheck(msg: OutgoingMailMessage): void {
    precheckOutgoingMessage(msg, this.maxRawAttachmentBytes);
  }

  async send(
    msg: OutgoingMailMessage,
    opts?: OutgoingMailSendOptions,
  ): Promise<OutgoingMailResult> {
    this.precheck(msg);
    if (!this.d1) {
      throw new OutgoingMailTransportError(
        "permanent_rejected",
        "capture_db_unavailable",
        "D1 database binding is required to persist captured mail.",
      );
    }

    const captureId = generateId(ID_PREFIXES.mailCapture);
    const nowMs = Date.now();
    const organizationId = opts?.organizationId ?? this.defaultOrganizationId;

    const capturedHeaders: Record<string, unknown> = {
      ...(msg.headers ?? {}),
    };
    if (msg.messageId !== undefined) {
      const normalized = normalizeMessageId(msg.messageId);
      if (normalized) {
        capturedHeaders["Message-ID"] = normalized;
      }
    }
    if (msg.replyTo !== undefined) {
      capturedHeaders["Reply-To"] = msg.replyTo;
    }
    if (msg.inReplyTo !== undefined) {
      const normalized = normalizeMessageId(msg.inReplyTo);
      if (normalized) {
        capturedHeaders["In-Reply-To"] = normalized;
      }
    }
    if (msg.references && msg.references.length > 0) {
      const normalizedRefs = msg.references
        .map((r) => normalizeMessageId(r))
        .filter((r): r is string => r !== null);
      if (normalizedRefs.length > 0) {
        capturedHeaders["References"] = normalizedRefs.join(" ");
      }
    }
    if (opts?.idempotencyKey) {
      capturedHeaders["Idempotency-Key"] = opts.idempotencyKey;
    }
    if (msg.attachments && msg.attachments.length > 0) {
      capturedHeaders["X-Rezolv-Captured-Attachments"] = msg.attachments.map((att) => ({
        filename: att.filename,
        contentType: att.contentType,
        size: att.content.byteLength,
      }));
    }

    await this.d1
      .prepare(
        `INSERT INTO mail_captures (
           id, organization_id, to_address, from_address, subject, text, html, headers, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        captureId,
        organizationId,
        msg.to,
        msg.from,
        msg.subject,
        msg.text,
        msg.html ?? null,
        JSON.stringify(capturedHeaders),
        nowMs,
      )
      .run();

    return {
      providerMessageId: `<${captureId}@capture.rezolv.local>`,
    };
  }
}
