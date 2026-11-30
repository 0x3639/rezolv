// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { Env } from "../env";
import { ERROR_CODES, ServiceMisconfiguredError } from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import type { MailProviderId, SystemMailKind } from "../shared/types";
import {
  resolveMailTransport,
  type MailTransportEnv,
  type OutgoingMailMessage,
  type OutgoingMailTransport,
} from "./transports";
import { extractDomainFromEmail, normalizeMessageId } from "./utils";

export type SystemMailEnv = MailTransportEnv & Partial<Pick<Env, "SYSTEM_MAIL_FROM">>;

export interface SystemMailInput {
  readonly kind: SystemMailKind;
  readonly to: string;
  readonly subject: string;
  readonly text: string;
  readonly html?: string;
  readonly organizationId?: string | null;
  readonly idempotencyKey?: string;
}

export interface SendSystemMailOptions {
  readonly transport?: OutgoingMailTransport;
  readonly nowMs?: number;
  readonly selfHosts?: ReadonlySet<string> | readonly string[];
  readonly fetchFn?: typeof fetch;
  readonly dohFetchFn?: typeof fetch;
  readonly allowTestDomains?: boolean;
}

export interface SendSystemMailResult {
  readonly deliveryId: string;
  readonly provider: MailProviderId;
  readonly providerMessageId: string;
  readonly status: "sent";
}

/**
 * Sends transactional system mail (`password_reset`, `invitation`) through the active
 * `OutgoingMailTransport` and persists a minimal, PII-free correlation row in
 * `system_mail_deliveries` keyed by normalized `<providerMessageId>` so Cloudflare
 * `rezolv-email-events` consumers ack system-mail telemetry immediately without DLQ retries.
 */
export async function sendSystemMail(
  env: SystemMailEnv,
  d1: D1Database,
  msg: SystemMailInput,
  opts: SendSystemMailOptions = {},
): Promise<SendSystemMailResult> {
  const from = typeof env.SYSTEM_MAIL_FROM === "string" ? env.SYSTEM_MAIL_FROM.trim() : "";
  if (from.length === 0 || !from.includes("@")) {
    throw new ServiceMisconfiguredError(
      "SYSTEM_MAIL_FROM is not configured with a valid sender email address.",
      ERROR_CODES.PROVIDER_MISCONFIGURED,
    );
  }

  const transport =
    opts.transport ??
    resolveMailTransport(env, d1, {
      organizationId: msg.organizationId ?? null,
      selfHosts: opts.selfHosts,
      fetchFn: opts.fetchFn,
      dohFetchFn: opts.dohFetchFn,
      allowTestDomains: opts.allowTestDomains,
    });

  if (!transport) {
    throw new ServiceMisconfiguredError(
      "No outbound mail transport is configured for system mail delivery.",
      ERROR_CODES.PROVIDER_MISCONFIGURED,
    );
  }

  const fromDomain = extractDomainFromEmail(from);
  if (transport.id === "cloudflare" && (!fromDomain || fromDomain.endsWith(".workers.dev"))) {
    throw new ServiceMisconfiguredError(
      "SYSTEM_MAIL_FROM must use a verified custom domain (not *.workers.dev) when Cloudflare Email Sending is active.",
      ERROR_CODES.PROVIDER_MISCONFIGURED,
    );
  }

  const outgoingMessage: OutgoingMailMessage = {
    from,
    to: msg.to,
    subject: msg.subject,
    text: msg.text,
    ...(msg.html !== undefined ? { html: msg.html } : {}),
  };

  transport.precheck(outgoingMessage);
  const sendRes = await transport.send(outgoingMessage, {
    idempotencyKey: msg.idempotencyKey,
    organizationId: msg.organizationId ?? null,
  });

  const normalizedProviderMessageId =
    normalizeMessageId(sendRes.providerMessageId) ?? `<${sendRes.providerMessageId}>`;
  const deliveryId = generateId(ID_PREFIXES.systemMailDelivery);
  const nowMs = opts.nowMs ?? Date.now();

  await d1
    .prepare(
      `INSERT INTO system_mail_deliveries (
         id, provider_message_id, kind, provider, status, last_error, created_at, updated_at
       ) VALUES (?, ?, ?, ?, 'sent', NULL, ?, ?)`,
    )
    .bind(deliveryId, normalizedProviderMessageId, msg.kind, transport.id, nowMs, nowMs)
    .run();

  return {
    deliveryId,
    provider: transport.id,
    providerMessageId: normalizedProviderMessageId,
    status: "sent",
  };
}
