// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { assertMasterSecrets, resolveSearchEncryptionMode } from "../crypto";
import { resolveDeploymentMode, type Env } from "../env";
import { DEFAULT_DOH_TIMEOUT_MS, DEFAULT_DOH_URL } from "../security";
import type { MailProviderId } from "../shared/types";
import { resolveMailTransport, type OutgoingMailTransport } from "./transports";
import { extractDomainFromEmail } from "./utils";

export type ReadinessCheckStatus = "ready" | "degraded" | "failed" | "advisory";

export interface ReadinessCheck {
  readonly id: string;
  readonly status: ReadinessCheckStatus;
  readonly title: string;
  readonly message: string;
  readonly details?: Readonly<Record<string, unknown>>;
}

export interface DeploymentReadinessReport {
  readonly overallStatus: "ready" | "degraded" | "failed";
  readonly provider: MailProviderId | null;
  readonly activeInboxCount: number;
  readonly checkedAt: number;
  readonly checks: readonly ReadinessCheck[];
}

export interface CheckDeploymentReadinessOptions {
  readonly fetchFn?: typeof fetch;
  readonly dohUrl?: string;
  readonly dnsTimeoutMs?: number;
  readonly nowMs?: number;
}

const MAX_DNS_CHECK_DOMAINS = 5;
const defaultFetch: typeof fetch = (input, init) => fetch(input, init);

function unquoteTxtRecord(raw: string): string {
  return raw.replace(/^"+|"+$/g, "").replace(/"\s*"/g, "");
}

/** Values of the DNS records, or none when the lookup fails. */
async function lookupDohRecords(
  name: string,
  recordType: "MX" | "TXT",
  fetchFn: typeof fetch,
  dohUrl: string,
  timeoutMs: number,
): Promise<string[]> {
  try {
    const res = await fetchFn(`${dohUrl}?name=${encodeURIComponent(name)}&type=${recordType}`, {
      method: "GET",
      headers: { Accept: "application/dns-json" },
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      return [];
    }
    const { Answer: answers } = await res.json<{ Answer?: { type?: number; data?: unknown }[] }>();
    const typeCode = recordType === "MX" ? 15 : 16;
    return (Array.isArray(answers) ? answers : []).flatMap(({ type = typeCode, data }) => {
      if (type !== typeCode || typeof data !== "string") {
        return [];
      }
      return recordType === "TXT" ? unquoteTxtRecord(data) : data.trim().toLowerCase();
    });
  } catch {
    return [];
  }
}

interface DnsExpectation {
  /** Part of the check id between `dns.` and the domain. */
  readonly id: string;
  readonly name: string;
  readonly type: "MX" | "TXT";
  readonly title: string;
  readonly matches: (value: string) => boolean;
  readonly presentMessage: string;
  readonly missingMessage: string;
  readonly missingStatus: ReadinessCheckStatus;
  readonly showsFound?: boolean;
}

const contains =
  (...parts: readonly string[]) =>
  (value: string): boolean =>
    parts.every((part) => value.toLowerCase().includes(part));

function dmarcExpectation(domain: string, example = ""): DnsExpectation {
  const name = `_dmarc.${domain}`;
  return {
    id: "dmarc",
    name,
    type: "TXT",
    title: `DMARC policy (${name})`,
    matches: contains("v=dmarc1"),
    presentMessage: `DMARC policy found on ${name}.`,
    missingMessage: `Advisory: publish a DMARC TXT record on ${name}${example}.`,
    missingStatus: "advisory",
  };
}

/** DNS records that each provider needs on a sending domain. */
const DNS_EXPECTATIONS: Partial<
  Record<MailProviderId, (domain: string) => readonly DnsExpectation[]>
> = {
  cloudflare: (domain) => [
    {
      id: "cloudflare.mx",
      name: domain,
      type: "MX",
      title: `Inbound MX (${domain})`,
      matches: contains(".mx.cloudflare.net"),
      presentMessage: `Apex MX for ${domain} points to Cloudflare Email Routing (*.mx.cloudflare.net).`,
      missingMessage: `Expected apex MX *.mx.cloudflare.net for ${domain}.`,
      missingStatus: "degraded",
      showsFound: true,
    },
    {
      id: "cloudflare.spf",
      name: `cf-bounce.${domain}`,
      type: "TXT",
      title: `Cloudflare Sending SPF (cf-bounce.${domain})`,
      matches: contains("v=spf1", "include:_spf.mx.cloudflare.net"),
      presentMessage: `cf-bounce.${domain} TXT includes _spf.mx.cloudflare.net.`,
      missingMessage: `Missing Cloudflare Email Sending SPF record on cf-bounce.${domain}.`,
      missingStatus: "degraded",
    },
    {
      id: "cloudflare.bounce_mx",
      name: `cf-bounce.${domain}`,
      type: "MX",
      title: `Cloudflare Sending Bounce MX (cf-bounce.${domain})`,
      matches: () => true,
      presentMessage: `cf-bounce.${domain} MX is configured.`,
      missingMessage: `Missing Cloudflare Email Sending MX record on cf-bounce.${domain}.`,
      missingStatus: "degraded",
    },
    {
      id: "cloudflare.dkim",
      name: `cf-bounce._domainkey.${domain}`,
      type: "TXT",
      title: `Cloudflare Sending DKIM (cf-bounce._domainkey.${domain})`,
      matches: contains("v=dkim1"),
      presentMessage: `cf-bounce._domainkey.${domain} DKIM TXT record is present.`,
      missingMessage: `Missing DKIM TXT record on cf-bounce._domainkey.${domain}.`,
      missingStatus: "degraded",
    },
    dmarcExpectation(domain, " (e.g. v=DMARC1; p=none;)"),
  ],
  "http-resend": (domain) => [
    {
      id: "resend.spf",
      name: `send.${domain}`,
      type: "TXT",
      title: `Resend SPF (send.${domain})`,
      matches: contains("v=spf1", "include:amazonses.com"),
      presentMessage: `send.${domain} TXT includes amazonses.com.`,
      missingMessage: `Missing Resend SPF record on send.${domain}.`,
      missingStatus: "degraded",
    },
    {
      id: "resend.dkim",
      name: `resend._domainkey.${domain}`,
      type: "TXT",
      title: `Resend DKIM (resend._domainkey.${domain})`,
      // Resend publishes the bare key ("p=...") without a version tag.
      matches: contains("p="),
      presentMessage: `resend._domainkey.${domain} DKIM TXT record is present.`,
      missingMessage: `Missing Resend DKIM record on resend._domainkey.${domain}.`,
      missingStatus: "degraded",
    },
    dmarcExpectation(domain),
  ],
};

function parseAllowedInboxDomains(env: Partial<Env>): string[] {
  const raw = env.ALLOWED_INBOX_DOMAINS?.trim() ?? "";
  if (raw.length > 0) {
    return raw
      .split(/[,\s]+/)
      .map((d) => d.trim().toLowerCase())
      .filter((d) => d.length > 0);
  }
  if (env.APP_URL) {
    try {
      const host = new URL(env.APP_URL).hostname.toLowerCase();
      if (host.length > 0 && host !== "localhost") {
        return [host];
      }
    } catch {
      // Ignore malformed APP_URL
    }
  }
  return [];
}

/**
 * Computes full deployment security, FLE, mail transport, and provider-aware DoH DNS readiness
 * diagnostics (Spec 05 §1.5). Never leaks secret bytes (reports active key ID only).
 */
export async function checkDeploymentReadiness(
  env: Partial<Env>,
  d1: D1Database,
  orgId: string,
  opts: CheckDeploymentReadinessOptions = {},
): Promise<DeploymentReadinessReport> {
  const nowMs = opts.nowMs ?? Date.now();
  const fetchFn = opts.fetchFn ?? defaultFetch;
  const dohUrl = opts.dohUrl ?? DEFAULT_DOH_URL;
  const dnsTimeoutMs = opts.dnsTimeoutMs ?? DEFAULT_DOH_TIMEOUT_MS;
  const checks: ReadinessCheck[] = [];

  // 1. config.encryption_keys (active key ID only, zero secret material)
  try {
    const summary = assertMasterSecrets(env);
    checks.push({
      id: "config.encryption_keys",
      status: "ready",
      title: "Field-Level Encryption keyring",
      message: `Active FLE key "${summary.activeKeyId}" is valid (${summary.keyIds.length} key(s) configured).`,
      details: {
        activeKeyId: summary.activeKeyId,
        keyCount: summary.keyIds.length,
        rotationInProgress: summary.keyIds.length > 1,
      },
    });
  } catch {
    checks.push({
      id: "config.encryption_keys",
      status: "failed",
      title: "Field-Level Encryption keyring",
      message: "AUTH_SECRET or ENCRYPTION_KEYS is missing, weak, or malformed.",
    });
  }

  // 2. config.search_encryption_mode
  const searchMode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);
  const isPlaintextSearch = searchMode === "plaintext_fts";
  checks.push({
    id: "config.search_encryption_mode",
    status: isPlaintextSearch ? "degraded" : "ready",
    title: "Search encryption mode",
    message: isPlaintextSearch
      ? 'SEARCH_ENCRYPTION_MODE is set to "plaintext_fts": plaintext subject and body terms are indexed in FTS5.'
      : `Search indexing runs in encrypted "${searchMode}" mode (zero plaintext in FTS5).`,
    details: { mode: searchMode },
  });

  const [systemState, inboxes] = await Promise.all([
    d1
      .prepare("SELECT id FROM system_state WHERE id = 1")
      .first()
      .catch(() => null),
    d1
      .prepare(
        `SELECT email_address
         FROM inboxes
         WHERE organization_id = ? AND disabled_at IS NULL
         ORDER BY is_default DESC, created_at ASC
         LIMIT 100`,
      )
      .bind(orgId)
      .all<{ email_address: string }>(),
  ]);

  // 3. config.deployment_mode + signup lock + ALLOWED_INBOX_DOMAINS
  const deploymentMode = resolveDeploymentMode(env.DEPLOYMENT_MODE);
  const allowedDomains = parseAllowedInboxDomains(env);
  const bootstrapped = systemState !== null;
  const signupLocked =
    deploymentMode === "single_tenant" ? bootstrapped : deploymentMode === "invite_only";
  const modeSummary = `Mode "${deploymentMode}" (signup lock: ${signupLocked ? "locked" : "open"})`;
  checks.push({
    id: "config.deployment_mode",
    status: allowedDomains.length > 0 ? "ready" : "degraded",
    title: "Deployment mode & inbox domain allow-list",
    message:
      allowedDomains.length > 0
        ? `${modeSummary}; allowed inbox domains: ${allowedDomains.join(", ")}.`
        : `${modeSummary}, but ALLOWED_INBOX_DOMAINS is empty.`,
    details: {
      deploymentMode,
      bootstrapped,
      signupLocked,
      allowedInboxDomains: allowedDomains,
    },
  });

  // 4. Active outbound mail transport
  let transport: OutgoingMailTransport | null = null;
  let transportError = "No outbound mail provider is configured.";
  try {
    transport = resolveMailTransport(env, d1, { organizationId: orgId });
  } catch (err: unknown) {
    transportError = err instanceof Error ? err.message : "Active MAIL_PROVIDER is misconfigured.";
  }
  const provider = transport?.id ?? null;
  checks.push({
    id: "mail.transport",
    title: "Outbound mail transport",
    ...(transport
      ? {
          status: "ready",
          message: `Active mail transport is "${transport.id}".`,
          details: {
            provider: transport.id,
            supportsIdempotencyKey: transport.supportsIdempotencyKey,
            assignsMessageId: transport.assignsMessageId,
            maxRawAttachmentBytes: transport.maxRawAttachmentBytes,
          },
        }
      : {
          status: "failed",
          message: transportError,
          details: { configuredProvider: env.MAIL_PROVIDER ?? null },
        }),
  });

  // 5. SYSTEM_MAIL_FROM validation
  const systemMailFrom = env.SYSTEM_MAIL_FROM?.trim() ?? "";
  const systemMailDomain = extractDomainFromEmail(systemMailFrom);
  const isOnWorkersDev = systemMailDomain?.endsWith(".workers.dev") ?? false;
  const isSystemMailReady = systemMailDomain !== null && !isOnWorkersDev;
  const needsSystemMail = env.APP_ENV === "production" || provider === "cloudflare";
  checks.push({
    id: "mail.system_mail_from",
    status: isSystemMailReady ? "ready" : needsSystemMail ? "failed" : "degraded",
    title: "System mail sender (SYSTEM_MAIL_FROM)",
    message: isSystemMailReady
      ? `SYSTEM_MAIL_FROM uses verified-domain candidate "${systemMailDomain}".`
      : isOnWorkersDev
        ? `SYSTEM_MAIL_FROM domain "${systemMailDomain}" uses *.workers.dev, which cannot send verified email in production.`
        : "SYSTEM_MAIL_FROM is unset or invalid.",
    details: systemMailDomain ? { domain: systemMailDomain } : { configured: false },
  });

  // 6. Active inbox count
  const activeInboxCount = inboxes.results.length;
  checks.push({
    id: "mail.inboxes",
    status: activeInboxCount > 0 ? "ready" : "degraded",
    title: "Active support inboxes",
    message:
      activeInboxCount > 0
        ? `${activeInboxCount} active inbox(es) configured.`
        : "No active support inboxes are configured for this workspace.",
    details: { activeInboxCount },
  });

  // 7. Provider-aware DoH DNS checks
  const domainsToCheck = [
    ...new Set(
      [...inboxes.results.map((row) => extractDomainFromEmail(row.email_address)), systemMailDomain]
        .filter((domain) => domain !== null)
        .filter((domain) => !domain.endsWith(".workers.dev")),
    ),
  ].slice(0, MAX_DNS_CHECK_DOMAINS);

  for (const domain of domainsToCheck) {
    const expected = DNS_EXPECTATIONS[provider ?? "capture"]?.(domain) ?? [];
    checks.push(
      ...(await Promise.all(
        expected.map(async (record): Promise<ReadinessCheck> => {
          const found = await lookupDohRecords(
            record.name,
            record.type,
            fetchFn,
            dohUrl,
            dnsTimeoutMs,
          );
          const isPresent = found.some(record.matches);
          return {
            id: `dns.${record.id}.${domain}`,
            status: isPresent ? "ready" : record.missingStatus,
            title: record.title,
            message: isPresent ? record.presentMessage : record.missingMessage,
            details: {
              domain,
              record: record.name,
              type: record.type,
              ...(record.showsFound ? { found } : {}),
            },
          };
        }),
      )),
    );
  }

  if (provider === "cloudflare") {
    const eventsQueueName = env.EMAIL_EVENTS_QUEUE_NAME?.trim() || "rezolv-email-events";
    const subscriptionCommands = domainsToCheck.map(
      (domain) =>
        `wrangler queues subscription create ${eventsQueueName} --source email.sending --zone-id <CLOUDFLARE_ZONE_ID> --domain ${domain} --events message.delivered,message.bounced,message.failed,message.rejected,message.complained,message.deferred`,
    );
    checks.push({
      id: "mail.cloudflare_event_subscription",
      status: "advisory",
      title: "Cloudflare Email Sending event subscriptions",
      message:
        domainsToCheck.length > 0
          ? `Ensure a queue subscription exists for each sending domain (${domainsToCheck.join(", ")}) on "${eventsQueueName}".`
          : `Ensure a queue subscription is configured on "${eventsQueueName}" for each verified sending domain.`,
      details: {
        queueName: eventsQueueName,
        domains: domainsToCheck,
        commands: subscriptionCommands,
      },
    });
  } else if (provider === "http-postmark") {
    checks.push({
      id: "mail.postmark_webhook",
      status: env.POSTMARK_WEBHOOK_TOKEN?.trim() ? "ready" : "advisory",
      title: "Postmark delivery webhook verification",
      message: env.POSTMARK_WEBHOOK_TOKEN?.trim()
        ? "POSTMARK_WEBHOOK_TOKEN is configured for signed delivery callbacks."
        : "Advisory: configure POSTMARK_WEBHOOK_TOKEN to verify Postmark delivery webhooks.",
    });
  } else if (provider === "http-custom") {
    checks.push({
      id: "mail.custom_http_webhook",
      status: env.MAIL_HTTP_WEBHOOK_SECRET?.trim() ? "ready" : "advisory",
      title: "Custom HTTP mail webhook verification",
      message: env.MAIL_HTTP_WEBHOOK_SECRET?.trim()
        ? "MAIL_HTTP_WEBHOOK_SECRET is configured for X-Rezolv-Signature delivery callbacks."
        : "Advisory: configure MAIL_HTTP_WEBHOOK_SECRET to verify custom HTTP relay delivery callbacks.",
    });
  } else if (provider === "capture") {
    checks.push({
      id: "mail.capture_mode",
      status: "advisory",
      title: "Local capture mode",
      message: "Outgoing mail is captured into D1 mail_captures (external DNS checks skipped).",
    });
  }

  const hasStatus = (status: ReadinessCheckStatus) => checks.some((c) => c.status === status);
  return {
    overallStatus: hasStatus("failed") ? "failed" : hasStatus("degraded") ? "degraded" : "ready",
    provider,
    activeInboxCount,
    checkedAt: nowMs,
    checks,
  };
}
