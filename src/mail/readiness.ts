// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { assertMasterSecrets, resolveSearchEncryptionMode } from "../crypto";
import type { Env } from "../env";
import { DEFAULT_DOH_TIMEOUT_MS, DEFAULT_DOH_URL } from "../security";
import type { DeploymentMode, MailProviderId } from "../shared/types";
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

interface DohAnswer {
  readonly type?: number;
  readonly data?: string;
}

interface DohJsonResponse {
  readonly Status?: number;
  readonly Answer?: readonly DohAnswer[];
}

const MAX_DNS_CHECK_DOMAINS = 5;
const defaultFetch: typeof fetch = (input, init) => fetch(input, init);

function unquoteTxtRecord(raw: string): string {
  return raw.replace(/^"+|"+$/g, "").replace(/"\s*"/g, "");
}

async function lookupDohRecords(
  name: string,
  recordType: "MX" | "TXT",
  fetchFn: typeof fetch,
  dohUrl: string,
  timeoutMs: number,
): Promise<{ readonly ok: boolean; readonly values: string[]; readonly error?: string }> {
  try {
    const url = `${dohUrl}?name=${encodeURIComponent(name)}&type=${recordType}`;
    const res = await fetchFn(url, {
      method: "GET",
      headers: { Accept: "application/dns-json" },
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel().catch(() => {});
      return {
        ok: false,
        values: [],
        error: `DoH returned unexpected redirect HTTP ${res.status}`,
      };
    }
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      return { ok: false, values: [], error: `DoH returned HTTP ${res.status}` };
    }
    const body = (await res.json()) as DohJsonResponse;
    const answers = Array.isArray(body.Answer) ? body.Answer : [];
    const expectedTypeCode = recordType === "MX" ? 15 : 16;
    const values = answers
      .filter(
        (a) => (a.type === undefined || a.type === expectedTypeCode) && typeof a.data === "string",
      )
      .map((a) =>
        recordType === "TXT" ? unquoteTxtRecord(a.data!) : a.data!.trim().toLowerCase(),
      );
    return { ok: true, values };
  } catch {
    return { ok: false, values: [], error: "DoH lookup failed or timed out." };
  }
}

function resolveDeploymentMode(raw: string | undefined): DeploymentMode {
  if (raw === "invite_only" || raw === "multi_tenant" || raw === "single_tenant") {
    return raw;
  }
  return "single_tenant";
}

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
  if (searchMode === "plaintext_fts") {
    checks.push({
      id: "config.search_encryption_mode",
      status: "degraded",
      title: "Search encryption mode",
      message:
        'SEARCH_ENCRYPTION_MODE is set to "plaintext_fts": plaintext subject and body terms are indexed in FTS5.',
      details: { mode: searchMode },
    });
  } else {
    checks.push({
      id: "config.search_encryption_mode",
      status: "ready",
      title: "Search encryption mode",
      message: `Search indexing runs in encrypted "${searchMode}" mode (zero plaintext in FTS5).`,
      details: { mode: searchMode },
    });
  }

  // 3. config.deployment_mode + signup lock + ALLOWED_INBOX_DOMAINS
  const deploymentMode = resolveDeploymentMode(env.DEPLOYMENT_MODE);
  const allowedDomains = parseAllowedInboxDomains(env);
  let bootstrapped = false;
  try {
    const stateRow = await d1
      .prepare("SELECT id, bootstrapped_at FROM system_state WHERE id = 1 LIMIT 1")
      .first<{ id: number; bootstrapped_at: number }>();
    bootstrapped = stateRow !== null;
  } catch {
    bootstrapped = false;
  }

  const signupLocked =
    deploymentMode === "single_tenant" ? bootstrapped : deploymentMode === "invite_only";
  checks.push({
    id: "config.deployment_mode",
    status: allowedDomains.length > 0 ? "ready" : "degraded",
    title: "Deployment mode & inbox domain allow-list",
    message:
      allowedDomains.length > 0
        ? `Mode "${deploymentMode}" (signup lock: ${signupLocked ? "locked" : "open"}); allowed inbox domains: ${allowedDomains.join(", ")}.`
        : `Mode "${deploymentMode}" (signup lock: ${signupLocked ? "locked" : "open"}), but ALLOWED_INBOX_DOMAINS is empty.`,
    details: {
      deploymentMode,
      bootstrapped,
      signupLocked,
      allowedInboxDomains: allowedDomains,
    },
  });

  // 4. Active outbound mail transport
  let resolvedTransport: OutgoingMailTransport | null = null;
  let transportMisconfiguredMessage: string | null = null;
  try {
    resolvedTransport = resolveMailTransport(env, d1, { organizationId: orgId });
  } catch (err: unknown) {
    transportMisconfiguredMessage =
      err instanceof Error ? err.message : "Active MAIL_PROVIDER is misconfigured.";
  }

  const provider: MailProviderId | null = resolvedTransport?.id ?? null;

  if (transportMisconfiguredMessage !== null) {
    checks.push({
      id: "mail.transport",
      status: "failed",
      title: "Outbound mail transport",
      message: transportMisconfiguredMessage,
      details: { configuredProvider: env.MAIL_PROVIDER ?? null },
    });
  } else if (!resolvedTransport) {
    checks.push({
      id: "mail.transport",
      status: "failed",
      title: "Outbound mail transport",
      message: "No outbound mail provider is configured.",
      details: { provider: null },
    });
  } else {
    checks.push({
      id: "mail.transport",
      status: "ready",
      title: "Outbound mail transport",
      message: `Active mail transport is "${resolvedTransport.id}".`,
      details: {
        provider: resolvedTransport.id,
        supportsIdempotencyKey: resolvedTransport.supportsIdempotencyKey,
        assignsMessageId: resolvedTransport.assignsMessageId,
        maxRawAttachmentBytes: resolvedTransport.maxRawAttachmentBytes,
      },
    });
  }

  // 5. SYSTEM_MAIL_FROM validation
  const systemMailFrom = env.SYSTEM_MAIL_FROM?.trim() ?? "";
  const systemMailDomain = extractDomainFromEmail(systemMailFrom);
  const isProdOrCloudflare = env.APP_ENV === "production" || provider === "cloudflare";

  if (systemMailFrom.length === 0 || !systemMailDomain) {
    checks.push({
      id: "mail.system_mail_from",
      status: isProdOrCloudflare ? "failed" : "degraded",
      title: "System mail sender (SYSTEM_MAIL_FROM)",
      message: "SYSTEM_MAIL_FROM is unset or invalid.",
      details: { configured: false },
    });
  } else if (systemMailDomain.endsWith(".workers.dev")) {
    checks.push({
      id: "mail.system_mail_from",
      status: isProdOrCloudflare ? "failed" : "degraded",
      title: "System mail sender (SYSTEM_MAIL_FROM)",
      message: `SYSTEM_MAIL_FROM domain "${systemMailDomain}" uses *.workers.dev, which cannot send verified email in production.`,
      details: { domain: systemMailDomain },
    });
  } else {
    checks.push({
      id: "mail.system_mail_from",
      status: "ready",
      title: "System mail sender (SYSTEM_MAIL_FROM)",
      message: `SYSTEM_MAIL_FROM uses verified-domain candidate "${systemMailDomain}".`,
      details: { domain: systemMailDomain },
    });
  }

  // 6. Active inbox count
  const inboxRows = await d1
    .prepare(
      `SELECT id, email_address
       FROM inboxes
       WHERE organization_id = ? AND disabled_at IS NULL
       ORDER BY is_default DESC, created_at ASC
       LIMIT 100`,
    )
    .bind(orgId)
    .all<{ id: string; email_address: string }>();

  const activeInboxCount = inboxRows.results.length;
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
  const domainSet = new Set<string>();
  for (const row of inboxRows.results) {
    const dom = extractDomainFromEmail(row.email_address);
    if (dom && !dom.endsWith(".workers.dev")) {
      domainSet.add(dom);
    }
  }
  if (systemMailDomain && !systemMailDomain.endsWith(".workers.dev")) {
    domainSet.add(systemMailDomain);
  }
  const domainsToCheck = Array.from(domainSet).slice(0, MAX_DNS_CHECK_DOMAINS);

  if (provider === "cloudflare") {
    const eventsQueueName = env.EMAIL_EVENTS_QUEUE_NAME?.trim() || "rezolv-email-events";

    for (const domain of domainsToCheck) {
      const [apexMx, bounceSpf, bounceMx, bounceDkim, dmarc] = await Promise.all([
        lookupDohRecords(domain, "MX", fetchFn, dohUrl, dnsTimeoutMs),
        lookupDohRecords(`cf-bounce.${domain}`, "TXT", fetchFn, dohUrl, dnsTimeoutMs),
        lookupDohRecords(`cf-bounce.${domain}`, "MX", fetchFn, dohUrl, dnsTimeoutMs),
        lookupDohRecords(`cf-bounce._domainkey.${domain}`, "TXT", fetchFn, dohUrl, dnsTimeoutMs),
        lookupDohRecords(`_dmarc.${domain}`, "TXT", fetchFn, dohUrl, dnsTimeoutMs),
      ]);

      const hasCloudflareMx =
        apexMx.ok && apexMx.values.some((v) => v.includes(".mx.cloudflare.net"));
      checks.push({
        id: `dns.cloudflare.mx.${domain}`,
        status: hasCloudflareMx ? "ready" : "degraded",
        title: `Inbound MX (${domain})`,
        message: hasCloudflareMx
          ? `Apex MX for ${domain} points to Cloudflare Email Routing (*.mx.cloudflare.net).`
          : `Expected apex MX *.mx.cloudflare.net for ${domain}.`,
        details: { domain, record: domain, type: "MX", found: apexMx.values },
      });

      const hasBounceSpf =
        bounceSpf.ok &&
        bounceSpf.values.some(
          (v) =>
            v.toLowerCase().includes("v=spf1") &&
            v.toLowerCase().includes("include:_spf.mx.cloudflare.net"),
        );
      checks.push({
        id: `dns.cloudflare.spf.${domain}`,
        status: hasBounceSpf ? "ready" : "degraded",
        title: `Cloudflare Sending SPF (cf-bounce.${domain})`,
        message: hasBounceSpf
          ? `cf-bounce.${domain} TXT includes _spf.mx.cloudflare.net.`
          : `Missing Cloudflare Email Sending SPF record on cf-bounce.${domain}.`,
        details: { domain, record: `cf-bounce.${domain}`, type: "TXT" },
      });

      const hasBounceMx = bounceMx.ok && bounceMx.values.length > 0;
      checks.push({
        id: `dns.cloudflare.bounce_mx.${domain}`,
        status: hasBounceMx ? "ready" : "degraded",
        title: `Cloudflare Sending Bounce MX (cf-bounce.${domain})`,
        message: hasBounceMx
          ? `cf-bounce.${domain} MX is configured.`
          : `Missing Cloudflare Email Sending MX record on cf-bounce.${domain}.`,
        details: { domain, record: `cf-bounce.${domain}`, type: "MX" },
      });

      const hasBounceDkim =
        bounceDkim.ok && bounceDkim.values.some((v) => v.toLowerCase().includes("v=dkim1"));
      checks.push({
        id: `dns.cloudflare.dkim.${domain}`,
        status: hasBounceDkim ? "ready" : "degraded",
        title: `Cloudflare Sending DKIM (cf-bounce._domainkey.${domain})`,
        message: hasBounceDkim
          ? `cf-bounce._domainkey.${domain} DKIM TXT record is present.`
          : `Missing DKIM TXT record on cf-bounce._domainkey.${domain}.`,
        details: { domain, record: `cf-bounce._domainkey.${domain}`, type: "TXT" },
      });

      const hasDmarc = dmarc.ok && dmarc.values.some((v) => v.toLowerCase().includes("v=dmarc1"));
      checks.push({
        id: `dns.dmarc.${domain}`,
        status: hasDmarc ? "ready" : "advisory",
        title: `DMARC policy (_dmarc.${domain})`,
        message: hasDmarc
          ? `DMARC policy found on _dmarc.${domain}.`
          : `Advisory: publish a DMARC TXT record on _dmarc.${domain} (e.g. v=DMARC1; p=none;).`,
        details: { domain, record: `_dmarc.${domain}`, type: "TXT" },
      });
    }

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
  } else if (provider === "http-resend") {
    for (const domain of domainsToCheck) {
      const [sendSpf, resendDkim, dmarc] = await Promise.all([
        lookupDohRecords(`send.${domain}`, "TXT", fetchFn, dohUrl, dnsTimeoutMs),
        lookupDohRecords(`resend._domainkey.${domain}`, "TXT", fetchFn, dohUrl, dnsTimeoutMs),
        lookupDohRecords(`_dmarc.${domain}`, "TXT", fetchFn, dohUrl, dnsTimeoutMs),
      ]);

      const hasResendSpf =
        sendSpf.ok &&
        sendSpf.values.some(
          (v) =>
            v.toLowerCase().includes("v=spf1") && v.toLowerCase().includes("include:amazonses.com"),
        );
      checks.push({
        id: `dns.resend.spf.${domain}`,
        status: hasResendSpf ? "ready" : "degraded",
        title: `Resend SPF (send.${domain})`,
        message: hasResendSpf
          ? `send.${domain} TXT includes amazonses.com.`
          : `Missing Resend SPF record on send.${domain}.`,
        details: { domain, record: `send.${domain}`, type: "TXT" },
      });

      const hasResendDkim =
        resendDkim.ok &&
        resendDkim.values.some(
          (v) => v.toLowerCase().includes("v=dkim1") || v.toLowerCase().includes("p="),
        );
      checks.push({
        id: `dns.resend.dkim.${domain}`,
        status: hasResendDkim ? "ready" : "degraded",
        title: `Resend DKIM (resend._domainkey.${domain})`,
        message: hasResendDkim
          ? `resend._domainkey.${domain} DKIM TXT record is present.`
          : `Missing Resend DKIM record on resend._domainkey.${domain}.`,
        details: { domain, record: `resend._domainkey.${domain}`, type: "TXT" },
      });

      const hasDmarc = dmarc.ok && dmarc.values.some((v) => v.toLowerCase().includes("v=dmarc1"));
      checks.push({
        id: `dns.dmarc.${domain}`,
        status: hasDmarc ? "ready" : "advisory",
        title: `DMARC policy (_dmarc.${domain})`,
        message: hasDmarc
          ? `DMARC policy found on _dmarc.${domain}.`
          : `Advisory: publish a DMARC TXT record on _dmarc.${domain}.`,
        details: { domain, record: `_dmarc.${domain}`, type: "TXT" },
      });
    }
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

  let overallStatus: "ready" | "degraded" | "failed" = "ready";
  for (const check of checks) {
    if (check.status === "failed") {
      overallStatus = "failed";
      break;
    }
    if (check.status === "degraded") {
      overallStatus = "degraded";
    }
  }

  return {
    overallStatus,
    provider,
    activeInboxCount,
    checkedAt: nowMs,
    checks,
  };
}
