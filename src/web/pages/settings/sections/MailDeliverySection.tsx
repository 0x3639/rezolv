// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { Check, Copy, RefreshCw } from "lucide-react";
import { useState, type ReactElement } from "react";
import { Link } from "react-router";
import { Badge, Button, ErrorState, SkeletonLines, type BadgeTone } from "../../../components/ui";
import { api, formatBytes, queryKeys } from "../../../lib";
import { useAuth } from "../../../providers/AuthProvider";
import { useToast } from "../../../providers/ToastProvider";
import type {
  DeploymentReadinessReport,
  ReadinessCheck,
  ReadinessCheckStatus,
} from "../../../types/api";
import { copyText, SettingsSectionShell } from "./sectionMeta";

const CHECK_TONE: Readonly<Record<ReadinessCheckStatus, { label: string; tone: BadgeTone }>> = {
  ready: { label: "Ready", tone: "green" },
  degraded: { label: "Attention", tone: "amber" },
  failed: { label: "Failed", tone: "red" },
  advisory: { label: "Advisory", tone: "neutral" },
};

function CopyCommandRow({
  command,
  label,
}: {
  readonly command: string;
  readonly label: string;
}): ReactElement {
  const toast = useToast();
  const [copied, setCopied] = useState(false);

  const handleCopy = async (): Promise<void> => {
    const ok = await copyText(command);
    if (ok) {
      setCopied(true);
      toast.success("Command copied.");
    } else {
      toast.error("Could not copy command.");
    }
  };

  return (
    <div className="field">
      <span className="field-label">{label}</span>
      <div className="code-snippet-row">
        <pre className="code-snippet">
          <code>{command}</code>
        </pre>
        <Button
          variant="ghost"
          size="sm"
          onClick={() => {
            void handleCopy();
          }}
        >
          {copied ? (
            <>
              <Check size={14} aria-hidden="true" />
              Copied
            </>
          ) : (
            <>
              <Copy size={14} aria-hidden="true" />
              Copy
            </>
          )}
        </Button>
      </div>
    </div>
  );
}

function DnsCheckList({ checks }: { readonly checks: readonly ReadinessCheck[] }): ReactElement {
  if (checks.length === 0) {
    return (
      <p className="field-hint">
        Add a support inbox with a verified domain to inspect live DNS verification records.
      </p>
    );
  }
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
      {checks.map((check) => {
        const meta = CHECK_TONE[check.status];
        return (
          <div key={check.id} className="card card--surface" style={{ padding: "12px" }}>
            <div className="card-header" style={{ marginBottom: "4px" }}>
              <span style={{ fontWeight: "var(--weight-bold)", fontSize: "var(--text-ui)" }}>
                {check.title}
              </span>
              <Badge tone={meta.tone}>{meta.label}</Badge>
            </div>
            <p style={{ fontSize: "var(--text-ui)", color: "var(--fg-secondary)" }}>
              {check.message}
            </p>
          </div>
        );
      })}
    </div>
  );
}

export function MailDeliverySection(): ReactElement {
  const { session } = useAuth();
  const orgId = session?.organization.id ?? "current";

  const query = useQuery({
    queryKey: queryKeys.readiness(orgId),
    queryFn: ({ signal }) =>
      api<DeploymentReadinessReport>("/api/operations/readiness", { signal }),
  });

  const refreshButton = (
    <div style={{ marginTop: "8px" }}>
      <Button
        variant="ghost"
        size="sm"
        loading={query.isFetching && !query.isPending}
        onClick={() => {
          void query.refetch();
        }}
      >
        <RefreshCw size={14} aria-hidden="true" />
        Re-check DNS &amp; transport
      </Button>
    </div>
  );

  if (query.isPending) {
    return (
      <SettingsSectionShell
        id="mail-delivery"
        title="Mail Delivery"
        description="Provider-aware outbound transport diagnostics, DNS authentication checks, and event telemetry."
      >
        <SkeletonLines lines={5} />
      </SettingsSectionShell>
    );
  }

  if (query.isError) {
    return (
      <SettingsSectionShell
        id="mail-delivery"
        title="Mail Delivery"
        description="Provider-aware outbound transport diagnostics, DNS authentication checks, and event telemetry."
      >
        <ErrorState
          title="Could not load mail delivery diagnostics"
          error={query.error}
          onRetry={() => {
            void query.refetch();
          }}
        />
      </SettingsSectionShell>
    );
  }

  const report = query.data;
  const provider = report.provider;
  const transportCheck = report.checks.find((c) => c.id === "mail.transport");
  const systemMailCheck = report.checks.find((c) => c.id === "mail.system_mail_from");
  const cfSubCheck = report.checks.find((c) => c.id === "mail.cloudflare_event_subscription");
  const maxRawBytes =
    typeof transportCheck?.details?.maxRawAttachmentBytes === "number"
      ? transportCheck.details.maxRawAttachmentBytes
      : provider === "cloudflare"
        ? 20 * 1024 * 1024
        : 10 * 1024 * 1024;

  const dnsChecks = report.checks.filter((c) => c.id.startsWith("dns."));
  const cfQueueName =
    typeof cfSubCheck?.details?.queueName === "string"
      ? cfSubCheck.details.queueName
      : "rezolv-email-events";
  const cfCommands: readonly string[] =
    Array.isArray(cfSubCheck?.details?.commands) && cfSubCheck.details.commands.length > 0
      ? cfSubCheck.details.commands.filter((cmd): cmd is string => typeof cmd === "string")
      : [
          `wrangler queues subscription create ${cfQueueName} --source email.sending --zone-id <CLOUDFLARE_ZONE_ID> --domain rezolv.help --events message.delivered,message.bounced,message.failed,message.rejected,message.complained,message.deferred`,
        ];

  return (
    <SettingsSectionShell
      id="mail-delivery"
      title="Mail Delivery"
      description="Provider-aware outbound transport diagnostics, DNS authentication checks, and event telemetry."
      introExtra={refreshButton}
    >
      {provider === null ? (
        <div className="banner banner--red" role="alert">
          <span>
            {transportCheck?.message ??
              "No outbound mail provider is configured. Configure Cloudflare Email Sending (`send_email`) or a pluggable HTTP mail provider."}
          </span>
        </div>
      ) : null}

      {provider === "cloudflare" ? (
        <>
          <div className="card">
            <div className="card-header">
              <h3 className="card-title">Cloudflare Email Sending (send_email)</h3>
              <Badge tone="green">Active Provider</Badge>
            </div>
            <dl
              style={{
                display: "grid",
                gridTemplateColumns: "minmax(160px, auto) minmax(0, 1fr)",
                gap: "8px 16px",
                margin: 0,
                fontSize: "var(--text-ui)",
              }}
            >
              <dt style={{ color: "var(--fg-secondary)", fontWeight: "var(--weight-bold)" }}>
                Transport binding
              </dt>
              <dd style={{ margin: 0, fontFamily: "var(--font-mono)" }}>EMAIL (send_email)</dd>

              <dt style={{ color: "var(--fg-secondary)", fontWeight: "var(--weight-bold)" }}>
                System sender
              </dt>
              <dd style={{ margin: 0 }}>
                <span style={{ fontFamily: "var(--font-mono)" }}>no-reply@rezolv.help</span>{" "}
                {systemMailCheck ? (
                  <Badge tone={CHECK_TONE[systemMailCheck.status].tone}>
                    {CHECK_TONE[systemMailCheck.status].label}
                  </Badge>
                ) : null}
              </dd>

              <dt style={{ color: "var(--fg-secondary)", fontWeight: "var(--weight-bold)" }}>
                Delivery events queue
              </dt>
              <dd style={{ margin: 0, fontFamily: "var(--font-mono)" }}>{cfQueueName}</dd>

              <dt style={{ color: "var(--fg-secondary)", fontWeight: "var(--weight-bold)" }}>
                Raw attachment cap
              </dt>
              <dd style={{ margin: 0 }}>{formatBytes(maxRawBytes)} (zero base64 overhead)</dd>
            </dl>
          </div>

          <div className="card">
            <h3 className="card-title" style={{ marginBottom: "10px" }}>
              Cloudflare Email Routing &amp; Sending DNS (cf-bounce)
            </h3>
            <p className="field-hint" style={{ marginBottom: "12px" }}>
              Verifies apex Cloudflare MX alongside{" "}
              <code style={{ fontFamily: "var(--font-mono)" }}>cf-bounce.&lt;domain&gt;</code>{" "}
              SPF/MX and{" "}
              <code style={{ fontFamily: "var(--font-mono)" }}>
                cf-bounce._domainkey.&lt;domain&gt;
              </code>{" "}
              DKIM records.
            </p>
            <DnsCheckList checks={dnsChecks} />
          </div>

          <div className="card">
            <h3 className="card-title" style={{ marginBottom: "8px" }}>
              Event Queue Subscription ({cfQueueName})
            </h3>
            <p
              style={{
                fontSize: "var(--text-ui)",
                color: "var(--fg-secondary)",
                marginBottom: "12px",
              }}
            >
              Run once per verified sending domain so delivery, bounce, and complaint telemetry
              lands on <code style={{ fontFamily: "var(--font-mono)" }}>{cfQueueName}</code>.
            </p>
            <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
              {cfCommands.map((cmd, idx) => (
                <CopyCommandRow
                  key={cmd}
                  label={
                    cfCommands.length > 1
                      ? `Queue subscription command #${idx + 1}`
                      : "Wrangler queue subscription command"
                  }
                  command={cmd}
                />
              ))}
            </div>
          </div>
        </>
      ) : null}

      {provider === "http-resend" ? (
        <>
          <div className="card">
            <div className="card-header">
              <h3 className="card-title">Resend HTTP Transport (http-resend)</h3>
              <Badge tone="green">Active Provider</Badge>
            </div>
            <dl
              style={{
                display: "grid",
                gridTemplateColumns: "minmax(160px, auto) minmax(0, 1fr)",
                gap: "8px 16px",
                margin: 0,
                fontSize: "var(--text-ui)",
              }}
            >
              <dt style={{ color: "var(--fg-secondary)", fontWeight: "var(--weight-bold)" }}>
                Webhook endpoint
              </dt>
              <dd style={{ margin: 0, fontFamily: "var(--font-mono)" }}>/api/webhooks/resend</dd>
              <dt style={{ color: "var(--fg-secondary)", fontWeight: "var(--weight-bold)" }}>
                Idempotency keys
              </dt>
              <dd style={{ margin: 0 }}>Supported (deterministic per job generation)</dd>
              <dt style={{ color: "var(--fg-secondary)", fontWeight: "var(--weight-bold)" }}>
                Attachment cap
              </dt>
              <dd style={{ margin: 0 }}>{formatBytes(maxRawBytes)} (JSON Base64 cap)</dd>
            </dl>
          </div>
          <div className="card">
            <h3 className="card-title" style={{ marginBottom: "10px" }}>
              Resend DNS Verification (send.&lt;domain&gt; &amp; DKIM)
            </h3>
            <DnsCheckList checks={dnsChecks} />
          </div>
        </>
      ) : null}

      {provider === "http-postmark" ? (
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Postmark HTTP Transport (http-postmark)</h3>
            <Badge tone="green">Active Provider</Badge>
          </div>
          <p
            style={{
              fontSize: "var(--text-ui)",
              color: "var(--fg-secondary)",
              marginBottom: "10px",
            }}
          >
            Outbound email dispatches via the Postmark REST API ({formatBytes(maxRawBytes)} Base64
            attachment cap). Delivery webhooks arrive at{" "}
            <code style={{ fontFamily: "var(--font-mono)" }}>/api/webhooks/postmark</code>.
          </p>
          <DnsCheckList
            checks={report.checks.filter(
              (c) => c.id === "mail.postmark_webhook" || c.id === "mail.system_mail_from",
            )}
          />
        </div>
      ) : null}

      {provider === "http-custom" ? (
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Custom HTTP Mail Bridge (http-custom)</h3>
            <Badge tone="green">Active Provider</Badge>
          </div>
          <p
            style={{
              fontSize: "var(--text-ui)",
              color: "var(--fg-secondary)",
              marginBottom: "10px",
            }}
          >
            Outbound email dispatches to your configured SSRF-checked HTTP relay (
            {formatBytes(maxRawBytes)} Base64 attachment cap). Signed delivery callbacks use{" "}
            <code style={{ fontFamily: "var(--font-mono)" }}>X-Rezolv-Signature</code> on{" "}
            <code style={{ fontFamily: "var(--font-mono)" }}>/api/webhooks/custom</code>.
          </p>
          <DnsCheckList
            checks={report.checks.filter(
              (c) => c.id === "mail.custom_http_webhook" || c.id === "mail.system_mail_from",
            )}
          />
        </div>
      ) : null}

      {provider === "capture" ? (
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Local Capture Mode (capture)</h3>
            <Badge tone="blue">Development Mode</Badge>
          </div>
          <p
            style={{
              fontSize: "var(--text-ui)",
              color: "var(--fg-secondary)",
              marginBottom: "12px",
            }}
          >
            Outgoing messages are stored locally in D1{" "}
            <code style={{ fontFamily: "var(--font-mono)" }}>mail_captures</code> without sending
            external email. External DNS checks are skipped in capture mode.
          </p>
          <Button asChild variant="secondary" size="sm">
            <Link to="/settings/dev-mail">Inspect captured emails</Link>
          </Button>
        </div>
      ) : null}
    </SettingsSectionShell>
  );
}
