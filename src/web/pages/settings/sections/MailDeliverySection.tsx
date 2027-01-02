// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import type { ReactElement, ReactNode } from "react";
import { Link } from "react-router";
import { Badge, Button, CopySnippet } from "../../../components/ui";
import { useReadiness } from "../../../hooks/useWorkspaceData";
import { useWorkspace } from "../../../hooks/useWorkspace";
import { formatBytes, type LabelMeta } from "../../../lib";
import type {
  DeploymentReadinessReport,
  ReadinessCheck,
  ReadinessCheckStatus,
} from "../../../types/api";
import { FactList, SettingsQuerySection } from "./sectionMeta";

const CHECK_TONE: Readonly<Record<ReadinessCheckStatus, LabelMeta>> = {
  ready: { label: "Ready", tone: "green" },
  degraded: { label: "Attention", tone: "amber" },
  failed: { label: "Failed", tone: "red" },
  advisory: { label: "Advisory", tone: "neutral" },
};

function CheckBadge({ check }: { readonly check: ReadinessCheck }): ReactElement {
  const { tone, label } = CHECK_TONE[check.status];
  return <Badge tone={tone}>{label}</Badge>;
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
    <div className="stack" style={{ gap: "8px" }}>
      {checks.map((check) => (
        <div key={check.id} className="card card--surface" style={{ padding: "12px" }}>
          <div className="card-header" style={{ marginBottom: "4px" }}>
            <span className="strong" style={{ fontSize: "var(--text-ui)" }}>
              {check.title}
            </span>
            <CheckBadge check={check} />
          </div>
          <p className="body-copy">{check.message}</p>
        </div>
      ))}
    </div>
  );
}

function ProviderCard({
  title,
  badge = <Badge tone="green">Active Provider</Badge>,
  children,
}: {
  readonly title: string;
  readonly badge?: ReactElement;
  readonly children: ReactNode;
}): ReactElement {
  return (
    <div className="card">
      <div className="card-header">
        <h3 className="card-title">{title}</h3>
        {badge}
      </div>
      {children}
    </div>
  );
}

function CloudflareDetails({
  report,
  dnsChecks,
  cap,
}: {
  readonly report: DeploymentReadinessReport;
  readonly dnsChecks: readonly ReadinessCheck[];
  readonly cap: string;
}): ReactElement {
  const systemMailCheck = report.checks.find((c) => c.id === "mail.system_mail_from");
  const details = report.checks.find((c) => c.id === "mail.cloudflare_event_subscription")?.details;
  const queueName =
    typeof details?.queueName === "string" ? details.queueName : "rezolv-email-events";
  const commands: readonly string[] =
    Array.isArray(details?.commands) && details.commands.length > 0
      ? details.commands.filter((cmd): cmd is string => typeof cmd === "string")
      : [
          `wrangler queues subscription create ${queueName} --source email.sending --zone-id <CLOUDFLARE_ZONE_ID> --domain rezolv.help --events message.delivered,message.bounced,message.failed,message.rejected,message.complained,message.deferred`,
        ];

  return (
    <>
      <ProviderCard title="Cloudflare Email Sending (send_email)">
        <FactList
          items={[
            ["Transport binding", <span className="font-mono">EMAIL (send_email)</span>],
            [
              "System sender",
              <>
                <span className="font-mono">no-reply@rezolv.help</span>{" "}
                {systemMailCheck ? <CheckBadge check={systemMailCheck} /> : null}
              </>,
            ],
            ["Delivery events queue", <span className="font-mono">{queueName}</span>],
            ["Raw attachment cap", `${cap} (zero base64 overhead)`],
          ]}
        />
      </ProviderCard>

      <div className="card">
        <h3 className="card-title" style={{ marginBottom: "10px" }}>
          Cloudflare Email Routing &amp; Sending DNS (cf-bounce)
        </h3>
        <p className="field-hint" style={{ marginBottom: "12px" }}>
          Verifies apex Cloudflare MX alongside <code>cf-bounce.&lt;domain&gt;</code> SPF/MX and{" "}
          <code>cf-bounce._domainkey.&lt;domain&gt;</code> DKIM records.
        </p>
        <DnsCheckList checks={dnsChecks} />
      </div>

      <div className="card">
        <h3 className="card-title" style={{ marginBottom: "8px" }}>
          Event Queue Subscription ({queueName})
        </h3>
        <p className="body-copy" style={{ marginBottom: "12px" }}>
          Run once per verified sending domain so delivery, bounce, and complaint telemetry lands on{" "}
          <code>{queueName}</code>.
        </p>
        <div className="stack" style={{ gap: "10px" }}>
          {commands.map((command, idx) => (
            <CopySnippet
              key={command}
              heading={
                commands.length > 1
                  ? `Queue subscription command #${idx + 1}`
                  : "Wrangler queue subscription command"
              }
              text={command}
              successToast="Command copied."
              errorToast="Could not copy command."
            />
          ))}
        </div>
      </div>
    </>
  );
}

function ProviderDetails({ report }: { readonly report: DeploymentReadinessReport }): ReactElement {
  const { provider, checks } = report;
  const transportCheck = checks.find((c) => c.id === "mail.transport");
  const reportedCap = transportCheck?.details?.maxRawAttachmentBytes;
  const cap = formatBytes(
    typeof reportedCap === "number"
      ? reportedCap
      : (provider === "cloudflare" ? 20 : 10) * 1024 * 1024,
  );
  const dnsChecks = checks.filter((c) => c.id.startsWith("dns."));
  const checksFor = (webhookCheckId: string): readonly ReadinessCheck[] =>
    checks.filter((c) => c.id === webhookCheckId || c.id === "mail.system_mail_from");

  switch (provider) {
    case null:
      return (
        <div className="banner banner--red" role="alert">
          <span>
            {transportCheck?.message ??
              "No outbound mail provider is configured. Configure Cloudflare Email Sending (`send_email`) or a pluggable HTTP mail provider."}
          </span>
        </div>
      );
    case "cloudflare":
      return <CloudflareDetails report={report} dnsChecks={dnsChecks} cap={cap} />;
    case "http-resend":
      return (
        <>
          <ProviderCard title="Resend HTTP Transport (http-resend)">
            <FactList
              items={[
                ["Webhook endpoint", <span className="font-mono">/api/webhooks/resend</span>],
                ["Idempotency keys", "Supported (deterministic per job generation)"],
                ["Attachment cap", `${cap} (JSON Base64 cap)`],
              ]}
            />
          </ProviderCard>
          <div className="card">
            <h3 className="card-title" style={{ marginBottom: "10px" }}>
              Resend DNS Verification (send.&lt;domain&gt; &amp; DKIM)
            </h3>
            <DnsCheckList checks={dnsChecks} />
          </div>
        </>
      );
    case "http-postmark":
      return (
        <ProviderCard title="Postmark HTTP Transport (http-postmark)">
          <p className="body-copy" style={{ marginBottom: "10px" }}>
            Outbound email dispatches via the Postmark REST API ({cap} Base64 attachment cap).
            Delivery webhooks arrive at <code>/api/webhooks/postmark</code>.
          </p>
          <DnsCheckList checks={checksFor("mail.postmark_webhook")} />
        </ProviderCard>
      );
    case "http-custom":
      return (
        <ProviderCard title="Custom HTTP Mail Bridge (http-custom)">
          <p className="body-copy" style={{ marginBottom: "10px" }}>
            Outbound email dispatches to your configured SSRF-checked HTTP relay ({cap} Base64
            attachment cap). Signed delivery callbacks use <code>X-Rezolv-Signature</code> on{" "}
            <code>/api/webhooks/custom</code>.
          </p>
          <DnsCheckList checks={checksFor("mail.custom_http_webhook")} />
        </ProviderCard>
      );
    case "capture":
      return (
        <ProviderCard
          title="Local Capture Mode (capture)"
          badge={<Badge tone="blue">Development Mode</Badge>}
        >
          <p className="body-copy" style={{ marginBottom: "12px" }}>
            Outgoing messages are stored locally in D1 <code>mail_captures</code> without sending
            external email. External DNS checks are skipped in capture mode.
          </p>
          <Button asChild variant="secondary" size="sm">
            <Link to="/settings/dev-mail">Inspect captured emails</Link>
          </Button>
        </ProviderCard>
      );
  }
}

export function MailDeliverySection(): ReactElement {
  const { orgId } = useWorkspace();
  const query = useReadiness(orgId);

  return (
    <SettingsQuerySection
      id="mail-delivery"
      description="Provider-aware outbound transport diagnostics, DNS authentication checks, and event telemetry."
      query={query}
      errorTitle="Could not load mail delivery diagnostics"
      refreshLabel="Re-check DNS &amp; transport"
    >
      {(report) => <ProviderDetails report={report} />}
    </SettingsQuerySection>
  );
}
