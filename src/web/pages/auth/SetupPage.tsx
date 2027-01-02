// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import type { ReactElement, ReactNode } from "react";
import { Link } from "react-router";
import { Badge, Banner, Button, QueryError, SkeletonLines } from "../../components/ui";
import { useReadiness } from "../../hooks/useWorkspaceData";
import { formatDateTime, type LabelMeta } from "../../lib";
import { useAuth } from "../../providers/AuthProvider";
import type {
  DeploymentReadinessReport,
  ReadinessCheck,
  ReadinessCheckStatus,
} from "../../types/api";
import { RefreshButton } from "../../components/ui/QueryView";

const STATUS_BADGE: Readonly<Record<ReadinessCheckStatus, LabelMeta>> = {
  ready: { tone: "green", label: "Ready" },
  degraded: { tone: "amber", label: "Degraded" },
  failed: { tone: "red", label: "Blocking" },
  advisory: { tone: "neutral", label: "Advisory" },
};

const OVERALL_BADGE: Readonly<Record<DeploymentReadinessReport["overallStatus"], LabelMeta>> = {
  ready: { tone: "green", label: "Ready" },
  degraded: { tone: "amber", label: "Degraded" },
  failed: { tone: "red", label: "Action Required" },
};

function CheckItem({ check }: { readonly check: ReadinessCheck }): ReactElement {
  const badge = STATUS_BADGE[check.status];
  const details = Object.entries(check.details ?? {});
  return (
    <li className="card stack" style={{ gap: "6px" }}>
      <div className="row row--between">
        <strong style={{ fontSize: "var(--text-row-title)" }}>{check.title}</strong>
        <Badge tone={badge.tone}>{badge.label}</Badge>
      </div>
      <p className="body-copy" style={{ margin: 0 }}>
        {check.message}
      </p>
      {details.length > 0 ? (
        <div
          className="row"
          style={{
            gap: "6px",
            marginTop: "2px",
            fontSize: "var(--text-mono)",
            color: "var(--fg-muted)",
          }}
        >
          {details.map(([key, value]) => (
            <code
              key={key}
              style={{
                padding: "2px 6px",
                borderRadius: "var(--radius-sm)",
                backgroundColor: "var(--bg-surface-sunken)",
                border: "1px solid var(--border-subtle)",
              }}
            >
              {key}: {typeof value === "string" ? value : JSON.stringify(value)}
            </code>
          ))}
        </div>
      ) : null}
    </li>
  );
}

function CheckGroup({
  id,
  title,
  checks,
  empty = null,
}: {
  readonly id: string;
  readonly title: string;
  readonly checks: readonly ReadinessCheck[];
  readonly empty?: ReactNode;
}): ReactElement {
  const headingId = `setup-${id}-heading`;
  return (
    <section aria-labelledby={headingId} className="stack">
      <h2 id={headingId} className="card-title">
        {title} ({checks.length})
      </h2>
      {checks.length === 0 ? (
        empty
      ) : (
        <ul className="stack" style={{ listStyle: "none", margin: 0, padding: 0, gap: "10px" }}>
          {checks.map((check) => (
            <CheckItem key={check.id} check={check} />
          ))}
        </ul>
      )}
    </section>
  );
}

const INBOX_LINK = <Link to="/inbox">Go to Inbox</Link>;

function ReadinessDetails({
  report,
}: {
  readonly report: DeploymentReadinessReport;
}): ReactElement {
  const withStatus = (...statuses: ReadinessCheckStatus[]): readonly ReadinessCheck[] =>
    report.checks.filter((check) => statuses.includes(check.status));
  const passing = withStatus("ready");

  return (
    <>
      <div className="kpi-grid kpi-grid--three">
        <div className="kpi-card">
          <span className="kpi-label">Mail Provider</span>
          <span className="kpi-value" style={{ fontSize: "1.125rem" }}>
            {report.provider ?? "Unconfigured"}
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Active Inboxes</span>
          <span className="kpi-value">{report.activeInboxCount}</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Last Checked</span>
          <span className="kpi-value" style={{ fontSize: "1rem" }}>
            {formatDateTime(report.checkedAt)}
          </span>
        </div>
      </div>

      <CheckGroup
        id="blocking"
        title="Blocking checks"
        checks={withStatus("failed", "degraded")}
        empty={
          <Banner tone="green" role="status">
            All blocking deployment checks passed.
          </Banner>
        }
      />
      <CheckGroup
        id="advisory"
        title="Advisory checks"
        checks={withStatus("advisory")}
        empty={<Banner tone="neutral">No advisory notices for this deployment.</Banner>}
      />
      {passing.length > 0 ? (
        <CheckGroup id="passing" title="Passing checks" checks={passing} />
      ) : null}

      <div className="form-actions">
        <Button asChild variant="ghost">
          <Link to="/settings">Open Settings</Link>
        </Button>
        <Button asChild variant="primary">
          {INBOX_LINK}
        </Button>
      </div>
    </>
  );
}

export function SetupPage(): ReactElement {
  const { session } = useAuth();
  const query = useReadiness(session?.organization.id);
  const report = query.data;
  const overall = report ? OVERALL_BADGE[report.overallStatus] : null;

  return (
    <div className="standard-page">
      <header className="page-header">
        <div className="page-header-copy">
          <div className="row" style={{ gap: "10px" }}>
            <h1 className="page-title">Deployment Setup</h1>
            {overall ? <Badge tone={overall.tone}>{overall.label}</Badge> : null}
          </div>
          <p className="page-subtitle">
            Verify encryption keys, Cloudflare Email Routing / HTTP mail transport, and DNS
            readiness for your workspace.
          </p>
        </div>

        <div className="page-header-actions">
          <RefreshButton query={query} />
          <Button asChild variant="primary">
            {INBOX_LINK}
          </Button>
        </div>
      </header>

      {report ? (
        <ReadinessDetails report={report} />
      ) : query.isError ? (
        <QueryError
          title="Could not load deployment readiness"
          query={query}
          retryLabel="Retry"
          action={
            <Button asChild variant="primary" size="sm">
              {INBOX_LINK}
            </Button>
          }
        />
      ) : (
        <div className="card" aria-label="Loading deployment readiness">
          <SkeletonLines lines={6} />
        </div>
      )}
    </div>
  );
}
