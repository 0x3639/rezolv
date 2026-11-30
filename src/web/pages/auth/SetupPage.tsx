// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import type { ReactElement } from "react";
import { Link } from "react-router";
import { Badge, Button, ErrorState, SkeletonLines, type BadgeTone } from "../../components/ui";
import { api, formatDateTime, queryKeys } from "../../lib";
import { useAuth } from "../../providers";
import type {
  DeploymentReadinessReport,
  ReadinessCheck,
  ReadinessCheckStatus,
} from "../../types/api";

const STATUS_BADGE: Readonly<
  Record<ReadinessCheckStatus, { readonly tone: BadgeTone; readonly label: string }>
> = {
  ready: { tone: "green", label: "Ready" },
  degraded: { tone: "amber", label: "Degraded" },
  failed: { tone: "red", label: "Blocking" },
  advisory: { tone: "neutral", label: "Advisory" },
};

function renderCheckList(checks: readonly ReadinessCheck[]): ReactElement {
  return (
    <ul
      style={{
        listStyle: "none",
        margin: 0,
        padding: 0,
        display: "flex",
        flexDirection: "column",
        gap: "10px",
      }}
    >
      {checks.map((check) => {
        const badge = STATUS_BADGE[check.status];
        const detailEntries = check.details ? Object.entries(check.details) : [];
        return (
          <li
            key={check.id}
            className="card"
            style={{ display: "flex", flexDirection: "column", gap: "6px" }}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "12px",
                flexWrap: "wrap",
              }}
            >
              <strong style={{ fontSize: "var(--text-row-title)" }}>{check.title}</strong>
              <Badge tone={badge.tone}>{badge.label}</Badge>
            </div>
            <p style={{ margin: 0, fontSize: "var(--text-ui)", color: "var(--fg-secondary)" }}>
              {check.message}
            </p>
            {detailEntries.length > 0 ? (
              <div
                style={{
                  display: "flex",
                  flexWrap: "wrap",
                  gap: "6px",
                  marginTop: "2px",
                  fontSize: "var(--text-mono)",
                  color: "var(--fg-muted)",
                }}
              >
                {detailEntries.map(([key, value]) => (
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
      })}
    </ul>
  );
}

export function SetupPage(): ReactElement {
  const { session } = useAuth();
  const orgId = session?.organization.id ?? "";

  const readinessQuery = useQuery({
    queryKey: queryKeys.readiness(orgId),
    queryFn: ({ signal }) =>
      api<DeploymentReadinessReport>("/api/operations/readiness", { signal }),
    enabled: Boolean(orgId),
  });

  const report = readinessQuery.data;
  const checks = report?.checks ?? [];
  const blockingChecks = checks.filter(
    (check) => check.status === "failed" || check.status === "degraded",
  );
  const advisoryChecks = checks.filter((check) => check.status === "advisory");
  const passingChecks = checks.filter((check) => check.status === "ready");

  const overallBadge: { readonly tone: BadgeTone; readonly label: string } | null = report
    ? report.overallStatus === "ready"
      ? { tone: "green", label: "Ready" }
      : report.overallStatus === "degraded"
        ? { tone: "amber", label: "Degraded" }
        : { tone: "red", label: "Action Required" }
    : null;

  return (
    <div className="standard-page">
      <header className="page-header">
        <div className="page-header-copy">
          <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
            <h1 className="page-title">Deployment Setup</h1>
            {overallBadge ? <Badge tone={overallBadge.tone}>{overallBadge.label}</Badge> : null}
          </div>
          <p className="page-subtitle">
            Verify encryption keys, Cloudflare Email Routing / HTTP mail transport, and DNS
            readiness for your workspace.
          </p>
        </div>

        <div className="page-header-actions">
          <Button
            variant="ghost"
            size="sm"
            loading={readinessQuery.isFetching}
            onClick={() => void readinessQuery.refetch()}
          >
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </Button>
          <Button asChild variant="primary">
            <Link to="/inbox">Go to Inbox</Link>
          </Button>
        </div>
      </header>

      {readinessQuery.isLoading ? (
        <div className="card" aria-label="Loading deployment readiness">
          <SkeletonLines lines={6} />
        </div>
      ) : readinessQuery.isError || !report ? (
        <ErrorState
          title="Could not load deployment readiness"
          error={readinessQuery.error}
          onRetry={() => void readinessQuery.refetch()}
          retryLabel="Retry"
          action={
            <Button asChild variant="primary" size="sm">
              <Link to="/inbox">Go to Inbox</Link>
            </Button>
          }
        />
      ) : (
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

          <section
            aria-labelledby="setup-blocking-heading"
            style={{ display: "flex", flexDirection: "column", gap: "12px" }}
          >
            <h2 id="setup-blocking-heading" className="card-title">
              Blocking checks ({blockingChecks.length})
            </h2>
            {blockingChecks.length === 0 ? (
              <div className="banner banner--green" role="status">
                <span>All blocking deployment checks passed.</span>
              </div>
            ) : (
              renderCheckList(blockingChecks)
            )}
          </section>

          <section
            aria-labelledby="setup-advisory-heading"
            style={{ display: "flex", flexDirection: "column", gap: "12px" }}
          >
            <h2 id="setup-advisory-heading" className="card-title">
              Advisory checks ({advisoryChecks.length})
            </h2>
            {advisoryChecks.length === 0 ? (
              <div className="banner banner--neutral">
                <span>No advisory notices for this deployment.</span>
              </div>
            ) : (
              renderCheckList(advisoryChecks)
            )}
          </section>

          {passingChecks.length > 0 ? (
            <section
              aria-labelledby="setup-passing-heading"
              style={{ display: "flex", flexDirection: "column", gap: "12px" }}
            >
              <h2 id="setup-passing-heading" className="card-title">
                Passing checks ({passingChecks.length})
              </h2>
              {renderCheckList(passingChecks)}
            </section>
          ) : null}

          <div className="form-actions">
            <Button asChild variant="ghost">
              <Link to="/settings">Open Settings</Link>
            </Button>
            <Button asChild variant="primary">
              <Link to="/inbox">Go to Inbox</Link>
            </Button>
          </div>
        </>
      )}
    </div>
  );
}
