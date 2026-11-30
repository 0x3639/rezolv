// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import type { ReactElement } from "react";
import { Badge, Button, ErrorState, SkeletonLines, type BadgeTone } from "../../../components/ui";
import { api, formatDateTime, queryKeys } from "../../../lib";
import { useAuth } from "../../../providers/AuthProvider";
import type {
  DeploymentReadinessReport,
  ReadinessCheck,
  ReadinessCheckStatus,
} from "../../../types/api";
import { SettingsSectionShell } from "./sectionMeta";

const STATUS_BADGE: Readonly<Record<ReadinessCheckStatus, { label: string; tone: BadgeTone }>> = {
  ready: { label: "Ready", tone: "green" },
  degraded: { label: "Attention", tone: "amber" },
  failed: { label: "Blocking", tone: "red" },
  advisory: { label: "Advisory", tone: "neutral" },
};

const OVERALL_BADGE: Readonly<
  Record<DeploymentReadinessReport["overallStatus"], { label: string; tone: BadgeTone }>
> = {
  ready: { label: "All checks ready", tone: "green" },
  degraded: { label: "Degraded", tone: "amber" },
  failed: { label: "Blocking issues", tone: "red" },
};

function CheckCard({ check }: { readonly check: ReadinessCheck }): ReactElement {
  const badge = STATUS_BADGE[check.status];
  return (
    <div className="card" data-testid={`readiness-check-${check.id}`}>
      <div className="card-header" style={{ marginBottom: "6px" }}>
        <span style={{ fontWeight: "var(--weight-bold)", fontSize: "var(--text-ui)" }}>
          {check.title}
        </span>
        <Badge tone={badge.tone}>{badge.label}</Badge>
      </div>
      <p style={{ fontSize: "var(--text-ui)", color: "var(--fg-secondary)", lineHeight: 1.5 }}>
        {check.message}
      </p>
    </div>
  );
}

export function ReadinessSection(): ReactElement {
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
        Refresh
      </Button>
    </div>
  );

  if (query.isPending) {
    return (
      <SettingsSectionShell
        id="readiness"
        title="Readiness"
        description="Live deployment checks for Field-Level Encryption, Single Mode boundaries, mail transport, and DNS."
      >
        <SkeletonLines lines={5} />
      </SettingsSectionShell>
    );
  }

  if (query.isError) {
    return (
      <SettingsSectionShell
        id="readiness"
        title="Readiness"
        description="Live deployment checks for Field-Level Encryption, Single Mode boundaries, mail transport, and DNS."
      >
        <ErrorState
          title="Could not load readiness checks"
          error={query.error}
          onRetry={() => {
            void query.refetch();
          }}
        />
      </SettingsSectionShell>
    );
  }

  const report = query.data;
  const overall = OVERALL_BADGE[report.overallStatus];
  const blockingAndRequired = report.checks.filter((c) => c.status !== "advisory");
  const advisoryChecks = report.checks.filter((c) => c.status === "advisory");
  const failedCount = report.checks.filter((c) => c.status === "failed").length;

  return (
    <SettingsSectionShell
      id="readiness"
      title="Readiness"
      description="Live deployment checks for Field-Level Encryption, Single Mode boundaries, mail transport, and DNS."
      introExtra={refreshButton}
    >
      <div className="card card--surface">
        <div className="card-header" style={{ marginBottom: "8px" }}>
          <h3 className="card-title">Deployment Status</h3>
          <Badge tone={overall.tone}>{overall.label}</Badge>
        </div>
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            gap: "16px",
            fontSize: "var(--text-ui)",
            color: "var(--fg-secondary)",
          }}
        >
          <span>
            Mail provider:{" "}
            <strong style={{ color: "var(--fg-primary)", fontFamily: "var(--font-mono)" }}>
              {report.provider ?? "unconfigured"}
            </strong>
          </span>
          <span>
            Active inboxes:{" "}
            <strong style={{ color: "var(--fg-primary)" }}>{report.activeInboxCount}</strong>
          </span>
          <span>Last checked: {formatDateTime(report.checkedAt)}</span>
        </div>
      </div>

      {failedCount > 0 ? (
        <div className="banner banner--red" role="alert">
          <span>
            {failedCount} blocking configuration {failedCount === 1 ? "issue" : "issues"} detected.
            Resolve blocking checks before handling production customer email.
          </span>
        </div>
      ) : null}

      <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
        <h3 className="card-title">Blocking &amp; Required Checks</h3>
        {blockingAndRequired.length > 0 ? (
          blockingAndRequired.map((check) => <CheckCard key={check.id} check={check} />)
        ) : (
          <p className="field-hint">No required checks returned.</p>
        )}
      </div>

      {advisoryChecks.length > 0 ? (
        <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
          <h3 className="card-title">Advisory Checks</h3>
          {advisoryChecks.map((check) => (
            <CheckCard key={check.id} check={check} />
          ))}
        </div>
      ) : null}
    </SettingsSectionShell>
  );
}
