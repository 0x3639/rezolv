// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import type { ReactElement } from "react";
import { Badge } from "../../../components/ui";
import { useReadiness } from "../../../hooks/useWorkspaceData";
import { useWorkspace } from "../../../hooks/useWorkspace";
import { formatDateTime, type LabelMeta } from "../../../lib";
import type {
  DeploymentReadinessReport,
  ReadinessCheck,
  ReadinessCheckStatus,
} from "../../../types/api";
import { SettingsQuerySection } from "./sectionMeta";

const STATUS_BADGE: Readonly<Record<ReadinessCheckStatus, LabelMeta>> = {
  ready: { label: "Ready", tone: "green" },
  degraded: { label: "Attention", tone: "amber" },
  failed: { label: "Blocking", tone: "red" },
  advisory: { label: "Advisory", tone: "neutral" },
};

const OVERALL_BADGE: Readonly<Record<DeploymentReadinessReport["overallStatus"], LabelMeta>> = {
  ready: { label: "All checks ready", tone: "green" },
  degraded: { label: "Degraded", tone: "amber" },
  failed: { label: "Blocking issues", tone: "red" },
};

function CheckCard({ check }: { readonly check: ReadinessCheck }): ReactElement {
  const badge = STATUS_BADGE[check.status];
  return (
    <div className="card" data-testid={`readiness-check-${check.id}`}>
      <div className="card-header" style={{ marginBottom: "6px" }}>
        <span className="strong" style={{ fontSize: "var(--text-ui)" }}>
          {check.title}
        </span>
        <Badge tone={badge.tone}>{badge.label}</Badge>
      </div>
      <p className="body-copy" style={{ lineHeight: 1.5 }}>
        {check.message}
      </p>
    </div>
  );
}

function ReadinessReport({ report }: { readonly report: DeploymentReadinessReport }): ReactElement {
  const overall = OVERALL_BADGE[report.overallStatus];
  const requiredChecks = report.checks.filter((c) => c.status !== "advisory");
  const advisoryChecks = report.checks.filter((c) => c.status === "advisory");
  const failedCount = report.checks.filter((c) => c.status === "failed").length;

  return (
    <>
      <div className="card card--surface">
        <div className="card-header" style={{ marginBottom: "8px" }}>
          <h3 className="card-title">Deployment Status</h3>
          <Badge tone={overall.tone}>{overall.label}</Badge>
        </div>
        <div className="row body-copy" style={{ gap: "16px" }}>
          <span>
            Mail provider:{" "}
            <strong className="font-mono" style={{ color: "var(--fg-primary)" }}>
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

      <div className="stack" style={{ gap: "10px" }}>
        <h3 className="card-title">Blocking &amp; Required Checks</h3>
        {requiredChecks.length > 0 ? (
          requiredChecks.map((check) => <CheckCard key={check.id} check={check} />)
        ) : (
          <p className="field-hint">No required checks returned.</p>
        )}
      </div>

      {advisoryChecks.length > 0 ? (
        <div className="stack" style={{ gap: "10px" }}>
          <h3 className="card-title">Advisory Checks</h3>
          {advisoryChecks.map((check) => (
            <CheckCard key={check.id} check={check} />
          ))}
        </div>
      ) : null}
    </>
  );
}

export function ReadinessSection(): ReactElement {
  const { orgId } = useWorkspace();
  const query = useReadiness(orgId);

  return (
    <SettingsQuerySection
      id="readiness"
      description="Live deployment checks for Field-Level Encryption, Single Mode boundaries, mail transport, and DNS."
      query={query}
      errorTitle="Could not load readiness checks"
      refreshLabel="Refresh"
    >
      {(report) => <ReadinessReport report={report} />}
    </SettingsQuerySection>
  );
}
