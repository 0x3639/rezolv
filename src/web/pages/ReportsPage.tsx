// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { BarChart3, Download } from "lucide-react";
import { useState, type ReactElement } from "react";
import {
  Banner,
  Button,
  CardSection,
  DataTable,
  EmptyState,
  KpiCard,
  Page,
  QueryView,
} from "../components/ui";
import { useWorkspace } from "../hooks/useWorkspace";
import { api, PRIORITY_OPTIONS, STATUS_OPTIONS, type SelectOption } from "../lib";
import {
  ALLOWED_REPORT_DAYS,
  type ReportSummaryResponse,
  type ReportWindowDays,
} from "../types/api";

const CREATED_COLOR = "var(--link-fg)";
const RESOLVED_COLOR = "var(--action-bg)";

function formatDurationMinutes(minutes: number | null): string {
  if (minutes === null || !Number.isFinite(minutes)) {
    return "—";
  }
  const rounded = Math.round(minutes);
  if (rounded < 60) {
    return `${rounded}m`;
  }
  const hours = Math.floor(rounded / 60);
  const remMinutes = rounded % 60;
  if (hours < 24) {
    return remMinutes > 0 ? `${hours}h ${remMinutes}m` : `${hours}h`;
  }
  const days = Math.floor(hours / 24);
  const remHours = hours % 24;
  return remHours > 0 ? `${days}d ${remHours}h` : `${days}d`;
}

function LegendItem({
  label,
  color,
}: {
  readonly label: string;
  readonly color: string;
}): ReactElement {
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}>
      <span
        aria-hidden="true"
        style={{ width: "10px", height: "5px", borderRadius: "9999px", backgroundColor: color }}
      />
      {label}
    </span>
  );
}

function VolumeBar({
  share,
  color,
}: {
  readonly share: number;
  readonly color: string;
}): ReactElement {
  return (
    <div
      style={{
        height: "5px",
        borderRadius: "9999px",
        backgroundColor: "var(--bg-surface-sunken)",
        overflow: "hidden",
      }}
    >
      <div
        style={{
          height: "100%",
          width: `${Math.round(share * 100)}%`,
          backgroundColor: color,
          borderRadius: "9999px",
        }}
      />
    </div>
  );
}

function DailyVolume({ daily }: { readonly daily: ReportSummaryResponse["daily"] }): ReactElement {
  const busiest = Math.max(1, ...daily.flatMap(({ created, resolved }) => [created, resolved]));
  return (
    <CardSection
      title="Daily volume (Created vs Resolved)"
      aside={
        <div style={{ display: "flex", gap: "12px", fontSize: "var(--text-meta)" }}>
          <LegendItem label="Created" color={CREATED_COLOR} />
          <LegendItem label="Resolved" color={RESOLVED_COLOR} />
        </div>
      }
    >
      {daily.length === 0 ? (
        <EmptyState
          icon={<BarChart3 size={24} />}
          title="No activity in this window"
          description="Tickets created or resolved during this period will appear here."
        />
      ) : (
        <DataTable columns={["Date", "Created", "Resolved", "Volume"]}>
          {daily.map(({ date, created, resolved }) => (
            <tr key={date}>
              <td className="font-mono">{date}</td>
              <td className="tabular-nums">{created}</td>
              <td className="tabular-nums">{resolved}</td>
              <td style={{ width: "38%" }}>
                <div
                  className="stack"
                  style={{ gap: "4px" }}
                  role="img"
                  aria-label={`${date}: ${created} created, ${resolved} resolved`}
                >
                  <VolumeBar share={created / busiest} color={CREATED_COLOR} />
                  <VolumeBar share={resolved / busiest} color={RESOLVED_COLOR} />
                </div>
              </td>
            </tr>
          ))}
        </DataTable>
      )}
    </CardSection>
  );
}

function Breakdown<T extends string>({
  title,
  column,
  rows,
  counts,
}: {
  readonly title: string;
  readonly column: string;
  readonly rows: readonly SelectOption<T>[];
  readonly counts: Readonly<Partial<Record<T, number>>>;
}): ReactElement {
  return (
    <CardSection title={title}>
      <table className="data-table" style={{ minWidth: 0 }}>
        <thead>
          <tr>
            <th scope="col">{column}</th>
            <th scope="col">Tickets</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(({ value, label }) => (
            <tr key={value}>
              <td>{label}</td>
              <td className="tabular-nums strong">{counts[value] ?? 0}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </CardSection>
  );
}

export function ReportsPage(): ReactElement {
  const { orgId } = useWorkspace();
  const [days, setDays] = useState<ReportWindowDays>(30);

  const reportsQuery = useQuery({
    queryKey: ["reports", orgId, days],
    queryFn: ({ signal }) =>
      api<ReportSummaryResponse>(`/api/reports/summary?days=${days}`, { signal }),
  });

  return (
    <Page
      title="Reports"
      subtitle="Ticket volume, SLA responsiveness, and customer satisfaction metrics."
      actions={
        <>
          <label className="sr-only" htmlFor="reports-window-select">
            Reporting window
          </label>
          <select
            id="reports-window-select"
            className="select select--sm"
            style={{ width: "auto" }}
            value={days}
            onChange={(event) => setDays(Number(event.target.value) as ReportWindowDays)}
          >
            {ALLOWED_REPORT_DAYS.map((windowDays) => (
              <option key={windowDays} value={windowDays}>
                Last {windowDays} days
              </option>
            ))}
          </select>
          <Button asChild variant="secondary" size="sm">
            <a href={`/api/reports/export?days=${days}`} download={`rezolv-report-${days}d.csv`}>
              <Download size={14} aria-hidden="true" />
              Export CSV
            </a>
          </Button>
        </>
      }
    >
      <QueryView
        query={reportsQuery}
        errorTitle="Could not load reports"
        loadingLabel="Loading reports"
      >
        {({ kpis, sampled, daily, byStatus, byPriority }) => (
          <>
            <section aria-label="Report KPIs" className="kpi-grid kpi-grid--three">
              <KpiCard label="Created" value={kpis.created} meta={`Last ${days} days`} />
              <KpiCard label="Resolved" value={kpis.resolved} meta="Completed in window" />
              <KpiCard label="Open" value={kpis.open} meta="Current backlog" />
              <KpiCard label="Overdue" value={kpis.overdue} meta={`${kpis.dueSoon} due soon`} />
              <KpiCard
                label="Avg First Response"
                value={formatDurationMinutes(kpis.avgFirstResponseMinutes)}
                meta="First agent reply"
              />
              <KpiCard
                label="Avg Resolution"
                value={formatDurationMinutes(kpis.avgResolutionMinutes)}
                meta="Time to resolve"
              />
              <KpiCard
                label="CSAT Score"
                value={kpis.csatAverage !== null ? `${kpis.csatAverage.toFixed(1)} / 5` : "—"}
                meta={`${kpis.csatCount} responses · ${kpis.surveysSent} sent`}
              />
            </section>

            {sampled.responseTruncated || sampled.resolutionTruncated ? (
              <Banner tone="blue" role="status">
                Response and resolution averages reflect the latest {sampled.limit.toLocaleString()}{" "}
                tickets in this window.
              </Banner>
            ) : null}

            <DailyVolume daily={daily} />

            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
                gap: "16px",
              }}
            >
              <Breakdown
                title="By status"
                column="Status"
                rows={STATUS_OPTIONS}
                counts={byStatus}
              />
              <Breakdown
                title="By priority"
                column="Priority"
                rows={PRIORITY_OPTIONS}
                counts={byPriority}
              />
            </div>
          </>
        )}
      </QueryView>
    </Page>
  );
}
