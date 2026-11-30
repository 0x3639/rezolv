// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { BarChart3, Download } from "lucide-react";
import { useState, type ReactElement } from "react";
import { Button, EmptyState, ErrorState, SkeletonLines } from "../components/ui";
import { api } from "../lib";
import { useAuth } from "../providers";
import {
  ALLOWED_REPORT_DAYS,
  type ReportSummaryResponse,
  type ReportWindowDays,
  type TicketPriority,
  type TicketStatus,
} from "../types/api";

const STATUS_ROWS: readonly { readonly key: TicketStatus; readonly label: string }[] = [
  { key: "open", label: "Open" },
  { key: "pending", label: "Pending" },
  { key: "waiting_customer", label: "Waiting on customer" },
  { key: "resolved", label: "Resolved" },
  { key: "closed", label: "Closed" },
];

const PRIORITY_ROWS: readonly { readonly key: TicketPriority; readonly label: string }[] = [
  { key: "urgent", label: "Urgent" },
  { key: "high", label: "High" },
  { key: "normal", label: "Normal" },
  { key: "low", label: "Low" },
];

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

export function ReportsPage(): ReactElement {
  const { session } = useAuth();
  const orgId = session?.organization.id ?? "workspace";
  const [days, setDays] = useState<ReportWindowDays>(30);

  const reportsQuery = useQuery({
    queryKey: ["reports", orgId, days],
    queryFn: ({ signal }) =>
      api<ReportSummaryResponse>(`/api/reports/summary?days=${days}`, { signal }),
  });

  const exportHref = `/api/reports/export?days=${days}`;

  return (
    <div className="standard-page">
      <header className="page-header">
        <div className="page-header-copy">
          <h1 className="page-title">Reports</h1>
          <p className="page-subtitle">
            Ticket volume, SLA responsiveness, and customer satisfaction metrics.
          </p>
        </div>
        <div className="page-header-actions">
          <label className="sr-only" htmlFor="reports-window-select">
            Reporting window
          </label>
          <select
            id="reports-window-select"
            className="select select--sm"
            style={{ width: "auto" }}
            value={days}
            onChange={(e) => setDays(Number(e.target.value) as ReportWindowDays)}
          >
            {ALLOWED_REPORT_DAYS.map((windowDays) => (
              <option key={windowDays} value={windowDays}>
                Last {windowDays} days
              </option>
            ))}
          </select>
          <Button asChild variant="secondary" size="sm">
            <a href={exportHref} download={`rezolv-report-${days}d.csv`}>
              <Download size={14} aria-hidden="true" />
              Export CSV
            </a>
          </Button>
        </div>
      </header>

      {reportsQuery.isPending ? (
        <div className="card" aria-busy="true" aria-label="Loading reports">
          <SkeletonLines lines={6} />
        </div>
      ) : reportsQuery.isError ? (
        <ErrorState
          title="Could not load reports"
          error={reportsQuery.error}
          onRetry={() => {
            void reportsQuery.refetch();
          }}
        />
      ) : (
        <>
          {/* KPI Summary Cards */}
          <section aria-label="Report KPIs">
            <div className="kpi-grid kpi-grid--three">
              <div className="kpi-card">
                <span className="kpi-label">Created</span>
                <span className="kpi-value">{reportsQuery.data.kpis.created}</span>
                <span className="kpi-meta">Last {days} days</span>
              </div>
              <div className="kpi-card">
                <span className="kpi-label">Resolved</span>
                <span className="kpi-value">{reportsQuery.data.kpis.resolved}</span>
                <span className="kpi-meta">Completed in window</span>
              </div>
              <div className="kpi-card">
                <span className="kpi-label">Open</span>
                <span className="kpi-value">{reportsQuery.data.kpis.open}</span>
                <span className="kpi-meta">Current backlog</span>
              </div>
              <div className="kpi-card">
                <span className="kpi-label">Overdue</span>
                <span className="kpi-value">{reportsQuery.data.kpis.overdue}</span>
                <span className="kpi-meta">{reportsQuery.data.kpis.dueSoon} due soon</span>
              </div>
              <div className="kpi-card">
                <span className="kpi-label">Avg First Response</span>
                <span className="kpi-value">
                  {formatDurationMinutes(reportsQuery.data.kpis.avgFirstResponseMinutes)}
                </span>
                <span className="kpi-meta">First agent reply</span>
              </div>
              <div className="kpi-card">
                <span className="kpi-label">Avg Resolution</span>
                <span className="kpi-value">
                  {formatDurationMinutes(reportsQuery.data.kpis.avgResolutionMinutes)}
                </span>
                <span className="kpi-meta">Time to resolve</span>
              </div>
              <div className="kpi-card">
                <span className="kpi-label">CSAT Score</span>
                <span className="kpi-value">
                  {reportsQuery.data.kpis.csatAverage !== null
                    ? `${reportsQuery.data.kpis.csatAverage.toFixed(1)} / 5`
                    : "—"}
                </span>
                <span className="kpi-meta">
                  {reportsQuery.data.kpis.csatCount} responses ·{" "}
                  {reportsQuery.data.kpis.surveysSent} sent
                </span>
              </div>
            </div>
          </section>

          {reportsQuery.data.sampled.responseTruncated ||
          reportsQuery.data.sampled.resolutionTruncated ? (
            <div className="banner banner--blue" role="status">
              Response and resolution averages reflect the latest{" "}
              {reportsQuery.data.sampled.limit.toLocaleString()} tickets in this window.
            </div>
          ) : null}

          {/* Daily Created vs Resolved visual bar table */}
          <section className="card" aria-labelledby="reports-daily-heading">
            <div className="card-header">
              <h2 id="reports-daily-heading" className="card-title">
                Daily volume (Created vs Resolved)
              </h2>
              <div style={{ display: "flex", gap: "12px", fontSize: "var(--text-meta)" }}>
                <span style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}>
                  <span
                    aria-hidden="true"
                    style={{
                      width: "10px",
                      height: "5px",
                      borderRadius: "9999px",
                      backgroundColor: "var(--link-fg)",
                    }}
                  />
                  Created
                </span>
                <span style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}>
                  <span
                    aria-hidden="true"
                    style={{
                      width: "10px",
                      height: "5px",
                      borderRadius: "9999px",
                      backgroundColor: "var(--action-bg)",
                    }}
                  />
                  Resolved
                </span>
              </div>
            </div>

            {reportsQuery.data.daily.length === 0 ? (
              <EmptyState
                icon={<BarChart3 size={24} />}
                title="No activity in this window"
                description="Tickets created or resolved during this period will appear here."
              />
            ) : (
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th scope="col">Date</th>
                      <th scope="col">Created</th>
                      <th scope="col">Resolved</th>
                      <th scope="col" style={{ width: "38%" }}>
                        Volume
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {(() => {
                      const maxVal = Math.max(
                        1,
                        ...reportsQuery.data.daily.map((pt) => Math.max(pt.created, pt.resolved)),
                      );
                      return reportsQuery.data.daily.map((point) => {
                        const createdPct = Math.round((point.created / maxVal) * 100);
                        const resolvedPct = Math.round((point.resolved / maxVal) * 100);
                        return (
                          <tr key={point.date}>
                            <td style={{ fontFamily: "var(--font-mono)" }}>{point.date}</td>
                            <td style={{ fontVariantNumeric: "tabular-nums" }}>{point.created}</td>
                            <td style={{ fontVariantNumeric: "tabular-nums" }}>{point.resolved}</td>
                            <td>
                              <div
                                style={{
                                  display: "flex",
                                  flexDirection: "column",
                                  gap: "4px",
                                }}
                                aria-label={`${point.date}: ${point.created} created, ${point.resolved} resolved`}
                              >
                                <div
                                  style={{
                                    height: "5px",
                                    width: "100%",
                                    borderRadius: "9999px",
                                    backgroundColor: "var(--bg-surface-sunken)",
                                    overflow: "hidden",
                                  }}
                                >
                                  <div
                                    style={{
                                      height: "100%",
                                      width: `${createdPct}%`,
                                      backgroundColor: "var(--link-fg)",
                                      borderRadius: "9999px",
                                    }}
                                  />
                                </div>
                                <div
                                  style={{
                                    height: "5px",
                                    width: "100%",
                                    borderRadius: "9999px",
                                    backgroundColor: "var(--bg-surface-sunken)",
                                    overflow: "hidden",
                                  }}
                                >
                                  <div
                                    style={{
                                      height: "100%",
                                      width: `${resolvedPct}%`,
                                      backgroundColor: "var(--action-bg)",
                                      borderRadius: "9999px",
                                    }}
                                  />
                                </div>
                              </div>
                            </td>
                          </tr>
                        );
                      });
                    })()}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Status & Priority breakdowns */}
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
              gap: "16px",
            }}
          >
            <section className="card" aria-labelledby="reports-status-heading">
              <div className="card-header">
                <h2 id="reports-status-heading" className="card-title">
                  By status
                </h2>
              </div>
              <table className="data-table" style={{ minWidth: 0 }}>
                <thead>
                  <tr>
                    <th scope="col">Status</th>
                    <th scope="col">Tickets</th>
                  </tr>
                </thead>
                <tbody>
                  {STATUS_ROWS.map((row) => (
                    <tr key={row.key}>
                      <td>{row.label}</td>
                      <td style={{ fontVariantNumeric: "tabular-nums", fontWeight: 700 }}>
                        {reportsQuery.data.byStatus[row.key] ?? 0}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>

            <section className="card" aria-labelledby="reports-priority-heading">
              <div className="card-header">
                <h2 id="reports-priority-heading" className="card-title">
                  By priority
                </h2>
              </div>
              <table className="data-table" style={{ minWidth: 0 }}>
                <thead>
                  <tr>
                    <th scope="col">Priority</th>
                    <th scope="col">Tickets</th>
                  </tr>
                </thead>
                <tbody>
                  {PRIORITY_ROWS.map((row) => (
                    <tr key={row.key}>
                      <td>{row.label}</td>
                      <td style={{ fontVariantNumeric: "tabular-nums", fontWeight: 700 }}>
                        {reportsQuery.data.byPriority[row.key] ?? 0}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          </div>
        </>
      )}
    </div>
  );
}

export default ReportsPage;
