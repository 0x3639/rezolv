// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, ArrowRight, Inbox } from "lucide-react";
import type { ReactElement } from "react";
import { Link } from "react-router";
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  SkeletonLines,
  StatusDot,
  type BadgeTone,
} from "../components/ui";
import { api, encodePathSegment, formatRelativeTime } from "../lib";
import { useAuth } from "../providers";
import type {
  ActivityActorType,
  DashboardResponse,
  InboxesListResponse,
  OrganizationSettingsResponse,
  TicketPriority,
} from "../types/api";

interface KpiDescriptor {
  readonly key: "open" | "overdue" | "unassigned" | "mine" | "resolved";
  readonly label: string;
  readonly to: string;
  readonly meta: string;
}

const KPI_CARDS: readonly KpiDescriptor[] = [
  { key: "open", label: "Open", to: "/inbox?queue=open", meta: "Active queue" },
  { key: "overdue", label: "Overdue", to: "/inbox?queue=overdue", meta: "SLA breached" },
  { key: "unassigned", label: "Unassigned", to: "/inbox?queue=unassigned", meta: "Needs owner" },
  { key: "mine", label: "Mine", to: "/inbox?queue=mine", meta: "Assigned to you" },
  { key: "resolved", label: "Resolved", to: "/inbox?queue=resolved", meta: "Completed" },
];

const PRIORITY_BADGE_TONE: Readonly<Record<TicketPriority, BadgeTone>> = {
  urgent: "red",
  high: "amber",
  normal: "blue",
  low: "green",
};

const PRIORITY_LABELS: Readonly<Record<TicketPriority, string>> = {
  urgent: "Urgent",
  high: "High",
  normal: "Normal",
  low: "Low",
};

const ACTOR_BADGE_META: Readonly<
  Record<Exclude<ActivityActorType, "user">, { readonly label: string; readonly tone: BadgeTone }>
> = {
  customer: { label: "Customer", tone: "blue" },
  automation: { label: "Automation", tone: "violet" },
  ai: { label: "AI", tone: "blue" },
  api_key: { label: "API Key", tone: "amber" },
  system: { label: "System", tone: "neutral" },
};

function formatEventLabel(eventType: string): string {
  return eventType.replace(/[._]+/g, " ").replace(/\b\w/g, (ch) => ch.toUpperCase());
}

export function DashboardPage(): ReactElement {
  const { session } = useAuth();
  const orgId = session?.organization.id ?? "workspace";

  const dashboardQuery = useQuery({
    queryKey: ["dashboard", orgId],
    queryFn: ({ signal }) => api<DashboardResponse>("/api/operations/dashboard", { signal }),
  });

  const settingsQuery = useQuery({
    queryKey: ["organization-settings", orgId],
    queryFn: ({ signal }) =>
      api<OrganizationSettingsResponse>("/api/organization/settings", { signal }),
  });

  const inboxesQuery = useQuery({
    queryKey: ["inboxes", orgId],
    queryFn: ({ signal }) => api<InboxesListResponse>("/api/organization/inboxes", { signal }),
  });

  const activeInboxes = (inboxesQuery.data?.items ?? []).filter(
    (inbox) => inbox.disabledAt === null,
  );
  const showZeroInboxBanner = inboxesQuery.isSuccess && activeInboxes.length === 0;
  const workspaceName =
    settingsQuery.data?.organization.name ?? session?.organization.name ?? "Workspace";

  return (
    <div className="standard-page">
      <header className="page-header">
        <div className="page-header-copy">
          <h1 className="page-title">Dashboard</h1>
          <p className="page-subtitle">
            Live queue totals, recent tickets, and workspace activity for {workspaceName}.
          </p>
        </div>
        <div className="page-header-actions">
          <Button asChild variant="primary" size="sm">
            <Link to="/inbox">
              Open Inbox
              <ArrowRight size={14} aria-hidden="true" />
            </Link>
          </Button>
        </div>
      </header>

      {showZeroInboxBanner ? (
        <div className="banner banner--amber" role="status">
          <div style={{ display: "flex", alignItems: "flex-start", gap: "10px" }}>
            <AlertTriangle
              size={18}
              aria-hidden="true"
              style={{ flexShrink: 0, marginTop: "2px" }}
            />
            <div>
              <strong>No active support inbox configured.</strong>
              <div>
                Connect a support email address in Settings so incoming customer mail creates
                tickets automatically.
              </div>
            </div>
          </div>
          <Button asChild variant="secondary" size="sm">
            <Link to="/settings">Configure inbox</Link>
          </Button>
        </div>
      ) : null}

      {dashboardQuery.isPending ? (
        <div className="card" aria-busy="true" aria-label="Loading dashboard">
          <SkeletonLines lines={6} />
        </div>
      ) : dashboardQuery.isError ? (
        <ErrorState
          title="Could not load dashboard"
          error={dashboardQuery.error}
          onRetry={() => {
            void dashboardQuery.refetch();
          }}
        />
      ) : (
        <>
          <section aria-label="Workspace key metrics">
            <div className="kpi-grid kpi-grid--five">
              {KPI_CARDS.map((card) => {
                const count = dashboardQuery.data.kpis[card.key];
                return (
                  <Link key={card.key} to={card.to} className="kpi-card">
                    <span className="kpi-label">{card.label}</span>{" "}
                    <span className="kpi-value" style={{ fontVariantNumeric: "tabular-nums" }}>
                      {count}
                    </span>{" "}
                    <span className="kpi-meta">{card.meta}</span>
                  </Link>
                );
              })}
            </div>
          </section>

          <div className="dashboard-columns">
            <section className="card" aria-labelledby="dashboard-recent-tickets-heading">
              <div className="card-header">
                <h2 id="dashboard-recent-tickets-heading" className="card-title">
                  Recent tickets
                </h2>
                <Link to="/inbox" style={{ fontSize: "var(--text-ui)", fontWeight: 700 }}>
                  View all
                </Link>
              </div>

              {dashboardQuery.data.recentTickets.length === 0 ? (
                <EmptyState
                  icon={<Inbox size={24} />}
                  title="No tickets yet"
                  description="New customer conversations will appear here as soon as they arrive."
                />
              ) : (
                <ul className="customer-history">
                  {dashboardQuery.data.recentTickets.map((ticket) => (
                    <li key={ticket.id} className="customer-history-item">
                      <Link to={`/inbox/${encodePathSegment(ticket.id)}`}>
                        <span
                          style={{
                            display: "inline-flex",
                            alignItems: "center",
                            gap: "6px",
                            fontFamily: "var(--font-mono)",
                            fontSize: "var(--text-meta)",
                            fontVariantNumeric: "tabular-nums",
                          }}
                        >
                          <StatusDot status={ticket.status} compact />#{ticket.number}
                        </span>
                        <span
                          style={{
                            minWidth: 0,
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                            fontWeight: 700,
                          }}
                        >
                          {ticket.subject}
                        </span>
                        <span
                          style={{
                            display: "inline-flex",
                            alignItems: "center",
                            gap: "8px",
                            flexShrink: 0,
                          }}
                        >
                          <Badge tone={PRIORITY_BADGE_TONE[ticket.priority]}>
                            {PRIORITY_LABELS[ticket.priority]}
                          </Badge>
                          <span
                            style={{
                              fontSize: "var(--text-meta)",
                              color: "var(--fg-muted)",
                              fontVariantNumeric: "tabular-nums",
                            }}
                          >
                            {formatRelativeTime(ticket.updatedAt)}
                          </span>
                        </span>
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="card" aria-labelledby="dashboard-recent-activity-heading">
              <div className="card-header">
                <h2 id="dashboard-recent-activity-heading" className="card-title">
                  Recent activity
                </h2>
              </div>

              {dashboardQuery.data.recentActivity.length === 0 ? (
                <EmptyState
                  title="No recent activity"
                  description="Ticket updates, automations, and workspace events will be logged here."
                />
              ) : (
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
                  {dashboardQuery.data.recentActivity.map((item) => {
                    const actorMeta =
                      item.actorType !== "user" ? ACTOR_BADGE_META[item.actorType] : null;
                    return (
                      <li
                        key={item.id}
                        style={{
                          display: "flex",
                          alignItems: "flex-start",
                          justifyContent: "space-between",
                          gap: "10px",
                          paddingBottom: "10px",
                          borderBottom: "1px solid var(--border-subtle)",
                          fontSize: "var(--text-ui)",
                        }}
                      >
                        <div
                          style={{
                            minWidth: 0,
                            display: "flex",
                            flexDirection: "column",
                            gap: "4px",
                          }}
                        >
                          <div
                            style={{
                              display: "flex",
                              alignItems: "center",
                              gap: "6px",
                              flexWrap: "wrap",
                            }}
                          >
                            <strong>{item.actorLabel}</strong>
                            {actorMeta ? (
                              <Badge tone={actorMeta.tone}>{actorMeta.label}</Badge>
                            ) : null}
                          </div>
                          <div style={{ color: "var(--fg-secondary)" }}>
                            {formatEventLabel(item.eventType)}
                            {item.ticketId ? (
                              <>
                                {" · "}
                                <Link to={`/inbox/${encodePathSegment(item.ticketId)}`}>
                                  Open ticket
                                </Link>
                              </>
                            ) : null}
                          </div>
                        </div>
                        <span
                          style={{
                            flexShrink: 0,
                            fontSize: "var(--text-meta)",
                            color: "var(--fg-muted)",
                            fontVariantNumeric: "tabular-nums",
                          }}
                        >
                          {formatRelativeTime(item.createdAt)}
                        </span>
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}

export default DashboardPage;
