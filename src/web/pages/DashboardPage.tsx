// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, ArrowRight, Inbox } from "lucide-react";
import type { ReactElement } from "react";
import { Link } from "react-router";
import {
  Badge,
  Button,
  CardSection,
  EmptyState,
  KpiContent,
  Page,
  QueryView,
  StatusDot,
  type BadgeTone,
} from "../components/ui";
import { useActiveInboxes, useOrganizationSettings } from "../hooks/useWorkspaceData";
import { useWorkspace } from "../hooks/useWorkspace";
import { api, encodePathSegment, formatRelativeTime, PRIORITY_META, type LabelMeta } from "../lib";
import type { ActivityActorType, DashboardResponse, TicketPriority } from "../types/api";

const KPI_CARDS = [
  { queue: "open", label: "Open", meta: "Active queue" },
  { queue: "overdue", label: "Overdue", meta: "SLA breached" },
  { queue: "unassigned", label: "Unassigned", meta: "Needs owner" },
  { queue: "mine", label: "Mine", meta: "Assigned to you" },
  { queue: "resolved", label: "Resolved", meta: "Completed" },
] as const;

/** Unlike in the ticket list, normal priority stands out here. */
const priorityTone = (priority: TicketPriority): BadgeTone =>
  priority === "normal" ? "blue" : PRIORITY_META[priority].tone;

const ACTOR_BADGES: Readonly<Record<Exclude<ActivityActorType, "user">, LabelMeta>> = {
  customer: { label: "Customer", tone: "blue" },
  automation: { label: "Automation", tone: "violet" },
  ai: { label: "AI", tone: "blue" },
  api_key: { label: "API Key", tone: "amber" },
  system: { label: "System", tone: "neutral" },
};

function formatEventLabel(eventType: string): string {
  return eventType.replace(/[._]+/g, " ").replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function RecentTickets({
  tickets,
}: {
  readonly tickets: DashboardResponse["recentTickets"];
}): ReactElement {
  if (tickets.length === 0) {
    return (
      <EmptyState
        icon={<Inbox size={24} />}
        title="No tickets yet"
        description="New customer conversations will appear here as soon as they arrive."
      />
    );
  }
  return (
    <ul className="customer-history">
      {tickets.map((ticket) => (
        <li key={ticket.id} className="customer-history-item">
          <Link to={`/inbox/${encodePathSegment(ticket.id)}`}>
            <span
              className="font-mono tabular-nums"
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "6px",
                fontSize: "var(--text-meta)",
              }}
            >
              <StatusDot status={ticket.status} compact />#{ticket.number}
            </span>
            <span className="truncate strong">{ticket.subject}</span>
            <span style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}>
              <Badge tone={priorityTone(ticket.priority)}>
                {PRIORITY_META[ticket.priority].label}
              </Badge>
              <span className="meta tabular-nums">{formatRelativeTime(ticket.updatedAt)}</span>
            </span>
          </Link>
        </li>
      ))}
    </ul>
  );
}

function RecentActivity({
  activity,
}: {
  readonly activity: DashboardResponse["recentActivity"];
}): ReactElement {
  if (activity.length === 0) {
    return (
      <EmptyState
        title="No recent activity"
        description="Ticket updates, automations, and workspace events will be logged here."
      />
    );
  }
  return (
    <ul className="plain-list stack" style={{ gap: "10px" }}>
      {activity.map((item) => {
        const badge = item.actorType === "user" ? null : ACTOR_BADGES[item.actorType];
        return (
          <li
            key={item.id}
            className="row row--between row--top"
            style={{
              flexWrap: "nowrap",
              gap: "10px",
              paddingBottom: "10px",
              borderBottom: "1px solid var(--border-subtle)",
              fontSize: "var(--text-ui)",
            }}
          >
            <div className="stack" style={{ minWidth: 0, gap: "4px" }}>
              <div className="row" style={{ gap: "6px" }}>
                <strong>{item.actorLabel}</strong>
                {badge ? <Badge tone={badge.tone}>{badge.label}</Badge> : null}
              </div>
              <div style={{ color: "var(--fg-secondary)" }}>
                {formatEventLabel(item.eventType)}
                {item.ticketId ? (
                  <>
                    {" · "}
                    <Link to={`/inbox/${encodePathSegment(item.ticketId)}`}>Open ticket</Link>
                  </>
                ) : null}
              </div>
            </div>
            <span className="meta tabular-nums" style={{ flexShrink: 0 }}>
              {formatRelativeTime(item.createdAt)}
            </span>
          </li>
        );
      })}
    </ul>
  );
}

export function DashboardPage(): ReactElement {
  const { session, orgId } = useWorkspace();
  const settings = useOrganizationSettings(orgId).data;
  const inboxes = useActiveInboxes(orgId).data;
  const dashboardQuery = useQuery({
    queryKey: ["dashboard", orgId],
    queryFn: ({ signal }) => api<DashboardResponse>("/api/operations/dashboard", { signal }),
  });
  const workspaceName = settings?.organization.name ?? session?.organization.name ?? "Workspace";

  return (
    <Page
      title="Dashboard"
      subtitle={`Live queue totals, recent tickets, and workspace activity for ${workspaceName}.`}
      actions={
        <Button asChild variant="primary" size="sm">
          <Link to="/inbox">
            Open Inbox
            <ArrowRight size={14} aria-hidden="true" />
          </Link>
        </Button>
      }
    >
      {inboxes?.length === 0 ? (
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

      <QueryView
        query={dashboardQuery}
        errorTitle="Could not load dashboard"
        loadingLabel="Loading dashboard"
      >
        {({ kpis, recentTickets, recentActivity }) => (
          <>
            <section aria-label="Workspace key metrics" className="kpi-grid kpi-grid--five">
              {KPI_CARDS.map(({ queue, label, meta }) => (
                <Link key={queue} to={`/inbox?queue=${queue}`} className="kpi-card">
                  <KpiContent label={label} value={kpis[queue]} meta={meta} />
                </Link>
              ))}
            </section>

            <div className="dashboard-columns">
              <CardSection
                title="Recent tickets"
                aside={
                  <Link to="/inbox" className="strong" style={{ fontSize: "var(--text-ui)" }}>
                    View all
                  </Link>
                }
              >
                <RecentTickets tickets={recentTickets} />
              </CardSection>
              <CardSection title="Recent activity">
                <RecentActivity activity={recentActivity} />
              </CardSection>
            </div>
          </>
        )}
      </QueryView>
    </Page>
  );
}
