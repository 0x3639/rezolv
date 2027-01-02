// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  Archive,
  Bookmark,
  CheckCircle2,
  Clock,
  Hourglass,
  Inbox as InboxIcon,
  Layers,
  Moon,
  Plus,
  Trash2,
  UserCheck,
  UserX,
  type LucideIcon,
} from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import { Link } from "react-router";
import { Button } from "../../components/ui/Button";
import { useAppMutation } from "../../hooks/useAppMutation";
import { useSavedViews } from "../../hooks/useWorkspaceData";
import { api, encodePathSegment } from "../../lib/api";
import type {
  Role,
  SavedViewRecord,
  SavedViewVisibility,
  TicketCountsResponse,
  TicketQueue,
  TicketQueueCounts,
} from "../../types/api";
import {
  buildInboxPath,
  parseInboxFilters,
  QUEUE_LABELS,
  QUEUES,
  type InboxFilters,
} from "./constants";

const QUEUE_ICONS: Readonly<Record<TicketQueue, LucideIcon>> = {
  all: Layers,
  open: InboxIcon,
  overdue: AlertTriangle,
  due_soon: Clock,
  pending: Hourglass,
  unassigned: UserX,
  mine: UserCheck,
  waiting: Clock,
  snoozed: Moon,
  resolved: CheckCircle2,
  closed: Archive,
};

export function useTicketCounts(orgId: string | undefined): TicketQueueCounts | undefined {
  const query = useQuery({
    queryKey: ["ticket-counts", orgId],
    enabled: Boolean(orgId),
    queryFn: ({ signal }) => api<TicketCountsResponse>("/api/tickets/counts", { signal }),
    refetchInterval: 30_000,
  });
  return query.data?.counts;
}

interface CompactQueueSelectProps {
  readonly activeQueue: TicketQueue;
  readonly counts: TicketQueueCounts | undefined;
  readonly onChangeQueue: (queue: TicketQueue) => void;
}

/** Stands in for the sidebar on narrow screens. */
export function CompactQueueSelect({
  activeQueue,
  counts,
  onChangeQueue,
}: CompactQueueSelectProps): ReactElement {
  return (
    <select
      aria-label="Select ticket queue"
      className="select select--sm queue-select-compact"
      value={activeQueue}
      onChange={(event) => onChangeQueue(event.target.value as TicketQueue)}
    >
      {QUEUES.map((queue) => (
        <option key={queue} value={queue}>
          {counts ? `${QUEUE_LABELS[queue]} (${counts[queue]})` : QUEUE_LABELS[queue]}
        </option>
      ))}
    </select>
  );
}

function SaveViewForm({
  filters,
  canShare,
  onClose,
}: {
  readonly filters: InboxFilters;
  readonly canShare: boolean;
  readonly onClose: () => void;
}): ReactElement {
  const [name, setName] = useState("");
  const [visibility, setVisibility] = useState<SavedViewVisibility>("personal");

  const create = useAppMutation({
    mutationFn: () =>
      api("/api/operations/views", {
        method: "POST",
        body: {
          name: name.trim(),
          visibility,
          filters: {
            queue: filters.queue,
            ...(filters.priority ? { priority: filters.priority } : {}),
            ...(filters.q.trim() ? { q: filters.q.trim() } : {}),
          },
        },
      }),
    onSuccess: onClose,
    invalidate: [["saved-views"]],
    success: "Saved view created.",
    errorFallback: "Failed to save view.",
  });

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (name.trim()) {
      create.mutate();
    }
  };

  return (
    <form onSubmit={handleSubmit} className="stack" style={{ gap: "6px" }}>
      <label htmlFor="new-saved-view-name" className="sr-only">
        Saved view name
      </label>
      <input
        id="new-saved-view-name"
        type="text"
        className="input input--sm"
        placeholder="View name…"
        value={name}
        onChange={(event) => setName(event.target.value)}
        maxLength={120}
        required
      />
      {canShare ? (
        <select
          aria-label="View visibility"
          className="select select--sm"
          value={visibility}
          onChange={(event) => setVisibility(event.target.value as SavedViewVisibility)}
        >
          <option value="personal">Personal</option>
          <option value="shared">Shared with team</option>
        </select>
      ) : null}
      <div style={{ display: "flex", gap: "4px" }}>
        <Button
          type="submit"
          variant="primary"
          size="sm"
          loading={create.isPending}
          style={{ flex: 1 }}
        >
          Save
        </Button>
        <Button variant="ghost" size="sm" onClick={onClose}>
          Cancel
        </Button>
      </div>
    </form>
  );
}

interface QueueSidebarProps {
  readonly orgId: string | undefined;
  readonly currentUserId: string | undefined;
  readonly currentRole: Role | undefined;
  readonly filters: InboxFilters;
  readonly selectedTicketId: string | null;
  readonly counts: TicketQueueCounts | undefined;
  readonly onApplyFilters: (next: InboxFilters) => void;
}

export function QueueSidebar({
  orgId,
  currentUserId,
  currentRole,
  filters,
  selectedTicketId,
  counts,
  onApplyFilters,
}: QueueSidebarProps): ReactElement {
  const [creatingView, setCreatingView] = useState(false);
  const isAdminOrOwner = currentRole === "admin" || currentRole === "owner";
  const viewsQuery = useSavedViews(orgId);
  const savedViews = viewsQuery.data ?? [];

  const deleteView = useAppMutation({
    mutationFn: ({ id }: SavedViewRecord) =>
      api(`/api/operations/views/${encodePathSegment(id)}`, { method: "DELETE" }),
    invalidate: [["saved-views"]],
    success: "Saved view deleted.",
    errorFallback: "Failed to delete view.",
  });

  return (
    <aside className="queue-panel" aria-label="Ticket queues and saved views">
      <nav className="queue-list" aria-label="Ticket queues">
        {QUEUES.map((queue) => {
          const Icon = QUEUE_ICONS[queue];
          return (
            <Link
              key={queue}
              to={buildInboxPath(selectedTicketId, { ...filters, queue })}
              className="queue-item"
              aria-current={filters.queue === queue ? "page" : undefined}
            >
              <Icon size={15} aria-hidden="true" />
              <span>{QUEUE_LABELS[queue]}</span>
              <span className="queue-count">{counts?.[queue] ?? "—"}</span>
            </Link>
          );
        })}

        <div className="queue-divider" role="separator" />

        <div className="menu-label" id="saved-views-heading">
          Saved Views
        </div>

        {viewsQuery.isError ? (
          <div style={{ padding: "4px 8px" }}>
            <Button variant="ghost" size="sm" onClick={() => void viewsQuery.refetch()}>
              Retry views
            </Button>
          </div>
        ) : savedViews.length === 0 ? (
          <div className="meta" style={{ padding: "4px 8px" }}>
            No saved views yet
          </div>
        ) : (
          <div role="list" aria-labelledby="saved-views-heading">
            {savedViews.map((view) => (
              <div
                key={view.id}
                role="listitem"
                style={{ display: "flex", alignItems: "center", gap: "2px" }}
              >
                <button
                  type="button"
                  className="queue-item"
                  style={{ flex: 1, minWidth: 0, textAlign: "left" }}
                  onClick={() => onApplyFilters(parseInboxFilters((name) => view.filters[name]))}
                >
                  <Bookmark size={14} aria-hidden="true" />
                  <span className="truncate">{view.name}</span>
                  {view.visibility === "shared" ? <span className="queue-count">Team</span> : null}
                </button>
                {isAdminOrOwner || view.ownerUserId === currentUserId ? (
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={`Delete saved view ${view.name}`}
                    disabled={deleteView.isPending}
                    onClick={() => deleteView.mutate(view)}
                    style={{ width: "26px", minWidth: "26px", minHeight: "26px" }}
                  >
                    <Trash2 size={13} aria-hidden="true" />
                  </Button>
                ) : null}
              </div>
            ))}
          </div>
        )}
      </nav>

      <div className="queue-footer">
        {creatingView ? (
          <SaveViewForm
            filters={filters}
            canShare={isAdminOrOwner}
            onClose={() => setCreatingView(false)}
          />
        ) : (
          <Button variant="ghost" size="sm" fullWidth onClick={() => setCreatingView(true)}>
            <Plus size={14} aria-hidden="true" />
            Save this view
          </Button>
        )}
      </div>
    </aside>
  );
}
