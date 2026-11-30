// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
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
} from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import { Link } from "react-router";
import { Button } from "../../components/ui";
import { api, encodePathSegment } from "../../lib/api";
import { useToast } from "../../providers/ToastProvider";
import type {
  Role,
  SavedViewRecord,
  SavedViewVisibility,
  TicketCountsResponse,
  TicketPriority,
  TicketQueue,
  TicketQueueCounts,
} from "../../types/api";
import {
  buildInboxPath,
  normalizePriority,
  normalizeQueue,
  QUEUE_DEFINITIONS,
  type InboxFilters,
} from "./constants";

interface SavedViewsListResponse {
  readonly items: readonly SavedViewRecord[];
}

interface CreateSavedViewResponse {
  readonly view: SavedViewRecord;
}

const QUEUE_ICONS: Readonly<Record<TicketQueue, ReactElement>> = {
  all: <Layers size={15} aria-hidden="true" />,
  open: <InboxIcon size={15} aria-hidden="true" />,
  overdue: <AlertTriangle size={15} aria-hidden="true" />,
  due_soon: <Clock size={15} aria-hidden="true" />,
  pending: <Hourglass size={15} aria-hidden="true" />,
  unassigned: <UserX size={15} aria-hidden="true" />,
  mine: <UserCheck size={15} aria-hidden="true" />,
  waiting: <Clock size={15} aria-hidden="true" />,
  snoozed: <Moon size={15} aria-hidden="true" />,
  resolved: <CheckCircle2 size={15} aria-hidden="true" />,
  closed: <Archive size={15} aria-hidden="true" />,
};

export interface QueueSidebarProps {
  readonly orgId: string | undefined;
  readonly currentUserId: string | undefined;
  readonly currentRole: Role | undefined;
  readonly filters: InboxFilters;
  readonly counts: TicketQueueCounts | undefined;
  readonly onApplyFilters: (next: InboxFilters) => void;
}

export function useTicketCounts(orgId: string | undefined) {
  return useQuery<TicketCountsResponse>({
    queryKey: ["ticket-counts", orgId],
    enabled: Boolean(orgId),
    queryFn: ({ signal }) =>
      api<TicketCountsResponse>("/api/tickets/counts", {
        method: "GET",
        signal,
      }),
    refetchInterval: 30_000,
  });
}

export interface CompactQueueSelectProps {
  readonly activeQueue: TicketQueue;
  readonly counts: TicketQueueCounts | undefined;
  readonly onChangeQueue: (queue: TicketQueue) => void;
}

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
      onChange={(event) => {
        onChangeQueue(normalizeQueue(event.target.value));
      }}
    >
      {QUEUE_DEFINITIONS.map((q) => {
        const count = counts?.[q.id];
        return (
          <option key={q.id} value={q.id}>
            {count !== undefined ? `${q.label} (${count})` : q.label}
          </option>
        );
      })}
    </select>
  );
}

export function QueueSidebar({
  orgId,
  currentUserId,
  currentRole,
  filters,
  counts,
  onApplyFilters,
}: QueueSidebarProps): ReactElement {
  const queryClient = useQueryClient();
  const toast = useToast();
  const [creatingView, setCreatingView] = useState(false);
  const [viewName, setViewName] = useState("");
  const [visibility, setVisibility] = useState<SavedViewVisibility>("personal");

  const isAdminOrOwner = currentRole === "admin" || currentRole === "owner";

  const viewsQuery = useQuery<SavedViewsListResponse>({
    queryKey: ["saved-views", orgId],
    enabled: Boolean(orgId),
    queryFn: ({ signal }) =>
      api<SavedViewsListResponse>("/api/operations/views", {
        method: "GET",
        signal,
      }),
  });

  const createViewMutation = useMutation<
    CreateSavedViewResponse,
    unknown,
    { readonly name: string; readonly visibility: SavedViewVisibility }
  >({
    mutationFn: (payload) =>
      api<CreateSavedViewResponse>("/api/operations/views", {
        method: "POST",
        body: {
          name: payload.name,
          visibility: payload.visibility,
          filters: {
            queue: filters.queue,
            ...(filters.priority ? { priority: filters.priority } : {}),
            ...(filters.q.trim().length > 0 ? { q: filters.q.trim() } : {}),
          },
        },
      }),
    onSuccess: () => {
      setViewName("");
      setVisibility("personal");
      setCreatingView(false);
      toast.success("Saved view created.");
      void queryClient.invalidateQueries({ queryKey: ["saved-views", orgId] });
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : "Failed to save view.");
    },
  });

  const deleteViewMutation = useMutation<void, unknown, string>({
    mutationFn: async (viewId) => {
      await api(`/api/operations/views/${encodePathSegment(viewId)}`, {
        method: "DELETE",
      });
    },
    onSuccess: () => {
      toast.success("Saved view deleted.");
      void queryClient.invalidateQueries({ queryKey: ["saved-views", orgId] });
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : "Failed to delete view.");
    },
  });

  const handleSaveView = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmed = viewName.trim();
    if (!trimmed) {
      return;
    }
    createViewMutation.mutate({
      name: trimmed,
      visibility: isAdminOrOwner ? visibility : "personal",
    });
  };

  const applySavedView = (view: SavedViewRecord) => {
    const rawQueue = typeof view.filters.queue === "string" ? view.filters.queue : "open";
    const rawPriority = typeof view.filters.priority === "string" ? view.filters.priority : "";
    const rawQuery = typeof view.filters.q === "string" ? view.filters.q : "";
    onApplyFilters({
      queue: normalizeQueue(rawQueue),
      priority: normalizePriority(rawPriority) as TicketPriority | "",
      q: rawQuery,
    });
  };

  const savedViews = viewsQuery.data?.items ?? [];

  return (
    <aside className="queue-panel" aria-label="Ticket queues and saved views">
      <nav className="queue-list" aria-label="Ticket queues">
        {QUEUE_DEFINITIONS.map((q) => {
          const isActive = filters.queue === q.id;
          const count = counts?.[q.id];
          const to = buildInboxPath(null, {
            queue: q.id,
            priority: filters.priority,
            q: filters.q,
          });
          return (
            <Link
              key={q.id}
              to={to}
              className="queue-item"
              aria-current={isActive ? "page" : undefined}
              onClick={(event) => {
                event.preventDefault();
                onApplyFilters({
                  queue: q.id,
                  priority: filters.priority,
                  q: filters.q,
                });
              }}
            >
              {QUEUE_ICONS[q.id]}
              <span>{q.label}</span>
              <span className="queue-count">{count !== undefined ? count : "—"}</span>
            </Link>
          );
        })}

        <div className="queue-divider" role="separator" />

        <div className="menu-label" id="saved-views-heading">
          Saved Views
        </div>

        {viewsQuery.isError ? (
          <div style={{ padding: "4px 8px", fontSize: "var(--text-meta)" }}>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                void viewsQuery.refetch();
              }}
            >
              Retry views
            </Button>
          </div>
        ) : savedViews.length === 0 ? (
          <div
            style={{
              padding: "4px 8px",
              fontSize: "var(--text-meta)",
              color: "var(--fg-muted)",
            }}
          >
            No saved views yet
          </div>
        ) : (
          <div role="list" aria-labelledby="saved-views-heading">
            {savedViews.map((view) => {
              const canDelete = isAdminOrOwner || view.ownerUserId === currentUserId;
              return (
                <div
                  key={view.id}
                  role="listitem"
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "2px",
                  }}
                >
                  <button
                    type="button"
                    className="queue-item"
                    style={{
                      flex: 1,
                      minWidth: 0,
                      border: 0,
                      background: "transparent",
                      textAlign: "left",
                    }}
                    onClick={() => applySavedView(view)}
                  >
                    <Bookmark size={14} aria-hidden="true" />
                    <span
                      style={{
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {view.name}
                    </span>
                    {view.visibility === "shared" ? (
                      <span className="queue-count">Team</span>
                    ) : null}
                  </button>
                  {canDelete ? (
                    <Button
                      variant="ghost"
                      size="icon"
                      aria-label={`Delete saved view ${view.name}`}
                      disabled={deleteViewMutation.isPending}
                      onClick={() => {
                        deleteViewMutation.mutate(view.id);
                      }}
                      style={{ width: "26px", minWidth: "26px", minHeight: "26px" }}
                    >
                      <Trash2 size={13} aria-hidden="true" />
                    </Button>
                  ) : null}
                </div>
              );
            })}
          </div>
        )}
      </nav>

      <div className="queue-footer">
        {creatingView ? (
          <form
            onSubmit={handleSaveView}
            style={{ display: "flex", flexDirection: "column", gap: "6px" }}
          >
            <label htmlFor="new-saved-view-name" className="sr-only">
              Saved view name
            </label>
            <input
              id="new-saved-view-name"
              type="text"
              className="input input--sm"
              placeholder="View name…"
              value={viewName}
              onChange={(event) => setViewName(event.target.value)}
              maxLength={120}
              required
            />
            {isAdminOrOwner ? (
              <select
                aria-label="View visibility"
                className="select select--sm"
                value={visibility}
                onChange={(event) =>
                  setVisibility(event.target.value === "shared" ? "shared" : "personal")
                }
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
                loading={createViewMutation.isPending}
                style={{ flex: 1 }}
              >
                Save
              </Button>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setCreatingView(false);
                  setViewName("");
                }}
              >
                Cancel
              </Button>
            </div>
          </form>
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
