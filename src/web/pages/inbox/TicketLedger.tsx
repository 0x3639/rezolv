// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Lock, Plus, Search, Shield, X } from "lucide-react";
import { useEffect, useMemo, useState, type ReactElement, type RefObject } from "react";
import { Link } from "react-router";
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  SkeletonLines,
  StatusDot,
} from "../../components/ui";
import { api } from "../../lib/api";
import { cn } from "../../lib/cn";
import { formatRelativeTime, formatSlaCountdown } from "../../lib/format";
import { useToast } from "../../providers/ToastProvider";
import type {
  BulkUpdateTicketsResponse,
  CustomerRecord,
  OrganizationMember,
  PaginatedResponse,
  SearchEncryptionMode,
  SearchTicketsResponse,
  TicketPriority,
  TicketQueue,
  TicketQueueCounts,
  TicketRecord,
  TicketStatus,
} from "../../types/api";
import {
  buildInboxPath,
  MAX_BULK_SELECTION,
  normalizePriority,
  PRIORITY_MAP,
  QUEUE_DEFINITIONS,
  SEARCH_MODE_META,
  TICKET_PRIORITY_OPTIONS,
  TICKET_STATUS_OPTIONS,
  type InboxFilters,
} from "./constants";
import { CompactQueueSelect } from "./QueueSidebar";

const TICKET_PAGE_SIZE = 30;
const SEARCH_DEBOUNCE_MS = 250;

export interface TicketLedgerProps {
  readonly orgId: string | undefined;
  readonly searchEncryptionMode: SearchEncryptionMode;
  readonly filters: InboxFilters;
  readonly selectedTicketId: string | null;
  readonly counts: TicketQueueCounts | undefined;
  readonly membersById: ReadonlyMap<string, OrganizationMember>;
  readonly customersById: ReadonlyMap<string, CustomerRecord>;
  readonly searchInputRef: RefObject<HTMLInputElement | null>;
  readonly onChangeFilters: (next: InboxFilters) => void;
  readonly onSelectTicket: (ticketId: string) => void;
  readonly onOpenCreateDialog: () => void;
  readonly onVisibleTicketIdsChange?: (ids: readonly string[]) => void;
}

function isTicketUnread(ticket: TicketRecord): boolean {
  if (ticket.lastCustomerReplyAt === null) {
    return false;
  }
  if (ticket.lastAgentReplyAt === null) {
    return true;
  }
  return ticket.lastCustomerReplyAt > ticket.lastAgentReplyAt;
}

export function TicketLedger({
  orgId,
  searchEncryptionMode,
  filters,
  selectedTicketId,
  counts,
  membersById,
  customersById,
  searchInputRef,
  onChangeFilters,
  onSelectTicket,
  onOpenCreateDialog,
  onVisibleTicketIdsChange,
}: TicketLedgerProps): ReactElement {
  const queryClient = useQueryClient();
  const toast = useToast();

  // Local input mirrors URL `filters.q` with 250ms debounce to backend search
  const [searchDraftState, setSearchDraftState] = useState<{
    readonly syncedUrlQ: string;
    readonly value: string;
  }>({
    syncedUrlQ: filters.q,
    value: filters.q,
  });

  if (searchDraftState.syncedUrlQ !== filters.q) {
    setSearchDraftState({ syncedUrlQ: filters.q, value: filters.q });
  }

  const [debouncedQuery, setDebouncedQuery] = useState(filters.q.trim());

  useEffect(() => {
    const timer = setTimeout(() => {
      const trimmed = searchDraftState.value.trim();
      setDebouncedQuery(trimmed);
      if (trimmed !== filters.q.trim()) {
        onChangeFilters({ ...filters, q: trimmed });
      }
    }, SEARCH_DEBOUNCE_MS);
    return () => {
      clearTimeout(timer);
    };
  }, [filters, onChangeFilters, searchDraftState.value]);

  const isSearching = debouncedQuery.length > 0;

  // Mandatory Bulk Selection Reset Rule (Spec 03 §2.3):
  // Clear `selectedIds` synchronously whenever orgId, queue, priority, or search changes!
  const filterResetKey = `${orgId ?? ""}|${filters.queue}|${filters.priority}|${debouncedQuery}`;
  const [bulkSelectionState, setBulkSelectionState] = useState<{
    readonly resetKey: string;
    readonly ids: readonly string[];
  }>({
    resetKey: filterResetKey,
    ids: [],
  });

  if (bulkSelectionState.resetKey !== filterResetKey) {
    setBulkSelectionState({ resetKey: filterResetKey, ids: [] });
  }

  const selectedBulkIds = bulkSelectionState.ids;
  const selectedBulkSet = useMemo(() => new Set(selectedBulkIds), [selectedBulkIds]);

  const listQuery = useInfiniteQuery<PaginatedResponse<TicketRecord>>({
    queryKey: [
      "tickets",
      orgId,
      { queue: filters.queue, priority: filters.priority, mode: "list" },
    ],
    enabled: Boolean(orgId) && !isSearching,
    initialPageParam: undefined as string | undefined,
    queryFn: async ({ pageParam, signal }) => {
      const params = new URLSearchParams();
      params.set("queue", filters.queue);
      params.set("limit", String(TICKET_PAGE_SIZE));
      if (filters.priority) {
        params.set("priority", filters.priority);
      }
      if (typeof pageParam === "string" && pageParam.length > 0) {
        params.set("cursor", pageParam);
      }
      return api<PaginatedResponse<TicketRecord>>(`/api/tickets?${params.toString()}`, {
        method: "GET",
        signal,
      });
    },
    getNextPageParam: (lastPage) =>
      lastPage.hasMore && lastPage.nextCursor ? lastPage.nextCursor : undefined,
    // Bounded polling: avoid multi-page polling amplification when user paged deeply (Spec 03 §3.2)
    refetchInterval: (query) => {
      const pageCount = query.state.data?.pages.length ?? 0;
      return pageCount > 1 ? false : 30_000;
    },
  });

  const searchQuery = useQuery<SearchTicketsResponse>({
    queryKey: [
      "tickets",
      orgId,
      { queue: filters.queue, priority: filters.priority, q: debouncedQuery, mode: "search" },
    ],
    enabled: Boolean(orgId) && isSearching,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams();
      params.set("q", debouncedQuery);
      params.set("limit", "50");
      return api<SearchTicketsResponse>(`/api/search?${params.toString()}`, {
        method: "GET",
        signal,
      });
    },
  });

  // Deduplicate tickets across cursor boundaries
  const tickets = useMemo<readonly TicketRecord[]>(() => {
    const rawItems: TicketRecord[] = [];
    if (isSearching) {
      const items = searchQuery.data?.items ?? [];
      for (const item of items) {
        if (filters.priority && item.priority !== filters.priority) {
          continue;
        }
        rawItems.push(item);
      }
    } else {
      for (const page of listQuery.data?.pages ?? []) {
        for (const item of page.items) {
          rawItems.push(item);
        }
      }
    }
    const seen = new Set<string>();
    const deduped: TicketRecord[] = [];
    for (const item of rawItems) {
      if (seen.has(item.id)) {
        continue;
      }
      seen.add(item.id);
      deduped.push(item);
    }
    return deduped;
  }, [filters.priority, isSearching, listQuery.data?.pages, searchQuery.data?.items]);

  const visibleTicketIds = useMemo(() => tickets.map((t) => t.id), [tickets]);

  useEffect(() => {
    onVisibleTicketIdsChange?.(visibleTicketIds);
  }, [onVisibleTicketIdsChange, visibleTicketIds]);

  const bulkMutation = useMutation<
    BulkUpdateTicketsResponse,
    unknown,
    { readonly status?: TicketStatus; readonly priority?: TicketPriority }
  >({
    mutationFn: async (patch) => {
      const ticketIds = selectedBulkIds.slice(0, MAX_BULK_SELECTION);
      return api<BulkUpdateTicketsResponse>("/api/tickets/bulk", {
        method: "POST",
        body: {
          ticketIds,
          ...patch,
        },
      });
    },
    onSuccess: (res) => {
      setBulkSelectionState({ resetKey: filterResetKey, ids: [] });
      toast.success(`Updated ${res.updatedCount} ticket${res.updatedCount === 1 ? "" : "s"}.`);
      void queryClient.invalidateQueries({ queryKey: ["tickets"] });
      void queryClient.invalidateQueries({ queryKey: ["ticket-counts"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
      if (selectedTicketId) {
        void queryClient.invalidateQueries({
          queryKey: ["conversation", orgId, selectedTicketId],
        });
      }
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : "Bulk update failed.");
    },
  });

  const toggleTicketSelection = (ticketId: string) => {
    setBulkSelectionState((prev) => {
      const current = prev.resetKey === filterResetKey ? prev.ids : [];
      if (current.includes(ticketId)) {
        return {
          resetKey: filterResetKey,
          ids: current.filter((id) => id !== ticketId),
        };
      }
      if (current.length >= MAX_BULK_SELECTION) {
        toast.info(`Bulk selection is capped at ${MAX_BULK_SELECTION} tickets.`);
        return { resetKey: filterResetKey, ids: current };
      }
      return {
        resetKey: filterResetKey,
        ids: [...current, ticketId],
      };
    });
  };

  const toggleSelectAllVisible = () => {
    if (selectedBulkIds.length > 0) {
      setBulkSelectionState({ resetKey: filterResetKey, ids: [] });
      return;
    }
    const capped = visibleTicketIds.slice(0, MAX_BULK_SELECTION);
    if (visibleTicketIds.length > MAX_BULK_SELECTION) {
      toast.info(`Selected the first ${MAX_BULK_SELECTION} tickets (maximum batch size).`);
    }
    setBulkSelectionState({ resetKey: filterResetKey, ids: capped });
  };

  const activeQueueDef =
    QUEUE_DEFINITIONS.find((q) => q.id === filters.queue) ?? QUEUE_DEFINITIONS[1]!;
  const headerCount = isSearching ? tickets.length : counts?.[filters.queue];
  const activeSearchMode = searchQuery.data?.mode ?? searchEncryptionMode;
  const searchMeta = SEARCH_MODE_META[activeSearchMode];

  const isLoading = isSearching ? searchQuery.isLoading : listQuery.isLoading;
  const isError = isSearching ? searchQuery.isError : listQuery.isError;
  const loadError = isSearching ? searchQuery.error : listQuery.error;

  const allSelected =
    tickets.length > 0 && selectedBulkIds.length >= Math.min(tickets.length, MAX_BULK_SELECTION);

  return (
    <section className="ticket-ledger" aria-label="Ticket list">
      <header className="ledger-header">
        <div className="ledger-title-group">
          <CompactQueueSelect
            activeQueue={filters.queue}
            counts={counts}
            onChangeQueue={(queue: TicketQueue) => {
              onChangeFilters({ ...filters, queue });
            }}
          />
          <h1 className="ledger-title">{activeQueueDef.label}</h1>
          {headerCount !== undefined ? (
            <Badge tone="neutral" aria-label={`${headerCount} tickets`}>
              {headerCount}
            </Badge>
          ) : null}
        </div>
        <Button variant="primary" size="sm" onClick={onOpenCreateDialog}>
          <Plus size={14} aria-hidden="true" />
          New ticket
        </Button>
      </header>

      {selectedBulkIds.length > 0 ? (
        <div className="bulk-bar" role="region" aria-label="Bulk ticket actions">
          <span>
            {selectedBulkIds.length} selected (max {MAX_BULK_SELECTION})
          </span>
          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
            <select
              aria-label="Bulk set status"
              className="select select--sm"
              style={{ width: "auto" }}
              value=""
              disabled={bulkMutation.isPending}
              onChange={(event) => {
                const status = event.target.value as TicketStatus | "";
                if (!status) {
                  return;
                }
                bulkMutation.mutate({ status });
              }}
            >
              <option value="">Set status…</option>
              {TICKET_STATUS_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <select
              aria-label="Bulk set priority"
              className="select select--sm"
              style={{ width: "auto" }}
              value=""
              disabled={bulkMutation.isPending}
              onChange={(event) => {
                const priority = normalizePriority(event.target.value);
                if (!priority) {
                  return;
                }
                bulkMutation.mutate({ priority });
              }}
            >
              <option value="">Set priority…</option>
              {TICKET_PRIORITY_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <Button
              variant="ghost"
              size="sm"
              disabled={bulkMutation.isPending}
              onClick={() => setBulkSelectionState({ resetKey: filterResetKey, ids: [] })}
            >
              Clear
            </Button>
          </div>
        </div>
      ) : (
        <div className="ledger-toolbar">
          <div className="search-field" title={searchMeta.hint}>
            <Search
              size={14}
              aria-hidden="true"
              style={{ color: "var(--fg-muted)", flexShrink: 0 }}
            />
            <input
              ref={searchInputRef}
              type="search"
              aria-label="Search tickets"
              placeholder={searchMeta.placeholder}
              value={searchDraftState.value}
              onChange={(event) => {
                setSearchDraftState({
                  syncedUrlQ: filters.q,
                  value: event.target.value,
                });
              }}
            />
            {searchDraftState.value.length > 0 ? (
              <button
                type="button"
                className="btn btn--ghost btn--icon"
                aria-label="Clear search"
                style={{ width: "24px", minWidth: "24px", minHeight: "24px", border: 0 }}
                onClick={() => {
                  setSearchDraftState({ syncedUrlQ: "", value: "" });
                  setDebouncedQuery("");
                  onChangeFilters({ ...filters, q: "" });
                }}
              >
                <X size={13} aria-hidden="true" />
              </button>
            ) : (
              <kbd aria-hidden="true">/</kbd>
            )}
            <span
              className={cn("search-mode-pill", `search-mode-pill--${searchMeta.pillVariant}`)}
              title={searchMeta.hint}
            >
              {activeSearchMode === "metadata_only" ? (
                <Shield size={11} aria-hidden="true" />
              ) : activeSearchMode === "blind_tokens" ? (
                <Lock size={11} aria-hidden="true" />
              ) : null}
              {searchMeta.pillLabel}
            </span>
          </div>

          <select
            aria-label="Filter by priority"
            className="select select--sm"
            style={{ width: "auto", minWidth: "110px" }}
            value={filters.priority}
            onChange={(event) => {
              onChangeFilters({
                ...filters,
                priority: normalizePriority(event.target.value),
              });
            }}
          >
            <option value="">All priorities</option>
            {TICKET_PRIORITY_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>
      )}

      <div className="ledger-scroll">
        {isLoading ? (
          <div style={{ padding: "16px" }}>
            <SkeletonLines lines={6} height={36} />
          </div>
        ) : isError ? (
          <div style={{ padding: "16px" }}>
            <ErrorState
              title="Failed to load tickets"
              error={loadError}
              onRetry={() => {
                if (isSearching) {
                  void searchQuery.refetch();
                } else {
                  void listQuery.refetch();
                }
              }}
            />
          </div>
        ) : tickets.length === 0 ? (
          <div style={{ padding: "16px" }}>
            <EmptyState
              title={isSearching ? "No matching tickets" : "No tickets in this queue"}
              description={
                isSearching
                  ? searchMeta.hint
                  : "Tickets matching the active queue and priority filter will appear here."
              }
              action={
                isSearching || filters.priority ? (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      setSearchDraftState({ syncedUrlQ: "", value: "" });
                      setDebouncedQuery("");
                      onChangeFilters({ queue: filters.queue, priority: "", q: "" });
                    }}
                  >
                    Reset filters
                  </Button>
                ) : (
                  <Button variant="primary" size="sm" onClick={onOpenCreateDialog}>
                    Create ticket
                  </Button>
                )
              }
            />
          </div>
        ) : (
          <>
            <table className="ticket-table">
              <thead>
                <tr>
                  <th className="col-check" scope="col">
                    <input
                      type="checkbox"
                      aria-label="Select visible tickets"
                      checked={allSelected}
                      onChange={toggleSelectAllVisible}
                    />
                  </th>
                  <th className="col-id" scope="col">
                    ID
                  </th>
                  <th className="col-priority" scope="col">
                    Priority
                  </th>
                  <th scope="col">Subject</th>
                  <th className="col-customer" scope="col">
                    Customer
                  </th>
                  <th className="col-assignee" scope="col">
                    Assignee
                  </th>
                  <th className="col-updated" scope="col">
                    Updated
                  </th>
                </tr>
              </thead>
              <tbody>
                {tickets.map((ticket) => {
                  const isSelected = ticket.id === selectedTicketId;
                  const isChecked = selectedBulkSet.has(ticket.id);
                  const unread = isTicketUnread(ticket);
                  const priorityInfo = PRIORITY_MAP[ticket.priority];
                  const customer = customersById.get(ticket.customerId);
                  const assignee = ticket.assignedUserId
                    ? membersById.get(ticket.assignedUserId)
                    : undefined;
                  const sla = formatSlaCountdown(ticket.nextSlaDueAt, ticket.slaState, undefined, {
                    snoozedUntil: ticket.snoozedUntil,
                    firstResponseAt: ticket.firstResponseAt,
                    nextSlaKind: ticket.nextSlaKind,
                  });
                  const ticketPath = buildInboxPath(ticket.id, filters);

                  return (
                    <tr
                      key={ticket.id}
                      className={cn("ticket-row", unread && "ticket-row--unread")}
                      data-selected={isSelected ? "true" : undefined}
                    >
                      <td className="col-check">
                        <input
                          type="checkbox"
                          aria-label={`Select ticket #${ticket.number}`}
                          checked={isChecked}
                          onChange={() => toggleTicketSelection(ticket.id)}
                        />
                      </td>
                      <td className="col-id">
                        <div style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}>
                          <StatusDot status={ticket.status} />
                          <span className="ticket-number">#{ticket.number}</span>
                        </div>
                      </td>
                      <td className="col-priority">
                        <Badge tone={priorityInfo.tone}>{priorityInfo.label}</Badge>
                      </td>
                      <td>
                        <Link
                          to={ticketPath}
                          className="ticket-subject-link"
                          aria-current={isSelected ? "true" : undefined}
                          onClick={(event) => {
                            event.preventDefault();
                            onSelectTicket(ticket.id);
                          }}
                        >
                          {unread ? <span className="sr-only">Unread: </span> : null}
                          {ticket.subject}
                        </Link>
                        {ticket.lastMessagePreview ? (
                          <div
                            style={{
                              fontSize: "var(--text-meta)",
                              color: "var(--fg-muted)",
                              overflow: "hidden",
                              textOverflow: "ellipsis",
                              whiteSpace: "nowrap",
                            }}
                          >
                            {ticket.lastMessagePreview}
                          </div>
                        ) : null}
                      </td>
                      <td className="col-customer">
                        <span
                          style={{
                            display: "block",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                            color: "var(--fg-secondary)",
                          }}
                        >
                          {customer?.name ?? customer?.email ?? "Customer"}
                        </span>
                      </td>
                      <td className="col-assignee">
                        <span
                          style={{
                            display: "block",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                            color: assignee ? "var(--fg-secondary)" : "var(--fg-muted)",
                          }}
                        >
                          {assignee ? assignee.name : "Unassigned"}
                        </span>
                      </td>
                      <td className="col-updated">
                        <div
                          style={{
                            display: "flex",
                            flexDirection: "column",
                            alignItems: "flex-end",
                            gap: "2px",
                          }}
                        >
                          <span className="thread-msg-meta">
                            {formatRelativeTime(ticket.updatedAt)}
                          </span>
                          {sla ? (
                            <span
                              className={cn("sla-badge", `sla-badge--${sla.tone}`)}
                              aria-label={sla.label}
                            >
                              {sla.label}
                            </span>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>

            {!isSearching && listQuery.isFetchNextPageError ? (
              <div style={{ padding: "12px 16px", textAlign: "center" }}>
                <ErrorState
                  title="Could not load more tickets"
                  error={listQuery.error}
                  onRetry={() => {
                    void listQuery.fetchNextPage();
                  }}
                  retryLabel="Retry loading more"
                />
              </div>
            ) : !isSearching && listQuery.hasNextPage ? (
              <div style={{ padding: "12px 16px", textAlign: "center" }}>
                <Button
                  variant="ghost"
                  size="sm"
                  loading={listQuery.isFetchingNextPage}
                  onClick={() => {
                    void listQuery.fetchNextPage();
                  }}
                >
                  Load more tickets
                </Button>
              </div>
            ) : null}
          </>
        )}
      </div>
    </section>
  );
}
