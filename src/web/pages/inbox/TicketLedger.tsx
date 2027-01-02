// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { Lock, Plus, Search, Shield, X } from "lucide-react";
import {
  memo,
  useCallback,
  useEffect,
  useEffectEvent,
  useMemo,
  useState,
  type ReactElement,
  type RefObject,
} from "react";
import { Link } from "react-router";
import { Badge, StatusDot } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { EmptyState } from "../../components/ui/EmptyState";
import { QueryError } from "../../components/ui/ErrorState";
import { FormError } from "../../components/ui/Field";
import { LoadMore } from "../../components/ui/QueryView";
import { SkeletonLines } from "../../components/ui/Skeleton";
import { useAppMutation } from "../../hooks/useAppMutation";
import { useNow } from "../../hooks/useNow";
import { usePagedList } from "../../hooks/usePagedList";
import { api, getErrorMessage, withQuery } from "../../lib/api";
import { cn } from "../../lib/cn";
import { toggleItem } from "../../lib/collections";
import { formatRelativeTime, formatSlaCountdown } from "../../lib/format";
import {
  PRIORITY_META,
  PRIORITY_OPTIONS,
  SEARCH_MODE_META,
  STATUS_OPTIONS,
  type SelectOption,
} from "../../lib/labels";
import { useToast } from "../../providers/ToastProvider";
import type {
  BulkUpdateTicketsResponse,
  OrganizationMember,
  SearchEncryptionMode,
  SearchTicketsResponse,
  TicketListItem,
  TicketPriority,
  TicketQueueCounts,
  TicketStatus,
} from "../../types/api";
import { buildInboxPath, QUEUE_LABELS, type InboxFilters } from "./constants";
import { CompactQueueSelect } from "./QueueSidebar";

/** Batch limit of `POST /api/tickets/bulk`. */
const MAX_BULK_SELECTION = 20;
const SEARCH_DEBOUNCE_MS = 250;
const COLUMNS = [
  ["col-id", "ID"],
  ["col-priority", "Priority"],
  [undefined, "Subject"],
  ["col-customer", "Customer"],
  ["col-assignee", "Assignee"],
  ["col-updated", "Updated"],
] as const;

interface TicketLedgerProps {
  readonly orgId: string | undefined;
  readonly searchEncryptionMode: SearchEncryptionMode;
  readonly filters: InboxFilters;
  readonly selectedTicketId: string | null;
  readonly counts: TicketQueueCounts | undefined;
  readonly membersById: ReadonlyMap<string, OrganizationMember>;
  readonly searchInputRef: RefObject<HTMLInputElement | null>;
  readonly onChangeFilters: (next: InboxFilters) => void;
  readonly onOpenCreateDialog: () => void;
  readonly onVisibleTicketIdsChange?: (ids: readonly string[]) => void;
}

const countTickets = (count: number): string => `${count} ticket${count === 1 ? "" : "s"}`;

function isTicketUnread({ lastCustomerReplyAt, lastAgentReplyAt }: TicketListItem): boolean {
  return lastCustomerReplyAt !== null && lastCustomerReplyAt > (lastAgentReplyAt ?? 0);
}

/**
 * Text of the search box. The URL holds the query that was searched; the box keeps what was typed,
 * such as a trailing space, unless the query changes from elsewhere (saved view, browser history).
 */
function useSearchBox(filters: InboxFilters, onChangeFilters: (next: InboxFilters) => void) {
  const [box, setBox] = useState<{ text: string; urlQuery: string; submitted: string | null }>({
    text: filters.q,
    urlQuery: filters.q,
    submitted: null,
  });
  if (box.urlQuery !== filters.q) {
    setBox({
      text: filters.q === box.submitted ? box.text : filters.q,
      urlQuery: filters.q,
      submitted: null,
    });
  }

  const submit = useEffectEvent(() => {
    const query = box.text.trim();
    if (query !== filters.q.trim()) {
      setBox((prev) => ({ ...prev, submitted: query }));
      onChangeFilters({ ...filters, q: query });
    }
  });
  useEffect(() => {
    const timer = setTimeout(() => submit(), SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [box.text]);

  return [box.text, (text: string) => setBox((prev) => ({ ...prev, text }))] as const;
}

function BulkSelect<T extends string>({
  field,
  options,
  disabled,
  onSelect,
}: {
  readonly field: "status" | "priority";
  readonly options: readonly SelectOption<T>[];
  readonly disabled: boolean;
  readonly onSelect: (value: T) => void;
}): ReactElement {
  return (
    <select
      aria-label={`Bulk set ${field}`}
      className="select select--sm"
      style={{ width: "auto" }}
      // Always empty, so that picking the same value again after a failure fires `onChange`.
      value=""
      disabled={disabled}
      onChange={(event) => onSelect(event.target.value as T)}
    >
      <option value="">Set {field}…</option>
      {options.map((option) => (
        <option key={option.value} value={option.value}>
          {option.label}
        </option>
      ))}
    </select>
  );
}

interface TicketRowProps {
  readonly ticket: TicketListItem;
  readonly filters: InboxFilters;
  readonly assigneeName: string | null;
  readonly now: number;
  readonly selected: boolean;
  readonly checked: boolean;
  readonly onToggle: (ticketId: string) => void;
}

const TicketRow = memo(function TicketRow({
  ticket,
  filters,
  assigneeName,
  now,
  selected,
  checked,
  onToggle,
}: TicketRowProps): ReactElement {
  const unread = isTicketUnread(ticket);
  const priority = PRIORITY_META[ticket.priority];
  const sla = formatSlaCountdown(ticket.nextSlaDueAt, ticket.slaState, now, ticket);

  return (
    <tr
      className={cn("ticket-row", unread && "ticket-row--unread")}
      data-selected={selected ? "true" : undefined}
    >
      <td className="col-check">
        <input
          type="checkbox"
          aria-label={`Select ticket #${ticket.number}`}
          checked={checked}
          onChange={() => onToggle(ticket.id)}
        />
      </td>
      <td className="col-id">
        <div style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}>
          <StatusDot status={ticket.status} />
          <span className="ticket-number">#{ticket.number}</span>
        </div>
      </td>
      <td className="col-priority">
        <Badge tone={priority.tone}>{priority.label}</Badge>
      </td>
      <td>
        <Link
          to={buildInboxPath(ticket.id, filters)}
          className="ticket-subject-link"
          aria-current={selected ? "true" : undefined}
        >
          {unread ? <span className="sr-only">Unread: </span> : null}
          {ticket.subject}
        </Link>
        {ticket.lastMessagePreview ? (
          <div className="meta truncate">{ticket.lastMessagePreview}</div>
        ) : null}
      </td>
      <td className="col-customer">
        <div className="truncate" style={{ color: "var(--fg-secondary)" }}>
          {ticket.customerName ?? "Customer"}
        </div>
      </td>
      <td className="col-assignee">
        <div
          className="truncate"
          style={{ color: assigneeName ? "var(--fg-secondary)" : "var(--fg-muted)" }}
        >
          {assigneeName ?? "Unassigned"}
        </div>
      </td>
      <td className="col-updated">
        <div className="stack" style={{ alignItems: "flex-end", gap: "2px" }}>
          <span className="thread-msg-meta">
            {/* `now` can be older than an update that has just arrived. */}
            {formatRelativeTime(ticket.updatedAt, Math.max(now, ticket.updatedAt))}
          </span>
          {sla ? (
            <span className={cn("sla-badge", `sla-badge--${sla.tone}`)} aria-label={sla.label}>
              {sla.label}
            </span>
          ) : null}
        </div>
      </td>
    </tr>
  );
});

export function TicketLedger({
  orgId,
  searchEncryptionMode,
  filters,
  selectedTicketId,
  counts,
  membersById,
  searchInputRef,
  onChangeFilters,
  onOpenCreateDialog,
  onVisibleTicketIdsChange,
}: TicketLedgerProps): ReactElement {
  const toast = useToast();
  const now = useNow(60_000);
  const [searchText, setSearchText] = useSearchBox(filters, onChangeFilters);
  const query = filters.q.trim();
  const isSearching = query.length > 0;

  const list = usePagedList<TicketListItem>({
    queryKey: ["tickets", orgId, "list"],
    path: "/api/tickets",
    params: { queue: filters.queue, limit: "30", priority: filters.priority },
    enabled: Boolean(orgId) && !isSearching,
    pollMs: 30_000,
  });
  const search = useQuery({
    queryKey: ["tickets", orgId, "search", query],
    enabled: Boolean(orgId) && isSearching,
    queryFn: ({ signal }) =>
      api<SearchTicketsResponse>(withQuery("/api/search", { q: query, limit: "50" }), { signal }),
  });
  const source = isSearching ? search : list;

  const tickets = useMemo<readonly TicketListItem[]>(
    () =>
      isSearching
        ? (search.data?.items ?? []).filter(
            (ticket) => !filters.priority || ticket.priority === filters.priority,
          )
        : (list.data ?? []),
    [filters.priority, isSearching, list.data, search.data?.items],
  );
  const visibleTicketIds = useMemo(() => tickets.map((ticket) => ticket.id), [tickets]);
  useEffect(() => {
    onVisibleTicketIdsChange?.(visibleTicketIds);
  }, [onVisibleTicketIdsChange, visibleTicketIds]);

  // Mandatory reset rule (Spec 03 §2.3): a selection counts only for the filters it was made with,
  // and only while its tickets are listed, so that hidden tickets are never changed.
  const selectionKey = [orgId, filters.queue, filters.priority, query].join("|");
  const [selection, setSelection] = useState<{ key: string; ids: readonly string[] }>({
    key: selectionKey,
    ids: [],
  });
  if (selection.key !== selectionKey) {
    setSelection({ key: selectionKey, ids: [] });
  }
  const selectedIds = useMemo(
    () => selection.ids.filter((id) => visibleTicketIds.includes(id)),
    [selection, visibleTicketIds],
  );
  const selectTickets = (ids: readonly string[]) => setSelection({ key: selectionKey, ids });

  const bulkUpdate = useAppMutation({
    mutationFn: (patch: { readonly status?: TicketStatus; readonly priority?: TicketPriority }) =>
      api<BulkUpdateTicketsResponse>("/api/tickets/bulk", {
        method: "POST",
        body: { ticketIds: selectedIds, ...patch },
      }),
    onSuccess: ({ updatedCount, skippedIds }) => {
      selectTickets(skippedIds);
      const updated = `Updated ${countTickets(updatedCount)}.`;
      if (skippedIds.length > 0) {
        const skipped = `${countTickets(skippedIds.length)} skipped because of another change`;
        toast.error(`${updated} ${skipped}; try again.`);
      } else {
        toast.success(updated);
      }
    },
    invalidate: [
      ["tickets"],
      ["ticket-counts"],
      ["dashboard"],
      ["conversation", orgId, selectedTicketId],
    ],
    errorFallback: "Bulk update failed.",
  });

  const toggleTicket = useCallback(
    (ticketId: string) => {
      const ids = toggleItem(selectedIds, ticketId);
      if (ids.length > MAX_BULK_SELECTION) {
        toast.info(`Bulk selection is capped at ${MAX_BULK_SELECTION} tickets.`);
      } else {
        setSelection({ key: selectionKey, ids });
      }
    },
    [selectedIds, selectionKey, toast],
  );

  const toggleAll = () => {
    if (selectedIds.length > 0) {
      selectTickets([]);
      return;
    }
    if (visibleTicketIds.length > MAX_BULK_SELECTION) {
      toast.info(`Selected the first ${MAX_BULK_SELECTION} tickets (maximum batch size).`);
    }
    selectTickets(visibleTicketIds.slice(0, MAX_BULK_SELECTION));
  };

  const assigneeName = ({ assignedUserId }: TicketListItem): string | null =>
    assignedUserId && (membersById.get(assignedUserId)?.name ?? "Assigned");

  const resetSearch = (next: Partial<InboxFilters>) => {
    setSearchText("");
    onChangeFilters({ ...filters, q: "", ...next });
  };

  const headerCount = isSearching ? tickets.length : counts?.[filters.queue];
  const searchMode = search.data?.mode ?? searchEncryptionMode;
  const searchMeta = SEARCH_MODE_META[searchMode];

  return (
    <section className="ticket-ledger" aria-label="Ticket list">
      <header className="ledger-header">
        <div className="ledger-title-group">
          <CompactQueueSelect
            activeQueue={filters.queue}
            counts={counts}
            onChangeQueue={(queue) => onChangeFilters({ ...filters, queue })}
          />
          <h1 className="ledger-title">{QUEUE_LABELS[filters.queue]}</h1>
          {headerCount !== undefined ? (
            <Badge aria-label={`${headerCount} tickets`}>{headerCount}</Badge>
          ) : null}
        </div>
        <Button variant="primary" size="sm" onClick={onOpenCreateDialog}>
          <Plus size={14} aria-hidden="true" />
          New ticket
        </Button>
      </header>

      {selectedIds.length > 0 ? (
        <div className="bulk-bar" role="region" aria-label="Bulk ticket actions">
          <span>
            {selectedIds.length} selected (max {MAX_BULK_SELECTION})
          </span>
          <div className="row">
            <BulkSelect
              field="status"
              options={STATUS_OPTIONS}
              disabled={bulkUpdate.isPending}
              onSelect={(status) => bulkUpdate.mutate({ status })}
            />
            <BulkSelect
              field="priority"
              options={PRIORITY_OPTIONS}
              disabled={bulkUpdate.isPending}
              onSelect={(priority) => bulkUpdate.mutate({ priority })}
            />
            <Button
              variant="ghost"
              size="sm"
              disabled={bulkUpdate.isPending}
              onClick={() => selectTickets([])}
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
              value={searchText}
              onChange={(event) => setSearchText(event.target.value)}
            />
            {searchText.length > 0 ? (
              <button
                type="button"
                className="btn btn--ghost btn--icon"
                aria-label="Clear search"
                style={{ width: "24px", minWidth: "24px", minHeight: "24px", border: 0 }}
                onClick={() => resetSearch({})}
              >
                <X size={13} aria-hidden="true" />
              </button>
            ) : (
              <kbd aria-hidden="true">/</kbd>
            )}
            <span
              className={cn("search-mode-pill", `search-mode-pill--${searchMeta.variant}`)}
              title={searchMeta.hint}
            >
              {searchMode === "metadata_only" ? (
                <Shield size={11} aria-hidden="true" />
              ) : searchMode === "blind_tokens" ? (
                <Lock size={11} aria-hidden="true" />
              ) : null}
              {searchMeta.label}
            </span>
          </div>

          <select
            aria-label="Filter by priority"
            className="select select--sm"
            style={{ width: "auto", minWidth: "110px" }}
            value={filters.priority}
            onChange={(event) =>
              onChangeFilters({ ...filters, priority: event.target.value as TicketPriority | "" })
            }
          >
            <option value="">All priorities</option>
            {PRIORITY_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </div>
      )}

      <div className="ledger-scroll">
        {source.data === undefined ? (
          <div style={{ padding: "16px" }}>
            {source.isError ? (
              <QueryError title="Failed to load tickets" query={source} />
            ) : (
              <SkeletonLines lines={6} height={36} />
            )}
          </div>
        ) : (
          <>
            <FormError
              message={source.isError ? getErrorMessage(source.error) : null}
              style={{ margin: "12px 16px" }}
            />
            {tickets.length === 0 ? (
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
                        onClick={() => resetSearch({ priority: "" })}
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
              <table className="ticket-table">
                <thead>
                  <tr>
                    <th className="col-check" scope="col">
                      <input
                        type="checkbox"
                        aria-label="Select visible tickets"
                        checked={selectedIds.length >= Math.min(tickets.length, MAX_BULK_SELECTION)}
                        onChange={toggleAll}
                      />
                    </th>
                    {COLUMNS.map(([className, label]) => (
                      <th key={label} className={className} scope="col">
                        {label}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {tickets.map((ticket) => (
                    <TicketRow
                      key={ticket.id}
                      ticket={ticket}
                      filters={filters}
                      assigneeName={assigneeName(ticket)}
                      now={now}
                      selected={ticket.id === selectedTicketId}
                      checked={selectedIds.includes(ticket.id)}
                      onToggle={toggleTicket}
                    />
                  ))}
                </tbody>
              </table>
            )}
            {isSearching ? null : (
              <LoadMore
                list={list}
                label="Load more tickets"
                variant="ghost"
                style={{ padding: "12px 16px" }}
              />
            )}
          </>
        )}
      </div>
    </section>
  );
}
