// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { encodePathSegment, withQuery } from "../../lib/api";
import { PRIORITY_META } from "../../lib/labels";
import { TICKET_QUEUES, type TicketPriority, type TicketQueue } from "../../types/api";

export const QUEUE_LABELS: Readonly<Record<TicketQueue, string>> = {
  all: "All",
  open: "Open",
  overdue: "Overdue",
  due_soon: "Due Soon",
  pending: "Pending",
  unassigned: "Unassigned",
  mine: "Mine",
  waiting: "Waiting",
  snoozed: "Snoozed",
  resolved: "Resolved",
  closed: "Closed",
};
/** In display order. */
export const QUEUES = Object.keys(QUEUE_LABELS) as TicketQueue[];

export interface InboxFilters {
  readonly queue: TicketQueue;
  readonly priority: TicketPriority | "";
  readonly q: string;
}

/** Reads filters from a URL or a saved view, falling back to the open queue. */
export function parseInboxFilters(read: (name: keyof InboxFilters) => unknown): InboxFilters {
  const queue = read("queue");
  const priority = read("priority");
  const q = read("q");
  return {
    queue: TICKET_QUEUES.find((known) => known === queue) ?? "open",
    priority:
      typeof priority === "string" && Object.hasOwn(PRIORITY_META, priority)
        ? (priority as TicketPriority)
        : "",
    q: typeof q === "string" ? q : "",
  };
}

export function buildInboxPath(ticketId: string | null, filters: InboxFilters): string {
  return withQuery(ticketId ? `/inbox/${encodePathSegment(ticketId)}` : "/inbox", {
    queue: filters.queue === "open" ? "" : filters.queue,
    priority: filters.priority,
    q: filters.q.trim(),
  });
}
