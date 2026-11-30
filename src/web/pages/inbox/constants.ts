// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import type { BadgeTone } from "../../components/ui";
import {
  TICKET_QUEUES,
  type SearchEncryptionMode,
  type TicketPriority,
  type TicketQueue,
  type TicketStatus,
} from "../../types/api";

export const MAX_BULK_SELECTION = 20;

export interface QueueDefinition {
  readonly id: TicketQueue;
  readonly label: string;
}

export const QUEUE_DEFINITIONS: readonly QueueDefinition[] = [
  { id: "all", label: "All" },
  { id: "open", label: "Open" },
  { id: "overdue", label: "Overdue" },
  { id: "due_soon", label: "Due Soon" },
  { id: "pending", label: "Pending" },
  { id: "unassigned", label: "Unassigned" },
  { id: "mine", label: "Mine" },
  { id: "waiting", label: "Waiting" },
  { id: "snoozed", label: "Snoozed" },
  { id: "resolved", label: "Resolved" },
  { id: "closed", label: "Closed" },
];

export const VALID_QUEUE_SET = new Set<string>(TICKET_QUEUES);

export function normalizeQueue(raw: string | null | undefined): TicketQueue {
  if (raw && VALID_QUEUE_SET.has(raw)) {
    return raw as TicketQueue;
  }
  return "open";
}

export const TICKET_PRIORITY_OPTIONS: readonly {
  readonly value: TicketPriority;
  readonly label: string;
  readonly tone: BadgeTone;
}[] = [
  { value: "urgent", label: "Urgent", tone: "red" },
  { value: "high", label: "High", tone: "amber" },
  { value: "normal", label: "Normal", tone: "neutral" },
  { value: "low", label: "Low", tone: "green" },
];

export const PRIORITY_MAP: Readonly<
  Record<TicketPriority, { readonly label: string; readonly tone: BadgeTone }>
> = {
  urgent: { label: "Urgent", tone: "red" },
  high: { label: "High", tone: "amber" },
  normal: { label: "Normal", tone: "neutral" },
  low: { label: "Low", tone: "green" },
};

export function normalizePriority(raw: string | null | undefined): TicketPriority | "" {
  if (raw === "urgent" || raw === "high" || raw === "normal" || raw === "low") {
    return raw;
  }
  return "";
}

export const TICKET_STATUS_OPTIONS: readonly {
  readonly value: TicketStatus;
  readonly label: string;
}[] = [
  { value: "open", label: "Open" },
  { value: "pending", label: "Pending" },
  { value: "waiting_customer", label: "Waiting on customer" },
  { value: "resolved", label: "Resolved" },
  { value: "closed", label: "Closed" },
];

export interface SearchModeUiMeta {
  readonly placeholder: string;
  readonly pillLabel: string;
  readonly pillVariant: "encrypted" | "strict" | "plaintext";
  readonly hint: string;
}

export const SEARCH_MODE_META: Readonly<Record<SearchEncryptionMode, SearchModeUiMeta>> = {
  blind_tokens: {
    placeholder: "Search exact words, #ticket, or email…",
    pillLabel: "Encrypted words",
    pillVariant: "encrypted",
    hint: "Encrypted exact-word search · ticket # or email",
  },
  metadata_only: {
    placeholder: "Search #ticket or exact email (strict FLE)…",
    pillLabel: "Strict FLE",
    pillVariant: "strict",
    hint: "Strict encryption · search by ticket # or exact email",
  },
  plaintext_fts: {
    placeholder: "Search tickets…",
    pillLabel: "Full-text",
    pillVariant: "plaintext",
    hint: "Full-text search (plaintext index)",
  },
};

export interface InboxFilters {
  readonly queue: TicketQueue;
  readonly priority: TicketPriority | "";
  readonly q: string;
}

export function buildInboxSearchString(filters: InboxFilters): string {
  const params = new URLSearchParams();
  if (filters.queue && filters.queue !== "open") {
    params.set("queue", filters.queue);
  }
  if (filters.priority) {
    params.set("priority", filters.priority);
  }
  if (filters.q.trim().length > 0) {
    params.set("q", filters.q.trim());
  }
  const encoded = params.toString();
  return encoded.length > 0 ? `?${encoded}` : "";
}

export function buildInboxPath(ticketId: string | null, filters: InboxFilters): string {
  const base = ticketId ? `/inbox/${encodeURIComponent(ticketId)}` : "/inbox";
  return `${base}${buildInboxSearchString(filters)}`;
}
