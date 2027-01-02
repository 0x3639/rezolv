// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import type { BadgeTone } from "../components/ui/Badge";
import type {
  AiProviderKind,
  SearchEncryptionMode,
  TicketPriority,
  TicketStatus,
} from "../types/api";

export interface SelectOption<T extends string = string> {
  readonly value: T;
  readonly label: string;
}

export interface LabelMeta {
  readonly label: string;
  readonly tone: BadgeTone;
}

function toOptions<T extends string>(labels: Readonly<Record<T, string>>): SelectOption<T>[] {
  return (Object.keys(labels) as T[]).map((value) => ({ value, label: labels[value] }));
}

export const STATUS_LABELS: Readonly<Record<TicketStatus, string>> = {
  open: "Open",
  pending: "Pending",
  waiting_customer: "Waiting on customer",
  resolved: "Resolved",
  closed: "Closed",
};
export const STATUS_OPTIONS = toOptions(STATUS_LABELS);

export const PRIORITY_META: Readonly<Record<TicketPriority, LabelMeta>> = {
  urgent: { label: "Urgent", tone: "red" },
  high: { label: "High", tone: "amber" },
  normal: { label: "Normal", tone: "neutral" },
  low: { label: "Low", tone: "green" },
};
export const PRIORITY_OPTIONS = (Object.keys(PRIORITY_META) as TicketPriority[]).map((value) => ({
  value,
  label: PRIORITY_META[value].label,
}));

export const AI_PROVIDER_LABELS: Readonly<Record<AiProviderKind, string>> = {
  workers_ai: "Cloudflare Workers AI",
  openai_compatible: "OpenAI-compatible",
};

interface SearchModeMeta {
  readonly label: string;
  readonly longLabel: string;
  readonly variant: "encrypted" | "strict" | "plaintext";
  readonly placeholder: string;
  readonly hint: string;
}

/** Tells the user what ticket search can match in each `SEARCH_ENCRYPTION_MODE`. */
export const SEARCH_MODE_META: Readonly<Record<SearchEncryptionMode, SearchModeMeta>> = {
  blind_tokens: {
    label: "Encrypted words",
    longLabel: "Encrypted word search",
    variant: "encrypted",
    placeholder: "Search exact words, #ticket, or email…",
    hint: "Encrypted exact-word search · ticket # or email",
  },
  metadata_only: {
    label: "Strict FLE",
    longLabel: "Strict metadata search",
    variant: "strict",
    placeholder: "Search #ticket or exact email (strict FLE)…",
    hint: "Strict encryption · search by ticket # or exact email",
  },
  plaintext_fts: {
    label: "Full-text",
    longLabel: "Plaintext FTS",
    variant: "plaintext",
    placeholder: "Search tickets…",
    hint: "Full-text search (plaintext index)",
  },
};
