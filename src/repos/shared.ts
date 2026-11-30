// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { isInboxAllowed } from "../core";
import {
  decodeBase64Url,
  encodeBase64Url,
  extractSearchWords,
  utf8Decode,
  utf8Encode,
} from "../crypto";
import { normalizeAuthzInboxId, type SessionRecord } from "../middleware";
import { NotFoundError, ValidationError } from "../shared/errors";
import type { Principal, SearchEncryptionMode } from "../shared/types";

export interface KeysetCursor {
  readonly sortKey: number;
  readonly id: string;
}

export interface SqlClause {
  readonly sql: string;
  readonly params: readonly (string | number)[];
}

/**
 * Encodes a `{ sortKey, id }` keyset pagination cursor into an opaque base64url token.
 */
export function encodeKeysetCursor(cursor: KeysetCursor): string {
  return encodeBase64Url(utf8Encode(JSON.stringify([cursor.sortKey, cursor.id])));
}

/**
 * Decodes and strictly validates an opaque base64url keyset pagination cursor.
 * Returns `null` when absent; throws `ValidationError` (`400`) when malformed.
 */
export function decodeKeysetCursor(raw: string | null | undefined): KeysetCursor | null {
  if (raw === null || raw === undefined || raw.trim().length === 0) {
    return null;
  }

  let parsed: unknown;
  try {
    const json = utf8Decode(decodeBase64Url(raw.trim()));
    parsed = JSON.parse(json);
  } catch {
    throw new ValidationError("Invalid pagination cursor.");
  }

  if (
    !Array.isArray(parsed) ||
    parsed.length !== 2 ||
    typeof parsed[0] !== "number" ||
    !Number.isSafeInteger(parsed[0]) ||
    typeof parsed[1] !== "string" ||
    parsed[1].length === 0 ||
    parsed[1].length > 128
  ) {
    throw new ValidationError("Invalid pagination cursor.");
  }

  return { sortKey: parsed[0], id: parsed[1] };
}

/**
 * Clamps a pagination `limit` query parameter into `[1, maxLimit]` with a deterministic default.
 */
export function clampPaginationLimit(
  raw: string | number | null | undefined,
  defaultLimit: number,
  maxLimit: number,
): number {
  if (raw === null || raw === undefined || raw === "") {
    return defaultLimit;
  }
  const n = typeof raw === "number" ? raw : Number(raw);
  if (!Number.isInteger(n) || n < 1) {
    throw new ValidationError(`limit must be a positive integer (max ${maxLimit}).`);
  }
  return Math.min(n, maxLimit);
}

/**
 * Escapes `%`, `_`, and `\` for SQLite `LIKE ... ESCAPE '\'` predicates.
 */
export function escapeSqlLike(term: string): string {
  return term.replace(/\\/g, "\\\\").replace(/%/g, "\\%").replace(/_/g, "\\_");
}

/**
 * Builds a parameterized SQL predicate restricting tickets to `principal.inboxes` using
 * `json_each(?)` (1 bound parameter regardless of inbox list size; zero unbounded `IN (?, ...)`).
 * For restricted principals, tickets with `inbox_id IS NULL` are always excluded.
 */
export function buildTicketInboxClause(principal: Principal, tableAlias = "t"): SqlClause {
  if (principal.inboxes.kind === "all") {
    return { sql: "1 = 1", params: [] };
  }
  if (principal.inboxes.inboxIds.length === 0) {
    return { sql: "1 = 0", params: [] };
  }
  return {
    sql: `${tableAlias}.inbox_id IN (SELECT value FROM json_each(?))`,
    params: [JSON.stringify(principal.inboxes.inboxIds)],
  };
}

/**
 * Builds a parameterized SQL predicate restricting customer visibility to customers that
 * have at least one ticket in an inbox allowed by `principal.inboxes` (Spec 02 §2.6.3).
 */
export function buildCustomerInboxClause(principal: Principal, customerAlias = "c"): SqlClause {
  if (principal.inboxes.kind === "all") {
    return { sql: "1 = 1", params: [] };
  }
  if (principal.inboxes.inboxIds.length === 0) {
    return { sql: "1 = 0", params: [] };
  }
  return {
    sql: `EXISTS (
      SELECT 1
      FROM tickets _scope_t
      WHERE _scope_t.organization_id = ${customerAlias}.organization_id
        AND _scope_t.customer_id = ${customerAlias}.id
        AND _scope_t.inbox_id IN (SELECT value FROM json_each(?))
    )`,
    params: [JSON.stringify(principal.inboxes.inboxIds)],
  };
}

/**
 * Enforces `InboxLattice` membership via Bend 2 `isInboxAllowed`, failing closed with
 * `404 not_found` (never `403`) so callers cannot probe out-of-scope resources.
 */
export function assertInboxAllowedOrNotFound(
  principal: Principal,
  inboxId: string | null | undefined,
  message = "Resource not found.",
): void {
  if (principal.inboxes.kind === "all") {
    return;
  }
  const normalized = normalizeAuthzInboxId(inboxId);
  if (!isInboxAllowed(principal.inboxes, normalized)) {
    throw new NotFoundError(message);
  }
}

/**
 * Formats legacy `normalized_search` text strictly honoring `SEARCH_ENCRYPTION_MODE`:
 * ALWAYS returns `""` unless `mode === "plaintext_fts"`, ensuring zero plaintext PII
 * ever enters `normalized_search` under `blind_tokens` (default) or `metadata_only`.
 */
export function formatNormalizedSearch(
  mode: SearchEncryptionMode,
  chunks: readonly (string | null | undefined)[],
): string {
  if (mode !== "plaintext_fts") {
    return "";
  }
  const seen = new Set<string>();
  for (const chunk of chunks) {
    if (!chunk || chunk.length === 0) {
      continue;
    }
    for (const word of extractSearchWords(chunk)) {
      seen.add(word);
      if (seen.size >= 250) {
        return [...seen].join(" ");
      }
    }
  }
  return [...seen].join(" ");
}

/**
 * Resolves a human-readable, PII-free actor label for `activity_logs`.
 */
export function resolveActorLabel(principal: Principal, session?: SessionRecord): string {
  if (session && session.userName.trim().length > 0) {
    return session.userName.trim();
  }
  return principal.authMethod === "api_key" ? "API Key" : "Agent";
}

/**
 * Resolves `activity_logs.actor_type` from a `Principal`.
 */
export function resolveActorType(principal: Principal): "user" | "api_key" {
  return principal.authMethod === "api_key" ? "api_key" : "user";
}

/**
 * Builds the canonical FLE `rowId` for `ticket_drafts` (composite PK `(ticket_id, user_id)`).
 */
export function buildDraftFleRowId(ticketId: string, userId: string): string {
  return `${ticketId}:${userId}`;
}

/**
 * Normalizes a tag name (`trim` + `toLowerCase`) matching `tags_org_name_uq`.
 */
export function normalizeTagName(raw: string): string {
  return raw.trim().toLowerCase();
}
