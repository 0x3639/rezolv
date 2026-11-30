// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import {
  buildFtsQuery,
  computeBlindIndexCandidates,
  decryptField,
  indexSearchContent,
  resolveSearchEncryptionMode,
  type Keyring,
  type SearchEncryptionMode,
} from "../crypto";
import type { Env } from "../env";
import { sanitizeLogPayload } from "../security";
import type { InboxLattice } from "../shared/types";

export type SearchEnv = Pick<Env, "SEARCH_ENCRYPTION_MODE">;

export interface UpsertTicketSearchResult {
  readonly mode: SearchEncryptionMode;
  readonly indexed: boolean;
  readonly rowId: number | null;
}

export interface SearchTicketIdsResult {
  readonly mode: SearchEncryptionMode;
  readonly ticketIds: readonly string[];
}

const TICKET_NUMBER_QUERY_RE = /^#?(\d{1,12})$/;
const MAX_SEARCH_RESULT_LIMIT = 100;
const MAX_INDEXED_MESSAGES_PER_TICKET = 200;

/**
 * Allocates (or fetches) the SQLite `AUTOINCREMENT` row ID in `ticket_search_rowid_map`
 * and updates `ticket_search_fts` honoring `SEARCH_ENCRYPTION_MODE`:
 * - `"blind_tokens"` (default fail-closed): writes ONLY 26-char base32 HMAC tokens
 * - `"metadata_only"`: writes zero tokens (and removes any stale FTS row for the ticket)
 * - `"plaintext_fts"`: writes bounded normalized Unicode words (explicit opt-in only)
 */
export async function upsertTicketSearchIndex(
  d1: D1Database,
  keyring: Keyring,
  env: SearchEnv,
  organizationId: string,
  ticketId: string,
  plaintextChunks: readonly (string | null | undefined)[],
): Promise<UpsertTicketSearchResult> {
  const mode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);

  if (mode === "metadata_only") {
    await deleteTicketSearchIndex(d1, organizationId, ticketId);
    return { mode, indexed: false, rowId: null };
  }

  // Strictly allocate `row_id` via SQLite `AUTOINCREMENT` (never manual `MAX(row_id) + 1`).
  await d1
    .prepare(
      `INSERT INTO ticket_search_rowid_map (organization_id, ticket_id)
       VALUES (?, ?)
       ON CONFLICT(organization_id, ticket_id) DO NOTHING`,
    )
    .bind(organizationId, ticketId)
    .run();

  const mapRow = await d1
    .prepare(
      `SELECT row_id
       FROM ticket_search_rowid_map
       WHERE organization_id = ? AND ticket_id = ?
       LIMIT 1`,
    )
    .bind(organizationId, ticketId)
    .first<{ row_id: number }>();

  if (!mapRow) {
    return { mode, indexed: false, rowId: null };
  }

  const nonEmptyChunks = plaintextChunks.filter(
    (chunk): chunk is string => typeof chunk === "string" && chunk.length > 0,
  );
  const content = await indexSearchContent(keyring, mode, organizationId, nonEmptyChunks);

  const deleteStmt = d1
    .prepare("DELETE FROM ticket_search_fts WHERE rowid = ?")
    .bind(mapRow.row_id);

  if (content.length === 0) {
    await deleteStmt.run();
    return { mode, indexed: false, rowId: mapRow.row_id };
  }

  await d1.batch([
    deleteStmt,
    d1
      .prepare(
        `INSERT INTO ticket_search_fts (rowid, organization_id, ticket_id, content)
         VALUES (?, ?, ?, ?)`,
      )
      .bind(mapRow.row_id, organizationId, ticketId, content),
  ]);

  return { mode, indexed: true, rowId: mapRow.row_id };
}

/**
 * Deletes a ticket's `ticket_search_fts` entry and its `ticket_search_rowid_map` mapping.
 */
export async function deleteTicketSearchIndex(
  d1: D1Database,
  organizationId: string,
  ticketId: string,
): Promise<void> {
  const mapRow = await d1
    .prepare(
      `SELECT row_id
       FROM ticket_search_rowid_map
       WHERE organization_id = ? AND ticket_id = ?
       LIMIT 1`,
    )
    .bind(organizationId, ticketId)
    .first<{ row_id: number }>();

  if (!mapRow) {
    return;
  }

  await d1.batch([
    d1.prepare("DELETE FROM ticket_search_fts WHERE rowid = ?").bind(mapRow.row_id),
    d1
      .prepare(
        `DELETE FROM ticket_search_rowid_map
         WHERE organization_id = ? AND ticket_id = ?`,
      )
      .bind(organizationId, ticketId),
  ]);
}

/**
 * Rebuilds a ticket's FTS5 search index by decrypting its FLE `subject`, bounded recent
 * `messages.body_text`, and non-sensitive tag names. Never throws to suppress callers'
 * critical mail dispatch paths when wrapped, or propagates cleanly when called directly.
 */
export async function refreshTicketSearchDocument(
  d1: D1Database,
  keyring: Keyring,
  env: SearchEnv,
  organizationId: string,
  ticketId: string,
): Promise<UpsertTicketSearchResult> {
  const mode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);
  if (mode === "metadata_only") {
    await deleteTicketSearchIndex(d1, organizationId, ticketId);
    return { mode, indexed: false, rowId: null };
  }

  const [ticketRow, messagesRes, tagsRes] = await Promise.all([
    d1
      .prepare(
        `SELECT id, subject
         FROM tickets
         WHERE organization_id = ? AND id = ?
         LIMIT 1`,
      )
      .bind(organizationId, ticketId)
      .first<{ id: string; subject: string }>(),
    d1
      .prepare(
        `SELECT id, body_text
         FROM messages
         WHERE organization_id = ? AND ticket_id = ?
         ORDER BY created_at DESC, id DESC
         LIMIT ?`,
      )
      .bind(organizationId, ticketId, MAX_INDEXED_MESSAGES_PER_TICKET)
      .all<{ id: string; body_text: string }>(),
    d1
      .prepare(
        `SELECT t.name
         FROM ticket_tags tt
         INNER JOIN tags t ON t.id = tt.tag_id
         WHERE tt.organization_id = ? AND tt.ticket_id = ?
         LIMIT 100`,
      )
      .bind(organizationId, ticketId)
      .all<{ name: string }>(),
  ]);

  if (!ticketRow) {
    await deleteTicketSearchIndex(d1, organizationId, ticketId);
    return { mode, indexed: false, rowId: null };
  }

  const plaintextSubject = await decryptField(
    keyring,
    {
      organizationId,
      tableName: "tickets",
      rowId: ticketRow.id,
      columnName: "subject",
    },
    ticketRow.subject,
  );

  const decryptedBodies = await Promise.all(
    messagesRes.results.map((msg) =>
      decryptField(
        keyring,
        {
          organizationId,
          tableName: "messages",
          rowId: msg.id,
          columnName: "body_text",
        },
        msg.body_text,
      ),
    ),
  );

  const tagNames = tagsRes.results.map((r) => r.name);
  return upsertTicketSearchIndex(d1, keyring, env, organizationId, ticketId, [
    plaintextSubject,
    ...tagNames,
    ...decryptedBodies,
  ]);
}

/**
 * Best-effort wrapper around `refreshTicketSearchDocument` so an FTS refresh error
 * never aborts already-committed ticket/message writes or suppresses outbound mail dispatch.
 */
export async function safeRefreshTicketSearchDocument(
  d1: D1Database,
  keyring: Keyring,
  env: SearchEnv,
  organizationId: string,
  ticketId: string,
): Promise<void> {
  try {
    await refreshTicketSearchDocument(d1, keyring, env, organizationId, ticketId);
  } catch (err: unknown) {
    console.error(
      sanitizeLogPayload({
        event: "ticket_search_refresh_failed",
        organizationId,
        ticketId,
        error: err,
      }),
    );
  }
}

/**
 * Resolves candidate ticket IDs within `organizationId` matching `query` according to
 * `SEARCH_ENCRYPTION_MODE`, enforcing `inboxes` (`InboxLattice`) directly inside SQL
 * (including FTS5 via `INNER JOIN tickets`) so restricted API keys are never starved by
 * out-of-scope top-N candidates:
 * 1. Exact ticket `#number` lookup (works in ALL modes including `metadata_only`)
 * 2. Multi-key blind-index customer email lookup (`customer_identities` + `customers`, works in ALL modes)
 * 3. Multi-key FTS5 `MATCH` query built via `buildFtsQuery` (skipped in `metadata_only`)
 */
export async function searchTicketIds(
  d1: D1Database,
  keyring: Keyring,
  env: SearchEnv,
  organizationId: string,
  query: string,
  limit = 30,
  inboxes?: InboxLattice,
): Promise<SearchTicketIdsResult> {
  const mode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);
  const trimmed = query.trim();
  const boundedLimit = Math.max(1, Math.min(Math.floor(limit), MAX_SEARCH_RESULT_LIMIT));

  if (trimmed.length === 0) {
    return { mode, ticketIds: [] };
  }

  if (inboxes?.kind === "restricted" && inboxes.inboxIds.length === 0) {
    return { mode, ticketIds: [] };
  }

  const inboxSql =
    inboxes?.kind === "restricted" ? "t.inbox_id IN (SELECT value FROM json_each(?))" : "1 = 1";
  const inboxParams: readonly string[] =
    inboxes?.kind === "restricted" ? [JSON.stringify(inboxes.inboxIds)] : [];

  const orderedIds = new Set<string>();

  // 1. Exact ticket number lookup (e.g. "1001" or "#1001")
  const numMatch = TICKET_NUMBER_QUERY_RE.exec(trimmed);
  if (numMatch?.[1]) {
    const ticketNumber = Number(numMatch[1]);
    if (Number.isSafeInteger(ticketNumber) && ticketNumber > 0) {
      const byNum = await d1
        .prepare(
          `SELECT t.id
           FROM tickets t
           WHERE t.organization_id = ?
             AND t.number = ?
             AND ${inboxSql}
           LIMIT 1`,
        )
        .bind(organizationId, ticketNumber, ...inboxParams)
        .first<{ id: string }>();
      if (byNum) {
        orderedIds.add(byNum.id);
      }
    }
  }

  // 2. Multi-key blind-index customer email lookup (supports active + retired keys during rotation)
  if (trimmed.includes("@") && orderedIds.size < boundedLimit) {
    const [identCandidates, custCandidates] = await Promise.all([
      computeBlindIndexCandidates(keyring, {
        organizationId,
        tableName: "customer_identities",
        columnName: "address",
        value: trimmed,
      }),
      computeBlindIndexCandidates(keyring, {
        organizationId,
        tableName: "customers",
        columnName: "email",
        value: trimmed,
      }),
    ]);

    const byEmail = await d1
      .prepare(
        `SELECT t.id
         FROM tickets t
         WHERE t.organization_id = ?
           AND ${inboxSql}
           AND (
             t.customer_id IN (
               SELECT ci.customer_id
               FROM customer_identities ci
               WHERE ci.organization_id = ?
                 AND ci.address_blind_idx IN (SELECT value FROM json_each(?))
             )
             OR t.customer_id IN (
               SELECT c.id
               FROM customers c
               WHERE c.organization_id = ?
                 AND c.primary_email_blind_idx IN (SELECT value FROM json_each(?))
             )
           )
         ORDER BY t.updated_at DESC, t.id DESC
         LIMIT ?`,
      )
      .bind(
        organizationId,
        ...inboxParams,
        organizationId,
        JSON.stringify(identCandidates),
        organizationId,
        JSON.stringify(custCandidates),
        boundedLimit,
      )
      .all<{ id: string }>();

    for (const row of byEmail.results) {
      orderedIds.add(row.id);
      if (orderedIds.size >= boundedLimit) {
        break;
      }
    }
  }

  // 3. Mode-aware FTS5 lookup joined with `tickets` so `InboxLattice` applies BEFORE `LIMIT`!
  if (mode !== "metadata_only" && orderedIds.size < boundedLimit) {
    const ftsQuery = await buildFtsQuery(keyring, mode, organizationId, trimmed);
    if (ftsQuery !== null) {
      const ftsRes = await d1
        .prepare(
          `SELECT f.ticket_id
           FROM ticket_search_fts f
           INNER JOIN tickets t
             ON t.id = f.ticket_id
            AND t.organization_id = f.organization_id
           WHERE ticket_search_fts MATCH ?
             AND f.organization_id = ?
             AND ${inboxSql}
           ORDER BY bm25(ticket_search_fts) ASC
           LIMIT ?`,
        )
        .bind(ftsQuery, organizationId, ...inboxParams, boundedLimit)
        .all<{ ticket_id: string }>();

      for (const row of ftsRes.results) {
        orderedIds.add(row.ticket_id);
        if (orderedIds.size >= boundedLimit) {
          break;
        }
      }
    }
  }

  return {
    mode,
    ticketIds: [...orderedIds].slice(0, boundedLimit),
  };
}
