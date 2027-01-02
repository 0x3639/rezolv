// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import {
  buildFtsQuery,
  computeBlindIndexCandidates,
  decryptRow,
  indexSearchContent,
  resolveSearchEncryptionMode,
  utf8Encode,
  type Keyring,
  type SearchEncryptionMode,
} from "../crypto";
import type { Env } from "../env";
import { sanitizeLogPayload } from "../security";
import { query, queryAll } from "../services/primitives/batch";
import type { InboxLattice, MessageKind, TicketStatus } from "../shared/types";

export type SearchEnv = Pick<Env, "SEARCH_ENCRYPTION_MODE">;

export interface SearchTicketIdsOptions {
  readonly limit?: number;
  readonly inboxes?: InboxLattice;
  readonly status?: TicketStatus;
  /** Leaves out tickets that match only through the text of an internal note. */
  readonly publicOnly?: boolean;
}

export interface SearchTicketIdsResult {
  readonly mode: SearchEncryptionMode;
  readonly ticketIds: readonly string[];
}

const TICKET_NUMBER_QUERY_RE = /^#?(\d{1,12})$/;
const MAX_SEARCH_RESULT_LIMIT = 100;
const MAX_INDEXED_MESSAGES_PER_TICKET = 200;
/** Length of the stored (encrypted) bodies; keeps a batch of long threads within a Worker's memory. */
const MAX_INDEXED_CHARS_PER_TICKET = 1_000_000;
/** Well below the 2 MB that D1 accepts as one string. */
const MAX_DOCUMENTS_PAYLOAD_BYTES = 1_500_000;

interface SearchDocument {
  readonly ticketId: string;
  /** Output of `indexSearchContent`; empty when nothing may be indexed. */
  readonly content: string;
}

/** JSON lists of `[ticketId, content]`, as few as their size allows. */
function documentPayloads(documents: readonly SearchDocument[]): string[] {
  const payloads: string[] = [];
  let group: string[] = [];
  let groupBytes = 0;
  for (const { ticketId, content } of documents) {
    const item = JSON.stringify([ticketId, content]);
    const bytes = utf8Encode(item).byteLength + 1;
    if (group.length > 0 && groupBytes + bytes > MAX_DOCUMENTS_PAYLOAD_BYTES) {
      payloads.push(`[${group.join(",")}]`);
      group = [];
      groupBytes = 0;
    }
    group.push(item);
    groupBytes += bytes;
  }
  return group.length > 0 ? [...payloads, `[${group.join(",")}]`] : payloads;
}

/**
 * Replaces the `ticket_search_fts` rows of some tickets in one atomic round trip. Row IDs are
 * strictly allocated via SQLite `AUTOINCREMENT` in `ticket_search_rowid_map` (never
 * `MAX(row_id) + 1`), once per ticket.
 */
async function writeSearchDocuments(
  d1: D1Database,
  organizationId: string,
  documents: readonly SearchDocument[],
): Promise<void> {
  const mappedDocuments = `json_each(?) doc
    CROSS JOIN ticket_search_rowid_map map
      ON map.organization_id = ? AND map.ticket_id = doc.value ->> 0`;
  const statements = documentPayloads(documents).flatMap((payload) => [
    query(
      d1,
      `INSERT INTO ticket_search_rowid_map (organization_id, ticket_id)
       SELECT ?, doc.value ->> 0 FROM json_each(?) doc WHERE doc.value ->> 1 <> ''
       ON CONFLICT(organization_id, ticket_id) DO NOTHING`,
      organizationId,
      payload,
    ),
    query(
      d1,
      `DELETE FROM ticket_search_fts WHERE rowid IN (SELECT map.row_id FROM ${mappedDocuments})`,
      payload,
      organizationId,
    ),
    query(
      d1,
      `INSERT INTO ticket_search_fts (rowid, organization_id, ticket_id, content)
       SELECT map.row_id, map.organization_id, map.ticket_id, doc.value ->> 1
       FROM ${mappedDocuments}
       WHERE doc.value ->> 1 <> ''`,
      payload,
      organizationId,
    ),
  ]);
  if (statements.length > 0) {
    await d1.batch(statements);
  }
}

/**
 * Replaces a ticket's `ticket_search_fts` row honoring `SEARCH_ENCRYPTION_MODE`:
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
): Promise<void> {
  const content = await indexSearchContent(
    keyring,
    env.SEARCH_ENCRYPTION_MODE,
    organizationId,
    plaintextChunks.filter((chunk): chunk is string => typeof chunk === "string"),
  );
  await writeSearchDocuments(d1, organizationId, [{ ticketId, content }]);
}

/**
 * Rebuilds the FTS5 search index of some tickets by decrypting their FLE `subject`, bounded recent
 * `messages.body_text`, and non-sensitive tag names. Costs two round trips for any number of tickets.
 */
export async function refreshTicketSearchDocument(
  d1: D1Database,
  keyring: Keyring,
  env: SearchEnv,
  organizationId: string,
  ...ticketIds: readonly string[]
): Promise<void> {
  const mode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);
  if (mode === "metadata_only") {
    await writeSearchDocuments(
      d1,
      organizationId,
      ticketIds.map((ticketId) => ({ ticketId, content: "" })),
    );
    return;
  }

  const ids = JSON.stringify(ticketIds);
  const { tickets, tags, messages } = await queryAll(d1, {
    tickets: query<{ id: string; subject: string }>(
      d1,
      `SELECT id, subject FROM tickets
       WHERE +organization_id = ? AND id IN (SELECT value FROM json_each(?))`,
      organizationId,
      ids,
    ),
    tags: query<{ ticket_id: string; name: string }>(
      d1,
      `SELECT tt.ticket_id, t.name
       FROM ticket_tags tt
       INNER JOIN tags t ON t.id = tt.tag_id
       WHERE +tt.organization_id = ? AND tt.ticket_id IN (SELECT value FROM json_each(?))`,
      organizationId,
      ids,
    ),
    messages: query<{
      id: string;
      ticket_id: string;
      kind: MessageKind;
      body_text: string;
      created_at: number;
    }>(
      d1,
      // Seeks each ticket's newest messages, so a long thread costs no more than the limits.
      `SELECT m.id, m.ticket_id, m.kind, m.body_text, m.created_at
       FROM json_each(?)
       CROSS JOIN messages m ON m.id IN (
         SELECT id FROM (
           SELECT id, chars, SUM(chars) OVER (ORDER BY created_at DESC, id DESC) AS total
           FROM (
             SELECT id, created_at, length(body_text) AS chars FROM messages
             WHERE organization_id = ? AND ticket_id = json_each.value
             ORDER BY created_at DESC, id DESC
             LIMIT ?
           )
         ) WHERE total - chars < ?
       )`,
      ids,
      organizationId,
      MAX_INDEXED_MESSAGES_PER_TICKET,
      MAX_INDEXED_CHARS_PER_TICKET,
    ),
  });
  // The index holds a limited number of words, and the newest messages come first.
  messages.sort((a, b) => b.created_at - a.created_at);

  const documents = await Promise.allSettled(
    tickets.map(async (row) => {
      const [ticket, bodies] = await Promise.all([
        decryptRow(keyring, "tickets", row, ["subject"], { organizationId }),
        Promise.all(
          messages
            .filter((message) => message.ticket_id === row.id)
            .map((message) =>
              decryptRow(keyring, "messages", message, ["body_text"], { organizationId }),
            ),
        ),
      ]);
      const content = await indexSearchContent(keyring, mode, organizationId, [
        ticket.subject,
        ...tags.filter((tag) => tag.ticket_id === row.id).map((tag) => tag.name),
        ...bodies.map(({ kind, body_text: text }) =>
          kind === "message" ? text : { internalNote: text },
        ),
      ]);
      return { ticketId: row.id, content };
    }),
  );
  // One undecryptable ticket must not keep the others out of the index.
  const indexable = documents.flatMap((doc) => (doc.status === "fulfilled" ? [doc.value] : []));
  await writeSearchDocuments(d1, organizationId, indexable);
  const failure = documents.find((doc) => doc.status === "rejected");
  if (failure) {
    throw failure.reason;
  }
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
  ...ticketIds: readonly string[]
): Promise<void> {
  try {
    await refreshTicketSearchDocument(d1, keyring, env, organizationId, ...ticketIds);
  } catch (err: unknown) {
    console.error(
      sanitizeLogPayload({
        event: "ticket_search_refresh_failed",
        organizationId,
        ticketIds,
        error: err,
      }),
    );
  }
}

/**
 * Blind indexes under which an email address may be stored, as JSON lists for `json_each(?)`.
 * Includes the retired keys: they stay in use until rotation has re-indexed every customer.
 */
export async function emailIndexCandidates(
  keyring: Keyring,
  organizationId: string,
  value: string,
): Promise<{ readonly identities: string; readonly customers: string }> {
  const candidates = async (tableName: string, columnName: string) =>
    JSON.stringify(
      await computeBlindIndexCandidates(keyring, { organizationId, tableName, columnName, value }),
    );
  const [identities, customers] = await Promise.all([
    candidates("customer_identities", "address"),
    candidates("customers", "email"),
  ]);
  return { identities, customers };
}

/**
 * Resolves candidate ticket IDs within `organizationId` matching `searchText` according to
 * `SEARCH_ENCRYPTION_MODE`, enforcing `inboxes` (`InboxLattice`) directly inside SQL
 * (including FTS5 via `INNER JOIN tickets`) so restricted API keys are never starved by
 * out-of-scope top-N candidates. All lookups share one round trip; their hits rank in this order:
 * 1. Exact ticket `#number` lookup (works in ALL modes including `metadata_only`)
 * 2. Multi-key blind-index customer email lookup (`customer_identities` + `customers`, works in ALL modes)
 * 3. Multi-key FTS5 `MATCH` query built via `buildFtsQuery` (skipped in `metadata_only`)
 */
export async function searchTicketIds(
  d1: D1Database,
  keyring: Keyring,
  env: SearchEnv,
  organizationId: string,
  searchText: string,
  { limit = 30, inboxes, status, publicOnly }: SearchTicketIdsOptions = {},
): Promise<SearchTicketIdsResult> {
  const mode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);
  const trimmed = searchText.trim();
  const boundedLimit = Math.max(1, Math.min(Math.floor(limit), MAX_SEARCH_RESULT_LIMIT));
  const isRestricted = inboxes?.kind === "restricted";
  if (trimmed.length === 0 || (isRestricted && inboxes.inboxIds.length === 0)) {
    return { mode, ticketIds: [] };
  }

  // Applied BEFORE every `LIMIT`, so that hidden tickets never crowd out the visible ones.
  const filters = [
    ...(isRestricted ? ["t.inbox_id IN (SELECT value FROM json_each(?))"] : []),
    ...(status ? ["t.status = ?"] : []),
  ];
  const filterSql = filters.map((filter) => `AND ${filter}`).join(" ");
  const filterParams = [
    ...(isRestricted ? [JSON.stringify(inboxes.inboxIds)] : []),
    ...(status ? [status] : []),
  ];
  const ticketNumber = Number(TICKET_NUMBER_QUERY_RE.exec(trimmed)?.[1] ?? 0);
  const [emailIndexes, ftsQuery] = await Promise.all([
    trimmed.includes("@") ? emailIndexCandidates(keyring, organizationId, trimmed) : null,
    buildFtsQuery(keyring, mode, organizationId, trimmed, publicOnly),
  ]);

  const { byNumber, byEmail, byContent } = await queryAll(d1, {
    byNumber:
      ticketNumber > 0
        ? query<{ id: string }>(
            d1,
            `SELECT t.id
             FROM tickets t
             WHERE t.organization_id = ? AND t.number = ? ${filterSql}
             LIMIT 1`,
            organizationId,
            ticketNumber,
            ...filterParams,
          )
        : null,
    byEmail: emailIndexes
      ? query<{ id: string }>(
          d1,
          `SELECT t.id
             FROM tickets t
             WHERE t.organization_id = ?
               ${filterSql}
               AND t.customer_id IN (
                 SELECT ci.customer_id
                 FROM customer_identities ci
                 WHERE ci.organization_id = ?
                   AND ci.address_blind_idx IN (SELECT value FROM json_each(?))
                 UNION
                 SELECT c.id
                 FROM customers c
                 WHERE c.organization_id = ?
                   AND c.primary_email_blind_idx IN (SELECT value FROM json_each(?))
               )
             ORDER BY +t.updated_at DESC, t.id DESC
             LIMIT ?`,
          organizationId,
          ...filterParams,
          organizationId,
          emailIndexes.identities,
          organizationId,
          emailIndexes.customers,
          boundedLimit,
        )
      : null,
    byContent:
      ftsQuery !== null
        ? query<{ id: string }>(
            d1,
            `SELECT f.ticket_id AS id
             FROM ticket_search_fts f
             INNER JOIN tickets t
               ON t.id = f.ticket_id
              AND t.organization_id = f.organization_id
             WHERE ticket_search_fts MATCH ?
               AND f.organization_id = ?
               ${filterSql}
             ORDER BY bm25(ticket_search_fts) ASC
             LIMIT ?`,
            ftsQuery,
            organizationId,
            ...filterParams,
            boundedLimit,
          )
        : null,
  });

  const ranked = new Set([...byNumber, ...byEmail, ...byContent].map((row) => row.id));
  return { mode, ticketIds: [...ranked].slice(0, boundedLimit) };
}
