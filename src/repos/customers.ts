// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import {
  MAX_PRIVACY_ROWS,
  planCustomerMerge,
  planSafeIdentityDelete,
  rotatePrimaryIdentity,
  type PrivacyIdentityRow,
  type PrivacyWorkspaceDb,
} from "../core";
import {
  computeBlindIndex,
  computeBlindIndexCandidates,
  decryptField,
  decryptNullableField,
  encryptField,
  encryptNullableField,
  resolveSearchEncryptionMode,
  type Keyring,
} from "../crypto";
import { getChangedRowCount, isUniqueConstraintError } from "../db/d1-helpers";
import type { Env } from "../env";
import type { SessionRecord } from "../middleware";
import { buildActivityLogStatement } from "../services/primitives";
import { ConflictError, ERROR_CODES, NotFoundError, ValidationError } from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import type {
  CustomerIdentitySource,
  PaginatedResponse,
  Principal,
  TicketPriority,
  TicketStatus,
} from "../shared/types";
import {
  buildCustomerInboxClause,
  buildTicketInboxClause,
  clampPaginationLimit,
  decodeKeysetCursor,
  encodeKeysetCursor,
  escapeSqlLike,
  formatNormalizedSearch,
  resolveActorLabel,
  resolveActorType,
} from "./shared";

export type CustomerRepoEnv = Pick<Env, "SEARCH_ENCRYPTION_MODE">;

export interface CustomerRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly name: string;
  readonly email: string;
  readonly company: string | null;
  readonly phone: string | null;
  readonly notes: string | null;
  readonly encKeyVersion: string;
  readonly lastContactedAt: number | null;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface CustomerIdentityRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly customerId: string;
  readonly kind: string;
  readonly address: string;
  readonly isPrimary: boolean;
  readonly source: CustomerIdentitySource;
  readonly encKeyVersion: string;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface CustomerTagSummary {
  readonly id: string;
  readonly name: string;
  readonly color: string;
}

export interface CustomerTicketSummary {
  readonly id: string;
  readonly number: number;
  readonly inboxId: string | null;
  readonly subject: string;
  readonly status: TicketStatus;
  readonly priority: TicketPriority;
  readonly assignedUserId: string | null;
  readonly assignedTeamId: string | null;
  readonly lastMessagePreview: string | null;
  readonly messageCount: number;
  readonly version: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface CustomerDetail {
  readonly customer: CustomerRecord;
  readonly identities: readonly CustomerIdentityRecord[];
  readonly tags: readonly CustomerTagSummary[];
  readonly tickets: readonly CustomerTicketSummary[];
}

export interface FindOrCreateCustomerInput {
  readonly organizationId: string;
  readonly email: string;
  readonly name?: string | null;
  readonly company?: string | null;
  readonly phone?: string | null;
  readonly notes?: string | null;
  readonly source?: CustomerIdentitySource;
  readonly nowMs?: number;
}

export interface FindOrCreateCustomerResult {
  readonly customer: CustomerRecord;
  readonly created: boolean;
}

export interface CreateCustomerInput {
  readonly name: string;
  readonly email: string;
  readonly company?: string | null;
  readonly phone?: string | null;
  readonly notes?: string | null;
  readonly source?: CustomerIdentitySource;
  readonly nowMs?: number;
}

export interface UpdateCustomerInput {
  readonly name?: string;
  readonly email?: string;
  readonly company?: string | null;
  readonly phone?: string | null;
  readonly notes?: string | null;
  readonly nowMs?: number;
}

export interface AddCustomerIdentityInput {
  readonly address: string;
  readonly kind?: string;
  readonly source?: CustomerIdentitySource;
  readonly isPrimary?: boolean;
  readonly nowMs?: number;
}

export interface MergeCustomersOptions {
  readonly session?: SessionRecord;
  readonly requestId?: string | null;
  readonly nowMs?: number;
}

export interface MergeCustomersResult {
  readonly customer: CustomerRecord;
  readonly movedTickets: number;
  readonly movedIdentities: number;
  readonly movedCsatSurveys: number;
}

interface CustomerDbRow {
  readonly id: string;
  readonly organization_id: string;
  readonly name: string;
  readonly email: string;
  readonly primary_email_blind_idx: string;
  readonly company: string | null;
  readonly phone: string | null;
  readonly notes: string | null;
  readonly normalized_search: string;
  readonly enc_key_version: string;
  readonly last_contacted_at: number | null;
  readonly created_at: number;
  readonly updated_at: number;
}

interface CustomerIdentityDbRow {
  readonly id: string;
  readonly organization_id: string;
  readonly customer_id: string;
  readonly kind: string;
  readonly address: string;
  readonly address_blind_idx: string;
  readonly is_primary: number;
  readonly source: string;
  readonly enc_key_version: string;
  readonly created_at: number;
  readonly updated_at: number;
}

interface CustomerTicketDbRow {
  readonly id: string;
  readonly number: number;
  readonly inbox_id: string | null;
  readonly subject: string;
  readonly status: string;
  readonly priority: string;
  readonly assigned_user_id: string | null;
  readonly assigned_team_id: string | null;
  readonly last_message_preview: string | null;
  readonly message_count: number;
  readonly version: number;
  readonly created_at: number;
  readonly updated_at: number;
}

const CUSTOMER_SELECT_COLS = `
  c.id, c.organization_id, c.name, c.email, c.primary_email_blind_idx,
  c.company, c.phone, c.notes, c.normalized_search, c.enc_key_version,
  c.last_contacted_at, c.created_at, c.updated_at
`;

function normalizeEmailAddress(raw: string): string {
  const normalized = raw.trim().normalize("NFKC").toLowerCase();
  if (normalized.length < 3 || !normalized.includes("@") || normalized.length > 320) {
    throw new ValidationError("A valid email address is required.");
  }
  return normalized;
}

function defaultNameFromEmail(email: string): string {
  const local = email.split("@")[0]?.trim() ?? "";
  return local.length > 0 ? local : email;
}

async function decryptCustomerRow(keyring: Keyring, row: CustomerDbRow): Promise<CustomerRecord> {
  const [name, email, phone, notes] = await Promise.all([
    decryptField(
      keyring,
      {
        organizationId: row.organization_id,
        tableName: "customers",
        rowId: row.id,
        columnName: "name",
      },
      row.name,
    ),
    decryptField(
      keyring,
      {
        organizationId: row.organization_id,
        tableName: "customers",
        rowId: row.id,
        columnName: "email",
      },
      row.email,
    ),
    decryptNullableField(
      keyring,
      {
        organizationId: row.organization_id,
        tableName: "customers",
        rowId: row.id,
        columnName: "phone",
      },
      row.phone,
    ),
    decryptNullableField(
      keyring,
      {
        organizationId: row.organization_id,
        tableName: "customers",
        rowId: row.id,
        columnName: "notes",
      },
      row.notes,
    ),
  ]);

  return {
    id: row.id,
    organizationId: row.organization_id,
    name,
    email,
    company: row.company,
    phone,
    notes,
    encKeyVersion: row.enc_key_version,
    lastContactedAt: row.last_contacted_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

async function decryptIdentityRow(
  keyring: Keyring,
  row: CustomerIdentityDbRow,
): Promise<CustomerIdentityRecord> {
  const address = await decryptField(
    keyring,
    {
      organizationId: row.organization_id,
      tableName: "customer_identities",
      rowId: row.id,
      columnName: "address",
    },
    row.address,
  );

  return {
    id: row.id,
    organizationId: row.organization_id,
    customerId: row.customer_id,
    kind: row.kind,
    address,
    isPrimary: row.is_primary === 1,
    source: row.source as CustomerIdentitySource,
    encKeyVersion: row.enc_key_version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

async function decryptCustomerTicketRow(
  keyring: Keyring,
  organizationId: string,
  row: CustomerTicketDbRow,
): Promise<CustomerTicketSummary> {
  const [subject, lastMessagePreview] = await Promise.all([
    decryptField(
      keyring,
      {
        organizationId,
        tableName: "tickets",
        rowId: row.id,
        columnName: "subject",
      },
      row.subject,
    ),
    decryptNullableField(
      keyring,
      {
        organizationId,
        tableName: "tickets",
        rowId: row.id,
        columnName: "last_message_preview",
      },
      row.last_message_preview,
    ),
  ]);

  return {
    id: row.id,
    number: row.number,
    inboxId: row.inbox_id,
    subject,
    status: row.status as TicketStatus,
    priority: row.priority as TicketPriority,
    assignedUserId: row.assigned_user_id,
    assignedTeamId: row.assigned_team_id,
    lastMessagePreview,
    messageCount: row.message_count,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/**
 * Finds the owner customer ID for an email address across BOTH `customer_identities`
 * (`address_blind_idx`) and `customers` (`primary_email_blind_idx`) using all active +
 * retired keyring blind-index candidates (Spec 01 §3.2 rotation-window uniqueness guard).
 */
export async function findEmailOwnerCustomerId(
  d1: D1Database,
  keyring: Keyring,
  organizationId: string,
  email: string,
): Promise<{
  readonly customerId: string;
  readonly identityId: string | null;
} | null> {
  const normalized = normalizeEmailAddress(email);
  const [identCandidates, custCandidates] = await Promise.all([
    computeBlindIndexCandidates(keyring, {
      organizationId,
      tableName: "customer_identities",
      columnName: "address",
      value: normalized,
    }),
    computeBlindIndexCandidates(keyring, {
      organizationId,
      tableName: "customers",
      columnName: "email",
      value: normalized,
    }),
  ]);

  const identMatch = await d1
    .prepare(
      `SELECT id, customer_id
       FROM customer_identities
       WHERE organization_id = ?
         AND address_blind_idx IN (SELECT value FROM json_each(?))
       LIMIT 1`,
    )
    .bind(organizationId, JSON.stringify(identCandidates))
    .first<{ id: string; customer_id: string }>();

  if (identMatch) {
    return { customerId: identMatch.customer_id, identityId: identMatch.id };
  }

  const custMatch = await d1
    .prepare(
      `SELECT id
       FROM customers
       WHERE organization_id = ?
         AND primary_email_blind_idx IN (SELECT value FROM json_each(?))
       LIMIT 1`,
    )
    .bind(organizationId, JSON.stringify(custCandidates))
    .first<{ id: string }>();

  if (custMatch) {
    return { customerId: custMatch.id, identityId: null };
  }

  return null;
}

/**
 * Multi-key blind-index lookup returning the decrypted `CustomerRecord` owning `email`, or `null`.
 */
export async function findCustomerByEmailBlindIndex(
  d1: D1Database,
  keyring: Keyring,
  organizationId: string,
  email: string,
): Promise<CustomerRecord | null> {
  const owner = await findEmailOwnerCustomerId(d1, keyring, organizationId, email);
  if (!owner) {
    return null;
  }

  const row = await d1
    .prepare(
      `SELECT ${CUSTOMER_SELECT_COLS} FROM customers c WHERE c.organization_id = ? AND c.id = ? LIMIT 1`,
    )
    .bind(organizationId, owner.customerId)
    .first<CustomerDbRow>();

  if (!row) {
    return null;
  }
  return decryptCustomerRow(keyring, row);
}

/**
 * Atomically resolves or creates a customer + primary identity by email using multi-key
 * blind-index dedup (`computeBlindIndexCandidates`). Safe under concurrent first-time creation.
 */
export async function findOrCreateCustomerByEmail(
  d1: D1Database,
  keyring: Keyring,
  env: CustomerRepoEnv,
  input: FindOrCreateCustomerInput,
): Promise<FindOrCreateCustomerResult> {
  const normalizedEmail = normalizeEmailAddress(input.email);
  const existing = await findCustomerByEmailBlindIndex(
    d1,
    keyring,
    input.organizationId,
    normalizedEmail,
  );
  if (existing) {
    return { customer: existing, created: false };
  }

  const nowMs = input.nowMs ?? Date.now();
  const customerId = generateId(ID_PREFIXES.customer);
  const identityId = generateId(ID_PREFIXES.customerIdentity);
  const displayName =
    input.name && input.name.trim().length > 0
      ? input.name.trim()
      : defaultNameFromEmail(normalizedEmail);
  const company = input.company?.trim() ? input.company.trim() : null;
  const phone = input.phone?.trim() ? input.phone.trim() : null;
  const notes = input.notes ?? null;
  const source: CustomerIdentitySource = input.source ?? "manual";
  const searchMode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);

  const [
    encName,
    encEmail,
    encPhone,
    encNotes,
    encIdentityAddr,
    primaryEmailBlindIdx,
    addressBlindIdx,
  ] = await Promise.all([
    encryptField(
      keyring,
      {
        organizationId: input.organizationId,
        tableName: "customers",
        rowId: customerId,
        columnName: "name",
      },
      displayName,
    ),
    encryptField(
      keyring,
      {
        organizationId: input.organizationId,
        tableName: "customers",
        rowId: customerId,
        columnName: "email",
      },
      normalizedEmail,
    ),
    encryptNullableField(
      keyring,
      {
        organizationId: input.organizationId,
        tableName: "customers",
        rowId: customerId,
        columnName: "phone",
      },
      phone,
    ),
    encryptNullableField(
      keyring,
      {
        organizationId: input.organizationId,
        tableName: "customers",
        rowId: customerId,
        columnName: "notes",
      },
      notes,
    ),
    encryptField(
      keyring,
      {
        organizationId: input.organizationId,
        tableName: "customer_identities",
        rowId: identityId,
        columnName: "address",
      },
      normalizedEmail,
    ),
    computeBlindIndex(keyring, {
      organizationId: input.organizationId,
      tableName: "customers",
      columnName: "email",
      value: normalizedEmail,
    }),
    computeBlindIndex(keyring, {
      organizationId: input.organizationId,
      tableName: "customer_identities",
      columnName: "address",
      value: normalizedEmail,
    }),
  ]);

  const normalizedSearch = formatNormalizedSearch(searchMode, [
    displayName,
    normalizedEmail,
    company,
    phone,
  ]);

  try {
    await d1.batch([
      d1
        .prepare(
          `INSERT INTO customers (
             id, organization_id, name, email, primary_email_blind_idx,
             company, phone, notes, normalized_search, enc_key_version,
             last_contacted_at, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
        )
        .bind(
          customerId,
          input.organizationId,
          encName,
          encEmail,
          primaryEmailBlindIdx,
          company,
          encPhone,
          encNotes,
          normalizedSearch,
          keyring.activeKeyId,
          nowMs,
          nowMs,
        ),
      d1
        .prepare(
          `INSERT INTO customer_identities (
             id, organization_id, customer_id, kind, address, address_blind_idx,
             is_primary, source, enc_key_version, created_at, updated_at
           ) VALUES (?, ?, ?, 'email', ?, ?, 1, ?, ?, ?, ?)`,
        )
        .bind(
          identityId,
          input.organizationId,
          customerId,
          encIdentityAddr,
          addressBlindIdx,
          source,
          keyring.activeKeyId,
          nowMs,
          nowMs,
        ),
    ]);
  } catch (err: unknown) {
    if (isUniqueConstraintError(err)) {
      const winner = await findCustomerByEmailBlindIndex(
        d1,
        keyring,
        input.organizationId,
        normalizedEmail,
      );
      if (winner) {
        return { customer: winner, created: false };
      }
    }
    throw err;
  }

  return {
    customer: {
      id: customerId,
      organizationId: input.organizationId,
      name: displayName,
      email: normalizedEmail,
      company,
      phone,
      notes,
      encKeyVersion: keyring.activeKeyId,
      lastContactedAt: null,
      createdAt: nowMs,
      updatedAt: nowMs,
    },
    created: true,
  };
}

/**
 * Returns `true` if and only if `customerId` is visible to `principal` under `InboxLattice`:
 * - Always `true` when `principal.inboxes.kind === "all"`.
 * - For restricted principals, requires at least one ticket for `customerId` inside `principal.inboxes.inboxIds`.
 */
export async function isCustomerVisibleToPrincipal(
  d1: D1Database,
  principal: Principal,
  customerId: string,
): Promise<boolean> {
  if (principal.inboxes.kind === "all") {
    return true;
  }
  if (principal.inboxes.inboxIds.length === 0) {
    return false;
  }
  const row = await d1
    .prepare(
      `SELECT 1 AS visible
       FROM tickets
       WHERE organization_id = ?
         AND customer_id = ?
         AND inbox_id IN (SELECT value FROM json_each(?))
       LIMIT 1`,
    )
    .bind(principal.organizationId, customerId, JSON.stringify(principal.inboxes.inboxIds))
    .first<{ visible: number }>();
  return row !== null;
}

async function buildIdentityInUseDetails(
  d1: D1Database,
  principal: Principal,
  ownerCustomerId: string | null | undefined,
): Promise<{ readonly ownerCustomerId: string } | undefined> {
  if (!ownerCustomerId) {
    return undefined;
  }
  const visible = await isCustomerVisibleToPrincipal(d1, principal, ownerCustomerId);
  return visible ? { ownerCustomerId } : undefined;
}

/**
 * Loads a scoped customer row verifying BOTH `organization_id` and `InboxLattice`,
 * throwing `404 not_found` when absent or outside restricted inbox scope.
 */
async function loadScopedCustomerRow(
  d1: D1Database,
  principal: Principal,
  customerId: string,
): Promise<CustomerDbRow> {
  const inboxClause = buildCustomerInboxClause(principal, "c");
  const row = await d1
    .prepare(
      `SELECT ${CUSTOMER_SELECT_COLS}
       FROM customers c
       WHERE c.organization_id = ?
         AND c.id = ?
         AND ${inboxClause.sql}
       LIMIT 1`,
    )
    .bind(principal.organizationId, customerId, ...inboxClause.params)
    .first<CustomerDbRow>();

  if (!row) {
    throw new NotFoundError("Customer not found.");
  }
  return row;
}

/**
 * Keyset-paginated customer list scoped by `organization_id` + `InboxLattice`.
 * Under `blind_tokens`/`metadata_only`, email search probes multi-key blind indexes;
 * under `plaintext_fts`, additionally matches `normalized_search LIKE ? ESCAPE '\'`.
 */
export async function listCustomers(
  d1: D1Database,
  keyring: Keyring,
  env: CustomerRepoEnv,
  principal: Principal,
  options: {
    readonly search?: string;
    readonly limit?: string | number;
    readonly cursor?: string;
  } = {},
): Promise<PaginatedResponse<CustomerRecord>> {
  const limit = clampPaginationLimit(options.limit, 30, 50);
  const cursor = decodeKeysetCursor(options.cursor);
  const inboxClause = buildCustomerInboxClause(principal, "c");
  const searchMode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);

  const whereClauses: string[] = ["c.organization_id = ?", inboxClause.sql];
  const params: (string | number)[] = [principal.organizationId, ...inboxClause.params];

  const trimmedSearch = options.search?.trim() ?? "";
  if (trimmedSearch.length > 0) {
    if (trimmedSearch.includes("@")) {
      const [identCandidates, custCandidates] = await Promise.all([
        computeBlindIndexCandidates(keyring, {
          organizationId: principal.organizationId,
          tableName: "customer_identities",
          columnName: "address",
          value: trimmedSearch,
        }),
        computeBlindIndexCandidates(keyring, {
          organizationId: principal.organizationId,
          tableName: "customers",
          columnName: "email",
          value: trimmedSearch,
        }),
      ]);
      whereClauses.push(
        `(
          c.primary_email_blind_idx IN (SELECT value FROM json_each(?))
          OR c.id IN (
            SELECT ci.customer_id
            FROM customer_identities ci
            WHERE ci.organization_id = ?
              AND ci.address_blind_idx IN (SELECT value FROM json_each(?))
          )
        )`,
      );
      params.push(
        JSON.stringify(custCandidates),
        principal.organizationId,
        JSON.stringify(identCandidates),
      );
    } else if (searchMode === "plaintext_fts") {
      const escaped = `%${escapeSqlLike(trimmedSearch.toLowerCase())}%`;
      whereClauses.push(
        `(c.normalized_search LIKE ? ESCAPE '\\' OR lower(coalesce(c.company, '')) LIKE ? ESCAPE '\\')`,
      );
      params.push(escaped, escaped);
    } else {
      const escaped = `%${escapeSqlLike(trimmedSearch.toLowerCase())}%`;
      whereClauses.push(`lower(coalesce(c.company, '')) LIKE ? ESCAPE '\\'`);
      params.push(escaped);
    }
  }

  if (cursor) {
    whereClauses.push("(c.updated_at < ? OR (c.updated_at = ? AND c.id < ?))");
    params.push(cursor.sortKey, cursor.sortKey, cursor.id);
  }

  const res = await d1
    .prepare(
      `SELECT ${CUSTOMER_SELECT_COLS}
       FROM customers c
       WHERE ${whereClauses.join(" AND ")}
       ORDER BY c.updated_at DESC, c.id DESC
       LIMIT ?`,
    )
    .bind(...params, limit + 1)
    .all<CustomerDbRow>();

  const hasMore = res.results.length > limit;
  const slice = hasMore ? res.results.slice(0, limit) : res.results;
  const items = await Promise.all(slice.map((row) => decryptCustomerRow(keyring, row)));
  const last = slice[slice.length - 1];

  return {
    items,
    nextCursor:
      hasMore && last ? encodeKeysetCursor({ sortKey: last.updated_at, id: last.id }) : null,
    hasMore,
  };
}

/**
 * Loads decrypted customer details, identities, tags, and `InboxLattice`-filtered recent tickets.
 */
export async function getCustomerById(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  customerId: string,
): Promise<CustomerDetail> {
  const row = await loadScopedCustomerRow(d1, principal, customerId);
  const ticketInboxClause = buildTicketInboxClause(principal, "t");

  const [customer, identRes, tagsRes, ticketsRes] = await Promise.all([
    decryptCustomerRow(keyring, row),
    d1
      .prepare(
        `SELECT id, organization_id, customer_id, kind, address, address_blind_idx,
                is_primary, source, enc_key_version, created_at, updated_at
         FROM customer_identities
         WHERE organization_id = ? AND customer_id = ?
         ORDER BY is_primary DESC, created_at ASC, id ASC
         LIMIT 100`,
      )
      .bind(principal.organizationId, customerId)
      .all<CustomerIdentityDbRow>(),
    d1
      .prepare(
        `SELECT t.id, t.name, t.color
         FROM customer_tags ct
         INNER JOIN tags t ON t.id = ct.tag_id
         WHERE ct.organization_id = ? AND ct.customer_id = ?
         ORDER BY t.name ASC
         LIMIT 100`,
      )
      .bind(principal.organizationId, customerId)
      .all<CustomerTagSummary>(),
    d1
      .prepare(
        `SELECT t.id, t.number, t.inbox_id, t.subject, t.status, t.priority,
                t.assigned_user_id, t.assigned_team_id, t.last_message_preview,
                t.message_count, t.version, t.created_at, t.updated_at
         FROM tickets t
         WHERE t.organization_id = ?
           AND t.customer_id = ?
           AND ${ticketInboxClause.sql}
         ORDER BY t.updated_at DESC, t.id DESC
         LIMIT 30`,
      )
      .bind(principal.organizationId, customerId, ...ticketInboxClause.params)
      .all<CustomerTicketDbRow>(),
  ]);

  const [identities, tickets] = await Promise.all([
    Promise.all(identRes.results.map((r) => decryptIdentityRow(keyring, r))),
    Promise.all(
      ticketsRes.results.map((r) => decryptCustomerTicketRow(keyring, principal.organizationId, r)),
    ),
  ]);

  return {
    customer,
    identities,
    tags: tagsRes.results,
    tickets,
  };
}

/**
 * Keyset-paginated ticket history for a customer, strictly scoped by `organization_id` + `InboxLattice`.
 */
export async function listCustomerTickets(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  customerId: string,
  options: { readonly limit?: string | number; readonly cursor?: string } = {},
): Promise<PaginatedResponse<CustomerTicketSummary>> {
  await loadScopedCustomerRow(d1, principal, customerId);

  const limit = clampPaginationLimit(options.limit, 30, 50);
  const cursor = decodeKeysetCursor(options.cursor);
  const ticketInboxClause = buildTicketInboxClause(principal, "t");

  const whereClauses: string[] = [
    "t.organization_id = ?",
    "t.customer_id = ?",
    ticketInboxClause.sql,
  ];
  const params: (string | number)[] = [
    principal.organizationId,
    customerId,
    ...ticketInboxClause.params,
  ];

  if (cursor) {
    whereClauses.push("(t.updated_at < ? OR (t.updated_at = ? AND t.id < ?))");
    params.push(cursor.sortKey, cursor.sortKey, cursor.id);
  }

  const res = await d1
    .prepare(
      `SELECT t.id, t.number, t.inbox_id, t.subject, t.status, t.priority,
              t.assigned_user_id, t.assigned_team_id, t.last_message_preview,
              t.message_count, t.version, t.created_at, t.updated_at
       FROM tickets t
       WHERE ${whereClauses.join(" AND ")}
       ORDER BY t.updated_at DESC, t.id DESC
       LIMIT ?`,
    )
    .bind(...params, limit + 1)
    .all<CustomerTicketDbRow>();

  const hasMore = res.results.length > limit;
  const slice = hasMore ? res.results.slice(0, limit) : res.results;
  const items = await Promise.all(
    slice.map((row) => decryptCustomerTicketRow(keyring, principal.organizationId, row)),
  );
  const last = slice[slice.length - 1];

  return {
    items,
    nextCursor:
      hasMore && last ? encodeKeysetCursor({ sortKey: last.updated_at, id: last.id }) : null,
    hasMore,
  };
}

/**
 * Creates a new customer with FLE-encrypted fields + primary `customer_identities` row.
 * Rejects duplicate emails across all active + retired keys with `409 identity_in_use`.
 */
export async function createCustomer(
  d1: D1Database,
  keyring: Keyring,
  env: CustomerRepoEnv,
  principal: Principal,
  input: CreateCustomerInput,
): Promise<CustomerRecord> {
  const normalizedEmail = normalizeEmailAddress(input.email);
  const trimmedName = input.name.trim();
  if (trimmedName.length === 0) {
    throw new ValidationError("Customer name is required.");
  }

  // Rotation-window multi-key pre-insert uniqueness check (Spec 01 §3.2)
  const existingOwner = await findEmailOwnerCustomerId(
    d1,
    keyring,
    principal.organizationId,
    normalizedEmail,
  );
  if (existingOwner) {
    throw new ConflictError(
      ERROR_CODES.IDENTITY_IN_USE,
      "An identity with this email address already belongs to another customer.",
      await buildIdentityInUseDetails(d1, principal, existingOwner.customerId),
    );
  }

  const nowMs = input.nowMs ?? Date.now();
  const customerId = generateId(ID_PREFIXES.customer);
  const identityId = generateId(ID_PREFIXES.customerIdentity);
  const company = input.company?.trim() ? input.company.trim() : null;
  const phone = input.phone?.trim() ? input.phone.trim() : null;
  const notes = input.notes ?? null;
  const source: CustomerIdentitySource = input.source ?? "manual";
  const searchMode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);

  const [
    encName,
    encEmail,
    encPhone,
    encNotes,
    encIdentityAddr,
    primaryEmailBlindIdx,
    addressBlindIdx,
  ] = await Promise.all([
    encryptField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "customers",
        rowId: customerId,
        columnName: "name",
      },
      trimmedName,
    ),
    encryptField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "customers",
        rowId: customerId,
        columnName: "email",
      },
      normalizedEmail,
    ),
    encryptNullableField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "customers",
        rowId: customerId,
        columnName: "phone",
      },
      phone,
    ),
    encryptNullableField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "customers",
        rowId: customerId,
        columnName: "notes",
      },
      notes,
    ),
    encryptField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "customer_identities",
        rowId: identityId,
        columnName: "address",
      },
      normalizedEmail,
    ),
    computeBlindIndex(keyring, {
      organizationId: principal.organizationId,
      tableName: "customers",
      columnName: "email",
      value: normalizedEmail,
    }),
    computeBlindIndex(keyring, {
      organizationId: principal.organizationId,
      tableName: "customer_identities",
      columnName: "address",
      value: normalizedEmail,
    }),
  ]);

  const normalizedSearch = formatNormalizedSearch(searchMode, [
    trimmedName,
    normalizedEmail,
    company,
    phone,
  ]);

  try {
    await d1.batch([
      d1
        .prepare(
          `INSERT INTO customers (
             id, organization_id, name, email, primary_email_blind_idx,
             company, phone, notes, normalized_search, enc_key_version,
             last_contacted_at, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
        )
        .bind(
          customerId,
          principal.organizationId,
          encName,
          encEmail,
          primaryEmailBlindIdx,
          company,
          encPhone,
          encNotes,
          normalizedSearch,
          keyring.activeKeyId,
          nowMs,
          nowMs,
        ),
      d1
        .prepare(
          `INSERT INTO customer_identities (
             id, organization_id, customer_id, kind, address, address_blind_idx,
             is_primary, source, enc_key_version, created_at, updated_at
           ) VALUES (?, ?, ?, 'email', ?, ?, 1, ?, ?, ?, ?)`,
        )
        .bind(
          identityId,
          principal.organizationId,
          customerId,
          encIdentityAddr,
          addressBlindIdx,
          source,
          keyring.activeKeyId,
          nowMs,
          nowMs,
        ),
    ]);
  } catch (err: unknown) {
    if (isUniqueConstraintError(err)) {
      const owner = await findEmailOwnerCustomerId(
        d1,
        keyring,
        principal.organizationId,
        normalizedEmail,
      );
      throw new ConflictError(
        ERROR_CODES.IDENTITY_IN_USE,
        "An identity with this email address already belongs to another customer.",
        await buildIdentityInUseDetails(d1, principal, owner?.customerId),
      );
    }
    throw err;
  }

  return {
    id: customerId,
    organizationId: principal.organizationId,
    name: trimmedName,
    email: normalizedEmail,
    company,
    phone,
    notes,
    encKeyVersion: keyring.activeKeyId,
    lastContactedAt: null,
    createdAt: nowMs,
    updatedAt: nowMs,
  };
}

/**
 * Atomically updates a customer's FLE profile fields and (when `email` changes)
 * rotates primary identity inside a single `d1.batch()` with ownership fencing.
 */
export async function updateCustomer(
  d1: D1Database,
  keyring: Keyring,
  env: CustomerRepoEnv,
  principal: Principal,
  customerId: string,
  input: UpdateCustomerInput,
): Promise<CustomerRecord> {
  const row = await loadScopedCustomerRow(d1, principal, customerId);
  const current = await decryptCustomerRow(keyring, row);
  const nowMs = input.nowMs ?? Date.now();
  const searchMode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);

  const nextName = input.name !== undefined ? input.name.trim() : current.name;
  if (nextName.length === 0) {
    throw new ValidationError("Customer name cannot be empty.");
  }
  const nextEmail = input.email !== undefined ? normalizeEmailAddress(input.email) : current.email;
  const emailChanged = nextEmail !== current.email.toLowerCase();
  const nextCompany =
    input.company !== undefined
      ? input.company?.trim()
        ? input.company.trim()
        : null
      : current.company;
  const nextPhone =
    input.phone !== undefined ? (input.phone?.trim() ? input.phone.trim() : null) : current.phone;
  const nextNotes = input.notes !== undefined ? input.notes : current.notes;

  let existingSameCustomerIdentityId: string | null = null;
  if (emailChanged) {
    const owner = await findEmailOwnerCustomerId(d1, keyring, principal.organizationId, nextEmail);
    if (owner && owner.customerId !== customerId) {
      throw new ConflictError(
        ERROR_CODES.IDENTITY_IN_USE,
        "Email address is already in use by another customer.",
        await buildIdentityInUseDetails(d1, principal, owner.customerId),
      );
    }
    if (owner && owner.customerId === customerId) {
      existingSameCustomerIdentityId = owner.identityId;
    }
  }

  const [encName, encEmail, encPhone, encNotes, primaryEmailBlindIdx, addressBlindIdx] =
    await Promise.all([
      encryptField(
        keyring,
        {
          organizationId: principal.organizationId,
          tableName: "customers",
          rowId: customerId,
          columnName: "name",
        },
        nextName,
      ),
      encryptField(
        keyring,
        {
          organizationId: principal.organizationId,
          tableName: "customers",
          rowId: customerId,
          columnName: "email",
        },
        nextEmail,
      ),
      encryptNullableField(
        keyring,
        {
          organizationId: principal.organizationId,
          tableName: "customers",
          rowId: customerId,
          columnName: "phone",
        },
        nextPhone,
      ),
      encryptNullableField(
        keyring,
        {
          organizationId: principal.organizationId,
          tableName: "customers",
          rowId: customerId,
          columnName: "notes",
        },
        nextNotes,
      ),
      computeBlindIndex(keyring, {
        organizationId: principal.organizationId,
        tableName: "customers",
        columnName: "email",
        value: nextEmail,
      }),
      computeBlindIndex(keyring, {
        organizationId: principal.organizationId,
        tableName: "customer_identities",
        columnName: "address",
        value: nextEmail,
      }),
    ]);

  const normalizedSearch = formatNormalizedSearch(searchMode, [
    nextName,
    nextEmail,
    nextCompany,
    nextPhone,
  ]);

  const batchStmts: D1PreparedStatement[] = [];

  if (emailChanged) {
    batchStmts.push(
      d1
        .prepare(
          `UPDATE customer_identities
           SET is_primary = 0, updated_at = ?
           WHERE organization_id = ? AND customer_id = ? AND is_primary = 1`,
        )
        .bind(nowMs, principal.organizationId, customerId),
    );

    if (existingSameCustomerIdentityId) {
      const encExistingAddr = await encryptField(
        keyring,
        {
          organizationId: principal.organizationId,
          tableName: "customer_identities",
          rowId: existingSameCustomerIdentityId,
          columnName: "address",
        },
        nextEmail,
      );
      batchStmts.push(
        d1
          .prepare(
            `UPDATE customer_identities
             SET is_primary = 1,
                 address = ?,
                 address_blind_idx = ?,
                 enc_key_version = ?,
                 updated_at = ?
             WHERE organization_id = ? AND customer_id = ? AND id = ?`,
          )
          .bind(
            encExistingAddr,
            addressBlindIdx,
            keyring.activeKeyId,
            nowMs,
            principal.organizationId,
            customerId,
            existingSameCustomerIdentityId,
          ),
      );
    } else {
      const newIdentityId = generateId(ID_PREFIXES.customerIdentity);
      const encNewAddr = await encryptField(
        keyring,
        {
          organizationId: principal.organizationId,
          tableName: "customer_identities",
          rowId: newIdentityId,
          columnName: "address",
        },
        nextEmail,
      );
      // Ownership-fenced upsert matching Spec 01 §3.2
      batchStmts.push(
        d1
          .prepare(
            `INSERT INTO customer_identities (
               id, organization_id, customer_id, kind, address, address_blind_idx,
               is_primary, source, enc_key_version, created_at, updated_at
             ) VALUES (?, ?, ?, 'email', ?, ?, 1, 'manual', ?, ?, ?)
             ON CONFLICT(organization_id, address_blind_idx) DO UPDATE SET
               is_primary = 1,
               address = excluded.address,
               enc_key_version = excluded.enc_key_version,
               updated_at = excluded.updated_at
             WHERE customer_identities.customer_id = excluded.customer_id`,
          )
          .bind(
            newIdentityId,
            principal.organizationId,
            customerId,
            encNewAddr,
            addressBlindIdx,
            keyring.activeKeyId,
            nowMs,
            nowMs,
          ),
      );
    }
  }

  batchStmts.push(
    d1
      .prepare(
        `UPDATE customers
         SET name = ?,
             email = ?,
             primary_email_blind_idx = ?,
             company = ?,
             phone = ?,
             notes = ?,
             normalized_search = ?,
             enc_key_version = ?,
             updated_at = ?
         WHERE organization_id = ? AND id = ?`,
      )
      .bind(
        encName,
        encEmail,
        primaryEmailBlindIdx,
        nextCompany,
        encPhone,
        encNotes,
        normalizedSearch,
        keyring.activeKeyId,
        nowMs,
        principal.organizationId,
        customerId,
      ),
  );

  try {
    await d1.batch(batchStmts);
  } catch (err: unknown) {
    if (isUniqueConstraintError(err)) {
      const owner = await findEmailOwnerCustomerId(
        d1,
        keyring,
        principal.organizationId,
        nextEmail,
      );
      throw new ConflictError(
        ERROR_CODES.IDENTITY_IN_USE,
        "Email address is already in use by another customer.",
        await buildIdentityInUseDetails(d1, principal, owner?.customerId),
      );
    }
    throw err;
  }

  return {
    id: customerId,
    organizationId: principal.organizationId,
    name: nextName,
    email: nextEmail,
    company: nextCompany,
    phone: nextPhone,
    notes: nextNotes,
    encKeyVersion: keyring.activeKeyId,
    lastContactedAt: current.lastContactedAt,
    createdAt: current.createdAt,
    updatedAt: nowMs,
  };
}

/**
 * Adds a secondary (or optionally promoted primary) identity to a customer,
 * rejecting cross-customer blind-index collisions with `409 identity_in_use`.
 */
export async function addCustomerIdentity(
  d1: D1Database,
  keyring: Keyring,
  env: CustomerRepoEnv,
  principal: Principal,
  customerId: string,
  input: AddCustomerIdentityInput,
): Promise<CustomerIdentityRecord> {
  await loadScopedCustomerRow(d1, principal, customerId);

  const normalizedAddress = normalizeEmailAddress(input.address);
  const existingOwner = await findEmailOwnerCustomerId(
    d1,
    keyring,
    principal.organizationId,
    normalizedAddress,
  );
  if (existingOwner) {
    throw new ConflictError(
      ERROR_CODES.IDENTITY_IN_USE,
      existingOwner.customerId === customerId
        ? "This identity already exists on this customer."
        : "This identity is already associated with another customer.",
      await buildIdentityInUseDetails(d1, principal, existingOwner.customerId),
    );
  }

  const nowMs = input.nowMs ?? Date.now();
  const identityId = generateId(ID_PREFIXES.customerIdentity);
  const kind = input.kind ?? "email";
  const source: CustomerIdentitySource = input.source ?? "manual";

  const [encAddress, addressBlindIdx] = await Promise.all([
    encryptField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "customer_identities",
        rowId: identityId,
        columnName: "address",
      },
      normalizedAddress,
    ),
    computeBlindIndex(keyring, {
      organizationId: principal.organizationId,
      tableName: "customer_identities",
      columnName: "address",
      value: normalizedAddress,
    }),
  ]);

  try {
    await d1
      .prepare(
        `INSERT INTO customer_identities (
           id, organization_id, customer_id, kind, address, address_blind_idx,
           is_primary, source, enc_key_version, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)`,
      )
      .bind(
        identityId,
        principal.organizationId,
        customerId,
        kind,
        encAddress,
        addressBlindIdx,
        source,
        keyring.activeKeyId,
        nowMs,
        nowMs,
      )
      .run();
  } catch (err: unknown) {
    if (isUniqueConstraintError(err)) {
      const owner = await findEmailOwnerCustomerId(
        d1,
        keyring,
        principal.organizationId,
        normalizedAddress,
      );
      throw new ConflictError(
        ERROR_CODES.IDENTITY_IN_USE,
        "This identity is already associated with a customer.",
        await buildIdentityInUseDetails(d1, principal, owner?.customerId),
      );
    }
    throw err;
  }

  if (input.isPrimary === true) {
    await setPrimaryCustomerIdentity(d1, keyring, env, principal, customerId, identityId, nowMs);
  }

  return {
    id: identityId,
    organizationId: principal.organizationId,
    customerId,
    kind,
    address: normalizedAddress,
    isPrimary: input.isPrimary === true,
    source,
    encKeyVersion: keyring.activeKeyId,
    createdAt: nowMs,
    updatedAt: nowMs,
  };
}

/**
 * Promotes `identityId` to primary for `customerId`, validating the exact single-primary
 * invariant via Bend 2 `rotatePrimaryIdentity` and mirroring `customers.email` +
 * `customers.primary_email_blind_idx` atomically in one `d1.batch()`.
 */
export async function setPrimaryCustomerIdentity(
  d1: D1Database,
  keyring: Keyring,
  env: CustomerRepoEnv,
  principal: Principal,
  customerId: string,
  identityId: string,
  nowMs: number = Date.now(),
): Promise<{
  readonly customer: CustomerRecord;
  readonly identities: readonly CustomerIdentityRecord[];
}> {
  const custRow = await loadScopedCustomerRow(d1, principal, customerId);
  const currentCustomer = await decryptCustomerRow(keyring, custRow);

  const identRes = await d1
    .prepare(
      `SELECT id, organization_id, customer_id, kind, address, address_blind_idx,
              is_primary, source, enc_key_version, created_at, updated_at
       FROM customer_identities
       WHERE organization_id = ? AND customer_id = ?
       ORDER BY is_primary DESC, created_at ASC, id ASC
       LIMIT 100`,
    )
    .bind(principal.organizationId, customerId)
    .all<CustomerIdentityDbRow>();

  const targetRow = identRes.results.find((r) => r.id === identityId);
  if (!targetRow) {
    throw new NotFoundError("Customer identity not found.");
  }

  // Formally verify single-primary invariant via Bend 2 `rotatePrimaryIdentity`.
  const privacyIdents: PrivacyIdentityRow[] = identRes.results.map((r) => ({
    id: r.id,
    customerId: r.customer_id,
    addressIdx: r.address_blind_idx,
    isPrimary: r.is_primary === 1,
  }));
  rotatePrimaryIdentity(privacyIdents, customerId, identityId);

  const targetAddress = await decryptField(
    keyring,
    {
      organizationId: principal.organizationId,
      tableName: "customer_identities",
      rowId: targetRow.id,
      columnName: "address",
    },
    targetRow.address,
  );
  const normalizedTarget = normalizeEmailAddress(targetAddress);
  const searchMode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);

  // Re-encrypt customer FLE fields under activeKeyId if key rotated so `enc_key_version` stays exact.
  const [encName, encEmail, encPhone, encNotes, primaryEmailBlindIdx] = await Promise.all([
    encryptField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "customers",
        rowId: customerId,
        columnName: "name",
      },
      currentCustomer.name,
    ),
    encryptField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "customers",
        rowId: customerId,
        columnName: "email",
      },
      normalizedTarget,
    ),
    encryptNullableField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "customers",
        rowId: customerId,
        columnName: "phone",
      },
      currentCustomer.phone,
    ),
    encryptNullableField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "customers",
        rowId: customerId,
        columnName: "notes",
      },
      currentCustomer.notes,
    ),
    computeBlindIndex(keyring, {
      organizationId: principal.organizationId,
      tableName: "customers",
      columnName: "email",
      value: normalizedTarget,
    }),
  ]);

  const normalizedSearch = formatNormalizedSearch(searchMode, [
    currentCustomer.name,
    normalizedTarget,
    currentCustomer.company,
    currentCustomer.phone,
  ]);

  try {
    await d1.batch([
      d1
        .prepare(
          `UPDATE customer_identities
           SET is_primary = 0, updated_at = ?
           WHERE organization_id = ? AND customer_id = ? AND is_primary = 1 AND id <> ?`,
        )
        .bind(nowMs, principal.organizationId, customerId, identityId),
      d1
        .prepare(
          `UPDATE customer_identities
           SET is_primary = 1, updated_at = ?
           WHERE organization_id = ? AND customer_id = ? AND id = ?`,
        )
        .bind(nowMs, principal.organizationId, customerId, identityId),
      d1
        .prepare(
          `UPDATE customers
           SET name = ?,
               email = ?,
               primary_email_blind_idx = ?,
               phone = ?,
               notes = ?,
               normalized_search = ?,
               enc_key_version = ?,
               updated_at = ?
           WHERE organization_id = ? AND id = ?`,
        )
        .bind(
          encName,
          encEmail,
          primaryEmailBlindIdx,
          encPhone,
          encNotes,
          normalizedSearch,
          keyring.activeKeyId,
          nowMs,
          principal.organizationId,
          customerId,
        ),
    ]);
  } catch (err: unknown) {
    if (isUniqueConstraintError(err)) {
      throw new ConflictError(
        ERROR_CODES.IDENTITY_IN_USE,
        "Cannot promote identity because its email conflicts with another customer.",
      );
    }
    throw err;
  }

  const detail = await getCustomerById(d1, keyring, principal, customerId);
  return {
    customer: detail.customer,
    identities: detail.identities,
  };
}

/**
 * Safely deletes a non-primary customer identity, validated via Bend 2 `planSafeIdentityDelete`
 * and race-fenced in SQL with `AND is_primary = 0` + `meta.changes === 1`.
 */
export async function deleteCustomerIdentity(
  d1: D1Database,
  principal: Principal,
  customerId: string,
  identityId: string,
): Promise<{ readonly deletedId: string }> {
  await loadScopedCustomerRow(d1, principal, customerId);

  const identRes = await d1
    .prepare(
      `SELECT id, customer_id, address_blind_idx, is_primary
       FROM customer_identities
       WHERE organization_id = ? AND customer_id = ?
       LIMIT 100`,
    )
    .bind(principal.organizationId, customerId)
    .all<{ id: string; customer_id: string; address_blind_idx: string; is_primary: number }>();

  const target = identRes.results.find((r) => r.id === identityId);
  if (!target) {
    throw new NotFoundError("Customer identity not found.");
  }

  // Bend 2 `planSafeIdentityDelete` retains primary identities (refusing deletion).
  const privacyRows: PrivacyIdentityRow[] = identRes.results.map((r) => ({
    id: r.id,
    customerId: r.customer_id,
    addressIdx: r.address_blind_idx,
    isPrimary: r.is_primary === 1,
  }));
  const remaining = planSafeIdentityDelete(privacyRows, customerId, identityId);
  const stillPresent = remaining.some((r) => r.id === identityId);
  if (stillPresent) {
    throw new ConflictError(
      ERROR_CODES.CONFLICT,
      "Cannot delete the primary customer identity. Promote another identity first.",
    );
  }

  const res = await d1
    .prepare(
      `DELETE FROM customer_identities
       WHERE organization_id = ?
         AND customer_id = ?
         AND id = ?
         AND is_primary = 0`,
    )
    .bind(principal.organizationId, customerId, identityId)
    .run();

  if (getChangedRowCount(res) !== 1) {
    throw new ConflictError(
      ERROR_CODES.CONFLICT,
      "Identity could not be deleted (it may have been promoted to primary or removed concurrently).",
    );
  }

  return { deletedId: identityId };
}

/**
 * Atomically merges `sourceCustomerId` into `targetCustomerId` using Bend 2 `planCustomerMerge`:
 * - Guards against active `erasure` maintenance tasks for either customer.
 * - Preserves FLE AAD stability on child rows (`customer_identities`, `tickets`, `messages`, `csat_surveys`).
 * - Explicitly re-parents `customer_identities`, `tickets`, `messages`, **`csat_surveys`** (`ON DELETE RESTRICT`),
 *   and `customer_tags` BEFORE deleting the source customer inside ONE atomic `d1.batch()`.
 * - Re-encrypts coalesced `notes` and `phone` under `targetCustomerId`'s 6-field AAD.
 * - Enqueues a durable `maintenance_tasks` (`kind = 'search'`) refresh for `targetCustomerId`.
 */
export async function mergeCustomers(
  d1: D1Database,
  keyring: Keyring,
  env: CustomerRepoEnv,
  principal: Principal,
  targetCustomerId: string,
  sourceCustomerId: string,
  options: MergeCustomersOptions = {},
): Promise<MergeCustomersResult> {
  if (sourceCustomerId === targetCustomerId) {
    throw new ValidationError("Cannot merge a customer into itself.");
  }

  const nowMs = options.nowMs ?? Date.now();
  const [targetRow, sourceRow] = await Promise.all([
    loadScopedCustomerRow(d1, principal, targetCustomerId),
    loadScopedCustomerRow(d1, principal, sourceCustomerId),
  ]);

  // Guard against active GDPR erasure tasks on either source or target (Spec 01 §3.2).
  const activeErasure = await d1
    .prepare(
      `SELECT id
       FROM maintenance_tasks
       WHERE organization_id = ?
         AND kind = 'erasure'
         AND status = 'pending'
         AND customer_id IN (?, ?)
       LIMIT 1`,
    )
    .bind(principal.organizationId, targetCustomerId, sourceCustomerId)
    .first<{ id: string }>();

  if (activeErasure) {
    throw new ConflictError(
      ERROR_CODES.CONFLICT,
      "Cannot merge customers while an erasure task is active for one of them.",
    );
  }

  const [targetDecrypted, sourceDecrypted, countRow, graphIdents, graphTickets, graphCsat] =
    await Promise.all([
      decryptCustomerRow(keyring, targetRow),
      decryptCustomerRow(keyring, sourceRow),
      d1
        .prepare(
          `SELECT
             (SELECT COUNT(*) FROM tickets WHERE organization_id = ? AND customer_id = ?) AS ticket_count,
             (SELECT COUNT(*) FROM customer_identities WHERE organization_id = ? AND customer_id = ?) AS identity_count,
             (SELECT COUNT(*) FROM csat_surveys WHERE organization_id = ? AND customer_id = ?) AS csat_count`,
        )
        .bind(
          principal.organizationId,
          sourceCustomerId,
          principal.organizationId,
          sourceCustomerId,
          principal.organizationId,
          sourceCustomerId,
        )
        .first<{ ticket_count: number; identity_count: number; csat_count: number }>(),
      d1
        .prepare(
          `SELECT id, customer_id, address_blind_idx, is_primary
           FROM customer_identities
           WHERE organization_id = ? AND customer_id IN (?, ?)
           LIMIT ?`,
        )
        .bind(principal.organizationId, targetCustomerId, sourceCustomerId, MAX_PRIVACY_ROWS)
        .all<{ id: string; customer_id: string; address_blind_idx: string; is_primary: number }>(),
      d1
        .prepare(
          `SELECT id, customer_id
           FROM tickets
           WHERE organization_id = ? AND customer_id IN (?, ?)
           LIMIT ?`,
        )
        .bind(principal.organizationId, targetCustomerId, sourceCustomerId, MAX_PRIVACY_ROWS)
        .all<{ id: string; customer_id: string }>(),
      d1
        .prepare(
          `SELECT id, ticket_id, customer_id, coalesce(rating, 0) AS rating
           FROM csat_surveys
           WHERE organization_id = ? AND customer_id IN (?, ?)
           LIMIT ?`,
        )
        .bind(principal.organizationId, targetCustomerId, sourceCustomerId, MAX_PRIVACY_ROWS)
        .all<{ id: string; ticket_id: string; customer_id: string; rating: number }>(),
    ]);

  // Formally verify merge plan via Bend 2 `planCustomerMerge` (zero dangling source refs & single primary).
  const workspaceDb: PrivacyWorkspaceDb = {
    customers: [
      {
        id: targetDecrypted.id,
        email: targetRow.primary_email_blind_idx,
        internalNotes: targetDecrypted.notes,
      },
      {
        id: sourceDecrypted.id,
        email: sourceRow.primary_email_blind_idx,
        internalNotes: sourceDecrypted.notes,
      },
    ],
    identities: graphIdents.results.map((r) => ({
      id: r.id,
      customerId: r.customer_id,
      addressIdx: r.address_blind_idx,
      isPrimary: r.is_primary === 1,
    })),
    tickets: graphTickets.results.map((r) => ({
      id: r.id,
      customerId: r.customer_id,
    })),
    messages: [],
    csatSurveys: graphCsat.results.map((r) => ({
      id: r.id,
      ticketId: r.ticket_id,
      customerId: r.customer_id,
      score: r.rating,
    })),
    automationRuns: [],
    attachments: [],
    outboundJobs: [],
  };
  planCustomerMerge(workspaceDb, sourceCustomerId, targetCustomerId);

  const movedTickets = countRow?.ticket_count ?? 0;
  const movedIdentities = countRow?.identity_count ?? 0;
  const movedCsatSurveys = countRow?.csat_count ?? 0;

  // Coalesce notes, phone, company, last_contacted_at and re-encrypt under `targetCustomerId`'s AAD!
  const mergedNotes =
    targetDecrypted.notes && sourceDecrypted.notes
      ? `${targetDecrypted.notes}\n\n${sourceDecrypted.notes}`
      : (targetDecrypted.notes ?? sourceDecrypted.notes ?? null);
  const mergedPhone = targetDecrypted.phone ?? sourceDecrypted.phone ?? null;
  const mergedCompany = targetDecrypted.company ?? sourceDecrypted.company ?? null;
  const mergedLastContactedAt =
    targetDecrypted.lastContactedAt !== null && sourceDecrypted.lastContactedAt !== null
      ? Math.max(targetDecrypted.lastContactedAt, sourceDecrypted.lastContactedAt)
      : (targetDecrypted.lastContactedAt ?? sourceDecrypted.lastContactedAt);

  const searchMode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);
  const [encName, encEmail, encPhone, encNotes, primaryEmailBlindIdx] = await Promise.all([
    encryptField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "customers",
        rowId: targetCustomerId,
        columnName: "name",
      },
      targetDecrypted.name,
    ),
    encryptField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "customers",
        rowId: targetCustomerId,
        columnName: "email",
      },
      targetDecrypted.email,
    ),
    encryptNullableField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "customers",
        rowId: targetCustomerId,
        columnName: "phone",
      },
      mergedPhone,
    ),
    encryptNullableField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "customers",
        rowId: targetCustomerId,
        columnName: "notes",
      },
      mergedNotes,
    ),
    computeBlindIndex(keyring, {
      organizationId: principal.organizationId,
      tableName: "customers",
      columnName: "email",
      value: targetDecrypted.email,
    }),
  ]);

  const normalizedSearch = formatNormalizedSearch(searchMode, [
    targetDecrypted.name,
    targetDecrypted.email,
    mergedCompany,
    mergedPhone,
  ]);

  const activityStmt = buildActivityLogStatement(d1, {
    organizationId: principal.organizationId,
    actorUserId: principal.userId,
    actorType: resolveActorType(principal),
    actorLabel: resolveActorLabel(principal, options.session),
    eventType: "customer.merged",
    entityType: "customer",
    entityId: targetCustomerId,
    metadata: {
      sourceCustomerId,
      targetCustomerId,
      movedTickets,
      movedIdentities,
      movedCsatSurveys,
    },
    requestId: options.requestId,
    createdAt: nowMs,
  });

  const maintTaskId = generateId(ID_PREFIXES.maintenanceTask);

  // Execute ONE atomic D1 batch in strict Spec 01 §3.2 order: re-parent ALL children BEFORE deleting source!
  await d1.batch([
    activityStmt.statement,
    // 1. Re-parent customer_identities (demoted to secondary with source='merge')
    d1
      .prepare(
        `UPDATE customer_identities
         SET customer_id = ?, is_primary = 0, source = 'merge', updated_at = ?
         WHERE organization_id = ? AND customer_id = ?`,
      )
      .bind(targetCustomerId, nowMs, principal.organizationId, sourceCustomerId),
    // 2. Re-parent tickets
    d1
      .prepare(
        `UPDATE tickets
         SET customer_id = ?, version = version + 1, updated_at = ?
         WHERE organization_id = ? AND customer_id = ?`,
      )
      .bind(targetCustomerId, nowMs, principal.organizationId, sourceCustomerId),
    // 3. Re-parent customer-authored messages
    d1
      .prepare(
        `UPDATE messages
         SET author_customer_id = ?
         WHERE organization_id = ? AND author_customer_id = ?`,
      )
      .bind(targetCustomerId, principal.organizationId, sourceCustomerId),
    // 4. Re-parent csat_surveys (CRITICAL: preserves all ratings & encrypted comments; enforced by ON DELETE RESTRICT!)
    d1
      .prepare(
        `UPDATE csat_surveys
         SET customer_id = ?, updated_at = ?
         WHERE organization_id = ? AND customer_id = ?`,
      )
      .bind(targetCustomerId, nowMs, principal.organizationId, sourceCustomerId),
    // 5. Copy non-duplicate customer_tags to target & remove source customer_tags
    d1
      .prepare(
        `INSERT INTO customer_tags (organization_id, customer_id, tag_id)
         SELECT organization_id, ?, tag_id
         FROM customer_tags
         WHERE organization_id = ? AND customer_id = ?
         ON CONFLICT(customer_id, tag_id) DO NOTHING`,
      )
      .bind(targetCustomerId, principal.organizationId, sourceCustomerId),
    d1
      .prepare(
        `DELETE FROM customer_tags
         WHERE organization_id = ? AND customer_id = ?`,
      )
      .bind(principal.organizationId, sourceCustomerId),
    // 6. Update target customer with freshly FLE-encrypted coalesced fields
    d1
      .prepare(
        `UPDATE customers
         SET name = ?,
             email = ?,
             primary_email_blind_idx = ?,
             company = ?,
             phone = ?,
             notes = ?,
             normalized_search = ?,
             enc_key_version = ?,
             last_contacted_at = ?,
             updated_at = ?
         WHERE organization_id = ? AND id = ?`,
      )
      .bind(
        encName,
        encEmail,
        primaryEmailBlindIdx,
        mergedCompany,
        encPhone,
        encNotes,
        normalizedSearch,
        keyring.activeKeyId,
        mergedLastContactedAt,
        nowMs,
        principal.organizationId,
        targetCustomerId,
      ),
    // 7. Delete source customer ONLY after all children have been re-parented
    d1
      .prepare(
        `DELETE FROM customers
         WHERE organization_id = ? AND id = ?`,
      )
      .bind(principal.organizationId, sourceCustomerId),
    // 8. Enqueue durable search refresh task for target customer
    d1
      .prepare(
        `INSERT INTO maintenance_tasks (
           id, kind, organization_id, customer_id, cursor, generation,
           status, attempts, lease_until, dispatch_until, next_attempt_at,
           created_at, updated_at
         ) VALUES (?, 'search', ?, ?, NULL, 1, 'pending', 0, 0, 0, ?, ?, ?)`,
      )
      .bind(maintTaskId, principal.organizationId, targetCustomerId, nowMs, nowMs, nowMs),
  ]);

  return {
    customer: {
      id: targetCustomerId,
      organizationId: principal.organizationId,
      name: targetDecrypted.name,
      email: targetDecrypted.email,
      company: mergedCompany,
      phone: mergedPhone,
      notes: mergedNotes,
      encKeyVersion: keyring.activeKeyId,
      lastContactedAt: mergedLastContactedAt,
      createdAt: targetDecrypted.createdAt,
      updatedAt: nowMs,
    },
    movedTickets,
    movedIdentities,
    movedCsatSurveys,
  };
}
