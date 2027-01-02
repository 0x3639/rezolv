// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import {
  MAX_PRIVACY_ROWS,
  planCustomerMerge,
  planSafeIdentityDelete,
  rotatePrimaryIdentity,
  type PrivacyIdentityRow,
} from "../core";
import {
  computeBlindIndex,
  computeBlindIndexCandidates,
  decryptRow,
  encryptColumns,
  extractSearchWords,
  resolveSearchEncryptionMode,
  type Keyring,
} from "../crypto";
import {
  getChangedRowCount,
  isGuardAbort,
  isUniqueConstraintError,
  resultRows,
} from "../db/d1-helpers";
import { camelRow, type DbRow } from "../db/rows";
import type { Env } from "../env";
import type { SessionRecord } from "../middleware";
import { buildActivityLogStatement } from "../services/primitives";
import {
  ConflictError,
  ERROR_CODES,
  ForbiddenError,
  NotFoundError,
  ValidationError,
} from "../shared/errors";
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
  buildKeysetClause,
  buildKeysetPage,
  buildTicketInboxClause,
  clampPaginationLimit,
  decodeKeysetCursor,
  formatNormalizedSearch,
  resolveActorLabel,
  resolveActorType,
  type KeysetCursor,
  type SqlClause,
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

type CustomerRow = DbRow<CustomerRecord>;
type IdentityRow = DbRow<CustomerIdentityRecord>;
type TicketSummaryRow = DbRow<CustomerTicketSummary>;

interface IdentityGraphRow {
  readonly id: string;
  readonly customer_id: string;
  readonly address_blind_idx: string;
  readonly is_primary: number;
}

const CUSTOMER_COLS = `
  c.id, c.organization_id, c.name, c.email, c.company, c.phone, c.notes,
  c.enc_key_version, c.last_contacted_at, c.created_at, c.updated_at
`;

/** Company letters folded in SQL per search; D1 rejects expressions nested deeper than 100. */
const MAX_FOLDED_SEARCH_LETTERS = 64;

function normalizeEmailAddress(raw: string): string {
  const normalized = raw.trim().normalize("NFKC").toLowerCase();
  if (normalized.length < 3 || !normalized.includes("@") || normalized.length > 320) {
    throw new ValidationError("A valid email address is required.");
  }
  return normalized;
}

function defaultNameFromEmail(email: string): string {
  return email.split("@")[0]?.trim() || email;
}

/** Blank optional fields are stored as `NULL`, so "no value" has exactly one representation. */
function trimToNull(value: string | null | undefined): string | null {
  return value?.trim() || null;
}

/** Like `trimToNull`, but keeps the surrounding whitespace of non-blank notes. */
function notesToNull(value: string | null | undefined): string | null {
  return value?.trim() ? value : null;
}

async function decryptCustomer(keyring: Keyring, row: CustomerRow): Promise<CustomerRecord> {
  return camelRow(await decryptRow(keyring, "customers", row, ["name", "email", "phone", "notes"]));
}

async function decryptIdentity(
  keyring: Keyring,
  row: IdentityRow,
): Promise<CustomerIdentityRecord> {
  const identity = camelRow(await decryptRow(keyring, "customer_identities", row, ["address"]));
  return { ...identity, isPrimary: identity.isPrimary === 1 };
}

async function decryptTicketSummary(
  keyring: Keyring,
  organizationId: string,
  row: TicketSummaryRow,
): Promise<CustomerTicketSummary> {
  return camelRow(
    await decryptRow(keyring, "tickets", row, ["subject", "last_message_preview"], {
      organizationId,
    }),
  );
}

// --- Statements -------------------------------------------------------------

/**
 * Selects one customer verifying BOTH `organization_id` and `InboxLattice`;
 * unwrap its batch result with `requireCustomer`.
 */
function scopedCustomerStatement(
  d1: D1Database,
  principal: Principal,
  customerId: string,
): D1PreparedStatement {
  const inbox = buildCustomerInboxClause(principal, "c");
  return d1
    .prepare(
      `SELECT ${CUSTOMER_COLS}
       FROM customers c
       WHERE c.organization_id = ? AND c.id = ? AND ${inbox.sql}`,
    )
    .bind(principal.organizationId, customerId, ...inbox.params);
}

/** `404 not_found` when the customer is absent or outside the restricted inbox scope. */
function requireCustomer(result: D1Result | undefined): CustomerRow {
  const row = resultRows<CustomerRow>(result)[0];
  if (!row) {
    throw new NotFoundError("Customer not found.");
  }
  return row;
}

function identitiesStatement(
  d1: D1Database,
  organizationId: string,
  customerId: string,
): D1PreparedStatement {
  return d1
    .prepare(
      `SELECT id, organization_id, customer_id, kind, address, is_primary, source,
              enc_key_version, created_at, updated_at
       FROM customer_identities
       WHERE organization_id = ? AND customer_id = ?
       ORDER BY is_primary DESC, created_at ASC, id ASC
       LIMIT 100`,
    )
    .bind(organizationId, customerId);
}

function ticketsStatement(
  d1: D1Database,
  principal: Principal,
  customerId: string,
  limit: number,
  cursor: KeysetCursor | null = null,
): D1PreparedStatement {
  const inbox = buildTicketInboxClause(principal, "t");
  const after = buildKeysetClause(cursor, "+t.updated_at, t.id");
  return d1
    .prepare(
      `SELECT t.id, t.number, t.inbox_id, t.subject, t.status, t.priority,
              t.assigned_user_id, t.assigned_team_id, t.last_message_preview,
              t.message_count, t.version, t.created_at, t.updated_at
       FROM tickets t
       WHERE t.organization_id = ? AND t.customer_id = ? AND ${inbox.sql} AND ${after.sql}
       ORDER BY +t.updated_at DESC, t.id DESC
       LIMIT ?`,
    )
    .bind(principal.organizationId, customerId, ...inbox.params, ...after.params, limit);
}

/**
 * Query for the `(customer_id, identity_id)` owning an email address, matching the blind index of
 * every active + retired key in BOTH `customer_identities` and `customers` (Spec 01 §3.2
 * rotation-window uniqueness guard). `identity_id` is `NULL` for a match on `customers`.
 */
async function emailOwnerQuery(
  keyring: Keyring,
  organizationId: string,
  email: string,
): Promise<SqlClause> {
  const [identityIdx, customerIdx] = await Promise.all([
    computeBlindIndexCandidates(keyring, {
      organizationId,
      tableName: "customer_identities",
      columnName: "address",
      value: email,
    }),
    computeBlindIndexCandidates(keyring, {
      organizationId,
      tableName: "customers",
      columnName: "email",
      value: email,
    }),
  ]);
  return {
    sql: `SELECT customer_id, id AS identity_id
          FROM customer_identities
          WHERE organization_id = ? AND address_blind_idx IN (SELECT value FROM json_each(?))
          UNION ALL
          SELECT id, NULL
          FROM customers
          WHERE organization_id = ? AND primary_email_blind_idx IN (SELECT value FROM json_each(?))`,
    params: [
      organizationId,
      JSON.stringify(identityIdx),
      organizationId,
      JSON.stringify(customerIdx),
    ],
  };
}

/** Narrows `emailOwnerQuery` to one row, preferring the match on `customer_identities`. */
const FIRST_OWNER = "ORDER BY identity_id DESC LIMIT 1";

interface EmailOwnerRow {
  readonly customer_id: string;
  readonly identity_id: string | null;
}

function ownerStatement(d1: D1Database, owner: SqlClause): D1PreparedStatement {
  return d1.prepare(`${owner.sql} ${FIRST_OWNER}`).bind(...owner.params);
}

function ownedCustomerStatement(
  d1: D1Database,
  organizationId: string,
  owner: SqlClause,
): D1PreparedStatement {
  return d1
    .prepare(
      `SELECT ${CUSTOMER_COLS}
       FROM customers c
       WHERE c.organization_id = ?
         AND c.id = (SELECT customer_id FROM (${owner.sql} ${FIRST_OWNER}))`,
    )
    .bind(organizationId, ...owner.params);
}

/**
 * Values for `name, email, primary_email_blind_idx, company, phone, notes, normalized_search,
 * enc_key_version`. Writes always cover all of them: `enc_key_version` describes the whole row, so
 * bumping it while one column stays under a retired key would hide that column from key rotation.
 */
async function customerValues(
  keyring: Keyring,
  env: CustomerRepoEnv,
  customer: CustomerRecord,
): Promise<(string | null)[]> {
  const { id, organizationId, name, email, company, phone, notes } = customer;
  const [encrypted, emailIdx] = await Promise.all([
    encryptColumns(
      keyring,
      { organizationId, tableName: "customers", rowId: id },
      { name, email, phone, notes },
    ),
    computeBlindIndex(keyring, {
      organizationId,
      tableName: "customers",
      columnName: "email",
      value: email,
    }),
  ]);
  const searchMode = resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE);
  return [
    encrypted.name,
    encrypted.email,
    emailIdx,
    company,
    encrypted.phone,
    encrypted.notes,
    formatNormalizedSearch(searchMode, [name, email, company, phone]),
    keyring.activeKeyId,
  ];
}

async function updateCustomerStatement(
  d1: D1Database,
  keyring: Keyring,
  env: CustomerRepoEnv,
  customer: CustomerRecord,
  options: { readonly changesPrimary?: boolean } = {},
): Promise<D1PreparedStatement> {
  // Rolls the batch back (`isGuardAbort`) if the identity it promoted was deleted meanwhile.
  const name = options.changesPrimary
    ? `CASE WHEN EXISTS (
         SELECT 1 FROM customer_identities ci WHERE ci.customer_id = customers.id AND ci.is_primary = 1
       ) THEN ? END`
    : "?";
  // `last_contacted_at` only moves forward: mail may have advanced it since `customer` was read.
  return d1
    .prepare(
      `UPDATE customers
       SET name = ${name}, email = ?, primary_email_blind_idx = ?, company = ?, phone = ?, notes = ?,
           normalized_search = ?, enc_key_version = ?,
           last_contacted_at = nullif(max(coalesce(last_contacted_at, 0), ?), 0),
           updated_at = ?
       WHERE organization_id = ? AND id = ?`,
    )
    .bind(
      ...(await customerValues(keyring, env, customer)),
      customer.lastContactedAt ?? 0,
      customer.updatedAt,
      customer.organizationId,
      customer.id,
    );
}

/** Inserts an identity; does nothing when its customer no longer exists. */
async function insertIdentityStatement(
  d1: D1Database,
  keyring: Keyring,
  identity: CustomerIdentityRecord,
): Promise<D1PreparedStatement> {
  const { id, organizationId, address } = identity;
  const [encrypted, addressIdx] = await Promise.all([
    encryptColumns(
      keyring,
      { organizationId, tableName: "customer_identities", rowId: id },
      { address },
    ),
    computeBlindIndex(keyring, {
      organizationId,
      tableName: "customer_identities",
      columnName: "address",
      value: address,
    }),
  ]);
  return d1
    .prepare(
      `INSERT INTO customer_identities (
         id, organization_id, customer_id, kind, address, address_blind_idx,
         is_primary, source, enc_key_version, created_at, updated_at
       )
       SELECT ?, c.organization_id, c.id, ?, ?, ?, ?, ?, ?, ?, ?
       FROM customers c
       WHERE c.organization_id = ? AND c.id = ?`,
    )
    .bind(
      id,
      identity.kind,
      encrypted.address,
      addressIdx,
      identity.isPrimary ? 1 : 0,
      identity.source,
      identity.encKeyVersion,
      identity.createdAt,
      identity.updatedAt,
      organizationId,
      identity.customerId,
    );
}

function demotePrimaryStatement(d1: D1Database, customer: CustomerRecord): D1PreparedStatement {
  return d1
    .prepare(
      `UPDATE customer_identities
       SET is_primary = 0, updated_at = ?
       WHERE organization_id = ? AND customer_id = ? AND is_primary = 1`,
    )
    .bind(customer.updatedAt, customer.organizationId, customer.id);
}

/** Run after `demotePrimaryStatement`: a customer may have only one primary at any time. */
function promoteIdentityStatement(
  d1: D1Database,
  customer: CustomerRecord,
  identityId: string,
): D1PreparedStatement {
  return d1
    .prepare(
      `UPDATE customer_identities
       SET is_primary = 1, updated_at = ?
       WHERE organization_id = ? AND customer_id = ? AND id = ?`,
    )
    .bind(customer.updatedAt, customer.organizationId, customer.id, identityId);
}

function newIdentity(
  keyring: Keyring,
  customer: Pick<CustomerRecord, "id" | "organizationId">,
  address: string,
  nowMs: number,
  options: Partial<Pick<CustomerIdentityRecord, "kind" | "source" | "isPrimary">>,
): CustomerIdentityRecord {
  return {
    id: generateId(ID_PREFIXES.customerIdentity),
    organizationId: customer.organizationId,
    customerId: customer.id,
    kind: options.kind ?? "email",
    address,
    isPrimary: options.isPrimary ?? false,
    source: options.source ?? "manual",
    encKeyVersion: keyring.activeKeyId,
    createdAt: nowMs,
    updatedAt: nowMs,
  };
}

/**
 * Builds a customer plus its primary identity. The first statement inserts nothing when `owner`
 * already matches, and the second follows suit, so check `meta.changes` of the first.
 */
async function newCustomer(
  d1: D1Database,
  keyring: Keyring,
  env: CustomerRepoEnv,
  organizationId: string,
  owner: SqlClause,
  input: CreateCustomerInput,
): Promise<{
  readonly customer: CustomerRecord;
  readonly statements: readonly [D1PreparedStatement, D1PreparedStatement];
}> {
  const nowMs = input.nowMs ?? Date.now();
  const customer: CustomerRecord = {
    id: generateId(ID_PREFIXES.customer),
    organizationId,
    name: input.name,
    email: input.email,
    company: trimToNull(input.company),
    phone: trimToNull(input.phone),
    notes: notesToNull(input.notes),
    encKeyVersion: keyring.activeKeyId,
    lastContactedAt: null,
    createdAt: nowMs,
    updatedAt: nowMs,
  };
  const identity = newIdentity(keyring, customer, customer.email, nowMs, {
    source: input.source,
    isPrimary: true,
  });
  const [values, identityStatement] = await Promise.all([
    customerValues(keyring, env, customer),
    insertIdentityStatement(d1, keyring, identity),
  ]);
  const customerStatement = d1
    .prepare(
      `INSERT INTO customers (
         name, email, primary_email_blind_idx, company, phone, notes, normalized_search,
         enc_key_version, id, organization_id, created_at, updated_at
       )
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
       WHERE NOT EXISTS (${owner.sql})`,
    )
    .bind(...values, customer.id, organizationId, nowMs, nowMs, ...owner.params);
  return { customer, statements: [customerStatement, identityStatement] };
}

// --- Email ownership --------------------------------------------------------

/**
 * Finds the owner customer ID for an email address across BOTH `customer_identities`
 * (`address_blind_idx`) and `customers` (`primary_email_blind_idx`).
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
  const owner = await emailOwnerQuery(keyring, organizationId, normalizeEmailAddress(email));
  const row = await ownerStatement(d1, owner).first<EmailOwnerRow>();
  return row ? { customerId: row.customer_id, identityId: row.identity_id } : null;
}

/**
 * Atomically resolves or creates a customer + primary identity by email using multi-key
 * blind-index dedup. One batch inserts only if the address is unowned and then reads the owner,
 * so concurrent first-time creation always agrees on a single customer.
 */
export async function findOrCreateCustomerByEmail(
  d1: D1Database,
  keyring: Keyring,
  env: CustomerRepoEnv,
  input: FindOrCreateCustomerInput,
): Promise<FindOrCreateCustomerResult> {
  const { organizationId } = input;
  const email = normalizeEmailAddress(input.email);
  const owner = await emailOwnerQuery(keyring, organizationId, email);
  const { statements } = await newCustomer(d1, keyring, env, organizationId, owner, {
    ...input,
    email,
    name: trimToNull(input.name) ?? defaultNameFromEmail(email),
  });
  const [inserted, , found] = await d1.batch([
    ...statements,
    ownedCustomerStatement(d1, organizationId, owner),
  ]);
  return {
    customer: await decryptCustomer(keyring, requireCustomer(found)),
    created: getChangedRowCount(inserted) === 1,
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

/** Builds `409 identity_in_use`, naming the owner only if `principal` may see that customer. */
async function identityInUse(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  email: string,
  message: string,
): Promise<ConflictError> {
  const owner = await findEmailOwnerCustomerId(d1, keyring, principal.organizationId, email);
  const visible =
    owner !== null && (await isCustomerVisibleToPrincipal(d1, principal, owner.customerId));
  return new ConflictError(
    ERROR_CODES.IDENTITY_IN_USE,
    message,
    visible ? { ownerCustomerId: owner.customerId } : undefined,
  );
}

/** Runs a batch that writes `email`, mapping a lost race for that address to `409 identity_in_use`. */
async function batchClaimingEmail(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  email: string,
  statements: D1PreparedStatement[],
): Promise<D1Result[]> {
  try {
    return await d1.batch(statements);
  } catch (err: unknown) {
    if (isUniqueConstraintError(err)) {
      throw await identityInUse(
        d1,
        keyring,
        principal,
        email,
        "This email address is already in use by a customer.",
      );
    }
    throw isGuardAbort(err)
      ? new ConflictError(
          ERROR_CODES.CONFLICT,
          "The email addresses of this customer were changed meanwhile. Please try again.",
        )
      : err;
  }
}

/** For a write that applies to nothing if the customer was erased since it was read. */
function assertCustomerWritten(result: D1Result | undefined): void {
  if (getChangedRowCount(result) === 0) {
    throw new NotFoundError("Customer not found.");
  }
}

// --- Reads ------------------------------------------------------------------

/**
 * Case-insensitive "company contains" predicate. SQLite's `lower()` folds ASCII only, so the other
 * cased letters of the search term are folded on the column with nested `replace()` calls. Uses
 * `instr` because D1 rejects `LIKE` patterns longer than 50 bytes.
 */
function companyContainsClause(search: string): SqlClause {
  const folds = new Map<string, string>();
  let needle = "";
  for (const char of search) {
    const lower = char.toLowerCase();
    // A few letters lowercase to two code points ("İ"); those only match as typed.
    const folded = [...lower].length === 1 ? lower : char;
    needle += folded;
    for (const variant of [char, folded.toUpperCase()]) {
      const isOtherCase = variant !== folded && variant > "\x7f" && [...variant].length === 1;
      if (isOtherCase && folds.size < MAX_FOLDED_SEARCH_LETTERS) {
        folds.set(variant, folded);
      }
    }
  }
  let column = "lower(coalesce(c.company, ''))";
  for (const [from, to] of folds) {
    column = `replace(${column}, char(${from.codePointAt(0)}), char(${to.codePointAt(0)}))`;
  }
  return { sql: `instr(${column}, ?) > 0`, params: [needle] };
}

/**
 * Email searches probe the multi-key blind indexes, anything else matches the company name;
 * `plaintext_fts` additionally matches every word of the search in `normalized_search`.
 */
async function customerSearchClause(
  keyring: Keyring,
  env: CustomerRepoEnv,
  organizationId: string,
  search: string,
): Promise<SqlClause> {
  if (search.includes("@")) {
    const owner = await emailOwnerQuery(keyring, organizationId, search);
    return { sql: `c.id IN (SELECT customer_id FROM (${owner.sql}))`, params: owner.params };
  }
  const company = companyContainsClause(search);
  if (resolveSearchEncryptionMode(env.SEARCH_ENCRYPTION_MODE) !== "plaintext_fts") {
    return company;
  }
  // `normalized_search` holds bare words, so "O'Brien" has to be split the way it was indexed.
  const words = extractSearchWords(search);
  return {
    sql: `(${company.sql} OR NOT EXISTS (
            SELECT 1 FROM json_each(?) w WHERE instr(c.normalized_search, w.value) = 0
          ))`,
    params: [...company.params, JSON.stringify(words.length > 0 ? words : [search.toLowerCase()])],
  };
}

/**
 * Keyset-paginated customer list scoped by `organization_id` + `InboxLattice`.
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
  const search = options.search?.trim();
  // An email search yields one or two ids: the unary plus makes SQLite look those up instead of
  // walking all customers in list order.
  const scope = search?.includes("@") ? "+c.organization_id = ?" : "c.organization_id = ?";
  const clauses: SqlClause[] = [
    { sql: scope, params: [principal.organizationId] },
    buildCustomerInboxClause(principal, "c"),
    buildKeysetClause(decodeKeysetCursor(options.cursor), "c.updated_at, c.id"),
  ];
  if (search) {
    clauses.push(await customerSearchClause(keyring, env, principal.organizationId, search));
  }

  const res = await d1
    .prepare(
      `SELECT ${CUSTOMER_COLS}
       FROM customers c
       WHERE ${clauses.map((clause) => clause.sql).join(" AND ")}
       ORDER BY c.updated_at DESC, c.id DESC
       LIMIT ?`,
    )
    .bind(...clauses.flatMap((clause) => clause.params), limit + 1)
    .all<CustomerRow>();

  const { rows, ...page } = buildKeysetPage(res.results, limit, (row) => ({
    sortKey: row.updated_at,
    id: row.id,
  }));
  return { items: await Promise.all(rows.map((row) => decryptCustomer(keyring, row))), ...page };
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
  const { organizationId } = principal;
  const [customerRes, identityRes, tagRes, ticketRes] = await d1.batch([
    scopedCustomerStatement(d1, principal, customerId),
    identitiesStatement(d1, organizationId, customerId),
    d1
      .prepare(
        `SELECT t.id, t.name, t.color
         FROM customer_tags ct
         INNER JOIN tags t ON t.id = ct.tag_id
         WHERE +ct.organization_id = ? AND ct.customer_id = ?
         ORDER BY t.name ASC
         LIMIT 100`,
      )
      .bind(organizationId, customerId),
    ticketsStatement(d1, principal, customerId, 30),
  ]);

  const [customer, identities, tickets] = await Promise.all([
    decryptCustomer(keyring, requireCustomer(customerRes)),
    Promise.all(resultRows<IdentityRow>(identityRes).map((r) => decryptIdentity(keyring, r))),
    Promise.all(
      resultRows<TicketSummaryRow>(ticketRes).map((r) =>
        decryptTicketSummary(keyring, organizationId, r),
      ),
    ),
  ]);
  return { customer, identities, tags: resultRows<CustomerTagSummary>(tagRes), tickets };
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
  const limit = clampPaginationLimit(options.limit, 30, 50);
  const cursor = decodeKeysetCursor(options.cursor);
  const [customerRes, ticketRes] = await d1.batch([
    scopedCustomerStatement(d1, principal, customerId),
    ticketsStatement(d1, principal, customerId, limit + 1, cursor),
  ]);
  requireCustomer(customerRes);

  const { rows, ...page } = buildKeysetPage(
    resultRows<TicketSummaryRow>(ticketRes),
    limit,
    (row) => ({ sortKey: row.updated_at, id: row.id }),
  );
  return {
    items: await Promise.all(
      rows.map((row) => decryptTicketSummary(keyring, principal.organizationId, row)),
    ),
    ...page,
  };
}

// --- Writes -----------------------------------------------------------------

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
  // A customer is only visible through a ticket in an allowed inbox. Without one, a restricted key
  // could neither read what it just created nor open a ticket for it, by ID or by email.
  if (principal.inboxes.kind === "restricted") {
    throw new ForbiddenError(
      "API keys restricted to specific inboxes cannot create customers directly. " +
        "Create a ticket with customerEmail instead.",
    );
  }
  const email = normalizeEmailAddress(input.email);
  const name = input.name.trim();
  if (name.length === 0) {
    throw new ValidationError("Customer name is required.");
  }

  const { organizationId } = principal;
  const owner = await emailOwnerQuery(keyring, organizationId, email);
  const { customer, statements } = await newCustomer(d1, keyring, env, organizationId, owner, {
    ...input,
    name,
    email,
  });
  const [inserted] = await d1.batch([...statements]);
  if (getChangedRowCount(inserted) !== 1) {
    throw await identityInUse(
      d1,
      keyring,
      principal,
      email,
      "An identity with this email address already belongs to another customer.",
    );
  }
  return customer;
}

/**
 * Atomically updates a customer's FLE profile fields and (when `email` changes)
 * rotates the primary identity inside a single `d1.batch()`.
 */
export async function updateCustomer(
  d1: D1Database,
  keyring: Keyring,
  env: CustomerRepoEnv,
  principal: Principal,
  customerId: string,
  input: UpdateCustomerInput,
): Promise<CustomerRecord> {
  const nextEmail = input.email === undefined ? null : normalizeEmailAddress(input.email);
  const reads = [scopedCustomerStatement(d1, principal, customerId)];
  if (nextEmail !== null) {
    reads.push(
      ownerStatement(d1, await emailOwnerQuery(keyring, principal.organizationId, nextEmail)),
    );
  }
  const [customerRes, ownerRes] = await d1.batch(reads);
  const current = await decryptCustomer(keyring, requireCustomer(customerRes));
  const nowMs = input.nowMs ?? Date.now();

  const next: CustomerRecord = {
    ...current,
    name: input.name === undefined ? current.name : input.name.trim(),
    email: nextEmail ?? current.email,
    company: trimToNull(input.company === undefined ? current.company : input.company),
    phone: trimToNull(input.phone === undefined ? current.phone : input.phone),
    notes: notesToNull(input.notes === undefined ? current.notes : input.notes),
    encKeyVersion: keyring.activeKeyId,
    updatedAt: nowMs,
  };
  if (next.name.length === 0) {
    throw new ValidationError("Customer name cannot be empty.");
  }

  const changesPrimary = next.email !== current.email.toLowerCase();
  const statements = [await updateCustomerStatement(d1, keyring, env, next, { changesPrimary })];
  if (changesPrimary) {
    const owner = resultRows<EmailOwnerRow>(ownerRes)[0];
    if (owner && owner.customer_id !== customerId) {
      throw await identityInUse(
        d1,
        keyring,
        principal,
        next.email,
        "Email address is already in use by another customer.",
      );
    }
    statements.unshift(
      demotePrimaryStatement(d1, next),
      // A plain insert rolls the whole batch back if another customer claims the address meanwhile.
      owner?.identity_id
        ? promoteIdentityStatement(d1, next, owner.identity_id)
        : await insertIdentityStatement(
            d1,
            keyring,
            newIdentity(keyring, next, next.email, nowMs, { isPrimary: true }),
          ),
    );
  }
  const results = await batchClaimingEmail(d1, keyring, principal, next.email, statements);
  assertCustomerWritten(results.at(-1));
  return next;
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
  const address = normalizeEmailAddress(input.address);
  const [customerRes, ownerRes] = await d1.batch([
    scopedCustomerStatement(d1, principal, customerId),
    ownerStatement(d1, await emailOwnerQuery(keyring, principal.organizationId, address)),
  ]);
  const customerRow = requireCustomer(customerRes);
  const owner = resultRows<EmailOwnerRow>(ownerRes)[0];
  if (owner) {
    throw await identityInUse(
      d1,
      keyring,
      principal,
      address,
      owner.customer_id === customerId
        ? "This identity already exists on this customer."
        : "This identity is already associated with another customer.",
    );
  }

  const nowMs = input.nowMs ?? Date.now();
  const customer = await decryptCustomer(keyring, customerRow);
  const identity = newIdentity(keyring, customer, address, nowMs, input);
  const statements = [await insertIdentityStatement(d1, keyring, identity)];
  if (identity.isPrimary) {
    const next = {
      ...customer,
      email: address,
      encKeyVersion: keyring.activeKeyId,
      updatedAt: nowMs,
    };
    statements.unshift(demotePrimaryStatement(d1, next));
    statements.push(await updateCustomerStatement(d1, keyring, env, next));
  }
  // Ends with the customer's own row if the identity is primary, otherwise with the identity.
  const results = await batchClaimingEmail(d1, keyring, principal, address, statements);
  assertCustomerWritten(results.at(-1));
  return identity;
}

function toPrivacyIdentity(row: IdentityGraphRow): PrivacyIdentityRow {
  return {
    id: row.id,
    customerId: row.customer_id,
    addressIdx: row.address_blind_idx,
    isPrimary: row.is_primary === 1,
  };
}

/**
 * Loads a scoped customer, one of its identities, and the identity rows the Bend 2 kernels need to
 * judge a change to it (the target and the current primary). Throws `404` if either is missing.
 */
async function loadIdentityChange(
  d1: D1Database,
  principal: Principal,
  customerId: string,
  identityId: string,
): Promise<{
  readonly customerRow: CustomerRow;
  readonly target: Pick<IdentityRow, "id" | "organization_id" | "address">;
  readonly identities: readonly PrivacyIdentityRow[];
}> {
  const [customerRes, identityRes] = await d1.batch([
    scopedCustomerStatement(d1, principal, customerId),
    d1
      .prepare(
        `SELECT id, organization_id, customer_id, address, address_blind_idx, is_primary
         FROM customer_identities
         WHERE organization_id = ? AND customer_id = ? AND (id = ? OR is_primary = 1)`,
      )
      .bind(principal.organizationId, customerId, identityId),
  ]);
  const customerRow = requireCustomer(customerRes);
  const rows = resultRows<IdentityGraphRow & Pick<IdentityRow, "organization_id" | "address">>(
    identityRes,
  );
  const target = rows.find((row) => row.id === identityId);
  if (!target) {
    throw new NotFoundError("Customer identity not found.");
  }
  return { customerRow, target, identities: rows.map(toPrivacyIdentity) };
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
  const { customerRow, target, identities } = await loadIdentityChange(
    d1,
    principal,
    customerId,
    identityId,
  );
  rotatePrimaryIdentity(identities, customerId, identityId);

  const [current, { address }] = await Promise.all([
    decryptCustomer(keyring, customerRow),
    decryptRow(keyring, "customer_identities", target, ["address"]),
  ]);
  const customer: CustomerRecord = {
    ...current,
    email: normalizeEmailAddress(address),
    encKeyVersion: keyring.activeKeyId,
    updatedAt: nowMs,
  };
  const results = await batchClaimingEmail(d1, keyring, principal, customer.email, [
    demotePrimaryStatement(d1, customer),
    promoteIdentityStatement(d1, customer, identityId),
    await updateCustomerStatement(d1, keyring, env, customer, { changesPrimary: true }),
    identitiesStatement(d1, principal.organizationId, customerId),
  ]);
  assertCustomerWritten(results[2]);
  return {
    customer,
    identities: await Promise.all(
      resultRows<IdentityRow>(results[3]).map((row) => decryptIdentity(keyring, row)),
    ),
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
  const { identities } = await loadIdentityChange(d1, principal, customerId, identityId);

  // Bend 2 `planSafeIdentityDelete` retains primary identities (refusing deletion).
  const remaining = planSafeIdentityDelete(identities, customerId, identityId);
  if (remaining.some((identity) => identity.id === identityId)) {
    throw new ConflictError(
      ERROR_CODES.CONFLICT,
      "Cannot delete the primary customer identity. Promote another identity first.",
    );
  }

  const res = await d1
    .prepare(
      `DELETE FROM customer_identities
       WHERE organization_id = ? AND customer_id = ? AND id = ? AND is_primary = 0`,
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

  const { organizationId } = principal;
  const nowMs = options.nowMs ?? Date.now();
  // ?1 = organization, ?2 = target customer, ?3 = source customer
  const forBoth = (sql: string) =>
    d1.prepare(sql).bind(organizationId, targetCustomerId, sourceCustomerId);

  const [targetRes, sourceRes, erasureRes, countRes, identityRes, ticketRes, csatRes] =
    await d1.batch([
      scopedCustomerStatement(d1, principal, targetCustomerId),
      scopedCustomerStatement(d1, principal, sourceCustomerId),
      forBoth(
        `SELECT id FROM maintenance_tasks
         WHERE organization_id = ?1 AND kind = 'erasure' AND status = 'pending'
           AND customer_id IN (?2, ?3)
         LIMIT 1`,
      ),
      d1
        .prepare(
          `SELECT
             (SELECT COUNT(*) FROM tickets
              WHERE organization_id = ?1 AND customer_id = ?2) AS moved_tickets,
             (SELECT COUNT(*) FROM customer_identities
              WHERE organization_id = ?1 AND customer_id = ?2) AS moved_identities,
             (SELECT COUNT(*) FROM csat_surveys
              WHERE organization_id = ?1 AND customer_id = ?2) AS moved_csat_surveys`,
        )
        .bind(organizationId, sourceCustomerId),
      forBoth(
        `SELECT id, customer_id, address_blind_idx, is_primary
         FROM customer_identities
         WHERE +organization_id = ?1 AND customer_id IN (?2, ?3)
         LIMIT ${MAX_PRIVACY_ROWS}`,
      ),
      forBoth(
        `SELECT id, customer_id
         FROM tickets
         WHERE organization_id = ?1 AND customer_id IN (?2, ?3)
         LIMIT ${MAX_PRIVACY_ROWS}`,
      ),
      forBoth(
        `SELECT id, ticket_id, customer_id, coalesce(rating, 0) AS score
         FROM csat_surveys
         WHERE organization_id = ?1 AND customer_id IN (?2, ?3)
         LIMIT ${MAX_PRIVACY_ROWS}`,
      ),
    ]);
  const [target, source] = await Promise.all([
    decryptCustomer(keyring, requireCustomer(targetRes)),
    decryptCustomer(keyring, requireCustomer(sourceRes)),
  ]);

  // Guard against active GDPR erasure tasks on either source or target (Spec 01 §3.2).
  if (resultRows(erasureRes).length > 0) {
    throw new ConflictError(
      ERROR_CODES.CONFLICT,
      "Cannot merge customers while an erasure task is active for one of them.",
    );
  }

  // Formally verify merge plan via Bend 2 `planCustomerMerge` (zero dangling source refs & single primary).
  planCustomerMerge(
    {
      customers: [target, source].map(({ id, email, notes }) => ({
        id,
        email,
        internalNotes: notes,
      })),
      identities: resultRows<IdentityGraphRow>(identityRes).map(toPrivacyIdentity),
      tickets: resultRows<{ id: string; customer_id: string }>(ticketRes).map(camelRow),
      messages: [],
      csatSurveys: resultRows<{
        id: string;
        ticket_id: string;
        customer_id: string;
        score: number;
      }>(csatRes).map(camelRow),
      automationRuns: [],
      attachments: [],
      outboundJobs: [],
    },
    sourceCustomerId,
    targetCustomerId,
  );

  const moved = camelRow(resultRows<DbRow<Omit<MergeCustomersResult, "customer">>>(countRes)[0]!);
  // `||`, not `??`: rows written before blanks were normalised can hold an encrypted "".
  const customer: CustomerRecord = {
    ...target,
    company: target.company || source.company || null,
    phone: target.phone || source.phone || null,
    notes: [target.notes, source.notes].filter((notes) => notes?.trim()).join("\n\n") || null,
    encKeyVersion: keyring.activeKeyId,
    lastContactedAt: Math.max(target.lastContactedAt ?? 0, source.lastContactedAt ?? 0) || null,
    updatedAt: nowMs,
  };

  // Execute ONE atomic D1 batch in strict Spec 01 §3.2 order: re-parent ALL children BEFORE deleting source!
  await d1.batch([
    buildActivityLogStatement(d1, {
      organizationId,
      actorUserId: principal.userId,
      actorType: resolveActorType(principal),
      actorLabel: resolveActorLabel(principal, options.session),
      eventType: "customer.merged",
      entityType: "customer",
      entityId: targetCustomerId,
      metadata: { sourceCustomerId, targetCustomerId, ...moved },
      requestId: options.requestId,
      createdAt: nowMs,
    }).statement,
    // 1. Re-parent customer_identities (demoted to secondary with source='merge')
    d1
      .prepare(
        `UPDATE customer_identities
         SET customer_id = ?, is_primary = 0, source = 'merge', updated_at = ?
         WHERE organization_id = ? AND customer_id = ?`,
      )
      .bind(targetCustomerId, nowMs, organizationId, sourceCustomerId),
    // 2. Re-parent tickets
    d1
      .prepare(
        `UPDATE tickets
         SET customer_id = ?, version = version + 1, updated_at = ?
         WHERE organization_id = ? AND customer_id = ?`,
      )
      .bind(targetCustomerId, nowMs, organizationId, sourceCustomerId),
    // 3. Re-parent customer-authored messages
    forBoth(
      `UPDATE messages SET author_customer_id = ?2
       WHERE organization_id = ?1 AND author_customer_id = ?3`,
    ),
    // 4. Re-parent csat_surveys (CRITICAL: preserves all ratings & encrypted comments; enforced by ON DELETE RESTRICT!)
    d1
      .prepare(
        `UPDATE csat_surveys
         SET customer_id = ?, updated_at = ?
         WHERE organization_id = ? AND customer_id = ?`,
      )
      .bind(targetCustomerId, nowMs, organizationId, sourceCustomerId),
    // 5. Copy non-duplicate customer_tags to target (the source's own rows go with it in step 7)
    forBoth(
      `INSERT INTO customer_tags (organization_id, customer_id, tag_id)
       SELECT organization_id, ?2, tag_id
       FROM customer_tags
       WHERE +organization_id = ?1 AND customer_id = ?3
       ON CONFLICT(customer_id, tag_id) DO NOTHING`,
    ),
    // 6. Update target customer with freshly FLE-encrypted coalesced fields
    await updateCustomerStatement(d1, keyring, env, customer),
    // 7. Delete source customer ONLY after all children have been re-parented
    d1
      .prepare("DELETE FROM customers WHERE organization_id = ? AND id = ?")
      .bind(organizationId, sourceCustomerId),
    // 8. Enqueue durable search refresh task for target customer
    d1
      .prepare(
        `INSERT INTO maintenance_tasks (
           id, kind, organization_id, customer_id, next_attempt_at, created_at, updated_at
         ) VALUES (?, 'search', ?, ?, ?, ?, ?)`,
      )
      .bind(
        generateId(ID_PREFIXES.maintenanceTask),
        organizationId,
        targetCustomerId,
        nowMs,
        nowMs,
        nowMs,
      ),
  ]);

  return { customer, ...moved };
}
