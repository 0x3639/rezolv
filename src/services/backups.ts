// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { MAX_PRIVACY_ROWS, redactOutboundJobs } from "../core";
import {
  createBackupArchiveCrypto,
  CryptoIntegrityError,
  decryptField,
  decryptNullableField,
  isEncryptedEnvelope,
  utf8Decode,
  utf8Encode,
  validatePasswordPolicy,
  type BackupArchiveCrypto,
  type BackupTableManifestEntry,
  type Keyring,
} from "../crypto";
import { CRON_QUERIES } from "../db/cron-queries";
import type { SessionRecord } from "../middleware";
import {
  clampPaginationLimit,
  decodeKeysetCursor,
  encodeKeysetCursor,
  resolveActorLabel,
  resolveActorType,
} from "../repos";
import { sanitizeLogPayload } from "../security";
import {
  AppError,
  ConflictError,
  ERROR_CODES,
  ForbiddenError,
  NotFoundError,
  ValidationError,
} from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import type { BackupStatus, PaginatedResponse, Principal } from "../shared/types";
import { buildActivityLogStatement } from "./primitives";

export const BACKUP_SCHEDULE_SETTING_KEY = "backup_schedule";
export const BACKUP_RETENTION_MS = 7 * 86_400_000; // 7 days
export const BACKUP_CHUNK_ROWS = 200;
export const DEFAULT_INITIAL_BACKUP_BATCHES = 30;
export const DEFAULT_PASSPHRASE_BACKUP_BATCHES = 120;
export const MAX_CONCURRENT_BACKUPS_PER_ORG = 1;
export const MAX_BACKUP_STALE_MS = 24 * 60 * 60_000; // 24 hours
const WEEKLY_SCHEDULE_MIN_GAP_MS = 6 * 86_400_000; // 6 days

/**
 * Compile-time allow-list of tenant tables included in encrypted backup exports.
 * Explicitly EXCLUDES `sessions`, `password_reset_tokens`, `organization_invitations`,
 * `users.password_hash`, `api_keys.key_hash`, `webhook_endpoints.{secret,config}`,
 * `webhook_deliveries`, `inbound_mail_events` (`staging_object_key`), and transient caches.
 */
export const BACKUP_EXPORT_TABLES = [
  "organizations",
  "organization_memberships",
  "organization_settings",
  "inboxes",
  "teams",
  "team_members",
  "tags",
  "customers",
  "customer_identities",
  "customer_tags",
  "tickets",
  "messages",
  "attachments",
  "ticket_tags",
  "ticket_assignments",
  "saved_views",
  "saved_replies",
  "sla_policies",
  "csat_surveys",
  "kb_articles",
  "automation_rules",
  "automation_runs",
  "api_keys",
  "webhook_endpoints",
  "outbound_mail_jobs",
  "activity_logs",
] as const;

export type BackupExportTable = (typeof BACKUP_EXPORT_TABLES)[number];

const BACKUP_TABLE_SET = new Set<string>(BACKUP_EXPORT_TABLES);
const SIGNED_RATE_URL_RE = /\/rate\/[A-Za-z0-9._~-]+/gi;
// Redacts both `+reply-<base32>` and `+t<digits>.<base32>` signed reply-to tags
const SIGNED_REPLY_TAG_RE = /(?:\+reply-[a-z2-7]+|\+t\d+\.[a-z2-7]+)(?=@)/gi;

export type BackupWrappingMode = "org_key" | "passphrase";

export interface BackupScheduleSetting {
  readonly enabled: boolean;
  readonly dayOfWeek: number;
  readonly hourUtc: number;
  readonly lastScheduledAt: number | null;
}

export interface BackupSummary {
  readonly id: string;
  readonly organizationId: string;
  readonly status: BackupStatus;
  readonly objectPrefix: string;
  readonly sizeBytes: number;
  readonly rowCounts: Readonly<Record<string, number>>;
  readonly encKeyVersion: string;
  readonly wrappingMode: BackupWrappingMode;
  readonly requestedByUserId: string | null;
  readonly startedAt: number;
  readonly completedAt: number | null;
  readonly expiresAt: number | null;
  readonly error: string | null;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface CreateBackupInput {
  readonly passphrase?: string;
  readonly maxInitialBatches?: number;
  /** Optional rows-per-chunk override (defaults to `BACKUP_CHUNK_ROWS = 200`). */
  readonly chunkRows?: number;
}

export interface BackupMutationContext {
  readonly session?: SessionRecord;
  readonly requestId?: string | null;
  readonly nowMs?: number;
}

export interface BackupCronBudgetOptions {
  /** Hard ceiling on D1 SQL statements executed during this call (cron passes `<= 4`). */
  readonly maxStatements?: number;
  /** Optional chunk row cap override (defaults to `BACKUP_CHUNK_ROWS = 200`). */
  readonly chunkRows?: number;
}

export interface ExpireBackupsOptions extends BackupCronBudgetOptions {
  /** When `true` (default), also reaps failed backups' R2 objects within remaining budget. */
  readonly reapFailed?: boolean;
}

export interface ScheduleBackupsOptions extends BackupCronBudgetOptions {
  /** Maximum due organizations scheduled per cron tick (default `1` to prevent Sunday bursts). */
  readonly maxOrgsPerTick?: number;
}

export interface AdvanceRunningBackupsResult {
  readonly batchesRun: number;
  readonly statementsUsed: number;
  readonly processedBackupIds: readonly string[];
  readonly completedIds: readonly string[];
  readonly failedIds: readonly string[];
}

export interface ReapFailedBackupsResult {
  readonly reapedCount: number;
  readonly deletedObjectCount: number;
  readonly statementsUsed: number;
  readonly reapedBackupIds: readonly string[];
}

export interface ExpireCompletedBackupsResult {
  readonly expiredCount: number;
  readonly reapedFailedCount: number;
  readonly deletedObjectCount: number;
  readonly statementsUsed: number;
  readonly expiredBackupIds: readonly string[];
  readonly reapedFailedBackupIds: readonly string[];
}

export interface ScheduleDueWeeklyBackupsResult {
  readonly scheduledCount: number;
  readonly statementsUsed: number;
  readonly backupIds: readonly string[];
}

interface BackupDbRow {
  readonly id: string;
  readonly organization_id: string;
  readonly status: string;
  readonly object_prefix: string;
  readonly size_bytes: number;
  readonly row_counts: string;
  readonly cursor: string | null;
  readonly enc_key_version: string;
  readonly requested_by_user_id: string | null;
  readonly started_at: number;
  readonly completed_at: number | null;
  readonly expires_at: number | null;
  readonly error: string | null;
  readonly created_at: number;
  readonly updated_at: number;
}

interface BackupCursorState {
  readonly completed: boolean;
  readonly wrappingMode: BackupWrappingMode;
  readonly wrappedDek: string | null;
  readonly tableIndex: number;
  readonly chunkSeq: number;
  readonly lastRowId: number;
  readonly currentTableRowCount: number;
  readonly tableManifest: Record<string, BackupTableManifestEntry>;
  readonly rowCounts: Record<string, number>;
  readonly totalBytes: number;
}

const DEFAULT_BACKUP_SCHEDULE: BackupScheduleSetting = {
  enabled: false,
  dayOfWeek: 0,
  hourUtc: 3,
  lastScheduledAt: null,
};

function createInitialCursor(
  wrappingMode: BackupWrappingMode,
  wrappedDek: string | null,
): BackupCursorState {
  return {
    completed: false,
    wrappingMode,
    wrappedDek,
    tableIndex: 0,
    chunkSeq: 0,
    lastRowId: 0,
    currentTableRowCount: 0,
    tableManifest: {},
    rowCounts: {},
    totalBytes: 0,
  };
}

function parseCursorState(raw: string | null, encKeyVersion: string): BackupCursorState {
  const fallbackMode: BackupWrappingMode =
    encKeyVersion === "passphrase" ? "passphrase" : "org_key";
  if (!raw) {
    return createInitialCursor(fallbackMode, null);
  }
  try {
    const parsed = JSON.parse(raw) as Partial<BackupCursorState>;
    return {
      completed: parsed.completed === true,
      wrappingMode: parsed.wrappingMode === "passphrase" ? "passphrase" : "org_key",
      wrappedDek: typeof parsed.wrappedDek === "string" ? parsed.wrappedDek : null,
      tableIndex:
        typeof parsed.tableIndex === "number" && Number.isSafeInteger(parsed.tableIndex)
          ? parsed.tableIndex
          : 0,
      chunkSeq:
        typeof parsed.chunkSeq === "number" && Number.isSafeInteger(parsed.chunkSeq)
          ? parsed.chunkSeq
          : 0,
      lastRowId:
        typeof parsed.lastRowId === "number" &&
        Number.isSafeInteger(parsed.lastRowId) &&
        parsed.lastRowId >= 0
          ? parsed.lastRowId
          : 0,
      currentTableRowCount:
        typeof parsed.currentTableRowCount === "number" &&
        Number.isSafeInteger(parsed.currentTableRowCount)
          ? parsed.currentTableRowCount
          : 0,
      tableManifest:
        parsed.tableManifest && typeof parsed.tableManifest === "object"
          ? { ...parsed.tableManifest }
          : {},
      rowCounts:
        parsed.rowCounts && typeof parsed.rowCounts === "object" ? { ...parsed.rowCounts } : {},
      totalBytes:
        typeof parsed.totalBytes === "number" && Number.isSafeInteger(parsed.totalBytes)
          ? parsed.totalBytes
          : 0,
    };
  } catch {
    return createInitialCursor(fallbackMode, null);
  }
}

function parseRowCountsJson(raw: string): Record<string, number> {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {};
    }
    const out: Record<string, number> = {};
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof v === "number" && Number.isFinite(v)) {
        out[k] = v;
      }
    }
    return out;
  } catch {
    return {};
  }
}

function formatBackupSummary(row: BackupDbRow): BackupSummary {
  const cursor = parseCursorState(row.cursor, row.enc_key_version);
  return {
    id: row.id,
    organizationId: row.organization_id,
    status: row.status as BackupStatus,
    objectPrefix: row.object_prefix,
    sizeBytes: row.size_bytes,
    rowCounts: parseRowCountsJson(row.row_counts),
    encKeyVersion: row.enc_key_version,
    wrappingMode: cursor.wrappingMode,
    requestedByUserId: row.requested_by_user_id,
    startedAt: row.started_at,
    completedAt: row.completed_at,
    expiresAt: row.expires_at,
    error: row.error,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function parseBackupScheduleSetting(raw: string | undefined): BackupScheduleSetting {
  if (!raw) {
    return { ...DEFAULT_BACKUP_SCHEDULE };
  }
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    const dayOfWeek =
      typeof parsed.dayOfWeek === "number" &&
      Number.isInteger(parsed.dayOfWeek) &&
      parsed.dayOfWeek >= 0 &&
      parsed.dayOfWeek <= 6
        ? parsed.dayOfWeek
        : 0;
    const hourUtc =
      typeof parsed.hourUtc === "number" &&
      Number.isInteger(parsed.hourUtc) &&
      parsed.hourUtc >= 0 &&
      parsed.hourUtc <= 23
        ? parsed.hourUtc
        : 3;
    const lastScheduledAt =
      typeof parsed.lastScheduledAt === "number" && Number.isFinite(parsed.lastScheduledAt)
        ? parsed.lastScheduledAt
        : null;
    return {
      enabled: parsed.enabled === true,
      dayOfWeek,
      hourUtc,
      lastScheduledAt,
    };
  } catch {
    return { ...DEFAULT_BACKUP_SCHEDULE };
  }
}

function redactSignedTokensText(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }
  return value
    .replace(SIGNED_RATE_URL_RE, "/rate/[REDACTED]")
    .replace(SIGNED_REPLY_TAG_RE, "+reply-[REDACTED]");
}

function redactOutboundEnvelopeForBackup(decryptedEnvelopeJson: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(decryptedEnvelopeJson) as Record<string, unknown>;
    return {
      from: typeof parsed.from === "string" ? parsed.from : null,
      to: typeof parsed.to === "string" ? parsed.to : null,
      subject: redactSignedTokensText(parsed.subject),
      text: redactSignedTokensText(parsed.text),
      html: redactSignedTokensText(parsed.html),
      // Strictly strip signed `replyTo` plus-address tags and signed headers!
      replyTo: null,
      ticketId: typeof parsed.ticketId === "string" ? parsed.ticketId : null,
      ticketNumber: typeof parsed.ticketNumber === "number" ? parsed.ticketNumber : null,
      includeCsatPrompt: parsed.includeCsatPrompt === true,
    };
  } catch {
    return { redacted: true };
  }
}

/**
 * Builds the exact `rowid`-paginated SQL query for a backup export table.
 * Uses SQLite's `INTEGER PRIMARY KEY (rowid > ?)` with unary `+organization_id = ?` so
 * EVERY export table executes with ZERO `SCAN` and ZERO `USE TEMP B-TREE` across pages!
 */
export function buildBackupExportPageSql(table: BackupExportTable): string {
  switch (table) {
    case "organizations":
      return `SELECT rowid AS _export_rowid, id, name, slug, support_email, next_ticket_number, created_at, updated_at
              FROM organizations
              WHERE id = ? AND rowid > ?
              LIMIT ?`;
    case "organization_memberships":
      return `SELECT m.rowid AS _export_rowid, m.organization_id, m.user_id, m.role, m.disabled_at, m.created_at,
                     u.name AS user_name, u.email AS user_email
              FROM organization_memberships m
              INNER JOIN users u ON u.id = m.user_id
              WHERE +m.organization_id = ? AND m.rowid > ?
              ORDER BY m.rowid ASC
              LIMIT ?`;
    case "organization_settings":
      return `SELECT rowid AS _export_rowid, organization_id, key, value, updated_by_user_id, updated_at
              FROM organization_settings
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "inboxes":
      return `SELECT rowid AS _export_rowid, id, organization_id, name, email_address, provider, is_default, disabled_at, created_at, updated_at
              FROM inboxes
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "teams":
      return `SELECT rowid AS _export_rowid, id, organization_id, name, created_at, updated_at
              FROM teams
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "team_members":
      return `SELECT rowid AS _export_rowid, organization_id, team_id, user_id, created_at
              FROM team_members
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "tags":
      return `SELECT rowid AS _export_rowid, id, organization_id, name, color, created_at
              FROM tags
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "customers":
      return `SELECT rowid AS _export_rowid, id, organization_id, name, email, company, phone, notes,
                     last_contacted_at, created_at, updated_at
              FROM customers
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "customer_identities":
      return `SELECT rowid AS _export_rowid, id, organization_id, customer_id, kind, address, is_primary, source,
                     created_at, updated_at
              FROM customer_identities
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "customer_tags":
      return `SELECT rowid AS _export_rowid, organization_id, customer_id, tag_id
              FROM customer_tags
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "tickets":
      return `SELECT rowid AS _export_rowid, id, organization_id, number, customer_id, inbox_id, subject, status, priority,
                     assigned_user_id, assigned_team_id, last_message_preview, message_count,
                     last_customer_reply_at, last_agent_reply_at, last_reply_at, waiting_since,
                     resolved_at, closed_at, version, sla_policy_id, first_response_due_at,
                     resolution_due_at, first_response_at, next_sla_due_at, next_sla_kind,
                     sla_state, snoozed_until, snooze_started_at, snooze_reason, snoozed_total_ms,
                     created_at, updated_at
              FROM tickets
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "messages":
      return `SELECT rowid AS _export_rowid, id, organization_id, ticket_id, author_type, author_user_id,
                     author_customer_id, kind, body_format, body_text, body_html,
                     provider_message_id, client_message_id, rfc_message_id,
                     delivery_status, created_at
              FROM messages
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "attachments":
      return `SELECT rowid AS _export_rowid, id, organization_id, ticket_id, message_id, filename, content_type,
                     size, checksum, uploaded_by_user_id, created_at
              FROM attachments
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "ticket_tags":
      return `SELECT rowid AS _export_rowid, organization_id, ticket_id, tag_id
              FROM ticket_tags
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "ticket_assignments":
      return `SELECT rowid AS _export_rowid, id, organization_id, ticket_id, assigned_to_user_id, assigned_by_user_id, created_at
              FROM ticket_assignments
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "saved_views":
      return `SELECT rowid AS _export_rowid, id, organization_id, owner_user_id, name, visibility, filters, created_at, updated_at
              FROM saved_views
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "saved_replies":
      return `SELECT rowid AS _export_rowid, id, organization_id, name, content, category, created_by_user_id, created_at, updated_at
              FROM saved_replies
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "sla_policies":
      return `SELECT rowid AS _export_rowid, id, organization_id, name, priority, first_response_minutes, resolution_minutes, enabled, created_at, updated_at
              FROM sla_policies
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "csat_surveys":
      return `SELECT rowid AS _export_rowid, id, organization_id, ticket_id, customer_id, message_id, rating,
                     comment, sent_at, expires_at, responded_at, consumed_at, created_at, updated_at
              FROM csat_surveys
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "kb_articles":
      return `SELECT rowid AS _export_rowid, id, organization_id, title, slug, category, body_format, body, status,
                     version, published_at, created_by_user_id, created_at, updated_at
              FROM kb_articles
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "automation_rules":
      return `SELECT rowid AS _export_rowid, id, organization_id, name, enabled, position, conditions, actions,
                     created_by_user_id, created_at, updated_at
              FROM automation_rules
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "automation_runs":
      return `SELECT rowid AS _export_rowid, id, organization_id, rule_id, ticket_id, event_key, applied, created_at
              FROM automation_runs
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "api_keys":
      // Strictly OMIT `key_hash`!
      return `SELECT rowid AS _export_rowid, id, organization_id, name, prefix, scopes, inbox_ids,
                     created_by_user_id, last_used_at, expires_at, revoked_at, created_at, updated_at
              FROM api_keys
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "webhook_endpoints":
      // Strictly OMIT `secret`, `config`, and credentialed Slack/Telegram URLs!
      return `SELECT rowid AS _export_rowid, id, organization_id, kind, url, events, enabled, failure_count,
                     disabled_at, last_success_at, last_error, created_at, updated_at
              FROM webhook_endpoints
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "outbound_mail_jobs":
      return `SELECT rowid AS _export_rowid, id, organization_id, message_id, idempotency_key, status, attempts,
                     next_attempt_at, provider_message_id, last_error, terminal_reason,
                     generation, first_attempt_at, send_attempted_at, envelope, sent_at,
                     created_at, updated_at
              FROM outbound_mail_jobs
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
    case "activity_logs":
      return `SELECT rowid AS _export_rowid, id, organization_id, ticket_id, actor_user_id, actor_type, actor_label,
                     event_type, entity_type, entity_id, metadata, request_id, created_at
              FROM activity_logs
              WHERE +organization_id = ? AND rowid > ?
              ORDER BY rowid ASC
              LIMIT ?`;
  }
}

interface TablePageResult {
  readonly rows: readonly Record<string, unknown>[];
  readonly hasMore: boolean;
  readonly nextRowId: number;
}

type WithExportRowId = Record<string, unknown> & { readonly _export_rowid: number };

function stripExportRowId(row: WithExportRowId): Record<string, unknown> {
  const copy: Record<string, unknown> = { ...row };
  delete copy._export_rowid;
  return copy;
}

async function fetchExportTablePage(
  d1: D1Database,
  keyring: Keyring,
  organizationId: string,
  table: BackupExportTable,
  lastRowId: number,
  pageSize: number = BACKUP_CHUNK_ROWS,
): Promise<TablePageResult> {
  const boundedPageSize = Math.max(1, Math.min(Math.floor(pageSize), BACKUP_CHUNK_ROWS));
  const fetchLimit = boundedPageSize + 1;
  const sql = buildBackupExportPageSql(table);

  const res = await d1
    .prepare(sql)
    .bind(organizationId, lastRowId, fetchLimit)
    .all<WithExportRowId>();

  const hasMore = res.results.length > boundedPageSize;
  const slice = hasMore ? res.results.slice(0, boundedPageSize) : res.results;
  const last = slice[slice.length - 1];
  const nextRowId = last ? last._export_rowid : lastRowId;

  if (slice.length === 0) {
    return { rows: [], hasMore: false, nextRowId };
  }

  switch (table) {
    case "customers": {
      const decrypted = await Promise.all(
        slice.map(async (raw) => {
          const id = raw.id as string;
          const [name, email, phone, notes] = await Promise.all([
            decryptField(
              keyring,
              { organizationId, tableName: "customers", rowId: id, columnName: "name" },
              raw.name as string,
            ),
            decryptField(
              keyring,
              { organizationId, tableName: "customers", rowId: id, columnName: "email" },
              raw.email as string,
            ),
            decryptNullableField(
              keyring,
              { organizationId, tableName: "customers", rowId: id, columnName: "phone" },
              (raw.phone as string | null) ?? null,
            ),
            decryptNullableField(
              keyring,
              { organizationId, tableName: "customers", rowId: id, columnName: "notes" },
              (raw.notes as string | null) ?? null,
            ),
          ]);
          return {
            ...stripExportRowId(raw),
            name,
            email,
            phone,
            notes,
          };
        }),
      );
      return { rows: decrypted, hasMore, nextRowId };
    }

    case "customer_identities": {
      const decrypted = await Promise.all(
        slice.map(async (raw) => {
          const id = raw.id as string;
          const address = await decryptField(
            keyring,
            {
              organizationId,
              tableName: "customer_identities",
              rowId: id,
              columnName: "address",
            },
            raw.address as string,
          );
          return { ...stripExportRowId(raw), address };
        }),
      );
      return { rows: decrypted, hasMore, nextRowId };
    }

    case "tickets": {
      const decrypted = await Promise.all(
        slice.map(async (raw) => {
          const id = raw.id as string;
          const [subject, lastMessagePreview, snoozeReason] = await Promise.all([
            decryptField(
              keyring,
              { organizationId, tableName: "tickets", rowId: id, columnName: "subject" },
              raw.subject as string,
            ),
            decryptNullableField(
              keyring,
              {
                organizationId,
                tableName: "tickets",
                rowId: id,
                columnName: "last_message_preview",
              },
              (raw.last_message_preview as string | null) ?? null,
            ),
            decryptNullableField(
              keyring,
              { organizationId, tableName: "tickets", rowId: id, columnName: "snooze_reason" },
              (raw.snooze_reason as string | null) ?? null,
            ),
          ]);
          return {
            ...stripExportRowId(raw),
            subject,
            last_message_preview: lastMessagePreview,
            snooze_reason: snoozeReason,
          };
        }),
      );
      return { rows: decrypted, hasMore, nextRowId };
    }

    case "messages": {
      const decrypted = await Promise.all(
        slice.map(async (raw) => {
          const id = raw.id as string;
          const [bodyText, bodyHtml] = await Promise.all([
            decryptField(
              keyring,
              { organizationId, tableName: "messages", rowId: id, columnName: "body_text" },
              raw.body_text as string,
            ),
            decryptNullableField(
              keyring,
              { organizationId, tableName: "messages", rowId: id, columnName: "body_html" },
              (raw.body_html as string | null) ?? null,
            ),
          ]);
          return {
            ...stripExportRowId(raw),
            body_text: bodyText,
            body_html: bodyHtml,
          };
        }),
      );
      return { rows: decrypted, hasMore, nextRowId };
    }

    case "csat_surveys": {
      const decrypted = await Promise.all(
        slice.map(async (raw) => {
          const id = raw.id as string;
          const comment = await decryptNullableField(
            keyring,
            { organizationId, tableName: "csat_surveys", rowId: id, columnName: "comment" },
            (raw.comment as string | null) ?? null,
          );
          return { ...stripExportRowId(raw), comment };
        }),
      );
      return { rows: decrypted, hasMore, nextRowId };
    }

    case "webhook_endpoints": {
      const sanitized = slice.map((raw) => {
        const clean = stripExportRowId(raw);
        const kind = clean.kind as string;
        const url = clean.url as string;
        return {
          ...clean,
          url: kind === "generic" && !isEncryptedEnvelope(url) ? url : "[REDACTED]",
        };
      });
      return { rows: sanitized, hasMore, nextRowId };
    }

    case "outbound_mail_jobs": {
      // Formal Bend 2 `redactOutboundJobs` verification (bounded <= MAX_PRIVACY_ROWS)
      const bendRedacted = redactOutboundJobs(
        slice.slice(0, MAX_PRIVACY_ROWS).map((row) => ({
          id: row.id as string,
          signedEnvelope: row.envelope as string,
        })),
      );
      const redactedById = new Map(bendRedacted.map((r) => [r.id, r.signedEnvelope]));

      const exported = await Promise.all(
        slice.map(async (raw) => {
          const id = raw.id as string;
          const decryptedEnvelope = await decryptField(
            keyring,
            {
              organizationId,
              tableName: "outbound_mail_jobs",
              rowId: id,
              columnName: "envelope",
            },
            raw.envelope as string,
          );
          const clean = stripExportRowId(raw);
          return {
            ...clean,
            signed_envelope: redactedById.get(id) ?? null,
            envelope: redactOutboundEnvelopeForBackup(decryptedEnvelope),
          };
        }),
      );
      return { rows: exported, hasMore, nextRowId };
    }

    default:
      return { rows: slice.map(stripExportRowId), hasMore, nextRowId };
  }
}

async function advanceBackupWithCrypto(
  d1: D1Database,
  r2: R2Bucket,
  keyring: Keyring,
  backup: BackupDbRow,
  archiveCrypto: BackupArchiveCrypto,
  cursor: BackupCursorState,
  nowMs: number,
  maxBatches: number,
  chunkRows: number = BACKUP_CHUNK_ROWS,
): Promise<{
  readonly batchesRun: number;
  readonly statementsUsed: number;
  readonly completed: boolean;
  readonly updatedRow: BackupDbRow;
}> {
  let state: BackupCursorState = {
    ...cursor,
    wrappedDek: archiveCrypto.wrappedDek,
  };
  let batchesRun = 0;

  while (batchesRun < maxBatches && state.tableIndex < BACKUP_EXPORT_TABLES.length) {
    const tableName = BACKUP_EXPORT_TABLES[state.tableIndex]!;
    const page = await fetchExportTablePage(
      d1,
      keyring,
      backup.organization_id,
      tableName,
      state.lastRowId,
      chunkRows,
    );
    batchesRun += 1;

    if (page.rows.length > 0) {
      const ndjson = `${page.rows.map((r) => JSON.stringify(r)).join("\n")}\n`;
      const isFinalChunk = !page.hasMore;
      const encryptedChunk = await archiveCrypto.encryptChunk(ndjson, {
        tableName,
        chunkSeq: state.chunkSeq,
        isFinalChunk,
      });
      const chunkKey = `${backup.object_prefix}${tableName}.${state.chunkSeq}.ndjson`;
      await r2.put(chunkKey, encryptedChunk, {
        httpMetadata: { contentType: "application/octet-stream" },
      });

      const nextRowCount = state.currentTableRowCount + page.rows.length;
      const nextTotalBytes = state.totalBytes + encryptedChunk.byteLength;

      if (page.hasMore) {
        state = {
          ...state,
          chunkSeq: state.chunkSeq + 1,
          lastRowId: page.nextRowId,
          currentTableRowCount: nextRowCount,
          totalBytes: nextTotalBytes,
        };
      } else {
        state = {
          ...state,
          tableIndex: state.tableIndex + 1,
          chunkSeq: 0,
          lastRowId: 0,
          currentTableRowCount: 0,
          tableManifest: {
            ...state.tableManifest,
            [tableName]: {
              expectedChunkCount: state.chunkSeq + 1,
              rowCount: nextRowCount,
            },
          },
          rowCounts: {
            ...state.rowCounts,
            [tableName]: nextRowCount,
          },
          totalBytes: nextTotalBytes,
        };
      }
    } else if (state.chunkSeq > 0) {
      // M2 race fix: tail rows were deleted between slices while prior chunks were encrypted
      // with `isFinalChunk = false`. Emit an empty final chunk (`isFinalChunk = true`) so
      // `decryptTableChunks` authenticates every chunk cleanly without AAD mismatch!
      const encryptedEmptyFinal = await archiveCrypto.encryptChunk("", {
        tableName,
        chunkSeq: state.chunkSeq,
        isFinalChunk: true,
      });
      const chunkKey = `${backup.object_prefix}${tableName}.${state.chunkSeq}.ndjson`;
      await r2.put(chunkKey, encryptedEmptyFinal, {
        httpMetadata: { contentType: "application/octet-stream" },
      });
      const nextTotalBytes = state.totalBytes + encryptedEmptyFinal.byteLength;
      state = {
        ...state,
        tableIndex: state.tableIndex + 1,
        chunkSeq: 0,
        lastRowId: 0,
        currentTableRowCount: 0,
        tableManifest: {
          ...state.tableManifest,
          [tableName]: {
            expectedChunkCount: state.chunkSeq + 1,
            rowCount: state.currentTableRowCount,
          },
        },
        rowCounts: {
          ...state.rowCounts,
          [tableName]: state.currentTableRowCount,
        },
        totalBytes: nextTotalBytes,
      };
    } else {
      // Truly empty table (0 rows -> expectedChunkCount = 0)
      state = {
        ...state,
        tableIndex: state.tableIndex + 1,
        chunkSeq: 0,
        lastRowId: 0,
        currentTableRowCount: 0,
        tableManifest: {
          ...state.tableManifest,
          [tableName]: {
            expectedChunkCount: 0,
            rowCount: 0,
          },
        },
        rowCounts: {
          ...state.rowCounts,
          [tableName]: 0,
        },
      };
    }
  }

  const isCompleted = state.tableIndex >= BACKUP_EXPORT_TABLES.length;
  let finalBytes = state.totalBytes;

  if (isCompleted) {
    const encryptedManifest = await archiveCrypto.encryptBackupManifest(state.tableManifest, {
      createdAt: backup.started_at,
    });
    await r2.put(`${backup.object_prefix}_manifest.bin`, encryptedManifest, {
      httpMetadata: { contentType: "application/octet-stream" },
    });
    finalBytes += encryptedManifest.byteLength;
    state = {
      ...state,
      completed: true,
      totalBytes: finalBytes,
    };
  }

  const nextStatus: BackupStatus = isCompleted ? "completed" : "running";
  const completedAt = isCompleted ? nowMs : null;
  const rowCountsJson = JSON.stringify(state.rowCounts);
  const cursorJson = JSON.stringify(state);
  const nextEncKeyVersion = archiveCrypto.encKeyVersion;

  await d1
    .prepare(
      `UPDATE organization_backups
       SET status = ?,
           size_bytes = ?,
           row_counts = ?,
           cursor = ?,
           enc_key_version = ?,
           completed_at = ?,
           updated_at = ?
       WHERE id = ? AND organization_id = ?`,
    )
    .bind(
      nextStatus,
      finalBytes,
      rowCountsJson,
      cursorJson,
      nextEncKeyVersion,
      completedAt,
      nowMs,
      backup.id,
      backup.organization_id,
    )
    .run();

  return {
    batchesRun,
    statementsUsed: batchesRun + 1,
    completed: isCompleted,
    updatedRow: {
      ...backup,
      status: nextStatus,
      size_bytes: finalBytes,
      row_counts: rowCountsJson,
      cursor: cursorJson,
      enc_key_version: nextEncKeyVersion,
      completed_at: completedAt,
      updated_at: nowMs,
    },
  };
}

async function deletePrefixObjectsFromR2(r2: R2Bucket, prefix: string): Promise<number> {
  let deleted = 0;
  let listCursor: string | undefined;
  do {
    const listed = await r2.list({
      prefix,
      limit: 1000,
      ...(listCursor ? { cursor: listCursor } : {}),
    });
    const keys = listed.objects.map((o) => o.key);
    if (keys.length > 0) {
      await r2.delete(keys);
      deleted += keys.length;
    }
    listCursor = listed.truncated ? listed.cursor : undefined;
  } while (listCursor);
  return deleted;
}

/**
 * Lists `organization_backups` for the organization (newest first, keyset paginated).
 */
export async function listBackups(
  d1: D1Database,
  principal: Principal,
  options: { readonly limit?: string | number; readonly cursor?: string } = {},
): Promise<PaginatedResponse<BackupSummary>> {
  const limit = clampPaginationLimit(options.limit, 20, 50);
  const cursor = decodeKeysetCursor(options.cursor);

  const whereParts = ["organization_id = ?"];
  const params: (string | number)[] = [principal.organizationId];
  if (cursor) {
    whereParts.push("(created_at < ? OR (created_at = ? AND id < ?))");
    params.push(cursor.sortKey, cursor.sortKey, cursor.id);
  }

  const res = await d1
    .prepare(
      `SELECT id, organization_id, status, object_prefix, size_bytes, row_counts,
              cursor, enc_key_version, requested_by_user_id, started_at, completed_at,
              expires_at, error, created_at, updated_at
       FROM organization_backups
       WHERE ${whereParts.join(" AND ")}
       ORDER BY created_at DESC, id DESC
       LIMIT ?`,
    )
    .bind(...params, limit + 1)
    .all<BackupDbRow>();

  const hasMore = res.results.length > limit;
  const slice = hasMore ? res.results.slice(0, limit) : res.results;
  const last = slice[slice.length - 1];

  return {
    items: slice.map(formatBackupSummary),
    nextCursor:
      hasMore && last ? encodeKeysetCursor({ sortKey: last.created_at, id: last.id }) : null,
    hasMore,
  };
}

/**
 * Starts an encrypted organization backup (`status = 'running'`, `expires_at = now + 7d`)
 * using either PBKDF2-100k passphrase DEK wrapping or org-key DEK wrapping via
 * `createBackupArchiveCrypto`. Advances an initial bounded slice synchronously so small orgs
 * finish cleanly and large orgs checkpoint `cursor` for `advanceRunningBackups`.
 */
export async function createBackup(
  d1: D1Database,
  r2: R2Bucket,
  keyring: Keyring,
  principal: Principal,
  input: CreateBackupInput = {},
  ctx: BackupMutationContext = {},
): Promise<BackupSummary> {
  const nowMs = ctx.nowMs ?? Date.now();
  const orgId = principal.organizationId;

  const runningCount = await d1
    .prepare(
      `SELECT COUNT(*) AS cnt
       FROM organization_backups
       WHERE status IN ('running', 'failed')
         AND status = 'running'
         AND organization_id = ?`,
    )
    .bind(orgId)
    .first<{ cnt: number }>();

  if ((runningCount?.cnt ?? 0) >= MAX_CONCURRENT_BACKUPS_PER_ORG) {
    throw new ConflictError(
      ERROR_CODES.CONFLICT,
      "A backup is already running for this organization.",
    );
  }

  const backupId = generateId(ID_PREFIXES.organizationBackup);
  const objectPrefix = `_backups/${orgId}/${backupId}/`;
  const expiresAt = nowMs + BACKUP_RETENTION_MS;

  const hasPassphrase = typeof input.passphrase === "string" && input.passphrase.length > 0;
  let archiveCrypto: BackupArchiveCrypto;
  let wrappingMode: BackupWrappingMode;

  if (hasPassphrase) {
    const normalizedPassphrase = validatePasswordPolicy(input.passphrase as string);
    archiveCrypto = await createBackupArchiveCrypto({
      passphrase: normalizedPassphrase,
      organizationId: orgId,
      backupId,
    });
    wrappingMode = "passphrase";
  } else {
    archiveCrypto = await createBackupArchiveCrypto({
      keyring,
      organizationId: orgId,
      backupId,
    });
    wrappingMode = "org_key";
  }

  // Persist wrapped DEK in R2 metadata file (NEVER raw passphrase or unwrapped DEK)
  await r2.put(`${objectPrefix}_dek.txt`, utf8Encode(archiveCrypto.wrappedDek), {
    httpMetadata: { contentType: "text/plain; charset=utf-8" },
  });

  const initialCursor = createInitialCursor(wrappingMode, archiveCrypto.wrappedDek);
  const initialCursorJson = JSON.stringify(initialCursor);

  const { statement: auditStmt } = buildActivityLogStatement(d1, {
    organizationId: orgId,
    actorUserId: principal.userId,
    actorType: resolveActorType(principal),
    actorLabel: resolveActorLabel(principal, ctx.session),
    eventType: "backup.started",
    entityType: "organization_backup",
    entityId: backupId,
    metadata: { wrappingMode },
    requestId: ctx.requestId,
    createdAt: nowMs,
  });

  await d1.batch([
    d1
      .prepare(
        `INSERT INTO organization_backups (
           id, organization_id, status, object_prefix, size_bytes, row_counts,
           cursor, enc_key_version, requested_by_user_id, started_at,
           completed_at, expires_at, error, created_at, updated_at
         ) VALUES (?, ?, 'running', ?, 0, '{}', ?, ?, ?, ?, NULL, ?, NULL, ?, ?)`,
      )
      .bind(
        backupId,
        orgId,
        objectPrefix,
        initialCursorJson,
        archiveCrypto.encKeyVersion,
        principal.userId,
        nowMs,
        expiresAt,
        nowMs,
        nowMs,
      ),
    auditStmt,
  ]);

  const createdRow: BackupDbRow = {
    id: backupId,
    organization_id: orgId,
    status: "running",
    object_prefix: objectPrefix,
    size_bytes: 0,
    row_counts: "{}",
    cursor: initialCursorJson,
    enc_key_version: archiveCrypto.encKeyVersion,
    requested_by_user_id: principal.userId,
    started_at: nowMs,
    completed_at: null,
    expires_at: expiresAt,
    error: null,
    created_at: nowMs,
    updated_at: nowMs,
  };

  const maxBatches =
    input.maxInitialBatches !== undefined
      ? Math.max(0, Math.floor(input.maxInitialBatches))
      : hasPassphrase
        ? DEFAULT_PASSPHRASE_BACKUP_BATCHES
        : DEFAULT_INITIAL_BACKUP_BATCHES;

  if (maxBatches === 0) {
    return formatBackupSummary(createdRow);
  }

  try {
    const advanced = await advanceBackupWithCrypto(
      d1,
      r2,
      keyring,
      createdRow,
      archiveCrypto,
      initialCursor,
      nowMs,
      maxBatches,
      input.chunkRows ?? BACKUP_CHUNK_ROWS,
    );
    return formatBackupSummary(advanced.updatedRow);
  } catch (err: unknown) {
    const errorMessage = err instanceof Error ? err.message.slice(0, 200) : "backup_export_failed";
    await d1
      .prepare(
        `UPDATE organization_backups
         SET status = 'failed', error = ?, updated_at = ?
         WHERE id = ? AND organization_id = ?`,
      )
      .bind(errorMessage, nowMs, backupId, orgId)
      .run();
    throw err;
  }
}

/**
 * Reads the weekly backup schedule from `organization_settings` (`key = 'backup_schedule'`).
 */
export async function getBackupSchedule(
  d1: D1Database,
  principal: Principal,
): Promise<BackupScheduleSetting> {
  const row = await d1
    .prepare(
      `SELECT value
       FROM organization_settings
       WHERE organization_id = ? AND key = ?
       LIMIT 1`,
    )
    .bind(principal.organizationId, BACKUP_SCHEDULE_SETTING_KEY)
    .first<{ value: string }>();

  return parseBackupScheduleSetting(row?.value);
}

/**
 * Updates the weekly backup schedule in `organization_settings` (`key = 'backup_schedule'`).
 */
export async function updateBackupSchedule(
  d1: D1Database,
  principal: Principal,
  input: {
    readonly enabled: boolean;
    readonly dayOfWeek: number;
    readonly hourUtc: number;
  },
  ctx: BackupMutationContext = {},
): Promise<BackupScheduleSetting> {
  const nowMs = ctx.nowMs ?? Date.now();
  const current = await getBackupSchedule(d1, principal);
  const next: BackupScheduleSetting = {
    enabled: input.enabled,
    dayOfWeek: input.dayOfWeek,
    hourUtc: input.hourUtc,
    lastScheduledAt: current.lastScheduledAt,
  };

  const { statement: auditStmt } = buildActivityLogStatement(d1, {
    organizationId: principal.organizationId,
    actorUserId: principal.userId,
    actorType: resolveActorType(principal),
    actorLabel: resolveActorLabel(principal, ctx.session),
    eventType: "backup.schedule_updated",
    entityType: "organization_settings",
    entityId: BACKUP_SCHEDULE_SETTING_KEY,
    metadata: {
      enabled: next.enabled,
      dayOfWeek: next.dayOfWeek,
      hourUtc: next.hourUtc,
    },
    requestId: ctx.requestId,
    createdAt: nowMs,
  });

  await d1.batch([
    d1
      .prepare(
        `INSERT INTO organization_settings (organization_id, key, value, updated_by_user_id, updated_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(organization_id, key) DO UPDATE SET
           value = excluded.value,
           updated_by_user_id = excluded.updated_by_user_id,
           updated_at = excluded.updated_at`,
      )
      .bind(
        principal.organizationId,
        BACKUP_SCHEDULE_SETTING_KEY,
        JSON.stringify(next),
        principal.userId,
        nowMs,
      ),
    auditStmt,
  ]);

  return next;
}

/**
 * Streams a single table's decrypted NDJSON archive from a completed, non-expired backup
 * with O(1) memory footprint:
 * - Authenticates the backup manifest (`_manifest.bin`) and pre-validates chunk 0 before
 *   sending `200` headers (so tampered/missing chunk 0 fails with `500 crypto_integrity_error`).
 * - Lazily fetches, verifies AAD + chunk sequence, decrypts, and yields remaining chunks
 *   one-by-one inside `ReadableStream.pull()`, verifying exact `expectedChunkCount` at EOF.
 */
export async function downloadBackupTableStream(
  d1: D1Database,
  r2: R2Bucket,
  keyring: Keyring,
  principal: Principal,
  backupId: string,
  tableName: string,
  options: { readonly passphrase?: string; readonly nowMs?: number } = {},
): Promise<{
  readonly stream: ReadableStream<Uint8Array>;
  readonly filename: string;
  readonly expectedChunkCount: number;
  readonly rowCount: number;
}> {
  if (!BACKUP_TABLE_SET.has(tableName)) {
    throw new ValidationError(`Unknown or non-exportable backup table: ${tableName}`);
  }

  const nowMs = options.nowMs ?? Date.now();
  const backup = await d1
    .prepare(
      `SELECT id, organization_id, status, object_prefix, size_bytes, row_counts,
              cursor, enc_key_version, requested_by_user_id, started_at, completed_at,
              expires_at, error, created_at, updated_at
       FROM organization_backups
       WHERE id = ? AND organization_id = ?
       LIMIT 1`,
    )
    .bind(backupId, principal.organizationId)
    .first<BackupDbRow>();

  if (!backup) {
    throw new NotFoundError("Backup not found.");
  }

  if (backup.status === "expired" || (backup.expires_at !== null && backup.expires_at <= nowMs)) {
    throw new AppError(ERROR_CODES.NOT_FOUND, "Backup has expired.", 410);
  }

  if (backup.status !== "completed") {
    throw new ConflictError(
      ERROR_CODES.CONFLICT,
      `Backup is not ready for download (status: ${backup.status}).`,
    );
  }

  const cursor = parseCursorState(backup.cursor, backup.enc_key_version);
  let wrappedDek = cursor.wrappedDek;
  if (!wrappedDek) {
    const dekObj = await r2.get(`${backup.object_prefix}_dek.txt`);
    if (!dekObj) {
      throw new CryptoIntegrityError("Backup DEK metadata object is missing from R2.");
    }
    wrappedDek = utf8Decode(new Uint8Array(await dekObj.arrayBuffer())).trim();
  }

  let archiveCrypto: BackupArchiveCrypto;
  if (cursor.wrappingMode === "passphrase" || backup.enc_key_version === "passphrase") {
    const passphrase = options.passphrase;
    if (!passphrase || passphrase.length === 0) {
      throw new ValidationError(
        "X-Backup-Passphrase header is required to download a passphrase-encrypted backup.",
      );
    }
    try {
      archiveCrypto = await createBackupArchiveCrypto({
        passphrase,
        organizationId: backup.organization_id,
        backupId: backup.id,
        wrappedDek,
      });
    } catch (err: unknown) {
      if (err instanceof CryptoIntegrityError) {
        throw new ForbiddenError("Invalid backup passphrase.");
      }
      throw err;
    }
  } else {
    archiveCrypto = await createBackupArchiveCrypto({
      keyring,
      organizationId: backup.organization_id,
      backupId: backup.id,
      wrappedDek,
    });
  }

  const manifestObj = await r2.get(`${backup.object_prefix}_manifest.bin`);
  if (!manifestObj) {
    throw new CryptoIntegrityError("Encrypted backup manifest is missing from R2.");
  }
  const manifestBytes = new Uint8Array(await manifestObj.arrayBuffer());
  const manifest = await archiveCrypto.decryptBackupManifest(manifestBytes);

  const tableEntry = manifest.tables[tableName];
  if (!tableEntry) {
    throw new CryptoIntegrityError(
      `Backup manifest does not contain entry for table ${tableName}.`,
    );
  }

  const expectedChunkCount = tableEntry.expectedChunkCount;
  let firstChunkPlaintext: Uint8Array<ArrayBuffer> | null = null;

  if (expectedChunkCount > 0) {
    const firstObj = await r2.get(`${backup.object_prefix}${tableName}.0.ndjson`);
    if (!firstObj) {
      throw new CryptoIntegrityError(
        `Backup chunk ${tableName}.0 is missing from R2 (expected ${expectedChunkCount} chunks).`,
      );
    }
    firstChunkPlaintext = await archiveCrypto.decryptChunk(
      new Uint8Array(await firstObj.arrayBuffer()),
      {
        tableName,
        chunkSeq: 0,
        isFinalChunk: expectedChunkCount === 1,
      },
    );
  }

  let nextSeq = 0;
  let deliveredChunks = 0;

  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (nextSeq >= expectedChunkCount) {
        if (deliveredChunks !== expectedChunkCount) {
          controller.error(
            new CryptoIntegrityError(
              "Backup stream chunk count mismatch against authenticated manifest.",
            ),
          );
          return;
        }
        controller.close();
        return;
      }

      const seq = nextSeq;
      nextSeq += 1;

      if (seq === 0 && firstChunkPlaintext !== null) {
        const chunk = firstChunkPlaintext;
        firstChunkPlaintext = null;
        deliveredChunks += 1;
        if (chunk.byteLength > 0) {
          controller.enqueue(chunk);
        }
        return;
      }

      const chunkObj = await r2.get(`${backup.object_prefix}${tableName}.${seq}.ndjson`);
      if (!chunkObj) {
        controller.error(
          new CryptoIntegrityError(
            `Backup chunk ${tableName}.${seq} is missing from R2 (expected ${expectedChunkCount} chunks).`,
          ),
        );
        return;
      }

      const plain = await archiveCrypto.decryptChunk(new Uint8Array(await chunkObj.arrayBuffer()), {
        tableName,
        chunkSeq: seq,
        isFinalChunk: seq === expectedChunkCount - 1,
      });
      deliveredChunks += 1;
      if (plain.byteLength > 0) {
        controller.enqueue(plain);
      }
    },
  });

  return {
    stream,
    filename: `rezolv-backup-${backup.id}-${tableName}.ndjson`,
    expectedChunkCount,
    rowCount: tableEntry.rowCount ?? 0,
  };
}

/**
 * Reusable Phase 4b cron helper: advances `running` org-key backups using canonical
 * `CRON_QUERIES.selectRunningBackups` (`backups_cron_active_idx`, zero `SCAN` / zero
 * `USE TEMP B-TREE`), honoring optional `{ maxStatements }` budget strictly!
 */
export async function advanceRunningBackups(
  d1: D1Database,
  r2: R2Bucket,
  keyring: Keyring,
  nowMs: number = Date.now(),
  maxBatches: number = 4,
  opts: BackupCronBudgetOptions = {},
): Promise<AdvanceRunningBackupsResult> {
  const maxStatements =
    opts.maxStatements !== undefined ? Math.max(1, Math.floor(opts.maxStatements)) : 200;
  const chunkRows = opts.chunkRows ?? BACKUP_CHUNK_ROWS;
  let statementsUsed = 0;

  // Statement 1: canonical partial-index seek (`backups_cron_active_idx`)
  const candidateRes = await d1
    .prepare(CRON_QUERIES.selectRunningBackups.sql)
    .bind(nowMs, 4)
    .all<{ id: string; organization_id: string; updated_at: number }>();
  statementsUsed += 1;

  if (candidateRes.results.length === 0) {
    return {
      batchesRun: 0,
      statementsUsed,
      processedBackupIds: [],
      completedIds: [],
      failedIds: [],
    };
  }

  let remainingBatches = Math.max(1, Math.floor(maxBatches));
  let batchesRun = 0;
  const processedBackupIds: string[] = [];
  const completedIds: string[] = [];
  const failedIds: string[] = [];

  for (const candidate of candidateRes.results) {
    // Need at least 3 remaining statements (1 load + 1 page query + 1 update) to make progress
    if (remainingBatches <= 0 || statementsUsed + 3 > maxStatements) {
      break;
    }

    const backup = await d1
      .prepare(
        `SELECT id, organization_id, status, object_prefix, size_bytes, row_counts,
                cursor, enc_key_version, requested_by_user_id, started_at, completed_at,
                expires_at, error, created_at, updated_at
         FROM organization_backups
         WHERE id = ? AND organization_id = ?
         LIMIT 1`,
      )
      .bind(candidate.id, candidate.organization_id)
      .first<BackupDbRow>();
    statementsUsed += 1;

    if (!backup || backup.status !== "running") {
      continue;
    }

    // Reap stale running backups stuck > 24h
    if (nowMs - backup.started_at > MAX_BACKUP_STALE_MS) {
      await d1
        .prepare(
          `UPDATE organization_backups
           SET status = 'failed', error = 'backup_timeout', updated_at = ?
           WHERE id = ? AND organization_id = ?`,
        )
        .bind(nowMs, backup.id, backup.organization_id)
        .run();
      statementsUsed += 1;
      failedIds.push(backup.id);
      continue;
    }

    const cursor = parseCursorState(backup.cursor, backup.enc_key_version);
    if (cursor.wrappingMode === "passphrase" || backup.enc_key_version === "passphrase") {
      await d1
        .prepare(
          `UPDATE organization_backups
           SET status = 'failed', error = 'passphrase_backup_interrupted', updated_at = ?
           WHERE id = ? AND organization_id = ?`,
        )
        .bind(nowMs, backup.id, backup.organization_id)
        .run();
      statementsUsed += 1;
      failedIds.push(backup.id);
      continue;
    }

    // Reserve 1 statement for the checkpoint UPDATE after executing page queries
    const allowedBatchesByBudget = Math.max(1, maxStatements - statementsUsed - 1);
    const sliceBatches = Math.min(remainingBatches, allowedBatchesByBudget);

    try {
      let archiveCrypto: BackupArchiveCrypto;
      if (cursor.wrappedDek) {
        archiveCrypto = await createBackupArchiveCrypto({
          keyring,
          organizationId: backup.organization_id,
          backupId: backup.id,
          wrappedDek: cursor.wrappedDek,
        });
      } else {
        archiveCrypto = await createBackupArchiveCrypto({
          keyring,
          organizationId: backup.organization_id,
          backupId: backup.id,
        });
        await r2.put(`${backup.object_prefix}_dek.txt`, utf8Encode(archiveCrypto.wrappedDek), {
          httpMetadata: { contentType: "text/plain; charset=utf-8" },
        });
      }

      const result = await advanceBackupWithCrypto(
        d1,
        r2,
        keyring,
        backup,
        archiveCrypto,
        cursor,
        nowMs,
        sliceBatches,
        chunkRows,
      );

      batchesRun += result.batchesRun;
      remainingBatches -= result.batchesRun;
      statementsUsed += result.statementsUsed;
      processedBackupIds.push(backup.id);
      if (result.completed) {
        completedIds.push(backup.id);
      }
    } catch (err: unknown) {
      console.error(
        sanitizeLogPayload({
          event: "backup_advance_failed",
          organizationId: backup.organization_id,
          backupId: backup.id,
          error: err,
        }),
      );
      const errMsg = err instanceof Error ? err.message.slice(0, 200) : "backup_advance_failed";
      await d1
        .prepare(
          `UPDATE organization_backups
           SET status = 'failed', error = ?, updated_at = ?
           WHERE id = ? AND organization_id = ?`,
        )
        .bind(errMsg, nowMs, backup.id, backup.organization_id)
        .run();
      statementsUsed += 1;
      failedIds.push(backup.id);
    }
  }

  return {
    batchesRun,
    statementsUsed,
    processedBackupIds,
    completedIds,
    failedIds,
  };
}

/**
 * Reusable Phase 4b cron helper: reaps R2 archive objects left behind by `failed` backups
 * using canonical `CRON_QUERIES.selectFailedBackupsToReap` (`backups_cron_active_idx`),
 * transitioning them to `status = 'expired'` cleanly inside the statement budget.
 */
export async function reapFailedBackups(
  d1: D1Database,
  r2: R2Bucket,
  nowMs: number = Date.now(),
  maxBackups: number = 5,
  opts: BackupCronBudgetOptions = {},
): Promise<ReapFailedBackupsResult> {
  const maxStatements =
    opts.maxStatements !== undefined ? Math.max(1, Math.floor(opts.maxStatements)) : 25;
  const limit = Math.max(1, Math.min(Math.floor(maxBackups), 10, Math.max(1, maxStatements - 1)));

  let statementsUsed = 0;
  const failedRes = await d1
    .prepare(CRON_QUERIES.selectFailedBackupsToReap.sql)
    .bind(nowMs, limit)
    .all<{ id: string; organization_id: string; updated_at: number }>();
  statementsUsed += 1;

  if (failedRes.results.length === 0) {
    return {
      reapedCount: 0,
      deletedObjectCount: 0,
      statementsUsed,
      reapedBackupIds: [],
    };
  }

  let deletedObjectCount = 0;
  const reapedBackupIds: string[] = [];
  const updateStmts: D1PreparedStatement[] = [];

  for (const row of failedRes.results) {
    if (statementsUsed + updateStmts.length + 1 > maxStatements) {
      break;
    }
    const prefix = `_backups/${row.organization_id}/${row.id}/`;
    deletedObjectCount += await deletePrefixObjectsFromR2(r2, prefix);
    updateStmts.push(
      d1
        .prepare(
          `UPDATE organization_backups
           SET status = 'expired', updated_at = ?
           WHERE id = ? AND organization_id = ?`,
        )
        .bind(nowMs, row.id, row.organization_id),
    );
    reapedBackupIds.push(row.id);
  }

  if (updateStmts.length > 0) {
    await d1.batch(updateStmts);
    statementsUsed += updateStmts.length;
  }

  return {
    reapedCount: reapedBackupIds.length,
    deletedObjectCount,
    statementsUsed,
    reapedBackupIds,
  };
}

/**
 * Reusable Phase 4b cron helper: deletes R2 archive chunks/manifests in batches for expired
 * completed backups (`CRON_QUERIES.selectExpiringBackups` -> `backups_cron_expiry_idx`)
 * AND reaps `failed` backups' R2 objects (`CRON_QUERIES.selectFailedBackupsToReap`) within
 * the caller's optional `{ maxStatements }` ceiling.
 */
export async function expireCompletedBackups(
  d1: D1Database,
  r2: R2Bucket,
  nowMs: number = Date.now(),
  maxBackups: number = 5,
  opts: ExpireBackupsOptions = {},
): Promise<ExpireCompletedBackupsResult> {
  const maxStatements =
    opts.maxStatements !== undefined ? Math.max(1, Math.floor(opts.maxStatements)) : 25;
  const limit = Math.max(1, Math.min(Math.floor(maxBackups), 20, Math.max(1, maxStatements - 1)));
  let statementsUsed = 0;

  const dueRes = await d1
    .prepare(CRON_QUERIES.selectExpiringBackups.sql)
    .bind(nowMs, limit)
    .all<{ id: string; organization_id: string; object_prefix: string; expires_at: number }>();
  statementsUsed += 1;

  let deletedObjectCount = 0;
  const expiredBackupIds: string[] = [];
  const updateStmts: D1PreparedStatement[] = [];

  for (const backup of dueRes.results) {
    if (statementsUsed + updateStmts.length + 1 > maxStatements) {
      break;
    }
    deletedObjectCount += await deletePrefixObjectsFromR2(r2, backup.object_prefix);
    updateStmts.push(
      d1
        .prepare(
          `UPDATE organization_backups
           SET status = 'expired', updated_at = ?
           WHERE id = ? AND organization_id = ?`,
        )
        .bind(nowMs, backup.id, backup.organization_id),
    );
    expiredBackupIds.push(backup.id);
  }

  if (updateStmts.length > 0) {
    await d1.batch(updateStmts);
    statementsUsed += updateStmts.length;
  }

  let reapedFailedCount = 0;
  let reapedFailedBackupIds: readonly string[] = [];

  // Also reap failed backups' orphaned R2 objects when budget remains
  const remainingStatements = maxStatements - statementsUsed;
  if (opts.reapFailed !== false && remainingStatements >= 2) {
    const reaped = await reapFailedBackups(d1, r2, nowMs, maxBackups, {
      maxStatements: remainingStatements,
    });
    reapedFailedCount = reaped.reapedCount;
    reapedFailedBackupIds = reaped.reapedBackupIds;
    deletedObjectCount += reaped.deletedObjectCount;
    statementsUsed += reaped.statementsUsed;
  }

  return {
    expiredCount: expiredBackupIds.length,
    reapedFailedCount,
    deletedObjectCount,
    statementsUsed,
    expiredBackupIds,
    reapedFailedBackupIds,
  };
}

/**
 * Reusable Phase 4b cron helper: scans `organization_settings` via canonical
 * `CRON_QUERIES.selectScheduledBackupOrgs` (`settings_key_org_idx`) for enabled weekly
 * `backup_schedule` rows due at `nowMs`. Capped to at most `maxOrgsPerTick = 1` org per tick
 * and respects `{ maxStatements }` so Sunday 03:00 UTC never causes a query burst!
 */
export async function scheduleDueWeeklyBackups(
  d1: D1Database,
  nowMs: number = Date.now(),
  opts: ScheduleBackupsOptions = {},
): Promise<ScheduleDueWeeklyBackupsResult> {
  const maxStatements =
    opts.maxStatements !== undefined ? Math.max(1, Math.floor(opts.maxStatements)) : 10;
  const maxOrgsPerTick = Math.max(1, Math.floor(opts.maxOrgsPerTick ?? 1));
  const nowDate = new Date(nowMs);
  const utcDay = nowDate.getUTCDay();
  const utcHour = nowDate.getUTCHours();

  let statementsUsed = 0;
  const settingsRes = await d1
    .prepare(CRON_QUERIES.selectScheduledBackupOrgs.sql)
    .bind(50)
    .all<{ organization_id: string; value: string }>();
  statementsUsed += 1;

  const backupIds: string[] = [];

  for (const row of settingsRes.results) {
    if (backupIds.length >= maxOrgsPerTick || statementsUsed + 3 > maxStatements) {
      break;
    }

    const schedule = parseBackupScheduleSetting(row.value);
    if (!schedule.enabled) {
      continue;
    }
    if (schedule.dayOfWeek !== utcDay || utcHour < schedule.hourUtc) {
      continue;
    }
    if (
      schedule.lastScheduledAt !== null &&
      nowMs - schedule.lastScheduledAt < WEEKLY_SCHEDULE_MIN_GAP_MS
    ) {
      continue;
    }

    const activeRow = await d1
      .prepare(
        `SELECT id
         FROM organization_backups
         WHERE status IN ('running', 'failed')
           AND status = 'running'
           AND organization_id = ?
         LIMIT 1`,
      )
      .bind(row.organization_id)
      .first<{ id: string }>();
    statementsUsed += 1;

    if (activeRow) {
      continue;
    }

    const backupId = generateId(ID_PREFIXES.organizationBackup);
    const objectPrefix = `_backups/${row.organization_id}/${backupId}/`;
    const expiresAt = nowMs + BACKUP_RETENTION_MS;
    const initialCursor = createInitialCursor("org_key", null);
    const nextSchedule: BackupScheduleSetting = {
      ...schedule,
      lastScheduledAt: nowMs,
    };

    await d1.batch([
      d1
        .prepare(
          `INSERT INTO organization_backups (
             id, organization_id, status, object_prefix, size_bytes, row_counts,
             cursor, enc_key_version, requested_by_user_id, started_at,
             completed_at, expires_at, error, created_at, updated_at
           ) VALUES (?, ?, 'running', ?, 0, '{}', ?, 'pending', NULL, ?, NULL, ?, NULL, ?, ?)`,
        )
        .bind(
          backupId,
          row.organization_id,
          objectPrefix,
          JSON.stringify(initialCursor),
          nowMs,
          expiresAt,
          nowMs,
          nowMs,
        ),
      d1
        .prepare(
          `UPDATE organization_settings
           SET value = ?, updated_at = ?
           WHERE organization_id = ? AND key = ?`,
        )
        .bind(
          JSON.stringify(nextSchedule),
          nowMs,
          row.organization_id,
          BACKUP_SCHEDULE_SETTING_KEY,
        ),
    ]);
    statementsUsed += 2;

    backupIds.push(backupId);
  }

  return {
    scheduledCount: backupIds.length,
    statementsUsed,
    backupIds,
  };
}
