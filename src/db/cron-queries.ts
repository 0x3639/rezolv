// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

/**
 * Canonical global cron SQL queries.
 *
 * Every query MUST:
 * 1. Carry literal predicates matching its corresponding partial index in `src/db/schema.ts`
 *    verbatim so SQLite's query planner proves partial-index eligibility.
 * 2. Execute as an index range/equality seek with ZERO `SCAN` and ZERO `USE TEMP B-TREE`
 *    (verified in `tests/worker/phase1-foundation.test.ts` on workerd SQLite).
 * 3. Use equality seeks (`WHERE enc_key_version = ?`) per retired key ID for FLE rotation —
 *    NEVER `<>`, which cannot seek a B-tree index — and fetch all encrypted payload columns
 *    needed for re-encryption in 1 SELECT.
 */

export interface CronQuerySpec {
  readonly name: string;
  readonly expectedIndex: string;
  readonly sql: string;
  readonly sampleParams: readonly (string | number)[];
}

type CronQuery = Omit<CronQuerySpec, "name">;

const SAMPLE_NOW = 1_760_000_000_000;
const SAMPLE_KEY_ID = "k1";

const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;

export const ORPHAN_ATTACHMENT_AGE_MS = DAY_MS;
/** Raw mail of completed inbound events; the message itself has been stored by then. */
export const STAGING_CLEANUP_AGE_MS = HOUR_MS;
/** Suppressed inbound mail is never stored as a message, so the raw copy stays reviewable. */
export const SUPPRESSED_STAGING_RETENTION_MS = 7 * DAY_MS;
/** Sent mail envelopes, delivery logs, and terminally failed inbound mail. */
export const OUTBOX_RETENTION_MS = 30 * DAY_MS;
export const WEBHOOK_DELIVERY_RETENTION_MS = 7 * DAY_MS;

/** All columns of `organization_backups` needed to advance a backup without re-reading it. */
export const BACKUP_COLUMNS = `id, organization_id, status, object_prefix, size_bytes, row_counts,
  cursor, enc_key_version, requested_by_user_id, started_at, completed_at, expires_at, error,
  created_at, updated_at`;

/** Hours since the latest weekly slot of schedule row `s` at `?1` (epoch ms; 1970-01-01 was day 4). */
const HOURS_SINCE_BACKUP_SLOT = `((CAST(?1 AS INTEGER) / ${HOUR_MS} + 96
      - COALESCE(json_extract(s.value, '$.dayOfWeek'), 0) * 24
      - COALESCE(json_extract(s.value, '$.hourUtc'), 3)) % 168)`;

/**
 * Enabled `backup_schedule` rows whose latest weekly slot has not been served at `?1`.
 * A missed slot is caught up later; a schedule that never ran only starts within a day of its slot,
 * so that enabling it does not trigger an immediate backup. New backups wait while 20 are running,
 * because every running backup must get a turn well before it counts as stale.
 */
export const DUE_BACKUP_SCHEDULE_SQL = `FROM organization_settings s
WHERE s.key = 'backup_schedule'
  AND CASE WHEN json_valid(s.value) AND json_extract(s.value, '$.enabled') = 1 THEN
    COALESCE(
      json_extract(s.value, '$.lastScheduledAt')
        < (CAST(?1 AS INTEGER) / ${HOUR_MS} - ${HOURS_SINCE_BACKUP_SLOT}) * ${HOUR_MS},
      ${HOURS_SINCE_BACKUP_SLOT} < 24
    )
  END
  AND NOT EXISTS (
    SELECT 1 FROM organization_backups b
    WHERE b.status IN ('running', 'failed') AND b.status = 'running'
      AND b.organization_id = s.organization_id
  )
  AND (
    SELECT COUNT(*) FROM organization_backups b
    WHERE b.status IN ('running', 'failed') AND b.status = 'running'
  ) < 20`;

/**
 * Terminally failed inbound mail older than the bound cutoff, in any organization. Joined through
 * `organizations` because the only index covering failed events starts with `organization_id`.
 */
export function agedFailedInboundSql(columns: string, cutoff: string): string {
  return `SELECT ${columns}
FROM organizations o
CROSS JOIN inbound_mail_events e ON e.organization_id = o.id
WHERE o.id > ''
  AND e.status = 'failed'
  AND e.terminal_reason IS NOT NULL
  AND e.updated_at <= ${cutoff}`;
}

/** Sent outbound mail older than the bound cutoff, in any organization (see above for the join). */
export function agedSentOutboundSql(columns: string, cutoff: string): string {
  return `SELECT ${columns}
FROM organizations o
CROSS JOIN outbound_mail_jobs j ON j.organization_id = o.id
WHERE o.id > ''
  AND j.status = 'sent'
  AND j.updated_at <= ${cutoff}`;
}

/** Oldest ticket of organization `s` that exceeds the retention period configured for `status`. */
function expiredTicketSql(status: "resolved" | "closed"): string {
  const days = `json_extract(s.value, '$.${status}TicketRetentionDays')`;
  return `(
    SELECT x.id FROM tickets x
    WHERE x.organization_id = s.organization_id
      AND x.status = '${status}'
      AND x.updated_at <= CASE
        WHEN json_valid(s.value)
          AND json_type(s.value, '$.${status}TicketRetentionDays') = 'integer'
          AND ${days} >= 1
        THEN CAST(?1 AS INTEGER) - ${days} * ${DAY_MS}
      END
    ORDER BY x.updated_at ASC
    LIMIT 1
  )`;
}

/** Rows of `table` matching `predicates` whose `dueColumn` has passed, oldest first. */
function dueQuery(
  expectedIndex: string,
  table: string,
  columns: string,
  dueColumn: string,
  predicates: readonly string[] = [],
): CronQuery {
  return {
    expectedIndex,
    sql: `SELECT ${columns}
FROM ${table}
WHERE ${[...predicates, `${dueColumn} <= ?`].join("\n  AND ")}
ORDER BY ${dueColumn} ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 20],
  };
}

/** Same as `dueQuery` for queue dispatch: also skips rows with an active `dispatch_until` lease. */
function dispatchQuery(
  expectedIndex: string,
  table: string,
  columns: string,
  predicates: readonly string[],
): CronQuery {
  return {
    expectedIndex,
    sql: `SELECT ${columns}
FROM ${table}
WHERE ${[...predicates, "next_attempt_at <= ?", "dispatch_until <= ?"].join("\n  AND ")}
ORDER BY next_attempt_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, SAMPLE_NOW, 20],
  };
}

/** One page of rows still encrypted under a retired key, after the given row id. */
function rotationQuery(table: string, columns: string): CronQuery {
  return {
    expectedIndex: `${table}_enc_key_version_idx`,
    sql: `SELECT id, organization_id, ${columns}
FROM ${table}
WHERE enc_key_version = ?
  AND id > ?
ORDER BY id ASC
LIMIT ?`,
    sampleParams: [SAMPLE_KEY_ID, "", 20],
  };
}

/** Lets rotation skip the suppression re-indexing for organizations without suppressed addresses. */
function hasSuppressions(table: string): string {
  return `EXISTS(
    SELECT 1 FROM mail_suppressions s WHERE s.organization_id = ${table}.organization_id
  ) AS has_suppressions`;
}

const QUERIES = {
  /** Binds now, now + "due soon" window, limit: tickets whose `sla_state` has to be promoted. */
  selectDueSlaTickets: {
    ...dueQuery("tickets_cron_sla_active_idx", "tickets", "id", "next_sla_due_at", [
      "sla_state IN ('ok', 'due_soon')",
      "snoozed_until IS NULL",
      "next_sla_due_at IS NOT NULL",
      "status NOT IN ('resolved', 'closed')",
      "(sla_state = 'ok' OR next_sla_due_at <= ?)",
    ]),
    sampleParams: [SAMPLE_NOW, SAMPLE_NOW, 20],
  },

  selectUnnotifiedBreachedTickets: dueQuery(
    "tickets_cron_sla_notify_idx",
    "tickets",
    "id, organization_id, next_sla_due_at, next_sla_kind",
    "next_sla_due_at",
    ["sla_state = 'breached'", "sla_breach_notified_at IS NULL"],
  ),

  selectExpiredSnoozedTickets: dueQuery(
    "tickets_cron_snoozed_idx",
    "tickets",
    "id, organization_id, snooze_started_at",
    "snoozed_until",
    ["snoozed_until IS NOT NULL"],
  ),

  /** At most one expired ticket per organization, so that no organization waits for another. */
  selectRetentionCandidates: {
    expectedIndex: "tickets_org_status_updated_idx",
    sql: `SELECT t.id, t.organization_id
FROM organization_settings s
CROSS JOIN tickets t
  ON t.id = COALESCE(${expiredTicketSql("resolved")}, ${expiredTicketSql("closed")})
WHERE s.key = 'retention'`,
    sampleParams: [SAMPLE_NOW],
  },

  selectDueWebhookDeliveries: dueQuery(
    "whd_cron_retry_idx",
    "webhook_deliveries",
    "id",
    "next_attempt_at",
    ["status = 'pending'"],
  ),

  selectStaleWebhookDeliveryLeases: dueQuery(
    "whd_cron_lease_idx",
    "webhook_deliveries",
    "id",
    "lease_until",
    ["status = 'processing'"],
  ),

  selectPrunableWebhookDeliveries: dueQuery(
    "whd_cron_cleanup_idx",
    "webhook_deliveries",
    "id",
    "updated_at",
    ["status IN ('delivered', 'abandoned')"],
  ),

  selectRunningBackups: dueQuery(
    "backups_cron_active_idx",
    "organization_backups",
    BACKUP_COLUMNS,
    "updated_at",
    ["status IN ('running', 'failed')", "status = 'running'"],
  ),

  selectFailedBackupsToReap: dueQuery(
    "backups_cron_active_idx",
    "organization_backups",
    "id, object_prefix",
    "updated_at",
    ["status IN ('running', 'failed')", "status = 'failed'"],
  ),

  selectExpiringBackups: dueQuery(
    "backups_cron_expiry_idx",
    "organization_backups",
    "id, object_prefix",
    "expires_at",
    ["status = 'completed'", "expires_at IS NOT NULL"],
  ),

  selectDueBackupSchedules: {
    expectedIndex: "settings_key_org_idx",
    sql: `SELECT s.organization_id
${DUE_BACKUP_SCHEDULE_SQL}
ORDER BY s.organization_id ASC
LIMIT ?2`,
    sampleParams: [SAMPLE_NOW, 1],
  },

  selectDueOutboundMailJobs: dispatchQuery(
    "mail_outbox_cron_due_idx",
    "outbound_mail_jobs",
    "id, organization_id, generation",
    ["status IN ('pending', 'failed')", "terminal_reason IS NULL"],
  ),

  selectStaleOutboundMailLeases: dueQuery(
    "mail_outbox_cron_lease_idx",
    "outbound_mail_jobs",
    "id",
    "lease_until",
    ["status = 'processing'"],
  ),

  selectDueInboundMailEvents: dispatchQuery(
    "mail_inbound_cron_due_idx",
    "inbound_mail_events",
    "id, generation",
    ["status IN ('staged', 'failed')", "terminal_reason IS NULL"],
  ),

  selectStaleInboundMailLeases: dueQuery(
    "mail_inbound_cron_lease_idx",
    "inbound_mail_events",
    "id",
    "lease_until",
    ["status = 'processing'"],
  ),

  /** `?1` = now - `STAGING_CLEANUP_AGE_MS`; suppressed mail is kept for 7 days instead. */
  selectCleanableInboundMailStaging: {
    expectedIndex: "mail_inbound_cron_staging_cleanup_idx",
    sql: `SELECT id
FROM inbound_mail_events
WHERE status IN ('completed', 'suppressed')
  AND updated_at <= ?1
  AND (
    status = 'completed'
    OR updated_at <= ?1 - ${SUPPRESSED_STAGING_RETENTION_MS - STAGING_CLEANUP_AGE_MS}
  )
ORDER BY updated_at ASC
LIMIT ?2`,
    sampleParams: [SAMPLE_NOW, 50],
  },

  selectAgedFailedInboundMail: {
    expectedIndex: "inbound_mail_events_org_status_idx",
    sql: `${agedFailedInboundSql("e.id", "?")}
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 50],
  },

  selectAgedSentOutboundMail: {
    expectedIndex: "outbound_mail_jobs_org_status_idx",
    sql: `${agedSentOutboundSql("j.id", "?")}
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 50],
  },

  selectPrunableProviderDeliveryEvents: dueQuery(
    "provider_delivery_events_created_idx",
    "provider_delivery_events",
    "id",
    "created_at",
  ),

  selectPrunableMailDlqRecords: dueQuery(
    "mail_dlq_records_created_idx",
    "mail_dlq_records",
    "id",
    "created_at",
  ),

  selectOrphanAttachments: dueQuery(
    "attachments_cron_orphan_idx",
    "attachments",
    "id",
    "created_at",
    ["message_id IS NULL"],
  ),

  selectExpiredUploadIntents: dueQuery(
    "attachment_upload_intents_cron_expired_idx",
    "attachment_upload_intents",
    `id, object_key,
  EXISTS(
    SELECT 1 FROM attachments a WHERE a.object_key = attachment_upload_intents.object_key
  ) AS attached`,
    "expires_at",
    ["consumed_at IS NULL"],
  ),

  selectExpiredSessions: dueQuery("sessions_cron_expires_idx", "sessions", "id", "expires_at"),

  selectExpiredPasswordResetTokens: dueQuery(
    "password_reset_tokens_cron_expires_idx",
    "password_reset_tokens",
    "id",
    "expires_at",
  ),

  selectExpiredInvitations: dueQuery(
    "org_invitations_cron_expires_idx",
    "organization_invitations",
    "id",
    "expires_at",
    ["accepted_at IS NULL"],
  ),

  selectExpiredSystemMailDeliveries: dueQuery(
    "system_mail_deliveries_created_idx",
    "system_mail_deliveries",
    "id",
    "created_at",
  ),

  selectExpiredRateLimitCounters: dueQuery(
    "rate_limit_counters_expires_idx",
    "rate_limit_counters",
    "key",
    "expires_at",
  ),

  selectDueMaintenanceTasks: dispatchQuery(
    "maintenance_tasks_cron_due_idx",
    "maintenance_tasks",
    "id, kind, organization_id, generation",
    ["status = 'pending'"],
  ),

  // --- All 11 FLE / SSE-C Key Rotation Equality-Seek Queries (NEVER `<>`) ---

  selectRotationCustomers: rotationQuery(
    "customers",
    `name, email, phone, notes, ${hasSuppressions("customers")}`,
  ),
  selectRotationCustomerIdentities: rotationQuery(
    "customer_identities",
    `address, ${hasSuppressions("customer_identities")}`,
  ),
  selectRotationTickets: rotationQuery("tickets", "subject, last_message_preview, snooze_reason"),
  selectRotationMessages: rotationQuery("messages", "body_text, body_html"),
  selectRotationAttachments: rotationQuery("attachments", "object_key"),
  selectRotationTicketDrafts: {
    expectedIndex: "ticket_drafts_enc_key_version_idx",
    // `id` mirrors `buildDraftFleRowId`: drafts have a composite key and no id column.
    sql: `SELECT ticket_id || ':' || user_id AS id, organization_id, ticket_id, user_id, body
FROM ticket_drafts
WHERE enc_key_version = ?
  AND ticket_id || ':' || user_id > ?
ORDER BY ticket_id ASC, user_id ASC
LIMIT ?`,
    sampleParams: [SAMPLE_KEY_ID, "", 20],
  },
  selectRotationOutboundMailJobs: rotationQuery(
    "outbound_mail_jobs",
    `envelope, ${hasSuppressions("outbound_mail_jobs")}`,
  ),
  selectRotationCsatSurveys: rotationQuery("csat_surveys", "comment"),
  selectRotationWebhookEndpoints: rotationQuery("webhook_endpoints", "url, secret, config"),
  selectRotationWebhookDeliveries: rotationQuery("webhook_deliveries", "payload"),
  selectRotationOrganizationBackups: rotationQuery("organization_backups", "object_prefix"),
} as const satisfies Record<string, CronQuery>;

export type CronQueryName = keyof typeof QUERIES;

export const CRON_QUERIES: Readonly<Record<CronQueryName, CronQuery>> = QUERIES;

export const ALL_CRON_QUERIES: readonly CronQuerySpec[] = Object.entries(QUERIES).map(
  ([name, query]) => ({ name, ...query }),
);
