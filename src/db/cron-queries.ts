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
 *    needed for re-encryption in 1 SELECT so rotation stays within 2 D1 queries/tick.
 */

export interface CronQuerySpec {
  readonly name: string;
  readonly expectedIndex: string;
  readonly sql: string;
  readonly sampleParams: readonly (string | number)[];
}

const SAMPLE_NOW = 1_760_000_000_000;
const SAMPLE_LIMIT = 20;
const SAMPLE_KEY_ID = "k1";

export const CRON_QUERIES = {
  selectDueSlaTickets: {
    name: "selectDueSlaTickets",
    expectedIndex: "tickets_cron_sla_active_idx",
    sql: `SELECT id, organization_id, next_sla_due_at, next_sla_kind, sla_state
FROM tickets
WHERE sla_state IN ('ok', 'due_soon')
  AND snoozed_until IS NULL
  AND next_sla_due_at IS NOT NULL
  AND status NOT IN ('resolved', 'closed')
  AND next_sla_due_at <= ?
ORDER BY next_sla_due_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, SAMPLE_LIMIT],
  },

  selectUnnotifiedBreachedTickets: {
    name: "selectUnnotifiedBreachedTickets",
    expectedIndex: "tickets_cron_sla_notify_idx",
    sql: `SELECT id, organization_id, next_sla_due_at, next_sla_kind
FROM tickets
WHERE sla_state = 'breached'
  AND sla_breach_notified_at IS NULL
  AND next_sla_due_at <= ?
ORDER BY next_sla_due_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, SAMPLE_LIMIT],
  },

  selectExpiredSnoozedTickets: {
    name: "selectExpiredSnoozedTickets",
    expectedIndex: "tickets_cron_snoozed_idx",
    sql: `SELECT id, organization_id, snoozed_until, snooze_started_at, version
FROM tickets
WHERE snoozed_until IS NOT NULL
  AND snoozed_until <= ?
ORDER BY snoozed_until ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, SAMPLE_LIMIT],
  },

  selectRetentionCandidateTickets: {
    name: "selectRetentionCandidateTickets",
    expectedIndex: "tickets_cron_retention_idx",
    sql: `SELECT id, organization_id, updated_at
FROM tickets
WHERE status IN ('resolved', 'closed')
  AND updated_at <= ?
ORDER BY updated_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 2],
  },

  selectDueWebhookDeliveries: {
    name: "selectDueWebhookDeliveries",
    expectedIndex: "whd_cron_retry_idx",
    sql: `SELECT id, organization_id, endpoint_id, next_attempt_at
FROM webhook_deliveries
WHERE status = 'pending'
  AND next_attempt_at <= ?
ORDER BY next_attempt_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 8],
  },

  selectStaleWebhookDeliveryLeases: {
    name: "selectStaleWebhookDeliveryLeases",
    expectedIndex: "whd_cron_lease_idx",
    sql: `SELECT id, organization_id, lease_until
FROM webhook_deliveries
WHERE status = 'processing'
  AND lease_until <= ?
ORDER BY lease_until ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, SAMPLE_LIMIT],
  },

  selectPrunableWebhookDeliveries: {
    name: "selectPrunableWebhookDeliveries",
    expectedIndex: "whd_cron_cleanup_idx",
    sql: `SELECT id
FROM webhook_deliveries
WHERE status IN ('delivered', 'abandoned')
  AND updated_at <= ?
ORDER BY updated_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 50],
  },

  selectRunningBackups: {
    name: "selectRunningBackups",
    expectedIndex: "backups_cron_active_idx",
    sql: `SELECT id, organization_id, updated_at
FROM organization_backups
WHERE status IN ('running', 'failed')
  AND status = 'running'
  AND updated_at <= ?
ORDER BY updated_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 4],
  },

  selectFailedBackupsToReap: {
    name: "selectFailedBackupsToReap",
    expectedIndex: "backups_cron_active_idx",
    sql: `SELECT id, organization_id, updated_at
FROM organization_backups
WHERE status IN ('running', 'failed')
  AND status = 'failed'
  AND updated_at <= ?
ORDER BY updated_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 10],
  },

  selectExpiringBackups: {
    name: "selectExpiringBackups",
    expectedIndex: "backups_cron_expiry_idx",
    sql: `SELECT id, organization_id, object_prefix, expires_at
FROM organization_backups
WHERE status = 'completed'
  AND expires_at IS NOT NULL
  AND expires_at <= ?
ORDER BY expires_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 10],
  },

  selectScheduledBackupOrgs: {
    name: "selectScheduledBackupOrgs",
    expectedIndex: "settings_key_org_idx",
    sql: `SELECT organization_id, value
FROM organization_settings
WHERE key = 'backup_schedule'
ORDER BY organization_id ASC
LIMIT ?`,
    sampleParams: [50],
  },

  selectDueOutboundMailJobs: {
    name: "selectDueOutboundMailJobs",
    expectedIndex: "mail_outbox_cron_due_idx",
    sql: `SELECT id, organization_id, message_id, generation, next_attempt_at, dispatch_until
FROM outbound_mail_jobs
WHERE status IN ('pending', 'failed')
  AND terminal_reason IS NULL
  AND next_attempt_at <= ?
  AND dispatch_until <= ?
ORDER BY next_attempt_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, SAMPLE_NOW, SAMPLE_LIMIT],
  },

  selectStaleOutboundMailLeases: {
    name: "selectStaleOutboundMailLeases",
    expectedIndex: "mail_outbox_cron_lease_idx",
    sql: `SELECT id, organization_id, lease_until
FROM outbound_mail_jobs
WHERE status = 'processing'
  AND lease_until <= ?
ORDER BY lease_until ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, SAMPLE_LIMIT],
  },

  selectDueInboundMailEvents: {
    name: "selectDueInboundMailEvents",
    expectedIndex: "mail_inbound_cron_due_idx",
    sql: `SELECT id, organization_id, generation, next_attempt_at, dispatch_until
FROM inbound_mail_events
WHERE status IN ('staged', 'failed')
  AND terminal_reason IS NULL
  AND next_attempt_at <= ?
  AND dispatch_until <= ?
ORDER BY next_attempt_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, SAMPLE_NOW, SAMPLE_LIMIT],
  },

  selectStaleInboundMailLeases: {
    name: "selectStaleInboundMailLeases",
    expectedIndex: "mail_inbound_cron_lease_idx",
    sql: `SELECT id, organization_id, lease_until
FROM inbound_mail_events
WHERE status = 'processing'
  AND lease_until <= ?
ORDER BY lease_until ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, SAMPLE_LIMIT],
  },

  selectCleanableInboundMailStaging: {
    name: "selectCleanableInboundMailStaging",
    expectedIndex: "mail_inbound_cron_staging_cleanup_idx",
    sql: `SELECT id, staging_object_key, updated_at
FROM inbound_mail_events
WHERE status IN ('completed', 'suppressed')
  AND updated_at <= ?
ORDER BY updated_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 50],
  },

  selectPrunableProviderDeliveryEvents: {
    name: "selectPrunableProviderDeliveryEvents",
    expectedIndex: "provider_delivery_events_created_idx",
    sql: `SELECT id
FROM provider_delivery_events
WHERE created_at <= ?
ORDER BY created_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 100],
  },

  selectPrunableMailDlqRecords: {
    name: "selectPrunableMailDlqRecords",
    expectedIndex: "mail_dlq_records_created_idx",
    sql: `SELECT id
FROM mail_dlq_records
WHERE created_at <= ?
ORDER BY created_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 100],
  },

  selectOrphanAttachments: {
    name: "selectOrphanAttachments",
    expectedIndex: "attachments_cron_orphan_idx",
    sql: `SELECT id, organization_id, object_key, created_at
FROM attachments
WHERE message_id IS NULL
  AND created_at <= ?
ORDER BY created_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 50],
  },

  selectExpiredUploadIntents: {
    name: "selectExpiredUploadIntents",
    expectedIndex: "attachment_upload_intents_cron_expired_idx",
    sql: `SELECT id, organization_id, object_key, expires_at
FROM attachment_upload_intents
WHERE consumed_at IS NULL
  AND expires_at <= ?
ORDER BY expires_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 50],
  },

  selectExpiredSessions: {
    name: "selectExpiredSessions",
    expectedIndex: "sessions_cron_expires_idx",
    sql: `SELECT id
FROM sessions
WHERE expires_at <= ?
ORDER BY expires_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 100],
  },

  selectExpiredPasswordResetTokens: {
    name: "selectExpiredPasswordResetTokens",
    expectedIndex: "password_reset_tokens_cron_expires_idx",
    sql: `SELECT id
FROM password_reset_tokens
WHERE expires_at <= ?
ORDER BY expires_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 100],
  },

  selectExpiredInvitations: {
    name: "selectExpiredInvitations",
    expectedIndex: "org_invitations_cron_expires_idx",
    sql: `SELECT id
FROM organization_invitations
WHERE accepted_at IS NULL
  AND expires_at <= ?
ORDER BY expires_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 100],
  },

  selectExpiredSystemMailDeliveries: {
    name: "selectExpiredSystemMailDeliveries",
    expectedIndex: "system_mail_deliveries_created_idx",
    sql: `SELECT id
FROM system_mail_deliveries
WHERE created_at <= ?
ORDER BY created_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 100],
  },

  selectExpiredRateLimitCounters: {
    name: "selectExpiredRateLimitCounters",
    expectedIndex: "rate_limit_counters_expires_idx",
    sql: `SELECT key
FROM rate_limit_counters
WHERE expires_at <= ?
ORDER BY expires_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, 100],
  },

  selectDueMaintenanceTasks: {
    name: "selectDueMaintenanceTasks",
    expectedIndex: "maintenance_tasks_cron_due_idx",
    sql: `SELECT id, kind, organization_id, generation, next_attempt_at, dispatch_until
FROM maintenance_tasks
WHERE status = 'pending'
  AND next_attempt_at <= ?
  AND dispatch_until <= ?
ORDER BY next_attempt_at ASC
LIMIT ?`,
    sampleParams: [SAMPLE_NOW, SAMPLE_NOW, 10],
  },

  // --- All 11 FLE / SSE-C Key Rotation Equality-Seek Queries (NEVER `<>`) ---
  // Each SELECT fetches all encrypted columns + organization_id so rotation completes in 2 queries/tick.

  selectRotationCustomers: {
    name: "selectRotationCustomers",
    expectedIndex: "customers_enc_key_version_idx",
    sql: `SELECT id, organization_id, name, email, primary_email_blind_idx, phone, notes, enc_key_version
FROM customers
WHERE enc_key_version = ?
ORDER BY id ASC
LIMIT ?`,
    sampleParams: [SAMPLE_KEY_ID, SAMPLE_LIMIT],
  },

  selectRotationCustomerIdentities: {
    name: "selectRotationCustomerIdentities",
    expectedIndex: "customer_identities_enc_key_version_idx",
    sql: `SELECT id, organization_id, customer_id, address, address_blind_idx, enc_key_version
FROM customer_identities
WHERE enc_key_version = ?
ORDER BY id ASC
LIMIT ?`,
    sampleParams: [SAMPLE_KEY_ID, SAMPLE_LIMIT],
  },

  selectRotationTickets: {
    name: "selectRotationTickets",
    expectedIndex: "tickets_enc_key_version_idx",
    sql: `SELECT id, organization_id, subject, last_message_preview, snooze_reason, enc_key_version
FROM tickets
WHERE enc_key_version = ?
ORDER BY id ASC
LIMIT ?`,
    sampleParams: [SAMPLE_KEY_ID, SAMPLE_LIMIT],
  },

  selectRotationMessages: {
    name: "selectRotationMessages",
    expectedIndex: "messages_enc_key_version_idx",
    sql: `SELECT id, organization_id, ticket_id, body_text, body_html, enc_key_version
FROM messages
WHERE enc_key_version = ?
ORDER BY id ASC
LIMIT ?`,
    sampleParams: [SAMPLE_KEY_ID, SAMPLE_LIMIT],
  },

  selectRotationAttachments: {
    name: "selectRotationAttachments",
    expectedIndex: "attachments_enc_key_version_idx",
    sql: `SELECT id, organization_id, object_key, enc_key_version
FROM attachments
WHERE enc_key_version = ?
ORDER BY id ASC
LIMIT ?`,
    sampleParams: [SAMPLE_KEY_ID, SAMPLE_LIMIT],
  },

  selectRotationTicketDrafts: {
    name: "selectRotationTicketDrafts",
    expectedIndex: "ticket_drafts_enc_key_version_idx",
    sql: `SELECT ticket_id, user_id, organization_id, body, enc_key_version
FROM ticket_drafts
WHERE enc_key_version = ?
ORDER BY ticket_id ASC, user_id ASC
LIMIT ?`,
    sampleParams: [SAMPLE_KEY_ID, SAMPLE_LIMIT],
  },

  selectRotationOutboundMailJobs: {
    name: "selectRotationOutboundMailJobs",
    expectedIndex: "outbound_mail_jobs_enc_key_version_idx",
    sql: `SELECT id, organization_id, envelope, enc_key_version
FROM outbound_mail_jobs
WHERE enc_key_version = ?
ORDER BY id ASC
LIMIT ?`,
    sampleParams: [SAMPLE_KEY_ID, SAMPLE_LIMIT],
  },

  selectRotationCsatSurveys: {
    name: "selectRotationCsatSurveys",
    expectedIndex: "csat_surveys_enc_key_version_idx",
    sql: `SELECT id, organization_id, comment, enc_key_version
FROM csat_surveys
WHERE enc_key_version = ?
ORDER BY id ASC
LIMIT ?`,
    sampleParams: [SAMPLE_KEY_ID, SAMPLE_LIMIT],
  },

  selectRotationWebhookEndpoints: {
    name: "selectRotationWebhookEndpoints",
    expectedIndex: "webhook_endpoints_enc_key_version_idx",
    sql: `SELECT id, organization_id, kind, url, secret, config, enc_key_version
FROM webhook_endpoints
WHERE enc_key_version = ?
ORDER BY id ASC
LIMIT ?`,
    sampleParams: [SAMPLE_KEY_ID, SAMPLE_LIMIT],
  },

  selectRotationWebhookDeliveries: {
    name: "selectRotationWebhookDeliveries",
    expectedIndex: "webhook_deliveries_enc_key_version_idx",
    sql: `SELECT id, organization_id, payload, enc_key_version
FROM webhook_deliveries
WHERE enc_key_version = ?
ORDER BY id ASC
LIMIT ?`,
    sampleParams: [SAMPLE_KEY_ID, SAMPLE_LIMIT],
  },

  selectRotationOrganizationBackups: {
    name: "selectRotationOrganizationBackups",
    expectedIndex: "organization_backups_enc_key_version_idx",
    sql: `SELECT id, organization_id, object_prefix, enc_key_version
FROM organization_backups
WHERE enc_key_version = ?
ORDER BY id ASC
LIMIT ?`,
    sampleParams: [SAMPLE_KEY_ID, SAMPLE_LIMIT],
  },
} as const satisfies Record<string, CronQuerySpec>;

export type CronQueryName = keyof typeof CRON_QUERIES;

export const ALL_CRON_QUERIES: readonly CronQuerySpec[] = Object.values(CRON_QUERIES);
