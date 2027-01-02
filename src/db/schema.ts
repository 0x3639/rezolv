// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { sql } from "drizzle-orm";
import {
  check,
  index,
  integer,
  primaryKey,
  sqliteTable,
  text,
  uniqueIndex,
} from "drizzle-orm/sqlite-core";

// ============================================================================
// Group A: Tenancy, Auth & Programmable Access (10 tables)
// ============================================================================

export const organizations = sqliteTable(
  "organizations",
  {
    id: text("id").primaryKey(),
    name: text("name").notNull(),
    slug: text("slug").notNull(),
    supportEmail: text("support_email").notNull(),
    nextTicketNumber: integer("next_ticket_number").notNull().default(1001),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [uniqueIndex("organizations_slug_uq").on(table.slug)],
);

export const systemState = sqliteTable(
  "system_state",
  {
    id: integer("id").primaryKey(),
    bootstrappedAt: integer("bootstrapped_at").notNull(),
    primaryOrgId: text("primary_org_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "restrict" }),
    deploymentHosts: text("deployment_hosts").notNull().default("[]"),
    updatedAt: integer("updated_at").notNull(),
  },
  () => [check("system_state_singleton_chk", sql`id = 1`)],
);

export const users = sqliteTable(
  "users",
  {
    id: text("id").primaryKey(),
    email: text("email").notNull(),
    name: text("name").notNull(),
    passwordHash: text("password_hash").notNull(),
    avatarUrl: text("avatar_url"),
    disabledAt: integer("disabled_at"),
    lastLoginAt: integer("last_login_at"),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  () => [uniqueIndex("users_email_lower_uq").on(sql`lower("email")`)],
);

export const organizationMemberships = sqliteTable(
  "organization_memberships",
  {
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    role: text("role").notNull(),
    disabledAt: integer("disabled_at"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.organizationId, table.userId] }),
    index("org_memberships_user_idx").on(table.userId),
  ],
);

export const organizationInvitations = sqliteTable(
  "organization_invitations",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    email: text("email").notNull(),
    role: text("role").notNull(),
    tokenHash: text("token_hash").notNull(),
    invitedByUserId: text("invited_by_user_id").references(() => users.id, {
      onDelete: "set null",
    }),
    expiresAt: integer("expires_at").notNull(),
    acceptedAt: integer("accepted_at"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    uniqueIndex("org_invitations_token_hash_uq").on(table.tokenHash),
    index("org_invitations_org_created_idx").on(table.organizationId, table.createdAt),
    index("org_invitations_cron_expires_idx")
      .on(table.expiresAt)
      .where(sql`accepted_at IS NULL`),
  ],
);

export const sessions = sqliteTable(
  "sessions",
  {
    id: text("id").primaryKey(),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    tokenHash: text("token_hash").notNull(),
    csrfTokenHash: text("csrf_token_hash").notNull(),
    userAgent: text("user_agent"),
    ipHash: text("ip_hash"),
    expiresAt: integer("expires_at").notNull(),
    lastSeenAt: integer("last_seen_at").notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    uniqueIndex("sessions_token_hash_uq").on(table.tokenHash),
    index("sessions_user_org_idx").on(table.userId, table.organizationId),
    index("sessions_cron_expires_idx").on(table.expiresAt),
  ],
);

export const passwordResetTokens = sqliteTable(
  "password_reset_tokens",
  {
    id: text("id").primaryKey(),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    tokenHash: text("token_hash").notNull(),
    expiresAt: integer("expires_at").notNull(),
    usedAt: integer("used_at"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    uniqueIndex("password_reset_tokens_hash_uq").on(table.tokenHash),
    index("password_reset_tokens_user_idx").on(table.userId),
    index("password_reset_tokens_cron_expires_idx").on(table.expiresAt),
  ],
);

export const apiKeys = sqliteTable(
  "api_keys",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    prefix: text("prefix").notNull(),
    keyHash: text("key_hash").notNull(),
    scopes: text("scopes").notNull(),
    inboxIds: text("inbox_ids"),
    createdByUserId: text("created_by_user_id").references(() => users.id, {
      onDelete: "set null",
    }),
    lastUsedAt: integer("last_used_at"),
    expiresAt: integer("expires_at"),
    revokedAt: integer("revoked_at"),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    uniqueIndex("api_keys_key_hash_uq").on(table.keyHash),
    index("api_keys_org_created_idx").on(table.organizationId, table.createdAt),
  ],
);

export const organizationSettings = sqliteTable(
  "organization_settings",
  {
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    key: text("key").notNull(),
    value: text("value").notNull(),
    updatedByUserId: text("updated_by_user_id").references(() => users.id, {
      onDelete: "set null",
    }),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.organizationId, table.key] }),
    index("settings_key_org_idx").on(table.key, table.organizationId),
  ],
);

export const rateLimitCounters = sqliteTable(
  "rate_limit_counters",
  {
    key: text("key").primaryKey(),
    windowStart: integer("window_start").notNull(),
    count: integer("count").notNull(),
    expiresAt: integer("expires_at").notNull(),
  },
  (table) => [index("rate_limit_counters_expires_idx").on(table.expiresAt)],
);

// ============================================================================
// Group B: Channels, Teams & Customers (7 tables)
// ============================================================================

export const inboxes = sqliteTable(
  "inboxes",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    emailAddress: text("email_address").notNull(),
    provider: text("provider").notNull().default("cloudflare"),
    isDefault: integer("is_default").notNull().default(0),
    disabledAt: integer("disabled_at"),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    uniqueIndex("inboxes_active_email_lower_uq")
      .on(sql`lower("email_address")`)
      .where(sql`disabled_at IS NULL`),
    index("inboxes_org_idx").on(table.organizationId),
  ],
);

export const teams = sqliteTable(
  "teams",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [uniqueIndex("teams_org_name_lower_uq").on(table.organizationId, sql`lower("name")`)],
);

export const teamMembers = sqliteTable(
  "team_members",
  {
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    teamId: text("team_id")
      .notNull()
      .references(() => teams.id, { onDelete: "cascade" }),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.teamId, table.userId] }),
    index("team_members_org_user_idx").on(table.organizationId, table.userId),
  ],
);

export const customers = sqliteTable(
  "customers",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    name: text("name").notNull(), // [FLE]
    email: text("email").notNull(), // [FLE]
    primaryEmailBlindIdx: text("primary_email_blind_idx").notNull(),
    company: text("company"),
    phone: text("phone"), // [FLE]
    notes: text("notes"), // [FLE]
    normalizedSearch: text("normalized_search").notNull().default(""),
    encKeyVersion: text("enc_key_version").notNull(),
    lastContactedAt: integer("last_contacted_at"),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    uniqueIndex("customers_org_email_blind_uq").on(
      table.organizationId,
      table.primaryEmailBlindIdx,
    ),
    index("customers_org_updated_idx").on(table.organizationId, table.updatedAt, table.id),
    index("customers_enc_key_version_idx").on(table.encKeyVersion, table.id),
  ],
);

export const customerIdentities = sqliteTable(
  "customer_identities",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    customerId: text("customer_id")
      .notNull()
      .references(() => customers.id, { onDelete: "cascade" }),
    kind: text("kind").notNull().default("email"),
    address: text("address").notNull(), // [FLE]
    addressBlindIdx: text("address_blind_idx").notNull(),
    isPrimary: integer("is_primary").notNull().default(0),
    source: text("source").notNull(),
    encKeyVersion: text("enc_key_version").notNull(),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    uniqueIndex("customer_identities_org_blind_uq").on(table.organizationId, table.addressBlindIdx),
    uniqueIndex("customer_identities_primary_uq")
      .on(table.customerId)
      .where(sql`is_primary = 1`),
    index("customer_identities_customer_idx").on(table.customerId),
    index("customer_identities_enc_key_version_idx").on(table.encKeyVersion, table.id),
  ],
);

export const tags = sqliteTable(
  "tags",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    color: text("color").notNull().default("#696569"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [uniqueIndex("tags_org_name_uq").on(table.organizationId, table.name)],
);

export const customerTags = sqliteTable(
  "customer_tags",
  {
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    customerId: text("customer_id")
      .notNull()
      .references(() => customers.id, { onDelete: "cascade" }),
    tagId: text("tag_id")
      .notNull()
      .references(() => tags.id, { onDelete: "cascade" }),
  },
  (table) => [
    primaryKey({ columns: [table.customerId, table.tagId] }),
    index("customer_tags_org_tag_idx").on(table.organizationId, table.tagId),
    index("customer_tags_tag_fk_idx").on(table.tagId),
  ],
);

// ============================================================================
// Group C: Ticketing, Conversations & Attachments (11 tables)
// ============================================================================

export const tickets = sqliteTable(
  "tickets",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    number: integer("number").notNull(),
    customerId: text("customer_id")
      .notNull()
      .references(() => customers.id, { onDelete: "restrict" }),
    inboxId: text("inbox_id").references(() => inboxes.id, { onDelete: "set null" }),
    subject: text("subject").notNull(), // [FLE]
    status: text("status").notNull().default("open"),
    priority: text("priority").notNull().default("normal"),
    assignedUserId: text("assigned_user_id").references(() => users.id, {
      onDelete: "set null",
    }),
    assignedTeamId: text("assigned_team_id").references(() => teams.id, {
      onDelete: "set null",
    }),
    normalizedSearch: text("normalized_search").notNull().default(""),
    lastMessagePreview: text("last_message_preview"), // [FLE]
    encKeyVersion: text("enc_key_version").notNull(),
    messageCount: integer("message_count").notNull().default(0),
    lastCustomerReplyAt: integer("last_customer_reply_at"),
    lastAgentReplyAt: integer("last_agent_reply_at"),
    lastReplyAt: integer("last_reply_at"),
    waitingSince: integer("waiting_since"),
    resolvedAt: integer("resolved_at"),
    closedAt: integer("closed_at"),
    version: integer("version").notNull().default(1),
    slaPolicyId: text("sla_policy_id"), // Intentionally non-FK so policy deletion preserves due dates
    firstResponseDueAt: integer("first_response_due_at"),
    resolutionDueAt: integer("resolution_due_at"),
    firstResponseAt: integer("first_response_at"),
    nextSlaDueAt: integer("next_sla_due_at"),
    nextSlaKind: text("next_sla_kind"),
    slaState: text("sla_state").notNull().default("none"),
    slaBreachNotifiedAt: integer("sla_breach_notified_at"),
    snoozedUntil: integer("snoozed_until"),
    snoozeStartedAt: integer("snooze_started_at"),
    snoozeReason: text("snooze_reason"), // [FLE]
    snoozedTotalMs: integer("snoozed_total_ms").notNull().default(0),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    uniqueIndex("tickets_org_number_uq").on(table.organizationId, table.number),
    index("tickets_org_status_updated_idx").on(
      table.organizationId,
      table.status,
      table.updatedAt,
      table.id,
    ),
    index("tickets_org_inbox_updated_idx").on(
      table.organizationId,
      table.inboxId,
      table.updatedAt,
      table.id,
    ),
    index("tickets_org_customer_idx").on(table.organizationId, table.customerId),
    index("tickets_customer_fk_idx").on(table.customerId),
    index("tickets_org_assignee_idx").on(table.organizationId, table.assignedUserId),
    index("tickets_org_resolved_idx")
      .on(table.organizationId, table.resolvedAt)
      .where(sql`resolved_at IS NOT NULL`),
    index("tickets_org_created_idx").on(table.organizationId, table.createdAt),
    index("tickets_org_updated_idx").on(table.organizationId, table.updatedAt, table.id),
    index("tickets_cron_sla_active_idx")
      .on(table.nextSlaDueAt)
      .where(
        sql`sla_state IN ('ok', 'due_soon') AND snoozed_until IS NULL AND next_sla_due_at IS NOT NULL AND status NOT IN ('resolved', 'closed')`,
      ),
    index("tickets_cron_sla_notify_idx")
      .on(table.nextSlaDueAt)
      .where(sql`sla_state = 'breached' AND sla_breach_notified_at IS NULL`),
    index("tickets_cron_snoozed_idx")
      .on(table.snoozedUntil)
      .where(sql`snoozed_until IS NOT NULL`),
    index("tickets_cron_retention_idx")
      .on(table.updatedAt)
      .where(sql`status IN ('resolved', 'closed')`),
    index("tickets_enc_key_version_idx").on(table.encKeyVersion, table.id),
  ],
);

export const messages = sqliteTable(
  "messages",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    ticketId: text("ticket_id")
      .notNull()
      .references(() => tickets.id, { onDelete: "cascade" }),
    authorType: text("author_type").notNull(),
    authorUserId: text("author_user_id").references(() => users.id, {
      onDelete: "set null",
    }),
    authorCustomerId: text("author_customer_id").references(() => customers.id, {
      onDelete: "set null",
    }),
    kind: text("kind").notNull().default("message"),
    bodyFormat: text("body_format").notNull().default("plain"),
    bodyText: text("body_text").notNull(), // [FLE]
    bodyHtml: text("body_html"), // [FLE]
    normalizedSearch: text("normalized_search").notNull().default(""),
    encKeyVersion: text("enc_key_version").notNull(),
    providerMessageId: text("provider_message_id"),
    clientMessageId: text("client_message_id"),
    rfcMessageId: text("rfc_message_id"),
    deliveryStatus: text("delivery_status").notNull().default("received"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    uniqueIndex("messages_org_provider_msg_uq")
      .on(table.organizationId, table.providerMessageId)
      .where(sql`provider_message_id IS NOT NULL`),
    uniqueIndex("messages_org_client_msg_uq")
      .on(table.organizationId, table.clientMessageId)
      .where(sql`client_message_id IS NOT NULL`),
    uniqueIndex("messages_org_rfc_msg_uq")
      .on(table.organizationId, table.rfcMessageId)
      .where(sql`rfc_message_id IS NOT NULL`),
    index("messages_org_ticket_created_idx").on(
      table.organizationId,
      table.ticketId,
      table.createdAt,
      table.id,
    ),
    index("messages_ticket_fk_idx").on(table.ticketId),
    index("messages_author_customer_idx")
      .on(table.authorCustomerId)
      .where(sql`author_customer_id IS NOT NULL`),
    index("messages_enc_key_version_idx").on(table.encKeyVersion, table.id),
  ],
);

export const attachments = sqliteTable(
  "attachments",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    ticketId: text("ticket_id")
      .notNull()
      .references(() => tickets.id, { onDelete: "cascade" }),
    messageId: text("message_id").references(() => messages.id, {
      onDelete: "cascade",
    }),
    objectKey: text("object_key").notNull(),
    filename: text("filename").notNull(),
    contentType: text("content_type").notNull(),
    size: integer("size").notNull(),
    checksum: text("checksum").notNull(),
    encKeyVersion: text("enc_key_version").notNull(),
    uploadedByUserId: text("uploaded_by_user_id").references(() => users.id, {
      onDelete: "set null",
    }),
    cleanupClaimedAt: integer("cleanup_claimed_at"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    uniqueIndex("attachments_object_key_uq").on(table.objectKey),
    index("attachments_ticket_idx").on(table.organizationId, table.ticketId),
    index("attachments_ticket_fk_idx").on(table.ticketId),
    index("attachments_message_idx")
      .on(table.messageId)
      .where(sql`message_id IS NOT NULL`),
    index("attachments_cron_orphan_idx")
      .on(table.messageId, table.createdAt)
      .where(sql`message_id IS NULL`),
    index("attachments_enc_key_version_idx").on(table.encKeyVersion, table.id),
  ],
);

export const attachmentUploadIntents = sqliteTable(
  "attachment_upload_intents",
  {
    id: text("id").primaryKey(),
    objectKey: text("object_key").notNull(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    userId: text("user_id").references(() => users.id, { onDelete: "set null" }),
    ticketId: text("ticket_id")
      .notNull()
      .references(() => tickets.id, { onDelete: "cascade" }),
    expiresAt: integer("expires_at").notNull(),
    consumedAt: integer("consumed_at"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    uniqueIndex("attachment_upload_intents_key_uq").on(table.objectKey),
    index("attachment_upload_intents_ticket_fk_idx").on(table.ticketId),
    index("attachment_upload_intents_cron_expired_idx")
      .on(table.expiresAt)
      .where(sql`consumed_at IS NULL`),
  ],
);

export const ticketTags = sqliteTable(
  "ticket_tags",
  {
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    ticketId: text("ticket_id")
      .notNull()
      .references(() => tickets.id, { onDelete: "cascade" }),
    tagId: text("tag_id")
      .notNull()
      .references(() => tags.id, { onDelete: "cascade" }),
  },
  (table) => [
    primaryKey({ columns: [table.ticketId, table.tagId] }),
    index("ticket_tags_org_tag_idx").on(table.organizationId, table.tagId),
    index("ticket_tags_tag_fk_idx").on(table.tagId),
  ],
);

export const ticketAssignments = sqliteTable(
  "ticket_assignments",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    ticketId: text("ticket_id")
      .notNull()
      .references(() => tickets.id, { onDelete: "cascade" }),
    assignedToUserId: text("assigned_to_user_id").references(() => users.id, {
      onDelete: "set null",
    }),
    assignedByUserId: text("assigned_by_user_id").references(() => users.id, {
      onDelete: "set null",
    }),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    index("ticket_assignments_ticket_idx").on(
      table.organizationId,
      table.ticketId,
      table.createdAt,
    ),
    index("ticket_assignments_ticket_fk_idx").on(table.ticketId),
  ],
);

export const ticketReadStates = sqliteTable(
  "ticket_read_states",
  {
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    ticketId: text("ticket_id")
      .notNull()
      .references(() => tickets.id, { onDelete: "cascade" }),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    lastReadAt: integer("last_read_at").notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.ticketId, table.userId] }),
    index("ticket_read_states_org_user_idx").on(table.organizationId, table.userId),
  ],
);

export const ticketDrafts = sqliteTable(
  "ticket_drafts",
  {
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    ticketId: text("ticket_id")
      .notNull()
      .references(() => tickets.id, { onDelete: "cascade" }),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    kind: text("kind").notNull().default("message"),
    bodyFormat: text("body_format").notNull().default("plain"),
    body: text("body").notNull(), // [FLE]
    encKeyVersion: text("enc_key_version").notNull(),
    revision: integer("revision").notNull().default(1),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    primaryKey({ columns: [table.ticketId, table.userId] }),
    index("ticket_drafts_enc_key_version_idx").on(
      table.encKeyVersion,
      table.ticketId,
      table.userId,
    ),
  ],
);

export const savedViews = sqliteTable(
  "saved_views",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    ownerUserId: text("owner_user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    visibility: text("visibility").notNull().default("personal"),
    filters: text("filters").notNull(),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [index("saved_views_org_owner_idx").on(table.organizationId, table.ownerUserId)],
);

export const savedReplies = sqliteTable(
  "saved_replies",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    content: text("content").notNull(),
    category: text("category"),
    createdByUserId: text("created_by_user_id").references(() => users.id, {
      onDelete: "set null",
    }),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    index("saved_replies_org_updated_idx").on(table.organizationId, table.updatedAt, table.id),
  ],
);

export const notifications = sqliteTable(
  "notifications",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    ticketId: text("ticket_id")
      .notNull()
      .references(() => tickets.id, { onDelete: "cascade" }),
    type: text("type").notNull(),
    title: text("title").notNull(),
    readAt: integer("read_at"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    index("notifications_org_user_read_created_idx").on(
      table.organizationId,
      table.userId,
      table.readAt,
      table.createdAt,
    ),
    index("notifications_ticket_fk_idx").on(table.ticketId),
  ],
);

// ============================================================================
// Group D: Email Reliability, SLA, CSAT, Automations, KB, Webhooks, Backups & Ops (18 tables)
// ============================================================================

export const inboundMailEvents = sqliteTable(
  "inbound_mail_events",
  {
    id: text("id").primaryKey(),
    inboxId: text("inbox_id").references(() => inboxes.id, { onDelete: "set null" }),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    stagingObjectKey: text("staging_object_key").notNull(),
    providerMessageId: text("provider_message_id"),
    envelopeFrom: text("envelope_from"),
    envelopeTo: text("envelope_to").notNull(),
    status: text("status").notNull().default("staged"),
    messageId: text("message_id").references(() => messages.id, {
      onDelete: "set null",
    }),
    attachmentCursor: integer("attachment_cursor").notNull().default(0),
    attempts: integer("attempts").notNull().default(0),
    leaseUntil: integer("lease_until").notNull().default(0),
    dispatchUntil: integer("dispatch_until").notNull().default(0),
    nextAttemptAt: integer("next_attempt_at").notNull().default(0),
    generation: integer("generation").notNull().default(1),
    terminalReason: text("terminal_reason"),
    lastError: text("last_error"),
    completedAt: integer("completed_at"),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    uniqueIndex("inbound_mail_events_staging_key_uq").on(table.stagingObjectKey),
    uniqueIndex("inbound_mail_events_inbox_provider_uq")
      .on(table.inboxId, table.providerMessageId)
      .where(sql`provider_message_id IS NOT NULL`),
    index("inbound_mail_events_message_idx")
      .on(table.messageId)
      .where(sql`message_id IS NOT NULL`),
    index("mail_inbound_cron_due_idx")
      .on(table.nextAttemptAt)
      .where(sql`status IN ('staged', 'failed') AND terminal_reason IS NULL`),
    index("mail_inbound_cron_lease_idx")
      .on(table.leaseUntil)
      .where(sql`status = 'processing'`),
    index("mail_inbound_cron_staging_cleanup_idx")
      .on(table.updatedAt)
      .where(sql`status IN ('completed', 'suppressed')`),
    index("inbound_mail_events_org_status_idx").on(
      table.organizationId,
      table.status,
      table.updatedAt,
    ),
  ],
);

export const outboundMailJobs = sqliteTable(
  "outbound_mail_jobs",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    messageId: text("message_id")
      .notNull()
      .references(() => messages.id, { onDelete: "cascade" }),
    idempotencyKey: text("idempotency_key").notNull(),
    status: text("status").notNull().default("pending"),
    attempts: integer("attempts").notNull().default(0),
    nextAttemptAt: integer("next_attempt_at").notNull().default(0),
    providerMessageId: text("provider_message_id"),
    lastError: text("last_error"),
    leaseUntil: integer("lease_until").notNull().default(0),
    dispatchUntil: integer("dispatch_until").notNull().default(0),
    terminalReason: text("terminal_reason"),
    generation: integer("generation").notNull().default(1),
    firstAttemptAt: integer("first_attempt_at"),
    sendAttemptedAt: integer("send_attempted_at"),
    envelope: text("envelope").notNull(), // [FLE]
    encKeyVersion: text("enc_key_version").notNull(),
    sentAt: integer("sent_at"),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    uniqueIndex("outbound_mail_jobs_message_uq").on(table.messageId),
    uniqueIndex("outbound_mail_jobs_idempotency_uq").on(table.idempotencyKey),
    index("outbound_mail_jobs_provider_msg_idx")
      .on(table.providerMessageId)
      .where(sql`provider_message_id IS NOT NULL`),
    index("mail_outbox_cron_due_idx")
      .on(table.nextAttemptAt)
      .where(sql`status IN ('pending', 'failed') AND terminal_reason IS NULL`),
    index("mail_outbox_cron_lease_idx")
      .on(table.leaseUntil)
      .where(sql`status = 'processing'`),
    index("outbound_mail_jobs_org_status_idx").on(
      table.organizationId,
      table.status,
      table.updatedAt,
    ),
    index("outbound_mail_jobs_enc_key_version_idx").on(table.encKeyVersion, table.id),
  ],
);

export const systemMailDeliveries = sqliteTable(
  "system_mail_deliveries",
  {
    id: text("id").primaryKey(),
    providerMessageId: text("provider_message_id").notNull(),
    kind: text("kind").notNull(),
    provider: text("provider").notNull(),
    status: text("status").notNull(),
    lastError: text("last_error"),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    uniqueIndex("system_mail_deliveries_provider_msg_uq").on(table.providerMessageId),
    index("system_mail_deliveries_created_idx").on(table.createdAt),
  ],
);

export const providerDeliveryEvents = sqliteTable(
  "provider_delivery_events",
  {
    id: text("id").primaryKey(),
    provider: text("provider").notNull(),
    externalEventId: text("external_event_id").notNull(),
    eventType: text("event_type").notNull(),
    payload: text("payload").notNull(), // PII-redacted JSON subset only
    processedAt: integer("processed_at"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    uniqueIndex("provider_delivery_events_ext_uq").on(table.provider, table.externalEventId),
    index("provider_delivery_events_created_idx").on(table.createdAt),
  ],
);

export const mailDlqRecords = sqliteTable(
  "mail_dlq_records",
  {
    id: text("id").primaryKey(),
    queueName: text("queue_name").notNull(),
    kind: text("kind").notNull(),
    reference: text("reference").notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    uniqueIndex("mail_dlq_records_ref_uq").on(table.queueName, table.kind, table.reference),
    index("mail_dlq_records_created_idx").on(table.createdAt),
  ],
);

export const mailCaptures = sqliteTable(
  "mail_captures",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id").references(() => organizations.id, {
      onDelete: "cascade",
    }),
    toAddress: text("to_address").notNull(),
    fromAddress: text("from_address").notNull(),
    subject: text("subject").notNull(),
    text: text("text").notNull(),
    html: text("html"),
    headers: text("headers").notNull().default("{}"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [index("mail_captures_org_created_idx").on(table.organizationId, table.createdAt)],
);

export const mailSuppressions = sqliteTable(
  "mail_suppressions",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    addressBlindIdx: text("address_blind_idx").notNull(),
    reason: text("reason").notNull(),
    sourceEventId: text("source_event_id"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    uniqueIndex("mail_suppressions_org_addr_uq").on(table.organizationId, table.addressBlindIdx),
  ],
);

export const slaPolicies = sqliteTable(
  "sla_policies",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    priority: text("priority"),
    firstResponseMinutes: integer("first_response_minutes"),
    resolutionMinutes: integer("resolution_minutes"),
    enabled: integer("enabled").notNull().default(1),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    uniqueIndex("sla_policies_org_priority_uq")
      .on(table.organizationId, table.priority)
      .where(sql`priority IS NOT NULL`),
    uniqueIndex("sla_policies_org_default_uq")
      .on(table.organizationId)
      .where(sql`priority IS NULL`),
  ],
);

export const csatSurveys = sqliteTable(
  "csat_surveys",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    ticketId: text("ticket_id")
      .notNull()
      .references(() => tickets.id, { onDelete: "cascade" }),
    customerId: text("customer_id")
      .notNull()
      .references(() => customers.id, { onDelete: "restrict" }),
    messageId: text("message_id").references(() => messages.id, {
      onDelete: "set null",
    }),
    rating: integer("rating"),
    comment: text("comment"), // [FLE]
    encKeyVersion: text("enc_key_version").notNull(),
    sentAt: integer("sent_at").notNull(),
    expiresAt: integer("expires_at").notNull(),
    respondedAt: integer("responded_at"),
    consumedAt: integer("consumed_at"),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    check("csat_surveys_rating_chk", sql`rating IN (1, 3, 5)`),
    uniqueIndex("csat_surveys_ticket_uq").on(table.ticketId),
    index("csat_org_sent_idx").on(table.organizationId, table.sentAt),
    index("csat_surveys_customer_idx").on(table.organizationId, table.customerId),
    index("csat_surveys_customer_fk_idx").on(table.customerId),
    index("csat_surveys_message_idx")
      .on(table.messageId)
      .where(sql`message_id IS NOT NULL`),
    index("csat_surveys_enc_key_version_idx").on(table.encKeyVersion, table.id),
  ],
);

export const kbArticles = sqliteTable(
  "kb_articles",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    title: text("title").notNull(),
    slug: text("slug").notNull(),
    category: text("category").notNull().default("General"),
    bodyFormat: text("body_format").notNull().default("plain"),
    body: text("body").notNull(),
    status: text("status").notNull().default("draft"),
    version: integer("version").notNull().default(1),
    publishedAt: integer("published_at"),
    createdByUserId: text("created_by_user_id").references(() => users.id, {
      onDelete: "set null",
    }),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    uniqueIndex("kb_articles_org_slug_uq").on(table.organizationId, table.slug),
    index("kb_articles_org_status_updated_idx").on(
      table.organizationId,
      table.status,
      table.updatedAt,
      table.id,
    ),
  ],
);

export const automationRules = sqliteTable(
  "automation_rules",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    enabled: integer("enabled").notNull().default(1),
    position: integer("position").notNull().default(0),
    conditions: text("conditions").notNull(),
    actions: text("actions").notNull(),
    createdByUserId: text("created_by_user_id").references(() => users.id, {
      onDelete: "set null",
    }),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    index("automation_rules_org_pos_idx").on(table.organizationId, table.position, table.id),
  ],
);

export const automationRuns = sqliteTable(
  "automation_runs",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    ruleId: text("rule_id")
      .notNull()
      .references(() => automationRules.id, { onDelete: "cascade" }),
    ticketId: text("ticket_id")
      .notNull()
      .references(() => tickets.id, { onDelete: "cascade" }),
    eventKey: text("event_key").notNull(),
    applied: text("applied").notNull(),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    uniqueIndex("automation_runs_org_event_rule_uq").on(
      table.organizationId,
      table.eventKey,
      table.ruleId,
    ),
    index("automation_runs_org_created_idx").on(table.organizationId, table.createdAt, table.id),
    index("automation_runs_ticket_fk_idx").on(table.ticketId),
    index("automation_runs_rule_fk_idx").on(table.ruleId),
  ],
);

export const webhookEndpoints = sqliteTable(
  "webhook_endpoints",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    kind: text("kind").notNull().default("generic"),
    url: text("url").notNull(), // [FLE] when kind is slack or telegram
    secret: text("secret"), // [FLE]
    config: text("config"), // [FLE]
    encKeyVersion: text("enc_key_version").notNull(),
    events: text("events").notNull(),
    enabled: integer("enabled").notNull().default(1),
    failureCount: integer("failure_count").notNull().default(0),
    disabledAt: integer("disabled_at"),
    lastSuccessAt: integer("last_success_at"),
    lastError: text("last_error"),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    index("webhook_endpoints_org_enabled_idx").on(table.organizationId, table.enabled),
    index("webhook_endpoints_enc_key_version_idx").on(table.encKeyVersion, table.id),
  ],
);

export const webhookDeliveries = sqliteTable(
  "webhook_deliveries",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    endpointId: text("endpoint_id")
      .notNull()
      .references(() => webhookEndpoints.id, { onDelete: "cascade" }),
    event: text("event").notNull(),
    payload: text("payload").notNull(), // [FLE]
    encKeyVersion: text("enc_key_version").notNull(),
    status: text("status").notNull().default("pending"),
    attempts: integer("attempts").notNull().default(0),
    leaseUntil: integer("lease_until").notNull().default(0),
    nextAttemptAt: integer("next_attempt_at").notNull().default(0),
    responseCode: integer("response_code"),
    lastError: text("last_error"),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    index("webhook_deliveries_endpoint_created_idx").on(
      table.endpointId,
      table.createdAt,
      table.id,
    ),
    index("whd_cron_retry_idx")
      .on(table.nextAttemptAt)
      .where(sql`status = 'pending'`),
    index("whd_cron_lease_idx")
      .on(table.leaseUntil)
      .where(sql`status = 'processing'`),
    index("whd_cron_cleanup_idx")
      .on(table.updatedAt)
      .where(sql`status IN ('delivered', 'abandoned')`),
    index("webhook_deliveries_enc_key_version_idx").on(table.encKeyVersion, table.id),
  ],
);

export const organizationBackups = sqliteTable(
  "organization_backups",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    status: text("status").notNull().default("running"),
    objectPrefix: text("object_prefix").notNull(),
    sizeBytes: integer("size_bytes").notNull().default(0),
    rowCounts: text("row_counts").notNull().default("{}"),
    cursor: text("cursor"),
    encKeyVersion: text("enc_key_version").notNull(),
    requestedByUserId: text("requested_by_user_id").references(() => users.id, {
      onDelete: "set null",
    }),
    startedAt: integer("started_at").notNull(),
    completedAt: integer("completed_at"),
    expiresAt: integer("expires_at"),
    error: text("error"),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    index("org_backups_org_created_idx").on(table.organizationId, table.createdAt, table.id),
    index("backups_cron_active_idx")
      .on(table.status, table.updatedAt)
      .where(sql`status IN ('running', 'failed')`),
    index("backups_cron_expiry_idx")
      .on(table.expiresAt)
      .where(sql`status = 'completed' AND expires_at IS NOT NULL`),
    index("organization_backups_enc_key_version_idx").on(table.encKeyVersion, table.id),
  ],
);

export const activityLogs = sqliteTable(
  "activity_logs",
  {
    id: text("id").primaryKey(),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    ticketId: text("ticket_id").references(() => tickets.id, { onDelete: "cascade" }),
    actorUserId: text("actor_user_id").references(() => users.id, {
      onDelete: "set null",
    }),
    actorType: text("actor_type").notNull(),
    actorLabel: text("actor_label").notNull(),
    eventType: text("event_type").notNull(),
    entityType: text("entity_type").notNull(),
    entityId: text("entity_id").notNull(),
    metadata: text("metadata").notNull().default("{}"),
    requestId: text("request_id"),
    createdAt: integer("created_at").notNull(),
  },
  (table) => [
    index("activity_logs_org_created_idx").on(table.organizationId, table.createdAt, table.id),
    index("activity_logs_ticket_created_idx").on(table.ticketId, table.createdAt),
  ],
);

export const maintenanceTasks = sqliteTable(
  "maintenance_tasks",
  {
    id: text("id").primaryKey(),
    kind: text("kind").notNull(),
    organizationId: text("organization_id").references(() => organizations.id, {
      onDelete: "cascade",
    }),
    customerId: text("customer_id"),
    cursor: text("cursor"),
    generation: integer("generation").notNull().default(1),
    status: text("status").notNull().default("pending"),
    attempts: integer("attempts").notNull().default(0),
    leaseUntil: integer("lease_until").notNull().default(0),
    dispatchUntil: integer("dispatch_until").notNull().default(0),
    nextAttemptAt: integer("next_attempt_at").notNull().default(0),
    createdAt: integer("created_at").notNull(),
    updatedAt: integer("updated_at").notNull(),
  },
  (table) => [
    index("maintenance_tasks_cron_due_idx")
      .on(table.nextAttemptAt)
      .where(sql`status = 'pending'`),
    index("maintenance_tasks_org_kind_status_idx").on(
      table.organizationId,
      table.kind,
      table.status,
    ),
  ],
);

export const ticketSearchRowidMap = sqliteTable(
  "ticket_search_rowid_map",
  {
    rowId: integer("row_id").primaryKey({ autoIncrement: true }),
    organizationId: text("organization_id")
      .notNull()
      .references(() => organizations.id, { onDelete: "cascade" }),
    ticketId: text("ticket_id")
      .notNull()
      .references(() => tickets.id, { onDelete: "cascade" }),
  },
  (table) => [
    uniqueIndex("ticket_search_rowid_map_org_ticket_uq").on(table.organizationId, table.ticketId),
    index("ticket_search_rowid_map_ticket_fk_idx").on(table.ticketId),
  ],
);

export const ALL_SCHEMA_TABLES = {
  organizations,
  systemState,
  users,
  organizationMemberships,
  organizationInvitations,
  sessions,
  passwordResetTokens,
  apiKeys,
  organizationSettings,
  rateLimitCounters,
  inboxes,
  teams,
  teamMembers,
  customers,
  customerIdentities,
  tags,
  customerTags,
  tickets,
  messages,
  attachments,
  attachmentUploadIntents,
  ticketTags,
  ticketAssignments,
  ticketReadStates,
  ticketDrafts,
  savedViews,
  savedReplies,
  notifications,
  inboundMailEvents,
  outboundMailJobs,
  systemMailDeliveries,
  providerDeliveryEvents,
  mailDlqRecords,
  mailCaptures,
  mailSuppressions,
  slaPolicies,
  csatSurveys,
  kbArticles,
  automationRules,
  automationRuns,
  webhookEndpoints,
  webhookDeliveries,
  organizationBackups,
  activityLogs,
  maintenanceTasks,
  ticketSearchRowidMap,
} as const;
