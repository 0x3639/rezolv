CREATE TABLE `activity_logs` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`ticket_id` text,
	`actor_user_id` text,
	`actor_type` text NOT NULL,
	`actor_label` text NOT NULL,
	`event_type` text NOT NULL,
	`entity_type` text NOT NULL,
	`entity_id` text NOT NULL,
	`metadata` text DEFAULT '{}' NOT NULL,
	`request_id` text,
	`created_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`ticket_id`) REFERENCES `tickets`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`actor_user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `activity_logs_org_created_idx` ON `activity_logs` (`organization_id`,`created_at`,`id`);--> statement-breakpoint
CREATE INDEX `activity_logs_ticket_created_idx` ON `activity_logs` (`ticket_id`,`created_at`);--> statement-breakpoint
CREATE TABLE `api_keys` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`name` text NOT NULL,
	`prefix` text NOT NULL,
	`key_hash` text NOT NULL,
	`scopes` text NOT NULL,
	`inbox_ids` text,
	`created_by_user_id` text,
	`last_used_at` integer,
	`expires_at` integer,
	`revoked_at` integer,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`created_by_user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE UNIQUE INDEX `api_keys_key_hash_uq` ON `api_keys` (`key_hash`);--> statement-breakpoint
CREATE INDEX `api_keys_org_created_idx` ON `api_keys` (`organization_id`,`created_at`);--> statement-breakpoint
CREATE TABLE `attachment_upload_intents` (
	`id` text PRIMARY KEY NOT NULL,
	`object_key` text NOT NULL,
	`organization_id` text NOT NULL,
	`user_id` text,
	`ticket_id` text NOT NULL,
	`expires_at` integer NOT NULL,
	`consumed_at` integer,
	`created_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`ticket_id`) REFERENCES `tickets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `attachment_upload_intents_key_uq` ON `attachment_upload_intents` (`object_key`);--> statement-breakpoint
CREATE INDEX `attachment_upload_intents_ticket_fk_idx` ON `attachment_upload_intents` (`ticket_id`);--> statement-breakpoint
CREATE INDEX `attachment_upload_intents_cron_expired_idx` ON `attachment_upload_intents` (`expires_at`) WHERE consumed_at IS NULL;--> statement-breakpoint
CREATE TABLE `attachments` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`ticket_id` text NOT NULL,
	`message_id` text,
	`object_key` text NOT NULL,
	`filename` text NOT NULL,
	`content_type` text NOT NULL,
	`size` integer NOT NULL,
	`checksum` text NOT NULL,
	`enc_key_version` text NOT NULL,
	`uploaded_by_user_id` text,
	`cleanup_claimed_at` integer,
	`created_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`ticket_id`) REFERENCES `tickets`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`message_id`) REFERENCES `messages`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`uploaded_by_user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE UNIQUE INDEX `attachments_object_key_uq` ON `attachments` (`object_key`);--> statement-breakpoint
CREATE INDEX `attachments_ticket_idx` ON `attachments` (`organization_id`,`ticket_id`);--> statement-breakpoint
CREATE INDEX `attachments_ticket_fk_idx` ON `attachments` (`ticket_id`);--> statement-breakpoint
CREATE INDEX `attachments_message_idx` ON `attachments` (`message_id`) WHERE message_id IS NOT NULL;--> statement-breakpoint
CREATE INDEX `attachments_cron_orphan_idx` ON `attachments` (`message_id`,`created_at`) WHERE message_id IS NULL;--> statement-breakpoint
CREATE INDEX `attachments_enc_key_version_idx` ON `attachments` (`enc_key_version`,`id`);--> statement-breakpoint
CREATE TABLE `automation_rules` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`name` text NOT NULL,
	`enabled` integer DEFAULT 1 NOT NULL,
	`position` integer DEFAULT 0 NOT NULL,
	`conditions` text NOT NULL,
	`actions` text NOT NULL,
	`created_by_user_id` text,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`created_by_user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `automation_rules_org_pos_idx` ON `automation_rules` (`organization_id`,`position`,`id`);--> statement-breakpoint
CREATE TABLE `automation_runs` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`rule_id` text NOT NULL,
	`ticket_id` text NOT NULL,
	`event_key` text NOT NULL,
	`applied` text NOT NULL,
	`created_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`rule_id`) REFERENCES `automation_rules`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`ticket_id`) REFERENCES `tickets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `automation_runs_org_event_rule_uq` ON `automation_runs` (`organization_id`,`event_key`,`rule_id`);--> statement-breakpoint
CREATE INDEX `automation_runs_org_created_idx` ON `automation_runs` (`organization_id`,`created_at`,`id`);--> statement-breakpoint
CREATE INDEX `automation_runs_ticket_fk_idx` ON `automation_runs` (`ticket_id`);--> statement-breakpoint
CREATE INDEX `automation_runs_rule_fk_idx` ON `automation_runs` (`rule_id`);--> statement-breakpoint
CREATE TABLE `csat_surveys` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`ticket_id` text NOT NULL,
	`customer_id` text NOT NULL,
	`message_id` text,
	`rating` integer,
	`comment` text,
	`enc_key_version` text NOT NULL,
	`sent_at` integer NOT NULL,
	`expires_at` integer NOT NULL,
	`responded_at` integer,
	`consumed_at` integer,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`ticket_id`) REFERENCES `tickets`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`customer_id`) REFERENCES `customers`(`id`) ON UPDATE no action ON DELETE restrict,
	FOREIGN KEY (`message_id`) REFERENCES `messages`(`id`) ON UPDATE no action ON DELETE set null,
	CONSTRAINT "csat_surveys_rating_chk" CHECK(rating IN (1, 3, 5))
);
--> statement-breakpoint
CREATE UNIQUE INDEX `csat_surveys_ticket_uq` ON `csat_surveys` (`ticket_id`);--> statement-breakpoint
CREATE INDEX `csat_org_sent_idx` ON `csat_surveys` (`organization_id`,`sent_at`);--> statement-breakpoint
CREATE INDEX `csat_surveys_customer_idx` ON `csat_surveys` (`organization_id`,`customer_id`);--> statement-breakpoint
CREATE INDEX `csat_surveys_customer_fk_idx` ON `csat_surveys` (`customer_id`);--> statement-breakpoint
CREATE INDEX `csat_surveys_message_idx` ON `csat_surveys` (`message_id`) WHERE message_id IS NOT NULL;--> statement-breakpoint
CREATE INDEX `csat_surveys_enc_key_version_idx` ON `csat_surveys` (`enc_key_version`,`id`);--> statement-breakpoint
CREATE TABLE `customer_identities` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`customer_id` text NOT NULL,
	`kind` text DEFAULT 'email' NOT NULL,
	`address` text NOT NULL,
	`address_blind_idx` text NOT NULL,
	`is_primary` integer DEFAULT 0 NOT NULL,
	`source` text NOT NULL,
	`enc_key_version` text NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`customer_id`) REFERENCES `customers`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `customer_identities_org_blind_uq` ON `customer_identities` (`organization_id`,`address_blind_idx`);--> statement-breakpoint
CREATE UNIQUE INDEX `customer_identities_primary_uq` ON `customer_identities` (`customer_id`) WHERE is_primary = 1;--> statement-breakpoint
CREATE INDEX `customer_identities_customer_idx` ON `customer_identities` (`customer_id`);--> statement-breakpoint
CREATE INDEX `customer_identities_enc_key_version_idx` ON `customer_identities` (`enc_key_version`,`id`);--> statement-breakpoint
CREATE TABLE `customer_tags` (
	`organization_id` text NOT NULL,
	`customer_id` text NOT NULL,
	`tag_id` text NOT NULL,
	PRIMARY KEY(`customer_id`, `tag_id`),
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`customer_id`) REFERENCES `customers`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`tag_id`) REFERENCES `tags`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `customer_tags_org_tag_idx` ON `customer_tags` (`organization_id`,`tag_id`);--> statement-breakpoint
CREATE INDEX `customer_tags_tag_fk_idx` ON `customer_tags` (`tag_id`);--> statement-breakpoint
CREATE TABLE `customers` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`name` text NOT NULL,
	`email` text NOT NULL,
	`primary_email_blind_idx` text NOT NULL,
	`company` text,
	`phone` text,
	`notes` text,
	`normalized_search` text DEFAULT '' NOT NULL,
	`enc_key_version` text NOT NULL,
	`last_contacted_at` integer,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `customers_org_email_blind_uq` ON `customers` (`organization_id`,`primary_email_blind_idx`);--> statement-breakpoint
CREATE INDEX `customers_org_updated_idx` ON `customers` (`organization_id`,`updated_at`,`id`);--> statement-breakpoint
CREATE INDEX `customers_enc_key_version_idx` ON `customers` (`enc_key_version`,`id`);--> statement-breakpoint
CREATE TABLE `inbound_mail_events` (
	`id` text PRIMARY KEY NOT NULL,
	`inbox_id` text,
	`organization_id` text NOT NULL,
	`staging_object_key` text NOT NULL,
	`provider_message_id` text,
	`envelope_from` text,
	`envelope_to` text NOT NULL,
	`status` text DEFAULT 'staged' NOT NULL,
	`message_id` text,
	`attachment_cursor` integer DEFAULT 0 NOT NULL,
	`attempts` integer DEFAULT 0 NOT NULL,
	`lease_until` integer DEFAULT 0 NOT NULL,
	`dispatch_until` integer DEFAULT 0 NOT NULL,
	`next_attempt_at` integer DEFAULT 0 NOT NULL,
	`generation` integer DEFAULT 1 NOT NULL,
	`terminal_reason` text,
	`last_error` text,
	`completed_at` integer,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`inbox_id`) REFERENCES `inboxes`(`id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`message_id`) REFERENCES `messages`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE UNIQUE INDEX `inbound_mail_events_staging_key_uq` ON `inbound_mail_events` (`staging_object_key`);--> statement-breakpoint
CREATE UNIQUE INDEX `inbound_mail_events_inbox_provider_uq` ON `inbound_mail_events` (`inbox_id`,`provider_message_id`) WHERE provider_message_id IS NOT NULL;--> statement-breakpoint
CREATE INDEX `inbound_mail_events_message_idx` ON `inbound_mail_events` (`message_id`) WHERE message_id IS NOT NULL;--> statement-breakpoint
CREATE INDEX `mail_inbound_cron_due_idx` ON `inbound_mail_events` (`next_attempt_at`) WHERE status IN ('staged', 'failed') AND terminal_reason IS NULL;--> statement-breakpoint
CREATE INDEX `mail_inbound_cron_lease_idx` ON `inbound_mail_events` (`lease_until`) WHERE status = 'processing';--> statement-breakpoint
CREATE INDEX `mail_inbound_cron_staging_cleanup_idx` ON `inbound_mail_events` (`updated_at`) WHERE status IN ('completed', 'suppressed');--> statement-breakpoint
CREATE INDEX `inbound_mail_events_org_status_idx` ON `inbound_mail_events` (`organization_id`,`status`,`updated_at`);--> statement-breakpoint
CREATE TABLE `inboxes` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`name` text NOT NULL,
	`email_address` text NOT NULL,
	`provider` text DEFAULT 'cloudflare' NOT NULL,
	`is_default` integer DEFAULT 0 NOT NULL,
	`disabled_at` integer,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `inboxes_active_email_lower_uq` ON `inboxes` (lower("email_address")) WHERE disabled_at IS NULL;--> statement-breakpoint
CREATE INDEX `inboxes_org_idx` ON `inboxes` (`organization_id`);--> statement-breakpoint
CREATE TABLE `kb_articles` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`title` text NOT NULL,
	`slug` text NOT NULL,
	`category` text DEFAULT 'General' NOT NULL,
	`body_format` text DEFAULT 'plain' NOT NULL,
	`body` text NOT NULL,
	`status` text DEFAULT 'draft' NOT NULL,
	`version` integer DEFAULT 1 NOT NULL,
	`published_at` integer,
	`created_by_user_id` text,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`created_by_user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE UNIQUE INDEX `kb_articles_org_slug_uq` ON `kb_articles` (`organization_id`,`slug`);--> statement-breakpoint
CREATE INDEX `kb_articles_org_status_updated_idx` ON `kb_articles` (`organization_id`,`status`,`updated_at`,`id`);--> statement-breakpoint
CREATE TABLE `mail_captures` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text,
	`to_address` text NOT NULL,
	`from_address` text NOT NULL,
	`subject` text NOT NULL,
	`text` text NOT NULL,
	`html` text,
	`headers` text DEFAULT '{}' NOT NULL,
	`created_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `mail_captures_org_created_idx` ON `mail_captures` (`organization_id`,`created_at`);--> statement-breakpoint
CREATE TABLE `mail_dlq_records` (
	`id` text PRIMARY KEY NOT NULL,
	`queue_name` text NOT NULL,
	`kind` text NOT NULL,
	`reference` text NOT NULL,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `mail_dlq_records_ref_uq` ON `mail_dlq_records` (`queue_name`,`kind`,`reference`);--> statement-breakpoint
CREATE INDEX `mail_dlq_records_created_idx` ON `mail_dlq_records` (`created_at`);--> statement-breakpoint
CREATE TABLE `mail_suppressions` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`address_blind_idx` text NOT NULL,
	`reason` text NOT NULL,
	`source_event_id` text,
	`created_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `mail_suppressions_org_addr_uq` ON `mail_suppressions` (`organization_id`,`address_blind_idx`);--> statement-breakpoint
CREATE TABLE `maintenance_tasks` (
	`id` text PRIMARY KEY NOT NULL,
	`kind` text NOT NULL,
	`organization_id` text,
	`customer_id` text,
	`cursor` text,
	`generation` integer DEFAULT 1 NOT NULL,
	`status` text DEFAULT 'pending' NOT NULL,
	`attempts` integer DEFAULT 0 NOT NULL,
	`lease_until` integer DEFAULT 0 NOT NULL,
	`dispatch_until` integer DEFAULT 0 NOT NULL,
	`next_attempt_at` integer DEFAULT 0 NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `maintenance_tasks_cron_due_idx` ON `maintenance_tasks` (`next_attempt_at`) WHERE status = 'pending';--> statement-breakpoint
CREATE INDEX `maintenance_tasks_org_kind_status_idx` ON `maintenance_tasks` (`organization_id`,`kind`,`status`);--> statement-breakpoint
CREATE TABLE `messages` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`ticket_id` text NOT NULL,
	`author_type` text NOT NULL,
	`author_user_id` text,
	`author_customer_id` text,
	`kind` text DEFAULT 'message' NOT NULL,
	`body_format` text DEFAULT 'plain' NOT NULL,
	`body_text` text NOT NULL,
	`body_html` text,
	`normalized_search` text DEFAULT '' NOT NULL,
	`enc_key_version` text NOT NULL,
	`provider_message_id` text,
	`client_message_id` text,
	`rfc_message_id` text,
	`delivery_status` text DEFAULT 'received' NOT NULL,
	`created_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`ticket_id`) REFERENCES `tickets`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`author_user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`author_customer_id`) REFERENCES `customers`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE UNIQUE INDEX `messages_org_provider_msg_uq` ON `messages` (`organization_id`,`provider_message_id`) WHERE provider_message_id IS NOT NULL;--> statement-breakpoint
CREATE UNIQUE INDEX `messages_org_client_msg_uq` ON `messages` (`organization_id`,`client_message_id`) WHERE client_message_id IS NOT NULL;--> statement-breakpoint
CREATE UNIQUE INDEX `messages_org_rfc_msg_uq` ON `messages` (`organization_id`,`rfc_message_id`) WHERE rfc_message_id IS NOT NULL;--> statement-breakpoint
CREATE INDEX `messages_org_ticket_created_idx` ON `messages` (`organization_id`,`ticket_id`,`created_at`,`id`);--> statement-breakpoint
CREATE INDEX `messages_ticket_fk_idx` ON `messages` (`ticket_id`);--> statement-breakpoint
CREATE INDEX `messages_author_customer_idx` ON `messages` (`author_customer_id`) WHERE author_customer_id IS NOT NULL;--> statement-breakpoint
CREATE INDEX `messages_enc_key_version_idx` ON `messages` (`enc_key_version`,`id`);--> statement-breakpoint
CREATE TABLE `notifications` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`user_id` text NOT NULL,
	`ticket_id` text NOT NULL,
	`type` text NOT NULL,
	`title` text NOT NULL,
	`read_at` integer,
	`created_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`ticket_id`) REFERENCES `tickets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `notifications_org_user_read_created_idx` ON `notifications` (`organization_id`,`user_id`,`read_at`,`created_at`);--> statement-breakpoint
CREATE INDEX `notifications_ticket_fk_idx` ON `notifications` (`ticket_id`);--> statement-breakpoint
CREATE TABLE `organization_backups` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`status` text DEFAULT 'running' NOT NULL,
	`object_prefix` text NOT NULL,
	`size_bytes` integer DEFAULT 0 NOT NULL,
	`row_counts` text DEFAULT '{}' NOT NULL,
	`cursor` text,
	`enc_key_version` text NOT NULL,
	`requested_by_user_id` text,
	`started_at` integer NOT NULL,
	`completed_at` integer,
	`expires_at` integer,
	`error` text,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`requested_by_user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `org_backups_org_created_idx` ON `organization_backups` (`organization_id`,`created_at`,`id`);--> statement-breakpoint
CREATE INDEX `backups_cron_active_idx` ON `organization_backups` (`status`,`updated_at`) WHERE status IN ('running', 'failed');--> statement-breakpoint
CREATE INDEX `backups_cron_expiry_idx` ON `organization_backups` (`expires_at`) WHERE status = 'completed' AND expires_at IS NOT NULL;--> statement-breakpoint
CREATE INDEX `organization_backups_enc_key_version_idx` ON `organization_backups` (`enc_key_version`,`id`);--> statement-breakpoint
CREATE TABLE `organization_invitations` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`email` text NOT NULL,
	`role` text NOT NULL,
	`token_hash` text NOT NULL,
	`invited_by_user_id` text,
	`expires_at` integer NOT NULL,
	`accepted_at` integer,
	`created_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`invited_by_user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE UNIQUE INDEX `org_invitations_token_hash_uq` ON `organization_invitations` (`token_hash`);--> statement-breakpoint
CREATE INDEX `org_invitations_org_created_idx` ON `organization_invitations` (`organization_id`,`created_at`);--> statement-breakpoint
CREATE INDEX `org_invitations_cron_expires_idx` ON `organization_invitations` (`expires_at`) WHERE accepted_at IS NULL;--> statement-breakpoint
CREATE TABLE `organization_memberships` (
	`organization_id` text NOT NULL,
	`user_id` text NOT NULL,
	`role` text NOT NULL,
	`disabled_at` integer,
	`created_at` integer NOT NULL,
	PRIMARY KEY(`organization_id`, `user_id`),
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `org_memberships_user_idx` ON `organization_memberships` (`user_id`);--> statement-breakpoint
CREATE TABLE `organization_settings` (
	`organization_id` text NOT NULL,
	`key` text NOT NULL,
	`value` text NOT NULL,
	`updated_by_user_id` text,
	`updated_at` integer NOT NULL,
	PRIMARY KEY(`organization_id`, `key`),
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`updated_by_user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `settings_key_org_idx` ON `organization_settings` (`key`,`organization_id`);--> statement-breakpoint
CREATE TABLE `organizations` (
	`id` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`slug` text NOT NULL,
	`support_email` text NOT NULL,
	`next_ticket_number` integer DEFAULT 1001 NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `organizations_slug_uq` ON `organizations` (`slug`);--> statement-breakpoint
CREATE TABLE `outbound_mail_jobs` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`message_id` text NOT NULL,
	`idempotency_key` text NOT NULL,
	`status` text DEFAULT 'pending' NOT NULL,
	`attempts` integer DEFAULT 0 NOT NULL,
	`next_attempt_at` integer DEFAULT 0 NOT NULL,
	`provider_message_id` text,
	`last_error` text,
	`lease_until` integer DEFAULT 0 NOT NULL,
	`dispatch_until` integer DEFAULT 0 NOT NULL,
	`terminal_reason` text,
	`generation` integer DEFAULT 1 NOT NULL,
	`first_attempt_at` integer,
	`send_attempted_at` integer,
	`envelope` text NOT NULL,
	`enc_key_version` text NOT NULL,
	`sent_at` integer,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`message_id`) REFERENCES `messages`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `outbound_mail_jobs_message_uq` ON `outbound_mail_jobs` (`message_id`);--> statement-breakpoint
CREATE UNIQUE INDEX `outbound_mail_jobs_idempotency_uq` ON `outbound_mail_jobs` (`idempotency_key`);--> statement-breakpoint
CREATE INDEX `outbound_mail_jobs_provider_msg_idx` ON `outbound_mail_jobs` (`provider_message_id`) WHERE provider_message_id IS NOT NULL;--> statement-breakpoint
CREATE INDEX `mail_outbox_cron_due_idx` ON `outbound_mail_jobs` (`next_attempt_at`) WHERE status IN ('pending', 'failed') AND terminal_reason IS NULL;--> statement-breakpoint
CREATE INDEX `mail_outbox_cron_lease_idx` ON `outbound_mail_jobs` (`lease_until`) WHERE status = 'processing';--> statement-breakpoint
CREATE INDEX `outbound_mail_jobs_org_status_idx` ON `outbound_mail_jobs` (`organization_id`,`status`,`updated_at`);--> statement-breakpoint
CREATE INDEX `outbound_mail_jobs_enc_key_version_idx` ON `outbound_mail_jobs` (`enc_key_version`,`id`);--> statement-breakpoint
CREATE TABLE `password_reset_tokens` (
	`id` text PRIMARY KEY NOT NULL,
	`user_id` text NOT NULL,
	`token_hash` text NOT NULL,
	`expires_at` integer NOT NULL,
	`used_at` integer,
	`created_at` integer NOT NULL,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `password_reset_tokens_hash_uq` ON `password_reset_tokens` (`token_hash`);--> statement-breakpoint
CREATE INDEX `password_reset_tokens_user_idx` ON `password_reset_tokens` (`user_id`);--> statement-breakpoint
CREATE INDEX `password_reset_tokens_cron_expires_idx` ON `password_reset_tokens` (`expires_at`);--> statement-breakpoint
CREATE TABLE `provider_delivery_events` (
	`id` text PRIMARY KEY NOT NULL,
	`provider` text NOT NULL,
	`external_event_id` text NOT NULL,
	`event_type` text NOT NULL,
	`payload` text NOT NULL,
	`processed_at` integer,
	`created_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `provider_delivery_events_ext_uq` ON `provider_delivery_events` (`provider`,`external_event_id`);--> statement-breakpoint
CREATE INDEX `provider_delivery_events_created_idx` ON `provider_delivery_events` (`created_at`);--> statement-breakpoint
CREATE TABLE `rate_limit_counters` (
	`key` text PRIMARY KEY NOT NULL,
	`window_start` integer NOT NULL,
	`count` integer NOT NULL,
	`expires_at` integer NOT NULL
);
--> statement-breakpoint
CREATE INDEX `rate_limit_counters_expires_idx` ON `rate_limit_counters` (`expires_at`);--> statement-breakpoint
CREATE TABLE `saved_replies` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`name` text NOT NULL,
	`content` text NOT NULL,
	`category` text,
	`created_by_user_id` text,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`created_by_user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `saved_replies_org_updated_idx` ON `saved_replies` (`organization_id`,`updated_at`,`id`);--> statement-breakpoint
CREATE TABLE `saved_views` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`owner_user_id` text NOT NULL,
	`name` text NOT NULL,
	`visibility` text DEFAULT 'personal' NOT NULL,
	`filters` text NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`owner_user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `saved_views_org_owner_idx` ON `saved_views` (`organization_id`,`owner_user_id`);--> statement-breakpoint
CREATE TABLE `sessions` (
	`id` text PRIMARY KEY NOT NULL,
	`user_id` text NOT NULL,
	`organization_id` text NOT NULL,
	`token_hash` text NOT NULL,
	`csrf_token_hash` text NOT NULL,
	`user_agent` text,
	`ip_hash` text,
	`expires_at` integer NOT NULL,
	`last_seen_at` integer NOT NULL,
	`created_at` integer NOT NULL,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `sessions_token_hash_uq` ON `sessions` (`token_hash`);--> statement-breakpoint
CREATE INDEX `sessions_user_org_idx` ON `sessions` (`user_id`,`organization_id`);--> statement-breakpoint
CREATE INDEX `sessions_cron_expires_idx` ON `sessions` (`expires_at`);--> statement-breakpoint
CREATE TABLE `sla_policies` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`name` text NOT NULL,
	`priority` text,
	`first_response_minutes` integer,
	`resolution_minutes` integer,
	`enabled` integer DEFAULT 1 NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `sla_policies_org_priority_uq` ON `sla_policies` (`organization_id`,`priority`) WHERE priority IS NOT NULL;--> statement-breakpoint
CREATE UNIQUE INDEX `sla_policies_org_default_uq` ON `sla_policies` (`organization_id`) WHERE priority IS NULL;--> statement-breakpoint
CREATE TABLE `system_mail_deliveries` (
	`id` text PRIMARY KEY NOT NULL,
	`provider_message_id` text NOT NULL,
	`kind` text NOT NULL,
	`provider` text NOT NULL,
	`status` text NOT NULL,
	`last_error` text,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `system_mail_deliveries_provider_msg_uq` ON `system_mail_deliveries` (`provider_message_id`);--> statement-breakpoint
CREATE INDEX `system_mail_deliveries_created_idx` ON `system_mail_deliveries` (`created_at`);--> statement-breakpoint
CREATE TABLE `system_state` (
	`id` integer PRIMARY KEY NOT NULL,
	`bootstrapped_at` integer NOT NULL,
	`primary_org_id` text NOT NULL,
	`deployment_hosts` text DEFAULT '[]' NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`primary_org_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE restrict,
	CONSTRAINT "system_state_singleton_chk" CHECK(id = 1)
);
--> statement-breakpoint
CREATE TABLE `tags` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`name` text NOT NULL,
	`color` text DEFAULT '#696569' NOT NULL,
	`created_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `tags_org_name_uq` ON `tags` (`organization_id`,`name`);--> statement-breakpoint
CREATE TABLE `team_members` (
	`organization_id` text NOT NULL,
	`team_id` text NOT NULL,
	`user_id` text NOT NULL,
	`created_at` integer NOT NULL,
	PRIMARY KEY(`team_id`, `user_id`),
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`team_id`) REFERENCES `teams`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `team_members_org_user_idx` ON `team_members` (`organization_id`,`user_id`);--> statement-breakpoint
CREATE TABLE `teams` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`name` text NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `teams_org_name_lower_uq` ON `teams` (`organization_id`,lower("name"));--> statement-breakpoint
CREATE TABLE `ticket_assignments` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`ticket_id` text NOT NULL,
	`assigned_to_user_id` text,
	`assigned_by_user_id` text,
	`created_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`ticket_id`) REFERENCES `tickets`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`assigned_to_user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`assigned_by_user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE INDEX `ticket_assignments_ticket_idx` ON `ticket_assignments` (`organization_id`,`ticket_id`,`created_at`);--> statement-breakpoint
CREATE INDEX `ticket_assignments_ticket_fk_idx` ON `ticket_assignments` (`ticket_id`);--> statement-breakpoint
CREATE TABLE `ticket_drafts` (
	`organization_id` text NOT NULL,
	`ticket_id` text NOT NULL,
	`user_id` text NOT NULL,
	`kind` text DEFAULT 'message' NOT NULL,
	`body_format` text DEFAULT 'plain' NOT NULL,
	`body` text NOT NULL,
	`enc_key_version` text NOT NULL,
	`revision` integer DEFAULT 1 NOT NULL,
	`updated_at` integer NOT NULL,
	PRIMARY KEY(`ticket_id`, `user_id`),
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`ticket_id`) REFERENCES `tickets`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `ticket_drafts_enc_key_version_idx` ON `ticket_drafts` (`enc_key_version`,`ticket_id`,`user_id`);--> statement-breakpoint
CREATE TABLE `ticket_read_states` (
	`organization_id` text NOT NULL,
	`ticket_id` text NOT NULL,
	`user_id` text NOT NULL,
	`last_read_at` integer NOT NULL,
	PRIMARY KEY(`ticket_id`, `user_id`),
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`ticket_id`) REFERENCES `tickets`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `ticket_read_states_org_user_idx` ON `ticket_read_states` (`organization_id`,`user_id`);--> statement-breakpoint
CREATE TABLE `ticket_search_rowid_map` (
	`row_id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`organization_id` text NOT NULL,
	`ticket_id` text NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`ticket_id`) REFERENCES `tickets`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE UNIQUE INDEX `ticket_search_rowid_map_org_ticket_uq` ON `ticket_search_rowid_map` (`organization_id`,`ticket_id`);--> statement-breakpoint
CREATE INDEX `ticket_search_rowid_map_ticket_fk_idx` ON `ticket_search_rowid_map` (`ticket_id`);--> statement-breakpoint
CREATE TABLE `ticket_tags` (
	`organization_id` text NOT NULL,
	`ticket_id` text NOT NULL,
	`tag_id` text NOT NULL,
	PRIMARY KEY(`ticket_id`, `tag_id`),
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`ticket_id`) REFERENCES `tickets`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`tag_id`) REFERENCES `tags`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `ticket_tags_org_tag_idx` ON `ticket_tags` (`organization_id`,`tag_id`);--> statement-breakpoint
CREATE INDEX `ticket_tags_tag_fk_idx` ON `ticket_tags` (`tag_id`);--> statement-breakpoint
CREATE TABLE `tickets` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`number` integer NOT NULL,
	`customer_id` text NOT NULL,
	`inbox_id` text,
	`subject` text NOT NULL,
	`status` text DEFAULT 'open' NOT NULL,
	`priority` text DEFAULT 'normal' NOT NULL,
	`assigned_user_id` text,
	`assigned_team_id` text,
	`normalized_search` text DEFAULT '' NOT NULL,
	`last_message_preview` text,
	`enc_key_version` text NOT NULL,
	`message_count` integer DEFAULT 0 NOT NULL,
	`last_customer_reply_at` integer,
	`last_agent_reply_at` integer,
	`last_reply_at` integer,
	`waiting_since` integer,
	`resolved_at` integer,
	`closed_at` integer,
	`version` integer DEFAULT 1 NOT NULL,
	`sla_policy_id` text,
	`first_response_due_at` integer,
	`resolution_due_at` integer,
	`first_response_at` integer,
	`next_sla_due_at` integer,
	`next_sla_kind` text,
	`sla_state` text DEFAULT 'none' NOT NULL,
	`sla_breach_notified_at` integer,
	`snoozed_until` integer,
	`snooze_started_at` integer,
	`snooze_reason` text,
	`snoozed_total_ms` integer DEFAULT 0 NOT NULL,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`customer_id`) REFERENCES `customers`(`id`) ON UPDATE no action ON DELETE restrict,
	FOREIGN KEY (`inbox_id`) REFERENCES `inboxes`(`id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`assigned_user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE set null,
	FOREIGN KEY (`assigned_team_id`) REFERENCES `teams`(`id`) ON UPDATE no action ON DELETE set null
);
--> statement-breakpoint
CREATE UNIQUE INDEX `tickets_org_number_uq` ON `tickets` (`organization_id`,`number`);--> statement-breakpoint
CREATE INDEX `tickets_org_status_updated_idx` ON `tickets` (`organization_id`,`status`,`updated_at`,`id`);--> statement-breakpoint
CREATE INDEX `tickets_org_inbox_updated_idx` ON `tickets` (`organization_id`,`inbox_id`,`updated_at`,`id`);--> statement-breakpoint
CREATE INDEX `tickets_org_customer_idx` ON `tickets` (`organization_id`,`customer_id`);--> statement-breakpoint
CREATE INDEX `tickets_customer_fk_idx` ON `tickets` (`customer_id`);--> statement-breakpoint
CREATE INDEX `tickets_org_assignee_idx` ON `tickets` (`organization_id`,`assigned_user_id`);--> statement-breakpoint
CREATE INDEX `tickets_org_resolved_idx` ON `tickets` (`organization_id`,`resolved_at`) WHERE resolved_at IS NOT NULL;--> statement-breakpoint
CREATE INDEX `tickets_org_created_idx` ON `tickets` (`organization_id`,`created_at`);--> statement-breakpoint
CREATE INDEX `tickets_cron_sla_active_idx` ON `tickets` (`next_sla_due_at`) WHERE sla_state IN ('ok', 'due_soon') AND snoozed_until IS NULL AND next_sla_due_at IS NOT NULL AND status NOT IN ('resolved', 'closed');--> statement-breakpoint
CREATE INDEX `tickets_cron_sla_notify_idx` ON `tickets` (`next_sla_due_at`) WHERE sla_state = 'breached' AND sla_breach_notified_at IS NULL;--> statement-breakpoint
CREATE INDEX `tickets_cron_snoozed_idx` ON `tickets` (`snoozed_until`) WHERE snoozed_until IS NOT NULL;--> statement-breakpoint
CREATE INDEX `tickets_cron_retention_idx` ON `tickets` (`updated_at`) WHERE status IN ('resolved', 'closed');--> statement-breakpoint
CREATE INDEX `tickets_enc_key_version_idx` ON `tickets` (`enc_key_version`,`id`);--> statement-breakpoint
CREATE TABLE `users` (
	`id` text PRIMARY KEY NOT NULL,
	`email` text NOT NULL,
	`name` text NOT NULL,
	`password_hash` text NOT NULL,
	`avatar_url` text,
	`disabled_at` integer,
	`last_login_at` integer,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `users_email_lower_uq` ON `users` (lower("email"));--> statement-breakpoint
CREATE TABLE `webhook_deliveries` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`endpoint_id` text NOT NULL,
	`event` text NOT NULL,
	`payload` text NOT NULL,
	`enc_key_version` text NOT NULL,
	`status` text DEFAULT 'pending' NOT NULL,
	`attempts` integer DEFAULT 0 NOT NULL,
	`lease_until` integer DEFAULT 0 NOT NULL,
	`next_attempt_at` integer DEFAULT 0 NOT NULL,
	`response_code` integer,
	`last_error` text,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade,
	FOREIGN KEY (`endpoint_id`) REFERENCES `webhook_endpoints`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `webhook_deliveries_endpoint_created_idx` ON `webhook_deliveries` (`endpoint_id`,`created_at`,`id`);--> statement-breakpoint
CREATE INDEX `whd_cron_retry_idx` ON `webhook_deliveries` (`next_attempt_at`) WHERE status = 'pending';--> statement-breakpoint
CREATE INDEX `whd_cron_lease_idx` ON `webhook_deliveries` (`lease_until`) WHERE status = 'processing';--> statement-breakpoint
CREATE INDEX `whd_cron_cleanup_idx` ON `webhook_deliveries` (`updated_at`) WHERE status IN ('delivered', 'abandoned');--> statement-breakpoint
CREATE INDEX `webhook_deliveries_enc_key_version_idx` ON `webhook_deliveries` (`enc_key_version`,`id`);--> statement-breakpoint
CREATE TABLE `webhook_endpoints` (
	`id` text PRIMARY KEY NOT NULL,
	`organization_id` text NOT NULL,
	`kind` text DEFAULT 'generic' NOT NULL,
	`url` text NOT NULL,
	`secret` text,
	`config` text,
	`enc_key_version` text NOT NULL,
	`events` text NOT NULL,
	`enabled` integer DEFAULT 1 NOT NULL,
	`failure_count` integer DEFAULT 0 NOT NULL,
	`disabled_at` integer,
	`last_success_at` integer,
	`last_error` text,
	`created_at` integer NOT NULL,
	`updated_at` integer NOT NULL,
	FOREIGN KEY (`organization_id`) REFERENCES `organizations`(`id`) ON UPDATE no action ON DELETE cascade
);
--> statement-breakpoint
CREATE INDEX `webhook_endpoints_org_enabled_idx` ON `webhook_endpoints` (`organization_id`,`enabled`);--> statement-breakpoint
CREATE INDEX `webhook_endpoints_enc_key_version_idx` ON `webhook_endpoints` (`enc_key_version`,`id`);