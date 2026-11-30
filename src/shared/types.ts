// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

export const DEPLOYMENT_MODES = ["single_tenant", "invite_only", "multi_tenant"] as const;
export type DeploymentMode = (typeof DEPLOYMENT_MODES)[number];

export const SEARCH_ENCRYPTION_MODES = ["blind_tokens", "metadata_only", "plaintext_fts"] as const;
export type SearchEncryptionMode = (typeof SEARCH_ENCRYPTION_MODES)[number];

export const MAIL_PROVIDERS = [
  "cloudflare",
  "http-resend",
  "http-postmark",
  "http-custom",
  "capture",
] as const;
export type MailProviderId = (typeof MAIL_PROVIDERS)[number];

export const ROLES = ["owner", "admin", "agent"] as const;
export type Role = (typeof ROLES)[number];

export const INVITE_ROLES = ["admin", "agent"] as const;
export type InviteRole = (typeof INVITE_ROLES)[number];

export const API_SCOPES = [
  "tickets:read",
  "tickets:write",
  "customers:read",
  "customers:write",
  "kb:read",
  "kb:write",
  "reports:read",
  "mcp:read",
] as const;
export type ApiScope = (typeof API_SCOPES)[number];

export type InboxLattice =
  { readonly kind: "all" } | { readonly kind: "restricted"; readonly inboxIds: readonly string[] };

export interface Principal {
  readonly authMethod: "session" | "api_key";
  readonly organizationId: string;
  readonly userId: string;
  readonly role: Role;
  readonly scopes: ReadonlySet<ApiScope> | "session_full";
  readonly inboxes: InboxLattice;
  readonly apiKeyId?: string;
}

export const TICKET_STATUSES = [
  "open",
  "pending",
  "waiting_customer",
  "resolved",
  "closed",
] as const;
export type TicketStatus = (typeof TICKET_STATUSES)[number];

export const TICKET_PRIORITIES = ["low", "normal", "high", "urgent"] as const;
export type TicketPriority = (typeof TICKET_PRIORITIES)[number];

export const SLA_STATES = ["none", "ok", "due_soon", "breached"] as const;
export type SlaState = (typeof SLA_STATES)[number];

export const SLA_KINDS = ["first_response", "resolution"] as const;
export type SlaKind = (typeof SLA_KINDS)[number];

export const MESSAGE_AUTHOR_TYPES = ["customer", "agent", "system"] as const;
export type MessageAuthorType = (typeof MESSAGE_AUTHOR_TYPES)[number];

export const MESSAGE_KINDS = ["message", "internal_note"] as const;
export type MessageKind = (typeof MESSAGE_KINDS)[number];

export const BODY_FORMATS = ["plain", "html"] as const;
export type BodyFormat = (typeof BODY_FORMATS)[number];

export const MESSAGE_DELIVERY_STATUSES = ["received", "queued", "sent", "failed"] as const;
export type MessageDeliveryStatus = (typeof MESSAGE_DELIVERY_STATUSES)[number];

export const CUSTOMER_IDENTITY_SOURCES = ["backfill", "inbound_from", "manual", "merge"] as const;
export type CustomerIdentitySource = (typeof CUSTOMER_IDENTITY_SOURCES)[number];

export const SAVED_VIEW_VISIBILITIES = ["personal", "shared"] as const;
export type SavedViewVisibility = (typeof SAVED_VIEW_VISIBILITIES)[number];

export const INBOUND_MAIL_STATUSES = [
  "staged",
  "processing",
  "completed",
  "failed",
  "suppressed",
] as const;
export type InboundMailStatus = (typeof INBOUND_MAIL_STATUSES)[number];

export const OUTBOUND_MAIL_STATUSES = ["pending", "processing", "sent", "failed"] as const;
export type OutboundMailStatus = (typeof OUTBOUND_MAIL_STATUSES)[number];

export const SYSTEM_MAIL_KINDS = ["password_reset", "invitation"] as const;
export type SystemMailKind = (typeof SYSTEM_MAIL_KINDS)[number];

export const SYSTEM_MAIL_STATUSES = [
  "sent",
  "delivered",
  "bounced",
  "failed",
  "rejected",
  "deferred",
  "complained",
] as const;
export type SystemMailStatus = (typeof SYSTEM_MAIL_STATUSES)[number];

export const MAIL_SUPPRESSION_REASONS = ["complained", "hard_bounced", "manual"] as const;
export type MailSuppressionReason = (typeof MAIL_SUPPRESSION_REASONS)[number];

export const CSAT_RATINGS = [1, 3, 5] as const;
export type CsatRating = (typeof CSAT_RATINGS)[number];

export const KB_ARTICLE_STATUSES = ["draft", "published"] as const;
export type KbArticleStatus = (typeof KB_ARTICLE_STATUSES)[number];

export const WEBHOOK_KINDS = ["generic", "slack", "telegram"] as const;
export type WebhookKind = (typeof WEBHOOK_KINDS)[number];

export const WEBHOOK_DELIVERY_STATUSES = [
  "pending",
  "processing",
  "delivered",
  "abandoned",
] as const;
export type WebhookDeliveryStatus = (typeof WEBHOOK_DELIVERY_STATUSES)[number];

export const BACKUP_STATUSES = ["running", "completed", "failed", "expired"] as const;
export type BackupStatus = (typeof BACKUP_STATUSES)[number];

export const ACTIVITY_ACTOR_TYPES = [
  "user",
  "customer",
  "automation",
  "ai",
  "api_key",
  "system",
] as const;
export type ActivityActorType = (typeof ACTIVITY_ACTOR_TYPES)[number];

export const MAINTENANCE_TASK_KINDS = [
  "search",
  "attachments",
  "staging",
  "uploads",
  "erasure",
  "outbox",
] as const;
export type MaintenanceTaskKind = (typeof MAINTENANCE_TASK_KINDS)[number];

export const MAINTENANCE_TASK_STATUSES = ["pending", "completed", "failed"] as const;
export type MaintenanceTaskStatus = (typeof MAINTENANCE_TASK_STATUSES)[number];

export interface PaginatedResponse<T> {
  items: T[];
  nextCursor: string | null;
  hasMore: boolean;
}
