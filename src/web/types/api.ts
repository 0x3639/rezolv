// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import type {
  ActivityActorType,
  ApiScope,
  BackupStatus,
  BodyFormat,
  CsatRating,
  CustomerIdentitySource,
  DeploymentMode,
  InboundMailStatus,
  InviteRole,
  KbArticleStatus,
  MailProviderId,
  MessageAuthorType,
  MessageDeliveryStatus,
  MessageKind,
  OutboundMailStatus,
  PaginatedResponse,
  Role,
  SavedViewVisibility,
  SearchEncryptionMode,
  SlaKind,
  SlaState,
  TicketPriority,
  TicketStatus,
  WebhookDeliveryStatus,
  WebhookKind,
} from "../../shared/types";

export type {
  ActivityActorType,
  ApiScope,
  BackupStatus,
  BodyFormat,
  CsatRating,
  CustomerIdentitySource,
  DeploymentMode,
  InboundMailStatus,
  InviteRole,
  KbArticleStatus,
  MailProviderId,
  MessageAuthorType,
  MessageDeliveryStatus,
  MessageKind,
  OutboundMailStatus,
  PaginatedResponse,
  Role,
  SavedViewVisibility,
  SearchEncryptionMode,
  SlaKind,
  SlaState,
  TicketPriority,
  TicketStatus,
  WebhookDeliveryStatus,
  WebhookKind,
};

// ---------------------------------------------------------------------------
// Auth & Session (`/api/auth/*`, `/api/ready`)
// ---------------------------------------------------------------------------

export interface AuthConfigResponse {
  readonly deploymentMode: DeploymentMode;
  readonly bootstrapped: boolean;
  readonly allowSignups: boolean;
  readonly turnstileSiteKey: string | null;
  readonly allowedInboxDomains: readonly string[];
  readonly searchEncryptionMode: SearchEncryptionMode;
  readonly bootstrapTokenRequired: boolean;
}

export interface ReadyProbeResponse {
  readonly ready: boolean;
  readonly migrationsApplied?: number;
  readonly migrationsExpected?: number;
  readonly missingMigrations?: readonly string[];
}

export interface AuthUser {
  readonly id: string;
  readonly email: string;
  readonly name: string;
  readonly avatarUrl: string | null;
}

export interface AuthOrganization {
  readonly id: string;
  readonly name: string;
  readonly slug: string;
  readonly supportEmail: string;
}

export interface WorkspaceMembership {
  readonly organizationId: string;
  readonly organizationName: string;
  readonly organizationSlug: string;
  readonly role: Role;
}

export interface AuthSession {
  readonly user: AuthUser;
  readonly organization: AuthOrganization;
  readonly role: Role;
  readonly memberships: readonly WorkspaceMembership[];
  readonly deploymentMode: DeploymentMode;
  readonly searchEncryptionMode: SearchEncryptionMode;
}

export interface SignupResponse {
  readonly user: AuthUser;
  readonly organization: AuthOrganization;
  readonly role: "owner";
  readonly inbox: {
    readonly id: string;
    readonly name: string;
    readonly emailAddress: string;
    readonly provider: MailProviderId;
    readonly isDefault: boolean;
  };
}

export interface LoginResponse {
  readonly user: AuthUser;
  readonly organization: AuthOrganization;
  readonly role: Role;
  readonly memberships: readonly WorkspaceMembership[];
}

export interface SwitchWorkspaceResponse {
  readonly organization: AuthOrganization;
  readonly role: Role;
}

export interface InvitationPreviewResponse {
  readonly organizationName: string;
  readonly role: InviteRole;
  readonly maskedEmail: string;
  readonly expiresAt: number;
  readonly expired: boolean;
  readonly accepted: boolean;
}

export interface AcceptInvitationResponse {
  readonly user: AuthUser;
  readonly organization: AuthOrganization;
  readonly role: Role;
}

export interface OkResponse {
  readonly ok: true;
}

// ---------------------------------------------------------------------------
// Organization, Settings, Encryption, Members, Invitations, Inboxes, API Keys
// ---------------------------------------------------------------------------

export interface SatisfactionSettingValue {
  readonly enabled: boolean;
  readonly promptText?: string;
}

export interface AiSettingValue {
  readonly aiEnabled: boolean;
  readonly aiEgressConsent: boolean;
  readonly aiEgressConsentAt: number | null;
  readonly aiEgressConsentByUserId: string | null;
  readonly model?: string;
}

export interface RetentionSettingValue {
  readonly resolvedTicketRetentionDays: number | null;
  readonly closedTicketRetentionDays: number | null;
  readonly auditLogRetentionDays: number | null;
}

export interface GeneralSettingValue {
  readonly timezone?: string;
  readonly defaultLocale?: string;
  readonly brandName?: string;
  readonly brandColor?: string;
}

export interface OrganizationSettingsPayload {
  readonly satisfaction: SatisfactionSettingValue;
  readonly ai: AiSettingValue;
  readonly retention: RetentionSettingValue;
  readonly general: GeneralSettingValue;
}

export interface OrganizationSettingsResponse {
  readonly organization: AuthOrganization & {
    readonly createdAt: number;
    readonly updatedAt: number;
  };
  readonly settings: OrganizationSettingsPayload;
}

export interface FleTableRotationStatus {
  readonly table: string;
  readonly pending: number;
}

export interface OrganizationEncryptionResponse {
  readonly activeKeyId: string;
  readonly keyIds: readonly string[];
  readonly retiredKeyIds: readonly string[];
  readonly searchEncryptionMode: SearchEncryptionMode;
  readonly r2SsecEnabled: boolean;
  readonly deploymentMode: DeploymentMode;
  readonly allowedInboxDomains: readonly string[];
  readonly rotation: {
    readonly pendingTotal: number;
    readonly byTable: readonly FleTableRotationStatus[];
  };
}

export interface OrganizationMember {
  readonly userId: string;
  readonly email: string;
  readonly name: string;
  readonly avatarUrl: string | null;
  readonly role: Role;
  readonly disabled: boolean;
  readonly disabledAt: number | null;
  readonly lastLoginAt: number | null;
  readonly createdAt: number;
}

export interface MembersListResponse {
  readonly items: readonly OrganizationMember[];
}

export interface UpdateMemberResponse {
  readonly member: {
    readonly userId: string;
    readonly email: string;
    readonly name: string;
    readonly role: Role;
    readonly disabled: boolean;
    readonly disabledAt: number | null;
  };
}

export interface OrganizationInvitation {
  readonly id: string;
  readonly email: string;
  readonly role: InviteRole;
  readonly invitedByUserId: string | null;
  readonly expiresAt: number;
  readonly acceptedAt: number | null;
  readonly expired?: boolean;
  readonly createdAt: number;
}

export interface InvitationsListResponse {
  readonly items: readonly OrganizationInvitation[];
}

export interface CreateInvitationResponse {
  readonly invitation: OrganizationInvitation;
  readonly inviteUrl: string;
}

export interface OrganizationInbox {
  readonly id: string;
  readonly organizationId: string;
  readonly name: string;
  readonly emailAddress: string;
  readonly provider: MailProviderId;
  readonly isDefault: boolean;
  readonly disabledAt: number | null;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface InboxesListResponse {
  readonly items: readonly OrganizationInbox[];
}

export interface InboxMutationResponse {
  readonly inbox: OrganizationInbox;
}

export interface ApiKeySummary {
  readonly id: string;
  readonly name: string;
  readonly prefix: string;
  readonly scopes: readonly ApiScope[];
  readonly inboxIds: readonly string[] | null;
  readonly createdByUserId: string | null;
  readonly lastUsedAt: number | null;
  readonly expiresAt: number | null;
  readonly revokedAt: number | null;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface ApiKeysListResponse {
  readonly items: readonly ApiKeySummary[];
}

export interface CreateApiKeyResponse {
  readonly apiKey: ApiKeySummary;
  readonly key: string;
}

// ---------------------------------------------------------------------------
// Tickets, Messages, Attachments, Tags, Saved Replies, Search
// ---------------------------------------------------------------------------

export const TICKET_QUEUES = [
  "all",
  "open",
  "overdue",
  "due_soon",
  "pending",
  "unassigned",
  "mine",
  "waiting",
  "snoozed",
  "resolved",
  "closed",
] as const;
export type TicketQueue = (typeof TICKET_QUEUES)[number];

export interface TicketRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly number: number;
  readonly customerId: string;
  readonly inboxId: string | null;
  readonly subject: string;
  readonly status: TicketStatus;
  readonly priority: TicketPriority;
  readonly assignedUserId: string | null;
  readonly assignedTeamId: string | null;
  readonly lastMessagePreview: string | null;
  readonly encKeyVersion: string;
  readonly messageCount: number;
  readonly lastCustomerReplyAt: number | null;
  readonly lastAgentReplyAt: number | null;
  readonly lastReplyAt: number | null;
  readonly waitingSince: number | null;
  readonly resolvedAt: number | null;
  readonly closedAt: number | null;
  readonly version: number;
  readonly slaPolicyId: string | null;
  readonly firstResponseDueAt: number | null;
  readonly resolutionDueAt: number | null;
  readonly firstResponseAt: number | null;
  readonly nextSlaDueAt: number | null;
  readonly nextSlaKind: SlaKind | null;
  readonly slaState: SlaState;
  readonly slaBreachNotifiedAt: number | null;
  readonly snoozedUntil: number | null;
  readonly snoozeStartedAt: number | null;
  readonly snoozeReason: string | null;
  readonly snoozedTotalMs: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface MessageRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly ticketId: string;
  readonly authorType: MessageAuthorType;
  readonly authorUserId: string | null;
  readonly authorCustomerId: string | null;
  readonly kind: MessageKind;
  readonly bodyFormat: BodyFormat;
  readonly bodyText: string;
  readonly bodyHtml: string | null;
  readonly encKeyVersion: string;
  readonly providerMessageId: string | null;
  readonly clientMessageId: string | null;
  readonly rfcMessageId: string | null;
  readonly deliveryStatus: MessageDeliveryStatus;
  readonly createdAt: number;
}

export interface TicketAttachmentSummary {
  readonly id: string;
  readonly ticketId: string;
  readonly messageId: string | null;
  readonly filename: string;
  readonly contentType: string;
  readonly size: number;
  readonly checksum: string;
  readonly createdAt: number;
}

export interface TicketDraftRecord {
  readonly ticketId: string;
  readonly userId: string;
  readonly kind: MessageKind;
  readonly bodyFormat: BodyFormat;
  readonly body: string;
  readonly revision: number;
  readonly updatedAt: number;
}

export interface CustomerTagSummary {
  readonly id: string;
  readonly name: string;
  readonly color: string;
}

export interface TagRecord extends CustomerTagSummary {
  readonly organizationId: string;
  readonly createdAt: number;
}

export interface TicketDetailResponse {
  readonly ticket: TicketRecord;
  readonly customer: CustomerRecord;
  readonly messages: readonly MessageRecord[];
  readonly attachments: readonly TicketAttachmentSummary[];
  readonly tags: readonly CustomerTagSummary[];
  readonly draft: TicketDraftRecord | null;
}

export type TicketQueueCounts = Readonly<Record<TicketQueue, number>>;

export interface TicketCountsResponse {
  readonly counts: TicketQueueCounts;
}

export interface CreateTicketResponse {
  readonly ticket: TicketRecord;
  readonly message: MessageRecord | null;
}

export interface UpdateTicketResponse {
  readonly ticket: TicketRecord;
}

export interface WakeTicketResponse {
  readonly ticket: TicketRecord;
  readonly woke: boolean;
}

export interface AddMessageResponse {
  readonly message: MessageRecord;
  readonly ticket: TicketRecord;
  readonly duplicate: boolean;
}

export interface BulkUpdateTicketsResponse {
  readonly updatedIds: readonly string[];
  readonly skippedIds: readonly string[];
  readonly updatedCount: number;
}

export interface SearchTicketsResponse {
  readonly mode: SearchEncryptionMode;
  readonly items: readonly TicketRecord[];
  readonly total: number;
}

export interface UploadIntentResponse {
  readonly intentId: string;
  readonly attachmentId: string;
  readonly uploadToken: string;
  readonly uploadUrl: string;
  readonly objectKey: string;
  readonly expiresAt: number;
  readonly maxBytes: number;
}

export interface AttachmentRecord extends TicketAttachmentSummary {
  readonly organizationId: string;
  readonly encKeyVersion: string;
  readonly uploadedByUserId: string | null;
}

export interface CompleteUploadResponse {
  readonly attachment: AttachmentRecord;
}

export interface SavedReplyRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly name: string;
  readonly content: string;
  readonly category: string | null;
  readonly createdByUserId: string | null;
  readonly createdAt: number;
  readonly updatedAt: number;
}

// ---------------------------------------------------------------------------
// Customers & Privacy (`/api/customers/*`, `/api/privacy/*`)
// ---------------------------------------------------------------------------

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

export interface CustomerDetailResponse {
  readonly customer: CustomerRecord;
  readonly identities: readonly CustomerIdentityRecord[];
  readonly tags: readonly CustomerTagSummary[];
  readonly tickets: readonly CustomerTicketSummary[];
}

export interface MergeCustomersResponse {
  readonly customer: CustomerRecord;
  readonly movedTickets: number;
  readonly movedIdentities: number;
  readonly movedCsatSurveys: number;
}

export interface EraseTicketResponse {
  readonly deleted: true;
  readonly ticketId: string;
  readonly deletedAttachments: number;
}

export type EraseCustomerResponse =
  | {
      readonly status: "completed";
      readonly deleted: true;
      readonly customerId: string;
      readonly erasedTickets: number;
      readonly deletedAttachments: number;
    }
  | {
      readonly status: "scheduled";
      readonly taskId: string;
      readonly customerId: string;
      readonly erasedTickets: number;
      readonly remainingTickets: number;
      readonly deletedAttachments: number;
    };

// ---------------------------------------------------------------------------
// Operations (`/api/operations/*`)
// ---------------------------------------------------------------------------

export interface DashboardRecentTicket {
  readonly id: string;
  readonly number: number;
  readonly customerId: string;
  readonly inboxId: string | null;
  readonly subject: string;
  readonly status: TicketStatus;
  readonly priority: TicketPriority;
  readonly assignedUserId: string | null;
  readonly lastMessagePreview: string | null;
  readonly slaState: SlaState;
  readonly version: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface DashboardActivityItem {
  readonly id: string;
  readonly ticketId: string | null;
  readonly actorUserId: string | null;
  readonly actorType: ActivityActorType;
  readonly actorLabel: string;
  readonly eventType: string;
  readonly entityType: string;
  readonly entityId: string;
  readonly metadata: Readonly<Record<string, unknown>>;
  readonly createdAt: number;
}

export interface DashboardResponse {
  readonly kpis: TicketQueueCounts & {
    readonly unreadNotifications: number;
  };
  readonly recentTickets: readonly DashboardRecentTicket[];
  readonly recentActivity: readonly DashboardActivityItem[];
}

export interface NotificationItem {
  readonly id: string;
  readonly ticketId: string;
  readonly type: string;
  readonly title: string;
  readonly readAt: number | null;
  readonly createdAt: number;
}

export interface NotificationsListResponse extends PaginatedResponse<NotificationItem> {
  readonly unreadCount: number;
}

export interface TicketDraftResponse {
  readonly draft: TicketDraftRecord | null;
}

export interface SavedViewRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly ownerUserId: string;
  readonly name: string;
  readonly visibility: SavedViewVisibility;
  readonly filters: Readonly<Record<string, unknown>>;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface TeamMemberSummary {
  readonly userId: string;
  readonly name: string;
  readonly email: string;
  readonly createdAt: number;
}

export interface TeamRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly name: string;
  readonly members: readonly TeamMemberSummary[];
  readonly createdAt: number;
  readonly updatedAt: number;
}

// ---------------------------------------------------------------------------
// SLA & Satisfaction (`/api/sla/*`, `/api/satisfaction/*`)
// ---------------------------------------------------------------------------

export type DayOfWeek = 0 | 1 | 2 | 3 | 4 | 5 | 6;

export interface BusinessHoursDay {
  readonly dayOfWeek: DayOfWeek;
  readonly enabled: boolean;
  readonly startMinute: number;
  readonly endMinute: number;
}

export interface BusinessHoursSchedule {
  readonly enabled?: boolean;
  readonly timeZone: string;
  readonly days: readonly BusinessHoursDay[];
  readonly holidays?: readonly string[];
}

export interface SlaPolicyItem {
  readonly id: string;
  readonly organizationId: string;
  readonly name: string;
  readonly priority: TicketPriority | null;
  readonly firstResponseMinutes: number | null;
  readonly resolutionMinutes: number | null;
  readonly enabled: boolean;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface SlaOverviewResponse {
  readonly businessHours: BusinessHoursSchedule | null;
  readonly policies: readonly SlaPolicyItem[];
}

export interface SatisfactionSettingsResponse {
  readonly enabled: boolean;
  readonly delayMinutes?: number;
  readonly question?: string;
}

// ---------------------------------------------------------------------------
// Automations (`/api/automations/*`)
// ---------------------------------------------------------------------------

export type AutomationCondition =
  | {
      readonly type: "inbox_id";
      readonly value: string;
      readonly operator?: "equals" | "not_equals";
    }
  | {
      readonly type: "priority";
      readonly value: TicketPriority;
      readonly operator?: "equals" | "not_equals";
    }
  | {
      readonly type: "status";
      readonly value: TicketStatus;
      readonly operator?: "equals" | "not_equals";
    }
  | {
      readonly type: "subject_contains";
      readonly value: string;
      readonly operator?: "contains" | "not_contains";
    }
  | { readonly type: "customer_tag"; readonly value: string; readonly operator?: "has" | "not_has" }
  | { readonly type: "ticket_tag"; readonly value: string; readonly operator?: "has" | "not_has" };

export type AutomationAction =
  | { readonly type: "set_priority"; readonly value: TicketPriority }
  | { readonly type: "set_status"; readonly value: TicketStatus }
  | { readonly type: "assign_user"; readonly value: string }
  | { readonly type: "assign_team"; readonly value: string }
  | { readonly type: "add_tag"; readonly value: string }
  | { readonly type: "remove_tag"; readonly value: string }
  | { readonly type: "snooze_minutes"; readonly value: number };

export interface AutomationRuleRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly name: string;
  readonly enabled: boolean;
  readonly position: number;
  readonly conditions: readonly AutomationCondition[];
  readonly actions: readonly AutomationAction[];
  readonly createdByUserId: string | null;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface AutomationRunRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly ruleId: string;
  readonly ruleName: string;
  readonly ticketId: string;
  readonly ticketNumber: number;
  readonly eventKey: string;
  readonly applied: readonly Readonly<Record<string, unknown>>[];
  readonly createdAt: number;
}

// ---------------------------------------------------------------------------
// Knowledge Base & Public Help Center (`/api/knowledge-base/*`, `/api/help-center/*`)
// ---------------------------------------------------------------------------

export interface KbArticleRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly title: string;
  readonly slug: string;
  readonly category: string;
  readonly bodyFormat: BodyFormat;
  readonly body: string;
  readonly status: KbArticleStatus;
  readonly version: number;
  readonly publishedAt: number | null;
  readonly createdByUserId: string | null;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface PublicHelpCenterArticle {
  readonly id: string;
  readonly title: string;
  readonly slug: string;
  readonly category: string;
  readonly bodyFormat: BodyFormat;
  readonly body: string;
  readonly publishedAt: number | null;
  readonly updatedAt: number;
}

export interface PublicHelpCenterOrganization {
  readonly name: string;
  readonly slug: string;
}

export interface PublicHelpCenterListResponse extends PaginatedResponse<PublicHelpCenterArticle> {
  readonly organization: PublicHelpCenterOrganization;
  readonly categories: readonly string[];
}

export interface PublicHelpCenterDetailResponse {
  readonly organization: PublicHelpCenterOrganization;
  readonly article: PublicHelpCenterArticle;
}

// ---------------------------------------------------------------------------
// Public CSAT (`/api/csat/:token`)
// ---------------------------------------------------------------------------

export interface CsatPublicStateResponse {
  readonly valid: boolean;
  readonly expired: boolean;
  readonly alreadyRated: boolean;
  readonly hasComment: boolean;
  readonly selectedRating: CsatRating | null;
  readonly submittedRating: CsatRating | null;
  readonly ticketNumber: number | null;
  readonly organizationName: string | null;
  readonly canAddComment: boolean;
}

export interface SubmitCsatResponse {
  readonly ok: true;
  readonly phase: "rating" | "comment";
  readonly surveyId: string;
  readonly rating: CsatRating;
  readonly hasComment: boolean;
  readonly respondedAt: number;
  readonly canAddComment: boolean;
  readonly ticketNumber: number;
  readonly organizationName: string;
}

// ---------------------------------------------------------------------------
// Reports (`/api/reports/*`)
// ---------------------------------------------------------------------------

export const ALLOWED_REPORT_DAYS = [7, 14, 30, 90] as const;
export type ReportWindowDays = (typeof ALLOWED_REPORT_DAYS)[number];

export interface ReportSummaryKpis {
  readonly created: number;
  readonly resolved: number;
  readonly open: number;
  readonly overdue: number;
  readonly dueSoon: number;
  readonly avgFirstResponseMinutes: number | null;
  readonly avgResolutionMinutes: number | null;
  readonly csatAverage: number | null;
  readonly csatCount: number;
  readonly surveysSent: number;
}

export interface ReportDailyPoint {
  readonly date: string;
  readonly created: number;
  readonly resolved: number;
}

export interface ReportSummaryResponse {
  readonly window: {
    readonly days: ReportWindowDays;
    readonly startAt: number;
    readonly endAt: number;
  };
  readonly kpis: ReportSummaryKpis;
  readonly daily: readonly ReportDailyPoint[];
  readonly byStatus: Readonly<Record<TicketStatus, number>>;
  readonly byPriority: Readonly<Record<TicketPriority, number>>;
  readonly sampled: {
    readonly responseTruncated: boolean;
    readonly resolutionTruncated: boolean;
    readonly limit: number;
  };
}

// ---------------------------------------------------------------------------
// Outbound Webhooks (`/api/organization/webhooks/*`)
// ---------------------------------------------------------------------------

export const WEBHOOK_EVENTS = [
  "ticket.created",
  "ticket.updated",
  "ticket.status_changed",
  "ticket.assigned",
  "ticket.snoozed",
  "ticket.unsnoozed",
  "ticket.sla_breached",
  "message.created",
  "message.received",
  "note.created",
  "csat.submitted",
] as const;
export type WebhookEventName = (typeof WEBHOOK_EVENTS)[number];

export interface WebhookConfigPreview {
  readonly provider: "slack" | "telegram";
  readonly host?: string;
  readonly chatId?: string;
  readonly botTokenPreview?: string;
}

export interface WebhookEndpointSummary {
  readonly id: string;
  readonly organizationId: string;
  readonly kind: WebhookKind;
  readonly url: string;
  readonly maskedUrl: string;
  readonly hasSecret: boolean;
  readonly configPreview: WebhookConfigPreview | null;
  readonly events: readonly string[];
  readonly enabled: boolean;
  readonly failureCount: number;
  readonly disabledAt: number | null;
  readonly lastSuccessAt: number | null;
  readonly lastError: string | null;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface WebhookDeliverySummary {
  readonly id: string;
  readonly endpointId: string;
  readonly event: string;
  readonly status: WebhookDeliveryStatus;
  readonly attempts: number;
  readonly responseCode: number | null;
  readonly lastError: string | null;
  readonly nextAttemptAt: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface CreateWebhookResponse {
  readonly webhook: WebhookEndpointSummary;
  readonly secret: string | null;
}

export interface UpdateWebhookResponse {
  readonly webhook: WebhookEndpointSummary;
  readonly secret?: string;
}

// ---------------------------------------------------------------------------
// Encrypted Backups (`/api/organization/backups/*`)
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Readiness, Dev Mail & Mail Recovery (`/api/operations/readiness`, `/api/mail-recovery`)
// ---------------------------------------------------------------------------

export type ReadinessCheckStatus = "ready" | "degraded" | "failed" | "advisory";

export interface ReadinessCheck {
  readonly id: string;
  readonly status: ReadinessCheckStatus;
  readonly title: string;
  readonly message: string;
  readonly details?: Readonly<Record<string, unknown>>;
}

export interface DeploymentReadinessReport {
  readonly overallStatus: "ready" | "degraded" | "failed";
  readonly provider: MailProviderId | null;
  readonly activeInboxCount: number;
  readonly checkedAt: number;
  readonly checks: readonly ReadinessCheck[];
}

export interface DevMailCaptureItem {
  readonly id: string;
  readonly organizationId: string | null;
  readonly to: string;
  readonly from: string;
  readonly subject: string;
  readonly text: string;
  readonly html: string | null;
  readonly headers: Readonly<Record<string, unknown>>;
  readonly createdAt: number;
}

export interface OutboundRecoveryJob {
  readonly id: string;
  readonly messageId: string;
  readonly ticketId?: string | null;
  readonly status: OutboundMailStatus | string;
  readonly attempts: number;
  readonly nextAttemptAt: number;
  readonly providerMessageId: string | null;
  readonly lastError: string | null;
  readonly terminalReason: string | null;
  readonly generation: number;
  readonly sendAttemptedAt: number | null;
  readonly requiresDuplicateRiskAck: boolean;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface InboundRecoveryEvent {
  readonly id: string;
  readonly inboxId: string | null;
  readonly status: InboundMailStatus | string;
  readonly attempts: number;
  readonly nextAttemptAt: number;
  readonly providerMessageId: string | null;
  readonly lastError: string | null;
  readonly terminalReason: string | null;
  readonly generation: number;
  readonly attachmentCursor: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface MailDlqRecord {
  readonly id: string;
  readonly queueName: string;
  readonly kind: string;
  readonly reference: string;
  readonly createdAt: number;
}

export interface MailRecoveryResponse {
  readonly outboundJobs: readonly OutboundRecoveryJob[];
  readonly inboundEvents: readonly InboundRecoveryEvent[];
  readonly dlqRecords: readonly MailDlqRecord[];
}

export interface RetryMailResponse {
  readonly id: string;
  readonly status: string;
  readonly generation: number;
}

// ---------------------------------------------------------------------------
// AI Assistant (`/api/assistant/*`)
// ---------------------------------------------------------------------------

export type AiProviderKind = "workers_ai" | "openai_compatible";

export interface AssistantClassificationResult {
  readonly category: string;
  readonly priority: TicketPriority;
  readonly sentiment: "positive" | "neutral" | "negative" | "urgent";
  readonly tags: readonly string[];
}

export interface AssistantResult<T = string> {
  readonly result: T;
  readonly provider: AiProviderKind;
  readonly model: string;
  readonly excludedInternalNotesCount: number;
}
