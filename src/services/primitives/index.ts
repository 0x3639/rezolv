// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

export {
  buildActivityLogStatement,
  buildActivityLogValues,
  recordActivity,
  type ActivityLogInput,
  type ActivityLogInsertValues,
} from "./activity-log";

export {
  BUSINESS_HOURS_SETTING_KEY,
  computeStatusTimestamps,
  computeTicketSlaTargets,
  DEFAULT_SLA_DUE_SOON_MS,
  loadOrgBusinessHours,
  orgBusinessHoursSettingSchema,
  refreshTicketTargets,
  resolveMatchingSlaPolicy,
  type ComputedSlaTargets,
  type ComputeSlaTargetsOptions,
  type OrgBusinessHoursSetting,
  type RefreshTicketTargetsInput,
  type SlaPolicyRecord,
  type TicketSlaInput,
  type TicketStatusTimestampInput,
  type TicketStatusTimestamps,
} from "./sla-targets";

export {
  attemptWebhookDelivery,
  computeWebhookBackoffMs,
  emitWebhookEvent,
  WEBHOOK_DELIVERY_LEASE_MS,
  WEBHOOK_FAILURE_DISABLE_THRESHOLD,
  WEBHOOK_HTTP_TIMEOUT_MS,
  WEBHOOK_MAX_ATTEMPTS,
  type AttemptWebhookDeliveryInput,
  type AttemptWebhookDeliveryResult,
  type EmitWebhookEventInput,
  type EmitWebhookEventResult,
  type WebhookDeliveryRow,
  type WebhookEndpointRow,
  type WebhookEnv,
} from "./webhook-emit";

export {
  applyAutomations,
  automationActionSchema,
  automationActionsListSchema,
  automationConditionSchema,
  automationConditionsListSchema,
  MAX_AUTOMATION_ACTIONS,
  MAX_AUTOMATION_CONDITIONS,
  MAX_AUTOMATION_RULES,
  MAX_SNOOZE_MINUTES,
  type AppliedAutomationActionRecord,
  type ApplyAutomationsInput,
  type ApplyAutomationsResult,
  type ApplyAutomationsTicket,
  type AutomationAction,
  type AutomationCondition,
} from "./automation-apply";

export {
  CSAT_UNSENT_SENTINEL,
  ensureCsatSurvey,
  isOrgSatisfactionEnabled,
  markCsatSurveySent,
  reserveCsatSurveyForSend,
  rollbackUnsentCsatSurvey,
  SATISFACTION_SETTING_KEY,
  type CsatRatingUrls,
  type CsatSurveyClaimResult,
  type EnsureCsatSurveyInput,
  type OrgSatisfactionSetting,
  type ReserveCsatSurveyResult,
} from "./csat-claim";
