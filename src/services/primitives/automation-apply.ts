// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import * as z from "zod";
import { filterUnexecutedRules, MAX_RULES, type BusinessHoursSchedule } from "../../core";
import { decryptField, isEncryptedEnvelope, type Keyring } from "../../crypto";
import { isUniqueConstraintError } from "../../db/d1-helpers";
import type { RequestWaitUntil } from "../../middleware/types";
import { sanitizeLogPayload } from "../../security";
import { generateId, ID_PREFIXES, isPrefixedId } from "../../shared/ids";
import {
  TICKET_PRIORITIES,
  TICKET_STATUSES,
  type TicketPriority,
  type TicketStatus,
} from "../../shared/types";
import { buildActivityLogStatement } from "./activity-log";
import {
  computeStatusTimestamps,
  computeTicketSlaTargets,
  loadOrgBusinessHours,
  resolveMatchingSlaPolicy,
  type SlaPolicyRecord,
} from "./sla-targets";
import { emitWebhookEvent, type WebhookEnv } from "./webhook-emit";

export const MAX_AUTOMATION_RULES = MAX_RULES; // 50
export const MAX_AUTOMATION_CONDITIONS = 5;
export const MAX_AUTOMATION_ACTIONS = 5;
export const MAX_SNOOZE_MINUTES = 525_600; // 365 days

const ticketPrioritySchema = z.enum(TICKET_PRIORITIES);
const ticketStatusSchema = z.enum(TICKET_STATUSES);

export const automationConditionSchema = z.discriminatedUnion("type", [
  z
    .object({
      type: z.literal("inbox_id"),
      value: z.string().min(1).max(128),
      operator: z.enum(["equals", "not_equals"]).optional(),
    })
    .strict(),
  z
    .object({
      type: z.literal("priority"),
      value: ticketPrioritySchema,
      operator: z.enum(["equals", "not_equals"]).optional(),
    })
    .strict(),
  z
    .object({
      type: z.literal("status"),
      value: ticketStatusSchema,
      operator: z.enum(["equals", "not_equals"]).optional(),
    })
    .strict(),
  z
    .object({
      type: z.literal("subject_contains"),
      value: z.string().min(1).max(200),
      operator: z.enum(["contains", "not_contains"]).optional(),
    })
    .strict(),
  z
    .object({
      type: z.literal("customer_tag"),
      value: z.string().min(1).max(128),
      operator: z.enum(["has", "not_has"]).optional(),
    })
    .strict(),
  z
    .object({
      type: z.literal("ticket_tag"),
      value: z.string().min(1).max(128),
      operator: z.enum(["has", "not_has"]).optional(),
    })
    .strict(),
]);

export type AutomationCondition = z.infer<typeof automationConditionSchema>;

export const automationActionSchema = z.discriminatedUnion("type", [
  z.object({ type: z.literal("set_priority"), value: ticketPrioritySchema }).strict(),
  z.object({ type: z.literal("set_status"), value: ticketStatusSchema }).strict(),
  z.object({ type: z.literal("assign_user"), value: z.string().min(1).max(128) }).strict(),
  z.object({ type: z.literal("assign_team"), value: z.string().min(1).max(128) }).strict(),
  z.object({ type: z.literal("add_tag"), value: z.string().min(1).max(128) }).strict(),
  z.object({ type: z.literal("remove_tag"), value: z.string().min(1).max(128) }).strict(),
  z
    .object({
      type: z.literal("snooze_minutes"),
      value: z.number().int().min(1).max(MAX_SNOOZE_MINUTES),
    })
    .strict(),
]);

export type AutomationAction = z.infer<typeof automationActionSchema>;

export const automationConditionsListSchema = z
  .array(automationConditionSchema)
  .max(MAX_AUTOMATION_CONDITIONS);
export const automationActionsListSchema = z
  .array(automationActionSchema)
  .min(1)
  .max(MAX_AUTOMATION_ACTIONS);

export interface ApplyAutomationsTicket {
  readonly id: string;
  readonly inboxId: string | null;
  readonly customerId: string;
  /** Plaintext or `enc:v1:...` FLE ciphertext (decrypted in-memory when encrypted). */
  readonly subject: string;
  readonly status: TicketStatus;
  readonly priority: TicketPriority;
  readonly assignedUserId: string | null;
  readonly assignedTeamId: string | null;
  readonly createdAt: number;
  readonly resolvedAt: number | null;
  readonly closedAt: number | null;
  readonly waitingSince: number | null;
  readonly snoozedUntil: number | null;
  readonly snoozeStartedAt: number | null;
  readonly snoozedTotalMs: number;
  readonly firstResponseAt: number | null;
  readonly slaBreachNotifiedAt: number | null;
  readonly version: number;
}

export interface ApplyAutomationsInput {
  readonly organizationId: string;
  readonly eventKey: string;
  readonly ticket: ApplyAutomationsTicket;
  readonly customerTagIds?: readonly string[];
  readonly ticketTagIds?: readonly string[];
  readonly nowMs?: number;
  readonly env?: WebhookEnv;
  readonly selfHosts?: ReadonlySet<string> | readonly string[];
  readonly waitUntil?: RequestWaitUntil;
  readonly requestId?: string | null;
  readonly onSearchRefreshNeeded?: (ticketId: string) => Promise<void> | void;
}

export interface AppliedAutomationActionRecord {
  readonly ruleId: string;
  readonly actionType: AutomationAction["type"];
  readonly value: string | number;
}

export interface ApplyAutomationsResult {
  readonly executedRuleIds: readonly string[];
  readonly skippedRuleIds: readonly string[];
  readonly appliedActions: readonly AppliedAutomationActionRecord[];
  readonly ticket: ApplyAutomationsTicket;
}

interface AutomationRuleDbRow {
  readonly id: string;
  readonly name: string;
  readonly position: number;
  readonly conditions: string;
  readonly actions: string;
}

interface MutableTicketState {
  id: string;
  inboxId: string | null;
  customerId: string;
  subject: string;
  status: TicketStatus;
  priority: TicketPriority;
  assignedUserId: string | null;
  assignedTeamId: string | null;
  createdAt: number;
  resolvedAt: number | null;
  closedAt: number | null;
  waitingSince: number | null;
  snoozedUntil: number | null;
  snoozeStartedAt: number | null;
  snoozedTotalMs: number;
  firstResponseAt: number | null;
  slaBreachNotifiedAt: number | null;
  version: number;
}

function isTagId(raw: string): boolean {
  return isPrefixedId(raw, ID_PREFIXES.tag);
}

function normalizeTagLookupValue(raw: string): string {
  return isTagId(raw) ? raw : raw.trim().toLowerCase();
}

function evaluateCondition(
  condition: AutomationCondition,
  ticket: MutableTicketState,
  subjectLower: string,
  customerTags: ReadonlySet<string>,
  ticketTags: ReadonlySet<string>,
): boolean {
  switch (condition.type) {
    case "inbox_id": {
      const eq = ticket.inboxId === condition.value;
      return condition.operator === "not_equals" ? !eq : eq;
    }
    case "priority": {
      const eq = ticket.priority === condition.value;
      return condition.operator === "not_equals" ? !eq : eq;
    }
    case "status": {
      const eq = ticket.status === condition.value;
      return condition.operator === "not_equals" ? !eq : eq;
    }
    case "subject_contains": {
      const contains = subjectLower.includes(condition.value.toLowerCase());
      return condition.operator === "not_contains" ? !contains : contains;
    }
    case "customer_tag": {
      const has = customerTags.has(normalizeTagLookupValue(condition.value));
      return condition.operator === "not_has" ? !has : has;
    }
    case "ticket_tag": {
      const has = ticketTags.has(normalizeTagLookupValue(condition.value));
      return condition.operator === "not_has" ? !has : has;
    }
  }
}

async function loadCustomerTagTokens(
  d1: D1Database,
  organizationId: string,
  customerId: string,
): Promise<Set<string>> {
  const res = await d1
    .prepare(
      `SELECT t.id, t.name
       FROM customer_tags ct
       INNER JOIN tags t ON t.id = ct.tag_id
       WHERE ct.organization_id = ? AND ct.customer_id = ?
       LIMIT 100`,
    )
    .bind(organizationId, customerId)
    .all<{ id: string; name: string }>();
  const tokens = new Set<string>();
  for (const row of res.results) {
    tokens.add(row.id);
    tokens.add(row.name.toLowerCase());
  }
  return tokens;
}

async function loadTicketTagTokens(
  d1: D1Database,
  organizationId: string,
  ticketId: string,
): Promise<Set<string>> {
  const res = await d1
    .prepare(
      `SELECT t.id, t.name
       FROM ticket_tags tt
       INNER JOIN tags t ON t.id = tt.tag_id
       WHERE tt.organization_id = ? AND tt.ticket_id = ?
       LIMIT 100`,
    )
    .bind(organizationId, ticketId)
    .all<{ id: string; name: string }>();
  const tokens = new Set<string>();
  for (const row of res.results) {
    tokens.add(row.id);
    tokens.add(row.name.toLowerCase());
  }
  return tokens;
}

async function resolveOrCreateTag(
  d1: D1Database,
  organizationId: string,
  rawTagValue: string,
  nowMs: number,
): Promise<{ readonly id: string; readonly name: string } | null> {
  if (isTagId(rawTagValue)) {
    const existing = await d1
      .prepare("SELECT id, name FROM tags WHERE organization_id = ? AND id = ? LIMIT 1")
      .bind(organizationId, rawTagValue)
      .first<{ id: string; name: string }>();
    return existing ?? null;
  }

  const normalizedName = rawTagValue.trim().toLowerCase();
  if (normalizedName.length === 0) {
    return null;
  }

  const newTagId = generateId(ID_PREFIXES.tag);
  await d1
    .prepare(
      `INSERT INTO tags (id, organization_id, name, color, created_at)
       VALUES (?, ?, ?, '#696569', ?)
       ON CONFLICT(organization_id, name) DO NOTHING`,
    )
    .bind(newTagId, organizationId, normalizedName, nowMs)
    .run();

  const row = await d1
    .prepare("SELECT id, name FROM tags WHERE organization_id = ? AND name = ? LIMIT 1")
    .bind(organizationId, normalizedName)
    .first<{ id: string; name: string }>();
  return row ?? null;
}

async function findExistingTag(
  d1: D1Database,
  organizationId: string,
  rawTagValue: string,
): Promise<{ readonly id: string; readonly name: string } | null> {
  if (isTagId(rawTagValue)) {
    const row = await d1
      .prepare("SELECT id, name FROM tags WHERE organization_id = ? AND id = ? LIMIT 1")
      .bind(organizationId, rawTagValue)
      .first<{ id: string; name: string }>();
    return row ?? null;
  }
  const normalizedName = rawTagValue.trim().toLowerCase();
  const row = await d1
    .prepare("SELECT id, name FROM tags WHERE organization_id = ? AND name = ? LIMIT 1")
    .bind(organizationId, normalizedName)
    .first<{ id: string; name: string }>();
  return row ?? null;
}

/**
 * Evaluates and executes up to 50 enabled workspace automation rules in `position` order:
 * - Filters already-executed rules via Bend 2 `filterUnexecutedRules` AND claims each matched
 *   rule atomically via `automation_runs` `UNIQUE(organization_id, event_key, rule_id)`.
 * - Decrypts FLE `ticket.subject` in-memory before matching `subject_contains`.
 * - Batches D1 writes cleanly via `d1.batch(...)` to stay well inside Free-tier 50-query budgets.
 * - Preserves full side-effect parity: SLA recalculation on `set_priority`, canonical
 *   `computeStatusTimestamps` on `set_status`, active-member re-check + assignment/notification on
 *   `assign_user`, search refresh callback on tag mutations, and PII-safe `activity_logs`.
 */
export async function applyAutomations(
  d1: D1Database,
  keyring: Keyring,
  input: ApplyAutomationsInput,
): Promise<ApplyAutomationsResult> {
  const nowMs = input.nowMs ?? Date.now();

  const [rulesRes, runsRes] = await d1.batch([
    d1
      .prepare(
        `SELECT id, name, position, conditions, actions
         FROM automation_rules
         WHERE organization_id = ? AND enabled = 1
         ORDER BY position ASC, id ASC
         LIMIT ?`,
      )
      .bind(input.organizationId, MAX_AUTOMATION_RULES),
    d1
      .prepare(
        `SELECT rule_id, event_key
         FROM automation_runs
         WHERE organization_id = ? AND event_key = ?
         LIMIT 200`,
      )
      .bind(input.organizationId, input.eventKey),
  ]);

  const enabledRules = (rulesRes?.results ?? []) as unknown as AutomationRuleDbRow[];
  if (enabledRules.length === 0) {
    return {
      executedRuleIds: [],
      skippedRuleIds: [],
      appliedActions: [],
      ticket: input.ticket,
    };
  }

  const existingRuns = (
    (runsRes?.results ?? []) as unknown as Array<{
      rule_id: string;
      event_key: string;
    }>
  ).map((r) => ({
    eventKey: r.event_key,
    ruleId: r.rule_id,
  }));

  const allRuleIds = enabledRules.map((r) => r.id);
  const unexecutedRuleIds = new Set(
    filterUnexecutedRules(allRuleIds, existingRuns, input.eventKey),
  );
  const skippedRuleIds = allRuleIds.filter((id) => !unexecutedRuleIds.has(id));

  if (unexecutedRuleIds.size === 0) {
    return {
      executedRuleIds: [],
      skippedRuleIds,
      appliedActions: [],
      ticket: input.ticket,
    };
  }

  const plaintextSubject = isEncryptedEnvelope(input.ticket.subject)
    ? await decryptField(
        keyring,
        {
          organizationId: input.organizationId,
          tableName: "tickets",
          rowId: input.ticket.id,
          columnName: "subject",
        },
        input.ticket.subject,
      )
    : input.ticket.subject;
  const subjectLower = plaintextSubject.toLowerCase();

  const ticketState: MutableTicketState = {
    ...input.ticket,
    subject: plaintextSubject,
  };

  // Parse all remaining candidate rules upfront to know whether we need to query tag sets.
  const parsedCandidates: Array<{
    readonly rule: AutomationRuleDbRow;
    readonly conditions: readonly AutomationCondition[];
    readonly actions: readonly AutomationAction[];
  }> = [];

  let needsCustomerTags = false;
  let needsTicketTags = false;

  for (const rule of enabledRules) {
    if (!unexecutedRuleIds.has(rule.id)) {
      continue;
    }
    try {
      const condParsed = automationConditionsListSchema.safeParse(JSON.parse(rule.conditions));
      const actParsed = automationActionsListSchema.safeParse(JSON.parse(rule.actions));
      if (!condParsed.success || !actParsed.success) {
        continue;
      }
      for (const c of condParsed.data) {
        if (c.type === "customer_tag") needsCustomerTags = true;
        if (c.type === "ticket_tag") needsTicketTags = true;
      }
      parsedCandidates.push({
        rule,
        conditions: condParsed.data,
        actions: actParsed.data,
      });
    } catch (err: unknown) {
      console.error(
        sanitizeLogPayload({
          event: "automation_rule_parse_failed",
          organizationId: input.organizationId,
          ruleId: rule.id,
          error: err,
        }),
      );
    }
  }

  const customerTags =
    input.customerTagIds !== undefined
      ? new Set(input.customerTagIds.map(normalizeTagLookupValue))
      : needsCustomerTags
        ? await loadCustomerTagTokens(d1, input.organizationId, ticketState.customerId)
        : new Set<string>();

  const ticketTags =
    input.ticketTagIds !== undefined
      ? new Set(input.ticketTagIds.map(normalizeTagLookupValue))
      : needsTicketTags
        ? await loadTicketTagTokens(d1, input.organizationId, ticketState.id)
        : new Set<string>();

  // Memoize org business hours & priority SLA policy lookups across actions in this invocation.
  let businessHoursLoaded = false;
  let cachedBusinessHours: BusinessHoursSchedule | null = null;
  const cachedSlaPolicyByPriority = new Map<TicketPriority, SlaPolicyRecord | null>();

  const getSlaContext = async (
    priority: TicketPriority,
  ): Promise<{
    readonly businessHours: BusinessHoursSchedule | null;
    readonly policy: SlaPolicyRecord | null;
  }> => {
    if (!businessHoursLoaded) {
      cachedBusinessHours = await loadOrgBusinessHours(d1, input.organizationId);
      businessHoursLoaded = true;
    }
    let policy = cachedSlaPolicyByPriority.get(priority);
    if (policy === undefined) {
      policy = await resolveMatchingSlaPolicy(d1, input.organizationId, priority);
      cachedSlaPolicyByPriority.set(priority, policy);
    }
    return { businessHours: cachedBusinessHours, policy };
  };

  const executedRuleIds: string[] = [];
  const appliedActions: AppliedAutomationActionRecord[] = [];
  let searchRefreshNeeded = false;

  for (const candidate of parsedCandidates) {
    const matched = candidate.conditions.every((cond) =>
      evaluateCondition(cond, ticketState, subjectLower, customerTags, ticketTags),
    );
    if (!matched) {
      continue;
    }

    const prevTicketSnapshot: MutableTicketState = { ...ticketState };
    const prevTicketTagsSnapshot = new Set(ticketTags);
    const prevSearchRefreshNeeded: boolean = searchRefreshNeeded;

    const ruleAppliedLog: Array<{ type: AutomationAction["type"]; value: string | number }> = [];
    const ruleAppliedRecords: AppliedAutomationActionRecord[] = [];
    const ruleBatchStatements: D1PreparedStatement[] = [];
    const pendingWebhooks: Array<{
      readonly event: string;
      readonly payload: Record<string, unknown>;
    }> = [];

    for (const action of candidate.actions) {
      try {
        switch (action.type) {
          case "set_priority": {
            const previousPriority = ticketState.priority;
            const { businessHours, policy } = await getSlaContext(action.value);
            ticketState.priority = action.value;
            ticketState.version += 1;
            const targets = computeTicketSlaTargets(policy, businessHours, ticketState, nowMs);
            ticketState.slaBreachNotifiedAt = null;

            ruleBatchStatements.push(
              d1
                .prepare(
                  `UPDATE tickets
                   SET priority = ?,
                       sla_policy_id = ?,
                       first_response_due_at = ?,
                       resolution_due_at = ?,
                       next_sla_due_at = ?,
                       next_sla_kind = ?,
                       sla_state = ?,
                       sla_breach_notified_at = NULL,
                       version = version + 1,
                       updated_at = ?
                   WHERE organization_id = ? AND id = ?`,
                )
                .bind(
                  action.value,
                  targets.slaPolicyId,
                  targets.firstResponseDueAt,
                  targets.resolutionDueAt,
                  targets.nextSlaDueAt,
                  targets.nextSlaKind,
                  targets.slaState,
                  nowMs,
                  input.organizationId,
                  ticketState.id,
                ),
              buildActivityLogStatement(d1, {
                organizationId: input.organizationId,
                ticketId: ticketState.id,
                actorType: "automation",
                actorLabel: candidate.rule.name,
                eventType: "automation.priority_changed",
                entityType: "ticket",
                entityId: ticketState.id,
                metadata: {
                  ruleId: candidate.rule.id,
                  fromPriority: previousPriority,
                  toPriority: action.value,
                },
                requestId: input.requestId,
                createdAt: nowMs,
              }).statement,
            );
            break;
          }

          case "set_status": {
            const previousStatus = ticketState.status;
            const timestamps = computeStatusTimestamps(ticketState, action.value, nowMs);
            const { businessHours, policy } = await getSlaContext(ticketState.priority);
            ticketState.status = action.value;
            ticketState.resolvedAt = timestamps.resolvedAt;
            ticketState.closedAt = timestamps.closedAt;
            ticketState.waitingSince = timestamps.waitingSince;
            ticketState.version += 1;
            const targets = computeTicketSlaTargets(policy, businessHours, ticketState, nowMs);
            ticketState.slaBreachNotifiedAt = null;

            ruleBatchStatements.push(
              d1
                .prepare(
                  `UPDATE tickets
                   SET status = ?,
                       resolved_at = ?,
                       closed_at = ?,
                       waiting_since = ?,
                       sla_policy_id = ?,
                       first_response_due_at = ?,
                       resolution_due_at = ?,
                       next_sla_due_at = ?,
                       next_sla_kind = ?,
                       sla_state = ?,
                       sla_breach_notified_at = NULL,
                       version = version + 1,
                       updated_at = ?
                   WHERE organization_id = ? AND id = ?`,
                )
                .bind(
                  action.value,
                  timestamps.resolvedAt,
                  timestamps.closedAt,
                  timestamps.waitingSince,
                  targets.slaPolicyId,
                  targets.firstResponseDueAt,
                  targets.resolutionDueAt,
                  targets.nextSlaDueAt,
                  targets.nextSlaKind,
                  targets.slaState,
                  nowMs,
                  input.organizationId,
                  ticketState.id,
                ),
              buildActivityLogStatement(d1, {
                organizationId: input.organizationId,
                ticketId: ticketState.id,
                actorType: "automation",
                actorLabel: candidate.rule.name,
                eventType: "automation.status_changed",
                entityType: "ticket",
                entityId: ticketState.id,
                metadata: {
                  ruleId: candidate.rule.id,
                  fromStatus: previousStatus,
                  toStatus: action.value,
                },
                requestId: input.requestId,
                createdAt: nowMs,
              }).statement,
            );

            if (previousStatus !== action.value) {
              pendingWebhooks.push({
                event: "ticket.status_changed",
                payload: {
                  ticketId: ticketState.id,
                  previousStatus,
                  status: action.value,
                },
              });
            }
            break;
          }

          case "assign_user": {
            const activeMember = await d1
              .prepare(
                `SELECT m.user_id
                 FROM organization_memberships m
                 INNER JOIN users u ON u.id = m.user_id
                 WHERE m.organization_id = ?
                   AND m.user_id = ?
                   AND m.disabled_at IS NULL
                   AND u.disabled_at IS NULL
                 LIMIT 1`,
              )
              .bind(input.organizationId, action.value)
              .first<{ user_id: string }>();

            if (!activeMember) {
              throw new Error("Target assignee is not an active workspace member.");
            }

            const assignmentId = generateId(ID_PREFIXES.ticketAssignment);
            const notificationId = generateId(ID_PREFIXES.notification);
            ticketState.assignedUserId = action.value;
            ticketState.version += 1;

            ruleBatchStatements.push(
              d1
                .prepare(
                  `UPDATE tickets
                   SET assigned_user_id = ?, version = version + 1, updated_at = ?
                   WHERE organization_id = ? AND id = ?`,
                )
                .bind(action.value, nowMs, input.organizationId, ticketState.id),
              d1
                .prepare(
                  `INSERT INTO ticket_assignments (
                     id, organization_id, ticket_id, assigned_to_user_id, assigned_by_user_id, created_at
                   ) VALUES (?, ?, ?, ?, NULL, ?)`,
                )
                .bind(assignmentId, input.organizationId, ticketState.id, action.value, nowMs),
              d1
                .prepare(
                  `INSERT INTO notifications (
                     id, organization_id, user_id, ticket_id, type, title, read_at, created_at
                   ) VALUES (?, ?, ?, ?, 'ticket_assigned', 'Ticket assigned by automation', NULL, ?)`,
                )
                .bind(notificationId, input.organizationId, action.value, ticketState.id, nowMs),
              buildActivityLogStatement(d1, {
                organizationId: input.organizationId,
                ticketId: ticketState.id,
                actorType: "automation",
                actorLabel: candidate.rule.name,
                eventType: "automation.assigned",
                entityType: "ticket",
                entityId: ticketState.id,
                metadata: {
                  ruleId: candidate.rule.id,
                  assignedUserId: action.value,
                },
                requestId: input.requestId,
                createdAt: nowMs,
              }).statement,
            );

            pendingWebhooks.push({
              event: "ticket.assigned",
              payload: {
                ticketId: ticketState.id,
                assignedUserId: action.value,
              },
            });
            break;
          }

          case "assign_team": {
            const team = await d1
              .prepare("SELECT id FROM teams WHERE organization_id = ? AND id = ? LIMIT 1")
              .bind(input.organizationId, action.value)
              .first<{ id: string }>();

            if (!team) {
              throw new Error("Target team does not exist in this organization.");
            }

            ticketState.assignedTeamId = action.value;
            ticketState.version += 1;

            ruleBatchStatements.push(
              d1
                .prepare(
                  `UPDATE tickets
                   SET assigned_team_id = ?, version = version + 1, updated_at = ?
                   WHERE organization_id = ? AND id = ?`,
                )
                .bind(action.value, nowMs, input.organizationId, ticketState.id),
              buildActivityLogStatement(d1, {
                organizationId: input.organizationId,
                ticketId: ticketState.id,
                actorType: "automation",
                actorLabel: candidate.rule.name,
                eventType: "automation.team_assigned",
                entityType: "ticket",
                entityId: ticketState.id,
                metadata: {
                  ruleId: candidate.rule.id,
                  assignedTeamId: action.value,
                },
                requestId: input.requestId,
                createdAt: nowMs,
              }).statement,
            );
            break;
          }

          case "add_tag": {
            const tag = await resolveOrCreateTag(d1, input.organizationId, action.value, nowMs);
            if (!tag) {
              throw new Error("Target tag could not be resolved.");
            }
            ticketTags.add(tag.id);
            ticketTags.add(tag.name.toLowerCase());
            searchRefreshNeeded = true;

            ruleBatchStatements.push(
              d1
                .prepare(
                  `INSERT INTO ticket_tags (organization_id, ticket_id, tag_id)
                   VALUES (?, ?, ?)
                   ON CONFLICT(ticket_id, tag_id) DO NOTHING`,
                )
                .bind(input.organizationId, ticketState.id, tag.id),
              buildActivityLogStatement(d1, {
                organizationId: input.organizationId,
                ticketId: ticketState.id,
                actorType: "automation",
                actorLabel: candidate.rule.name,
                eventType: "automation.tag_added",
                entityType: "ticket",
                entityId: ticketState.id,
                metadata: {
                  ruleId: candidate.rule.id,
                  tagId: tag.id,
                },
                requestId: input.requestId,
                createdAt: nowMs,
              }).statement,
            );
            break;
          }

          case "remove_tag": {
            const tag = await findExistingTag(d1, input.organizationId, action.value);
            if (tag) {
              ticketTags.delete(tag.id);
              ticketTags.delete(tag.name.toLowerCase());
              searchRefreshNeeded = true;

              ruleBatchStatements.push(
                d1
                  .prepare(
                    `DELETE FROM ticket_tags
                     WHERE organization_id = ? AND ticket_id = ? AND tag_id = ?`,
                  )
                  .bind(input.organizationId, ticketState.id, tag.id),
                buildActivityLogStatement(d1, {
                  organizationId: input.organizationId,
                  ticketId: ticketState.id,
                  actorType: "automation",
                  actorLabel: candidate.rule.name,
                  eventType: "automation.tag_removed",
                  entityType: "ticket",
                  entityId: ticketState.id,
                  metadata: {
                    ruleId: candidate.rule.id,
                    tagId: tag.id,
                  },
                  requestId: input.requestId,
                  createdAt: nowMs,
                }).statement,
              );
            }
            break;
          }

          case "snooze_minutes": {
            const wakeAt = nowMs + action.value * 60_000;
            const bankedMs =
              ticketState.snoozedUntil !== null &&
              ticketState.snoozeStartedAt !== null &&
              nowMs > ticketState.snoozeStartedAt
                ? nowMs - ticketState.snoozeStartedAt
                : 0;
            const nextSnoozedTotalMs = ticketState.snoozedTotalMs + bankedMs;

            ticketState.snoozedUntil = wakeAt;
            ticketState.snoozeStartedAt = nowMs;
            ticketState.snoozedTotalMs = nextSnoozedTotalMs;
            ticketState.version += 1;

            ruleBatchStatements.push(
              d1
                .prepare(
                  `UPDATE tickets
                   SET snoozed_until = ?,
                       snooze_started_at = ?,
                       snoozed_total_ms = ?,
                       first_response_due_at = CASE
                         WHEN first_response_due_at IS NOT NULL THEN first_response_due_at + ?
                         ELSE NULL
                       END,
                       resolution_due_at = CASE
                         WHEN resolution_due_at IS NOT NULL THEN resolution_due_at + ?
                         ELSE NULL
                       END,
                       next_sla_due_at = CASE
                         WHEN next_sla_due_at IS NOT NULL THEN next_sla_due_at + ?
                         ELSE NULL
                       END,
                       sla_state = CASE
                         WHEN sla_state != 'none' THEN 'ok'
                         ELSE 'none'
                       END,
                       version = version + 1,
                       updated_at = ?
                   WHERE organization_id = ? AND id = ?`,
                )
                .bind(
                  wakeAt,
                  nowMs,
                  nextSnoozedTotalMs,
                  bankedMs,
                  bankedMs,
                  bankedMs,
                  nowMs,
                  input.organizationId,
                  ticketState.id,
                ),
              buildActivityLogStatement(d1, {
                organizationId: input.organizationId,
                ticketId: ticketState.id,
                actorType: "automation",
                actorLabel: candidate.rule.name,
                eventType: "automation.snoozed",
                entityType: "ticket",
                entityId: ticketState.id,
                metadata: {
                  ruleId: candidate.rule.id,
                  snoozeMinutes: action.value,
                  snoozedUntil: wakeAt,
                },
                requestId: input.requestId,
                createdAt: nowMs,
              }).statement,
            );
            break;
          }
        }

        ruleAppliedLog.push({ type: action.type, value: action.value });
        ruleAppliedRecords.push({
          ruleId: candidate.rule.id,
          actionType: action.type,
          value: action.value,
        });
      } catch (err: unknown) {
        // Spec 01 §3.5: log structured action error without aborting remaining rules/actions.
        console.error(
          sanitizeLogPayload({
            event: "automation_action_failed",
            organizationId: input.organizationId,
            ruleId: candidate.rule.id,
            ticketId: ticketState.id,
            actionType: action.type,
            error: err,
          }),
        );
      }
    }

    // Fold the `automation_runs` UNIQUE claim into the per-rule atomic `d1.batch(...)`:
    // - Concurrent duplicate execution trips `UNIQUE(organization_id, event_key, rule_id)` and rolls back all mutations.
    // - Transient D1 batch failure rolls back `automation_runs` atomically so retry never permanently skips the rule.
    const runId = generateId(ID_PREFIXES.automationRun);
    const insertRunStmt = d1
      .prepare(
        `INSERT INTO automation_runs (
           id, organization_id, rule_id, ticket_id, event_key, applied, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        runId,
        input.organizationId,
        candidate.rule.id,
        ticketState.id,
        input.eventKey,
        JSON.stringify(ruleAppliedLog),
        nowMs,
      );

    try {
      await d1.batch([insertRunStmt, ...ruleBatchStatements]);
    } catch (err: unknown) {
      Object.assign(ticketState, prevTicketSnapshot);
      ticketTags.clear();
      for (const tagToken of prevTicketTagsSnapshot) {
        ticketTags.add(tagToken);
      }
      searchRefreshNeeded = prevSearchRefreshNeeded;

      if (isUniqueConstraintError(err, "automation_runs") || isUniqueConstraintError(err)) {
        skippedRuleIds.push(candidate.rule.id);
        continue;
      }
      throw err;
    }

    executedRuleIds.push(candidate.rule.id);
    appliedActions.push(...ruleAppliedRecords);

    if (input.env && input.selfHosts) {
      for (const hook of pendingWebhooks) {
        await emitWebhookEvent(d1, keyring, input.env, {
          organizationId: input.organizationId,
          event: hook.event,
          payload: hook.payload,
          selfHosts: input.selfHosts,
          waitUntil: input.waitUntil,
          nowMs,
        });
      }
    }
  }

  if (searchRefreshNeeded && input.onSearchRefreshNeeded) {
    await input.onSearchRefreshNeeded(ticketState.id);
  }

  return {
    executedRuleIds,
    skippedRuleIds,
    appliedActions,
    ticket: ticketState,
  };
}
