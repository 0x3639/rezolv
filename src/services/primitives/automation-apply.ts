// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import * as z from "zod";
import { filterUnexecutedRules, MAX_RULES } from "../../core";
import { decryptRow, isEncryptedEnvelope, type Keyring } from "../../crypto";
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
import { buildActivityLogValues } from "./activity-log";
import { insertRows, query, queryAll, TicketRows, type Query } from "./batch";
import {
  activeMembersQuery,
  DEFAULT_TAG_COLOR,
  ensureTag,
  tagsQuery,
  teamsQuery,
  type TagRef,
} from "./references";
import {
  buildTicketSetClause,
  computeContextSlaTargets,
  parseSlaContext,
  planSnooze,
  planStatusChange,
  slaContextQueries,
  type SlaContext,
  type SlaDeadlines,
} from "./sla-targets";
import {
  deriveTicketEvents,
  prepareWebhookDeliveries,
  sendWebhookDeliveries,
  webhookEndpointsQuery,
  type WebhookEndpointRow,
  type WebhookEnv,
} from "./webhook-emit";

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

export interface ApplyAutomationsTicket extends SlaDeadlines {
  readonly id: string;
  readonly number?: number;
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

export interface AutomationRuleRow {
  readonly id: string;
  readonly name: string;
  readonly conditions: string;
  readonly actions: string;
}

/** What a caller already read, so that an organization without rules costs no round trip. */
export interface PreloadedAutomationContext {
  readonly rules: readonly AutomationRuleRow[];
  readonly sla: SlaContext;
  readonly endpoints: readonly WebhookEndpointRow[];
}

export interface ApplyAutomationsInput<T extends ApplyAutomationsTicket = ApplyAutomationsTicket> {
  readonly organizationId: string;
  readonly eventKey: string;
  readonly ticket: T;
  readonly nowMs?: number;
  readonly env?: WebhookEnv;
  readonly selfHosts?: ReadonlySet<string> | readonly string[];
  readonly waitUntil?: RequestWaitUntil;
  readonly requestId?: string | null;
  readonly preloaded?: PreloadedAutomationContext;
  readonly onSearchRefreshNeeded?: (ticketId: string) => Promise<void> | void;
}

export interface AppliedAutomationActionRecord {
  readonly ruleId: string;
  readonly actionType: AutomationAction["type"];
  readonly value: string | number;
}

export interface ApplyAutomationsResult<T extends ApplyAutomationsTicket = ApplyAutomationsTicket> {
  readonly executedRuleIds: readonly string[];
  readonly skippedRuleIds: readonly string[];
  readonly appliedActions: readonly AppliedAutomationActionRecord[];
  /** The ticket as the executed rules left it, including refreshed SLA targets. */
  readonly ticket: T;
}

/** Enabled rules in execution order; rules sharing a position run in the order they were created. */
export function automationRulesQuery(
  d1: D1Database,
  organizationId: string,
): Query<AutomationRuleRow> {
  return query(
    d1,
    `SELECT id, name, conditions, actions
     FROM automation_rules
     WHERE organization_id = ? AND enabled = 1
     ORDER BY position ASC, created_at ASC, id ASC
     LIMIT ?`,
    organizationId,
    MAX_AUTOMATION_RULES,
  );
}

interface AutomationRule {
  readonly id: string;
  readonly name: string;
  readonly conditions: readonly AutomationCondition[];
  readonly actions: readonly AutomationAction[];
}

function parseRule(organizationId: string, row: AutomationRuleRow): AutomationRule[] {
  try {
    const conditions = automationConditionsListSchema.safeParse(JSON.parse(row.conditions));
    const actions = automationActionsListSchema.safeParse(JSON.parse(row.actions));
    return conditions.success && actions.success
      ? [{ id: row.id, name: row.name, conditions: conditions.data, actions: actions.data }]
      : [];
  } catch (err: unknown) {
    console.error(
      sanitizeLogPayload({
        event: "automation_rule_parse_failed",
        organizationId,
        ruleId: row.id,
        error: err,
      }),
    );
    return [];
  }
}

function isTagId(raw: string): boolean {
  return isPrefixedId(raw, ID_PREFIXES.tag);
}

function normalizeTagLookupValue(raw: string): string {
  return isTagId(raw) ? raw : raw.trim().toLowerCase();
}

/** Both ways a rule can name a tag. */
function tagTokens(tags: readonly TagRef[]): Set<string> {
  return new Set(tags.flatMap((tag) => [tag.id, tag.name.toLowerCase()]));
}

interface MatchState {
  readonly ticket: ApplyAutomationsTicket;
  readonly subjectLower: string;
  readonly customerTags: ReadonlySet<string>;
  readonly ticketTags: ReadonlySet<string>;
}

function matchesCondition(condition: AutomationCondition, state: MatchState): boolean {
  const isMatch = (() => {
    switch (condition.type) {
      case "inbox_id":
        return state.ticket.inboxId === condition.value;
      case "priority":
        return state.ticket.priority === condition.value;
      case "status":
        return state.ticket.status === condition.value;
      case "subject_contains":
        return state.subjectLower.includes(condition.value.toLowerCase());
      case "customer_tag":
        return state.customerTags.has(normalizeTagLookupValue(condition.value));
      case "ticket_tag":
        return state.ticketTags.has(normalizeTagLookupValue(condition.value));
    }
  })();
  return condition.operator?.startsWith("not_") ? !isMatch : isMatch;
}

/** Whether a rule could match without knowing any tags yet. */
function mayMatch(rule: AutomationRule, state: MatchState): boolean {
  return rule.conditions.every(
    (c) => c.type === "customer_tag" || c.type === "ticket_tag" || matchesCondition(c, state),
  );
}

/** Loads, in one round trip, everything the given rules can refer to plus their previous runs. */
async function loadAutomationRefs(
  d1: D1Database,
  input: ApplyAutomationsInput,
  rules: readonly AutomationRule[],
) {
  const { organizationId, ticket, preloaded } = input;
  const actions = rules.flatMap((rule) => rule.actions);
  const actionValues = (...types: readonly AutomationAction["type"][]) =>
    actions.filter((a) => types.includes(a.type)).map((a) => String(a.value));
  const hasCondition = (type: AutomationCondition["type"]) =>
    rules.some((rule) => rule.conditions.some((c) => c.type === type));
  const attachedTagsQuery = (owner: "customer" | "ticket", ownerId: string) =>
    hasCondition(`${owner}_tag`)
      ? query<TagRef>(
          d1,
          `SELECT t.id, t.name, t.color
           FROM ${owner}_tags link
           INNER JOIN tags t ON t.id = link.tag_id
           WHERE link.organization_id = ? AND link.${owner}_id = ?
           LIMIT 100`,
          organizationId,
          ownerId,
        )
      : null;

  const slaQueries = slaContextQueries(d1, organizationId);

  const rows = await queryAll(d1, {
    runs: query<{ rule_id: string }>(
      d1,
      "SELECT rule_id FROM automation_runs WHERE organization_id = ? AND event_key = ? LIMIT 200",
      organizationId,
      input.eventKey,
    ),
    customerTags: attachedTagsQuery("customer", ticket.customerId),
    ticketTags: attachedTagsQuery("ticket", ticket.id),
    members: activeMembersQuery(d1, organizationId, actionValues("assign_user")),
    teams: teamsQuery(d1, organizationId, actionValues("assign_team")),
    tags: tagsQuery(
      d1,
      organizationId,
      actionValues("add_tag", "remove_tag").map(normalizeTagLookupValue),
    ),
    hours: preloaded ? null : slaQueries.hours,
    policies: preloaded ? null : slaQueries.policies,
    endpoints: preloaded ? null : webhookEndpointsQuery(d1, organizationId),
  });
  return {
    executedRuleIds: rows.runs.map((run) => run.rule_id),
    customerTags: tagTokens(rows.customerTags),
    ticketTags: tagTokens(rows.ticketTags),
    memberIds: new Set(rows.members.map((member) => member.id)),
    teamIds: new Set(rows.teams.map((team) => team.id)),
    tags: new Map(rows.tags.flatMap((tag) => [[tag.id, tag] as const, [tag.name, tag] as const])),
    sla: preloaded?.sla ?? parseSlaContext(organizationId, rows.hours[0]?.value, rows.policies),
    endpoints: preloaded?.endpoints ?? rows.endpoints,
  };
}

type AutomationRefs = Awaited<ReturnType<typeof loadAutomationRefs>>;

/** The tag an `add_tag` action names, created on first use when it is named rather than referenced. */
async function resolveOrCreateTag(
  d1: D1Database,
  organizationId: string,
  refs: AutomationRefs,
  rawValue: string,
  nowMs: number,
): Promise<TagRef> {
  const key = normalizeTagLookupValue(rawValue);
  const known = refs.tags.get(key);
  if (known) {
    return known;
  }
  if (key.length === 0 || isTagId(key)) {
    throw new Error("Target tag could not be resolved.");
  }
  const tag = await ensureTag(d1, organizationId, key, DEFAULT_TAG_COLOR, nowMs);
  refs.tags.set(key, tag);
  return tag;
}

interface ActionPlan {
  /** Ticket columns the action sets. */
  readonly changes?: Partial<ApplyAutomationsTicket>;
  readonly addTag?: TagRef;
  readonly removeTag?: TagRef;
  readonly activity?: { readonly type: string; readonly metadata: Record<string, unknown> };
}

async function planAction(
  d1: D1Database,
  organizationId: string,
  action: AutomationAction,
  ticket: ApplyAutomationsTicket,
  refs: AutomationRefs,
  nowMs: number,
): Promise<ActionPlan> {
  switch (action.type) {
    case "set_priority":
      return {
        changes: { priority: action.value },
        activity: {
          type: "automation.priority_changed",
          metadata: { fromPriority: ticket.priority, toPriority: action.value },
        },
      };
    case "set_status":
      return {
        changes: planStatusChange(ticket, action.value, nowMs),
        activity: {
          type: "automation.status_changed",
          metadata: { fromStatus: ticket.status, toStatus: action.value },
        },
      };
    case "assign_user":
      if (!refs.memberIds.has(action.value)) {
        throw new Error("Target assignee is not an active workspace member.");
      }
      return {
        changes: { assignedUserId: action.value },
        activity: { type: "automation.assigned", metadata: { assignedUserId: action.value } },
      };
    case "assign_team":
      if (!refs.teamIds.has(action.value)) {
        throw new Error("Target team does not exist in this organization.");
      }
      return {
        changes: { assignedTeamId: action.value },
        activity: { type: "automation.team_assigned", metadata: { assignedTeamId: action.value } },
      };
    case "add_tag": {
      const tag = await resolveOrCreateTag(d1, organizationId, refs, action.value, nowMs);
      return {
        addTag: tag,
        activity: { type: "automation.tag_added", metadata: { tagId: tag.id } },
      };
    }
    case "remove_tag": {
      const tag = refs.tags.get(normalizeTagLookupValue(action.value));
      return tag
        ? {
            removeTag: tag,
            activity: { type: "automation.tag_removed", metadata: { tagId: tag.id } },
          }
        : {};
    }
    case "snooze_minutes": {
      if (ticket.status === "resolved" || ticket.status === "closed") {
        throw new Error("Cannot snooze a resolved or closed ticket.");
      }
      const snoozedUntil = nowMs + action.value * 60_000;
      return {
        changes: planSnooze(ticket, snoozedUntil, nowMs),
        activity: {
          type: "automation.snoozed",
          metadata: { snoozeMinutes: action.value, snoozedUntil },
        },
      };
    }
  }
}

/**
 * Evaluates and executes up to 50 enabled workspace automation rules in `position` order:
 * - Filters already-executed rules via Bend 2 `filterUnexecutedRules` AND claims each matched
 *   rule atomically via `automation_runs` `UNIQUE(organization_id, event_key, rule_id)`.
 * - Decrypts FLE `ticket.subject` in-memory before matching `subject_contains`.
 * - Reads everything the rules refer to in one batch and writes each executed rule in one batch, to
 *   stay well inside Free-tier 50-query budgets.
 * - Preserves full side-effect parity: SLA recalculation on `set_priority`, canonical
 *   `planStatusChange` on `set_status`, active-member re-check + assignment/notification on
 *   `assign_user`, search refresh callback on tag mutations, and PII-safe `activity_logs`.
 */
export async function applyAutomations<T extends ApplyAutomationsTicket>(
  d1: D1Database,
  keyring: Keyring,
  input: ApplyAutomationsInput<T>,
): Promise<ApplyAutomationsResult<T>> {
  const { organizationId, eventKey, env, selfHosts, waitUntil, nowMs = Date.now() } = input;
  const ruleRows =
    input.preloaded?.rules ??
    (await automationRulesQuery(d1, organizationId).all<AutomationRuleRow>()).results;
  const rules = ruleRows.flatMap((row) => parseRule(organizationId, row));

  const needsSubject = rules.some((r) => r.conditions.some((c) => c.type === "subject_contains"));
  const { subject } =
    needsSubject && isEncryptedEnvelope(input.ticket.subject)
      ? await decryptRow(keyring, "tickets", input.ticket, ["subject"], { organizationId })
      : input.ticket;
  const subjectLower = subject.toLowerCase();

  let ticket = input.ticket;
  const initialState = {
    ticket,
    subjectLower,
    customerTags: new Set<string>(),
    ticketTags: new Set<string>(),
  };
  // Only an executed rule changes what later rules see, so if none can match now, none will.
  if (!rules.some((rule) => mayMatch(rule, initialState))) {
    return { executedRuleIds: [], skippedRuleIds: [], appliedActions: [], ticket };
  }

  const refs = await loadAutomationRefs(d1, input, rules);
  const unexecuted = new Set(
    filterUnexecutedRules(
      rules.map((rule) => rule.id),
      refs.executedRuleIds.map((ruleId) => ({ eventKey, ruleId })),
      eventKey,
    ),
  );
  const executedRuleIds: string[] = [];
  const skippedRuleIds = rules.map((rule) => rule.id).filter((id) => !unexecuted.has(id));
  const appliedActions: AppliedAutomationActionRecord[] = [];
  let ticketTags: ReadonlySet<string> = refs.ticketTags;
  let tagsChanged = false;

  for (const rule of rules) {
    const state = { ticket, subjectLower, customerTags: refs.customerTags, ticketTags };
    if (!unexecuted.has(rule.id) || !rule.conditions.every((c) => matchesCondition(c, state))) {
      continue;
    }

    // Plan the rule on copies: they replace the current state only once its batch has committed.
    let next: T = ticket;
    let changes: Partial<ApplyAutomationsTicket> = {};
    const nextTags = new Set(ticketTags);
    const applied: AutomationAction[] = [];
    const rows = new TicketRows();
    const tagStatements: D1PreparedStatement[] = [];

    for (const action of rule.actions) {
      try {
        const plan = await planAction(d1, organizationId, action, next, refs, nowMs);
        changes = { ...changes, ...plan.changes };
        next = { ...next, ...plan.changes };
        if (plan.addTag) {
          tagTokens([plan.addTag]).forEach((token) => nextTags.add(token));
          tagStatements.push(
            insertRows(
              d1,
              "ticket_tags",
              [{ organizationId, ticketId: ticket.id, tagId: plan.addTag.id }],
              { suffix: "ON CONFLICT DO NOTHING" },
            ),
          );
        }
        if (plan.removeTag) {
          tagTokens([plan.removeTag]).forEach((token) => nextTags.delete(token));
          tagStatements.push(
            query(
              d1,
              "DELETE FROM ticket_tags WHERE organization_id = ? AND ticket_id = ? AND tag_id = ?",
              organizationId,
              ticket.id,
              plan.removeTag.id,
            ),
          );
        }
        if (action.type === "assign_user") {
          rows.add("ticket_assignments", ticket, {
            id: generateId(ID_PREFIXES.ticketAssignment),
            organizationId,
            ticketId: ticket.id,
            assignedToUserId: action.value,
            createdAt: nowMs,
          });
          rows.add("notifications", ticket, {
            id: generateId(ID_PREFIXES.notification),
            organizationId,
            userId: action.value,
            ticketId: ticket.id,
            type: "ticket_assigned",
            title: "Ticket assigned by automation",
            createdAt: nowMs,
          });
        }
        if (plan.activity) {
          rows.add(
            "activity_logs",
            ticket,
            buildActivityLogValues({
              organizationId,
              ticketId: ticket.id,
              actorType: "automation",
              actorLabel: rule.name,
              eventType: plan.activity.type,
              entityType: "ticket",
              entityId: ticket.id,
              metadata: { ruleId: rule.id, ...plan.activity.metadata },
              requestId: input.requestId,
              createdAt: nowMs,
            }),
          );
        }
        applied.push(action);
      } catch (err: unknown) {
        // Spec 01 §3.5: log structured action error without aborting remaining rules/actions.
        console.error(
          sanitizeLogPayload({
            event: "automation_action_failed",
            organizationId,
            ruleId: rule.id,
            ticketId: ticket.id,
            actionType: action.type,
            error: err,
          }),
        );
      }
    }

    const ticketUpdates: D1PreparedStatement[] = [];
    if (Object.keys(changes).length > 0) {
      if ("priority" in changes || "status" in changes) {
        const targets = computeContextSlaTargets(refs.sla, next, nowMs);
        changes = { ...changes, ...targets };
        next = { ...next, ...targets };
      }
      next = { ...next, version: ticket.version + 1 };
      const set = buildTicketSetClause({ ...changes, updatedAt: nowMs });
      ticketUpdates.push(
        query(
          d1,
          `UPDATE tickets SET ${set.sql}, version = version + 1
           WHERE organization_id = ? AND id = ?`,
          ...set.params,
          organizationId,
          ticket.id,
        ),
      );
    }

    const deliveries =
      env && selfHosts
        ? await prepareWebhookDeliveries(
            keyring,
            refs.endpoints,
            organizationId,
            deriveTicketEvents(ticket, next, tagStatements.length > 0 ? ["tags"] : []),
            nowMs,
            waitUntil !== undefined,
          )
        : [];
    for (const { row } of deliveries) {
      rows.add("webhook_deliveries", ticket, row);
    }

    // Fold the `automation_runs` UNIQUE claim into the per-rule atomic `d1.batch(...)`:
    // - Concurrent duplicate execution trips `UNIQUE(organization_id, event_key, rule_id)` and rolls back all mutations.
    // - Transient D1 batch failure rolls back `automation_runs` atomically so retry never permanently skips the rule.
    const run = {
      id: generateId(ID_PREFIXES.automationRun),
      organizationId,
      ruleId: rule.id,
      ticketId: ticket.id,
      eventKey,
      applied: JSON.stringify(applied),
      createdAt: nowMs,
    };
    try {
      await d1.batch([
        insertRows(d1, "automation_runs", [run]),
        ...ticketUpdates,
        ...rows.inserts(d1),
        ...tagStatements,
      ]);
    } catch (err: unknown) {
      if (isUniqueConstraintError(err)) {
        skippedRuleIds.push(rule.id);
        continue;
      }
      throw err;
    }

    ticket = next;
    ticketTags = nextTags;
    tagsChanged ||= tagStatements.length > 0;
    executedRuleIds.push(rule.id);
    appliedActions.push(
      ...applied.map(({ type, value }) => ({ ruleId: rule.id, actionType: type, value })),
    );
    if (env && selfHosts) {
      waitUntil?.(sendWebhookDeliveries(d1, keyring, env, { selfHosts }, deliveries, nowMs));
    }
  }

  if (tagsChanged && input.onSearchRefreshNeeded) {
    await input.onSearchRefreshNeeded(ticket.id);
  }
  return { executedRuleIds, skippedRuleIds, appliedActions, ticket };
}
