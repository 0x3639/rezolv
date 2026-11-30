// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import * as z from "zod";
import { assertSingleRowChanged, getChangedRowCount } from "../db/d1-helpers";
import {
  buildTicketInboxClause,
  clampPaginationLimit,
  decodeKeysetCursor,
  encodeKeysetCursor,
  resolveActorType,
} from "../repos";
import { AppError, ERROR_CODES, NotFoundError, ValidationError } from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import type { PaginatedResponse, Principal } from "../shared/types";
import {
  automationActionsListSchema,
  automationConditionsListSchema,
  MAX_AUTOMATION_RULES,
  recordActivity,
  type AutomationAction,
  type AutomationCondition,
} from "./primitives";

export const MAX_AUTOMATION_RUNS_LIMIT = 50;
export const DEFAULT_AUTOMATION_RUNS_LIMIT = 30;
export const MAX_AUTOMATION_POSITION = 10_000;

export interface AutomationActorContext {
  readonly principal: Principal;
  readonly actorLabel: string;
  readonly requestId?: string | null;
}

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
  readonly applied: readonly Record<string, unknown>[];
  readonly createdAt: number;
}

export interface ListAutomationRunsOptions {
  readonly ruleId?: string;
  readonly ticketId?: string;
  readonly limit?: string | number;
  readonly cursor?: string;
}

export const createAutomationRuleSchema = z
  .object({
    name: z.string().trim().min(1).max(120),
    enabled: z.boolean().optional(),
    position: z.number().int().min(0).max(MAX_AUTOMATION_POSITION).optional(),
    conditions: automationConditionsListSchema,
    actions: automationActionsListSchema,
  })
  .strict();

export type CreateAutomationRuleInput = z.infer<typeof createAutomationRuleSchema>;

export const updateAutomationRuleSchema = z
  .object({
    name: z.string().trim().min(1).max(120).optional(),
    enabled: z.boolean().optional(),
    position: z.number().int().min(0).max(MAX_AUTOMATION_POSITION).optional(),
    conditions: automationConditionsListSchema.optional(),
    actions: automationActionsListSchema.optional(),
  })
  .strict()
  .refine(
    (data) =>
      data.name !== undefined ||
      data.enabled !== undefined ||
      data.position !== undefined ||
      data.conditions !== undefined ||
      data.actions !== undefined,
    { message: "At least one automation rule field must be provided." },
  );

export type UpdateAutomationRuleInput = z.infer<typeof updateAutomationRuleSchema>;

interface AutomationRuleDbRow {
  readonly id: string;
  readonly organization_id: string;
  readonly name: string;
  readonly enabled: number;
  readonly position: number;
  readonly conditions: string;
  readonly actions: string;
  readonly created_by_user_id: string | null;
  readonly created_at: number;
  readonly updated_at: number;
}

interface AutomationRunJoinRow {
  readonly id: string;
  readonly organization_id: string;
  readonly rule_id: string;
  readonly rule_name: string;
  readonly ticket_id: string;
  readonly ticket_number: number;
  readonly event_key: string;
  readonly applied: string;
  readonly created_at: number;
}

function parseStoredConditions(raw: string): AutomationCondition[] {
  try {
    const parsed = automationConditionsListSchema.safeParse(JSON.parse(raw));
    return parsed.success ? parsed.data : [];
  } catch {
    return [];
  }
}

function parseStoredActions(raw: string): AutomationAction[] {
  try {
    const parsed = automationActionsListSchema.safeParse(JSON.parse(raw));
    return parsed.success ? parsed.data : [];
  } catch {
    return [];
  }
}

function parseStoredApplied(raw: string): Record<string, unknown>[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter(
      (entry): entry is Record<string, unknown> =>
        entry !== null && typeof entry === "object" && !Array.isArray(entry),
    );
  } catch {
    return [];
  }
}

function mapRuleRow(row: AutomationRuleDbRow): AutomationRuleRecord {
  return {
    id: row.id,
    organizationId: row.organization_id,
    name: row.name,
    enabled: row.enabled === 1,
    position: row.position,
    conditions: parseStoredConditions(row.conditions),
    actions: parseStoredActions(row.actions),
    createdByUserId: row.created_by_user_id,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/**
 * Validates that every referenced `inbox_id`, `user_id` (active member), `team_id`, and `tag_id`
 * in automation conditions and actions belongs to `organizationId`.
 */
export async function validateAutomationReferences(
  d1: D1Database,
  organizationId: string,
  conditions: readonly AutomationCondition[],
  actions: readonly AutomationAction[],
): Promise<void> {
  const inboxIds = new Set<string>();
  const userIds = new Set<string>();
  const teamIds = new Set<string>();
  const tagIds = new Set<string>();

  for (const cond of conditions) {
    if (cond.type === "inbox_id") {
      inboxIds.add(cond.value);
    } else if (
      (cond.type === "customer_tag" || cond.type === "ticket_tag") &&
      cond.value.startsWith(ID_PREFIXES.tag)
    ) {
      tagIds.add(cond.value);
    }
  }

  for (const action of actions) {
    if (action.type === "assign_user") {
      userIds.add(action.value);
    } else if (action.type === "assign_team") {
      teamIds.add(action.value);
    } else if (
      (action.type === "add_tag" || action.type === "remove_tag") &&
      action.value.startsWith(ID_PREFIXES.tag)
    ) {
      tagIds.add(action.value);
    }
  }

  const checks: Promise<void>[] = [];

  if (inboxIds.size > 0) {
    const ids = [...inboxIds];
    checks.push(
      d1
        .prepare(
          `SELECT id
           FROM inboxes
           WHERE organization_id = ?
             AND disabled_at IS NULL
             AND id IN (SELECT value FROM json_each(?))`,
        )
        .bind(organizationId, JSON.stringify(ids))
        .all<{ id: string }>()
        .then((res) => {
          const found = new Set(res.results.map((r) => r.id));
          for (const id of ids) {
            if (!found.has(id)) {
              throw new AppError(
                ERROR_CODES.INVALID_INBOX_ID,
                `Inbox "${id}" does not exist or is disabled in this organization.`,
                400,
                { inboxId: id },
              );
            }
          }
        }),
    );
  }

  if (userIds.size > 0) {
    const ids = [...userIds];
    checks.push(
      d1
        .prepare(
          `SELECT m.user_id AS id
           FROM organization_memberships m
           INNER JOIN users u ON u.id = m.user_id
           WHERE m.organization_id = ?
             AND m.disabled_at IS NULL
             AND u.disabled_at IS NULL
             AND m.user_id IN (SELECT value FROM json_each(?))`,
        )
        .bind(organizationId, JSON.stringify(ids))
        .all<{ id: string }>()
        .then((res) => {
          const found = new Set(res.results.map((r) => r.id));
          for (const id of ids) {
            if (!found.has(id)) {
              throw new ValidationError(
                `Assigned user "${id}" is not an active member of this organization.`,
                { userId: id },
              );
            }
          }
        }),
    );
  }

  if (teamIds.size > 0) {
    const ids = [...teamIds];
    checks.push(
      d1
        .prepare(
          `SELECT id
           FROM teams
           WHERE organization_id = ?
             AND id IN (SELECT value FROM json_each(?))`,
        )
        .bind(organizationId, JSON.stringify(ids))
        .all<{ id: string }>()
        .then((res) => {
          const found = new Set(res.results.map((r) => r.id));
          for (const id of ids) {
            if (!found.has(id)) {
              throw new ValidationError(`Team "${id}" does not exist in this organization.`, {
                teamId: id,
              });
            }
          }
        }),
    );
  }

  if (tagIds.size > 0) {
    const ids = [...tagIds];
    checks.push(
      d1
        .prepare(
          `SELECT id
           FROM tags
           WHERE organization_id = ?
             AND id IN (SELECT value FROM json_each(?))`,
        )
        .bind(organizationId, JSON.stringify(ids))
        .all<{ id: string }>()
        .then((res) => {
          const found = new Set(res.results.map((r) => r.id));
          for (const id of ids) {
            if (!found.has(id)) {
              throw new ValidationError(`Tag "${id}" does not exist in this organization.`, {
                tagId: id,
              });
            }
          }
        }),
    );
  }

  if (checks.length > 0) {
    await Promise.all(checks);
  }
}

/**
 * Lists ordered `automation_rules` for an organization (`position ASC, created_at ASC`).
 */
export async function listAutomationRules(
  d1: D1Database,
  organizationId: string,
): Promise<readonly AutomationRuleRecord[]> {
  const res = await d1
    .prepare(
      `SELECT id, organization_id, name, enabled, position, conditions, actions,
              created_by_user_id, created_at, updated_at
       FROM automation_rules
       WHERE organization_id = ?
       ORDER BY position ASC, created_at ASC, id ASC
       LIMIT ?`,
    )
    .bind(organizationId, MAX_AUTOMATION_RULES)
    .all<AutomationRuleDbRow>();

  return res.results.map(mapRuleRow);
}

/**
 * Lists paginated recent `automation_runs` joined with rule name & ticket number,
 * strictly enforcing `principal.inboxes` (`InboxLattice`).
 */
export async function listAutomationRuns(
  d1: D1Database,
  principal: Principal,
  options: ListAutomationRunsOptions = {},
): Promise<PaginatedResponse<AutomationRunRecord>> {
  const limit = clampPaginationLimit(
    options.limit,
    DEFAULT_AUTOMATION_RUNS_LIMIT,
    MAX_AUTOMATION_RUNS_LIMIT,
  );
  const cursor = decodeKeysetCursor(options.cursor);
  const inboxClause = buildTicketInboxClause(principal, "t");

  const whereClauses: string[] = ["r.organization_id = ?", inboxClause.sql];
  const params: (string | number)[] = [principal.organizationId, ...inboxClause.params];

  if (options.ruleId && options.ruleId.trim().length > 0) {
    whereClauses.push("r.rule_id = ?");
    params.push(options.ruleId.trim());
  }

  if (options.ticketId && options.ticketId.trim().length > 0) {
    whereClauses.push("r.ticket_id = ?");
    params.push(options.ticketId.trim());
  }

  if (cursor) {
    whereClauses.push("(r.created_at < ? OR (r.created_at = ? AND r.id < ?))");
    params.push(cursor.sortKey, cursor.sortKey, cursor.id);
  }

  const res = await d1
    .prepare(
      `SELECT r.id,
              r.organization_id,
              r.rule_id,
              ar.name AS rule_name,
              r.ticket_id,
              t.number AS ticket_number,
              r.event_key,
              r.applied,
              r.created_at
       FROM automation_runs r
       INNER JOIN automation_rules ar
         ON ar.id = r.rule_id AND ar.organization_id = r.organization_id
       INNER JOIN tickets t
         ON t.id = r.ticket_id AND t.organization_id = r.organization_id
       WHERE ${whereClauses.join(" AND ")}
       ORDER BY r.created_at DESC, r.id DESC
       LIMIT ?`,
    )
    .bind(...params, limit + 1)
    .all<AutomationRunJoinRow>();

  const hasMore = res.results.length > limit;
  const slice = hasMore ? res.results.slice(0, limit) : res.results;
  const last = slice[slice.length - 1];

  return {
    items: slice.map((row) => ({
      id: row.id,
      organizationId: row.organization_id,
      ruleId: row.rule_id,
      ruleName: row.rule_name,
      ticketId: row.ticket_id,
      ticketNumber: row.ticket_number,
      eventKey: row.event_key,
      applied: parseStoredApplied(row.applied),
      createdAt: row.created_at,
    })),
    nextCursor:
      hasMore && last ? encodeKeysetCursor({ sortKey: last.created_at, id: last.id }) : null,
    hasMore,
  };
}

/**
 * Creates a new automation rule, atomically enforcing the hard cap of 50 rules per organization
 * (`400 rule_limit_reached`) and validating all org-scoped condition/action references.
 */
export async function createAutomationRule(
  d1: D1Database,
  actor: AutomationActorContext,
  rawInput: unknown,
  nowMs: number = Date.now(),
): Promise<AutomationRuleRecord> {
  const input = createAutomationRuleSchema.parse(rawInput);

  const countRow = await d1
    .prepare(
      `SELECT COUNT(*) AS cnt, COALESCE(MAX(position), -1) AS max_pos
       FROM automation_rules
       WHERE organization_id = ?`,
    )
    .bind(actor.principal.organizationId)
    .first<{ cnt: number; max_pos: number }>();

  const currentCount = countRow?.cnt ?? 0;
  if (currentCount >= MAX_AUTOMATION_RULES) {
    throw new AppError(
      ERROR_CODES.RULE_LIMIT_REACHED,
      `Organizations may have at most ${MAX_AUTOMATION_RULES} automation rules.`,
      400,
      { limit: MAX_AUTOMATION_RULES },
    );
  }

  await validateAutomationReferences(
    d1,
    actor.principal.organizationId,
    input.conditions,
    input.actions,
  );

  const id = generateId(ID_PREFIXES.automationRule);
  const enabled = input.enabled ?? true;
  const position =
    input.position ?? Math.min(MAX_AUTOMATION_POSITION, (countRow?.max_pos ?? -1) + 1);

  const insertRes = await d1
    .prepare(
      `INSERT INTO automation_rules (
         id, organization_id, name, enabled, position, conditions, actions,
         created_by_user_id, created_at, updated_at
       )
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
       WHERE (SELECT COUNT(*) FROM automation_rules WHERE organization_id = ?) < ?`,
    )
    .bind(
      id,
      actor.principal.organizationId,
      input.name,
      enabled ? 1 : 0,
      position,
      JSON.stringify(input.conditions),
      JSON.stringify(input.actions),
      actor.principal.userId,
      nowMs,
      nowMs,
      actor.principal.organizationId,
      MAX_AUTOMATION_RULES,
    )
    .run();

  if (getChangedRowCount(insertRes) !== 1) {
    throw new AppError(
      ERROR_CODES.RULE_LIMIT_REACHED,
      `Organizations may have at most ${MAX_AUTOMATION_RULES} automation rules.`,
      400,
      { limit: MAX_AUTOMATION_RULES },
    );
  }

  await recordActivity(d1, {
    organizationId: actor.principal.organizationId,
    actorUserId: actor.principal.userId,
    actorType: resolveActorType(actor.principal),
    actorLabel: actor.actorLabel,
    eventType: "automation.rule_created",
    entityType: "automation_rule",
    entityId: id,
    metadata: {
      ruleId: id,
      enabled,
      position,
      conditionCount: input.conditions.length,
      actionCount: input.actions.length,
    },
    requestId: actor.requestId,
    createdAt: nowMs,
  });

  return {
    id,
    organizationId: actor.principal.organizationId,
    name: input.name,
    enabled,
    position,
    conditions: input.conditions,
    actions: input.actions,
    createdByUserId: actor.principal.userId,
    createdAt: nowMs,
    updatedAt: nowMs,
  };
}

/**
 * Partially updates an automation rule, preserving `enabled` when omitted, supporting `position`
 * reordering, and validating any updated condition/action schemas and org-scoped references.
 */
export async function updateAutomationRule(
  d1: D1Database,
  actor: AutomationActorContext,
  ruleId: string,
  rawInput: unknown,
  nowMs: number = Date.now(),
): Promise<AutomationRuleRecord> {
  const input = updateAutomationRuleSchema.parse(rawInput);

  const existing = await d1
    .prepare(
      `SELECT id, organization_id, name, enabled, position, conditions, actions,
              created_by_user_id, created_at, updated_at
       FROM automation_rules
       WHERE organization_id = ? AND id = ?
       LIMIT 1`,
    )
    .bind(actor.principal.organizationId, ruleId)
    .first<AutomationRuleDbRow>();

  if (!existing) {
    throw new NotFoundError("Automation rule not found.");
  }

  const nextName = input.name ?? existing.name;
  const nextEnabled = input.enabled !== undefined ? input.enabled : existing.enabled === 1;
  const nextPosition = input.position !== undefined ? input.position : existing.position;
  const nextConditions =
    input.conditions !== undefined ? input.conditions : parseStoredConditions(existing.conditions);
  const nextActions =
    input.actions !== undefined ? input.actions : parseStoredActions(existing.actions);

  if (input.conditions !== undefined || input.actions !== undefined) {
    await validateAutomationReferences(
      d1,
      actor.principal.organizationId,
      input.conditions ?? [],
      input.actions ?? [],
    );
  }

  const updateRes = await d1
    .prepare(
      `UPDATE automation_rules
       SET name = ?,
           enabled = ?,
           position = ?,
           conditions = ?,
           actions = ?,
           updated_at = ?
       WHERE organization_id = ? AND id = ?`,
    )
    .bind(
      nextName,
      nextEnabled ? 1 : 0,
      nextPosition,
      JSON.stringify(nextConditions),
      JSON.stringify(nextActions),
      nowMs,
      actor.principal.organizationId,
      ruleId,
    )
    .run();

  assertSingleRowChanged(updateRes, () => new NotFoundError("Automation rule not found."));

  await recordActivity(d1, {
    organizationId: actor.principal.organizationId,
    actorUserId: actor.principal.userId,
    actorType: resolveActorType(actor.principal),
    actorLabel: actor.actorLabel,
    eventType: "automation.rule_updated",
    entityType: "automation_rule",
    entityId: ruleId,
    metadata: {
      ruleId,
      enabled: nextEnabled,
      position: nextPosition,
      conditionCount: nextConditions.length,
      actionCount: nextActions.length,
    },
    requestId: actor.requestId,
    createdAt: nowMs,
  });

  return {
    id: existing.id,
    organizationId: existing.organization_id,
    name: nextName,
    enabled: nextEnabled,
    position: nextPosition,
    conditions: nextConditions,
    actions: nextActions,
    createdByUserId: existing.created_by_user_id,
    createdAt: existing.created_at,
    updatedAt: nowMs,
  };
}

/**
 * Deletes an automation rule (cascading `automation_runs` cleanly via FK) and records activity.
 */
export async function deleteAutomationRule(
  d1: D1Database,
  actor: AutomationActorContext,
  ruleId: string,
  nowMs: number = Date.now(),
): Promise<{ readonly ok: true; readonly deletedId: string }> {
  // Use `RETURNING id` because D1 `meta.changes` includes cascaded `automation_runs` rows.
  const deleted = await d1
    .prepare("DELETE FROM automation_rules WHERE organization_id = ? AND id = ? RETURNING id")
    .bind(actor.principal.organizationId, ruleId)
    .first<{ id: string }>();

  if (!deleted) {
    throw new NotFoundError("Automation rule not found.");
  }

  await recordActivity(d1, {
    organizationId: actor.principal.organizationId,
    actorUserId: actor.principal.userId,
    actorType: resolveActorType(actor.principal),
    actorLabel: actor.actorLabel,
    eventType: "automation.rule_deleted",
    entityType: "automation_rule",
    entityId: ruleId,
    metadata: { ruleId },
    requestId: actor.requestId,
    createdAt: nowMs,
  });

  return { ok: true, deletedId: ruleId };
}
