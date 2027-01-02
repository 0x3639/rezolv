// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import * as z from "zod";
import { camelRow, type DbRow } from "../db/rows";
import { buildTicketInboxClause, clampPaginationLimit, decodeKeysetCursor } from "../repos";
import { AppError, ERROR_CODES, NotFoundError, ValidationError } from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import type { PaginatedResponse, Principal } from "../shared/types";
import {
  assignColumns,
  auditedWrite,
  insertColumns,
  parseStoredJson,
  toKeysetPage,
  type ServiceActor,
} from "./config-helpers";
import {
  automationActionsListSchema,
  automationConditionsListSchema,
  MAX_AUTOMATION_RULES,
  type AutomationAction,
  type AutomationCondition,
} from "./primitives";

export const MAX_AUTOMATION_RUNS_LIMIT = 50;
export const DEFAULT_AUTOMATION_RUNS_LIMIT = 30;
export const MAX_AUTOMATION_POSITION = 10_000;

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

const ruleFields = {
  name: z.string().trim().min(1).max(120),
  enabled: z.boolean().optional(),
  position: z.number().int().min(0).max(MAX_AUTOMATION_POSITION).optional(),
  conditions: automationConditionsListSchema,
  actions: automationActionsListSchema,
};

const createAutomationRuleSchema = z.object(ruleFields).strict();

const updateAutomationRuleSchema = z
  .object(ruleFields)
  .partial()
  .strict()
  .refine((data) => Object.values(data).some((value) => value !== undefined), {
    message: "At least one automation rule field must be provided.",
  });

type AutomationRuleDbRow = Omit<DbRow<AutomationRuleRecord>, "conditions" | "actions"> & {
  readonly conditions: string;
  readonly actions: string;
};

type AutomationRunDbRow = Omit<DbRow<AutomationRunRecord>, "applied"> & {
  readonly applied: string;
};

const RULE_COLUMNS = `id, organization_id, name, enabled, position, conditions, actions,
              created_by_user_id, created_at, updated_at`;

const appliedListSchema = z
  .array(z.unknown())
  .transform((entries) =>
    entries.filter(
      (entry): entry is Record<string, unknown> =>
        entry !== null && typeof entry === "object" && !Array.isArray(entry),
    ),
  );

function mapRuleRow(row: AutomationRuleDbRow): AutomationRuleRecord {
  return {
    ...camelRow(row),
    enabled: row.enabled === 1,
    conditions: parseStoredJson(row.conditions, automationConditionsListSchema) ?? [],
    actions: parseStoredJson(row.actions, automationActionsListSchema) ?? [],
  };
}

/**
 * Validates that every referenced `inbox_id`, `user_id` (active member), `team_id`, and `tag_id`
 * in automation conditions and actions belongs to `organizationId`.
 */
async function validateAutomationReferences(
  d1: D1Database,
  organizationId: string,
  conditions: readonly AutomationCondition[],
  actions: readonly AutomationAction[],
): Promise<void> {
  const valuesOf = (...types: readonly string[]): string[] =>
    [...conditions, ...actions]
      .filter((entry) => types.includes(entry.type))
      .map((entry) => String(entry.value));

  const checks = [
    {
      ids: valuesOf("inbox_id"),
      sql: `SELECT id FROM inboxes WHERE organization_id = ? AND disabled_at IS NULL`,
      error: (id: string) =>
        new AppError(
          ERROR_CODES.INVALID_INBOX_ID,
          `Inbox "${id}" does not exist or is disabled in this organization.`,
          400,
          { inboxId: id },
        ),
    },
    {
      ids: valuesOf("assign_user"),
      sql: `SELECT m.user_id AS id
            FROM organization_memberships m
            INNER JOIN users u ON u.id = m.user_id
            WHERE m.organization_id = ? AND m.disabled_at IS NULL AND u.disabled_at IS NULL`,
      error: (id: string) =>
        new ValidationError(`Assigned user "${id}" is not an active member of this organization.`, {
          userId: id,
        }),
    },
    {
      ids: valuesOf("assign_team"),
      sql: `SELECT id FROM teams WHERE organization_id = ?`,
      error: (id: string) =>
        new ValidationError(`Team "${id}" does not exist in this organization.`, { teamId: id }),
    },
    {
      // Tags may also be referenced by name, which needs no matching row.
      ids: valuesOf("customer_tag", "ticket_tag", "add_tag", "remove_tag").filter((value) =>
        value.startsWith(ID_PREFIXES.tag),
      ),
      sql: `SELECT id FROM tags WHERE organization_id = ?`,
      error: (id: string) =>
        new ValidationError(`Tag "${id}" does not exist in this organization.`, { tagId: id }),
    },
  ].filter(({ ids }) => ids.length > 0);
  if (checks.length === 0) {
    return;
  }

  const results = await d1.batch<{ id: string }>(
    checks.map(({ sql, ids }) =>
      d1
        .prepare(`SELECT id FROM (${sql}) WHERE id IN (SELECT value FROM json_each(?))`)
        .bind(organizationId, JSON.stringify(ids)),
    ),
  );
  checks.forEach(({ ids, error }, i) => {
    const found = new Set(results[i]?.results.map((row) => row.id));
    const missing = ids.find((id) => !found.has(id));
    if (missing !== undefined) {
      throw error(missing);
    }
  });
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
      `SELECT ${RULE_COLUMNS}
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
    .all<AutomationRunDbRow>();

  return toKeysetPage(
    res.results,
    limit,
    (row) => ({ sortKey: row.created_at, id: row.id }),
    (row) => ({ ...camelRow(row), applied: parseStoredJson(row.applied, appliedListSchema) ?? [] }),
  );
}

function ruleLimitReached(): AppError {
  return new AppError(
    ERROR_CODES.RULE_LIMIT_REACHED,
    `Organizations may have at most ${MAX_AUTOMATION_RULES} automation rules.`,
    400,
    { limit: MAX_AUTOMATION_RULES },
  );
}

/**
 * Creates a new automation rule, atomically enforcing the hard cap of 50 rules per organization
 * (`400 rule_limit_reached`) and validating all org-scoped condition/action references.
 */
export async function createAutomationRule(
  d1: D1Database,
  actor: ServiceActor,
  rawInput: unknown,
  nowMs: number = Date.now(),
): Promise<AutomationRuleRecord> {
  const {
    name,
    enabled = true,
    conditions,
    actions,
    ...input
  } = createAutomationRuleSchema.parse(rawInput);
  const { organizationId, userId } = actor.principal;

  const [existing] = await Promise.all([
    d1
      .prepare(
        `SELECT COUNT(*) AS cnt, COALESCE(MAX(position), -1) AS max_pos
         FROM automation_rules
         WHERE organization_id = ?`,
      )
      .bind(organizationId)
      .first<{ cnt: number; max_pos: number }>(),
    validateAutomationReferences(d1, organizationId, conditions, actions),
  ]);
  if (existing !== null && existing.cnt >= MAX_AUTOMATION_RULES) {
    throw ruleLimitReached();
  }
  const position =
    input.position ?? Math.min(MAX_AUTOMATION_POSITION, (existing?.max_pos ?? -1) + 1);

  const id = generateId(ID_PREFIXES.automationRule);
  const row = insertColumns({
    id,
    organization_id: organizationId,
    name,
    enabled: Number(enabled),
    position,
    conditions: JSON.stringify(conditions),
    actions: JSON.stringify(actions),
    created_by_user_id: userId,
    created_at: nowMs,
    updated_at: nowMs,
  });
  const insert = d1
    .prepare(
      `INSERT INTO automation_rules ${row.sql}
       WHERE (SELECT COUNT(*) FROM automation_rules WHERE organization_id = ?) < ?
       RETURNING ${RULE_COLUMNS}`,
    )
    .bind(...row.params, organizationId, MAX_AUTOMATION_RULES);
  const [created] = await auditedWrite<AutomationRuleDbRow>(d1, actor, insert, {
    eventType: "automation.rule_created",
    entityType: "automation_rule",
    entityId: id,
    metadata: {
      ruleId: id,
      enabled,
      position,
      conditionCount: conditions.length,
      actionCount: actions.length,
    },
    createdAt: nowMs,
  });
  if (!created) {
    throw ruleLimitReached();
  }
  return mapRuleRow(created);
}

/**
 * New position of every rule once `ruleId` takes the place of the rule now at position `target`:
 * below it when moving down the list, above it when moving up. The others close the gap, and the
 * moved rule keeps the requested number, so positions end up distinct even where older data had
 * ties or gaps.
 */
function renumberRules(
  rules: readonly AutomationRuleRecord[],
  ruleId: string,
  target: number,
): Record<string, number> {
  const currentIndex = rules.findIndex((rule) => rule.id === ruleId);
  const current = rules[currentIndex]!.position;
  const others = rules.filter((rule) => rule.id !== ruleId);
  const index =
    target === current
      ? currentIndex
      : others.filter((rule) =>
          target > current ? rule.position <= target : rule.position < target,
        ).length;

  const moved = Math.max(target, index);
  const positions: Record<string, number> = { [ruleId]: moved };
  others.forEach((rule, i) => {
    positions[rule.id] = i < index ? i : moved + 1 + i - index;
  });
  return positions;
}

/**
 * Partially updates an automation rule (omitted fields are not written), validating any updated
 * condition/action schemas and org-scoped references. `position` moves the rule there and
 * renumbers the organization's other rules in the same batch.
 */
export async function updateAutomationRule(
  d1: D1Database,
  actor: ServiceActor,
  ruleId: string,
  rawInput: unknown,
  nowMs: number = Date.now(),
): Promise<AutomationRuleRecord> {
  const input = updateAutomationRuleSchema.parse(rawInput);
  const { organizationId } = actor.principal;

  const [rules] = await Promise.all([
    listAutomationRules(d1, organizationId),
    validateAutomationReferences(d1, organizationId, input.conditions ?? [], input.actions ?? []),
  ]);
  const existing = rules.find((rule) => rule.id === ruleId);
  if (!existing) {
    throw new NotFoundError("Automation rule not found.");
  }

  const positions =
    input.position === undefined ? {} : renumberRules(rules, ruleId, input.position);
  const set = assignColumns({
    name: input.name,
    enabled: input.enabled === undefined ? undefined : Number(input.enabled),
    conditions: input.conditions && JSON.stringify(input.conditions),
    actions: input.actions && JSON.stringify(input.actions),
    updated_at: nowMs,
  });
  const [updated] = await auditedWrite<AutomationRuleDbRow>(
    d1,
    actor,
    [
      d1
        .prepare(
          `UPDATE automation_rules
           SET position = (SELECT value FROM json_each(?1) WHERE key = automation_rules.id)
           WHERE organization_id = ?2 AND id IN (SELECT key FROM json_each(?1))`,
        )
        .bind(JSON.stringify(positions), organizationId),
      d1
        .prepare(
          `UPDATE automation_rules SET ${set.sql}
           WHERE organization_id = ? AND id = ?
           RETURNING ${RULE_COLUMNS}`,
        )
        .bind(...set.params, organizationId, ruleId),
    ],
    {
      eventType: "automation.rule_updated",
      entityType: "automation_rule",
      entityId: ruleId,
      metadata: {
        ruleId,
        enabled: input.enabled ?? existing.enabled,
        position: positions[ruleId] ?? existing.position,
        conditionCount: (input.conditions ?? existing.conditions).length,
        actionCount: (input.actions ?? existing.actions).length,
      },
      createdAt: nowMs,
    },
  );
  if (!updated) {
    throw new NotFoundError("Automation rule not found.");
  }
  return mapRuleRow(updated);
}

/**
 * Deletes an automation rule (cascading `automation_runs` cleanly via FK) and records activity.
 */
export async function deleteAutomationRule(
  d1: D1Database,
  actor: ServiceActor,
  ruleId: string,
  nowMs: number = Date.now(),
): Promise<{ readonly ok: true; readonly deletedId: string }> {
  const [deleted] = await auditedWrite(
    d1,
    actor,
    d1
      .prepare("DELETE FROM automation_rules WHERE organization_id = ? AND id = ? RETURNING id")
      .bind(actor.principal.organizationId, ruleId),
    {
      eventType: "automation.rule_deleted",
      entityType: "automation_rule",
      entityId: ruleId,
      metadata: { ruleId },
      createdAt: nowMs,
    },
  );
  if (!deleted) {
    throw new NotFoundError("Automation rule not found.");
  }
  return { ok: true, deletedId: ruleId };
}
