// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import * as z from "zod";
import {
  MAX_BUSINESS_MINUTES,
  maxReachableBusinessMinutes,
  type BusinessHoursSchedule,
} from "../core";
import { isUniqueConstraintError } from "../db/d1-helpers";
import { camelRow, type DbRow } from "../db/rows";
import { ConflictError, ERROR_CODES, NotFoundError, ValidationError } from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import { TICKET_PRIORITIES, type TicketPriority } from "../shared/types";
import {
  assignColumns,
  auditedWrite,
  insertColumns,
  parseStoredJson,
  saveOrgSetting,
  type ServiceActor,
} from "./config-helpers";
import {
  BUSINESS_HOURS_SETTING_KEY,
  loadOrgBusinessHours,
  orgBusinessHoursSettingSchema,
  SATISFACTION_SETTING_KEY,
  type OrgBusinessHoursSetting,
} from "./primitives";

const MAX_SATISFACTION_DELAY_MINUTES = 10_080; // 7 days

export type SlaActorContext = ServiceActor;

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

export interface SlaOverview {
  readonly businessHours: BusinessHoursSchedule | null;
  readonly policies: readonly SlaPolicyItem[];
}

export interface SatisfactionSettings {
  readonly enabled: boolean;
  readonly delayMinutes?: number;
  readonly question?: string;
}

const targetMinutesSchema = z.number().int().min(1).max(MAX_BUSINESS_MINUTES).nullable().optional();

const slaPolicyFields = z
  .object({
    name: z.string().trim().min(1).max(120),
    priority: z.enum(TICKET_PRIORITIES).nullable().optional(),
    firstResponseMinutes: targetMinutesSchema,
    resolutionMinutes: targetMinutesSchema,
    enabled: z.boolean().optional(),
  })
  .strict();

const createSlaPolicySchema = slaPolicyFields.refine(
  (data) => data.firstResponseMinutes != null || data.resolutionMinutes != null,
  { message: "At least one of firstResponseMinutes or resolutionMinutes must be provided." },
);

const updateSlaPolicySchema = slaPolicyFields
  .partial()
  .refine((data) => Object.values(data).some((value) => value !== undefined), {
    message: "At least one SLA policy field must be provided.",
  });

const delayMinutesSchema = z.number().int().min(0).max(MAX_SATISFACTION_DELAY_MINUTES);
const questionSchema = z.string().trim().min(1).max(500);

const updateSatisfactionSettingsSchema = z
  .object({
    enabled: z.boolean().optional(),
    delayMinutes: delayMinutesSchema.nullable().optional(),
    question: questionSchema.nullable().optional(),
    promptText: questionSchema.nullable().optional(),
  })
  .strict()
  .refine((data) => Object.values(data).some((value) => value !== undefined), {
    message: "At least one satisfaction setting field must be provided.",
  });

const POLICY_COLUMNS = `id, organization_id, name, priority, first_response_minutes,
              resolution_minutes, enabled, created_at, updated_at`;

type SlaPolicyDbRow = DbRow<SlaPolicyItem>;

function mapPolicyRow(row: SlaPolicyDbRow): SlaPolicyItem {
  return {
    ...camelRow(row),
    priority: TICKET_PRIORITIES.find((priority) => priority === row.priority) ?? null,
    enabled: row.enabled === 1,
  };
}

/**
 * Rejects a policy target that the business hours cannot reach within the deadline horizon. Both
 * sides check this on saving, because such a pair would otherwise fail every ticket creation.
 */
function assertTargetsReachable(
  schedule: BusinessHoursSchedule,
  policies: readonly Pick<SlaPolicyItem, "name" | "firstResponseMinutes" | "resolutionMinutes">[],
): void {
  const maxMinutes = maxReachableBusinessMinutes(schedule);
  for (const { name, firstResponseMinutes, resolutionMinutes } of policies) {
    const longest = Math.max(firstResponseMinutes ?? 0, resolutionMinutes ?? 0);
    if (longest > maxMinutes) {
      throw new ValidationError(
        `SLA policy "${name}" needs ${longest} business minutes, but the business hours are too ` +
          `short for targets above ${maxMinutes} minutes.`,
        { targetMinutes: longest, maxMinutes },
      );
    }
  }
}

/**
 * Lists ordered SLA policies for an organization (`urgent`, `high`, `normal`, `low`, then default).
 */
async function listSlaPolicies(
  d1: D1Database,
  organizationId: string,
): Promise<readonly SlaPolicyItem[]> {
  const res = await d1
    .prepare(
      `SELECT ${POLICY_COLUMNS}
       FROM sla_policies
       WHERE organization_id = ?
       ORDER BY CASE priority
                  WHEN 'urgent' THEN 1
                  WHEN 'high' THEN 2
                  WHEN 'normal' THEN 3
                  WHEN 'low' THEN 4
                  ELSE 5
                END ASC,
                created_at ASC,
                id ASC
       LIMIT 50`,
    )
    .bind(organizationId)
    .all<SlaPolicyDbRow>();

  return res.results.map(mapPolicyRow);
}

/**
 * Loads the organization's business hours (`loadOrgBusinessHours`) and ordered `sla_policies`.
 */
export async function getSlaOverview(d1: D1Database, organizationId: string): Promise<SlaOverview> {
  const [businessHours, policies] = await Promise.all([
    loadOrgBusinessHours(d1, organizationId),
    listSlaPolicies(d1, organizationId),
  ]);

  return { businessHours, policies };
}

/**
 * Validates and persists organization SLA business hours into `organization_settings`
 * (`key = BUSINESS_HOURS_SETTING_KEY`, i.e. `'business_hours'`) and records an activity log entry.
 */
export async function updateOrgBusinessHours(
  d1: D1Database,
  actor: SlaActorContext,
  rawInput: unknown,
  nowMs: number = Date.now(),
): Promise<OrgBusinessHoursSetting & { readonly enabled: boolean }> {
  const { enabled = true, ...schedule } = orgBusinessHoursSettingSchema.parse(rawInput);
  const openDaysCount = schedule.days.filter((day) => day.enabled).length;

  // Also validates the time zone, the day windows and the holiday dates.
  const maxMinutes = maxReachableBusinessMinutes(schedule);
  if (maxMinutes === 0 && (enabled || openDaysCount > 0)) {
    throw new ValidationError("Business hours schedule has no enabled open working minutes.");
  }
  if (enabled) {
    const policies = await listSlaPolicies(d1, actor.principal.organizationId);
    assertTargetsReachable(
      schedule,
      policies.filter((policy) => policy.enabled),
    );
  }

  const validated = { enabled, ...schedule };
  await saveOrgSetting(
    d1,
    actor,
    BUSINESS_HOURS_SETTING_KEY,
    validated,
    "sla.business_hours_updated",
    {
      enabled,
      timeZone: schedule.timeZone,
      openDaysCount,
      holidaysCount: schedule.holidays?.length ?? 0,
    },
    nowMs,
  );
  return validated;
}

/**
 * Runs an audited policy write, translating BOTH partial unique index violations
 * (`sla_policies_org_priority_uq` and `sla_policies_org_default_uq`) into `409 conflict`.
 */
async function writePolicy(
  d1: D1Database,
  actor: SlaActorContext,
  eventType: string,
  policy: Omit<SlaPolicyItem, "organizationId" | "name" | "createdAt">,
  write: D1PreparedStatement,
): Promise<SlaPolicyItem> {
  const { id, priority, firstResponseMinutes, resolutionMinutes, enabled } = policy;
  try {
    const [row] = await auditedWrite<SlaPolicyDbRow>(d1, actor, write, {
      eventType,
      entityType: "sla_policy",
      entityId: id,
      metadata: { policyId: id, priority, firstResponseMinutes, resolutionMinutes, enabled },
      createdAt: policy.updatedAt,
    });
    if (!row) {
      throw new NotFoundError("SLA policy not found.");
    }
    return mapPolicyRow(row);
  } catch (err: unknown) {
    if (isUniqueConstraintError(err)) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        priority === null
          ? "A default SLA policy already exists for this organization."
          : `An SLA policy for priority "${priority}" already exists for this organization.`,
      );
    }
    throw err;
  }
}

/** Creates a priority-specific or default (`priority: null`) SLA policy. */
export async function createSlaPolicy(
  d1: D1Database,
  actor: SlaActorContext,
  rawInput: unknown,
  nowMs: number = Date.now(),
): Promise<SlaPolicyItem> {
  const input = createSlaPolicySchema.parse(rawInput);
  const { organizationId } = actor.principal;
  const policy = {
    id: generateId(ID_PREFIXES.slaPolicy),
    name: input.name,
    priority: input.priority ?? null,
    firstResponseMinutes: input.firstResponseMinutes ?? null,
    resolutionMinutes: input.resolutionMinutes ?? null,
    enabled: input.enabled ?? true,
    updatedAt: nowMs,
  };

  const businessHours = policy.enabled ? await loadOrgBusinessHours(d1, organizationId) : null;
  if (businessHours !== null) {
    assertTargetsReachable(businessHours, [policy]);
  }

  const row = insertColumns({
    id: policy.id,
    organization_id: organizationId,
    name: policy.name,
    priority: policy.priority,
    first_response_minutes: policy.firstResponseMinutes,
    resolution_minutes: policy.resolutionMinutes,
    enabled: Number(policy.enabled),
    created_at: nowMs,
    updated_at: nowMs,
  });
  const insert = d1
    .prepare(`INSERT INTO sla_policies ${row.sql} RETURNING ${POLICY_COLUMNS}`)
    .bind(...row.params);
  return writePolicy(d1, actor, "sla.policy_created", policy, insert);
}

/**
 * Partially updates an SLA policy, enforcing positive targets and both partial unique indexes.
 */
export async function updateSlaPolicy(
  d1: D1Database,
  actor: SlaActorContext,
  policyId: string,
  rawInput: unknown,
  nowMs: number = Date.now(),
): Promise<SlaPolicyItem> {
  const input = updateSlaPolicySchema.parse(rawInput);
  const { organizationId } = actor.principal;

  const [existing, businessHours] = await Promise.all([
    d1
      .prepare(`SELECT ${POLICY_COLUMNS} FROM sla_policies WHERE organization_id = ? AND id = ?`)
      .bind(organizationId, policyId)
      .first<SlaPolicyDbRow>(),
    loadOrgBusinessHours(d1, organizationId),
  ]);
  if (!existing) {
    throw new NotFoundError("SLA policy not found.");
  }

  const given = Object.fromEntries(
    Object.entries(input).filter(([, value]) => value !== undefined),
  ) as Partial<SlaPolicyItem>;
  const next: SlaPolicyItem = { ...mapPolicyRow(existing), ...given, updatedAt: nowMs };
  if (next.firstResponseMinutes === null && next.resolutionMinutes === null) {
    throw new ValidationError(
      "At least one of firstResponseMinutes or resolutionMinutes must be set.",
    );
  }
  if (next.enabled && businessHours !== null) {
    assertTargetsReachable(businessHours, [next]);
  }

  const targetsGiven = [input.firstResponseMinutes, input.resolutionMinutes, input.enabled].some(
    (value) => value !== undefined,
  );
  const set = assignColumns({
    name: input.name,
    priority: input.priority,
    // Checked together above, so written together: another edit may have changed one meanwhile.
    first_response_minutes: targetsGiven ? next.firstResponseMinutes : undefined,
    resolution_minutes: targetsGiven ? next.resolutionMinutes : undefined,
    enabled: targetsGiven ? Number(next.enabled) : undefined,
    updated_at: nowMs,
  });
  const update = d1
    .prepare(
      `UPDATE sla_policies SET ${set.sql}
       WHERE organization_id = ? AND id = ?
       RETURNING ${POLICY_COLUMNS}`,
    )
    .bind(...set.params, organizationId, policyId);
  return writePolicy(d1, actor, "sla.policy_updated", next, update);
}

/**
 * Deletes an SLA policy (existing ticket due dates are preserved because `tickets.sla_policy_id`
 * is intentionally non-FK) and records an activity log entry.
 */
export async function deleteSlaPolicy(
  d1: D1Database,
  actor: SlaActorContext,
  policyId: string,
  nowMs: number = Date.now(),
): Promise<{ readonly ok: true; readonly deletedId: string }> {
  const [deleted] = await auditedWrite(
    d1,
    actor,
    d1
      .prepare("DELETE FROM sla_policies WHERE organization_id = ? AND id = ? RETURNING id")
      .bind(actor.principal.organizationId, policyId),
    {
      eventType: "sla.policy_deleted",
      entityType: "sla_policy",
      entityId: policyId,
      metadata: { policyId },
      createdAt: nowMs,
    },
  );
  if (!deleted) {
    throw new NotFoundError("SLA policy not found.");
  }
  return { ok: true, deletedId: policyId };
}

const storedSatisfactionSchema = z
  .object({
    enabled: z.boolean().catch(false),
    delayMinutes: delayMinutesSchema.optional().catch(undefined),
    question: questionSchema.optional().catch(undefined),
    promptText: questionSchema.optional().catch(undefined),
  })
  .transform(({ promptText, question = promptText, ...rest }) => ({ ...rest, question }));

/**
 * Reads organization CSAT satisfaction settings from `organization_settings` (`key = 'satisfaction'`).
 */
export async function getSatisfactionSettings(
  d1: D1Database,
  organizationId: string,
): Promise<SatisfactionSettings> {
  const row = await d1
    .prepare("SELECT value FROM organization_settings WHERE organization_id = ? AND key = ?")
    .bind(organizationId, SATISFACTION_SETTING_KEY)
    .first<{ value: string }>();
  return parseStoredJson(row?.value, storedSatisfactionSchema) ?? { enabled: false };
}

/**
 * Updates organization CSAT satisfaction settings in `organization_settings` (`key = 'satisfaction'`)
 * and records an activity log entry.
 */
export async function updateSatisfactionSettings(
  d1: D1Database,
  actor: SlaActorContext,
  rawInput: unknown,
  nowMs: number = Date.now(),
): Promise<SatisfactionSettings> {
  const input = updateSatisfactionSettingsSchema.parse(rawInput);
  const current = await getSatisfactionSettings(d1, actor.principal.organizationId);

  // `null` clears a field; an omitted one keeps its stored value.
  const givenQuestion = input.question === undefined ? input.promptText : input.question;
  const enabled = input.enabled ?? current.enabled;
  const delayMinutes =
    input.delayMinutes === undefined ? current.delayMinutes : (input.delayMinutes ?? undefined);
  const question = givenQuestion === undefined ? current.question : (givenQuestion ?? undefined);

  await saveOrgSetting(
    d1,
    actor,
    SATISFACTION_SETTING_KEY,
    { enabled, delayMinutes, question, promptText: question },
    "satisfaction.settings_updated",
    { enabled, delayMinutes, hasQuestion: question !== undefined },
    nowMs,
  );
  return { enabled, delayMinutes, question };
}
