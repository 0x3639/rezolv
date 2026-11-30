// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import * as z from "zod";
import { addBusinessMinutesZoned, MAX_BUSINESS_MINUTES, type BusinessHoursSchedule } from "../core";
import { assertSingleRowChanged, isUniqueConstraintError } from "../db/d1-helpers";
import { resolveActorType } from "../repos";
import { ConflictError, ERROR_CODES, NotFoundError, ValidationError } from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import { TICKET_PRIORITIES, type Principal, type TicketPriority } from "../shared/types";
import {
  buildActivityLogStatement,
  BUSINESS_HOURS_SETTING_KEY,
  loadOrgBusinessHours,
  orgBusinessHoursSettingSchema,
  recordActivity,
  SATISFACTION_SETTING_KEY,
  type OrgBusinessHoursSetting,
} from "./primitives";

export const MAX_SLA_MINUTES = MAX_BUSINESS_MINUTES; // 525,600 (1 year)
export const MAX_SATISFACTION_DELAY_MINUTES = 10_080; // 7 days

const REFERENCE_VALIDATION_EPOCH_MS = Date.UTC(2026, 0, 5, 12, 0, 0); // Mon 2026-01-05T12:00:00Z
const HOLIDAY_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const VALID_PRIORITY_SET = new Set<string>(TICKET_PRIORITIES);

export interface SlaActorContext {
  readonly principal: Principal;
  readonly actorLabel: string;
  readonly requestId?: string | null;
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

export interface SlaOverview {
  readonly businessHours: BusinessHoursSchedule | null;
  readonly policies: readonly SlaPolicyItem[];
}

export interface SatisfactionSettings {
  readonly enabled: boolean;
  readonly delayMinutes?: number;
  readonly question?: string;
}

export const createSlaPolicySchema = z
  .object({
    name: z.string().trim().min(1).max(120),
    priority: z.enum(TICKET_PRIORITIES).nullable().optional(),
    firstResponseMinutes: z.number().int().min(1).max(MAX_SLA_MINUTES).nullable().optional(),
    resolutionMinutes: z.number().int().min(1).max(MAX_SLA_MINUTES).nullable().optional(),
    enabled: z.boolean().optional(),
  })
  .strict()
  .refine(
    (data) =>
      (typeof data.firstResponseMinutes === "number" && data.firstResponseMinutes > 0) ||
      (typeof data.resolutionMinutes === "number" && data.resolutionMinutes > 0),
    {
      message: "At least one of firstResponseMinutes or resolutionMinutes must be provided.",
    },
  );

export type CreateSlaPolicyInput = z.infer<typeof createSlaPolicySchema>;

export const updateSlaPolicySchema = z
  .object({
    name: z.string().trim().min(1).max(120).optional(),
    priority: z.enum(TICKET_PRIORITIES).nullable().optional(),
    firstResponseMinutes: z.number().int().min(1).max(MAX_SLA_MINUTES).nullable().optional(),
    resolutionMinutes: z.number().int().min(1).max(MAX_SLA_MINUTES).nullable().optional(),
    enabled: z.boolean().optional(),
  })
  .strict()
  .refine(
    (data) =>
      data.name !== undefined ||
      data.priority !== undefined ||
      data.firstResponseMinutes !== undefined ||
      data.resolutionMinutes !== undefined ||
      data.enabled !== undefined,
    { message: "At least one SLA policy field must be provided." },
  );

export type UpdateSlaPolicyInput = z.infer<typeof updateSlaPolicySchema>;

export const updateSatisfactionSettingsSchema = z
  .object({
    enabled: z.boolean().optional(),
    delayMinutes: z.number().int().min(0).max(MAX_SATISFACTION_DELAY_MINUTES).nullable().optional(),
    question: z.string().trim().min(1).max(500).nullable().optional(),
    promptText: z.string().trim().min(1).max(500).nullable().optional(),
  })
  .strict()
  .refine(
    (data) =>
      data.enabled !== undefined ||
      data.delayMinutes !== undefined ||
      data.question !== undefined ||
      data.promptText !== undefined,
    { message: "At least one satisfaction setting field must be provided." },
  );

export type UpdateSatisfactionSettingsInput = z.infer<typeof updateSatisfactionSettingsSchema>;

interface SlaPolicyDbRow {
  readonly id: string;
  readonly organization_id: string;
  readonly name: string;
  readonly priority: string | null;
  readonly first_response_minutes: number | null;
  readonly resolution_minutes: number | null;
  readonly enabled: number;
  readonly created_at: number;
  readonly updated_at: number;
}

function mapPolicyRow(row: SlaPolicyDbRow): SlaPolicyItem {
  const priority: TicketPriority | null =
    row.priority !== null && VALID_PRIORITY_SET.has(row.priority)
      ? (row.priority as TicketPriority)
      : null;

  return {
    id: row.id,
    organizationId: row.organization_id,
    name: row.name,
    priority,
    firstResponseMinutes: row.first_response_minutes,
    resolutionMinutes: row.resolution_minutes,
    enabled: row.enabled === 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function isValidCalendarDate(dateStr: string): boolean {
  if (!HOLIDAY_DATE_RE.test(dateStr)) {
    return false;
  }
  const year = Number(dateStr.slice(0, 4));
  const month = Number(dateStr.slice(5, 7));
  const day = Number(dateStr.slice(8, 10));
  if (month < 1 || month > 12 || day < 1 || day > 31) {
    return false;
  }
  const utc = new Date(Date.UTC(year, month - 1, day));
  return (
    utc.getUTCFullYear() === year && utc.getUTCMonth() + 1 === month && utc.getUTCDate() === day
  );
}

function assertValidIanaTimeZone(timeZone: string): void {
  try {
    new Intl.DateTimeFormat("en-US", { timeZone });
  } catch {
    throw new ValidationError(`Invalid IANA timeZone "${timeZone}".`, { timeZone });
  }
}

/**
 * Validates an `OrgBusinessHoursSetting` payload using `orgBusinessHoursSettingSchema` plus
 * IANA timezone and non-empty open window pre-validation via `addBusinessMinutesZoned`.
 */
export function validateBusinessHoursSetting(
  rawInput: unknown,
): OrgBusinessHoursSetting & { readonly enabled: boolean } {
  const parsed = orgBusinessHoursSettingSchema.parse(rawInput);
  const enabled = parsed.enabled ?? true;

  assertValidIanaTimeZone(parsed.timeZone);

  const seenDays = new Set<number>();
  for (const day of parsed.days) {
    if (seenDays.has(day.dayOfWeek)) {
      throw new ValidationError(`Duplicate dayOfWeek ${day.dayOfWeek} in business hours.`);
    }
    seenDays.add(day.dayOfWeek);
  }

  if (parsed.holidays !== undefined) {
    for (const holiday of parsed.holidays) {
      if (!isValidCalendarDate(holiday)) {
        throw new ValidationError(
          `Holiday "${holiday}" must be a valid calendar date in YYYY-MM-DD format.`,
        );
      }
    }
  }

  const schedule: BusinessHoursSchedule = {
    timeZone: parsed.timeZone,
    days: parsed.days,
    ...(parsed.holidays !== undefined ? { holidays: parsed.holidays } : {}),
  };

  // Pre-validate via `addBusinessMinutesZoned` whenever enabled (or when open days are supplied),
  // enforcing a valid IANA zone, valid day/overnight intervals, and a non-empty open window.
  const hasEnabledDay = parsed.days.some((d) => d.enabled);
  if (enabled || hasEnabledDay) {
    addBusinessMinutesZoned(schedule, REFERENCE_VALIDATION_EPOCH_MS, 1);
  }

  return {
    enabled,
    timeZone: parsed.timeZone,
    days: parsed.days,
    ...(parsed.holidays !== undefined ? { holidays: parsed.holidays } : {}),
  };
}

/**
 * Lists ordered SLA policies for an organization (`urgent`, `high`, `normal`, `low`, then default).
 */
export async function listSlaPolicies(
  d1: D1Database,
  organizationId: string,
): Promise<readonly SlaPolicyItem[]> {
  const res = await d1
    .prepare(
      `SELECT id, organization_id, name, priority, first_response_minutes,
              resolution_minutes, enabled, created_at, updated_at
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
  const validated = validateBusinessHoursSetting(rawInput);

  const upsertStmt = d1
    .prepare(
      `INSERT INTO organization_settings (organization_id, key, value, updated_by_user_id, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(organization_id, key) DO UPDATE SET
         value = excluded.value,
         updated_by_user_id = excluded.updated_by_user_id,
         updated_at = excluded.updated_at`,
    )
    .bind(
      actor.principal.organizationId,
      BUSINESS_HOURS_SETTING_KEY,
      JSON.stringify(validated),
      actor.principal.userId,
      nowMs,
    );

  const activityStmt = buildActivityLogStatement(d1, {
    organizationId: actor.principal.organizationId,
    actorUserId: actor.principal.userId,
    actorType: resolveActorType(actor.principal),
    actorLabel: actor.actorLabel,
    eventType: "sla.business_hours_updated",
    entityType: "organization_settings",
    entityId: BUSINESS_HOURS_SETTING_KEY,
    metadata: {
      enabled: validated.enabled,
      timeZone: validated.timeZone,
      openDaysCount: validated.days.filter((d) => d.enabled).length,
      holidaysCount: validated.holidays?.length ?? 0,
    },
    requestId: actor.requestId,
    createdAt: nowMs,
  }).statement;

  await d1.batch([upsertStmt, activityStmt]);
  return validated;
}

/**
 * Creates a priority-specific or default (`priority: null`) SLA policy, cleanly translating
 * BOTH partial unique index violations (`sla_policies_org_priority_uq` and
 * `sla_policies_org_default_uq`) into `409 conflict`.
 */
export async function createSlaPolicy(
  d1: D1Database,
  actor: SlaActorContext,
  rawInput: unknown,
  nowMs: number = Date.now(),
): Promise<SlaPolicyItem> {
  const input = createSlaPolicySchema.parse(rawInput);
  const id = generateId(ID_PREFIXES.slaPolicy);
  const priority: TicketPriority | null = input.priority ?? null;
  const firstResponseMinutes = input.firstResponseMinutes ?? null;
  const resolutionMinutes = input.resolutionMinutes ?? null;
  const enabled = input.enabled ?? true;

  const insertStmt = d1
    .prepare(
      `INSERT INTO sla_policies (
         id, organization_id, name, priority, first_response_minutes,
         resolution_minutes, enabled, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      actor.principal.organizationId,
      input.name,
      priority,
      firstResponseMinutes,
      resolutionMinutes,
      enabled ? 1 : 0,
      nowMs,
      nowMs,
    );

  const activityStmt = buildActivityLogStatement(d1, {
    organizationId: actor.principal.organizationId,
    actorUserId: actor.principal.userId,
    actorType: resolveActorType(actor.principal),
    actorLabel: actor.actorLabel,
    eventType: "sla.policy_created",
    entityType: "sla_policy",
    entityId: id,
    metadata: {
      policyId: id,
      priority,
      firstResponseMinutes,
      resolutionMinutes,
      enabled,
    },
    requestId: actor.requestId,
    createdAt: nowMs,
  }).statement;

  try {
    await d1.batch([insertStmt, activityStmt]);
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

  return {
    id,
    organizationId: actor.principal.organizationId,
    name: input.name,
    priority,
    firstResponseMinutes,
    resolutionMinutes,
    enabled,
    createdAt: nowMs,
    updatedAt: nowMs,
  };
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

  const existing = await d1
    .prepare(
      `SELECT id, organization_id, name, priority, first_response_minutes,
              resolution_minutes, enabled, created_at, updated_at
       FROM sla_policies
       WHERE organization_id = ? AND id = ?
       LIMIT 1`,
    )
    .bind(actor.principal.organizationId, policyId)
    .first<SlaPolicyDbRow>();

  if (!existing) {
    throw new NotFoundError("SLA policy not found.");
  }

  const nextName = input.name ?? existing.name;
  const nextPriority: TicketPriority | null =
    input.priority !== undefined
      ? input.priority
      : existing.priority !== null && VALID_PRIORITY_SET.has(existing.priority)
        ? (existing.priority as TicketPriority)
        : null;
  const nextFirstResponseMinutes =
    input.firstResponseMinutes !== undefined
      ? input.firstResponseMinutes
      : existing.first_response_minutes;
  const nextResolutionMinutes =
    input.resolutionMinutes !== undefined ? input.resolutionMinutes : existing.resolution_minutes;
  const nextEnabled = input.enabled !== undefined ? input.enabled : existing.enabled === 1;

  if (nextFirstResponseMinutes === null && nextResolutionMinutes === null) {
    throw new ValidationError(
      "At least one of firstResponseMinutes or resolutionMinutes must be set.",
    );
  }

  try {
    const res = await d1
      .prepare(
        `UPDATE sla_policies
         SET name = ?,
             priority = ?,
             first_response_minutes = ?,
             resolution_minutes = ?,
             enabled = ?,
             updated_at = ?
         WHERE organization_id = ? AND id = ?`,
      )
      .bind(
        nextName,
        nextPriority,
        nextFirstResponseMinutes,
        nextResolutionMinutes,
        nextEnabled ? 1 : 0,
        nowMs,
        actor.principal.organizationId,
        policyId,
      )
      .run();

    assertSingleRowChanged(res, () => new NotFoundError("SLA policy not found."));
  } catch (err: unknown) {
    if (isUniqueConstraintError(err)) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        nextPriority === null
          ? "A default SLA policy already exists for this organization."
          : `An SLA policy for priority "${nextPriority}" already exists for this organization.`,
      );
    }
    throw err;
  }

  await recordActivity(d1, {
    organizationId: actor.principal.organizationId,
    actorUserId: actor.principal.userId,
    actorType: resolveActorType(actor.principal),
    actorLabel: actor.actorLabel,
    eventType: "sla.policy_updated",
    entityType: "sla_policy",
    entityId: policyId,
    metadata: {
      policyId,
      priority: nextPriority,
      firstResponseMinutes: nextFirstResponseMinutes,
      resolutionMinutes: nextResolutionMinutes,
      enabled: nextEnabled,
    },
    requestId: actor.requestId,
    createdAt: nowMs,
  });

  return {
    id: existing.id,
    organizationId: existing.organization_id,
    name: nextName,
    priority: nextPriority,
    firstResponseMinutes: nextFirstResponseMinutes,
    resolutionMinutes: nextResolutionMinutes,
    enabled: nextEnabled,
    createdAt: existing.created_at,
    updatedAt: nowMs,
  };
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
  const deleted = await d1
    .prepare("DELETE FROM sla_policies WHERE organization_id = ? AND id = ? RETURNING id")
    .bind(actor.principal.organizationId, policyId)
    .first<{ id: string }>();

  if (!deleted) {
    throw new NotFoundError("SLA policy not found.");
  }

  await recordActivity(d1, {
    organizationId: actor.principal.organizationId,
    actorUserId: actor.principal.userId,
    actorType: resolveActorType(actor.principal),
    actorLabel: actor.actorLabel,
    eventType: "sla.policy_deleted",
    entityType: "sla_policy",
    entityId: policyId,
    metadata: { policyId },
    requestId: actor.requestId,
    createdAt: nowMs,
  });

  return { ok: true, deletedId: policyId };
}

function parseSatisfactionSettingsRow(rawValue: string | undefined): SatisfactionSettings {
  if (!rawValue) {
    return { enabled: false };
  }
  try {
    const parsed: unknown = JSON.parse(rawValue);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { enabled: false };
    }
    const obj = parsed as Record<string, unknown>;
    const enabled = obj.enabled === true;
    const delayMinutes =
      typeof obj.delayMinutes === "number" &&
      Number.isSafeInteger(obj.delayMinutes) &&
      obj.delayMinutes >= 0 &&
      obj.delayMinutes <= MAX_SATISFACTION_DELAY_MINUTES
        ? obj.delayMinutes
        : undefined;
    const rawQuestion =
      typeof obj.question === "string" && obj.question.trim().length > 0
        ? obj.question.trim()
        : typeof obj.promptText === "string" && obj.promptText.trim().length > 0
          ? obj.promptText.trim()
          : undefined;

    return {
      enabled,
      ...(delayMinutes !== undefined ? { delayMinutes } : {}),
      ...(rawQuestion !== undefined ? { question: rawQuestion } : {}),
    };
  } catch {
    return { enabled: false };
  }
}

/**
 * Reads organization CSAT satisfaction settings from `organization_settings` (`key = 'satisfaction'`).
 */
export async function getSatisfactionSettings(
  d1: D1Database,
  organizationId: string,
): Promise<SatisfactionSettings> {
  const row = await d1
    .prepare(
      "SELECT value FROM organization_settings WHERE organization_id = ? AND key = ? LIMIT 1",
    )
    .bind(organizationId, SATISFACTION_SETTING_KEY)
    .first<{ value: string }>();

  return parseSatisfactionSettingsRow(row?.value);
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

  const nextEnabled = input.enabled ?? current.enabled;
  const nextDelayMinutes =
    input.delayMinutes === null
      ? undefined
      : input.delayMinutes !== undefined
        ? input.delayMinutes
        : current.delayMinutes;

  const incomingQuestion = input.question !== undefined ? input.question : input.promptText;
  const nextQuestion =
    incomingQuestion === null
      ? undefined
      : incomingQuestion !== undefined
        ? incomingQuestion
        : current.question;

  const storedPayload = {
    enabled: nextEnabled,
    ...(nextDelayMinutes !== undefined ? { delayMinutes: nextDelayMinutes } : {}),
    ...(nextQuestion !== undefined ? { question: nextQuestion, promptText: nextQuestion } : {}),
  };

  const upsertStmt = d1
    .prepare(
      `INSERT INTO organization_settings (organization_id, key, value, updated_by_user_id, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(organization_id, key) DO UPDATE SET
         value = excluded.value,
         updated_by_user_id = excluded.updated_by_user_id,
         updated_at = excluded.updated_at`,
    )
    .bind(
      actor.principal.organizationId,
      SATISFACTION_SETTING_KEY,
      JSON.stringify(storedPayload),
      actor.principal.userId,
      nowMs,
    );

  const activityStmt = buildActivityLogStatement(d1, {
    organizationId: actor.principal.organizationId,
    actorUserId: actor.principal.userId,
    actorType: resolveActorType(actor.principal),
    actorLabel: actor.actorLabel,
    eventType: "satisfaction.settings_updated",
    entityType: "organization_settings",
    entityId: SATISFACTION_SETTING_KEY,
    metadata: {
      enabled: nextEnabled,
      ...(nextDelayMinutes !== undefined ? { delayMinutes: nextDelayMinutes } : {}),
      hasQuestion: nextQuestion !== undefined,
    },
    requestId: actor.requestId,
    createdAt: nowMs,
  }).statement;

  await d1.batch([upsertStmt, activityStmt]);

  return {
    enabled: nextEnabled,
    ...(nextDelayMinutes !== undefined ? { delayMinutes: nextDelayMinutes } : {}),
    ...(nextQuestion !== undefined ? { question: nextQuestion } : {}),
  };
}
