// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import * as z from "zod";
import {
  addBusinessMinutesZoned,
  evaluateSla,
  MAX_BUSINESS_HOLIDAYS,
  transitionTicket,
  type BusinessHoursDay,
  type BusinessHoursSchedule,
  type TicketSlaState,
} from "../../core";
import { sanitizeLogPayload } from "../../security";
import {
  TICKET_PRIORITIES,
  type SlaKind,
  type SlaState,
  type TicketPriority,
  type TicketStatus,
} from "../../shared/types";

export const BUSINESS_HOURS_SETTING_KEY = "business_hours";
export const DEFAULT_SLA_DUE_SOON_MS = 30 * 60_000; // 30 minutes
const MS_PER_MINUTE = 60_000;
const HOLIDAY_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

const VALID_PRIORITY_SET = new Set<string>(TICKET_PRIORITIES);

const businessHoursDaySettingSchema: z.ZodType<BusinessHoursDay> = z
  .object({
    dayOfWeek: z.union([
      z.literal(0),
      z.literal(1),
      z.literal(2),
      z.literal(3),
      z.literal(4),
      z.literal(5),
      z.literal(6),
    ]),
    enabled: z.boolean(),
    startMinute: z.number().int().min(0).max(1_440),
    endMinute: z.number().int().min(0).max(1_440),
  })
  .strict();

export const orgBusinessHoursSettingSchema = z
  .object({
    enabled: z.boolean().optional(),
    timeZone: z.string().min(1).max(128),
    days: z.array(businessHoursDaySettingSchema).max(7),
    holidays: z.array(z.string().regex(HOLIDAY_DATE_RE)).max(MAX_BUSINESS_HOLIDAYS).optional(),
  })
  .strict();

export type OrgBusinessHoursSetting = z.infer<typeof orgBusinessHoursSettingSchema>;

export interface SlaPolicyRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly name: string;
  readonly priority: TicketPriority | null;
  readonly firstResponseMinutes: number | null;
  readonly resolutionMinutes: number | null;
  readonly enabled: boolean;
}

export interface TicketStatusTimestampInput {
  readonly status: TicketStatus;
  readonly resolvedAt: number | null;
  readonly closedAt: number | null;
  readonly waitingSince: number | null;
}

export interface TicketStatusTimestamps {
  readonly resolvedAt: number | null;
  readonly closedAt: number | null;
  readonly waitingSince: number | null;
}

/**
 * Canonical pure ticket status timestamp transition rule (Spec 01 §3.1).
 * Shared by single `PATCH`, bulk updates, agent reply handoff, and automation `set_status`:
 * - `resolved`: preserves `resolvedAt` if already `resolved`, else stamps `nowMs`; clears `closedAt` & `waitingSince`.
 * - `closed`: preserves existing `resolvedAt`; stamps `closedAt = nowMs`; clears `waitingSince`.
 * - `waiting_customer`: preserves `waitingSince` if set, else stamps `nowMs`; clears `resolvedAt` & `closedAt`.
 * - `open` | `pending`: clears `resolvedAt`, `closedAt`, `waitingSince`.
 */
export function computeStatusTimestamps(
  current: TicketStatusTimestampInput,
  nextStatus: TicketStatus,
  nowMs: number,
): TicketStatusTimestamps {
  switch (nextStatus) {
    case "resolved":
      return {
        resolvedAt:
          current.status === "resolved" && current.resolvedAt !== null ? current.resolvedAt : nowMs,
        closedAt: null,
        waitingSince: null,
      };
    case "closed":
      return {
        resolvedAt: current.resolvedAt,
        closedAt: nowMs,
        waitingSince: null,
      };
    case "waiting_customer":
      return {
        resolvedAt: null,
        closedAt: null,
        waitingSince: current.waitingSince ?? nowMs,
      };
    case "open":
    case "pending":
      return {
        resolvedAt: null,
        closedAt: null,
        waitingSince: null,
      };
  }
}

export interface TicketSlaInput {
  readonly status: TicketStatus;
  readonly createdAt: number;
  readonly snoozedTotalMs: number;
  readonly snoozedUntil: number | null;
  readonly firstResponseAt: number | null;
  readonly resolvedAt: number | null;
  readonly slaBreachNotifiedAt: number | null;
}

export interface ComputedSlaTargets {
  readonly slaPolicyId: string | null;
  readonly firstResponseDueAt: number | null;
  readonly resolutionDueAt: number | null;
  readonly nextSlaDueAt: number | null;
  readonly nextSlaKind: SlaKind | null;
  readonly slaState: SlaState;
  readonly slaBreachNotifiedAt: null;
}

export interface ComputeSlaTargetsOptions {
  readonly dueSoonWindowMs?: number;
}

function toUnixSec(ms: number | null): number | null {
  if (ms === null) {
    return null;
  }
  return Math.max(0, Math.floor(ms / 1_000));
}

function addSlaMinutes(
  businessHours: BusinessHoursSchedule | null,
  startMs: number,
  minutes: number,
): number {
  if (businessHours !== null) {
    const cleanSchedule: BusinessHoursSchedule = {
      timeZone: businessHours.timeZone,
      days: businessHours.days,
      ...(businessHours.holidays !== undefined ? { holidays: businessHours.holidays } : {}),
    };
    return addBusinessMinutesZoned(cleanSchedule, startMs, minutes);
  }
  return startMs + minutes * MS_PER_MINUTE;
}

/**
 * Loads the organization's enabled IANA business-hours schedule from `organization_settings`.
 * Returns `null` when absent, disabled (`enabled: false`), or having zero open working minutes
 * (meaning 24/7 calendar-time SLA deadlines apply).
 */
export async function loadOrgBusinessHours(
  d1: D1Database,
  organizationId: string,
): Promise<BusinessHoursSchedule | null> {
  const row = await d1
    .prepare(
      "SELECT value FROM organization_settings WHERE organization_id = ? AND key = ? LIMIT 1",
    )
    .bind(organizationId, BUSINESS_HOURS_SETTING_KEY)
    .first<{ value: string }>();

  if (!row) {
    return null;
  }

  try {
    const raw: unknown = JSON.parse(row.value);
    const parsed = orgBusinessHoursSettingSchema.safeParse(raw);
    if (!parsed.success) {
      return null;
    }
    if (parsed.data.enabled === false) {
      return null;
    }
    const hasOpenDay = parsed.data.days.some(
      (d) => d.enabled && d.startMinute !== d.endMinute && d.startMinute < 1_440,
    );
    if (!hasOpenDay) {
      return null;
    }
    return {
      timeZone: parsed.data.timeZone,
      days: parsed.data.days,
      ...(parsed.data.holidays !== undefined ? { holidays: parsed.data.holidays } : {}),
    };
  } catch (err: unknown) {
    console.error(
      sanitizeLogPayload({
        event: "business_hours_parse_failed",
        organizationId,
        error: err,
      }),
    );
    return null;
  }
}

interface SlaPolicyDbRow {
  readonly id: string;
  readonly organization_id: string;
  readonly name: string;
  readonly priority: string | null;
  readonly first_response_minutes: number | null;
  readonly resolution_minutes: number | null;
  readonly enabled: number;
}

/**
 * Resolves the highest-precedence enabled SLA policy for `(organizationId, priority)`:
 * exact priority match first, falling back to the default policy (`priority IS NULL`).
 */
export async function resolveMatchingSlaPolicy(
  d1: D1Database,
  organizationId: string,
  priority: TicketPriority,
): Promise<SlaPolicyRecord | null> {
  const res = await d1
    .prepare(
      `SELECT id, organization_id, name, priority, first_response_minutes, resolution_minutes, enabled
       FROM sla_policies
       WHERE organization_id = ?
         AND enabled = 1
         AND (priority = ? OR priority IS NULL)
       LIMIT 2`,
    )
    .bind(organizationId, priority)
    .all<SlaPolicyDbRow>();

  const rows = res.results;
  if (rows.length === 0) {
    return null;
  }

  const exact = rows.find((r) => r.priority === priority);
  const chosen = exact ?? rows.find((r) => r.priority === null) ?? null;
  if (!chosen) {
    return null;
  }

  const normalizedPriority: TicketPriority | null =
    chosen.priority !== null && VALID_PRIORITY_SET.has(chosen.priority)
      ? (chosen.priority as TicketPriority)
      : null;

  return {
    id: chosen.id,
    organizationId: chosen.organization_id,
    name: chosen.name,
    priority: normalizedPriority,
    firstResponseMinutes: chosen.first_response_minutes,
    resolutionMinutes: chosen.resolution_minutes,
    enabled: chosen.enabled === 1,
  };
}

/**
 * Pure dual-target SLA target & state calculation (Spec 01 §3.4).
 * - Computes `firstResponseDueAt` and `resolutionDueAt` from `createdAt + snoozedTotalMs` (never `nowMs`)
 *   via `addBusinessMinutesZoned` (when business hours enabled) or 24/7 minutes.
 * - Unifies `nextSlaDueAt` / `nextSlaKind` so resolution targets are never shadowed after first response.
 * - Delegates state refresh & breach evaluation to Bend 2 `transitionTicket` + `evaluateSla`,
 *   always resetting `slaBreachNotifiedAt` to `null` on target refresh.
 */
export function computeTicketSlaTargets(
  policy: SlaPolicyRecord | null,
  businessHours: BusinessHoursSchedule | null,
  ticket: TicketSlaInput,
  nowMs: number,
  options: ComputeSlaTargetsOptions = {},
): ComputedSlaTargets {
  const hasFrt =
    policy !== null &&
    policy.enabled &&
    policy.firstResponseMinutes !== null &&
    policy.firstResponseMinutes > 0;
  const hasRes =
    policy !== null &&
    policy.enabled &&
    policy.resolutionMinutes !== null &&
    policy.resolutionMinutes > 0;

  if (!policy || (!hasFrt && !hasRes)) {
    return {
      slaPolicyId: null,
      firstResponseDueAt: null,
      resolutionDueAt: null,
      nextSlaDueAt: null,
      nextSlaKind: null,
      slaState: "none",
      slaBreachNotifiedAt: null,
    };
  }

  const baseStartMs = ticket.createdAt + Math.max(0, ticket.snoozedTotalMs);
  const firstResponseDueAt = hasFrt
    ? addSlaMinutes(businessHours, baseStartMs, policy.firstResponseMinutes as number)
    : null;
  const resolutionDueAt = hasRes
    ? addSlaMinutes(businessHours, baseStartMs, policy.resolutionMinutes as number)
    : null;

  const isTerminal = ticket.status === "resolved" || ticket.status === "closed";
  let nextSlaDueAt: number | null = null;
  let nextSlaKind: SlaKind | null = null;

  if (!isTerminal) {
    if (ticket.firstResponseAt === null && firstResponseDueAt !== null) {
      nextSlaDueAt = firstResponseDueAt;
      nextSlaKind = "first_response";
    } else if (resolutionDueAt !== null) {
      nextSlaDueAt = resolutionDueAt;
      nextSlaKind = "resolution";
    }
  }

  const isActivelySnoozed = ticket.snoozedUntil !== null && ticket.snoozedUntil > nowMs;
  const initialBendState: TicketSlaState = {
    status: ticket.status,
    snoozedUntil: isActivelySnoozed ? toUnixSec(ticket.snoozedUntil) : null,
    firstResponseAt: toUnixSec(ticket.firstResponseAt),
    resolvedAt: toUnixSec(ticket.resolvedAt),
    firstResponseDueAt: toUnixSec(firstResponseDueAt),
    resolutionDueAt: toUnixSec(resolutionDueAt),
    breachNotified: ticket.slaBreachNotifiedAt !== null,
  };

  // Run Bend 2 `OnTargetsRefreshed` transition (which provably resets `breachNotified = false`).
  const refreshedState = transitionTicket(initialBendState, {
    type: "targets_refreshed",
    firstResponseDueAt: toUnixSec(firstResponseDueAt),
    resolutionDueAt: toUnixSec(resolutionDueAt),
  });
  const evalResult = evaluateSla(refreshedState, toUnixSec(nowMs) ?? 0);

  const dueSoonWindowMs = options.dueSoonWindowMs ?? DEFAULT_SLA_DUE_SOON_MS;
  let slaState: SlaState;

  if (isTerminal || isActivelySnoozed || nextSlaDueAt === null) {
    slaState = "ok";
  } else if (evalResult !== "ok" || nextSlaDueAt < nowMs) {
    slaState = "breached";
  } else if (nextSlaDueAt - nowMs <= dueSoonWindowMs) {
    slaState = "due_soon";
  } else {
    slaState = "ok";
  }

  return {
    slaPolicyId: policy.id,
    firstResponseDueAt,
    resolutionDueAt,
    nextSlaDueAt,
    nextSlaKind,
    slaState,
    slaBreachNotifiedAt: null,
  };
}

export interface RefreshTicketTargetsInput extends TicketSlaInput {
  readonly id: string;
  readonly priority: TicketPriority;
}

/**
 * Loads org business hours + matching SLA policy, computes fresh targets via `computeTicketSlaTargets`,
 * and persists them onto `tickets` (resetting `sla_breach_notified_at = NULL`).
 */
export async function refreshTicketTargets(
  d1: D1Database,
  organizationId: string,
  ticket: RefreshTicketTargetsInput,
  nowMs: number = Date.now(),
  options?: ComputeSlaTargetsOptions,
): Promise<ComputedSlaTargets> {
  const [businessHours, policy] = await Promise.all([
    loadOrgBusinessHours(d1, organizationId),
    resolveMatchingSlaPolicy(d1, organizationId, ticket.priority),
  ]);

  const targets = computeTicketSlaTargets(policy, businessHours, ticket, nowMs, options);

  await d1
    .prepare(
      `UPDATE tickets
       SET sla_policy_id = ?,
           first_response_due_at = ?,
           resolution_due_at = ?,
           next_sla_due_at = ?,
           next_sla_kind = ?,
           sla_state = ?,
           sla_breach_notified_at = NULL,
           updated_at = ?
       WHERE organization_id = ? AND id = ?`,
    )
    .bind(
      targets.slaPolicyId,
      targets.firstResponseDueAt,
      targets.resolutionDueAt,
      targets.nextSlaDueAt,
      targets.nextSlaKind,
      targets.slaState,
      nowMs,
      organizationId,
      ticket.id,
    )
    .run();

  return targets;
}
