// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import * as z from "zod";
import {
  addBusinessMinutesZoned,
  applySnooze,
  applyWake,
  evaluateSla,
  MAX_BUSINESS_HOLIDAYS,
  transitionTicket,
  type BusinessHoursDay,
  type BusinessHoursSchedule,
  type TicketSlaState,
} from "../../core";
import { camelRow, type DbRow } from "../../db/rows";
import { sanitizeLogPayload } from "../../security";
import {
  TICKET_PRIORITIES,
  type SlaKind,
  type SlaState,
  type TicketPriority,
  type TicketStatus,
} from "../../shared/types";
import { columnName, query, queryAll, type Query, type SqlCondition, type SqlValue } from "./batch";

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

export interface SnoozeState {
  readonly snoozedUntil: number | null;
  readonly snoozeStartedAt: number | null;
  readonly snoozedTotalMs: number;
}

/** Banks the time a ticket has been asleep, so that its SLA deadlines move by as much. */
function bankSnooze(current: SnoozeState, nowMs: number) {
  return applyWake(
    { snoozeStartedAt: current.snoozeStartedAt, snoozedTotalMin: current.snoozedTotalMs },
    nowMs,
  );
}

/** The SLA targets a ticket was given. */
export interface SlaDeadlines {
  readonly firstResponseDueAt: number | null;
  readonly resolutionDueAt: number | null;
  readonly nextSlaDueAt: number | null;
  readonly slaState: SlaState;
}

/**
 * Ticket fields that put a ticket to sleep; re-snoozing banks the pause so far. The policies may
 * have changed since the targets were set, and a snooze only pauses those the ticket has.
 */
export function planSnooze(
  current: SnoozeState & SlaDeadlines,
  untilMs: number,
  nowMs: number,
): SnoozeState & SlaDeadlines {
  const clock = applySnooze(bankSnooze(current, nowMs), nowMs);
  const bankedMs = clock.snoozedTotalMin - current.snoozedTotalMs;
  const postpone = (dueAt: number | null) => (dueAt === null ? null : dueAt + bankedMs);
  return {
    snoozedUntil: untilMs,
    snoozeStartedAt: clock.snoozeStartedAt,
    snoozedTotalMs: clock.snoozedTotalMin,
    firstResponseDueAt: postpone(current.firstResponseDueAt),
    resolutionDueAt: postpone(current.resolutionDueAt),
    nextSlaDueAt: postpone(current.nextSlaDueAt),
    slaState: current.slaState === "none" ? "none" : "ok",
  };
}

/** Ticket fields that end a snooze. */
export function planWake(
  current: SnoozeState,
  nowMs: number,
): SnoozeState & { readonly snoozeReason: null } {
  return {
    snoozedUntil: null,
    snoozeStartedAt: null,
    snoozeReason: null,
    snoozedTotalMs: bankSnooze(current, nowMs).snoozedTotalMin,
  };
}

/**
 * Ticket fields changed by moving a ticket to `nextStatus`: the canonical timestamps plus, because a
 * resolved or closed ticket cannot stay snoozed, the end of its snooze.
 */
export function planStatusChange(
  current: TicketStatusTimestampInput & SnoozeState,
  nextStatus: TicketStatus,
  nowMs: number,
): { readonly status: TicketStatus } & Partial<
  TicketStatusTimestamps & ReturnType<typeof planWake>
> {
  const isTerminal = nextStatus === "resolved" || nextStatus === "closed";
  return {
    status: nextStatus,
    ...(nextStatus !== current.status ? computeStatusTimestamps(current, nextStatus, nowMs) : {}),
    ...(isTerminal && current.snoozedUntil !== null ? planWake(current, nowMs) : {}),
  };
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

export interface ComputedSlaTargets extends SlaDeadlines {
  readonly slaPolicyId: string | null;
  readonly nextSlaKind: SlaKind | null;
  readonly slaBreachNotifiedAt: null;
}

function toUnixSec(ms: number | null): number | null {
  if (ms === null) {
    return null;
  }
  return Math.max(0, Math.floor(ms / 1_000));
}

/**
 * Deadline `minutes` of working time after `startMs`, or `null` when the policy sets no such target.
 * A schedule too sparse to fit the minutes within the calculator's horizon also yields `null`: a
 * ticket without a deadline is better than mail or an API call failing on workspace settings.
 */
function computeDueAt(
  organizationId: string,
  businessHours: BusinessHoursSchedule | null,
  startMs: number,
  minutes: number | null,
): number | null {
  if (minutes === null || minutes <= 0) {
    return null;
  }
  if (businessHours === null) {
    return startMs + minutes * MS_PER_MINUTE;
  }
  try {
    return addBusinessMinutesZoned(businessHours, startMs, minutes);
  } catch (err: unknown) {
    console.error(
      sanitizeLogPayload({
        event: "sla_deadline_uncomputable",
        organizationId,
        minutes,
        error: err,
      }),
    );
    return null;
  }
}

/**
 * Parses the stored `business_hours` setting into an IANA schedule. Returns `null` when absent,
 * disabled (`enabled: false`), or having zero open working minutes (meaning 24/7 calendar-time SLA
 * deadlines apply).
 */
function parseOrgBusinessHours(
  organizationId: string,
  value: string | undefined,
): BusinessHoursSchedule | null {
  if (value === undefined) {
    return null;
  }
  try {
    const parsed = orgBusinessHoursSettingSchema.safeParse(JSON.parse(value));
    if (!parsed.success || parsed.data.enabled === false) {
      return null;
    }
    const { timeZone, days, holidays } = parsed.data;
    const hasOpenDay = days.some(
      (d) => d.enabled && d.startMinute !== d.endMinute && d.startMinute < 1_440,
    );
    return hasOpenDay ? { timeZone, days, ...(holidays !== undefined ? { holidays } : {}) } : null;
  } catch (err: unknown) {
    console.error(
      sanitizeLogPayload({ event: "business_hours_parse_failed", organizationId, error: err }),
    );
    return null;
  }
}

function businessHoursQuery(d1: D1Database, organizationId: string): Query<{ value: string }> {
  return query(
    d1,
    "SELECT value FROM organization_settings WHERE organization_id = ? AND key = ? LIMIT 1",
    organizationId,
    BUSINESS_HOURS_SETTING_KEY,
  );
}

/** Loads the organization's business-hours schedule (see `parseOrgBusinessHours`). */
export async function loadOrgBusinessHours(
  d1: D1Database,
  organizationId: string,
): Promise<BusinessHoursSchedule | null> {
  const row = await businessHoursQuery(d1, organizationId).first<{ value: string }>();
  return parseOrgBusinessHours(organizationId, row?.value);
}

type SlaPolicyRow = Omit<DbRow<SlaPolicyRecord>, "priority"> & { readonly priority: string | null };

/** Enabled policies of an organization: at most one per priority plus one default (unique indexes). */
export function slaPoliciesQuery(d1: D1Database, organizationId: string): Query<SlaPolicyRow> {
  return query(
    d1,
    `SELECT id, organization_id, name, priority, first_response_minutes, resolution_minutes, enabled
     FROM sla_policies
     WHERE organization_id = ? AND enabled = 1
     LIMIT 10`,
    organizationId,
  );
}

/** Everything needed to compute SLA targets for any ticket of one organization. */
export interface SlaContext {
  readonly businessHours: BusinessHoursSchedule | null;
  readonly policies: readonly SlaPolicyRecord[];
}

export function parseSlaContext(
  organizationId: string,
  businessHoursValue: string | undefined,
  policyRows: readonly SlaPolicyRow[],
): SlaContext {
  return {
    businessHours: parseOrgBusinessHours(organizationId, businessHoursValue),
    policies: policyRows.map((row) => ({
      ...camelRow(row),
      priority: VALID_PRIORITY_SET.has(row.priority ?? "")
        ? (row.priority as TicketPriority)
        : null,
      enabled: row.enabled === 1,
    })),
  };
}

/** Queries behind an `SlaContext`, for callers that fold them into a larger read batch. */
export function slaContextQueries(d1: D1Database, organizationId: string) {
  return {
    hours: businessHoursQuery(d1, organizationId),
    policies: slaPoliciesQuery(d1, organizationId),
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
): ComputedSlaTargets {
  const baseStartMs = ticket.createdAt + Math.max(0, ticket.snoozedTotalMs);
  const dueAt = (minutes: number | null) =>
    policy?.enabled
      ? computeDueAt(policy.organizationId, businessHours, baseStartMs, minutes)
      : null;
  const firstResponseDueAt = dueAt(policy?.firstResponseMinutes ?? null);
  const resolutionDueAt = dueAt(policy?.resolutionMinutes ?? null);

  if (!policy || (firstResponseDueAt === null && resolutionDueAt === null)) {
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

  let slaState: SlaState;

  if (isTerminal || isActivelySnoozed || nextSlaDueAt === null) {
    slaState = "ok";
  } else if (evalResult !== "ok" || nextSlaDueAt < nowMs) {
    slaState = "breached";
  } else if (nextSlaDueAt - nowMs <= DEFAULT_SLA_DUE_SOON_MS) {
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

/**
 * SLA targets of a ticket under its exact priority policy, falling back to the default policy.
 * `slaBreachNotifiedAt` mirrors `breachNoticeSql` when the ticket's current target is known.
 */
export function computeContextSlaTargets(
  context: SlaContext,
  ticket: TicketSlaInput & {
    readonly priority: TicketPriority;
    readonly nextSlaKind?: SlaKind | null;
  },
  nowMs: number,
): Omit<ComputedSlaTargets, "slaBreachNotifiedAt"> & {
  readonly slaBreachNotifiedAt: number | null;
} {
  const policy =
    context.policies.find((p) => p.priority === ticket.priority) ??
    context.policies.find((p) => p.priority === null) ??
    null;
  const targets = computeTicketSlaTargets(policy, context.businessHours, ticket, nowMs);
  const isKnownBreach =
    targets.slaState === "breached" && targets.nextSlaKind === ticket.nextSlaKind;
  return isKnownBreach ? { ...targets, slaBreachNotifiedAt: ticket.slaBreachNotifiedAt } : targets;
}

/**
 * SQL for the new `sla_breach_notified_at` when a ticket's targets are rewritten. One breach must
 * alert once, so the notice stays while the same kind of target is missed, even if a pause moved its
 * deadline; any other outcome clears it. This lives in SQL because cron stamps the notice without bumping the ticket
 * version. The arguments are SQL expressions for the new target.
 */
export function breachNoticeSql(slaState: string, nextSlaKind: string) {
  return `CASE WHEN ${slaState} = 'breached'
      AND tickets.next_sla_kind IS ${nextSlaKind}
    THEN tickets.sla_breach_notified_at END`;
}

/** `SET` list for the given ticket fields; `slaBreachNotifiedAt` follows `breachNoticeSql`. */
export function buildTicketSetClause(fields: object): SqlCondition {
  const values = fields as Readonly<Record<string, SqlValue>>;
  const assignments: string[] = [];
  const params: SqlValue[] = [];
  for (const [field, value] of Object.entries(values)) {
    if (field === "slaBreachNotifiedAt") {
      assignments.push(`sla_breach_notified_at = ${breachNoticeSql("?", "?")}`);
      params.push(values.slaState ?? null, values.nextSlaKind ?? null);
    } else {
      assignments.push(`${columnName(field)} = ?`);
      params.push(value);
    }
  }
  return { sql: assignments.join(", "), params };
}

export interface RefreshTicketTargetsInput extends TicketSlaInput {
  readonly id: string;
  readonly priority: TicketPriority;
}

/**
 * Loads org business hours + SLA policies, computes fresh targets via `computeTicketSlaTargets`, and
 * persists them onto `tickets`.
 */
export async function refreshTicketTargets(
  d1: D1Database,
  organizationId: string,
  ticket: RefreshTicketTargetsInput,
  nowMs: number = Date.now(),
): Promise<ComputedSlaTargets> {
  const { hours, policies } = await queryAll(d1, slaContextQueries(d1, organizationId));
  const context = parseSlaContext(organizationId, hours[0]?.value, policies);
  const targets = {
    ...computeContextSlaTargets(context, ticket, nowMs),
    slaBreachNotifiedAt: null,
  };
  const set = buildTicketSetClause({ ...targets, updatedAt: nowMs });
  await query(
    d1,
    `UPDATE tickets SET ${set.sql} WHERE organization_id = ? AND id = ?`,
    ...set.params,
    organizationId,
    ticket.id,
  ).run();
  return targets;
}
