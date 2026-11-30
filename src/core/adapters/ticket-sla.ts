// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import * as z from "zod";
import ticketSlaKernel from "../generated/ticket_sla.mjs";
import type {
  MsgKind as BendMsgKind,
  QueueKind as BendQueueKind,
  QueueTicketView as BendQueueTicketView,
  RuleRunRecord as BendRuleRunRecord,
  SlaClock as BendSlaClock,
  SlaEval as BendSlaEval,
  TicketEvent as BendTicketEvent,
  TicketState as BendTicketState,
  TicketStatus as BendTicketStatus,
  WeekSchedule as BendWeekSchedule,
} from "../generated/types.d.ts";
import {
  AdapterValidationError,
  assertNat,
  BEND_NAT_MAX,
  fromBendList,
  fromBendMaybe,
  IdCanonicalizer,
  MAX_RULE_RUNS,
  MAX_RULES,
  natSchema,
  nonEmptyStringSchema,
  parseStrict,
  toBendList,
  toBendMaybe,
  u32Schema,
} from "./marshal";

export const TICKET_LIFECYCLE_STATUSES = [
  "open",
  "pending",
  "waiting_customer",
  "resolved",
  "closed",
] as const;
export type TicketLifecycleStatus = (typeof TICKET_LIFECYCLE_STATUSES)[number];

export const TICKET_MSG_KINDS = ["customer_msg", "agent_public_reply", "internal_note"] as const;
export type TicketMsgKind = (typeof TICKET_MSG_KINDS)[number];

export type SlaEvalResult =
  "ok" | "first_response_breached" | "resolution_breached" | "both_breached";

export interface TicketSlaState {
  readonly status: TicketLifecycleStatus;
  readonly snoozedUntil: number | null;
  readonly firstResponseAt: number | null;
  readonly resolvedAt: number | null;
  readonly firstResponseDueAt: number | null;
  readonly resolutionDueAt: number | null;
  readonly breachNotified: boolean;
}

export type TicketSlaEvent =
  | { readonly type: "message"; readonly kind: TicketMsgKind; readonly now: number }
  | { readonly type: "snooze"; readonly wakeAt: number }
  | { readonly type: "wake_tick"; readonly now: number }
  | { readonly type: "resolve"; readonly now: number }
  | { readonly type: "close"; readonly now: number }
  | { readonly type: "reopen" }
  | {
      readonly type: "targets_refreshed";
      readonly firstResponseDueAt: number | null;
      readonly resolutionDueAt: number | null;
    };

export interface WeekSchedule {
  /** 7-bit mask of open days in epoch week (bit d = floor((min % 10080) / 1440), 0..127). */
  readonly dayMask: number;
  /** Inclusive open start minute of day (0..1440). */
  readonly openStartMin: number;
  /** Exclusive open end minute of day (0..1440). */
  readonly openEndMin: number;
}

/** Maximum business-minute span (1 year = 365 * 1,440 min, Spec 01 §3.4). */
export const MAX_BUSINESS_MINUTES = 525_600;
export const MAX_BUSINESS_HOLIDAYS = 1_000;
const MAX_ZONED_SCAN_DAYS = 365 * 20;

export type DayOfWeek = 0 | 1 | 2 | 3 | 4 | 5 | 6;

export interface BusinessHoursDay {
  /** 0 = Sunday, 1 = Monday, ..., 6 = Saturday. */
  readonly dayOfWeek: DayOfWeek;
  readonly enabled: boolean;
  /** Inclusive start minute of day (0..1439). */
  readonly startMinute: number;
  /**
   * Exclusive end minute of day (1..1440 for same-day window, or 1..1439 with
   * `endMinute < startMinute` for an overnight shift spilling into the next day).
   */
  readonly endMinute: number;
}

export interface BusinessHoursSchedule {
  /** IANA timezone identifier (e.g. `"America/New_York"`, `"Europe/London"`, `"UTC"`). */
  readonly timeZone: string;
  /** Per-day schedule entries (at most one per `dayOfWeek` 0..6). */
  readonly days: readonly BusinessHoursDay[];
  /** Optional `YYYY-MM-DD` holiday dates excluded from working hours. */
  readonly holidays?: readonly string[];
}

export interface SlaClockState {
  readonly snoozeStartedAt: number | null;
  readonly snoozedTotalMin: number;
}

export interface RuleRunEntry {
  readonly eventKey: string;
  readonly ruleId: string;
}

export const QUEUE_KINDS = [
  "open",
  "pending",
  "unassigned",
  "mine",
  "overdue",
  "due_soon",
] as const;
export type QueueKind = (typeof QUEUE_KINDS)[number];

export interface QueueTicketView {
  readonly status: TicketLifecycleStatus;
  readonly isSnoozed: boolean;
  readonly assigneeId: string | null;
  readonly inboxAllowed: boolean;
  readonly slaOverdue: boolean;
  readonly slaDueSoon: boolean;
}

const MS_PER_MINUTE = 60_000;
const MS_PER_DAY = 86_400_000;
const MINUTES_PER_DAY = 1_440;
const MINUTES_PER_WEEK = 10_080;

const HOLIDAY_DATE_REGEX = /^\d{4}-\d{2}-\d{2}$/;

const ticketStatusSchema = z.enum(TICKET_LIFECYCLE_STATUSES);
const ticketMsgKindSchema = z.enum(TICKET_MSG_KINDS);
const queueKindSchema = z.enum(QUEUE_KINDS);
const nullableU32Schema = u32Schema.nullable();

const ticketSlaStateSchema: z.ZodType<TicketSlaState> = z
  .object({
    status: ticketStatusSchema,
    snoozedUntil: nullableU32Schema,
    firstResponseAt: nullableU32Schema,
    resolvedAt: nullableU32Schema,
    firstResponseDueAt: nullableU32Schema,
    resolutionDueAt: nullableU32Schema,
    breachNotified: z.boolean(),
  })
  .strict();

const ticketSlaEventSchema: z.ZodType<TicketSlaEvent> = z.discriminatedUnion("type", [
  z.object({ type: z.literal("message"), kind: ticketMsgKindSchema, now: u32Schema }).strict(),
  z.object({ type: z.literal("snooze"), wakeAt: u32Schema }).strict(),
  z.object({ type: z.literal("wake_tick"), now: u32Schema }).strict(),
  z.object({ type: z.literal("resolve"), now: u32Schema }).strict(),
  z.object({ type: z.literal("close"), now: u32Schema }).strict(),
  z.object({ type: z.literal("reopen") }).strict(),
  z
    .object({
      type: z.literal("targets_refreshed"),
      firstResponseDueAt: nullableU32Schema,
      resolutionDueAt: nullableU32Schema,
    })
    .strict(),
]);

const weekScheduleSchema: z.ZodType<WeekSchedule> = z
  .object({
    dayMask: z.number().int().min(0).max(0x7f),
    openStartMin: z.number().int().min(0).max(MINUTES_PER_DAY),
    openEndMin: z.number().int().min(0).max(MINUTES_PER_DAY),
  })
  .strict();

const dayOfWeekSchema = z.union([
  z.literal(0),
  z.literal(1),
  z.literal(2),
  z.literal(3),
  z.literal(4),
  z.literal(5),
  z.literal(6),
]);

const businessHoursDaySchema: z.ZodType<BusinessHoursDay> = z
  .object({
    dayOfWeek: dayOfWeekSchema,
    enabled: z.boolean(),
    startMinute: z.number().int().min(0).max(MINUTES_PER_DAY),
    endMinute: z.number().int().min(0).max(MINUTES_PER_DAY),
  })
  .strict()
  .superRefine((day, ctx) => {
    if (!day.enabled) {
      return;
    }
    if (day.startMinute >= MINUTES_PER_DAY) {
      ctx.addIssue({
        code: "custom",
        path: ["startMinute"],
        message: "Enabled day startMinute must be in 0..1439.",
      });
    }
    if (day.startMinute === day.endMinute) {
      ctx.addIssue({
        code: "custom",
        path: ["endMinute"],
        message: "Enabled day must have startMinute !== endMinute.",
      });
    }
    if (day.startMinute > day.endMinute && day.endMinute === MINUTES_PER_DAY) {
      ctx.addIssue({
        code: "custom",
        path: ["endMinute"],
        message: "Invalid overnight endMinute.",
      });
    }
  });

function parseHolidayDateToDayNum(dateStr: string): number | null {
  if (!HOLIDAY_DATE_REGEX.test(dateStr)) {
    return null;
  }
  const year = Number(dateStr.slice(0, 4));
  const month = Number(dateStr.slice(5, 7));
  const day = Number(dateStr.slice(8, 10));
  if (month < 1 || month > 12 || day < 1 || day > 31) {
    return null;
  }
  const utc = new Date(Date.UTC(year, month - 1, day));
  if (
    utc.getUTCFullYear() !== year ||
    utc.getUTCMonth() + 1 !== month ||
    utc.getUTCDate() !== day
  ) {
    return null;
  }
  return Math.floor(utc.getTime() / MS_PER_DAY);
}

const holidayDateSchema = z.string().refine((s) => parseHolidayDateToDayNum(s) !== null, {
  message: "Holiday must be a valid calendar date in YYYY-MM-DD format.",
});

const businessHoursScheduleSchema: z.ZodType<BusinessHoursSchedule> = z
  .object({
    timeZone: nonEmptyStringSchema.max(128),
    days: z.array(businessHoursDaySchema).max(7),
    holidays: z.array(holidayDateSchema).max(MAX_BUSINESS_HOLIDAYS).optional(),
  })
  .strict()
  .superRefine((sched, ctx) => {
    const seen = new Set<number>();
    for (let i = 0; i < sched.days.length; i++) {
      const d = sched.days[i] as BusinessHoursDay;
      if (seen.has(d.dayOfWeek)) {
        ctx.addIssue({
          code: "custom",
          path: ["days", i, "dayOfWeek"],
          message: `Duplicate dayOfWeek ${d.dayOfWeek}.`,
        });
      }
      seen.add(d.dayOfWeek);
    }
  });

const epochMsSchema = z
  .number()
  .int()
  .min(-62_135_596_800_000) // 0001-01-01T00:00:00Z
  .max(253_402_300_799_999) // 9999-12-31T23:59:59.999Z
  .refine((n) => Number.isSafeInteger(n), { message: "Expected finite safe epoch ms integer." });

const businessBudgetMinutesSchema = z
  .number()
  .int()
  .min(0)
  .max(MAX_BUSINESS_MINUTES)
  .refine((n) => Number.isFinite(n), {
    message: `Business minutes budget must be an integer in 0..${MAX_BUSINESS_MINUTES}.`,
  });

const slaClockSchema: z.ZodType<SlaClockState> = z
  .object({
    snoozeStartedAt: natSchema.nullable(),
    snoozedTotalMin: natSchema,
  })
  .strict();

const ruleRunEntrySchema: z.ZodType<RuleRunEntry> = z
  .object({
    eventKey: nonEmptyStringSchema,
    ruleId: nonEmptyStringSchema,
  })
  .strict();

const queueTicketViewSchema: z.ZodType<QueueTicketView> = z
  .object({
    status: ticketStatusSchema,
    isSnoozed: z.boolean(),
    assigneeId: nonEmptyStringSchema.nullable(),
    inboxAllowed: z.boolean(),
    slaOverdue: z.boolean(),
    slaDueSoon: z.boolean(),
  })
  .strict();

function toBendStatus(status: TicketLifecycleStatus): BendTicketStatus {
  switch (status) {
    case "open":
      return { $: "Open" };
    case "pending":
      return { $: "Pending" };
    case "waiting_customer":
      return { $: "WaitingCustomer" };
    case "resolved":
      return { $: "Resolved" };
    case "closed":
      return { $: "Closed" };
  }
}

function fromBendStatus(status: BendTicketStatus): TicketLifecycleStatus {
  switch (status.$) {
    case "Open":
      return "open";
    case "Pending":
      return "pending";
    case "WaitingCustomer":
      return "waiting_customer";
    case "Resolved":
      return "resolved";
    case "Closed":
      return "closed";
  }
}

function toBendMsgKind(kind: TicketMsgKind): BendMsgKind {
  switch (kind) {
    case "customer_msg":
      return { $: "CustomerMsg" };
    case "agent_public_reply":
      return { $: "AgentPublicReply" };
    case "internal_note":
      return { $: "InternalNote" };
  }
}

function toBendState(state: TicketSlaState): BendTicketState {
  return {
    $: "TState",
    status: toBendStatus(state.status),
    snoozed_until: toBendMaybe(state.snoozedUntil),
    first_response_at: toBendMaybe(state.firstResponseAt),
    resolved_at: toBendMaybe(state.resolvedAt),
    first_response_due_at: toBendMaybe(state.firstResponseDueAt),
    resolution_due_at: toBendMaybe(state.resolutionDueAt),
    breach_notified: state.breachNotified,
  };
}

function fromBendState(state: BendTicketState): TicketSlaState {
  return {
    status: fromBendStatus(state.status),
    snoozedUntil: fromBendMaybe(state.snoozed_until),
    firstResponseAt: fromBendMaybe(state.first_response_at),
    resolvedAt: fromBendMaybe(state.resolved_at),
    firstResponseDueAt: fromBendMaybe(state.first_response_due_at),
    resolutionDueAt: fromBendMaybe(state.resolution_due_at),
    breachNotified: state.breach_notified,
  };
}

function toBendEvent(event: TicketSlaEvent): BendTicketEvent {
  switch (event.type) {
    case "message":
      return { $: "OnMessage", kind: toBendMsgKind(event.kind), now: event.now };
    case "snooze":
      return { $: "OnSnooze", wake_at: event.wakeAt };
    case "wake_tick":
      return { $: "OnWakeTick", now: event.now };
    case "resolve":
      return { $: "OnResolve", now: event.now };
    case "close":
      return { $: "OnClose", now: event.now };
    case "reopen":
      return { $: "OnReopen" };
    case "targets_refreshed":
      return {
        $: "OnTargetsRefreshed",
        new_frt_due: toBendMaybe(event.firstResponseDueAt),
        new_res_due: toBendMaybe(event.resolutionDueAt),
      };
  }
}

function fromBendSlaEval(ev: BendSlaEval): SlaEvalResult {
  switch (ev.$) {
    case "SlaOk":
      return "ok";
    case "FirstResponseBreached":
      return "first_response_breached";
    case "ResolutionBreached":
      return "resolution_breached";
    case "BothBreached":
      return "both_breached";
  }
}

function toBendSchedule(schedule: WeekSchedule): BendWeekSchedule {
  return {
    $: "Sched",
    day_mask: schedule.dayMask,
    open_start_min: schedule.openStartMin,
    open_end_min: schedule.openEndMin,
  };
}

function toBendClock(clock: SlaClockState): BendSlaClock {
  return {
    $: "Clock",
    snooze_started_at: toBendMaybe(clock.snoozeStartedAt),
    snoozed_total_min: clock.snoozedTotalMin,
  };
}

function fromBendClock(clock: BendSlaClock): SlaClockState {
  return {
    snoozeStartedAt: fromBendMaybe(clock.snooze_started_at),
    snoozedTotalMin: clock.snoozed_total_min,
  };
}

function toBendQueueKind(q: QueueKind): BendQueueKind {
  switch (q) {
    case "open":
      return { $: "QOpen" };
    case "pending":
      return { $: "QPending" };
    case "unassigned":
      return { $: "QUnassigned" };
    case "mine":
      return { $: "QMine" };
    case "overdue":
      return { $: "QOverdue" };
    case "due_soon":
      return { $: "QDueSoon" };
  }
}

function countOpenMinutesPerWeek(schedule: WeekSchedule): number {
  const effStart = Math.min(schedule.openStartMin, MINUTES_PER_DAY);
  const effEnd = Math.min(schedule.openEndMin, MINUTES_PER_DAY);
  if (effEnd <= effStart) {
    return 0;
  }
  let openDays = 0;
  for (let d = 0; d < 7; d++) {
    if (((schedule.dayMask >>> d) & 1) === 1) {
      openDays += 1;
    }
  }
  return openDays * (effEnd - effStart);
}

function resolveMaxScanSteps(
  schedule: WeekSchedule,
  startMin: number,
  budgetMinutes: number,
  maxScanSteps: number | undefined,
): number {
  if (maxScanSteps !== undefined) {
    const valid = parseStrict(natSchema, maxScanSteps, "ticketSla.maxScanSteps");
    assertNat(startMin + valid, "ticketSla.startMin + maxScanSteps");
    return valid;
  }
  if (budgetMinutes === 0) {
    return 0;
  }
  const openPerWeek = countOpenMinutesPerWeek(schedule);
  if (openPerWeek === 0) {
    throw new AdapterValidationError(
      "Cannot compute business-minute deadline for an empty schedule without explicit maxScanSteps.",
    );
  }
  const weeksNeeded = Math.ceil(budgetMinutes / openPerWeek) + 1;
  const computed = weeksNeeded * MINUTES_PER_WEEK;
  assertNat(startMin + computed, "ticketSla.deadline");
  return computed;
}

// --- Full DST-Safe IANA Zoned Business Hours Engine (Spec 01 §3.4) ---

const tzFormatterCache = new Map<string, Intl.DateTimeFormat>();
const MAX_TZ_CACHE_SIZE = 64;

function getZonedFormatter(timeZone: string): Intl.DateTimeFormat {
  const cached = tzFormatterCache.get(timeZone);
  if (cached !== undefined) {
    return cached;
  }
  let formatter: Intl.DateTimeFormat;
  try {
    formatter = new Intl.DateTimeFormat("en-US", {
      timeZone,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hourCycle: "h23",
    });
  } catch {
    throw new AdapterValidationError(`Invalid IANA timeZone "${timeZone}".`, { timeZone });
  }
  if (tzFormatterCache.size >= MAX_TZ_CACHE_SIZE) {
    tzFormatterCache.clear();
  }
  tzFormatterCache.set(timeZone, formatter);
  return formatter;
}

interface ZonedCivilMinute {
  readonly dayNum: number;
  readonly minuteOfDay: number;
  readonly offsetMin: number;
}

function getZonedCivilMinute(fmt: Intl.DateTimeFormat, utcMs: number): ZonedCivilMinute {
  const utcMinuteFloorMs = Math.floor(utcMs / MS_PER_MINUTE) * MS_PER_MINUTE;
  const parts = fmt.formatToParts(new Date(utcMinuteFloorMs));
  let year = 0;
  let month = 0;
  let day = 0;
  let hour = 0;
  let minute = 0;

  for (const part of parts) {
    switch (part.type) {
      case "year":
        year = Number(part.value);
        break;
      case "month":
        month = Number(part.value);
        break;
      case "day":
        day = Number(part.value);
        break;
      case "hour":
        hour = Number(part.value) % 24;
        break;
      case "minute":
        minute = Number(part.value);
        break;
    }
  }

  const civilDateUtcMs = Date.UTC(year, month - 1, day);
  const dayNum = Math.floor(civilDateUtcMs / MS_PER_DAY);
  const minuteOfDay = hour * 60 + minute;
  const wallAsUtcMs = civilDateUtcMs + minuteOfDay * MS_PER_MINUTE;
  const offsetMin = Math.round((wallAsUtcMs - utcMinuteFloorMs) / MS_PER_MINUTE);

  return { dayNum, minuteOfDay, offsetMin };
}

function dayNumToDow(dayNum: number): DayOfWeek {
  // 1970-01-01 (dayNum 0) was Thursday (4).
  return ((((dayNum + 4) % 7) + 7) % 7) as DayOfWeek;
}

/**
 * Finds the earliest UTC epoch millisecond where the local civil date in `fmt`
 * is `>= dayNum` (handling arbitrary IANA offsets, midnight DST transitions,
 * and skipped calendar dates in O(1) — 2 calls fast-path, <= 12 binary search).
 */
function findLocalDayStartUtcMs(fmt: Intl.DateTimeFormat, dayNum: number): number {
  const baseUtcMs = dayNum * MS_PER_DAY;
  const guessOff = getZonedCivilMinute(fmt, baseUtcMs).offsetMin;
  const candMin = Math.floor(baseUtcMs / MS_PER_MINUTE) - guessOff;

  if (
    getZonedCivilMinute(fmt, candMin * MS_PER_MINUTE).dayNum === dayNum &&
    getZonedCivilMinute(fmt, (candMin - 1) * MS_PER_MINUTE).dayNum < dayNum
  ) {
    return candMin * MS_PER_MINUTE;
  }

  let lo = Math.floor((baseUtcMs - 15 * 3_600_000) / MS_PER_MINUTE);
  let hi = Math.floor((baseUtcMs + 15 * 3_600_000) / MS_PER_MINUTE);
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2);
    if (getZonedCivilMinute(fmt, mid * MS_PER_MINUTE).dayNum >= dayNum) {
      hi = mid;
    } else {
      lo = mid + 1;
    }
  }
  return lo * MS_PER_MINUTE;
}

interface CompiledZonedSchedule {
  readonly fmt: Intl.DateTimeFormat;
  readonly daysByDow: ReadonlyArray<BusinessHoursDay | undefined>;
  readonly holidaySet: ReadonlySet<number>;
  readonly sortedHolidays: readonly number[];
  readonly weeklyOpenMinutes: number;
}

function compileZonedSchedule(schedule: BusinessHoursSchedule): CompiledZonedSchedule {
  const valid = parseStrict(businessHoursScheduleSchema, schedule, "ticketSla.businessHours");
  const fmt = getZonedFormatter(valid.timeZone);

  const daysByDow: Array<BusinessHoursDay | undefined> = new Array(7).fill(undefined);
  for (const day of valid.days) {
    daysByDow[day.dayOfWeek] = day;
  }

  let weeklyOpenMinutes = 0;
  for (let d = 0; d < 7; d++) {
    const entry = daysByDow[d];
    if (entry === undefined || !entry.enabled) {
      continue;
    }
    if (entry.startMinute < entry.endMinute) {
      weeklyOpenMinutes += entry.endMinute - entry.startMinute;
    } else {
      // Overnight shift: [startMinute, 1440) on day d + [0, endMinute) on day (d + 1) % 7.
      weeklyOpenMinutes += MINUTES_PER_DAY - entry.startMinute + entry.endMinute;
    }
  }

  const holidaySet = new Set<number>();
  if (valid.holidays !== undefined) {
    for (const h of valid.holidays) {
      const dn = parseHolidayDateToDayNum(h);
      if (dn !== null) {
        holidaySet.add(dn);
      }
    }
  }
  const sortedHolidays = Array.from(holidaySet).sort((a, b) => a - b);

  // Account for any overlapping overnight + next-day intervals in weeklyOpenMinutes!
  let mergedWeeklyMinutes = 0;
  for (let d = 0; d < 7; d++) {
    const intervals = getLocalOpenIntervalsForDow(daysByDow, d as DayOfWeek, false, false);
    for (const [s, e] of intervals) {
      mergedWeeklyMinutes += e - s;
    }
  }

  if (mergedWeeklyMinutes <= 0 || weeklyOpenMinutes <= 0) {
    throw new AdapterValidationError(
      "Business hours schedule has no enabled open working minutes.",
    );
  }

  return {
    fmt,
    daysByDow,
    holidaySet,
    sortedHolidays,
    weeklyOpenMinutes: mergedWeeklyMinutes,
  };
}

function mergeSortedIntervals(
  raw: Array<readonly [number, number]>,
): Array<readonly [number, number]> {
  if (raw.length <= 1) {
    return raw;
  }
  const sorted = [...raw].sort((a, b) => a[0] - b[0]);
  const merged: Array<[number, number]> = [[sorted[0]![0], sorted[0]![1]]];
  for (let i = 1; i < sorted.length; i++) {
    const [s, e] = sorted[i]!;
    const last = merged[merged.length - 1]!;
    if (s <= last[1]) {
      if (e > last[1]) {
        last[1] = e;
      }
    } else {
      merged.push([s, e]);
    }
  }
  return merged;
}

function getLocalOpenIntervalsForDow(
  daysByDow: ReadonlyArray<BusinessHoursDay | undefined>,
  dow: DayOfWeek,
  isTodayHoliday: boolean,
  isPrevHoliday: boolean,
): Array<readonly [number, number]> {
  const prevDow = ((dow + 6) % 7) as DayOfWeek;
  const prevDay = daysByDow[prevDow];
  const todayDay = daysByDow[dow];
  const raw: Array<readonly [number, number]> = [];

  if (
    prevDay !== undefined &&
    prevDay.enabled &&
    prevDay.startMinute > prevDay.endMinute &&
    prevDay.endMinute > 0 &&
    !isPrevHoliday
  ) {
    raw.push([0, prevDay.endMinute]);
  }

  if (todayDay !== undefined && todayDay.enabled && !isTodayHoliday) {
    if (todayDay.startMinute < todayDay.endMinute) {
      raw.push([todayDay.startMinute, todayDay.endMinute]);
    } else if (todayDay.startMinute > todayDay.endMinute) {
      raw.push([todayDay.startMinute, MINUTES_PER_DAY]);
    }
  }

  return mergeSortedIntervals(raw);
}

function hasHolidayInClosedRange(
  sortedHolidays: readonly number[],
  fromDay: number,
  toDay: number,
): boolean {
  if (sortedHolidays.length === 0 || fromDay > toDay) {
    return false;
  }
  let lo = 0;
  let hi = sortedHolidays.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if ((sortedHolidays[mid] as number) < fromDay) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return lo < sortedHolidays.length && (sortedHolidays[lo] as number) <= toDay;
}

function getUtcOpenIntervalsForDay(
  compiled: CompiledZonedSchedule,
  dayNum: number,
): Array<readonly [number, number]> {
  const dow = dayNumToDow(dayNum);
  const localIntervals = getLocalOpenIntervalsForDow(
    compiled.daysByDow,
    dow,
    compiled.holidaySet.has(dayNum),
    compiled.holidaySet.has(dayNum - 1),
  );
  if (localIntervals.length === 0) {
    return [];
  }

  const dayStart = findLocalDayStartUtcMs(compiled.fmt, dayNum);
  const dayEnd = findLocalDayStartUtcMs(compiled.fmt, dayNum + 1);
  if (dayEnd <= dayStart) {
    return [];
  }

  const utcMidnight = dayNum * MS_PER_DAY;
  const offStart = getZonedCivilMinute(compiled.fmt, dayStart).offsetMin;
  const offEnd = getZonedCivilMinute(compiled.fmt, dayEnd - MS_PER_MINUTE).offsetMin;

  if (offStart === offEnd) {
    // Fast path (constant offset across the local calendar day):
    // ALWAYS clamp every open interval to exact [dayStart, dayEnd) UTC bounds
    // so midnight spring-forward days (e.g. Africa/Cairo, America/Havana,
    // America/Santiago, Asia/Beirut, America/Nuuk, America/Asuncion) never
    // emit nonexistent pre-midnight intervals overlapping the previous day.
    const clamped: Array<readonly [number, number]> = [];
    for (const [s, e] of localIntervals) {
      const rawStart = utcMidnight - offStart * MS_PER_MINUTE + s * MS_PER_MINUTE;
      const rawEnd = utcMidnight - offStart * MS_PER_MINUTE + e * MS_PER_MINUTE;
      const ivStart = Math.max(dayStart, rawStart);
      const ivEnd = Math.min(dayEnd, rawEnd);
      if (ivEnd > ivStart) {
        clamped.push([ivStart, ivEnd]);
      }
    }
    return mergeSortedIntervals(clamped);
  }

  // DST transition day: binary-search the exact transition minute in [dayStart, dayEnd).
  let lo = Math.floor(dayStart / MS_PER_MINUTE);
  let hi = Math.floor((dayEnd - MS_PER_MINUTE) / MS_PER_MINUTE);
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2);
    if (getZonedCivilMinute(compiled.fmt, mid * MS_PER_MINUTE).offsetMin !== offStart) {
      hi = mid;
    } else {
      lo = mid + 1;
    }
  }
  const transMs = lo * MS_PER_MINUTE;

  const segments: Array<{
    readonly uStart: number;
    readonly uEnd: number;
    readonly offMin: number;
  }> = [
    { uStart: dayStart, uEnd: transMs, offMin: offStart },
    { uStart: transMs, uEnd: dayEnd, offMin: offEnd },
  ];

  const utcIntervals: Array<readonly [number, number]> = [];
  for (const seg of segments) {
    if (seg.uEnd <= seg.uStart) {
      continue;
    }
    const segLocalStart = (seg.uStart + seg.offMin * MS_PER_MINUTE - utcMidnight) / MS_PER_MINUTE;
    const segLocalEnd = (seg.uEnd + seg.offMin * MS_PER_MINUTE - utcMidnight) / MS_PER_MINUTE;

    for (const [s, e] of localIntervals) {
      const ovStart = Math.max(s, segLocalStart);
      const ovEnd = Math.min(e, segLocalEnd);
      if (ovEnd > ovStart) {
        const ivStart = Math.max(
          dayStart,
          utcMidnight - seg.offMin * MS_PER_MINUTE + ovStart * MS_PER_MINUTE,
        );
        const ivEnd = Math.min(
          dayEnd,
          utcMidnight - seg.offMin * MS_PER_MINUTE + ovEnd * MS_PER_MINUTE,
        );
        if (ivEnd > ivStart) {
          utcIntervals.push([ivStart, ivEnd]);
        }
      }
    }
  }

  return mergeSortedIntervals(utcIntervals);
}

function isFixedOffsetMultiWeekBlock(
  compiled: CompiledZonedSchedule,
  startDay: number,
  weeks: number,
): boolean {
  const endDay = startDay + weeks * 7;
  // Include startDay - 1 so an overnight shift spilling from a holiday is never missed.
  if (hasHolidayInClosedRange(compiled.sortedHolidays, startDay - 1, endDay - 1)) {
    return false;
  }
  const startMs = findLocalDayStartUtcMs(compiled.fmt, startDay);
  const endMs = findLocalDayStartUtcMs(compiled.fmt, endDay);
  const expectedDurationMs = weeks * 7 * MS_PER_DAY;
  if (endMs - startMs !== expectedDurationMs) {
    return false;
  }
  const offStart = getZonedCivilMinute(compiled.fmt, startMs).offsetMin;
  const offEnd = getZonedCivilMinute(compiled.fmt, endMs - MS_PER_MINUTE).offsetMin;
  if (offStart !== offEnd) {
    return false;
  }
  // Also sample midpoint to guard against double transitions inside multi-week blocks.
  if (weeks > 1) {
    const midMs = findLocalDayStartUtcMs(compiled.fmt, startDay + Math.floor((weeks * 7) / 2));
    if (getZonedCivilMinute(compiled.fmt, midMs).offsetMin !== offStart) {
      return false;
    }
  }
  return true;
}

/**
 * Full Spec 01 §3.4 DST-safe IANA-zoned business-hours deadline calculator.
 * Supports per-day schedules (including overnight shifts), `YYYY-MM-DD` holidays,
 * algebraic holiday-free multi-week fast-path jumps, and enforces the 525,600-minute
 * ceiling. NEVER falls back to wall-clock time on empty schedule or horizon exhaustion.
 */
export function addBusinessMinutesZoned(
  schedule: BusinessHoursSchedule,
  startMs: number,
  budgetMinutes: number,
): number {
  const compiled = compileZonedSchedule(schedule);
  const validStartMs = parseStrict(epochMsSchema, startMs, "ticketSla.startMs");
  const validBudget = parseStrict(
    businessBudgetMinutesSchema,
    budgetMinutes,
    "ticketSla.budgetMinutes",
  );

  if (validBudget === 0) {
    return validStartMs;
  }

  let remainingMs = validBudget * MS_PER_MINUTE;
  const startDayNum = getZonedCivilMinute(compiled.fmt, validStartMs).dayNum;

  // Step 1: Consume any remaining open time on `startDayNum` from `validStartMs` onward.
  const firstDayIntervals = getUtcOpenIntervalsForDay(compiled, startDayNum);
  for (const [ivStart, ivEnd] of firstDayIntervals) {
    if (ivEnd <= validStartMs) {
      continue;
    }
    const effectiveStart = Math.max(ivStart, validStartMs);
    const availMs = ivEnd - effectiveStart;
    if (remainingMs <= availMs) {
      return effectiveStart + remainingMs;
    }
    remainingMs -= availMs;
  }

  // Step 2: Advance from `startDayNum + 1` using algebraic multi-week jumps when holiday-free & DST-free.
  let curDay = startDayNum + 1;
  const maxDay = startDayNum + MAX_ZONED_SCAN_DAYS;
  const weeklyMs = compiled.weeklyOpenMinutes * MS_PER_MINUTE;

  while (curDay <= maxDay) {
    if (remainingMs > weeklyMs) {
      // Strictly `< remainingMs` whole weeks so deadline is never overshot mid-week.
      const maxWeeksByBudget = Math.floor((remainingMs - 1) / weeklyMs);
      const maxWeeksByHorizon = Math.floor((maxDay - curDay) / 7);
      const tryWeeks = Math.min(8, maxWeeksByBudget, maxWeeksByHorizon);
      if (tryWeeks >= 1 && isFixedOffsetMultiWeekBlock(compiled, curDay, tryWeeks)) {
        curDay += tryWeeks * 7;
        remainingMs -= tryWeeks * weeklyMs;
        continue;
      }
      if (tryWeeks > 1 && isFixedOffsetMultiWeekBlock(compiled, curDay, 1)) {
        curDay += 7;
        remainingMs -= weeklyMs;
        continue;
      }
    }

    const dayIntervals = getUtcOpenIntervalsForDay(compiled, curDay);
    for (const [ivStart, ivEnd] of dayIntervals) {
      const availMs = ivEnd - ivStart;
      if (remainingMs <= availMs) {
        return ivStart + remainingMs;
      }
      remainingMs -= availMs;
    }

    curDay += 1;
  }

  throw new AdapterValidationError(
    "Business hours deadline calculation exceeded maximum scan horizon without exhausting budget.",
    { budgetMinutes: validBudget, maxScanDays: MAX_ZONED_SCAN_DAYS },
  );
}

/**
 * Computes elapsed whole business minutes between `startMs` and `endMs` under
 * an IANA-zoned `BusinessHoursSchedule` (Spec 01 §3.4), DST-safe and enforcing
 * the 525,600-minute ceiling.
 */
export function businessMinutesBetween(
  schedule: BusinessHoursSchedule,
  startMs: number,
  endMs: number,
): number {
  const compiled = compileZonedSchedule(schedule);
  const validStartMs = parseStrict(epochMsSchema, startMs, "ticketSla.startMs");
  const validEndMs = parseStrict(epochMsSchema, endMs, "ticketSla.endMs");

  if (validEndMs <= validStartMs) {
    return 0;
  }

  const startDay = getZonedCivilMinute(compiled.fmt, validStartMs).dayNum;
  const endDay = getZonedCivilMinute(compiled.fmt, validEndMs).dayNum;

  if (endDay - startDay > MAX_ZONED_SCAN_DAYS) {
    throw new AdapterValidationError(
      "businessMinutesBetween span exceeds maximum calendar horizon.",
      { spanDays: endDay - startDay, maxScanDays: MAX_ZONED_SCAN_DAYS },
    );
  }

  const maxBusinessMs = MAX_BUSINESS_MINUTES * MS_PER_MINUTE;
  let totalOpenMs = 0;

  const accumulateDay = (dayNum: number): void => {
    const intervals = getUtcOpenIntervalsForDay(compiled, dayNum);
    for (const [ivStart, ivEnd] of intervals) {
      const ovStart = Math.max(ivStart, validStartMs);
      const ovEnd = Math.min(ivEnd, validEndMs);
      if (ovEnd > ovStart) {
        totalOpenMs += ovEnd - ovStart;
        if (totalOpenMs > maxBusinessMs) {
          throw new AdapterValidationError(
            `Elapsed business minutes exceeded ceiling of ${MAX_BUSINESS_MINUTES} minutes.`,
          );
        }
      }
    }
  };

  if (startDay === endDay) {
    accumulateDay(startDay);
    return Math.floor(totalOpenMs / MS_PER_MINUTE);
  }

  accumulateDay(startDay);

  let curDay = startDay + 1;
  const weeklyMs = compiled.weeklyOpenMinutes * MS_PER_MINUTE;

  while (curDay < endDay) {
    const fullWeeksAvail = Math.floor((endDay - curDay) / 7);
    const tryWeeks = Math.min(8, fullWeeksAvail);
    if (tryWeeks >= 1 && isFixedOffsetMultiWeekBlock(compiled, curDay, tryWeeks)) {
      totalOpenMs += tryWeeks * weeklyMs;
      if (totalOpenMs > maxBusinessMs) {
        throw new AdapterValidationError(
          `Elapsed business minutes exceeded ceiling of ${MAX_BUSINESS_MINUTES} minutes.`,
        );
      }
      curDay += tryWeeks * 7;
      continue;
    }
    if (tryWeeks > 1 && isFixedOffsetMultiWeekBlock(compiled, curDay, 1)) {
      totalOpenMs += weeklyMs;
      if (totalOpenMs > maxBusinessMs) {
        throw new AdapterValidationError(
          `Elapsed business minutes exceeded ceiling of ${MAX_BUSINESS_MINUTES} minutes.`,
        );
      }
      curDay += 7;
      continue;
    }
    accumulateDay(curDay);
    curDay += 1;
  }

  accumulateDay(endDay);
  return Math.floor(totalOpenMs / MS_PER_MINUTE);
}

// --- Direct Bend 2 Tier 1 Kernel Adapters ---

export function transitionTicket(state: TicketSlaState, event: TicketSlaEvent): TicketSlaState {
  const validState = parseStrict(ticketSlaStateSchema, state, "ticketSla.state");
  const validEvent = parseStrict(ticketSlaEventSchema, event, "ticketSla.event");
  return fromBendState(
    ticketSlaKernel.transition(toBendState(validState), toBendEvent(validEvent)),
  );
}

export function isOpenForCounts(state: TicketSlaState): boolean {
  const validState = parseStrict(ticketSlaStateSchema, state, "ticketSla.state");
  return ticketSlaKernel.is_open_for_counts(toBendState(validState));
}

export function evaluateSla(state: TicketSlaState, now: number): SlaEvalResult {
  const validState = parseStrict(ticketSlaStateSchema, state, "ticketSla.state");
  const validNow = parseStrict(u32Schema, now, "ticketSla.now");
  return fromBendSlaEval(ticketSlaKernel.eval_sla(toBendState(validState), validNow));
}

export function isScheduleOpen(schedule: WeekSchedule, minuteOfEpoch: number): boolean {
  const validSchedule = parseStrict(weekScheduleSchema, schedule, "ticketSla.schedule");
  const validMinute = parseStrict(natSchema, minuteOfEpoch, "ticketSla.minuteOfEpoch");
  return ticketSlaKernel.schedule_is_open(toBendSchedule(validSchedule), validMinute);
}

/**
 * Adds `budgetMinutes` open business minutes starting from `startMin`, matching
 * `ticket_sla.mjs` `add_business_minutes` semantics identically while skipping
 * full weeks algebraically so multi-month spans stay bounded O(1) CPU on Workers,
 * then executing the verified Bend kernel on the residual partial week (<= 10,080 steps).
 */
export function addBusinessMinutes(
  schedule: WeekSchedule,
  startMin: number,
  budgetMinutes: number,
  maxScanSteps?: number,
): number {
  const validSchedule = parseStrict(weekScheduleSchema, schedule, "ticketSla.schedule");
  const validStart = parseStrict(natSchema, startMin, "ticketSla.startMin");
  const validBudget = parseStrict(natSchema, budgetMinutes, "ticketSla.budgetMinutes");
  const effectiveMaxSteps = resolveMaxScanSteps(
    validSchedule,
    validStart,
    validBudget,
    maxScanSteps,
  );

  if (validBudget === 0 || effectiveMaxSteps === 0) {
    return validStart;
  }

  const openPerWeek = countOpenMinutesPerWeek(validSchedule);
  if (openPerWeek === 0) {
    return assertNat(validStart + effectiveMaxSteps, "ticketSla.deadline");
  }

  // Strictly `< validBudget` full weeks guarantee `budget` never reaches 0 mid-week.
  const fullWeeksByBudget = Math.floor((validBudget - 1) / openPerWeek);
  const fullWeeksBySteps = Math.floor(effectiveMaxSteps / MINUTES_PER_WEEK);
  const fullWeeks = Math.min(fullWeeksByBudget, fullWeeksBySteps);

  const jumpedStart = assertNat(validStart + fullWeeks * MINUTES_PER_WEEK, "ticketSla.jumpedStart");
  const remBudget = validBudget - fullWeeks * openPerWeek;
  const remSteps = Math.min(effectiveMaxSteps - fullWeeks * MINUTES_PER_WEEK, MINUTES_PER_WEEK);

  return ticketSlaKernel.add_business_minutes(
    remSteps,
    remBudget,
    toBendSchedule(validSchedule),
    jumpedStart,
  );
}

/**
 * Pure O(1) algebraic multi-week + per-day interval-jump business-hours calculator
 * (at most 16 loop iterations regardless of span length) mathematically equivalent
 * to `ticket_sla.mjs` `add_business_minutes` for every valid input.
 */
export function addBusinessMinutesFast(
  schedule: WeekSchedule,
  startMin: number,
  budgetMinutes: number,
  maxScanSteps?: number,
): number {
  const validSchedule = parseStrict(weekScheduleSchema, schedule, "ticketSla.schedule");
  const validStart = parseStrict(natSchema, startMin, "ticketSla.startMin");
  const validBudget = parseStrict(natSchema, budgetMinutes, "ticketSla.budgetMinutes");
  const effectiveMaxSteps = resolveMaxScanSteps(
    validSchedule,
    validStart,
    validBudget,
    maxScanSteps,
  );

  if (validBudget === 0 || effectiveMaxSteps === 0) {
    return validStart;
  }

  const openPerWeek = countOpenMinutesPerWeek(validSchedule);
  if (openPerWeek === 0) {
    return assertNat(validStart + effectiveMaxSteps, "ticketSla.deadline");
  }

  const fullWeeks = Math.min(
    Math.floor((validBudget - 1) / openPerWeek),
    Math.floor(effectiveMaxSteps / MINUTES_PER_WEEK),
  );

  let cur = validStart + fullWeeks * MINUTES_PER_WEEK;
  let remBudget = validBudget - fullWeeks * openPerWeek;
  let remSteps = effectiveMaxSteps - fullWeeks * MINUTES_PER_WEEK;

  const effStart = Math.min(validSchedule.openStartMin, MINUTES_PER_DAY);
  const effEnd = Math.min(validSchedule.openEndMin, MINUTES_PER_DAY);

  // At most 8 days * 2 intervals/day = 16 iterations.
  while (remBudget > 0 && remSteps > 0) {
    const nextMin = cur + 1;
    const weekMin = nextMin % MINUTES_PER_WEEK;
    const dayIdx = Math.floor(weekMin / MINUTES_PER_DAY);
    const minOfDay = weekMin % MINUTES_PER_DAY;
    const dayOpen = ((validSchedule.dayMask >>> dayIdx) & 1) === 1 && effEnd > effStart;

    if (!dayOpen || minOfDay >= effEnd) {
      const skip = Math.min(remSteps, MINUTES_PER_DAY - minOfDay);
      cur += skip;
      remSteps -= skip;
    } else if (minOfDay < effStart) {
      const skip = Math.min(remSteps, effStart - minOfDay);
      cur += skip;
      remSteps -= skip;
    } else {
      const take = Math.min(remBudget, remSteps, effEnd - minOfDay);
      cur += take;
      remBudget -= take;
      remSteps -= take;
    }
  }

  if (cur > BEND_NAT_MAX) {
    throw new AdapterValidationError("Business-minute calculation exceeded Bend Nat ceiling.");
  }
  return cur;
}

export function applySnooze(clock: SlaClockState, now: number): SlaClockState {
  const validClock = parseStrict(slaClockSchema, clock, "ticketSla.clock");
  const validNow = parseStrict(natSchema, now, "ticketSla.now");
  return fromBendClock(ticketSlaKernel.apply_snooze(toBendClock(validClock), validNow));
}

export function applyWake(clock: SlaClockState, now: number): SlaClockState {
  const validClock = parseStrict(slaClockSchema, clock, "ticketSla.clock");
  const validNow = parseStrict(natSchema, now, "ticketSla.now");
  return fromBendClock(ticketSlaKernel.apply_wake(toBendClock(validClock), validNow));
}

export function isRuleExecuted(
  executedRuns: readonly RuleRunEntry[],
  eventKey: string,
  ruleId: string,
): boolean {
  const validRuns = parseStrict(
    z.array(ruleRunEntrySchema).max(MAX_RULE_RUNS),
    executedRuns,
    "ticketSla.executedRuns",
  );
  const validEventKey = parseStrict(nonEmptyStringSchema, eventKey, "ticketSla.eventKey");
  const validRuleId = parseStrict(nonEmptyStringSchema, ruleId, "ticketSla.ruleId");

  const eventIds = new IdCanonicalizer();
  const ruleIds = new IdCanonicalizer();
  const bendRuns = toBendList<BendRuleRunRecord>(
    validRuns.map((entry) => ({
      $: "RunKey",
      event_key: eventIds.intern(entry.eventKey),
      rule_id: ruleIds.intern(entry.ruleId),
    })),
    MAX_RULE_RUNS,
  );

  return ticketSlaKernel.is_rule_executed(
    bendRuns,
    eventIds.intern(validEventKey),
    ruleIds.intern(validRuleId),
  );
}

export function filterUnexecutedRules(
  ruleIds: readonly string[],
  executedRuns: readonly RuleRunEntry[],
  eventKey: string,
): string[] {
  const validRules = parseStrict(
    z.array(nonEmptyStringSchema).max(MAX_RULES),
    ruleIds,
    "ticketSla.ruleIds",
  );
  const validRuns = parseStrict(
    z.array(ruleRunEntrySchema).max(MAX_RULE_RUNS),
    executedRuns,
    "ticketSla.executedRuns",
  );
  const validEventKey = parseStrict(nonEmptyStringSchema, eventKey, "ticketSla.eventKey");

  const eventCanon = new IdCanonicalizer();
  const ruleCanon = new IdCanonicalizer();

  const bendRules = ruleCanon.toBendList(validRules, MAX_RULES);
  const bendRuns = toBendList<BendRuleRunRecord>(
    validRuns.map((entry) => ({
      $: "RunKey",
      event_key: eventCanon.intern(entry.eventKey),
      rule_id: ruleCanon.intern(entry.ruleId),
    })),
    MAX_RULE_RUNS,
  );

  const remaining = ticketSlaKernel.filter_unexecuted_rules(
    bendRules,
    bendRuns,
    eventCanon.intern(validEventKey),
  );
  return fromBendList(remaining, MAX_RULES).map((id) => ruleCanon.requireResolve(id));
}

function buildQueueInputs(
  queue: QueueKind,
  ticket: QueueTicketView,
  actorId: string,
): { bendQueue: BendQueueKind; bendTicket: BendQueueTicketView; bendActorId: number } {
  const validQueue = parseStrict(queueKindSchema, queue, "ticketSla.queue");
  const validTicket = parseStrict(queueTicketViewSchema, ticket, "ticketSla.ticket");
  const validActorId = parseStrict(nonEmptyStringSchema, actorId, "ticketSla.actorId");

  const userCanon = new IdCanonicalizer();
  const bendActorId = userCanon.intern(validActorId);
  const bendTicket: BendQueueTicketView = {
    $: "QTicket",
    status: toBendStatus(validTicket.status),
    is_snoozed: validTicket.isSnoozed,
    assignee_id: toBendMaybe(
      validTicket.assigneeId === null ? null : userCanon.intern(validTicket.assigneeId),
    ),
    inbox_allowed: validTicket.inboxAllowed,
    sla_overdue: validTicket.slaOverdue,
    sla_due_soon: validTicket.slaDueSoon,
  };

  return { bendQueue: toBendQueueKind(validQueue), bendTicket, bendActorId };
}

export function matchesQueue(queue: QueueKind, ticket: QueueTicketView, actorId: string): boolean {
  const { bendQueue, bendTicket, bendActorId } = buildQueueInputs(queue, ticket, actorId);
  return ticketSlaKernel.matches_queue(bendQueue, bendTicket, bendActorId);
}

export function queueCountIncrement(
  queue: QueueKind,
  ticket: QueueTicketView,
  actorId: string,
): 0 | 1 {
  const { bendQueue, bendTicket, bendActorId } = buildQueueInputs(queue, ticket, actorId);
  return ticketSlaKernel.count_increment(bendQueue, bendTicket, bendActorId) === 1 ? 1 : 0;
}
