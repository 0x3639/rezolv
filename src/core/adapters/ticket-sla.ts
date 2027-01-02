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
} from "../generated/types.d.ts";
import {
  AdapterValidationError,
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

/** Maximum business-minute span (1 year = 365 * 1,440 min, Spec 01 §3.4). */
export const MAX_BUSINESS_MINUTES = 525_600;
export const MAX_BUSINESS_HOLIDAYS = 1_000;
/**
 * Calendar horizon of a deadline search. Deadlines are stored as U32 unix seconds, so it must stay
 * well before 2106.
 */
const MAX_ZONED_SCAN_DAYS = 365 * 50;
/**
 * Part of the horizon a target may count on when it is saved (`maxReachableBusinessMinutes`). The
 * rest absorbs open time lost to DST changes, which depends on the ticket's start date.
 */
const GUARANTEED_SCAN_WEEKS = Math.floor((365 * 45) / 7);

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

const businessHoursDaySchema: z.ZodType<BusinessHoursDay> = z
  .object({
    dayOfWeek: z.literal([0, 1, 2, 3, 4, 5, 6]),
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

const BEND_STATUS = {
  open: { $: "Open" },
  pending: { $: "Pending" },
  waiting_customer: { $: "WaitingCustomer" },
  resolved: { $: "Resolved" },
  closed: { $: "Closed" },
} as const satisfies Record<TicketLifecycleStatus, BendTicketStatus>;

const STATUS_BY_TAG = {
  Open: "open",
  Pending: "pending",
  WaitingCustomer: "waiting_customer",
  Resolved: "resolved",
  Closed: "closed",
} as const satisfies Record<BendTicketStatus["$"], TicketLifecycleStatus>;

const BEND_MSG_KIND = {
  customer_msg: { $: "CustomerMsg" },
  agent_public_reply: { $: "AgentPublicReply" },
  internal_note: { $: "InternalNote" },
} as const satisfies Record<TicketMsgKind, BendMsgKind>;

const BEND_QUEUE_KIND = {
  open: { $: "QOpen" },
  pending: { $: "QPending" },
  unassigned: { $: "QUnassigned" },
  mine: { $: "QMine" },
  overdue: { $: "QOverdue" },
  due_soon: { $: "QDueSoon" },
} as const satisfies Record<QueueKind, BendQueueKind>;

const SLA_EVAL_BY_TAG = {
  SlaOk: "ok",
  FirstResponseBreached: "first_response_breached",
  ResolutionBreached: "resolution_breached",
  BothBreached: "both_breached",
} as const satisfies Record<BendSlaEval["$"], SlaEvalResult>;

function toBendState(state: TicketSlaState): BendTicketState {
  return {
    $: "TState",
    status: BEND_STATUS[state.status],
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
    status: STATUS_BY_TAG[state.status.$],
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
      return { $: "OnMessage", kind: BEND_MSG_KIND[event.kind], now: event.now };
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
  readonly offsetMin: number;
}

function getZonedCivilMinute(fmt: Intl.DateTimeFormat, utcMs: number): ZonedCivilMinute {
  const utcMinuteFloorMs = Math.floor(utcMs / MS_PER_MINUTE) * MS_PER_MINUTE;
  const part: Partial<Record<Intl.DateTimeFormatPartTypes, number>> = {};
  for (const { type, value } of fmt.formatToParts(utcMinuteFloorMs)) {
    part[type] = Number(value);
  }

  const civilDateUtcMs = Date.UTC(part.year!, part.month! - 1, part.day!);
  const minuteOfDay = (part.hour! % 24) * 60 + part.minute!;
  return {
    dayNum: Math.floor(civilDateUtcMs / MS_PER_DAY),
    offsetMin: (civilDateUtcMs - utcMinuteFloorMs) / MS_PER_MINUTE + minuteOfDay,
  };
}

function dayNumToDow(dayNum: number): DayOfWeek {
  // 1970-01-01 (dayNum 0) was Thursday (4).
  return ((((dayNum + 4) % 7) + 7) % 7) as DayOfWeek;
}

/** First whole UTC minute in `[fromMs, toMs]` that satisfies a predicate which never turns back. */
function firstMinuteMs(fromMs: number, toMs: number, reached: (utcMs: number) => boolean): number {
  let lo = Math.floor(fromMs / MS_PER_MINUTE);
  let hi = Math.floor(toMs / MS_PER_MINUTE);
  while (lo < hi) {
    const mid = Math.floor((lo + hi) / 2);
    if (reached(mid * MS_PER_MINUTE)) {
      hi = mid;
    } else {
      lo = mid + 1;
    }
  }
  return lo * MS_PER_MINUTE;
}

/**
 * Finds the earliest UTC epoch millisecond where the local civil date in `fmt`
 * is `>= dayNum` (handling arbitrary IANA offsets, midnight DST transitions,
 * and skipped calendar dates in O(1) — 2 calls fast-path, <= 12 binary search).
 */
function findLocalDayStartUtcMs(fmt: Intl.DateTimeFormat, dayNum: number): number {
  const baseUtcMs = dayNum * MS_PER_DAY;
  const candMs = baseUtcMs - getZonedCivilMinute(fmt, baseUtcMs).offsetMin * MS_PER_MINUTE;
  if (
    getZonedCivilMinute(fmt, candMs).dayNum === dayNum &&
    getZonedCivilMinute(fmt, candMs - MS_PER_MINUTE).dayNum < dayNum
  ) {
    return candMs;
  }
  return firstMinuteMs(
    baseUtcMs - 15 * 3_600_000,
    baseUtcMs + 15 * 3_600_000,
    (utcMs) => getZonedCivilMinute(fmt, utcMs).dayNum >= dayNum,
  );
}

type Interval = readonly [start: number, end: number];

interface CompiledZonedSchedule {
  readonly fmt: Intl.DateTimeFormat;
  /** Enabled days indexed by `DayOfWeek`. */
  readonly daysByDow: ReadonlyArray<BusinessHoursDay | undefined>;
  readonly holidays: ReadonlySet<number>;
  readonly weeklyOpenMinutes: number;
}

function compileZonedSchedule(schedule: BusinessHoursSchedule): CompiledZonedSchedule {
  const valid = parseStrict(businessHoursScheduleSchema, schedule, "ticketSla.businessHours");
  const daysByDow = Array.from({ length: 7 }, (_, dow) =>
    valid.days.find((day) => day.dayOfWeek === dow && day.enabled),
  );
  // Summed over merged intervals: an overnight shift may overlap the next day's hours.
  const weeklyOpenMinutes = daysByDow
    .flatMap((_, dow) => getLocalOpenIntervals(daysByDow[(dow + 6) % 7], daysByDow[dow]))
    .reduce((sum, [start, end]) => sum + end - start, 0);

  return {
    fmt: getZonedFormatter(valid.timeZone),
    daysByDow,
    holidays: new Set(valid.holidays?.map((date) => parseHolidayDateToDayNum(date)!)),
    weeklyOpenMinutes,
  };
}

function mergeSortedIntervals(raw: readonly Interval[]): Interval[] {
  const merged: Array<[number, number]> = [];
  for (const [start, end] of [...raw].sort((a, b) => a[0] - b[0])) {
    const last = merged.at(-1);
    if (last !== undefined && start <= last[1]) {
      last[1] = Math.max(last[1], end);
    } else {
      merged.push([start, end]);
    }
  }
  return merged;
}

/** Open minutes of a local day, including the end of an overnight shift begun the day before. */
function getLocalOpenIntervals(
  previous: BusinessHoursDay | undefined,
  today: BusinessHoursDay | undefined,
): Interval[] {
  const raw: Interval[] = [];
  if (previous && previous.startMinute > previous.endMinute && previous.endMinute > 0) {
    raw.push([0, previous.endMinute]);
  }
  if (today) {
    const isOvernight = today.startMinute > today.endMinute;
    raw.push([today.startMinute, isOvernight ? MINUTES_PER_DAY : today.endMinute]);
  }
  return mergeSortedIntervals(raw);
}

function getUtcOpenIntervalsForDay(compiled: CompiledZonedSchedule, dayNum: number): Interval[] {
  const { fmt } = compiled;
  const shiftOf = (day: number): BusinessHoursDay | undefined =>
    compiled.holidays.has(day) ? undefined : compiled.daysByDow[dayNumToDow(day)];
  const localIntervals = getLocalOpenIntervals(shiftOf(dayNum - 1), shiftOf(dayNum));
  if (localIntervals.length === 0) {
    return [];
  }

  const dayStart = findLocalDayStartUtcMs(fmt, dayNum);
  const dayEnd = findLocalDayStartUtcMs(fmt, dayNum + 1);
  if (dayEnd <= dayStart) {
    return [];
  }

  const offsetAt = (utcMs: number): number => getZonedCivilMinute(fmt, utcMs).offsetMin;
  const lastMinute = dayEnd - MS_PER_MINUTE;
  const offStart = offsetAt(dayStart);
  const offEnd = offsetAt(lastMinute);
  const transition =
    offStart === offEnd
      ? dayEnd
      : firstMinuteMs(dayStart, lastMinute, (utcMs) => offsetAt(utcMs) !== offStart);

  // Always clamp to the exact UTC bounds of the day, so midnight spring-forward days (e.g.
  // Africa/Cairo, America/Havana, America/Santiago, Asia/Beirut, America/Nuuk, America/Asuncion)
  // never emit nonexistent pre-midnight intervals overlapping the previous day.
  const segments = [
    { from: dayStart, to: transition, offset: offStart },
    { from: transition, to: dayEnd, offset: offEnd },
  ];
  const utcMidnight = dayNum * MS_PER_DAY;
  return mergeSortedIntervals(
    segments
      .flatMap(({ from, to, offset }) =>
        localIntervals.map(([start, end]): Interval => [
          Math.max(from, utcMidnight + (start - offset) * MS_PER_MINUTE),
          Math.min(to, utcMidnight + (end - offset) * MS_PER_MINUTE),
        ]),
      )
      .filter(([start, end]) => end > start),
  );
}

function isFixedOffsetMultiWeekBlock(
  compiled: CompiledZonedSchedule,
  startDay: number,
  weeks: number,
): boolean {
  const endDay = startDay + weeks * 7;
  // Include startDay - 1 so an overnight shift spilling from a holiday is never missed.
  for (let day = startDay - 1; compiled.holidays.size > 0 && day < endDay; day++) {
    if (compiled.holidays.has(day)) {
      return false;
    }
  }
  const startMs = findLocalDayStartUtcMs(compiled.fmt, startDay);
  const endMs = findLocalDayStartUtcMs(compiled.fmt, endDay);
  if (endMs - startMs !== weeks * 7 * MS_PER_DAY) {
    return false;
  }
  // The midpoint guards against a double transition inside a multi-week block.
  const midMs = findLocalDayStartUtcMs(compiled.fmt, startDay + Math.floor((weeks * 7) / 2));
  const offStart = getZonedCivilMinute(compiled.fmt, startMs).offsetMin;
  return [midMs, endMs - MS_PER_MINUTE].every(
    (utcMs) => getZonedCivilMinute(compiled.fmt, utcMs).offsetMin === offStart,
  );
}

/**
 * Validates a schedule and returns the longest SLA target (in business minutes) that it is sure to
 * reach whatever the ticket's start date, or 0 when it has no open time at all. Checking targets
 * against this when settings are saved keeps `addBusinessMinutesZoned` from failing later, in the
 * middle of creating a ticket.
 */
export function maxReachableBusinessMinutes(schedule: BusinessHoursSchedule): number {
  const { weeklyOpenMinutes, holidays, daysByDow } = compileZonedSchedule(schedule);
  let lostToHolidays = 0;
  for (const day of holidays) {
    lostToHolidays += getLocalOpenIntervals(undefined, daysByDow[dayNumToDow(day)])
      .concat(getLocalOpenIntervals(daysByDow[dayNumToDow(day)], undefined))
      .reduce((sum, [start, end]) => sum + end - start, 0);
  }
  const reachable = GUARANTEED_SCAN_WEEKS * weeklyOpenMinutes - lostToHolidays;
  return Math.min(MAX_BUSINESS_MINUTES, Math.max(0, reachable));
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
  if (compiled.weeklyOpenMinutes === 0) {
    throw new AdapterValidationError(
      "Business hours schedule has no enabled open working minutes.",
    );
  }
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
  const weeklyMs = compiled.weeklyOpenMinutes * MS_PER_MINUTE;
  const startDay = getZonedCivilMinute(compiled.fmt, validStartMs).dayNum;
  const maxDay = startDay + MAX_ZONED_SCAN_DAYS;

  let day = startDay;
  while (day <= maxDay) {
    // Jump whole weeks while holiday-free & DST-free; strictly `< remainingMs` of them, so the
    // deadline is never overshot mid-week. The start day is always scanned: it may be partly over.
    if (day > startDay && remainingMs > weeklyMs) {
      const maxWeeks = Math.min(
        8,
        Math.floor((remainingMs - 1) / weeklyMs),
        Math.floor((maxDay - day) / 7),
      );
      const weeks = [maxWeeks, 1].find(
        (n) => n >= 1 && n <= maxWeeks && isFixedOffsetMultiWeekBlock(compiled, day, n),
      );
      if (weeks !== undefined) {
        day += weeks * 7;
        remainingMs -= weeks * weeklyMs;
        continue;
      }
    }

    for (const [ivStart, ivEnd] of getUtcOpenIntervalsForDay(compiled, day)) {
      const from = Math.max(ivStart, validStartMs);
      const availMs = Math.max(0, ivEnd - from);
      if (availMs > 0 && remainingMs <= availMs) {
        return from + remainingMs;
      }
      remainingMs -= availMs;
    }
    day += 1;
  }

  throw new AdapterValidationError(
    "Business hours deadline calculation exceeded maximum scan horizon without exhausting budget.",
    { budgetMinutes: validBudget, maxScanDays: MAX_ZONED_SCAN_DAYS },
  );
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
  return SLA_EVAL_BY_TAG[ticketSlaKernel.eval_sla(toBendState(validState), validNow).$];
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

export function matchesQueue(queue: QueueKind, ticket: QueueTicketView, actorId: string): boolean {
  const validQueue = parseStrict(queueKindSchema, queue, "ticketSla.queue");
  const validTicket = parseStrict(queueTicketViewSchema, ticket, "ticketSla.ticket");
  const validActorId = parseStrict(nonEmptyStringSchema, actorId, "ticketSla.actorId");

  const userCanon = new IdCanonicalizer();
  const bendActorId = userCanon.intern(validActorId);
  const bendTicket: BendQueueTicketView = {
    $: "QTicket",
    status: BEND_STATUS[validTicket.status],
    is_snoozed: validTicket.isSnoozed,
    assignee_id: toBendMaybe(
      validTicket.assigneeId === null ? null : userCanon.intern(validTicket.assigneeId),
    ),
    inbox_allowed: validTicket.inboxAllowed,
    sla_overdue: validTicket.slaOverdue,
    sla_due_soon: validTicket.slaDueSoon,
  };
  return ticketSlaKernel.matches_queue(BEND_QUEUE_KIND[validQueue], bendTicket, bendActorId);
}
