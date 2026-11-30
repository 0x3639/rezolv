// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import type { BusinessHoursDay, BusinessHoursSchedule, SlaKind, SlaState } from "../types/api";

export const MIN_ATTACHMENT_BYTES = 1;
export const MAX_ATTACHMENT_BYTES = 15 * 1024 * 1024; // 15 MiB

const MINUTE_MS = 60_000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;

const BLOCKED_ATTACHMENT_MIME_TYPES = new Set<string>([
  "text/html",
  "application/xhtml+xml",
  "image/svg+xml",
  "text/javascript",
  "application/javascript",
  "application/x-javascript",
  "text/ecmascript",
  "application/ecmascript",
  "text/xml",
  "application/xml",
]);

const BLOCKED_ATTACHMENT_EXTENSIONS = new Set<string>([
  ".html",
  ".htm",
  ".xhtml",
  ".svg",
  ".svgz",
  ".js",
  ".mjs",
  ".cjs",
  ".xml",
  ".exe",
  ".bat",
  ".cmd",
  ".sh",
  ".ps1",
  ".msi",
  ".dll",
  ".scr",
  ".pif",
  ".com",
  ".vbs",
]);

const DEFAULT_BUSINESS_DAYS: readonly BusinessHoursDay[] = [
  { dayOfWeek: 0, enabled: false, startMinute: 540, endMinute: 1020 },
  { dayOfWeek: 1, enabled: true, startMinute: 540, endMinute: 1020 },
  { dayOfWeek: 2, enabled: true, startMinute: 540, endMinute: 1020 },
  { dayOfWeek: 3, enabled: true, startMinute: 540, endMinute: 1020 },
  { dayOfWeek: 4, enabled: true, startMinute: 540, endMinute: 1020 },
  { dayOfWeek: 5, enabled: true, startMinute: 540, endMinute: 1020 },
  { dayOfWeek: 6, enabled: false, startMinute: 540, endMinute: 1020 },
];

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0 B";
  }
  if (bytes < 1024) {
    return `${Math.round(bytes)} B`;
  }
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  const formatted =
    value >= 10 ? Math.round(value).toString() : value.toFixed(1).replace(/\.0$/, "");
  return `${formatted} ${units[unitIdx]!}`;
}

export function formatRelativeTime(timestampMs: number, nowMs: number = Date.now()): string {
  const diffMs = nowMs - timestampMs;
  if (!Number.isFinite(diffMs)) {
    return "";
  }
  if (diffMs < 0) {
    const absMs = Math.abs(diffMs);
    if (absMs < MINUTE_MS) return "in <1m";
    if (absMs < HOUR_MS) return `in ${Math.round(absMs / MINUTE_MS)}m`;
    if (absMs < DAY_MS) return `in ${Math.round(absMs / HOUR_MS)}h`;
    return `in ${Math.round(absMs / DAY_MS)}d`;
  }
  if (diffMs < MINUTE_MS) {
    return "just now";
  }
  if (diffMs < HOUR_MS) {
    return `${Math.floor(diffMs / MINUTE_MS)}m`;
  }
  if (diffMs < DAY_MS) {
    return `${Math.floor(diffMs / HOUR_MS)}h`;
  }
  if (diffMs < 14 * DAY_MS) {
    return `${Math.floor(diffMs / DAY_MS)}d`;
  }
  return new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" }).format(
    new Date(timestampMs),
  );
}

export function formatDateTime(timestampMs: number, timeZone?: string): string {
  try {
    return new Intl.DateTimeFormat(undefined, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      ...(timeZone ? { timeZone } : {}),
    }).format(new Date(timestampMs));
  } catch {
    return new Date(timestampMs).toLocaleString();
  }
}

export function formatTimeHHMM(timestampMs: number): string {
  const d = new Date(timestampMs);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return `${hh}:${mm}`;
}

export interface SlaCountdownDisplay {
  readonly label: string;
  readonly compactLabel: string;
  readonly tone: "ok" | "due_soon" | "breached";
}

function formatDurationShort(ms: number): string {
  const totalMinutes = Math.max(1, Math.round(ms / MINUTE_MS));
  if (totalMinutes < 60) {
    return `${totalMinutes}m`;
  }
  const totalHours = Math.floor(totalMinutes / 60);
  const remMinutes = totalMinutes % 60;
  if (totalHours < 24) {
    return remMinutes > 0 && totalHours < 6 ? `${totalHours}h ${remMinutes}m` : `${totalHours}h`;
  }
  const days = Math.floor(totalHours / 24);
  const remHours = totalHours % 24;
  return remHours > 0 && days < 5 ? `${days}d ${remHours}h` : `${days}d`;
}

/**
 * Formats static, text-first SLA countdown badges (Spec 03 §2.3).
 * Returns `null` when no policy applies, first response is already met, or ticket is actively snoozed.
 */
export function formatSlaCountdown(
  dueAtMs: number | null,
  slaState: SlaState,
  nowMs: number = Date.now(),
  options?: {
    readonly snoozedUntil?: number | null;
    readonly firstResponseAt?: number | null;
    readonly nextSlaKind?: SlaKind | null;
  },
): SlaCountdownDisplay | null {
  if (dueAtMs === null || slaState === "none") {
    return null;
  }
  if (
    options?.snoozedUntil !== undefined &&
    options.snoozedUntil !== null &&
    options.snoozedUntil > nowMs
  ) {
    return null;
  }
  if (
    options?.nextSlaKind === "first_response" &&
    options.firstResponseAt !== undefined &&
    options.firstResponseAt !== null
  ) {
    return null;
  }

  const deltaMs = dueAtMs - nowMs;
  if (deltaMs <= 0 || slaState === "breached") {
    const overdue = formatDurationShort(Math.abs(deltaMs));
    return {
      label: `Overdue by ${overdue}`,
      compactLabel: `-${overdue}`,
      tone: "breached",
    };
  }
  const remaining = formatDurationShort(deltaMs);
  return {
    label: `Due in ${remaining}`,
    compactLabel: remaining,
    tone: slaState === "due_soon" ? "due_soon" : "ok",
  };
}

// ---------------------------------------------------------------------------
// Business-Hours-Aware Snooze Presets (deduplicating Fri/Sat/Sun timestamps)
// ---------------------------------------------------------------------------

export interface SnoozePreset {
  readonly id: string;
  readonly label: string;
  readonly description: string;
  readonly untilMs: number;
}

interface ZonedCalendarParts {
  readonly year: number;
  readonly month: number;
  readonly day: number;
  readonly weekday: number;
  readonly hour: number;
  readonly minute: number;
}

const WEEKDAY_MAP: Readonly<Record<string, number>> = {
  Sun: 0,
  Mon: 1,
  Tue: 2,
  Wed: 3,
  Thu: 4,
  Fri: 5,
  Sat: 6,
};

const SHORT_DAY_NAMES = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"] as const;

function resolveValidTimeZone(timeZone: string | undefined): string {
  if (timeZone && timeZone.trim().length > 0) {
    try {
      new Intl.DateTimeFormat("en-US", { timeZone }).format(new Date(0));
      return timeZone;
    } catch {
      // Fall back to system timezone or UTC.
    }
  }
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

function getZonedParts(epochMs: number, timeZone: string): ZonedCalendarParts {
  const formatter = new Intl.DateTimeFormat("en-US", {
    timeZone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    weekday: "short",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
  const parts = formatter.formatToParts(new Date(epochMs));
  const lookup = (type: Intl.DateTimeFormatPartTypes): string =>
    parts.find((p) => p.type === type)?.value ?? "";

  const rawHour = Number(lookup("hour"));
  return {
    year: Number(lookup("year")),
    month: Number(lookup("month")),
    day: Number(lookup("day")),
    weekday: WEEKDAY_MAP[lookup("weekday")] ?? 0,
    hour: rawHour === 24 ? 0 : rawHour,
    minute: Number(lookup("minute")),
  };
}

/**
 * Converts a wall-clock `(year, month, day, hour, minute)` in `timeZone` to UTC epoch ms
 * with two-pass offset convergence (accurate across DST transitions).
 */
function zonedWallClockToEpochMs(
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
  timeZone: string,
): number {
  const targetUtc = Date.UTC(year, month - 1, day, hour, minute, 0, 0);
  let guess = targetUtc;
  for (let pass = 0; pass < 2; pass += 1) {
    const actual = getZonedParts(guess, timeZone);
    const actualAsUtc = Date.UTC(
      actual.year,
      actual.month - 1,
      actual.day,
      actual.hour,
      actual.minute,
      0,
      0,
    );
    const diff = targetUtc - actualAsUtc;
    if (diff === 0) {
      break;
    }
    guess += diff;
  }
  return guess;
}

function addCalendarDays(
  year: number,
  month: number,
  day: number,
  deltaDays: number,
): { year: number; month: number; day: number; weekday: number } {
  const d = new Date(Date.UTC(year, month - 1, day + deltaDays, 12, 0, 0, 0));
  return {
    year: d.getUTCFullYear(),
    month: d.getUTCMonth() + 1,
    day: d.getUTCDate(),
    weekday: d.getUTCDay(),
  };
}

function formatYmd(year: number, month: number, day: number): string {
  return `${String(year).padStart(4, "0")}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}`;
}

function formatMinutesOfDay(minuteOfDay: number): string {
  const hh = String(Math.floor(minuteOfDay / 60)).padStart(2, "0");
  const mm = String(minuteOfDay % 60).padStart(2, "0");
  return `${hh}:${mm}`;
}

function findNextBusinessDayStart(
  nowParts: ZonedCalendarParts,
  startDeltaDays: number,
  timeZone: string,
  daysMap: ReadonlyMap<number, BusinessHoursDay>,
  holidaySet: ReadonlySet<string>,
  nowMs: number,
): { untilMs: number; weekday: number; startMinute: number } | null {
  for (let offset = startDeltaDays; offset <= startDeltaDays + 30; offset += 1) {
    const cal = addCalendarDays(nowParts.year, nowParts.month, nowParts.day, offset);
    const dayCfg = daysMap.get(cal.weekday);
    if (!dayCfg || !dayCfg.enabled) {
      continue;
    }
    if (holidaySet.has(formatYmd(cal.year, cal.month, cal.day))) {
      continue;
    }
    const startMinute = Math.max(0, Math.min(1_439, dayCfg.startMinute));
    const hour = Math.floor(startMinute / 60);
    const minute = startMinute % 60;
    const epochMs = zonedWallClockToEpochMs(cal.year, cal.month, cal.day, hour, minute, timeZone);
    if (epochMs > nowMs) {
      return { untilMs: epochMs, weekday: cal.weekday, startMinute };
    }
  }
  return null;
}

/**
 * Generates Snooze presets from org business hours (defaulting to 09:00-17:00 Mon-Fri)
 * and deduplicates identical timestamps (e.g., on Fri/Sat/Sun when Tomorrow and Next Week
 * both resolve to Monday 09:00).
 */
export function computeSnoozePresets(
  nowMs: number,
  businessHours?: BusinessHoursSchedule | null,
): SnoozePreset[] {
  const useCustom =
    businessHours !== null &&
    businessHours !== undefined &&
    businessHours.enabled !== false &&
    businessHours.days.some((d) => d.enabled);

  const timeZone = resolveValidTimeZone(useCustom ? businessHours.timeZone : undefined);
  const daysList = useCustom ? businessHours.days : DEFAULT_BUSINESS_DAYS;
  const holidaySet = new Set<string>(useCustom ? (businessHours.holidays ?? []) : []);
  const daysMap = new Map<number, BusinessHoursDay>();
  for (const day of daysList) {
    daysMap.set(day.dayOfWeek, day);
  }

  const nowParts = getZonedParts(nowMs, timeZone);
  const candidates: SnoozePreset[] = [];

  // 1. In 2 hours (rounded up to exact minute)
  const twoHoursMs = Math.ceil((nowMs + 2 * HOUR_MS) / MINUTE_MS) * MINUTE_MS;
  candidates.push({
    id: "in_2_hours",
    label: "In 2 hours",
    description: formatDateTime(twoHoursMs, timeZone),
    untilMs: twoHoursMs,
  });

  // 2. Tomorrow (next business day start)
  const nextBusinessDay = findNextBusinessDayStart(
    nowParts,
    1,
    timeZone,
    daysMap,
    holidaySet,
    nowMs,
  );
  if (nextBusinessDay) {
    const dayName = SHORT_DAY_NAMES[nextBusinessDay.weekday] ?? "Next day";
    const isActuallyTomorrow = nextBusinessDay.weekday === (nowParts.weekday + 1) % 7;
    candidates.push({
      id: "next_business_day",
      label: isActuallyTomorrow ? "Tomorrow" : `Next business day (${dayName})`,
      description: `${dayName} ${formatMinutesOfDay(nextBusinessDay.startMinute)}`,
      untilMs: nextBusinessDay.untilMs,
    });
  }

  // 3. Next week (start of next Monday, or first business day on/after next Monday)
  const daysUntilNextMonday = (8 - nowParts.weekday) % 7 || 7;
  const nextMondayBusiness = findNextBusinessDayStart(
    nowParts,
    daysUntilNextMonday,
    timeZone,
    daysMap,
    holidaySet,
    nowMs,
  );
  if (nextMondayBusiness) {
    const dayName = SHORT_DAY_NAMES[nextMondayBusiness.weekday] ?? "Mon";
    candidates.push({
      id: "next_week",
      label: nextMondayBusiness.weekday === 1 ? "Monday" : `Next week (${dayName})`,
      description: `${dayName} ${formatMinutesOfDay(nextMondayBusiness.startMinute)}`,
      untilMs: nextMondayBusiness.untilMs,
    });
  }

  // Deduplicate identical timestamps while keeping the earliest/most direct preset
  const seen = new Set<number>();
  const deduped: SnoozePreset[] = [];
  for (const preset of candidates) {
    if (preset.untilMs <= nowMs) {
      continue;
    }
    if (seen.has(preset.untilMs)) {
      continue;
    }
    seen.add(preset.untilMs);
    deduped.push(preset);
  }

  return deduped;
}

// ---------------------------------------------------------------------------
// Local End-of-Day API Key Expiration & Datetime-Local Min Helper
// ---------------------------------------------------------------------------

const DATE_INPUT_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

/**
 * Parses a `YYYY-MM-DD` date-input selection into local end-of-day (`23:59:59.999` local time)
 * so selecting today's date never creates an already-expired API key in any timezone (Spec 03 §2.4).
 */
export function parseLocalEndOfDay(dateStr: string): number | null {
  const match = DATE_INPUT_RE.exec(dateStr.trim());
  if (!match) {
    return null;
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const date = new Date(year, month - 1, day, 23, 59, 59, 999);
  if (date.getFullYear() !== year || date.getMonth() !== month - 1 || date.getDate() !== day) {
    return null;
  }
  return date.getTime();
}

export function formatLocalDateTimeInputMin(nowMs: number = Date.now()): string {
  const d = new Date(nowMs);
  const year = d.getFullYear();
  const month = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  const hour = String(d.getHours()).padStart(2, "0");
  const minute = String(d.getMinutes()).padStart(2, "0");
  return `${year}-${month}-${day}T${hour}:${minute}`;
}

// ---------------------------------------------------------------------------
// Attachment Preflight Validation (matches src/repos/attachments.ts)
// ---------------------------------------------------------------------------

export interface AttachmentPreflightInput {
  readonly name: string;
  readonly size: number;
  readonly type: string;
}

export type AttachmentPreflightResult =
  { readonly ok: true } | { readonly ok: false; readonly error: string };

function extractExtension(filename: string): string {
  const trimmed = filename.trim().toLowerCase();
  const dotIdx = trimmed.lastIndexOf(".");
  if (dotIdx <= 0) {
    return "";
  }
  return trimmed.slice(dotIdx);
}

export function validateAttachmentFile(
  file: AttachmentPreflightInput,
  maxBytes: number = MAX_ATTACHMENT_BYTES,
): AttachmentPreflightResult {
  if (!Number.isFinite(file.size) || file.size < MIN_ATTACHMENT_BYTES) {
    return { ok: false, error: "Empty files cannot be attached." };
  }
  if (file.size > maxBytes) {
    return {
      ok: false,
      error: `File exceeds the maximum attachment size of ${formatBytes(maxBytes)}.`,
    };
  }
  const normalizedMime = file.type.trim().toLowerCase().split(";")[0]?.trim() ?? "";
  if (normalizedMime.length > 0 && BLOCKED_ATTACHMENT_MIME_TYPES.has(normalizedMime)) {
    return {
      ok: false,
      error: `Files of type "${normalizedMime}" cannot be attached for security reasons.`,
    };
  }
  const ext = extractExtension(file.name);
  if (ext.length > 0 && BLOCKED_ATTACHMENT_EXTENSIONS.has(ext)) {
    return {
      ok: false,
      error: `Files with extension "${ext}" cannot be attached for security reasons.`,
    };
  }
  return { ok: true };
}
