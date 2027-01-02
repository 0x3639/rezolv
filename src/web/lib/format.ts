// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import type { BusinessHoursDay, BusinessHoursSchedule, SlaKind, SlaState } from "../types/api";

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

/** Monday to Friday, 09:00 to 17:00. */
const DEFAULT_BUSINESS_DAYS: readonly BusinessHoursDay[] = ([0, 1, 2, 3, 4, 5, 6] as const).map(
  (dayOfWeek) => ({
    dayOfWeek,
    enabled: dayOfWeek >= 1 && dayOfWeek <= 5,
    startMinute: 540,
    endMinute: 1020,
  }),
);

const pad2 = (value: number): string => String(value).padStart(2, "0");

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
      timeZone,
    }).format(new Date(timestampMs));
  } catch {
    return new Date(timestampMs).toLocaleString();
  }
}

export function formatTimeHHMM(timestampMs: number): string {
  const date = new Date(timestampMs);
  return `${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
}

interface SlaCountdownDisplay {
  readonly label: string;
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
  nowMs: number,
  ticket: {
    readonly snoozedUntil?: number | null;
    readonly firstResponseAt?: number | null;
    readonly nextSlaKind?: SlaKind | null;
  } = {},
): SlaCountdownDisplay | null {
  const isSnoozed = (ticket.snoozedUntil ?? 0) > nowMs;
  const isAnswered = ticket.nextSlaKind === "first_response" && Boolean(ticket.firstResponseAt);
  if (dueAtMs === null || slaState === "none" || isSnoozed || isAnswered) {
    return null;
  }
  const remainingMs = dueAtMs - nowMs;
  const duration = formatDurationShort(Math.abs(remainingMs));
  if (remainingMs <= 0 || slaState === "breached") {
    return { label: `Overdue by ${duration}`, tone: "breached" };
  }
  return { label: `Due in ${duration}`, tone: slaState === "due_soon" ? "due_soon" : "ok" };
}

// ---------------------------------------------------------------------------
// Business-Hours-Aware Snooze Presets
// ---------------------------------------------------------------------------

interface SnoozePreset {
  readonly id: string;
  readonly label: string;
  readonly description: string;
  readonly untilMs: number;
}

const SHORT_DAY_NAMES = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"] as const;

/** `undefined`, the browser's own time zone, unless the name is one the browser knows. */
function knownTimeZone(timeZone: string | undefined): string | undefined {
  try {
    new Intl.DateTimeFormat("en-US", { timeZone });
    return timeZone;
  } catch {
    return undefined;
  }
}

/** Date and time shown by a clock in `timeZone`, encoded as if it were UTC for easy arithmetic. */
function toWallClock(epochMs: number, timeZone: string | undefined): number {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone,
    year: "numeric",
    month: "numeric",
    day: "numeric",
    hour: "numeric",
    minute: "numeric",
    hourCycle: "h23",
  }).formatToParts(epochMs);
  const part = (type: Intl.DateTimeFormatPartTypes): number =>
    Number(parts.find((candidate) => candidate.type === type)?.value);
  return Date.UTC(part("year"), part("month") - 1, part("day"), part("hour"), part("minute"));
}

/** Inverse of `toWallClock`. The second pass corrects a guess on the wrong side of a DST change. */
function fromWallClock(wallClock: number, timeZone: string | undefined): number {
  let epochMs = wallClock;
  for (let pass = 0; pass < 2; pass += 1) {
    epochMs += wallClock - toWallClock(epochMs, timeZone);
  }
  return epochMs;
}

/**
 * Snooze presets from the workspace's business hours (default 09:00-17:00 Mon-Fri). Presets with
 * the same time appear once: on a Friday, tomorrow's and next week's are both Monday 09:00.
 */
export function computeSnoozePresets(
  nowMs: number,
  businessHours?: BusinessHoursSchedule | null,
): SnoozePreset[] {
  const schedule =
    businessHours && businessHours.enabled !== false && businessHours.days.some((d) => d.enabled)
      ? businessHours
      : null;
  const timeZone = knownTimeZone(schedule?.timeZone);
  const today = new Date(toWallClock(nowMs, timeZone));
  const midnight = today.setUTCHours(0, 0, 0, 0);

  /** Start of the first business day that is at least `minDays` days away. */
  const nextOpening = (minDays: number) => {
    for (let days = minDays; days <= minDays + 30; days += 1) {
      const date = new Date(midnight + days * DAY_MS);
      const weekday = date.getUTCDay();
      const hours = (schedule?.days ?? DEFAULT_BUSINESS_DAYS).find((d) => d.dayOfWeek === weekday);
      const isHoliday = schedule?.holidays?.includes(date.toISOString().slice(0, 10)) ?? false;
      if (hours?.enabled && !isHoliday) {
        const { startMinute } = hours;
        const dayName = SHORT_DAY_NAMES[weekday]!;
        return {
          days,
          weekday,
          dayName,
          description: `${dayName} ${pad2(Math.floor(startMinute / 60))}:${pad2(startMinute % 60)}`,
          untilMs: fromWallClock(date.getTime() + startMinute * MINUTE_MS, timeZone),
        };
      }
    }
    return null;
  };

  const twoHoursMs = Math.ceil((nowMs + 2 * HOUR_MS) / MINUTE_MS) * MINUTE_MS;
  const presets: SnoozePreset[] = [
    {
      id: "in_2_hours",
      label: "In 2 hours",
      description: formatDateTime(twoHoursMs, timeZone),
      untilMs: twoHoursMs,
    },
  ];

  const nextDay = nextOpening(1);
  if (nextDay) {
    presets.push({
      id: "next_business_day",
      label: nextDay.days === 1 ? "Tomorrow" : `Next business day (${nextDay.dayName})`,
      description: nextDay.description,
      untilMs: nextDay.untilMs,
    });
  }

  const daysUntilNextMonday = (8 - today.getUTCDay()) % 7 || 7;
  const nextWeek = nextOpening(daysUntilNextMonday);
  if (nextWeek) {
    presets.push({
      id: "next_week",
      label: nextWeek.weekday === 1 ? "Monday" : `Next week (${nextWeek.dayName})`,
      description: nextWeek.description,
      untilMs: nextWeek.untilMs,
    });
  }

  return presets.filter(
    (preset, index) => presets.findIndex((p) => p.untilMs === preset.untilMs) === index,
  );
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
  const date = `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
  return `${date}T${formatTimeHHMM(nowMs)}`;
}

// ---------------------------------------------------------------------------
// Attachment Preflight Validation (matches src/repos/attachments.ts)
// ---------------------------------------------------------------------------

type AttachmentPreflightResult =
  { readonly ok: true } | { readonly ok: false; readonly error: string };

export function validateAttachmentFile({
  name,
  size,
  type,
}: Pick<File, "name" | "size" | "type">): AttachmentPreflightResult {
  if (size < 1) {
    return { ok: false, error: "Empty files cannot be attached." };
  }
  if (size > MAX_ATTACHMENT_BYTES) {
    const limit = formatBytes(MAX_ATTACHMENT_BYTES);
    return { ok: false, error: `File exceeds the maximum attachment size of ${limit}.` };
  }
  const mimeType = type.toLowerCase().split(";")[0]!.trim();
  if (BLOCKED_ATTACHMENT_MIME_TYPES.has(mimeType)) {
    return {
      ok: false,
      error: `Files of type "${mimeType}" cannot be attached for security reasons.`,
    };
  }
  const extension = /.(\.[^.]*)$/.exec(name.trim().toLowerCase())?.[1] ?? "";
  if (BLOCKED_ATTACHMENT_EXTENSIONS.has(extension)) {
    return {
      ok: false,
      error: `Files with extension "${extension}" cannot be attached for security reasons.`,
    };
  }
  return { ok: true };
}
