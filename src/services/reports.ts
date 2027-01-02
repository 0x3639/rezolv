// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { decryptRow, type Keyring } from "../crypto";
import { buildTicketInboxClause } from "../repos";
import { createCsvReadableStream } from "../security";
import { ValidationError } from "../shared/errors";
import {
  TICKET_PRIORITIES,
  TICKET_STATUSES,
  type Principal,
  type TicketPriority,
  type TicketStatus,
} from "../shared/types";

const ALLOWED_REPORT_DAYS = [7, 14, 30, 90] as const;
type ReportWindowDays = (typeof ALLOWED_REPORT_DAYS)[number];

const DEFAULT_REPORT_DAYS: ReportWindowDays = 30;
const REPORT_SAMPLE_LIMIT = 10_000;
const CSV_EXPORT_CHUNK_SIZE = 500;
const DAY_MS = 86_400_000;
const MINUTE_MS = 60_000;

export interface ReportSummaryKpis {
  readonly created: number;
  readonly resolved: number;
  readonly open: number;
  readonly overdue: number;
  readonly dueSoon: number;
  readonly avgFirstResponseMinutes: number | null;
  readonly avgResolutionMinutes: number | null;
  readonly csatAverage: number | null;
  readonly csatCount: number;
  readonly surveysSent: number;
}

export interface ReportDailyPoint {
  readonly date: string;
  readonly created: number;
  readonly resolved: number;
}

export interface ReportSummaryResult {
  readonly window: {
    readonly days: ReportWindowDays;
    readonly startAt: number;
    readonly endAt: number;
  };
  readonly kpis: ReportSummaryKpis;
  readonly daily: readonly ReportDailyPoint[];
  readonly byStatus: Readonly<Record<TicketStatus, number>>;
  readonly byPriority: Readonly<Record<TicketPriority, number>>;
  readonly sampled: {
    readonly responseTruncated: boolean;
    readonly resolutionTruncated: boolean;
    readonly limit: number;
  };
}

/** Tickets of one group, with the count and sum of their known durations. */
interface DurationRow {
  readonly cnt: number;
  readonly timed: number;
  readonly total_ms: number | null;
}

interface CreatedRow extends DurationRow {
  readonly day: string;
  readonly status: string;
  readonly priority: string;
}

interface ResolvedRow extends DurationRow {
  readonly day: string;
}

interface BacklogRow {
  readonly open_cnt: number;
  readonly overdue_cnt: number;
  readonly due_soon_cnt: number;
}

interface CsatRow {
  readonly surveys_sent: number;
  readonly rated_count: number;
  readonly avg_rating: number | null;
}

interface ExportTicketRow {
  readonly id: string;
  readonly number: number;
  readonly subject: string;
  readonly status: string;
  readonly priority: string;
  readonly customer_id: string;
  readonly customer_name: string;
  readonly customer_email: string;
  readonly created_at: number;
  readonly first_response_at: number | null;
  readonly resolved_at: number | null;
  readonly sla_state: string;
  readonly csat_id: string | null;
  readonly csat_rating: number | null;
  readonly csat_comment: string | null;
}

/**
 * Parses and validates the `?days=7|14|30|90` query parameter (defaults to `30`).
 */
export function parseReportWindowDays(raw: string | undefined): ReportWindowDays {
  if (!raw) {
    return DEFAULT_REPORT_DAYS;
  }
  const days = ALLOWED_REPORT_DAYS.find((allowed) => allowed === Number(raw));
  if (days === undefined) {
    throw new ValidationError("days must be one of 7, 14, 30, or 90.");
  }
  return days;
}

function roundMetric(value: number | null): number | null {
  return value === null ? null : Math.round(value * 100) / 100;
}

/** Minutes between two events, or `null` when the second is missing or precedes the first. */
function elapsedMinutes(startMs: number, endMs: number | null): number | null {
  return endMs !== null && endMs >= startMs ? roundMetric((endMs - startMs) / MINUTE_MS) : null;
}

/** The last `days` UTC calendar days, including today. */
function computeWindowBounds(days: ReportWindowDays) {
  const endAt = Date.now();
  const startAt = endAt - (endAt % DAY_MS) - (days - 1) * DAY_MS;
  return { startAt, endAt };
}

function countBy<Column extends string, Key extends string>(
  rows: readonly ({ readonly cnt: number } & Readonly<Record<Column, string>>)[],
  column: Column,
  keys: readonly Key[],
): Record<Key, number> {
  const counts = new Map<string, number>();
  for (const row of rows) {
    counts.set(row[column], (counts.get(row[column]) ?? 0) + row.cnt);
  }
  return Object.fromEntries(keys.map((key) => [key, counts.get(key) ?? 0])) as Record<Key, number>;
}

function totals(rows: readonly DurationRow[]) {
  const sum = (pick: (row: DurationRow) => number) => rows.reduce((acc, row) => acc + pick(row), 0);
  const timed = sum((row) => row.timed);
  return {
    count: sum((row) => row.cnt),
    avgMinutes:
      timed === 0 ? null : roundMetric(sum((row) => row.total_ms ?? 0) / timed / MINUTE_MS),
  };
}

/**
 * Computes workspace KPIs, daily created vs resolved time-series, and status/priority
 * breakdowns using batched index-backed D1 queries (`tickets_org_created_idx`,
 * `tickets_org_resolved_idx`, `csat_org_sent_idx`) strictly enforcing `organization_id`
 * AND `InboxLattice`.
 */
export async function getReportSummary(
  d1: D1Database,
  principal: Principal,
  days: ReportWindowDays,
): Promise<ReportSummaryResult> {
  const { startAt, endAt } = computeWindowBounds(days);
  const inboxClause = buildTicketInboxClause(principal, "t");
  const windowParams = [principal.organizationId, startAt, endAt, ...inboxClause.params];

  const results = await d1.batch([
    // 1. Tickets created in the window: daily series, status / priority breakdowns and first
    //    response time (strictly using `tickets.first_response_at`, never internal notes)
    d1
      .prepare(
        `SELECT strftime('%Y-%m-%d', t.created_at / 1000, 'unixepoch') AS day,
                t.status,
                t.priority,
                COUNT(*) AS cnt,
                COUNT(CASE WHEN t.first_response_at >= t.created_at THEN 1 END) AS timed,
                SUM(CASE WHEN t.first_response_at >= t.created_at
                         THEN t.first_response_at - t.created_at END) AS total_ms
         FROM tickets t
         WHERE t.organization_id = ?
           AND t.created_at >= ?
           AND t.created_at <= ?
           AND ${inboxClause.sql}
         GROUP BY day, t.status, t.priority`,
      )
      .bind(...windowParams),

    // 2. Tickets resolved in the window (backed by `tickets_org_resolved_idx`)
    d1
      .prepare(
        `SELECT strftime('%Y-%m-%d', t.resolved_at / 1000, 'unixepoch') AS day,
                COUNT(*) AS cnt,
                COUNT(CASE WHEN t.resolved_at >= t.created_at THEN 1 END) AS timed,
                SUM(CASE WHEN t.resolved_at >= t.created_at
                         THEN t.resolved_at - t.created_at END) AS total_ms
         FROM tickets t
         WHERE t.organization_id = ?
           AND t.resolved_at IS NOT NULL
           AND t.resolved_at >= ?
           AND t.resolved_at <= ?
           AND ${inboxClause.sql}
         GROUP BY day`,
      )
      .bind(...windowParams),

    // 3. Active backlog KPIs (index-backed via `tickets_org_status_updated_idx` — zero full-org scan!)
    d1
      .prepare(
        `SELECT COUNT(*) AS open_cnt,
                COUNT(CASE WHEN (t.snoozed_until IS NULL OR t.snoozed_until <= ?)
                            AND t.sla_state = 'breached' THEN 1 END) AS overdue_cnt,
                COUNT(CASE WHEN (t.snoozed_until IS NULL OR t.snoozed_until <= ?)
                            AND t.sla_state = 'due_soon' THEN 1 END) AS due_soon_cnt
         FROM tickets t
         WHERE t.organization_id = ?
           AND t.status IN ('open', 'pending', 'waiting_customer')
           AND ${inboxClause.sql}`,
      )
      .bind(endAt, endAt, principal.organizationId, ...inboxClause.params),

    // 4. CSAT metrics (backed by `csat_org_sent_idx` joined with `tickets` for `InboxLattice`)
    d1
      .prepare(
        `SELECT COUNT(*) AS surveys_sent,
                COUNT(cs.rating) AS rated_count,
                AVG(cs.rating) AS avg_rating
         FROM csat_surveys cs
         INNER JOIN tickets t
           ON t.id = cs.ticket_id
          AND t.organization_id = cs.organization_id
         WHERE cs.organization_id = ?
           AND cs.sent_at >= ?
           AND cs.sent_at <= ?
           AND ${inboxClause.sql}`,
      )
      .bind(...windowParams),
  ]);
  const [createdRows, resolvedRows, [backlog], [csat]] = results.map((res) => res.results) as [
    CreatedRow[],
    ResolvedRow[],
    [BacklogRow],
    [CsatRow],
  ];

  const dates = Array.from({ length: days }, (_, i) =>
    new Date(startAt + i * DAY_MS).toISOString().slice(0, 10),
  );
  const createdByDay = countBy(createdRows, "day", dates);
  const resolvedByDay = countBy(resolvedRows, "day", dates);
  const created = totals(createdRows);
  const resolved = totals(resolvedRows);

  return {
    window: { days, startAt, endAt },
    kpis: {
      created: created.count,
      resolved: resolved.count,
      open: backlog.open_cnt,
      overdue: backlog.overdue_cnt,
      dueSoon: backlog.due_soon_cnt,
      avgFirstResponseMinutes: created.avgMinutes,
      avgResolutionMinutes: resolved.avgMinutes,
      csatAverage: roundMetric(csat.avg_rating),
      csatCount: csat.rated_count,
      surveysSent: csat.surveys_sent,
    },
    daily: dates.map((date) => ({
      date,
      created: createdByDay[date]!,
      resolved: resolvedByDay[date]!,
    })),
    byStatus: countBy(createdRows, "status", TICKET_STATUSES),
    byPriority: countBy(createdRows, "priority", TICKET_PRIORITIES),
    sampled: {
      // SQLite aggregates are exact across the entire window without row truncation.
      responseTruncated: false,
      resolutionTruncated: false,
      limit: REPORT_SAMPLE_LIMIT,
    },
  };
}

const REPORT_CSV_HEADERS = [
  "ticket_number",
  "ticket_id",
  "subject",
  "status",
  "priority",
  "customer_name",
  "customer_email",
  "created_at",
  "first_response_at",
  "first_response_minutes",
  "resolved_at",
  "resolution_minutes",
  "sla_state",
  "csat_rating",
  "csat_comment",
] as const;

/**
 * Streams RFC 4180 formula-safe CSV rows for tickets created within the requested window,
 * keyset-paginated in chunks of 500 with on-the-fly FLE decryption and `LEFT JOIN csat_surveys`
 * (zero correlated subqueries; O(1) memory). Numeric metrics remain unprefixed numbers while
 * formula-leading strings are neutralized by `createCsvReadableStream`.
 */
export function createReportCsvStream(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  days: ReportWindowDays,
): ReadableStream<Uint8Array> {
  const { startAt, endAt } = computeWindowBounds(days);
  const inboxClause = buildTicketInboxClause(principal, "t");
  const organizationId = principal.organizationId;

  async function decryptExportRow(row: ExportTicketRow): Promise<readonly unknown[]> {
    const [ticket, customer, survey] = await Promise.all([
      decryptRow(keyring, "tickets", row, ["subject"], { organizationId }),
      decryptRow(
        keyring,
        "customers",
        { name: row.customer_name, email: row.customer_email },
        ["name", "email"],
        { organizationId, rowId: row.customer_id },
      ),
      decryptRow(keyring, "csat_surveys", { comment: row.csat_comment }, ["comment"], {
        organizationId,
        rowId: row.csat_id ?? "",
      }),
    ]);
    const isoOrBlank = (ms: number | null) => (ms === null ? "" : new Date(ms).toISOString());
    return [
      row.number,
      row.id,
      ticket.subject,
      row.status,
      row.priority,
      customer.name,
      customer.email,
      isoOrBlank(row.created_at),
      isoOrBlank(row.first_response_at),
      elapsedMinutes(row.created_at, row.first_response_at),
      isoOrBlank(row.resolved_at),
      elapsedMinutes(row.created_at, row.resolved_at),
      row.sla_state,
      row.csat_rating,
      survey.comment ?? "",
    ];
  }

  async function* generateRows(): AsyncGenerator<readonly unknown[]> {
    let last: ExportTicketRow | undefined;
    for (;;) {
      const { results } = await d1
        .prepare(
          `SELECT
             t.id,
             t.number,
             t.subject,
             t.status,
             t.priority,
             t.customer_id,
             c.name AS customer_name,
             c.email AS customer_email,
             t.created_at,
             t.first_response_at,
             t.resolved_at,
             t.sla_state,
             cs.id AS csat_id,
             cs.rating AS csat_rating,
             cs.comment AS csat_comment
           FROM tickets t
           INNER JOIN customers c
             ON c.id = t.customer_id
            AND c.organization_id = t.organization_id
           LEFT JOIN csat_surveys cs
             ON cs.ticket_id = t.id
            AND cs.organization_id = t.organization_id
           WHERE t.organization_id = ?
             AND t.created_at >= ?
             AND t.created_at <= ?
             AND ${inboxClause.sql}
             ${last ? "AND (t.created_at < ? OR (t.created_at = ? AND t.id < ?))" : ""}
           ORDER BY t.created_at DESC, t.id DESC
           LIMIT ?`,
        )
        .bind(
          organizationId,
          startAt,
          endAt,
          ...inboxClause.params,
          ...(last ? [last.created_at, last.created_at, last.id] : []),
          CSV_EXPORT_CHUNK_SIZE,
        )
        .all<ExportTicketRow>();

      yield* await Promise.all(results.map(decryptExportRow));
      if (results.length < CSV_EXPORT_CHUNK_SIZE) {
        return;
      }
      last = results.at(-1);
    }
  }

  return createCsvReadableStream(REPORT_CSV_HEADERS, generateRows());
}
