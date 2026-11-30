// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { decryptField, decryptNullableField, type Keyring } from "../crypto";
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

export const ALLOWED_REPORT_DAYS = [7, 14, 30, 90] as const;
export type ReportWindowDays = (typeof ALLOWED_REPORT_DAYS)[number];

export const DEFAULT_REPORT_DAYS: ReportWindowDays = 30;
export const REPORT_SAMPLE_LIMIT = 10_000;
const CSV_EXPORT_CHUNK_SIZE = 500;
const DAY_MS = 86_400_000;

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

interface DailyCountRow {
  readonly day: string;
  readonly cnt: number;
}

interface CreatedAggRow {
  readonly total_created: number;
  readonly response_count: number;
  readonly avg_first_response_min: number | null;
}

interface ResolvedAggRow {
  readonly total_resolved: number;
  readonly resolution_count: number;
  readonly avg_resolution_min: number | null;
}

interface BacklogAggRow {
  readonly open_cnt: number;
  readonly overdue_cnt: number;
  readonly due_soon_cnt: number;
}

interface GroupCountRow {
  readonly bucket: string;
  readonly cnt: number;
}

interface CsatAggRow {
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
export function parseReportWindowDays(raw: string | number | null | undefined): ReportWindowDays {
  if (raw === null || raw === undefined || raw === "") {
    return DEFAULT_REPORT_DAYS;
  }
  const parsed = typeof raw === "number" ? raw : Number(raw);
  if (parsed === 7 || parsed === 14 || parsed === 30 || parsed === 90) {
    return parsed;
  }
  throw new ValidationError("days must be one of 7, 14, 30, or 90.");
}

function startOfUtcDayMs(epochMs: number): number {
  const d = new Date(epochMs);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate());
}

function formatUtcDate(epochMs: number): string {
  return new Date(epochMs).toISOString().slice(0, 10);
}

function roundMetric(val: number | null | undefined): number | null {
  if (typeof val !== "number" || !Number.isFinite(val)) {
    return null;
  }
  return Math.round(val * 100) / 100;
}

function computeWindowBounds(
  days: ReportWindowDays,
  nowMs: number,
): {
  readonly startAt: number;
  readonly endAt: number;
  readonly dateKeys: readonly string[];
} {
  const todayStart = startOfUtcDayMs(nowMs);
  const startAt = todayStart - (days - 1) * DAY_MS;
  const dateKeys: string[] = [];
  for (let i = 0; i < days; i++) {
    dateKeys.push(formatUtcDate(startAt + i * DAY_MS));
  }
  return { startAt, endAt: nowMs, dateKeys };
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
  days: ReportWindowDays = DEFAULT_REPORT_DAYS,
  nowMs: number = Date.now(),
): Promise<ReportSummaryResult> {
  const { startAt, endAt, dateKeys } = computeWindowBounds(days, nowMs);
  const inboxClause = buildTicketInboxClause(principal, "t");
  const orgId = principal.organizationId;

  const [
    createdAggRes,
    resolvedAggRes,
    backlogAggRes,
    csatAggRes,
    dailyCreatedRes,
    dailyResolvedRes,
    byStatusRes,
    byPriorityRes,
  ] = await d1.batch([
    // 1. Created count + first response avg (strictly using `tickets.first_response_at`, never internal notes)
    d1
      .prepare(
        `SELECT
           COUNT(*) AS total_created,
           COUNT(CASE WHEN t.first_response_at IS NOT NULL AND t.first_response_at >= t.created_at THEN 1 END) AS response_count,
           AVG(CASE WHEN t.first_response_at IS NOT NULL AND t.first_response_at >= t.created_at
                    THEN (t.first_response_at - t.created_at) / 60000.0 END) AS avg_first_response_min
         FROM tickets t
         WHERE t.organization_id = ?
           AND t.created_at >= ?
           AND t.created_at <= ?
           AND ${inboxClause.sql}`,
      )
      .bind(orgId, startAt, endAt, ...inboxClause.params),

    // 2. Resolved count + resolution avg (backed by `tickets_org_resolved_idx`)
    d1
      .prepare(
        `SELECT
           COUNT(*) AS total_resolved,
           COUNT(CASE WHEN t.resolved_at >= t.created_at THEN 1 END) AS resolution_count,
           AVG(CASE WHEN t.resolved_at >= t.created_at
                    THEN (t.resolved_at - t.created_at) / 60000.0 END) AS avg_resolution_min
         FROM tickets t
         WHERE t.organization_id = ?
           AND t.resolved_at IS NOT NULL
           AND t.resolved_at >= ?
           AND t.resolved_at <= ?
           AND ${inboxClause.sql}`,
      )
      .bind(orgId, startAt, endAt, ...inboxClause.params),

    // 3. Active backlog KPIs (index-backed via `tickets_org_status_updated_idx` — zero full-org scan!)
    d1
      .prepare(
        `SELECT
           COUNT(*) AS open_cnt,
           COALESCE(SUM(CASE WHEN (t.snoozed_until IS NULL OR t.snoozed_until <= ?)
                              AND t.sla_state = 'breached' THEN 1 ELSE 0 END), 0) AS overdue_cnt,
           COALESCE(SUM(CASE WHEN (t.snoozed_until IS NULL OR t.snoozed_until <= ?)
                              AND t.sla_state = 'due_soon' THEN 1 ELSE 0 END), 0) AS due_soon_cnt
         FROM tickets t
         WHERE t.organization_id = ?
           AND t.status IN ('open', 'pending', 'waiting_customer')
           AND ${inboxClause.sql}`,
      )
      .bind(nowMs, nowMs, orgId, ...inboxClause.params),

    // 4. CSAT metrics (backed by `csat_org_sent_idx` joined with `tickets` for `InboxLattice`)
    d1
      .prepare(
        `SELECT
           COUNT(*) AS surveys_sent,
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
      .bind(orgId, startAt, endAt, ...inboxClause.params),

    // 5. Daily created time-series
    d1
      .prepare(
        `SELECT
           strftime('%Y-%m-%d', t.created_at / 1000, 'unixepoch') AS day,
           COUNT(*) AS cnt
         FROM tickets t
         WHERE t.organization_id = ?
           AND t.created_at >= ?
           AND t.created_at <= ?
           AND ${inboxClause.sql}
         GROUP BY day
         ORDER BY day ASC`,
      )
      .bind(orgId, startAt, endAt, ...inboxClause.params),

    // 6. Daily resolved time-series
    d1
      .prepare(
        `SELECT
           strftime('%Y-%m-%d', t.resolved_at / 1000, 'unixepoch') AS day,
           COUNT(*) AS cnt
         FROM tickets t
         WHERE t.organization_id = ?
           AND t.resolved_at IS NOT NULL
           AND t.resolved_at >= ?
           AND t.resolved_at <= ?
           AND ${inboxClause.sql}
         GROUP BY day
         ORDER BY day ASC`,
      )
      .bind(orgId, startAt, endAt, ...inboxClause.params),

    // 7. Breakdown by status (tickets created in window)
    d1
      .prepare(
        `SELECT t.status AS bucket, COUNT(*) AS cnt
         FROM tickets t
         WHERE t.organization_id = ?
           AND t.created_at >= ?
           AND t.created_at <= ?
           AND ${inboxClause.sql}
         GROUP BY t.status`,
      )
      .bind(orgId, startAt, endAt, ...inboxClause.params),

    // 8. Breakdown by priority (tickets created in window)
    d1
      .prepare(
        `SELECT t.priority AS bucket, COUNT(*) AS cnt
         FROM tickets t
         WHERE t.organization_id = ?
           AND t.created_at >= ?
           AND t.created_at <= ?
           AND ${inboxClause.sql}
         GROUP BY t.priority`,
      )
      .bind(orgId, startAt, endAt, ...inboxClause.params),
  ]);

  const createdAgg = (createdAggRes?.results?.[0] as CreatedAggRow | undefined) ?? {
    total_created: 0,
    response_count: 0,
    avg_first_response_min: null,
  };
  const resolvedAgg = (resolvedAggRes?.results?.[0] as ResolvedAggRow | undefined) ?? {
    total_resolved: 0,
    resolution_count: 0,
    avg_resolution_min: null,
  };
  const backlogAgg = (backlogAggRes?.results?.[0] as BacklogAggRow | undefined) ?? {
    open_cnt: 0,
    overdue_cnt: 0,
    due_soon_cnt: 0,
  };
  const csatAgg = (csatAggRes?.results?.[0] as CsatAggRow | undefined) ?? {
    surveys_sent: 0,
    rated_count: 0,
    avg_rating: null,
  };

  const createdByDay = new Map<string, number>();
  for (const row of (dailyCreatedRes?.results ?? []) as DailyCountRow[]) {
    if (typeof row.day === "string") {
      createdByDay.set(row.day, row.cnt);
    }
  }

  const resolvedByDay = new Map<string, number>();
  for (const row of (dailyResolvedRes?.results ?? []) as DailyCountRow[]) {
    if (typeof row.day === "string") {
      resolvedByDay.set(row.day, row.cnt);
    }
  }

  const daily: ReportDailyPoint[] = dateKeys.map((date) => ({
    date,
    created: createdByDay.get(date) ?? 0,
    resolved: resolvedByDay.get(date) ?? 0,
  }));

  const byStatus: Record<TicketStatus, number> = {
    open: 0,
    pending: 0,
    waiting_customer: 0,
    resolved: 0,
    closed: 0,
  };
  for (const row of (byStatusRes?.results ?? []) as GroupCountRow[]) {
    if ((TICKET_STATUSES as readonly string[]).includes(row.bucket)) {
      byStatus[row.bucket as TicketStatus] = row.cnt;
    }
  }

  const byPriority: Record<TicketPriority, number> = {
    low: 0,
    normal: 0,
    high: 0,
    urgent: 0,
  };
  for (const row of (byPriorityRes?.results ?? []) as GroupCountRow[]) {
    if ((TICKET_PRIORITIES as readonly string[]).includes(row.bucket)) {
      byPriority[row.bucket as TicketPriority] = row.cnt;
    }
  }

  return {
    window: {
      days,
      startAt,
      endAt,
    },
    kpis: {
      created: createdAgg.total_created,
      resolved: resolvedAgg.total_resolved,
      open: backlogAgg.open_cnt,
      overdue: backlogAgg.overdue_cnt,
      dueSoon: backlogAgg.due_soon_cnt,
      avgFirstResponseMinutes: roundMetric(createdAgg.avg_first_response_min),
      avgResolutionMinutes: roundMetric(resolvedAgg.avg_resolution_min),
      csatAverage: roundMetric(csatAgg.avg_rating),
      csatCount: csatAgg.rated_count,
      surveysSent: csatAgg.surveys_sent,
    },
    daily,
    byStatus,
    byPriority,
    sampled: {
      // SQLite AVG/COUNT computes exact aggregates across the entire window without row truncation.
      responseTruncated: false,
      resolutionTruncated: false,
      limit: REPORT_SAMPLE_LIMIT,
    },
  };
}

export const REPORT_CSV_HEADERS = [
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
  days: ReportWindowDays = DEFAULT_REPORT_DAYS,
  nowMs: number = Date.now(),
): ReadableStream<Uint8Array> {
  const { startAt, endAt } = computeWindowBounds(days, nowMs);
  const inboxClause = buildTicketInboxClause(principal, "t");
  const orgId = principal.organizationId;

  async function* generateRows(): AsyncGenerator<readonly unknown[]> {
    let cursorCreatedAt: number | null = null;
    let cursorId: string | null = null;

    while (true) {
      const whereParts = [
        "t.organization_id = ?",
        "t.created_at >= ?",
        "t.created_at <= ?",
        inboxClause.sql,
      ];
      const params: (string | number)[] = [orgId, startAt, endAt, ...inboxClause.params];

      if (cursorCreatedAt !== null && cursorId !== null) {
        whereParts.push("(t.created_at < ? OR (t.created_at = ? AND t.id < ?))");
        params.push(cursorCreatedAt, cursorCreatedAt, cursorId);
      }

      const res = await d1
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
           WHERE ${whereParts.join(" AND ")}
           ORDER BY t.created_at DESC, t.id DESC
           LIMIT ?`,
        )
        .bind(...params, CSV_EXPORT_CHUNK_SIZE)
        .all<ExportTicketRow>();

      const rows = res.results;
      if (rows.length === 0) {
        break;
      }

      const decryptedRows = await Promise.all(
        rows.map(async (row) => {
          const [subject, customerName, customerEmail, csatComment] = await Promise.all([
            decryptField(
              keyring,
              {
                organizationId: orgId,
                tableName: "tickets",
                rowId: row.id,
                columnName: "subject",
              },
              row.subject,
            ),
            decryptField(
              keyring,
              {
                organizationId: orgId,
                tableName: "customers",
                rowId: row.customer_id,
                columnName: "name",
              },
              row.customer_name,
            ),
            decryptField(
              keyring,
              {
                organizationId: orgId,
                tableName: "customers",
                rowId: row.customer_id,
                columnName: "email",
              },
              row.customer_email,
            ),
            row.csat_id !== null && row.csat_comment !== null
              ? decryptNullableField(
                  keyring,
                  {
                    organizationId: orgId,
                    tableName: "csat_surveys",
                    rowId: row.csat_id,
                    columnName: "comment",
                  },
                  row.csat_comment,
                )
              : Promise.resolve(null),
          ]);

          const firstResponseMinutes =
            row.first_response_at !== null && row.first_response_at >= row.created_at
              ? roundMetric((row.first_response_at - row.created_at) / 60_000)
              : null;
          const resolutionMinutes =
            row.resolved_at !== null && row.resolved_at >= row.created_at
              ? roundMetric((row.resolved_at - row.created_at) / 60_000)
              : null;

          return [
            row.number,
            row.id,
            subject,
            row.status,
            row.priority,
            customerName,
            customerEmail,
            new Date(row.created_at).toISOString(),
            row.first_response_at !== null ? new Date(row.first_response_at).toISOString() : "",
            firstResponseMinutes,
            row.resolved_at !== null ? new Date(row.resolved_at).toISOString() : "",
            resolutionMinutes,
            row.sla_state,
            row.csat_rating,
            csatComment ?? "",
          ] as const;
        }),
      );

      for (const csvRow of decryptedRows) {
        yield csvRow;
      }

      if (rows.length < CSV_EXPORT_CHUNK_SIZE) {
        break;
      }
      const last = rows[rows.length - 1]!;
      cursorCreatedAt = last.created_at;
      cursorId = last.id;
    }
  }

  return createCsvReadableStream(REPORT_CSV_HEADERS, generateRows());
}
