// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { applyWake } from "../core";
import { createKeyring, encryptField, type Keyring } from "../crypto";
import { CRON_QUERIES } from "../db/cron-queries";
import type { Env } from "../env";
import { loadSelfHosts } from "../middleware";
import { sanitizeLogPayload } from "../security";
import {
  advanceRunningBackups,
  expireCompletedBackups,
  reapFailedBackups,
  scheduleDueWeeklyBackups,
} from "../services/backups";
import {
  attemptWebhookDelivery,
  DEFAULT_SLA_DUE_SOON_MS,
  WEBHOOK_DELIVERY_LEASE_MS,
  type WebhookDeliveryRow,
  type WebhookEndpointRow,
} from "../services/primitives";
import { eraseTicket } from "../services/privacy";
import { generateId, ID_PREFIXES } from "../shared/ids";
import type { Principal } from "../shared/types";
import {
  dispatchOrRunMaintenanceFallback,
  ORPHAN_ATTACHMENT_AGE_MS,
  OUTBOX_RETENTION_MS,
  STAGING_CLEANUP_AGE_MS,
  WEBHOOK_DELIVERY_RETENTION_MS,
} from "./maintenance";
import { rotateEncryptedFields } from "./rotate-fle";

export const MAX_CRON_D1_STATEMENTS = 35;
const MAIL_DISPATCH_LEASE_MS = 5 * 60_000;
const MAX_WEBHOOK_RETRIES_PER_TICK = 8;
const MAX_RETENTION_TICKETS_PER_TICK = 2;
const MAX_BACKUP_STATEMENTS_PER_TICK = 4;
const ONE_DAY_MS = 86_400_000;
const DOWNSTREAM_BUDGET_RESERVE = 10; // mailDispatch + cleanupDiscover + rotateFle + maintenance

// Isolate-local deterministic org-cursor rotation for multi-tenant fairness (>50 orgs)
let retentionOrgCursor = "";

/**
 * Resets isolate-local cron rotation cursors (for deterministic tests).
 */
export function clearCronStateCursors(): void {
  retentionOrgCursor = "";
}

/**
 * Thrown by `createBudgetedD1` BEFORE executing any D1 statement that would exceed the
 * hard per-tick statement ceiling (`<= 35`). Caught cleanly by `runStep` so statement #36
 * can NEVER execute on D1.
 */
export class CronBudgetExhaustedError extends Error {
  readonly used: number;
  readonly attemptedCost: number;
  readonly limit: number;

  constructor(used: number, attemptedCost: number, limit: number) {
    super(`Cron D1 statement budget exhausted (${used} + ${attemptedCost} > ${limit}).`);
    this.name = "CronBudgetExhaustedError";
    this.used = used;
    this.attemptedCost = attemptedCost;
    this.limit = limit;
  }
}

export interface RunScheduledMaintenanceOptions {
  readonly nowMs?: number;
  readonly fetchFn?: typeof fetch;
  readonly dohFetchFn?: typeof fetch;
  readonly allowTestDomains?: boolean;
  readonly maxD1Statements?: number;
}

export interface CronStepOutcome {
  readonly name: string;
  readonly ok: boolean;
  readonly skipped?: boolean;
  readonly error?: string;
  readonly d1Statements: number;
  readonly details?: Record<string, unknown>;
}

export interface RunScheduledMaintenanceResult {
  readonly nowMs: number;
  readonly d1StatementsUsed: number;
  readonly d1StatementBudget: number;
  readonly steps: readonly CronStepOutcome[];
}

interface CoreProbeRow {
  readonly exp_sessions: number;
  readonly exp_resets: number;
  readonly exp_invites: number;
  readonly exp_rl: number;
  readonly exp_sysmail: number;
  readonly exp_pde: number;
  readonly exp_dlq: number;
  readonly stale_out_lease: number;
  readonly stale_in_lease: number;
  readonly stale_wh_lease: number;
  readonly prune_wh: number;
  readonly has_retention: number;
  readonly has_bkp_sched: number;
  readonly has_bkp_run: number;
  readonly has_bkp_exp: number;
  readonly has_bkp_failed: number;
}

interface CleanupDiscoverProbeRow {
  readonly need_attachments: number;
  readonly need_staging: number;
  readonly need_uploads: number;
  readonly need_outbox: number;
}

/**
 * Single 16-way covering-index `EXISTS` probe using exact partial/cron index predicates.
 * Executes with ZERO table `SCAN` and ZERO `USE TEMP B-TREE` in SQLite.
 */
export const CORE_CRON_EXISTS_PROBE_SQL = `SELECT
  EXISTS(SELECT 1 FROM sessions WHERE expires_at <= ? LIMIT 1) AS exp_sessions,
  EXISTS(SELECT 1 FROM password_reset_tokens WHERE expires_at <= ? LIMIT 1) AS exp_resets,
  EXISTS(SELECT 1 FROM organization_invitations WHERE accepted_at IS NULL AND expires_at <= ? LIMIT 1) AS exp_invites,
  EXISTS(SELECT 1 FROM rate_limit_counters WHERE expires_at <= ? LIMIT 1) AS exp_rl,
  EXISTS(SELECT 1 FROM system_mail_deliveries WHERE created_at <= ? LIMIT 1) AS exp_sysmail,
  EXISTS(SELECT 1 FROM provider_delivery_events WHERE created_at <= ? LIMIT 1) AS exp_pde,
  EXISTS(SELECT 1 FROM mail_dlq_records WHERE created_at <= ? LIMIT 1) AS exp_dlq,
  EXISTS(SELECT 1 FROM outbound_mail_jobs WHERE status = 'processing' AND lease_until <= ? LIMIT 1) AS stale_out_lease,
  EXISTS(SELECT 1 FROM inbound_mail_events WHERE status = 'processing' AND lease_until <= ? LIMIT 1) AS stale_in_lease,
  EXISTS(SELECT 1 FROM webhook_deliveries WHERE status = 'processing' AND lease_until <= ? LIMIT 1) AS stale_wh_lease,
  EXISTS(SELECT 1 FROM webhook_deliveries WHERE status IN ('delivered', 'abandoned') AND updated_at <= ? LIMIT 1) AS prune_wh,
  EXISTS(SELECT 1 FROM organization_settings WHERE key = 'retention' LIMIT 1) AS has_retention,
  EXISTS(SELECT 1 FROM organization_settings WHERE key = 'backup_schedule' LIMIT 1) AS has_bkp_sched,
  EXISTS(SELECT 1 FROM organization_backups WHERE status IN ('running', 'failed') AND status = 'running' AND updated_at <= ? LIMIT 1) AS has_bkp_run,
  EXISTS(SELECT 1 FROM organization_backups WHERE status = 'completed' AND expires_at IS NOT NULL AND expires_at <= ? LIMIT 1) AS has_bkp_exp,
  EXISTS(SELECT 1 FROM organization_backups WHERE status IN ('running', 'failed') AND status = 'failed' AND updated_at <= ? LIMIT 1) AS has_bkp_failed`;

/**
 * Single covering-index `EXISTS` probe for `cleanupDiscover` (B2):
 * Checks all 4 cleanup targets (orphan attachments > 24h, completed/suppressed inbound staging > 1h,
 * expired upload intents, and old sent outbound_mail_jobs > 30d) against existing pending
 * `maintenance_tasks` rows with ZERO table `SCAN` and ZERO `USE TEMP B-TREE`.
 */
export const CLEANUP_DISCOVER_PROBE_SQL = `SELECT
  (
    EXISTS(SELECT 1 FROM attachments WHERE message_id IS NULL AND created_at <= ? LIMIT 1)
    AND NOT EXISTS(
      SELECT 1 FROM maintenance_tasks
      WHERE organization_id IS NULL AND kind = 'attachments' AND status = 'pending'
      LIMIT 1
    )
  ) AS need_attachments,
  (
    EXISTS(
      SELECT 1 FROM inbound_mail_events
      WHERE status IN ('completed', 'suppressed') AND updated_at <= ?
      LIMIT 1
    )
    AND NOT EXISTS(
      SELECT 1 FROM maintenance_tasks
      WHERE organization_id IS NULL AND kind = 'staging' AND status = 'pending'
      LIMIT 1
    )
  ) AS need_staging,
  (
    EXISTS(
      SELECT 1 FROM attachment_upload_intents
      WHERE consumed_at IS NULL AND expires_at <= ?
      LIMIT 1
    )
    AND NOT EXISTS(
      SELECT 1 FROM maintenance_tasks
      WHERE organization_id IS NULL AND kind = 'uploads' AND status = 'pending'
      LIMIT 1
    )
  ) AS need_uploads,
  (
    EXISTS(
      SELECT 1 FROM outbound_mail_jobs
      WHERE organization_id = (SELECT primary_org_id FROM system_state WHERE id = 1)
        AND status = 'sent'
        AND updated_at <= ?
      LIMIT 1
    )
    AND NOT EXISTS(
      SELECT 1 FROM maintenance_tasks
      WHERE organization_id IS NULL AND kind = 'outbox' AND status = 'pending'
      LIMIT 1
    )
  ) AS need_outbox`;

export interface BudgetedD1Handle {
  readonly db: D1Database;
  readonly getCount: () => number;
  readonly remaining: () => number;
  readonly maxStatements: number;
}

export type CountingD1Handle = BudgetedD1Handle;

/**
 * Wraps a `D1Database` with a HARD statement budget ceiling (`maxStatements`, default `35`).
 * Counts every individual statement (`first`/`all`/`run`/`raw`/`exec` and every entry inside
 * `batch([...])`) and throws `CronBudgetExhaustedError` BEFORE dispatching any call that
 * would exceed `maxStatements`, properly unwrapping native `D1PreparedStatement` instances
 * before invoking `rawDb.batch(...)` on workerd.
 */
export function createBudgetedD1(
  rawDb: D1Database,
  maxStatements: number = MAX_CRON_D1_STATEMENTS,
): BudgetedD1Handle {
  const ceiling = Math.max(1, Math.floor(maxStatements));
  let statementCount = 0;
  const rawStatements = new WeakMap<object, D1PreparedStatement>();

  function consume(cost: number): void {
    if (statementCount + cost > ceiling) {
      throw new CronBudgetExhaustedError(statementCount, cost, ceiling);
    }
    statementCount += cost;
  }

  function wrapStatement(rawStmt: D1PreparedStatement): D1PreparedStatement {
    const wrapped = new Proxy(rawStmt, {
      get(target, prop, _receiver) {
        if (prop === "bind") {
          return (...values: unknown[]) => wrapStatement(target.bind(...values));
        }
        if (prop === "first") {
          return (colName?: string) => {
            consume(1);
            return colName !== undefined ? target.first(colName) : target.first();
          };
        }
        if (prop === "run") {
          return () => {
            consume(1);
            return target.run();
          };
        }
        if (prop === "all") {
          return () => {
            consume(1);
            return target.all();
          };
        }
        if (prop === "raw") {
          return (options?: { columnNames?: boolean }) => {
            consume(1);
            return options !== undefined ? target.raw(options as never) : target.raw();
          };
        }
        const value = Reflect.get(target, prop, target);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    rawStatements.set(wrapped, rawStmt);
    return wrapped;
  }

  const db = new Proxy(rawDb, {
    get(target, prop, _receiver) {
      if (prop === "prepare") {
        return (query: string) => wrapStatement(target.prepare(query));
      }
      if (prop === "batch") {
        return <T = unknown>(statements: D1PreparedStatement[]) => {
          consume(statements.length);
          const nativeStatements = statements.map((stmt) => rawStatements.get(stmt) ?? stmt);
          return target.batch<T>(nativeStatements);
        };
      }
      if (prop === "exec") {
        return (query: string) => {
          consume(1);
          return target.exec(query);
        };
      }
      const value = Reflect.get(target, prop, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });

  return {
    db,
    getCount: () => statementCount,
    remaining: () => Math.max(0, ceiling - statementCount),
    maxStatements: ceiling,
  };
}

/**
 * Alias for `createBudgetedD1` (retained for backwards compatibility with callers/tests).
 */
export function createCountingD1(
  rawDb: D1Database,
  maxStatements: number = Number.MAX_SAFE_INTEGER,
): BudgetedD1Handle {
  return createBudgetedD1(rawDb, maxStatements);
}

interface ParsedRetentionSetting {
  readonly resolvedDays: number | null;
  readonly closedDays: number | null;
}

function parseRetentionSetting(raw: string): ParsedRetentionSetting {
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    const resolvedDays =
      typeof parsed.resolvedTicketRetentionDays === "number" &&
      Number.isInteger(parsed.resolvedTicketRetentionDays) &&
      parsed.resolvedTicketRetentionDays >= 1
        ? parsed.resolvedTicketRetentionDays
        : null;
    const closedDays =
      typeof parsed.closedTicketRetentionDays === "number" &&
      Number.isInteger(parsed.closedTicketRetentionDays) &&
      parsed.closedTicketRetentionDays >= 1
        ? parsed.closedTicketRetentionDays
        : null;
    return { resolvedDays, closedDays };
  } catch {
    return { resolvedDays: null, closedDays: null };
  }
}

function parseEndpointEvents(raw: string): string[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter((e): e is string => typeof e === "string");
  } catch {
    return [];
  }
}

/**
 * Fault-isolated, hard-budgeted (`<= 35` D1 statements/tick) 5-minute maintenance cron runner.
 *
 * - Enforces the hard 35-statement ceiling via `createBudgetedD1` so statement #36 can never run.
 * - Wraps every step in isolated `runStep(name, fn)` error boundaries so one failure never starves
 *   subsequent steps.
 */
export async function runScheduledMaintenance(
  env: Env,
  _ctx: ExecutionContext,
  opts: RunScheduledMaintenanceOptions = {},
): Promise<RunScheduledMaintenanceResult> {
  const nowMs = opts.nowMs ?? Date.now();
  const budget = Math.max(10, Math.floor(opts.maxD1Statements ?? MAX_CRON_D1_STATEMENTS));
  const budgeted = createBudgetedD1(env.DB, budget);
  const d1 = budgeted.db;
  const keyring: Keyring = createKeyring(env);
  const steps: CronStepOutcome[] = [];

  const remaining = (): number => budgeted.remaining();

  async function runStep(
    name: string,
    fn: () => Promise<{ readonly skipped?: boolean; readonly details?: Record<string, unknown> }>,
  ): Promise<void> {
    const before = budgeted.getCount();
    try {
      const outcome = await fn();
      steps.push({
        name,
        ok: true,
        ...(outcome.skipped ? { skipped: true } : {}),
        d1Statements: budgeted.getCount() - before,
        ...(outcome.details ? { details: outcome.details } : {}),
      });
    } catch (err: unknown) {
      if (err instanceof CronBudgetExhaustedError) {
        steps.push({
          name,
          ok: true,
          skipped: true,
          d1Statements: budgeted.getCount() - before,
          details: { reason: "budget_exhausted" },
        });
        return;
      }
      const message = err instanceof Error ? err.message : "unknown_error";
      console.error(
        sanitizeLogPayload({
          event: "cron_step_failed",
          step: name,
          error: err,
        }),
      );
      steps.push({
        name,
        ok: false,
        error: message.slice(0, 200),
        d1Statements: budgeted.getCount() - before,
      });
    }
  }

  const thirtyDaysAgo = nowMs - OUTBOX_RETENTION_MS;
  const sevenDaysAgo = nowMs - WEBHOOK_DELIVERY_RETENTION_MS;
  const backupRunningCutoff = nowMs + 60_000;
  const backupFailedReapCutoff = nowMs - ONE_DAY_MS;

  let probe: CoreProbeRow | null = null;

  // ---------------------------------------------------------------------------
  // Step 1: coreBatch (SLA promotion + snooze wake & activity + pruning + stale leases)
  // ---------------------------------------------------------------------------
  await runStep("coreBatch", async () => {
    const [probeRes, slaRes, snoozeRes] = await d1.batch([
      d1
        .prepare(CORE_CRON_EXISTS_PROBE_SQL)
        .bind(
          nowMs,
          nowMs,
          nowMs,
          nowMs,
          thirtyDaysAgo,
          thirtyDaysAgo,
          thirtyDaysAgo,
          nowMs,
          nowMs,
          nowMs,
          sevenDaysAgo,
          backupRunningCutoff,
          nowMs,
          backupFailedReapCutoff,
        ),
      d1.prepare(CRON_QUERIES.selectDueSlaTickets.sql).bind(nowMs + DEFAULT_SLA_DUE_SOON_MS, 20),
      d1.prepare(CRON_QUERIES.selectExpiredSnoozedTickets.sql).bind(nowMs, 20),
    ]);

    probe = (probeRes?.results?.[0] as CoreProbeRow | undefined) ?? null;

    const dueSlaRows = (slaRes?.results ?? []) as Array<{
      id: string;
      organization_id: string;
      next_sla_due_at: number;
      next_sla_kind: string | null;
      sla_state: string;
    }>;

    const slaPromoteIds: string[] = [];
    for (const row of dueSlaRows) {
      const targetState = row.next_sla_due_at <= nowMs ? "breached" : "due_soon";
      if (targetState !== row.sla_state) {
        slaPromoteIds.push(row.id);
      }
    }

    const expiredSnoozeRows = (snoozeRes?.results ?? []) as Array<{
      id: string;
      organization_id: string;
      snoozed_until: number;
      snooze_started_at: number | null;
      version: number;
    }>;

    const snoozeWakePayloads = expiredSnoozeRows.map((row) => {
      const woken = applyWake(
        { snoozeStartedAt: row.snooze_started_at, snoozedTotalMin: 0 },
        nowMs,
      );
      return {
        id: row.id,
        orgId: row.organization_id,
        actId: generateId(ID_PREFIXES.activityLog),
        deltaMs: woken.snoozedTotalMin,
        metadata: JSON.stringify({ addedSnoozeMs: woken.snoozedTotalMin, trigger: "cron_expiry" }),
      };
    });

    const followUp: D1PreparedStatement[] = [];

    if (slaPromoteIds.length > 0) {
      followUp.push(
        d1
          .prepare(
            `UPDATE tickets
             SET sla_state = CASE
                   WHEN next_sla_due_at <= ? THEN 'breached'
                   ELSE 'due_soon'
                 END,
                 updated_at = ?
             WHERE id IN (SELECT value FROM json_each(?))
               AND sla_state IN ('ok', 'due_soon')
               AND snoozed_until IS NULL
               AND status NOT IN ('resolved', 'closed')`,
          )
          .bind(nowMs, nowMs, JSON.stringify(slaPromoteIds)),
      );
    }

    if (snoozeWakePayloads.length > 0) {
      const wakeJson = JSON.stringify(snoozeWakePayloads);
      followUp.push(
        d1
          .prepare(
            `UPDATE tickets
             SET snoozed_until = NULL,
                 snooze_started_at = NULL,
                 snooze_reason = NULL,
                 snoozed_total_ms = snoozed_total_ms + CAST(json_extract(j.value, '$.deltaMs') AS INTEGER),
                 first_response_due_at = CASE
                   WHEN first_response_due_at IS NOT NULL
                   THEN first_response_due_at + CAST(json_extract(j.value, '$.deltaMs') AS INTEGER)
                   ELSE NULL
                 END,
                 resolution_due_at = CASE
                   WHEN resolution_due_at IS NOT NULL
                   THEN resolution_due_at + CAST(json_extract(j.value, '$.deltaMs') AS INTEGER)
                   ELSE NULL
                 END,
                 next_sla_due_at = CASE
                   WHEN next_sla_due_at IS NOT NULL
                   THEN next_sla_due_at + CAST(json_extract(j.value, '$.deltaMs') AS INTEGER)
                   ELSE NULL
                 END,
                 version = version + 1,
                 updated_at = ?
             FROM json_each(?) AS j
             WHERE tickets.id = json_extract(j.value, '$.id')
               AND tickets.snoozed_until IS NOT NULL
               AND tickets.snoozed_until <= ?`,
          )
          .bind(nowMs, wakeJson, nowMs),
        d1
          .prepare(
            `INSERT INTO activity_logs (
               id, organization_id, ticket_id, actor_user_id, actor_type, actor_label,
               event_type, entity_type, entity_id, metadata, request_id, created_at
             )
             SELECT
               json_extract(j.value, '$.actId'),
               json_extract(j.value, '$.orgId'),
               json_extract(j.value, '$.id'),
               NULL,
               'system',
               'System',
               'ticket.unsnoozed',
               'ticket',
               json_extract(j.value, '$.id'),
               json_extract(j.value, '$.metadata'),
               NULL,
               ?
             FROM json_each(?) AS j
             WHERE EXISTS (
               SELECT 1 FROM tickets t
               WHERE t.id = json_extract(j.value, '$.id')
                 AND t.snoozed_until IS NULL
                 AND t.updated_at = ?
             )`,
          )
          .bind(nowMs, wakeJson, nowMs),
      );
    }

    const maxCoreFollowUp = Math.min(9, Math.max(0, remaining() - 20));
    const conditionalWrites: D1PreparedStatement[] = [];

    if (probe?.stale_out_lease === 1) {
      conditionalWrites.push(
        d1
          .prepare(
            `UPDATE outbound_mail_jobs
             SET status = 'failed', lease_until = 0, updated_at = ?
             WHERE id IN (SELECT id FROM (${CRON_QUERIES.selectStaleOutboundMailLeases.sql}))`,
          )
          .bind(nowMs, nowMs, 20),
      );
    }
    if (probe?.stale_in_lease === 1) {
      conditionalWrites.push(
        d1
          .prepare(
            `UPDATE inbound_mail_events
             SET status = 'failed', lease_until = 0, updated_at = ?
             WHERE id IN (SELECT id FROM (${CRON_QUERIES.selectStaleInboundMailLeases.sql}))`,
          )
          .bind(nowMs, nowMs, 20),
      );
    }
    if (probe?.stale_wh_lease === 1) {
      conditionalWrites.push(
        d1
          .prepare(
            `UPDATE webhook_deliveries
             SET status = 'pending', lease_until = 0, updated_at = ?
             WHERE id IN (SELECT id FROM (${CRON_QUERIES.selectStaleWebhookDeliveryLeases.sql}))`,
          )
          .bind(nowMs, nowMs, 20),
      );
    }
    if (probe?.exp_sessions === 1) {
      conditionalWrites.push(
        d1
          .prepare(`DELETE FROM sessions WHERE id IN (${CRON_QUERIES.selectExpiredSessions.sql})`)
          .bind(nowMs, 100),
      );
    }
    if (probe?.exp_resets === 1) {
      conditionalWrites.push(
        d1
          .prepare(
            `DELETE FROM password_reset_tokens
             WHERE id IN (${CRON_QUERIES.selectExpiredPasswordResetTokens.sql})`,
          )
          .bind(nowMs, 100),
      );
    }
    if (probe?.exp_invites === 1) {
      conditionalWrites.push(
        d1
          .prepare(
            `DELETE FROM organization_invitations
             WHERE id IN (${CRON_QUERIES.selectExpiredInvitations.sql})`,
          )
          .bind(nowMs, 100),
      );
    }
    if (probe?.exp_rl === 1) {
      conditionalWrites.push(
        d1
          .prepare(
            `DELETE FROM rate_limit_counters
             WHERE key IN (${CRON_QUERIES.selectExpiredRateLimitCounters.sql})`,
          )
          .bind(nowMs, 100),
      );
    }
    if (probe?.exp_sysmail === 1) {
      conditionalWrites.push(
        d1
          .prepare(
            `DELETE FROM system_mail_deliveries
             WHERE id IN (${CRON_QUERIES.selectExpiredSystemMailDeliveries.sql})`,
          )
          .bind(thirtyDaysAgo, 100),
      );
    }
    if (probe?.exp_pde === 1) {
      conditionalWrites.push(
        d1
          .prepare(
            `DELETE FROM provider_delivery_events
             WHERE id IN (${CRON_QUERIES.selectPrunableProviderDeliveryEvents.sql})`,
          )
          .bind(thirtyDaysAgo, 100),
      );
    }
    if (probe?.exp_dlq === 1) {
      conditionalWrites.push(
        d1
          .prepare(
            `DELETE FROM mail_dlq_records
             WHERE id IN (${CRON_QUERIES.selectPrunableMailDlqRecords.sql})`,
          )
          .bind(thirtyDaysAgo, 100),
      );
    }

    const roomForConditional = Math.max(0, maxCoreFollowUp - followUp.length);
    for (const stmt of conditionalWrites.slice(0, roomForConditional)) {
      followUp.push(stmt);
    }

    if (followUp.length > 0 && remaining() >= followUp.length) {
      await d1.batch(followUp);
    }

    return {
      details: {
        slaPromoted: slaPromoteIds.length,
        snoozesWoken: snoozeWakePayloads.length,
        maintenanceWrites: followUp.length,
      },
    };
  });

  // ---------------------------------------------------------------------------
  // Step 2: slaBreachNotify (M5: zero silent LIMIT truncation on org endpoints)
  // ---------------------------------------------------------------------------
  await runStep("slaBreachNotify", async () => {
    if (remaining() < 1) {
      return { skipped: true };
    }

    const breachedRes = await d1
      .prepare(CRON_QUERIES.selectUnnotifiedBreachedTickets.sql)
      .bind(nowMs, 20)
      .all<{
        id: string;
        organization_id: string;
        next_sla_due_at: number;
        next_sla_kind: string | null;
      }>();

    const breached = breachedRes.results;
    if (breached.length === 0) {
      return { details: { notifiedTickets: 0, webhooksQueued: 0 } };
    }
    if (remaining() < 3) {
      return { skipped: true, details: { reason: "budget_deferred" } };
    }

    const orgIds = [...new Set(breached.map((b) => b.organization_id))];
    // M5: Filter strictly by the breached tickets' exact orgs without arbitrary `LIMIT 50` truncation.
    const endpointsRes = await d1
      .prepare(
        `SELECT id, organization_id, events
         FROM webhook_endpoints
         WHERE organization_id IN (SELECT value FROM json_each(?))
           AND enabled = 1
           AND disabled_at IS NULL`,
      )
      .bind(JSON.stringify(orgIds))
      .all<{ id: string; organization_id: string; events: string }>();

    const endpointsByOrg = new Map<string, string[]>();
    for (const ep of endpointsRes.results) {
      if (parseEndpointEvents(ep.events).includes("ticket.sla_breached")) {
        const list = endpointsByOrg.get(ep.organization_id) ?? [];
        list.push(ep.id);
        endpointsByOrg.set(ep.organization_id, list);
      }
    }

    const deliveryRows: Array<{
      readonly id: string;
      readonly organizationId: string;
      readonly endpointId: string;
      readonly payload: string;
    }> = [];

    for (const ticket of breached) {
      const endpointIds = endpointsByOrg.get(ticket.organization_id) ?? [];
      for (const endpointId of endpointIds) {
        const deliveryId = generateId(ID_PREFIXES.webhookDelivery);
        const envelopeJson = JSON.stringify({
          id: deliveryId,
          event: "ticket.sla_breached",
          organizationId: ticket.organization_id,
          createdAt: nowMs,
          data: {
            ticketId: ticket.id,
            slaKind: ticket.next_sla_kind,
            dueAt: ticket.next_sla_due_at,
            breachedAt: nowMs,
          },
        });
        const encryptedPayload = await encryptField(
          keyring,
          {
            organizationId: ticket.organization_id,
            tableName: "webhook_deliveries",
            rowId: deliveryId,
            columnName: "payload",
          },
          envelopeJson,
        );
        deliveryRows.push({
          id: deliveryId,
          organizationId: ticket.organization_id,
          endpointId,
          payload: encryptedPayload,
        });
      }
    }

    const batchStmts: D1PreparedStatement[] = [
      d1
        .prepare(
          `UPDATE tickets
           SET sla_breach_notified_at = ?, updated_at = ?
           WHERE id IN (SELECT value FROM json_each(?))
             AND sla_state = 'breached'
             AND sla_breach_notified_at IS NULL`,
        )
        .bind(nowMs, nowMs, JSON.stringify(breached.map((b) => b.id))),
    ];

    if (deliveryRows.length > 0) {
      batchStmts.push(
        d1
          .prepare(
            `INSERT INTO webhook_deliveries (
               id, organization_id, endpoint_id, event, payload, enc_key_version,
               status, attempts, lease_until, next_attempt_at, response_code, last_error,
               created_at, updated_at
             )
             SELECT
               json_extract(j.value, '$.id'),
               json_extract(j.value, '$.organizationId'),
               json_extract(j.value, '$.endpointId'),
               'ticket.sla_breached',
               json_extract(j.value, '$.payload'),
               ?,
               'pending',
               0,
               0,
               ?,
               NULL,
               NULL,
               ?,
               ?
             FROM json_each(?) AS j`,
          )
          .bind(keyring.activeKeyId, nowMs, nowMs, nowMs, JSON.stringify(deliveryRows)),
      );
    }

    await d1.batch(batchStmts);
    return {
      details: {
        notifiedTickets: breached.length,
        webhooksQueued: deliveryRows.length,
      },
    };
  });

  // ---------------------------------------------------------------------------
  // Step 3: webhookRetriesAndPrune (<= 8 due deliveries, batched endpoint fetch, Promise.allSettled)
  // ---------------------------------------------------------------------------
  await runStep("webhookRetriesAndPrune", async () => {
    if (remaining() < 1) {
      return { skipped: true };
    }

    const shouldPrune = probe === null || probe.prune_wh === 1;
    const initialStmts: D1PreparedStatement[] = [
      d1
        .prepare(CRON_QUERIES.selectDueWebhookDeliveries.sql)
        .bind(nowMs, MAX_WEBHOOK_RETRIES_PER_TICK),
    ];
    if (shouldPrune && remaining() > DOWNSTREAM_BUDGET_RESERVE + 2) {
      initialStmts.push(
        d1
          .prepare(
            `DELETE FROM webhook_deliveries
             WHERE id IN (${CRON_QUERIES.selectPrunableWebhookDeliveries.sql})`,
          )
          .bind(sevenDaysAgo, 50),
      );
    }

    const initialResults = await d1.batch(initialStmts);
    const dueRows = (initialResults[0]?.results ?? []) as Array<{
      id: string;
      organization_id: string;
      endpoint_id: string;
      next_attempt_at: number;
    }>;
    const prunedCount = initialResults[1]?.meta?.changes ?? 0;

    if (dueRows.length === 0) {
      return { details: { attempted: 0, pruned: prunedCount } };
    }

    const availableForDeliveryWork = remaining() - DOWNSTREAM_BUDGET_RESERVE - 3;
    const maxDeliveriesNow =
      availableForDeliveryWork >= 2
        ? Math.min(
            MAX_WEBHOOK_RETRIES_PER_TICK,
            dueRows.length,
            Math.floor(availableForDeliveryWork / 2),
          )
        : remaining() >= 5
          ? 1
          : 0;

    if (maxDeliveriesNow <= 0) {
      return { skipped: true, details: { deferredDueCount: dueRows.length, pruned: prunedCount } };
    }

    const selectedIds = dueRows.slice(0, maxDeliveriesNow).map((r) => r.id);
    const leaseUntil = nowMs + WEBHOOK_DELIVERY_LEASE_MS;

    const claimedRes = await d1
      .prepare(
        `UPDATE webhook_deliveries
         SET status = 'processing', lease_until = ?, updated_at = ?
         WHERE id IN (SELECT value FROM json_each(?))
           AND status = 'pending'
         RETURNING id, organization_id, endpoint_id, event, payload, enc_key_version,
                   status, attempts, lease_until, next_attempt_at`,
      )
      .bind(leaseUntil, nowMs, JSON.stringify(selectedIds))
      .all<WebhookDeliveryRow>();

    const claimed = claimedRes.results;
    if (claimed.length === 0) {
      return { details: { attempted: 0, pruned: prunedCount } };
    }

    const endpointIds = [...new Set(claimed.map((c) => c.endpoint_id))];
    const [endpointsRes, selfHosts] = await Promise.all([
      d1
        .prepare(
          `SELECT id, organization_id, kind, url, secret, config, enc_key_version,
                  events, enabled, failure_count, disabled_at
           FROM webhook_endpoints
           WHERE id IN (SELECT value FROM json_each(?))`,
        )
        .bind(JSON.stringify(endpointIds))
        .all<WebhookEndpointRow>(),
      loadSelfHosts(d1, env, { nowMs }),
    ]);

    const endpointMap = new Map<string, WebhookEndpointRow>();
    for (const ep of endpointsRes.results) {
      endpointMap.set(ep.id, ep);
    }

    const outcomes = await Promise.allSettled(
      claimed.map((delivery) =>
        attemptWebhookDelivery(d1, keyring, env, {
          deliveryId: delivery.id,
          organizationId: delivery.organization_id,
          selfHosts,
          fetchFn: opts.fetchFn,
          dohFetchFn: opts.dohFetchFn,
          allowTestDomains: opts.allowTestDomains,
          nowMs,
          preloadedDelivery: delivery,
          preloadedEndpoint: endpointMap.get(delivery.endpoint_id) ?? null,
        }),
      ),
    );

    let delivered = 0;
    for (const outcome of outcomes) {
      if (outcome.status === "fulfilled" && outcome.value.status === "delivered") {
        delivered += 1;
      }
    }

    return {
      details: {
        attempted: claimed.length,
        delivered,
        pruned: prunedCount,
      },
    };
  });

  // ---------------------------------------------------------------------------
  // Step 4: mailDispatch (outbound_mail_jobs + inbound_mail_events)
  // ---------------------------------------------------------------------------
  await runStep("mailDispatch", async () => {
    if (remaining() < 2) {
      return { skipped: true };
    }

    const [outboundRes, inboundRes] = await d1.batch([
      d1.prepare(CRON_QUERIES.selectDueOutboundMailJobs.sql).bind(nowMs, nowMs, 20),
      d1.prepare(CRON_QUERIES.selectDueInboundMailEvents.sql).bind(nowMs, nowMs, 20),
    ]);

    const dueOutbound = (outboundRes?.results ?? []) as Array<{
      id: string;
      organization_id: string;
      message_id: string;
      generation: number;
    }>;
    const dueInbound = (inboundRes?.results ?? []) as Array<{
      id: string;
      organization_id: string;
      generation: number;
    }>;

    const dispatchedOutboundIds: string[] = [];
    if (dueOutbound.length > 0 && env.OUTBOUND_MAIL_QUEUE) {
      const sendResults = await Promise.allSettled(
        dueOutbound.map((job) =>
          env.OUTBOUND_MAIL_QUEUE.send({
            jobId: job.id,
            organizationId: job.organization_id,
            generation: job.generation,
          }),
        ),
      );
      for (let i = 0; i < sendResults.length; i++) {
        if (sendResults[i]?.status === "fulfilled") {
          dispatchedOutboundIds.push(dueOutbound[i]!.id);
        }
      }
    }

    const dispatchedInboundIds: string[] = [];
    if (dueInbound.length > 0 && env.INBOUND_MAIL_QUEUE) {
      const sendResults = await Promise.allSettled(
        dueInbound.map((ev) =>
          env.INBOUND_MAIL_QUEUE.send({
            eventId: ev.id,
            generation: ev.generation,
          }),
        ),
      );
      for (let i = 0; i < sendResults.length; i++) {
        if (sendResults[i]?.status === "fulfilled") {
          dispatchedInboundIds.push(dueInbound[i]!.id);
        }
      }
    }

    const dispatchUntil = nowMs + MAIL_DISPATCH_LEASE_MS;
    const stampStatements: D1PreparedStatement[] = [];
    if (dispatchedOutboundIds.length > 0) {
      stampStatements.push(
        d1
          .prepare(
            `UPDATE outbound_mail_jobs
             SET dispatch_until = ?, updated_at = ?
             WHERE id IN (SELECT value FROM json_each(?))
               AND status IN ('pending', 'failed')
               AND terminal_reason IS NULL`,
          )
          .bind(dispatchUntil, nowMs, JSON.stringify(dispatchedOutboundIds)),
      );
    }
    if (dispatchedInboundIds.length > 0) {
      stampStatements.push(
        d1
          .prepare(
            `UPDATE inbound_mail_events
             SET dispatch_until = ?, updated_at = ?
             WHERE id IN (SELECT value FROM json_each(?))
               AND status IN ('staged', 'failed')
               AND terminal_reason IS NULL`,
          )
          .bind(dispatchUntil, nowMs, JSON.stringify(dispatchedInboundIds)),
      );
    }

    if (stampStatements.length > 0 && remaining() >= stampStatements.length) {
      await d1.batch(stampStatements);
    }

    return {
      details: {
        outboundDispatched: dispatchedOutboundIds.length,
        inboundDispatched: dispatchedInboundIds.length,
      },
    };
  });

  // ---------------------------------------------------------------------------
  // Step 5: retention (B4: per-org & per-enabled-status indexed seek — ZERO HOL blocking!)
  // ---------------------------------------------------------------------------
  await runStep("retention", async () => {
    if (probe !== null && probe.has_retention === 0) {
      return { skipped: true, details: { reason: "no_retention_configured" } };
    }
    if (remaining() < 6) {
      return { skipped: true, details: { reason: "budget_deferred" } };
    }

    // M5: Deterministic keyset cursor across orgs ordered by `organization_id` (`settings_key_org_idx`).
    const pageLimit = 50;
    let settingsRes = await d1
      .prepare(
        `SELECT organization_id, value
         FROM organization_settings
         WHERE key = 'retention'
           AND organization_id > ?
         ORDER BY organization_id ASC
         LIMIT ?`,
      )
      .bind(retentionOrgCursor, pageLimit)
      .all<{ organization_id: string; value: string }>();

    if (settingsRes.results.length === 0 && retentionOrgCursor !== "" && remaining() >= 6) {
      retentionOrgCursor = "";
      settingsRes = await d1
        .prepare(
          `SELECT organization_id, value
           FROM organization_settings
           WHERE key = 'retention'
             AND organization_id > ?
           ORDER BY organization_id ASC
           LIMIT ?`,
        )
        .bind("", pageLimit)
        .all<{ organization_id: string; value: string }>();
    }

    if (settingsRes.results.length >= pageLimit) {
      retentionOrgCursor = settingsRes.results[settingsRes.results.length - 1]!.organization_id;
    } else {
      retentionOrgCursor = "";
    }

    let erasedTickets = 0;

    for (const row of settingsRes.results) {
      if (erasedTickets >= MAX_RETENTION_TICKETS_PER_TICK || remaining() < 6) {
        break;
      }

      const cfg = parseRetentionSetting(row.value);
      const statusChecks: Array<{
        readonly status: "resolved" | "closed";
        readonly cutoffMs: number;
      }> = [];
      if (cfg.resolvedDays !== null) {
        statusChecks.push({ status: "resolved", cutoffMs: nowMs - cfg.resolvedDays * ONE_DAY_MS });
      }
      if (cfg.closedDays !== null) {
        statusChecks.push({ status: "closed", cutoffMs: nowMs - cfg.closedDays * ONE_DAY_MS });
      }
      if (statusChecks.length === 0) {
        continue;
      }

      // System principal with `actorUserId = undefined` -> NULL in `activity_logs.actor_user_id` (FK-safe).
      const systemPrincipal: Principal = {
        authMethod: "session",
        organizationId: row.organization_id,
        userId: undefined as unknown as string,
        role: "owner",
        scopes: "session_full",
        inboxes: { kind: "all" },
      };

      for (const check of statusChecks) {
        const ticketsLeft = MAX_RETENTION_TICKETS_PER_TICK - erasedTickets;
        if (ticketsLeft <= 0 || remaining() < 6) {
          break;
        }
        // Uses `tickets_org_status_updated_idx` (0 SCAN, 0 USE TEMP B-TREE) — never blocked by disabled statuses!
        const eligibleRes = await d1
          .prepare(
            `SELECT id
             FROM tickets
             WHERE organization_id = ?
               AND status = ?
               AND updated_at <= ?
             ORDER BY updated_at ASC
             LIMIT ?`,
          )
          .bind(row.organization_id, check.status, check.cutoffMs, ticketsLeft)
          .all<{ id: string }>();

        for (const candidate of eligibleRes.results) {
          if (erasedTickets >= MAX_RETENTION_TICKETS_PER_TICK || remaining() < 5) {
            break;
          }
          await eraseTicket(d1, env.ATTACHMENTS, systemPrincipal, candidate.id, { nowMs });
          erasedTickets += 1;
        }
      }
    }

    return { details: { erasedTickets } };
  });

  // ---------------------------------------------------------------------------
  // Step 6: backups (guarded by lightweight probe; <= 4 statements/tick cap)
  // ---------------------------------------------------------------------------
  await runStep("backups", async () => {
    const hasSchedules = probe === null || probe.has_bkp_sched === 1;
    const hasRunning = probe === null || probe.has_bkp_run === 1;
    const hasExpiring = probe === null || probe.has_bkp_exp === 1;
    const hasFailed = probe === null || probe.has_bkp_failed === 1;

    if (!hasSchedules && !hasRunning && !hasExpiring && !hasFailed) {
      return { skipped: true, details: { reason: "no_due_backups" } };
    }
    if (remaining() < 4) {
      return { skipped: true, details: { reason: "budget_deferred" } };
    }

    const backupStepBudget = Math.min(MAX_BACKUP_STATEMENTS_PER_TICK, remaining());
    const startCount = budgeted.getCount();
    const backupRemaining = (): number =>
      Math.max(0, Math.min(remaining(), backupStepBudget - (budgeted.getCount() - startCount)));

    let scheduledCount = 0;
    let advancedBatches = 0;
    let expiredCount = 0;
    let reapedFailedCount = 0;

    if (hasSchedules && backupRemaining() >= 2) {
      const sched = await scheduleDueWeeklyBackups(d1, nowMs, {
        maxStatements: backupRemaining(),
      });
      scheduledCount = sched.scheduledCount;
    }

    if ((hasRunning || scheduledCount > 0) && backupRemaining() >= 2) {
      const maxBatches = Math.max(1, Math.min(2, Math.floor(backupRemaining() / 2)));
      const adv = await advanceRunningBackups(d1, env.ATTACHMENTS, keyring, nowMs, maxBatches, {
        maxStatements: backupRemaining(),
      });
      advancedBatches = adv.batchesRun;
    }

    if (hasExpiring && backupRemaining() >= 2) {
      const exp = await expireCompletedBackups(d1, env.ATTACHMENTS, nowMs, 2, {
        maxStatements: backupRemaining(),
      });
      expiredCount = exp.expiredCount;
    }

    if (hasFailed && backupRemaining() >= 2) {
      const reaped = await reapFailedBackups(d1, env.ATTACHMENTS, nowMs, 2, {
        maxStatements: backupRemaining(),
      });
      reapedFailedCount = reaped.reapedCount;
    }

    return {
      details: {
        scheduledCount,
        advancedBatches,
        expiredCount,
        reapedFailedCount,
      },
    };
  });

  // ---------------------------------------------------------------------------
  // Step 7: rotateEncryptedFields (0 queries idle; <= 4 statements active)
  // ---------------------------------------------------------------------------
  await runStep("rotateEncryptedFields", async () => {
    if (keyring.retiredKeyIds().length === 0) {
      return { skipped: true, details: { rotatedRows: 0 } };
    }
    if (remaining() < 4) {
      return { skipped: true, details: { reason: "budget_deferred" } };
    }

    const res = await rotateEncryptedFields(d1, env.ATTACHMENTS, keyring, nowMs, env, {
      remainingBudget: remaining(),
    });
    return {
      details: {
        table: res.table,
        retiredKeyId: res.retiredKeyId,
        rotatedRows: res.rotatedRows,
        failedRows: res.failedRows,
        r2RotatedObjects: res.r2RotatedObjects,
        searchRefreshQueuedOrgs: res.searchRefreshQueuedOrgs,
      },
    };
  });

  // ---------------------------------------------------------------------------
  // Step 8: cleanupDiscover (B2: auto-discover attachments, staging, uploads & outbox cleanup)
  // ---------------------------------------------------------------------------
  await runStep("cleanupDiscover", async () => {
    if (remaining() < 2) {
      return { skipped: true, details: { reason: "budget_deferred" } };
    }

    const discover = await d1
      .prepare(CLEANUP_DISCOVER_PROBE_SQL)
      .bind(nowMs - ORPHAN_ATTACHMENT_AGE_MS, nowMs - STAGING_CLEANUP_AGE_MS, nowMs, thirtyDaysAgo)
      .first<CleanupDiscoverProbeRow>();

    if (!discover) {
      return { details: { discoveredKinds: [] } };
    }

    const toCreate: Array<{ readonly id: string; readonly kind: string }> = [];
    if (discover.need_attachments === 1) {
      toCreate.push({ id: generateId(ID_PREFIXES.maintenanceTask), kind: "attachments" });
    }
    if (discover.need_staging === 1) {
      toCreate.push({ id: generateId(ID_PREFIXES.maintenanceTask), kind: "staging" });
    }
    if (discover.need_uploads === 1) {
      toCreate.push({ id: generateId(ID_PREFIXES.maintenanceTask), kind: "uploads" });
    }
    if (discover.need_outbox === 1) {
      toCreate.push({ id: generateId(ID_PREFIXES.maintenanceTask), kind: "outbox" });
    }

    if (toCreate.length > 0 && remaining() >= 1) {
      await d1.batch([
        d1
          .prepare(
            `INSERT INTO maintenance_tasks (
               id, kind, organization_id, customer_id, cursor, generation,
               status, attempts, lease_until, dispatch_until, next_attempt_at,
               created_at, updated_at
             )
             SELECT
               json_extract(j.value, '$.id'),
               json_extract(j.value, '$.kind'),
               NULL,
               NULL,
               NULL,
               1,
               'pending',
               0,
               0,
               0,
               ?,
               ?,
               ?
             FROM json_each(?) AS j`,
          )
          .bind(nowMs, nowMs, nowMs, JSON.stringify(toCreate)),
      ]);
    }

    return {
      details: {
        discoveredKinds: toCreate.map((t) => t.kind),
      },
    };
  });

  // ---------------------------------------------------------------------------
  // Step 9: maintenanceDispatchOrFallback (1 query idle; enqueues or runs bounded inline slice)
  // ---------------------------------------------------------------------------
  await runStep("maintenanceDispatchOrFallback", async () => {
    if (remaining() < 2) {
      return { skipped: true, details: { reason: "budget_deferred" } };
    }

    const res = await dispatchOrRunMaintenanceFallback(env, d1, env.ATTACHMENTS, keyring, nowMs, {
      allowInlineExecution: remaining() >= 6,
      maxErasureTickets: 1,
      remainingBudget: remaining(),
    });
    return {
      details: {
        action: res.action,
        taskId: res.taskId,
        kind: res.kind,
        ...(res.result ? { status: res.result.status, processed: res.result.processed } : {}),
      },
    };
  });

  return {
    nowMs,
    d1StatementsUsed: budgeted.getCount(),
    d1StatementBudget: budget,
    steps,
  };
}
