// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { applyWake } from "../core";
import { createKeyring, encryptField, type Keyring } from "../crypto";
import {
  agedFailedInboundSql,
  agedSentOutboundSql,
  CRON_QUERIES,
  DUE_BACKUP_SCHEDULE_SQL,
  ORPHAN_ATTACHMENT_AGE_MS,
  OUTBOX_RETENTION_MS,
  STAGING_CLEANUP_AGE_MS,
  SUPPRESSED_STAGING_RETENTION_MS,
  WEBHOOK_DELIVERY_RETENTION_MS,
  type CronQueryName,
} from "../db/cron-queries";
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
import { createBudgetedD1, CronBudgetExhaustedError, MAX_CRON_D1_STATEMENTS } from "./budget";
import { dispatchOrRunMaintenanceFallback, MIN_INLINE_MAINTENANCE_STATEMENTS } from "./maintenance";
import { rotateEncryptedFields } from "./rotate-fle";

const TICK_INTERVAL_MS = 5 * 60_000;
const MAIL_DISPATCH_LEASE_MS = 5 * 60_000;
const ONE_DAY_MS = 86_400_000;

/*
 * Statement plan of a tick. The foreground steps always run and have fixed ceilings: core (3 reads,
 * then up to MAX_CORE_WRITES), notify (4), webhooks (3 + 2 per delivery), mail dispatch (4).
 * Webhook retries only use what leaves MAIL_STATEMENTS and BACKGROUND_STATEMENTS free, so even the
 * busiest tick has enough left for the background step whose turn it is.
 */
const MAX_CORE_WRITES = 7;
const MAIL_STATEMENTS = 4;
const BACKGROUND_STATEMENTS = MIN_INLINE_MAINTENANCE_STATEMENTS;
const MAX_WEBHOOK_RETRIES_PER_TICK = 8;
const MAX_RETENTION_TICKETS_PER_TICK = 2;
const STATEMENTS_PER_RETENTION_TICKET = 6;
const MAX_BACKUP_PAGES_PER_TICK = 16;

export interface RunScheduledMaintenanceOptions {
  readonly nowMs?: number;
  readonly fetchFn?: typeof fetch;
  readonly dohFetchFn?: typeof fetch;
  readonly allowTestDomains?: boolean;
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

/**
 * Single 16-way covering-index `EXISTS` probe using exact partial/cron index predicates
 * (`?1` = now). Executes with ZERO table `SCAN` and ZERO `USE TEMP B-TREE` in SQLite.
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
  EXISTS(SELECT 1 ${DUE_BACKUP_SCHEDULE_SQL} LIMIT 1) AS has_bkp_sched,
  EXISTS(SELECT 1 FROM organization_backups WHERE status IN ('running', 'failed') AND status = 'running' AND updated_at <= ? LIMIT 1) AS has_bkp_run,
  EXISTS(SELECT 1 FROM organization_backups WHERE status = 'completed' AND expires_at IS NOT NULL AND expires_at <= ? LIMIT 1) AS has_bkp_exp,
  EXISTS(SELECT 1 FROM organization_backups WHERE status IN ('running', 'failed') AND status = 'failed' AND updated_at <= ? LIMIT 1) AS has_bkp_failed`;

type CoreProbeFlag =
  | "exp_sessions"
  | "exp_resets"
  | "exp_invites"
  | "exp_rl"
  | "exp_sysmail"
  | "exp_pde"
  | "exp_dlq"
  | "stale_out_lease"
  | "stale_in_lease"
  | "stale_wh_lease"
  | "prune_wh"
  | "has_retention"
  | "has_bkp_sched"
  | "has_bkp_run"
  | "has_bkp_exp"
  | "has_bkp_failed";

/** `exists` holds and no global cleanup task of this kind is pending yet. */
function needsCleanupTask(kind: string, exists: string): string {
  return `(
    (${exists})
    AND NOT EXISTS(
      SELECT 1 FROM maintenance_tasks
      WHERE organization_id IS NULL AND kind = '${kind}' AND status = 'pending'
      LIMIT 1
    )
  ) AS ${kind}`;
}

const CLEANUP_KINDS = ["attachments", "staging", "uploads", "outbox"] as const;

/**
 * Single covering-index `EXISTS` probe for `cleanupDiscover`, with ZERO table `SCAN` and ZERO
 * `USE TEMP B-TREE`. Binds the cutoffs for orphan attachments, completed staging events and expired
 * upload intents, and the mail retention cutoff.
 */
export const CLEANUP_DISCOVER_PROBE_SQL = `SELECT
  ${[
    needsCleanupTask(
      "attachments",
      "EXISTS(SELECT 1 FROM attachments WHERE message_id IS NULL AND created_at <= ?1 LIMIT 1)",
    ),
    needsCleanupTask(
      "staging",
      `EXISTS(
        SELECT 1 FROM inbound_mail_events
        WHERE status IN ('completed', 'suppressed') AND updated_at <= ?2
          AND (
            status = 'completed'
            OR updated_at <= ?2 - ${SUPPRESSED_STAGING_RETENTION_MS - STAGING_CLEANUP_AGE_MS}
          )
        LIMIT 1
      )
      OR EXISTS(${agedFailedInboundSql("1", "?4")} LIMIT 1)`,
    ),
    needsCleanupTask(
      "uploads",
      `EXISTS(
        SELECT 1 FROM attachment_upload_intents
        WHERE consumed_at IS NULL AND expires_at <= ?3
        LIMIT 1
      )`,
    ),
    needsCleanupTask("outbox", `EXISTS(${agedSentOutboundSql("1", "?4")} LIMIT 1)`),
  ].join(",\n  ")}`;

interface TicketRef {
  readonly id: string;
  readonly organization_id: string;
  readonly number: number;
}

interface Tick {
  readonly env: Env;
  readonly d1: D1Database;
  readonly keyring: Keyring;
  readonly nowMs: number;
  /** Counts 5-minute ticks; rotates whatever cannot be served completely in one tick. */
  readonly index: number;
  readonly remaining: () => number;
  readonly opts: RunScheduledMaintenanceOptions;
  /** Result of the core probe; `null` if it failed, in which case every step has to look itself. */
  probe: Readonly<Record<CoreProbeFlag, number>> | null;
  wokenTickets: readonly TicketRef[];
}

interface StepResult {
  readonly skipped?: boolean;
  readonly details?: Record<string, unknown>;
}

type CronStep = (tick: Tick) => Promise<StepResult>;

const BUDGET_DEFERRED: StepResult = { skipped: true, details: { reason: "budget_deferred" } };

function isFlagged(tick: Tick, flag: CoreProbeFlag): boolean {
  return tick.probe === null || tick.probe[flag] === 1;
}

/** The items starting at the given position, followed by the ones before it. */
function rotate<T>(items: readonly T[], start: number): T[] {
  const offset = items.length === 0 ? 0 : start % items.length;
  return [...items.slice(offset), ...items.slice(0, offset)];
}

interface CoreWrite {
  readonly flag: CoreProbeFlag;
  readonly build: (d1: D1Database, nowMs: number) => D1PreparedStatement;
}

/** Returns rows with an expired processing lease to a status in which they are picked up again. */
function releaseLeases(
  flag: CoreProbeFlag,
  table: string,
  status: string,
  query: CronQueryName,
): CoreWrite {
  return {
    flag,
    build: (d1, nowMs) =>
      d1
        .prepare(
          `UPDATE ${table}
           SET status = '${status}', lease_until = 0, updated_at = ?
           WHERE id IN (${CRON_QUERIES[query].sql})`,
        )
        .bind(nowMs, nowMs, 20),
  };
}

function prune(
  flag: CoreProbeFlag,
  table: string,
  query: CronQueryName,
  retentionMs = 0,
  key = "id",
): CoreWrite {
  return {
    flag,
    build: (d1, nowMs) =>
      d1
        .prepare(`DELETE FROM ${table} WHERE ${key} IN (${CRON_QUERIES[query].sql})`)
        .bind(nowMs - retentionMs, 100),
  };
}

const CORE_WRITES: readonly CoreWrite[] = [
  releaseLeases("stale_out_lease", "outbound_mail_jobs", "failed", "selectStaleOutboundMailLeases"),
  releaseLeases("stale_in_lease", "inbound_mail_events", "failed", "selectStaleInboundMailLeases"),
  releaseLeases(
    "stale_wh_lease",
    "webhook_deliveries",
    "pending",
    "selectStaleWebhookDeliveryLeases",
  ),
  prune("exp_sessions", "sessions", "selectExpiredSessions"),
  prune("exp_resets", "password_reset_tokens", "selectExpiredPasswordResetTokens"),
  prune("exp_invites", "organization_invitations", "selectExpiredInvitations"),
  prune("exp_rl", "rate_limit_counters", "selectExpiredRateLimitCounters", 0, "key"),
  prune(
    "exp_sysmail",
    "system_mail_deliveries",
    "selectExpiredSystemMailDeliveries",
    OUTBOX_RETENTION_MS,
  ),
  prune(
    "exp_pde",
    "provider_delivery_events",
    "selectPrunableProviderDeliveryEvents",
    OUTBOX_RETENTION_MS,
  ),
  prune("exp_dlq", "mail_dlq_records", "selectPrunableMailDlqRecords", OUTBOX_RETENTION_MS),
  prune(
    "prune_wh",
    "webhook_deliveries",
    "selectPrunableWebhookDeliveries",
    WEBHOOK_DELIVERY_RETENTION_MS,
  ),
];

/** Wakes expired snoozes: shifts the SLA clocks by the snoozed time and logs the activity. */
function buildWakeStatements(
  d1: D1Database,
  rows: readonly {
    readonly id: string;
    readonly organization_id: string;
    readonly snooze_started_at: number | null;
  }[],
  nowMs: number,
): D1PreparedStatement[] {
  const wakeJson = JSON.stringify(
    rows.map((row) => {
      const { snoozedTotalMin: deltaMs } = applyWake(
        { snoozeStartedAt: row.snooze_started_at, snoozedTotalMin: 0 },
        nowMs,
      );
      return {
        id: row.id,
        orgId: row.organization_id,
        activityId: generateId(ID_PREFIXES.activityLog),
        deltaMs,
        metadata: JSON.stringify({ addedSnoozeMs: deltaMs, trigger: "cron_expiry" }),
      };
    }),
  );
  // NULL due dates stay NULL, because NULL + n is NULL.
  const delta = "CAST(json_extract(j.value, '$.deltaMs') AS INTEGER)";
  return [
    d1
      .prepare(
        `UPDATE tickets
         SET snoozed_until = NULL,
             snooze_started_at = NULL,
             snooze_reason = NULL,
             snoozed_total_ms = snoozed_total_ms + ${delta},
             first_response_due_at = first_response_due_at + ${delta},
             resolution_due_at = resolution_due_at + ${delta},
             next_sla_due_at = next_sla_due_at + ${delta},
             version = version + 1,
             updated_at = ?
         FROM json_each(?) AS j
         WHERE tickets.id = json_extract(j.value, '$.id')
           AND tickets.snoozed_until IS NOT NULL
           AND tickets.snoozed_until <= ?
         RETURNING id, organization_id, number`,
      )
      .bind(nowMs, wakeJson, nowMs),
    d1
      .prepare(
        `INSERT INTO activity_logs (
           id, organization_id, ticket_id, actor_type, actor_label,
           event_type, entity_type, entity_id, metadata, created_at
         )
         SELECT
           json_extract(j.value, '$.activityId'), json_extract(j.value, '$.orgId'),
           json_extract(j.value, '$.id'), 'system', 'System',
           'ticket.unsnoozed', 'ticket', json_extract(j.value, '$.id'),
           json_extract(j.value, '$.metadata'), ?1
         FROM json_each(?2) AS j
         WHERE EXISTS (
           SELECT 1 FROM tickets t
           WHERE t.id = json_extract(j.value, '$.id')
             AND t.snoozed_until IS NULL
             AND t.updated_at = ?1
         )`,
      )
      .bind(nowMs, wakeJson),
  ];
}

/** SLA promotion, snooze wake-up, expired leases, and pruning of expired rows. */
async function coreBatch(tick: Tick): Promise<StepResult> {
  const { d1, nowMs } = tick;
  const thirtyDaysAgo = nowMs - OUTBOX_RETENTION_MS;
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
        nowMs - WEBHOOK_DELIVERY_RETENTION_MS,
        nowMs,
        nowMs,
        nowMs - ONE_DAY_MS,
      ),
    d1
      .prepare(
        `UPDATE tickets
         SET sla_state = CASE WHEN next_sla_due_at <= ? THEN 'breached' ELSE 'due_soon' END,
             updated_at = ?
         WHERE id IN (${CRON_QUERIES.selectDueSlaTickets.sql})`,
      )
      .bind(nowMs, nowMs, nowMs, nowMs + DEFAULT_SLA_DUE_SOON_MS, 20),
    d1.prepare(CRON_QUERIES.selectExpiredSnoozedTickets.sql).bind(nowMs, 20),
  ]);
  tick.probe = (probeRes?.results[0] as Tick["probe"] | undefined) ?? null;

  const snoozed = (snoozeRes?.results ?? []) as Parameters<typeof buildWakeStatements>[1];
  const wakeStatements = snoozed.length > 0 ? buildWakeStatements(d1, snoozed, nowMs) : [];
  const due = CORE_WRITES.filter(({ flag }) => tick.probe?.[flag] === 1);
  const writes = [
    ...wakeStatements,
    ...rotate(due, tick.index)
      .slice(0, MAX_CORE_WRITES - wakeStatements.length)
      .map(({ build }) => build(d1, nowMs)),
  ];
  const results = writes.length > 0 ? await d1.batch(writes) : [];
  if (wakeStatements.length > 0) {
    tick.wokenTickets = results[0]!.results as TicketRef[];
  }
  return {
    details: {
      slaPromoted: slaRes?.meta.changes ?? 0,
      snoozesWoken: tick.wokenTickets.length,
      maintenanceWrites: writes.length,
    },
  };
}

interface TicketEvent {
  readonly organizationId: string;
  readonly event: "ticket.sla_breached" | "ticket.unsnoozed";
  readonly data: Record<string, unknown>;
}

/** Queues the webhook deliveries of ticket events for all subscribed endpoints (2 statements). */
async function buildEventDeliveries(
  { d1, keyring, nowMs }: Tick,
  events: readonly TicketEvent[],
): Promise<{ readonly count: number; readonly statements: D1PreparedStatement[] }> {
  const organizationIds = [...new Set(events.map((e) => e.organizationId))];
  const { results: endpoints } = await d1
    .prepare(
      `SELECT id, organization_id, events
       FROM webhook_endpoints
       WHERE organization_id IN (SELECT value FROM json_each(?))
         AND enabled = 1
         AND disabled_at IS NULL
         AND json_valid(events)`,
    )
    .bind(JSON.stringify(organizationIds))
    .all<{ id: string; organization_id: string; events: string }>();

  const deliveries: Record<string, string>[] = [];
  for (const { organizationId, event, data } of events) {
    for (const endpoint of endpoints) {
      const subscribed: unknown = JSON.parse(endpoint.events);
      if (
        endpoint.organization_id !== organizationId ||
        !Array.isArray(subscribed) ||
        !subscribed.includes(event)
      ) {
        continue;
      }
      const id = generateId(ID_PREFIXES.webhookDelivery);
      const payload = await encryptField(
        keyring,
        { organizationId, tableName: "webhook_deliveries", rowId: id, columnName: "payload" },
        JSON.stringify({ id, event, organizationId, createdAt: nowMs, data }),
      );
      deliveries.push({ id, organizationId, endpointId: endpoint.id, event, payload });
    }
  }
  if (deliveries.length === 0) {
    return { count: 0, statements: [] };
  }
  const insert = d1
    .prepare(
      `INSERT INTO webhook_deliveries (
         id, organization_id, endpoint_id, event, payload, enc_key_version,
         status, attempts, lease_until, next_attempt_at, created_at, updated_at
       )
       SELECT
         json_extract(j.value, '$.id'), json_extract(j.value, '$.organizationId'),
         json_extract(j.value, '$.endpointId'), json_extract(j.value, '$.event'),
         json_extract(j.value, '$.payload'), ?1, 'pending', 0, 0, ?2, ?2, ?2
       FROM json_each(?3) AS j`,
    )
    .bind(keyring.activeKeyId, nowMs, JSON.stringify(deliveries));
  return { count: deliveries.length, statements: [insert] };
}

/** Emits `ticket.sla_breached` once per breach, and `ticket.unsnoozed` for tickets woken above. */
async function slaBreachNotify(tick: Tick): Promise<StepResult> {
  const { d1, nowMs } = tick;
  const { results: breached } = await d1
    .prepare(CRON_QUERIES.selectUnnotifiedBreachedTickets.sql)
    .bind(nowMs, 20)
    .all<{
      id: string;
      organization_id: string;
      next_sla_due_at: number;
      next_sla_kind: string | null;
    }>();
  const events: TicketEvent[] = [
    ...breached.map((ticket) => ({
      organizationId: ticket.organization_id,
      event: "ticket.sla_breached" as const,
      data: {
        ticketId: ticket.id,
        slaKind: ticket.next_sla_kind,
        dueAt: ticket.next_sla_due_at,
        breachedAt: nowMs,
      },
    })),
    ...tick.wokenTickets.map((ticket) => ({
      organizationId: ticket.organization_id,
      event: "ticket.unsnoozed" as const,
      data: { ticketId: ticket.id, ticketNumber: ticket.number },
    })),
  ];
  if (events.length === 0) {
    return { details: { notifiedTickets: 0, webhooksQueued: 0 } };
  }

  const { count, statements } = await buildEventDeliveries(tick, events);
  if (breached.length > 0) {
    statements.push(
      d1
        .prepare(
          `UPDATE tickets
           SET sla_breach_notified_at = ?1, updated_at = ?1
           WHERE id IN (SELECT value FROM json_each(?2))
             AND sla_state = 'breached'
             AND sla_breach_notified_at IS NULL`,
        )
        .bind(nowMs, JSON.stringify(breached.map((ticket) => ticket.id))),
    );
  }
  if (statements.length > 0) {
    await d1.batch(statements);
  }
  return { details: { notifiedTickets: breached.length, webhooksQueued: count } };
}

async function webhookRetries({
  env,
  d1,
  keyring,
  nowMs,
  opts,
  remaining,
}: Tick): Promise<StepResult> {
  // 3 statements prepare the deliveries, each of which needs 2 to record its outcome.
  const affordable = Math.floor((remaining() - MAIL_STATEMENTS - BACKGROUND_STATEMENTS - 3) / 2);
  const { results: claimed } = await d1
    .prepare(
      `UPDATE webhook_deliveries
       SET status = 'processing', lease_until = ?, updated_at = ?
       WHERE id IN (${CRON_QUERIES.selectDueWebhookDeliveries.sql})
       RETURNING id, organization_id, endpoint_id, event, payload, enc_key_version,
                 status, attempts, lease_until, next_attempt_at`,
    )
    .bind(
      nowMs + WEBHOOK_DELIVERY_LEASE_MS,
      nowMs,
      nowMs,
      Math.min(MAX_WEBHOOK_RETRIES_PER_TICK, affordable),
    )
    .all<WebhookDeliveryRow>();
  if (claimed.length === 0) {
    return { details: { attempted: 0 } };
  }

  const [{ results: endpoints }, selfHosts] = await Promise.all([
    d1
      .prepare(
        `SELECT id, organization_id, kind, url, secret, config, enc_key_version,
                events, enabled, failure_count, disabled_at
         FROM webhook_endpoints
         WHERE id IN (SELECT value FROM json_each(?))`,
      )
      .bind(JSON.stringify([...new Set(claimed.map((delivery) => delivery.endpoint_id))]))
      .all<WebhookEndpointRow>(),
    loadSelfHosts(d1, env, { nowMs }),
  ]);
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
        preloadedEndpoint: endpoints.find((ep) => ep.id === delivery.endpoint_id) ?? null,
      }),
    ),
  );
  const delivered = outcomes.filter(
    (outcome) => outcome.status === "fulfilled" && outcome.value.status === "delivered",
  ).length;
  return { details: { attempted: claimed.length, delivered } };
}

/** Sends one queue message per row and returns the ids the queue accepted. */
async function enqueue<T extends { readonly id: string }>(
  queue: Queue<unknown> | undefined,
  rows: readonly T[],
  toBody: (row: T) => unknown,
): Promise<string[]> {
  if (!queue) {
    return [];
  }
  const sent = await Promise.allSettled(rows.map((row) => queue.send(toBody(row))));
  return rows.filter((_, i) => sent[i]!.status === "fulfilled").map((row) => row.id);
}

/** Re-enqueues due outbound and inbound mail whose queue message was lost or has to be retried. */
async function mailDispatch({ env, d1, nowMs }: Tick): Promise<StepResult> {
  const [outboundRes, inboundRes] = await d1.batch([
    d1.prepare(CRON_QUERIES.selectDueOutboundMailJobs.sql).bind(nowMs, nowMs, 20),
    d1.prepare(CRON_QUERIES.selectDueInboundMailEvents.sql).bind(nowMs, nowMs, 20),
  ]);
  const [outboundIds, inboundIds] = await Promise.all([
    enqueue(
      env.OUTBOUND_MAIL_QUEUE,
      (outboundRes?.results ?? []) as { id: string; organization_id: string; generation: number }[],
      (job) => ({
        jobId: job.id,
        organizationId: job.organization_id,
        generation: job.generation,
      }),
    ),
    enqueue(
      env.INBOUND_MAIL_QUEUE,
      (inboundRes?.results ?? []) as { id: string; generation: number }[],
      (event) => ({ eventId: event.id, generation: event.generation }),
    ),
  ]);

  const stamp = (table: string, statuses: string, ids: readonly string[]) =>
    ids.length === 0
      ? []
      : [
          d1
            .prepare(
              `UPDATE ${table}
               SET dispatch_until = ?, updated_at = ?
               WHERE id IN (SELECT value FROM json_each(?))
                 AND status IN (${statuses})
                 AND terminal_reason IS NULL`,
            )
            .bind(nowMs + MAIL_DISPATCH_LEASE_MS, nowMs, JSON.stringify(ids)),
        ];
  const stamps = [
    ...stamp("outbound_mail_jobs", "'pending', 'failed'", outboundIds),
    ...stamp("inbound_mail_events", "'staged', 'failed'", inboundIds),
  ];
  if (stamps.length > 0) {
    await d1.batch(stamps);
  }
  return {
    details: { outboundDispatched: outboundIds.length, inboundDispatched: inboundIds.length },
  };
}

/** Erases tickets past the retention period of their organization, taking turns between them. */
async function retention(tick: Tick): Promise<StepResult> {
  const { env, d1, nowMs } = tick;
  if (!isFlagged(tick, "has_retention")) {
    return { skipped: true, details: { reason: "no_retention_configured" } };
  }
  let erasedTickets = 0;
  while (
    erasedTickets < MAX_RETENTION_TICKETS_PER_TICK &&
    tick.remaining() >= STATEMENTS_PER_RETENTION_TICKET
  ) {
    const { results: candidates } = await d1
      .prepare(CRON_QUERIES.selectRetentionCandidates.sql)
      .bind(nowMs)
      .all<{ id: string; organization_id: string }>();
    const turn = tick.index * MAX_RETENTION_TICKETS_PER_TICK + erasedTickets;
    const ticket = candidates[turn % candidates.length];
    if (!ticket) {
      break;
    }
    const systemPrincipal: Principal = {
      authMethod: "session",
      organizationId: ticket.organization_id,
      // Recorded as NULL in `activity_logs.actor_user_id`, which references `users`.
      userId: undefined as unknown as string,
      role: "owner",
      scopes: "session_full",
      inboxes: { kind: "all" },
    };
    await eraseTicket(d1, env.ATTACHMENTS, systemPrincipal, ticket.id, { nowMs });
    erasedTickets += 1;
  }
  return { details: { erasedTickets } };
}

/** Starts due weekly backups and continues running ones with the statements nobody else needs. */
async function backups(tick: Tick): Promise<StepResult> {
  const { env, d1, keyring, nowMs, remaining } = tick;
  if (remaining() < 7) {
    return BUDGET_DEFERRED;
  }
  const scheduledCount = isFlagged(tick, "has_bkp_sched")
    ? (await scheduleDueWeeklyBackups(d1, nowMs)).scheduledCount
    : 0;
  if (scheduledCount === 0 && !isFlagged(tick, "has_bkp_run")) {
    return { skipped: true, details: { reason: "no_due_backups" } };
  }
  const { batchesRun, completedIds } = await advanceRunningBackups(
    d1,
    env.ATTACHMENTS,
    keyring,
    nowMs,
    MAX_BACKUP_PAGES_PER_TICK,
    { maxStatements: Math.max(4, remaining() - BACKGROUND_STATEMENTS) },
  );
  return {
    details: { scheduledCount, advancedBatches: batchesRun, completed: completedIds.length },
  };
}

async function backupCleanup(tick: Tick): Promise<StepResult> {
  const { env, d1, nowMs, remaining } = tick;
  if (remaining() < 4) {
    return BUDGET_DEFERRED;
  }
  const expired = isFlagged(tick, "has_bkp_exp")
    ? await expireCompletedBackups(d1, env.ATTACHMENTS, nowMs, 2)
    : null;
  const reaped = isFlagged(tick, "has_bkp_failed")
    ? await reapFailedBackups(d1, env.ATTACHMENTS, nowMs, 2, nowMs - ONE_DAY_MS)
    : null;
  return {
    details: {
      expiredCount: expired?.expiredBackupIds.length ?? 0,
      reapedFailedCount: reaped?.reapedBackupIds.length ?? 0,
    },
  };
}

async function keyRotation({ env, d1, keyring, nowMs, remaining }: Tick): Promise<StepResult> {
  if (remaining() < 4) {
    return BUDGET_DEFERRED;
  }
  const { skipped, ...details } = await rotateEncryptedFields(
    d1,
    env.ATTACHMENTS,
    keyring,
    nowMs,
    env,
    { remaining },
  );
  return { skipped, details };
}

/** Queues a global cleanup task for every kind of leftover that has no pending task yet. */
async function cleanupDiscover({ d1, nowMs, remaining }: Tick): Promise<StepResult> {
  if (remaining() < 2) {
    return BUDGET_DEFERRED;
  }
  const needed = await d1
    .prepare(CLEANUP_DISCOVER_PROBE_SQL)
    .bind(
      nowMs - ORPHAN_ATTACHMENT_AGE_MS,
      nowMs - STAGING_CLEANUP_AGE_MS,
      nowMs,
      nowMs - OUTBOX_RETENTION_MS,
    )
    .first<Record<(typeof CLEANUP_KINDS)[number], number>>();
  const discoveredKinds = CLEANUP_KINDS.filter((kind) => needed?.[kind] === 1);
  if (discoveredKinds.length > 0) {
    const tasks = discoveredKinds.map((kind) => ({
      id: generateId(ID_PREFIXES.maintenanceTask),
      kind,
    }));
    await d1
      .prepare(
        `INSERT INTO maintenance_tasks (
           id, kind, generation, status, attempts, lease_until, dispatch_until,
           next_attempt_at, created_at, updated_at
         )
         SELECT json_extract(j.value, '$.id'), json_extract(j.value, '$.kind'),
                1, 'pending', 0, 0, 0, ?1, ?1, ?1
         FROM json_each(?2) AS j`,
      )
      .bind(nowMs, JSON.stringify(tasks))
      .run();
  }
  return { details: { discoveredKinds } };
}

async function maintenanceDispatchOrFallback(tick: Tick): Promise<StepResult> {
  const { env, d1, keyring, nowMs, remaining } = tick;
  if (remaining() < 2) {
    return BUDGET_DEFERRED;
  }
  const { action, taskId, kind, result } = await dispatchOrRunMaintenanceFallback(
    env,
    d1,
    env.ATTACHMENTS,
    keyring,
    nowMs,
    remaining,
  );
  return {
    details: {
      action,
      taskId,
      kind,
      ...(result ? { status: result.status, processed: result.processed } : {}),
    },
  };
}

type NamedStep = readonly [name: string, step: CronStep];

const FOREGROUND_STEPS: readonly NamedStep[] = [
  ["coreBatch", coreBatch],
  ["slaBreachNotify", slaBreachNotify],
  ["webhookRetries", webhookRetries],
  ["mailDispatch", mailDispatch],
];

/** They share the rest of the budget, so each tick starts with the next one in turn. */
const BACKGROUND_STEPS: readonly NamedStep[] = [
  ["retention", retention],
  ["backups", backups],
  ["backupCleanup", backupCleanup],
  ["rotateEncryptedFields", keyRotation],
  ["cleanupDiscover", cleanupDiscover],
  ["maintenanceDispatchOrFallback", maintenanceDispatchOrFallback],
];

/**
 * Fault-isolated, hard-budgeted (`<= 35` D1 statements/tick) 5-minute maintenance cron runner.
 *
 * - Enforces the hard 35-statement ceiling via `createBudgetedD1` so statement #36 can never run.
 * - Wraps every step in an isolated error boundary so one failure never starves subsequent steps.
 */
export async function runScheduledMaintenance(
  env: Env,
  _ctx: ExecutionContext,
  opts: RunScheduledMaintenanceOptions = {},
): Promise<RunScheduledMaintenanceResult> {
  const nowMs = opts.nowMs ?? Date.now();
  const { db, getCount, remaining } = createBudgetedD1(env.DB);
  const tick: Tick = {
    env,
    d1: db,
    keyring: createKeyring(env),
    nowMs,
    index: Math.floor(nowMs / TICK_INTERVAL_MS),
    remaining,
    opts,
    probe: null,
    wokenTickets: [],
  };

  const steps: CronStepOutcome[] = [];
  for (const [name, step] of [...FOREGROUND_STEPS, ...rotate(BACKGROUND_STEPS, tick.index)]) {
    const before = getCount();
    let outcome: Omit<CronStepOutcome, "name" | "d1Statements">;
    try {
      outcome = { ok: true, ...(await step(tick)) };
    } catch (err: unknown) {
      if (err instanceof CronBudgetExhaustedError) {
        outcome = { ok: true, skipped: true, details: { reason: "budget_exhausted" } };
      } else {
        console.error(sanitizeLogPayload({ event: "cron_step_failed", step: name, error: err }));
        const message = err instanceof Error ? err.message : "unknown_error";
        outcome = { ok: false, error: message.slice(0, 200) };
      }
    }
    steps.push({ name, ...outcome, d1Statements: getCount() - before });
  }

  return {
    nowMs,
    d1StatementsUsed: getCount(),
    d1StatementBudget: MAX_CRON_D1_STATEMENTS,
    steps,
  };
}
