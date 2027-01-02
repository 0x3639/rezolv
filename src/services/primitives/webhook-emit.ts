// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import {
  CryptoIntegrityError,
  decryptRow,
  encryptField,
  isEncryptedEnvelope,
  signWebhookPayload,
  type Keyring,
} from "../../crypto";
import type { Env } from "../../env";
import type { RequestWaitUntil } from "../../middleware/types";
import {
  assertSafeWebhookDestination,
  assertValidSlackWebhookUrl,
  assertValidTelegramConfig,
  sanitizeLogPayload,
  SsrfBlockedError,
} from "../../security";
import { ValidationError } from "../../shared/errors";
import { generateId, ID_PREFIXES } from "../../shared/ids";
import type { TicketPriority, TicketStatus, WebhookDeliveryStatus } from "../../shared/types";
import { insertRows, query, type Query } from "./batch";

export const WEBHOOK_DELIVERY_LEASE_MS = 60_000;
export const WEBHOOK_HTTP_TIMEOUT_MS = 10_000;
export const WEBHOOK_MAX_ATTEMPTS = 5;
export const WEBHOOK_FAILURE_DISABLE_THRESHOLD = 10;
/** Deliveries one request sends itself; the cron sweeper takes the rest (Workers subrequest cap). */
const MAX_IMMEDIATE_DELIVERIES = 20;

const RETRY_BACKOFF_MS: readonly number[] = [
  60_000, // attempt 1 -> 1 min
  5 * 60_000, // attempt 2 -> 5 min
  15 * 60_000, // attempt 3 -> 15 min
  60 * 60_000, // attempt 4 -> 60 min
];

export type WebhookEnv = Pick<
  Env,
  "APP_URL" | "APP_ENV" | "ADDITIONAL_SELF_HOSTS" | "ALLOW_LOCAL_WEBHOOKS"
>;

const ENDPOINT_COLUMNS = `id, organization_id, kind, url, secret, config, enc_key_version, events,
  enabled, failure_count, disabled_at`;

export interface WebhookEndpointRow {
  readonly id: string;
  readonly organization_id: string;
  readonly kind: string;
  readonly url: string;
  readonly secret: string | null;
  readonly config: string | null;
  readonly enc_key_version: string;
  readonly events: string;
  readonly enabled: number;
  readonly failure_count: number;
  readonly disabled_at: number | null;
}

export interface WebhookDeliveryRow {
  readonly id: string;
  readonly organization_id: string;
  readonly endpoint_id: string;
  readonly event: string;
  readonly payload: string;
  readonly enc_key_version: string;
  readonly status: string;
  readonly attempts: number;
  readonly lease_until: number;
  readonly next_attempt_at: number;
}

/** How deliveries leave the Worker. */
export interface WebhookTransport {
  readonly selfHosts: ReadonlySet<string> | readonly string[];
  readonly fetchFn?: typeof fetch;
  readonly dohFetchFn?: typeof fetch;
  readonly allowTestDomains?: boolean;
}

export interface EmitWebhookEventInput extends WebhookTransport {
  readonly organizationId: string;
  readonly event: string;
  readonly payload: Record<string, unknown>;
  /**
   * Per Spec 01 §1.3:
   * - When supplied, leases the new delivery rows and schedules immediate delivery via `waitUntil`.
   * - When omitted, leaves durable `pending` rows in D1 for the cron sweeper (zero fire-and-forget).
   */
  readonly waitUntil?: RequestWaitUntil;
  readonly nowMs?: number;
}

export interface EmitWebhookEventResult {
  readonly deliveryIds: readonly string[];
  readonly scheduledImmediate: boolean;
}

export interface AttemptWebhookDeliveryInput extends WebhookTransport {
  readonly deliveryId: string;
  readonly organizationId: string;
  readonly nowMs?: number;
  /** Optional pre-loaded rows for batched cron retry loops (avoids N+1 queries). */
  readonly preloadedDelivery?: WebhookDeliveryRow;
  readonly preloadedEndpoint?: WebhookEndpointRow | null;
}

export interface AttemptWebhookDeliveryResult {
  readonly deliveryId: string;
  readonly status: WebhookDeliveryStatus;
  readonly responseCode: number | null;
  readonly errorCode: string | null;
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

export function computeWebhookBackoffMs(attempts: number): number {
  const idx = Math.max(0, Math.min(attempts - 1, RETRY_BACKOFF_MS.length - 1));
  return RETRY_BACKOFF_MS[idx] ?? 60 * 60_000;
}

function formatProviderSummaryText(event: string, payloadJson: string): string {
  try {
    const parsed = JSON.parse(payloadJson) as {
      readonly data?: Record<string, unknown>;
    };
    const data = parsed.data;
    const parts: string[] = [`[Rezolv] ${event}`];
    if (data && typeof data === "object") {
      if (typeof data.ticketNumber === "number") {
        parts.push(`Ticket #${data.ticketNumber}`);
      } else if (typeof data.ticketId === "string") {
        parts.push(`Ticket ${data.ticketId}`);
      }
      if (typeof data.status === "string") {
        parts.push(`status=${data.status}`);
      }
      if (typeof data.priority === "string") {
        parts.push(`priority=${data.priority}`);
      }
    }
    return parts.join(" · ");
  } catch {
    return `[Rezolv] ${event}`;
  }
}

/** Endpoints of an organization that currently accept events. */
export function webhookEndpointsQuery(
  d1: D1Database,
  organizationId: string,
): Query<WebhookEndpointRow> {
  return query(
    d1,
    `SELECT ${ENDPOINT_COLUMNS}
     FROM webhook_endpoints
     WHERE organization_id = ? AND enabled = 1 AND disabled_at IS NULL
     LIMIT 20`,
    organizationId,
  );
}

export interface WebhookEvent {
  readonly event: string;
  readonly payload: Record<string, unknown>;
  /** Ticket whose committed change the event announces. */
  readonly ticketId?: string;
}

export interface PreparedWebhookDelivery {
  /** `webhook_deliveries` row for `insertRows`, already leased when this request will send it. */
  readonly row: WebhookDeliveryRow & { readonly created_at: number; readonly updated_at: number };
  readonly endpoint: WebhookEndpointRow;
  readonly ticketId: string | undefined;
}

/**
 * Builds the FLE-encrypted delivery rows of some events, one per subscribed endpoint. The caller
 * writes them in the batch that commits the change they announce. If it sends them right after
 * (`immediate`, see `sendWebhookDeliveries`) they are inserted leased, so cron leaves them alone.
 */
export async function prepareWebhookDeliveries(
  keyring: Keyring,
  endpoints: readonly WebhookEndpointRow[],
  organizationId: string,
  events: readonly WebhookEvent[],
  nowMs: number,
  immediate: boolean,
): Promise<PreparedWebhookDelivery[]> {
  const subscribers = endpoints.map((endpoint) => ({
    endpoint,
    subscribedTo: new Set(parseEndpointEvents(endpoint.events)),
  }));
  const wanted = events.flatMap((event) =>
    subscribers
      .filter(({ subscribedTo }) => subscribedTo.has(event.event))
      .map(({ endpoint }) => ({ endpoint, event })),
  );
  return Promise.all(
    wanted.map(async ({ endpoint, event: { event, payload, ticketId } }, i) => {
      const id = generateId(ID_PREFIXES.webhookDelivery);
      const leased = immediate && i < MAX_IMMEDIATE_DELIVERIES;
      const encryptedPayload = await encryptField(
        keyring,
        { organizationId, tableName: "webhook_deliveries", rowId: id, columnName: "payload" },
        JSON.stringify({ id, event, organizationId, createdAt: nowMs, data: payload }),
      );
      const row = {
        id,
        organization_id: organizationId,
        endpoint_id: endpoint.id,
        event,
        payload: encryptedPayload,
        enc_key_version: keyring.activeKeyId,
        status: leased ? "processing" : "pending",
        attempts: 0,
        lease_until: leased ? nowMs + WEBHOOK_DELIVERY_LEASE_MS : 0,
        next_attempt_at: nowMs,
        created_at: nowMs,
        updated_at: nowMs,
      };
      return { row, endpoint, ticketId };
    }),
  );
}

/** Attempts committed deliveries that were prepared as `immediate`. Never rejects. */
export async function sendWebhookDeliveries(
  d1: D1Database,
  keyring: Keyring,
  env: WebhookEnv,
  transport: WebhookTransport,
  deliveries: readonly PreparedWebhookDelivery[],
  nowMs: number,
): Promise<void> {
  await Promise.allSettled(
    deliveries
      .filter(({ row }) => row.status === "processing")
      .map(({ row, endpoint }) =>
        attemptWebhookDelivery(d1, keyring, env, {
          ...transport,
          deliveryId: row.id,
          organizationId: row.organization_id,
          nowMs,
          preloadedDelivery: row,
          preloadedEndpoint: endpoint,
        }),
      ),
  );
}

/**
 * Inserts durable FLE-encrypted rows for every subscribed endpoint and, only when `waitUntil` is
 * provided, schedules best-effort immediate delivery of them.
 */
export async function emitWebhookEvent(
  d1: D1Database,
  keyring: Keyring,
  env: WebhookEnv,
  input: EmitWebhookEventInput,
): Promise<EmitWebhookEventResult> {
  const { organizationId, waitUntil, nowMs = Date.now() } = input;
  const endpoints = await webhookEndpointsQuery(d1, organizationId).all<WebhookEndpointRow>();
  const immediate = waitUntil !== undefined;
  const deliveries = await prepareWebhookDeliveries(
    keyring,
    endpoints.results,
    organizationId,
    [input],
    nowMs,
    immediate,
  );
  if (deliveries.length === 0) {
    return { deliveryIds: [], scheduledImmediate: false };
  }
  await insertRows(
    d1,
    "webhook_deliveries",
    deliveries.map(({ row }) => row),
  ).run();
  waitUntil?.(sendWebhookDeliveries(d1, keyring, env, input, deliveries, nowMs));
  return { deliveryIds: deliveries.map(({ row }) => row.id), scheduledImmediate: immediate };
}

/** The ticket fields webhook subscribers can see change. */
export interface TicketEventView {
  readonly id: string;
  readonly number?: number;
  readonly status: TicketStatus;
  readonly priority: TicketPriority;
  readonly inboxId: string | null;
  readonly assignedUserId: string | null;
  readonly assignedTeamId: string | null;
  readonly snoozedUntil: number | null;
}

const OBSERVED_FIELDS = [
  "status",
  "priority",
  "inboxId",
  "assignedUserId",
  "assignedTeamId",
  "snoozedUntil",
] as const;

export function ticketEvent(
  ticket: Pick<TicketEventView, "id" | "number">,
  event: string,
  data: Record<string, unknown> = {},
): WebhookEvent {
  const number = ticket.number !== undefined ? { ticketNumber: ticket.number } : {};
  return { event, ticketId: ticket.id, payload: { ticketId: ticket.id, ...number, ...data } };
}

/**
 * Webhook events announcing the difference between two states of a ticket: the specific ones first,
 * then one `ticket.updated` naming every changed field. `otherChanges` names changed fields whose
 * values stay private (subject, tags).
 */
export function deriveTicketEvents(
  before: TicketEventView,
  after: TicketEventView,
  otherChanges: readonly string[] = [],
): WebhookEvent[] {
  const observed = OBSERVED_FIELDS.filter((field) => before[field] !== after[field]);
  const changedFields = [...observed, ...otherChanges];
  if (changedFields.length === 0) {
    return [];
  }
  const { status, assignedUserId, snoozedUntil } = after;
  const events: WebhookEvent[] = [];
  if (observed.includes("status")) {
    events.push(
      ticketEvent(after, "ticket.status_changed", { previousStatus: before.status, status }),
    );
  }
  if (observed.includes("assignedUserId")) {
    events.push(ticketEvent(after, "ticket.assigned", { assignedUserId }));
  }
  if (observed.includes("snoozedUntil")) {
    events.push(
      snoozedUntil !== null
        ? ticketEvent(after, "ticket.snoozed", { snoozedUntil })
        : ticketEvent(after, "ticket.unsnoozed"),
    );
  }
  const values = Object.fromEntries(OBSERVED_FIELDS.map((field) => [field, after[field]]));
  events.push(ticketEvent(after, "ticket.updated", { changedFields, ...values }));
  return events;
}

interface TargetRequest {
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

function parseTelegramConfig(config: string | null) {
  if (!config) {
    throw new SsrfBlockedError("invalid_url", "Telegram webhook configuration is missing.");
  }
  let parsed: { botToken?: unknown; chatId?: unknown };
  try {
    parsed = JSON.parse(config) as { botToken?: unknown; chatId?: unknown };
  } catch {
    throw new SsrfBlockedError("invalid_url", "Telegram webhook configuration is malformed.");
  }
  const { botToken, chatId } = parsed;
  return assertValidTelegramConfig({
    botToken: typeof botToken === "string" ? botToken : "",
    chatId: typeof chatId === "string" || typeof chatId === "number" ? chatId : "",
  });
}

/** Builds the provider-specific request for a delivery after the full SSRF + DoH destination check. */
async function resolveTargetRequest(
  keyring: Keyring,
  env: WebhookEnv,
  endpointRow: WebhookEndpointRow,
  delivery: WebhookDeliveryRow,
  payloadJson: string,
  transport: WebhookTransport & { readonly dohFetchFn: typeof fetch },
  nowMs: number,
): Promise<TargetRequest> {
  const endpoint = await decryptRow(keyring, "webhook_endpoints", endpointRow, [
    // Endpoints created before URLs were encrypted still hold them in plaintext.
    ...(isEncryptedEnvelope(endpointRow.url) ? (["url"] as const) : []),
    endpointRow.kind === "telegram" ? "config" : "secret",
  ]);
  const verify = async (url: string) => {
    const verified = await assertSafeWebhookDestination(url, {
      selfHosts: [...transport.selfHosts],
      appUrl: env.APP_URL,
      additionalSelfHosts: env.ADDITIONAL_SELF_HOSTS,
      appEnv: env.APP_ENV,
      allowLocalWebhooks: env.ALLOW_LOCAL_WEBHOOKS === "true",
      allowTestDomains: transport.allowTestDomains === true,
      fetchFn: transport.dohFetchFn,
    });
    return verified.normalizedUrl;
  };
  const headers = {
    "Content-Type": "application/json",
    "X-Rezolv-Event": delivery.event,
    "X-Rezolv-Delivery": delivery.id,
  };

  if (endpoint.kind === "slack") {
    return {
      url: await verify(assertValidSlackWebhookUrl(endpoint.url)),
      headers,
      body: JSON.stringify({ text: formatProviderSummaryText(delivery.event, payloadJson) }),
    };
  }

  if (endpoint.kind === "telegram") {
    const telegram = parseTelegramConfig(endpoint.config);
    return {
      url: await verify(telegram.apiUrl),
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id: telegram.chatId,
        text: formatProviderSummaryText(delivery.event, payloadJson),
        disable_web_page_preview: true,
      }),
    };
  }

  const url = await verify(endpoint.url);
  const signature = endpoint.secret
    ? await signWebhookPayload(endpoint.secret, Math.floor(nowMs / 1_000), payloadJson)
    : null;
  return {
    url,
    headers: { ...headers, ...(signature !== null ? { "X-Rezolv-Signature": signature } : {}) },
    body: payloadJson,
  };
}

interface DeliveryOutcome {
  readonly responseCode: number | null;
  /** `null` when the endpoint accepted the delivery. */
  readonly errorCode: string | null;
  readonly permanent?: boolean;
}

function classifyDeliveryError(err: unknown): { errorCode: string; permanent?: boolean } | null {
  if (err instanceof SsrfBlockedError) {
    // M11: Transient DoH resolution outages are pre-send retryable failures;
    // permanent SSRF blocks (private/metadata/self hosts, blocked IPs/CNAMEs) abandon immediately.
    return {
      errorCode: `ssrf_blocked:${err.reason}`,
      permanent: err.reason !== "dns_resolution_failed",
    };
  }
  if (err instanceof ValidationError) {
    return { errorCode: "invalid_endpoint_config", permanent: true };
  }
  if (err instanceof CryptoIntegrityError) {
    return { errorCode: "crypto_integrity_error", permanent: true };
  }
  if (err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError")) {
    return { errorCode: "timeout" };
  }
  return null;
}

async function sendDelivery(
  keyring: Keyring,
  env: WebhookEnv,
  endpoint: WebhookEndpointRow,
  delivery: WebhookDeliveryRow,
  transport: WebhookTransport,
  nowMs: number,
): Promise<DeliveryOutcome> {
  const fetchFn: typeof fetch = transport.fetchFn ?? ((url, init) => fetch(url, init));
  const dohFetchFn = transport.dohFetchFn ?? fetchFn;
  let responseCode: number | null = null;
  try {
    const { payload } = await decryptRow(keyring, "webhook_deliveries", delivery, ["payload"]);
    const target = await resolveTargetRequest(
      keyring,
      env,
      endpoint,
      delivery,
      payload,
      { ...transport, dohFetchFn },
      nowMs,
    );
    const response = await fetchFn(target.url, {
      method: "POST",
      headers: target.headers,
      body: target.body,
      redirect: "manual",
      signal: AbortSignal.timeout(WEBHOOK_HTTP_TIMEOUT_MS),
    });
    responseCode = response.status;
    await response.body?.cancel().catch(() => undefined);
    if (response.ok) {
      return { responseCode, errorCode: null };
    }
    const isRedirect = responseCode >= 300 && responseCode < 400;
    return {
      responseCode,
      errorCode: `${isRedirect ? "redirect_blocked" : "http"}_${responseCode}`,
    };
  } catch (err: unknown) {
    const known = classifyDeliveryError(err);
    if (!known) {
      console.error(
        sanitizeLogPayload({
          event: "webhook_delivery_failed",
          organizationId: delivery.organization_id,
          deliveryId: delivery.id,
          endpointId: endpoint.id,
          error: err,
        }),
      );
    }
    return { responseCode, ...(known ?? { errorCode: "delivery_error" }) };
  }
}

/**
 * Executes a single leased outbound webhook delivery attempt:
 * - Decrypts FLE payload & endpoint secrets/config.
 * - Enforces full pre-send SSRF + DoH check (`assertSafeWebhookDestination`), Slack/Telegram validators,
 *   `X-Rezolv-Signature` HMAC-SHA-256 signing, `redirect: "manual"`, 10s timeout, and response body cancel.
 * - Updates delivery status (`delivered` | `pending` with backoff | `abandoned`) and atomically updates
 *   `webhook_endpoints.failure_count` (auto-disabling at 10 consecutive failures).
 */
export async function attemptWebhookDelivery(
  d1: D1Database,
  keyring: Keyring,
  env: WebhookEnv,
  input: AttemptWebhookDeliveryInput,
): Promise<AttemptWebhookDeliveryResult> {
  const { organizationId, nowMs = Date.now() } = input;
  const delivery =
    input.preloadedDelivery ??
    (await query(
      d1,
      `SELECT id, organization_id, endpoint_id, event, payload, enc_key_version,
              status, attempts, lease_until, next_attempt_at
       FROM webhook_deliveries
       WHERE id = ? AND organization_id = ?
       LIMIT 1`,
      input.deliveryId,
      organizationId,
    ).first<WebhookDeliveryRow>());

  if (!delivery || delivery.status === "delivered" || delivery.status === "abandoned") {
    return {
      deliveryId: input.deliveryId,
      status: delivery?.status === "delivered" ? "delivered" : "abandoned",
      responseCode: null,
      errorCode: null,
    };
  }

  const endpoint =
    input.preloadedEndpoint !== undefined
      ? input.preloadedEndpoint
      : await query(
          d1,
          `SELECT ${ENDPOINT_COLUMNS}
           FROM webhook_endpoints
           WHERE id = ? AND organization_id = ?
           LIMIT 1`,
          delivery.endpoint_id,
          organizationId,
        ).first<WebhookEndpointRow>();

  const settleDelivery = (
    status: WebhookDeliveryStatus,
    attempts: number,
    nextAttemptAt: number,
    { responseCode, errorCode }: DeliveryOutcome,
  ) =>
    query(
      d1,
      `UPDATE webhook_deliveries
       SET status = ?, attempts = ?, lease_until = 0, next_attempt_at = ?,
           response_code = ?, last_error = ?, updated_at = ?
       WHERE id = ? AND organization_id = ?`,
      status,
      attempts,
      nextAttemptAt,
      responseCode,
      errorCode,
      nowMs,
      delivery.id,
      organizationId,
    );

  if (!endpoint || endpoint.enabled !== 1 || endpoint.disabled_at !== null) {
    const outcome = { responseCode: null, errorCode: "endpoint_disabled" };
    await settleDelivery("abandoned", delivery.attempts, 0, outcome).run();
    return { deliveryId: delivery.id, status: "abandoned", ...outcome };
  }

  const outcome = await sendDelivery(keyring, env, endpoint, delivery, input, nowMs);
  const { responseCode, errorCode } = outcome;
  const attempts = delivery.attempts + 1;

  if (errorCode === null) {
    await d1.batch([
      settleDelivery("delivered", attempts, 0, outcome),
      query(
        d1,
        `UPDATE webhook_endpoints
         SET failure_count = 0, last_success_at = ?, last_error = NULL, updated_at = ?
         WHERE id = ? AND organization_id = ?`,
        nowMs,
        nowMs,
        endpoint.id,
        organizationId,
      ),
    ]);
    return { deliveryId: delivery.id, status: "delivered", responseCode, errorCode };
  }

  const abandon = outcome.permanent === true || attempts >= WEBHOOK_MAX_ATTEMPTS;
  const status: WebhookDeliveryStatus = abandon ? "abandoned" : "pending";
  const nextAttemptAt = abandon ? 0 : nowMs + computeWebhookBackoffMs(attempts);
  await d1.batch([
    settleDelivery(status, attempts, nextAttemptAt, outcome),
    query(
      d1,
      `UPDATE webhook_endpoints
       SET failure_count = failure_count + 1,
           enabled = CASE WHEN failure_count + 1 >= ? THEN 0 ELSE enabled END,
           disabled_at = CASE
             WHEN failure_count + 1 >= ? AND disabled_at IS NULL THEN ?
             ELSE disabled_at
           END,
           last_error = ?,
           updated_at = ?
       WHERE id = ? AND organization_id = ?`,
      WEBHOOK_FAILURE_DISABLE_THRESHOLD,
      WEBHOOK_FAILURE_DISABLE_THRESHOLD,
      nowMs,
      errorCode,
      nowMs,
      endpoint.id,
      organizationId,
    ),
  ]);
  return { deliveryId: delivery.id, status, responseCode, errorCode };
}
