// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import {
  CryptoIntegrityError,
  decryptField,
  decryptNullableField,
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
import type { WebhookDeliveryStatus, WebhookKind } from "../../shared/types";

export const WEBHOOK_DELIVERY_LEASE_MS = 60_000;
export const WEBHOOK_HTTP_TIMEOUT_MS = 10_000;
export const WEBHOOK_MAX_ATTEMPTS = 5;
export const WEBHOOK_FAILURE_DISABLE_THRESHOLD = 10;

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

export interface EmitWebhookEventInput {
  readonly organizationId: string;
  readonly event: string;
  readonly payload: Record<string, unknown>;
  readonly selfHosts: ReadonlySet<string> | readonly string[];
  /**
   * Per Spec 01 §1.3:
   * - When supplied, atomically leases the new delivery rows and schedules immediate delivery via `waitUntil`.
   * - When omitted, leaves durable `pending` rows in D1 for the cron sweeper (zero fire-and-forget).
   */
  readonly waitUntil?: RequestWaitUntil;
  readonly fetchFn?: typeof fetch;
  readonly dohFetchFn?: typeof fetch;
  readonly allowTestDomains?: boolean;
  readonly nowMs?: number;
}

export interface EmitWebhookEventResult {
  readonly deliveryIds: readonly string[];
  readonly scheduledImmediate: boolean;
}

export interface AttemptWebhookDeliveryInput {
  readonly deliveryId: string;
  readonly organizationId: string;
  readonly selfHosts: ReadonlySet<string> | readonly string[];
  readonly fetchFn?: typeof fetch;
  readonly dohFetchFn?: typeof fetch;
  readonly allowTestDomains?: boolean;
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

function normalizeSelfHostsArray(selfHosts: ReadonlySet<string> | readonly string[]): string[] {
  return selfHosts instanceof Set ? Array.from(selfHosts) : [...selfHosts];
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

/**
 * Encrypts the event payload with FLE (`webhook_deliveries.payload`), inserts durable `pending`
 * rows for every matching enabled endpoint, and — ONLY when `waitUntil` is provided — atomically
 * leases those rows and schedules best-effort immediate delivery via `waitUntil(...)`.
 */
export async function emitWebhookEvent(
  d1: D1Database,
  keyring: Keyring,
  env: WebhookEnv,
  input: EmitWebhookEventInput,
): Promise<EmitWebhookEventResult> {
  const nowMs = input.nowMs ?? Date.now();
  const endpointsRes = await d1
    .prepare(
      `SELECT id, organization_id, kind, url, secret, config, enc_key_version, events,
              enabled, failure_count, disabled_at
       FROM webhook_endpoints
       WHERE organization_id = ?
         AND enabled = 1
         AND disabled_at IS NULL
       LIMIT 20`,
    )
    .bind(input.organizationId)
    .all<WebhookEndpointRow>();

  const matchingEndpoints = endpointsRes.results.filter((ep) => {
    const events = parseEndpointEvents(ep.events);
    return events.includes(input.event);
  });

  if (matchingEndpoints.length === 0) {
    return { deliveryIds: [], scheduledImmediate: false };
  }

  const insertStatements: D1PreparedStatement[] = [];
  const createdDeliveries: Array<{
    readonly delivery: WebhookDeliveryRow;
    readonly endpoint: WebhookEndpointRow;
  }> = [];

  for (const endpoint of matchingEndpoints) {
    const deliveryId = generateId(ID_PREFIXES.webhookDelivery);
    const envelopeJson = JSON.stringify({
      id: deliveryId,
      event: input.event,
      organizationId: input.organizationId,
      createdAt: nowMs,
      data: input.payload,
    });
    const encryptedPayload = await encryptField(
      keyring,
      {
        organizationId: input.organizationId,
        tableName: "webhook_deliveries",
        rowId: deliveryId,
        columnName: "payload",
      },
      envelopeJson,
    );

    insertStatements.push(
      d1
        .prepare(
          `INSERT INTO webhook_deliveries (
             id, organization_id, endpoint_id, event, payload, enc_key_version,
             status, attempts, lease_until, next_attempt_at, response_code, last_error,
             created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, 0, ?, NULL, NULL, ?, ?)`,
        )
        .bind(
          deliveryId,
          input.organizationId,
          endpoint.id,
          input.event,
          encryptedPayload,
          keyring.activeKeyId,
          nowMs,
          nowMs,
          nowMs,
        ),
    );

    createdDeliveries.push({
      endpoint,
      delivery: {
        id: deliveryId,
        organization_id: input.organizationId,
        endpoint_id: endpoint.id,
        event: input.event,
        payload: encryptedPayload,
        enc_key_version: keyring.activeKeyId,
        status: "pending",
        attempts: 0,
        lease_until: 0,
        next_attempt_at: nowMs,
      },
    });
  }

  await d1.batch(insertStatements);

  const deliveryIds = createdDeliveries.map((item) => item.delivery.id);

  // Spec 01 §1.3: If `waitUntil` is absent, NEVER schedule immediate delivery; leave `pending` for cron!
  if (!input.waitUntil) {
    return { deliveryIds, scheduledImmediate: false };
  }

  const leaseUntil = nowMs + WEBHOOK_DELIVERY_LEASE_MS;
  const leaseStatements = createdDeliveries.map((item) =>
    d1
      .prepare(
        `UPDATE webhook_deliveries
         SET status = 'processing', lease_until = ?, updated_at = ?
         WHERE id = ? AND organization_id = ? AND status = 'pending'`,
      )
      .bind(leaseUntil, nowMs, item.delivery.id, input.organizationId),
  );
  const leaseResults = await d1.batch(leaseStatements);

  const leasedItems = createdDeliveries.filter((_, idx) => {
    const res = leaseResults[idx];
    return res !== undefined && (res.meta?.changes ?? 0) === 1;
  });

  if (leasedItems.length === 0) {
    return { deliveryIds, scheduledImmediate: false };
  }

  input.waitUntil(
    Promise.allSettled(
      leasedItems.map((item) =>
        attemptWebhookDelivery(d1, keyring, env, {
          deliveryId: item.delivery.id,
          organizationId: input.organizationId,
          selfHosts: input.selfHosts,
          fetchFn: input.fetchFn,
          dohFetchFn: input.dohFetchFn,
          allowTestDomains: input.allowTestDomains,
          nowMs,
          preloadedDelivery: {
            ...item.delivery,
            status: "processing",
            lease_until: leaseUntil,
          },
          preloadedEndpoint: item.endpoint,
        }),
      ),
    ),
  );

  return { deliveryIds, scheduledImmediate: true };
}

async function resolveTargetRequest(
  keyring: Keyring,
  env: WebhookEnv,
  endpoint: WebhookEndpointRow,
  delivery: WebhookDeliveryRow,
  payloadJson: string,
  selfHostsList: readonly string[],
  nowMs: number,
  dohFetchFn: typeof fetch,
  allowTestDomains: boolean,
): Promise<{
  readonly url: string;
  readonly headers: Record<string, string>;
  readonly body: string;
}> {
  const kind = endpoint.kind as WebhookKind;
  const ssrfOptions = {
    selfHosts: selfHostsList,
    appUrl: env.APP_URL,
    additionalSelfHosts: env.ADDITIONAL_SELF_HOSTS,
    appEnv: env.APP_ENV,
    allowLocalWebhooks: env.ALLOW_LOCAL_WEBHOOKS === "true",
    allowTestDomains,
    fetchFn: dohFetchFn,
  };

  if (kind === "slack") {
    const rawUrl = isEncryptedEnvelope(endpoint.url)
      ? await decryptField(
          keyring,
          {
            organizationId: endpoint.organization_id,
            tableName: "webhook_endpoints",
            rowId: endpoint.id,
            columnName: "url",
          },
          endpoint.url,
        )
      : endpoint.url;

    const slackUrl = assertValidSlackWebhookUrl(rawUrl);
    const verified = await assertSafeWebhookDestination(slackUrl, ssrfOptions);
    return {
      url: verified.normalizedUrl,
      headers: {
        "Content-Type": "application/json",
        "X-Rezolv-Event": delivery.event,
        "X-Rezolv-Delivery": delivery.id,
      },
      body: JSON.stringify({
        text: formatProviderSummaryText(delivery.event, payloadJson),
      }),
    };
  }

  if (kind === "telegram") {
    const configJson = await decryptNullableField(
      keyring,
      {
        organizationId: endpoint.organization_id,
        tableName: "webhook_endpoints",
        rowId: endpoint.id,
        columnName: "config",
      },
      endpoint.config,
    );
    if (!configJson) {
      throw new SsrfBlockedError("invalid_url", "Telegram webhook configuration is missing.");
    }
    let parsedCfg: { botToken?: unknown; chatId?: unknown };
    try {
      parsedCfg = JSON.parse(configJson) as { botToken?: unknown; chatId?: unknown };
    } catch {
      throw new SsrfBlockedError("invalid_url", "Telegram webhook configuration is malformed.");
    }
    const validTg = assertValidTelegramConfig({
      botToken: typeof parsedCfg.botToken === "string" ? parsedCfg.botToken : "",
      chatId:
        typeof parsedCfg.chatId === "string" || typeof parsedCfg.chatId === "number"
          ? parsedCfg.chatId
          : "",
    });
    const verified = await assertSafeWebhookDestination(validTg.apiUrl, ssrfOptions);
    return {
      url: verified.normalizedUrl,
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        chat_id: validTg.chatId,
        text: formatProviderSummaryText(delivery.event, payloadJson),
        disable_web_page_preview: true,
      }),
    };
  }

  // Generic webhook endpoint
  const rawUrl = isEncryptedEnvelope(endpoint.url)
    ? await decryptField(
        keyring,
        {
          organizationId: endpoint.organization_id,
          tableName: "webhook_endpoints",
          rowId: endpoint.id,
          columnName: "url",
        },
        endpoint.url,
      )
    : endpoint.url;

  const verified = await assertSafeWebhookDestination(rawUrl, ssrfOptions);
  const decryptedSecret = await decryptNullableField(
    keyring,
    {
      organizationId: endpoint.organization_id,
      tableName: "webhook_endpoints",
      rowId: endpoint.id,
      columnName: "secret",
    },
    endpoint.secret,
  );

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "X-Rezolv-Event": delivery.event,
    "X-Rezolv-Delivery": delivery.id,
  };

  if (decryptedSecret !== null && decryptedSecret.length > 0) {
    const timestampSec = Math.floor(nowMs / 1_000);
    headers["X-Rezolv-Signature"] = await signWebhookPayload(
      decryptedSecret,
      timestampSec,
      payloadJson,
    );
  }

  return {
    url: verified.normalizedUrl,
    headers,
    body: payloadJson,
  };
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
  const nowMs = input.nowMs ?? Date.now();

  const delivery =
    input.preloadedDelivery ??
    (await d1
      .prepare(
        `SELECT id, organization_id, endpoint_id, event, payload, enc_key_version,
                status, attempts, lease_until, next_attempt_at
         FROM webhook_deliveries
         WHERE id = ? AND organization_id = ?
         LIMIT 1`,
      )
      .bind(input.deliveryId, input.organizationId)
      .first<WebhookDeliveryRow>());

  if (!delivery || delivery.status === "delivered" || delivery.status === "abandoned") {
    return {
      deliveryId: input.deliveryId,
      status: (delivery?.status as WebhookDeliveryStatus | undefined) ?? "abandoned",
      responseCode: null,
      errorCode: null,
    };
  }

  const endpoint =
    input.preloadedEndpoint !== undefined
      ? input.preloadedEndpoint
      : await d1
          .prepare(
            `SELECT id, organization_id, kind, url, secret, config, enc_key_version, events,
                    enabled, failure_count, disabled_at
             FROM webhook_endpoints
             WHERE id = ? AND organization_id = ?
             LIMIT 1`,
          )
          .bind(delivery.endpoint_id, input.organizationId)
          .first<WebhookEndpointRow>();

  if (!endpoint || endpoint.enabled !== 1 || endpoint.disabled_at !== null) {
    await d1
      .prepare(
        `UPDATE webhook_deliveries
         SET status = 'abandoned', lease_until = 0, next_attempt_at = 0,
             last_error = 'endpoint_disabled', updated_at = ?
         WHERE id = ? AND organization_id = ?`,
      )
      .bind(nowMs, delivery.id, input.organizationId)
      .run();
    return {
      deliveryId: delivery.id,
      status: "abandoned",
      responseCode: null,
      errorCode: "endpoint_disabled",
    };
  }

  const fetchFn: typeof fetch = input.fetchFn ?? ((url, init) => fetch(url, init));
  const dohFetchFn: typeof fetch = input.dohFetchFn ?? fetchFn;
  const selfHostsList = normalizeSelfHostsArray(input.selfHosts);
  const allowTestDomains = input.allowTestDomains === true;

  let responseCode: number | null = null;
  let errorCode: string | null = null;
  let isPermanentFailure = false;

  try {
    const payloadJson = await decryptField(
      keyring,
      {
        organizationId: delivery.organization_id,
        tableName: "webhook_deliveries",
        rowId: delivery.id,
        columnName: "payload",
      },
      delivery.payload,
    );

    const target = await resolveTargetRequest(
      keyring,
      env,
      endpoint,
      delivery,
      payloadJson,
      selfHostsList,
      nowMs,
      dohFetchFn,
      allowTestDomains,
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

    if (response.status >= 200 && response.status < 300) {
      await d1.batch([
        d1
          .prepare(
            `UPDATE webhook_deliveries
             SET status = 'delivered',
                 attempts = attempts + 1,
                 lease_until = 0,
                 next_attempt_at = 0,
                 response_code = ?,
                 last_error = NULL,
                 updated_at = ?
             WHERE id = ? AND organization_id = ?`,
          )
          .bind(response.status, nowMs, delivery.id, input.organizationId),
        d1
          .prepare(
            `UPDATE webhook_endpoints
             SET failure_count = 0,
                 last_success_at = ?,
                 last_error = NULL,
                 updated_at = ?
             WHERE id = ? AND organization_id = ?`,
          )
          .bind(nowMs, nowMs, endpoint.id, input.organizationId),
      ]);

      return {
        deliveryId: delivery.id,
        status: "delivered",
        responseCode: response.status,
        errorCode: null,
      };
    }

    if (response.status >= 300 && response.status < 400) {
      errorCode = `redirect_blocked_${response.status}`;
    } else {
      errorCode = `http_${response.status}`;
    }
  } catch (err: unknown) {
    if (err instanceof SsrfBlockedError) {
      errorCode = `ssrf_blocked:${err.reason}`;
      // M11: Transient DoH resolution outages are pre-send retryable failures;
      // permanent SSRF blocks (private/metadata/self hosts, blocked IPs/CNAMEs) abandon immediately.
      isPermanentFailure = err.reason !== "dns_resolution_failed";
    } else if (err instanceof ValidationError) {
      errorCode = "invalid_endpoint_config";
      isPermanentFailure = true;
    } else if (err instanceof CryptoIntegrityError) {
      errorCode = "crypto_integrity_error";
      isPermanentFailure = true;
    } else if (err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError")) {
      errorCode = "timeout";
    } else {
      errorCode = "delivery_error";
      console.error(
        sanitizeLogPayload({
          event: "webhook_delivery_failed",
          organizationId: input.organizationId,
          deliveryId: delivery.id,
          endpointId: endpoint.id,
          error: err,
        }),
      );
    }
  }

  const nextAttempts = delivery.attempts + 1;
  const abandon = isPermanentFailure || nextAttempts >= WEBHOOK_MAX_ATTEMPTS;
  const nextStatus: WebhookDeliveryStatus = abandon ? "abandoned" : "pending";
  const nextAttemptAt = abandon ? 0 : nowMs + computeWebhookBackoffMs(nextAttempts);

  await d1.batch([
    d1
      .prepare(
        `UPDATE webhook_deliveries
         SET status = ?,
             attempts = ?,
             lease_until = 0,
             next_attempt_at = ?,
             response_code = ?,
             last_error = ?,
             updated_at = ?
         WHERE id = ? AND organization_id = ?`,
      )
      .bind(
        nextStatus,
        nextAttempts,
        nextAttemptAt,
        responseCode,
        errorCode,
        nowMs,
        delivery.id,
        input.organizationId,
      ),
    d1
      .prepare(
        `UPDATE webhook_endpoints
         SET failure_count = failure_count + 1,
             enabled = CASE
               WHEN failure_count + 1 >= ? THEN 0
               ELSE enabled
             END,
             disabled_at = CASE
               WHEN failure_count + 1 >= ? AND disabled_at IS NULL THEN ?
               ELSE disabled_at
             END,
             last_error = ?,
             updated_at = ?
         WHERE id = ? AND organization_id = ?`,
      )
      .bind(
        WEBHOOK_FAILURE_DISABLE_THRESHOLD,
        WEBHOOK_FAILURE_DISABLE_THRESHOLD,
        nowMs,
        errorCode,
        nowMs,
        endpoint.id,
        input.organizationId,
      ),
  ]);

  return {
    deliveryId: delivery.id,
    status: nextStatus,
    responseCode,
    errorCode,
  };
}
