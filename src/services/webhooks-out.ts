// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import * as z from "zod";
import {
  CryptoIntegrityError,
  decryptRow,
  encodeHex,
  encryptColumns,
  isEncryptedEnvelope,
  signWebhookPayload,
  type Keyring,
} from "../crypto";
import { camelRow, type DbRow } from "../db/rows";
import type { SessionRecord } from "../middleware";
import { clampPaginationLimit, decodeKeysetCursor, resolveActorLabel } from "../repos";
import {
  assertSafeWebhookDestination,
  assertValidSlackWebhookUrl,
  assertValidTelegramConfig,
  deploymentSsrfOptions,
  redactSensitiveText,
  SsrfBlockedError,
  type AssertSafeWebhookOptions,
  type OutboundFetchOverrides,
} from "../security";
import { NotFoundError, ValidationError } from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import {
  WEBHOOK_KINDS,
  type PaginatedResponse,
  type Principal,
  type WebhookDeliveryStatus,
  type WebhookKind,
} from "../shared/types";
import {
  assignColumns,
  auditedWrite,
  insertColumns,
  parseStoredJson,
  toKeysetPage,
  type ServiceActor,
} from "./config-helpers";
import {
  WEBHOOK_HTTP_TIMEOUT_MS,
  type AttemptWebhookDeliveryResult,
  type WebhookEndpointRow,
  type WebhookEnv,
} from "./primitives";

const MAX_WEBHOOK_ENDPOINTS_PER_ORG = 10;
const WEBHOOK_SECRET_BYTES = 32;

const WEBHOOK_EVENTS = [
  "ticket.created",
  "ticket.updated",
  "ticket.status_changed",
  "ticket.assigned",
  "ticket.snoozed",
  "ticket.unsnoozed",
  "ticket.sla_breached",
  "message.created",
  "message.received",
  "note.created",
  "csat.submitted",
] as const;

const telegramFields = {
  botToken: z.string().trim().min(10).max(120),
  chatId: z.union([z.string().trim().min(1).max(64), z.number().int()]),
};

const endpointFields = z
  .object({
    url: z.string().trim().min(1).max(4_096),
    secret: z.string().trim().min(16).max(256),
    config: z.object(telegramFields).strict(),
    ...telegramFields,
    events: z
      .array(z.enum(WEBHOOK_EVENTS))
      .min(1)
      .max(32)
      .transform((events) => [...new Set(events)]),
    enabled: z.boolean(),
  })
  .partial()
  .strict();

export const createWebhookSchema = endpointFields.required({ events: true }).extend({
  kind: z.enum(WEBHOOK_KINDS).default("generic"),
});

export const updateWebhookSchema = endpointFields
  .extend({ rotateSecret: z.boolean().optional() })
  .refine((data) => Object.values(data).some((value) => value !== undefined), {
    message: "At least one webhook field must be provided.",
  });

type CreateWebhookEndpointInput = z.infer<typeof createWebhookSchema>;
type UpdateWebhookEndpointInput = z.infer<typeof updateWebhookSchema>;

interface WebhookConfigPreview {
  readonly provider: "slack" | "telegram";
  readonly host?: string;
  readonly chatId?: string;
  readonly botTokenPreview?: string;
}

export interface WebhookEndpointSummary {
  readonly id: string;
  readonly organizationId: string;
  readonly kind: WebhookKind;
  /** Plain URL for `generic` endpoints; masked URL preview for `slack`/`telegram` (never raw secrets). */
  readonly url: string;
  readonly maskedUrl: string;
  readonly hasSecret: boolean;
  readonly configPreview: WebhookConfigPreview | null;
  readonly events: readonly string[];
  readonly enabled: boolean;
  readonly failureCount: number;
  readonly disabledAt: number | null;
  readonly lastSuccessAt: number | null;
  readonly lastError: string | null;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface WebhookDeliverySummary {
  readonly id: string;
  readonly endpointId: string;
  readonly event: string;
  readonly status: WebhookDeliveryStatus;
  readonly attempts: number;
  readonly responseCode: number | null;
  readonly lastError: string | null;
  readonly nextAttemptAt: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface WebhookMutationContext extends OutboundFetchOverrides {
  readonly selfHosts: ReadonlySet<string>;
  readonly session?: SessionRecord;
  readonly requestId?: string | null;
}

interface FullWebhookEndpointRow extends WebhookEndpointRow {
  readonly last_success_at: number | null;
  readonly last_error: string | null;
  readonly created_at: number;
  readonly updated_at: number;
}

const ENDPOINT_COLUMNS = `
  id, organization_id, kind, url, secret, config, enc_key_version,
  events, enabled, failure_count, disabled_at, last_success_at,
  last_error, created_at, updated_at
`;

function toActor(
  principal: Principal,
  ctx: Pick<WebhookMutationContext, "session" | "requestId">,
): ServiceActor {
  return {
    principal,
    actorLabel: resolveActorLabel(principal, ctx.session),
    requestId: ctx.requestId,
  };
}

function generateWebhookSecretHex(): string {
  return encodeHex(crypto.getRandomValues(new Uint8Array(WEBHOOK_SECRET_BYTES)));
}

/** Previews `/services/T.../B.../<secret>` without the secret. */
function maskSlackWebhookUrl(slackUrl: string): { maskedUrl: string; host: string } {
  const parsed = URL.parse(slackUrl);
  const host = parsed?.hostname ?? "hooks.slack.com";
  const [, , workspace = "T", app = "B"] = parsed?.pathname.split("/") ?? [];
  const hint = (segment: string) => `${segment.slice(0, 3)}***`;
  return { host, maskedUrl: `https://${host}/services/${hint(workspace)}/${hint(app)}/••••••••` };
}

function maskTelegramBotToken(botToken: string): string {
  const botId = /^[^:]+(?=:)/.exec(botToken)?.[0];
  return botId === undefined ? "••••••••" : `${botId.slice(0, 4)}***:••••••••`;
}

/** Decrypts an endpoint's credentials. `generic` endpoints store their URL in plain text. */
async function decryptEndpoint(
  keyring: Keyring,
  row: FullWebhookEndpointRow,
  columns: readonly ("url" | "secret" | "config")[],
): Promise<FullWebhookEndpointRow> {
  return decryptRow(
    keyring,
    "webhook_endpoints",
    row,
    columns.filter((column) => column !== "url" || isEncryptedEnvelope(row.url)),
  );
}

const storedTelegramSchema = z.object({
  botToken: z.string().catch(""),
  chatId: z.union([z.string(), z.number()]).catch(""),
});

/** Validates an endpoint's target, including the full SSRF and DNS check. */
async function verifyDestination(
  kind: string,
  target: { readonly url?: string; readonly telegram?: z.infer<typeof storedTelegramSchema> },
  options: AssertSafeWebhookOptions,
) {
  if (kind === "telegram") {
    if (!target.telegram) {
      throw new ValidationError("Telegram webhooks require config with botToken and chatId.");
    }
    const { botToken, chatId, apiUrl } = assertValidTelegramConfig(target.telegram);
    const { normalizedUrl } = await assertSafeWebhookDestination(apiUrl, options);
    return { url: normalizedUrl, telegram: { botToken, chatId } };
  }
  if (!target.url) {
    throw new ValidationError(
      `A valid ${kind === "slack" ? "Slack" : "HTTPS"} webhook URL is required.`,
    );
  }
  const url = kind === "slack" ? assertValidSlackWebhookUrl(target.url) : target.url;
  return { url: (await assertSafeWebhookDestination(url, options)).normalizedUrl };
}

async function formatEndpointSummary(
  keyring: Keyring,
  row: FullWebhookEndpointRow,
): Promise<WebhookEndpointSummary> {
  const kind = WEBHOOK_KINDS.find((known) => known === row.kind) ?? "generic";
  const plain = await decryptEndpoint(keyring, row, [kind === "telegram" ? "config" : "url"]);

  let maskedUrl = plain.url;
  let configPreview: WebhookConfigPreview | null = null;
  if (kind === "slack") {
    const masked = maskSlackWebhookUrl(plain.url);
    maskedUrl = masked.maskedUrl;
    configPreview = { provider: "slack", host: masked.host };
  } else if (kind === "telegram") {
    const telegram = parseStoredJson(plain.config, storedTelegramSchema);
    maskedUrl = "https://api.telegram.org/bot••••••••/sendMessage";
    configPreview = {
      provider: "telegram",
      chatId: telegram && String(telegram.chatId),
      botTokenPreview: telegram && maskTelegramBotToken(telegram.botToken),
    };
  }

  return {
    id: row.id,
    organizationId: row.organization_id,
    kind,
    url: maskedUrl,
    maskedUrl,
    hasSecret: kind !== "generic" || Boolean(row.secret),
    configPreview,
    events: parseStoredJson(row.events, z.array(z.string())) ?? [],
    enabled: row.enabled === 1 && row.disabled_at === null,
    failureCount: row.failure_count,
    disabledAt: row.disabled_at,
    lastSuccessAt: row.last_success_at,
    lastError: row.last_error && redactSensitiveText(row.last_error),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/**
 * Lists all configured outbound webhook endpoints for the organization,
 * returning masked URL/config previews and never exposing decrypted secrets.
 */
export async function listWebhookEndpoints(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
): Promise<WebhookEndpointSummary[]> {
  const res = await d1
    .prepare(
      `SELECT ${ENDPOINT_COLUMNS}
       FROM webhook_endpoints
       WHERE organization_id = ?
       ORDER BY created_at DESC, id DESC
       LIMIT 50`,
    )
    .bind(principal.organizationId)
    .all<FullWebhookEndpointRow>();

  return Promise.all(res.results.map((row) => formatEndpointSummary(keyring, row)));
}

async function loadEndpoint(
  d1: D1Database,
  principal: Principal,
  endpointId: string,
): Promise<FullWebhookEndpointRow> {
  const row = await d1
    .prepare(
      `SELECT ${ENDPOINT_COLUMNS} FROM webhook_endpoints WHERE id = ? AND organization_id = ?`,
    )
    .bind(endpointId, principal.organizationId)
    .first<FullWebhookEndpointRow>();
  if (!row) {
    throw new NotFoundError("Webhook endpoint not found.");
  }
  return row;
}

/**
 * Creates a new outbound webhook endpoint (`generic` | `slack` | `telegram`),
 * runs SSRF / provider validators, FLE-encrypts secrets/config/credentialed URLs,
 * and returns the plaintext signing secret ONCE for `generic` endpoints (`null` otherwise).
 */
export async function createWebhookEndpoint(
  d1: D1Database,
  keyring: Keyring,
  env: WebhookEnv,
  principal: Principal,
  input: CreateWebhookEndpointInput,
  ctx: WebhookMutationContext,
): Promise<{ readonly webhook: WebhookEndpointSummary; readonly secret: string | null }> {
  const { organizationId } = principal;
  const { kind, enabled = true } = input;
  const id = generateId(ID_PREFIXES.webhookEndpoint);
  const nowMs = Date.now();

  const { url, telegram } = await verifyDestination(
    kind,
    {
      url: input.url,
      telegram:
        input.config ??
        (input.botToken === undefined && input.chatId === undefined
          ? undefined
          : { botToken: input.botToken ?? "", chatId: input.chatId ?? "" }),
    },
    deploymentSsrfOptions(env, ctx),
  );
  const secret = kind === "generic" ? (input.secret ?? generateWebhookSecretHex()) : null;
  const encrypted = await encryptColumns(
    keyring,
    { organizationId, tableName: "webhook_endpoints", rowId: id },
    { url, secret, config: telegram && JSON.stringify(telegram) },
  );

  const row = insertColumns({
    id,
    organization_id: organizationId,
    kind,
    url: kind === "generic" ? url : encrypted.url,
    secret: encrypted.secret,
    config: encrypted.config,
    enc_key_version: keyring.activeKeyId,
    events: JSON.stringify(input.events),
    enabled: Number(enabled),
    created_at: nowMs,
    updated_at: nowMs,
  });
  const insert = d1
    .prepare(
      `INSERT INTO webhook_endpoints ${row.sql}
       WHERE (SELECT COUNT(*) FROM webhook_endpoints WHERE organization_id = ?) < ?
       RETURNING ${ENDPOINT_COLUMNS}`,
    )
    .bind(...row.params, organizationId, MAX_WEBHOOK_ENDPOINTS_PER_ORG);
  const [created] = await auditedWrite<FullWebhookEndpointRow>(
    d1,
    toActor(principal, ctx),
    insert,
    {
      eventType: "webhook.created",
      entityType: "webhook_endpoint",
      entityId: id,
      metadata: { kind, eventsCount: input.events.length, enabled },
      createdAt: nowMs,
    },
  );
  if (!created) {
    throw new ValidationError(
      `Maximum of ${MAX_WEBHOOK_ENDPOINTS_PER_ORG} webhook endpoints reached for this workspace.`,
    );
  }
  return { webhook: await formatEndpointSummary(keyring, created), secret };
}

/** Plaintext credential columns an update replaces; `undefined` ones stay as stored. */
async function resolveCredentialChanges(
  keyring: Keyring,
  existing: FullWebhookEndpointRow,
  input: UpdateWebhookEndpointInput,
  options: AssertSafeWebhookOptions,
): Promise<{ readonly url?: string; readonly secret?: string; readonly config?: string }> {
  if (existing.kind === "telegram") {
    const given = input.config ?? { botToken: input.botToken, chatId: input.chatId };
    if (given.botToken === undefined && given.chatId === undefined) {
      return {};
    }
    const { config } = await decryptEndpoint(keyring, existing, ["config"]);
    const current = parseStoredJson(config, storedTelegramSchema);
    const { url, telegram } = await verifyDestination(
      "telegram",
      {
        telegram: {
          botToken: given.botToken ?? current?.botToken ?? "",
          chatId: given.chatId ?? current?.chatId ?? "",
        },
      },
      options,
    );
    return { url, config: JSON.stringify(telegram) };
  }

  const url =
    input.url === undefined
      ? undefined
      : (await verifyDestination(existing.kind, { url: input.url }, options)).url;
  const secret = input.secret ?? (input.rotateSecret ? generateWebhookSecretHex() : undefined);
  return { url, secret: existing.kind === "generic" ? secret : undefined };
}

/**
 * Updates an outbound webhook endpoint (`url`, `events`, `enabled`, `config`, or secret rotation).
 * Re-validates SSRF/Slack/Telegram rules, re-encrypts FLE columns under `keyring.activeKeyId`, and
 * resets `failure_count = 0, disabled_at = NULL` when re-enabling. Only requested columns are
 * written, so a failing delivery that disables the endpoint meanwhile is not undone. A new
 * `generic` signing secret is returned ONCE.
 */
export async function updateWebhookEndpoint(
  d1: D1Database,
  keyring: Keyring,
  env: WebhookEnv,
  principal: Principal,
  endpointId: string,
  input: UpdateWebhookEndpointInput,
  ctx: WebhookMutationContext,
): Promise<{ readonly webhook: WebhookEndpointSummary; readonly secret?: string }> {
  const existing = await loadEndpoint(d1, principal, endpointId);
  const { organizationId } = principal;
  const nowMs = Date.now();

  const changes = await resolveCredentialChanges(
    keyring,
    existing,
    input,
    deploymentSsrfOptions(env, ctx),
  );
  const encrypted = await encryptColumns(
    keyring,
    { organizationId, tableName: "webhook_endpoints", rowId: endpointId },
    changes,
  );
  const plainUrl = existing.kind === "generic";
  const reencrypted = changes.secret !== undefined || (changes.url !== undefined && !plainUrl);

  const set = assignColumns({
    url: plainUrl ? changes.url : (encrypted.url ?? undefined),
    secret: encrypted.secret ?? undefined,
    config: encrypted.config ?? undefined,
    enc_key_version: reencrypted ? keyring.activeKeyId : undefined,
    events: input.events && JSON.stringify(input.events),
    enabled: input.enabled === undefined ? undefined : Number(input.enabled),
    ...(input.enabled && { failure_count: 0, disabled_at: null, last_error: null }),
    updated_at: nowMs,
  });
  const update = d1
    .prepare(
      `UPDATE webhook_endpoints SET ${set.sql}
       WHERE id = ? AND organization_id = ?
       RETURNING ${ENDPOINT_COLUMNS}`,
    )
    .bind(...set.params, endpointId, organizationId);
  const [updated] = await auditedWrite<FullWebhookEndpointRow>(
    d1,
    toActor(principal, ctx),
    update,
    {
      eventType: "webhook.updated",
      entityType: "webhook_endpoint",
      entityId: endpointId,
      metadata: {
        kind: existing.kind,
        enabled: input.enabled ?? existing.enabled === 1,
        reencrypted,
      },
      createdAt: nowMs,
    },
  );
  if (!updated) {
    throw new NotFoundError("Webhook endpoint not found.");
  }
  return { webhook: await formatEndpointSummary(keyring, updated), secret: changes.secret };
}

/**
 * Deletes an outbound webhook endpoint (cascading its delivery rows via FK).
 */
export async function deleteWebhookEndpoint(
  d1: D1Database,
  principal: Principal,
  endpointId: string,
  ctx: Pick<WebhookMutationContext, "session" | "requestId">,
): Promise<{ readonly deleted: true; readonly id: string }> {
  const [deleted] = await auditedWrite(
    d1,
    toActor(principal, ctx),
    d1
      .prepare("DELETE FROM webhook_endpoints WHERE id = ? AND organization_id = ? RETURNING id")
      .bind(endpointId, principal.organizationId),
    {
      eventType: "webhook.deleted",
      entityType: "webhook_endpoint",
      entityId: endpointId,
      metadata: {},
      createdAt: Date.now(),
    },
  );
  if (!deleted) {
    throw new NotFoundError("Webhook endpoint not found.");
  }
  return { deleted: true, id: endpointId };
}

async function buildTestRequest(
  keyring: Keyring,
  endpoint: FullWebhookEndpointRow,
  deliveryId: string,
  payloadJson: string,
  nowMs: number,
  options: AssertSafeWebhookOptions,
): Promise<{ readonly url: string; readonly init: RequestInit }> {
  const { kind, ...stored } = await decryptEndpoint(keyring, endpoint, ["url", "secret", "config"]);
  const { url, telegram } = await verifyDestination(
    kind,
    { url: stored.url, telegram: parseStoredJson(stored.config, storedTelegramSchema) },
    options,
  );

  const headers: Record<string, string> = { "Content-Type": "application/json" };
  const text = "[Rezolv] webhook.test";
  if (telegram) {
    const body = { chat_id: telegram.chatId, text, disable_web_page_preview: true };
    return { url, init: { headers, body: JSON.stringify(body) } };
  }
  headers["X-Rezolv-Event"] = "webhook.test";
  headers["X-Rezolv-Delivery"] = deliveryId;
  if (kind === "slack") {
    return { url, init: { headers, body: JSON.stringify({ text }) } };
  }
  if (stored.secret) {
    headers["X-Rezolv-Signature"] = await signWebhookPayload(
      stored.secret,
      Math.floor(nowMs / 1_000),
      payloadJson,
    );
  }
  return { url, init: { headers, body: payloadJson } };
}

function deliveryErrorCode(err: unknown): string {
  if (err instanceof SsrfBlockedError) {
    return `ssrf_blocked:${err.reason}`;
  }
  if (err instanceof ValidationError) {
    return "invalid_endpoint_config";
  }
  if (err instanceof CryptoIntegrityError) {
    return "crypto_integrity_error";
  }
  return err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError")
    ? "timeout"
    : "delivery_error";
}

/**
 * Runs an immediate single-shot `webhook.test` delivery and records its outcome with the
 * FLE-encrypted payload. Failed test deliveries are `abandoned` right away (never retried by cron)
 * and NEVER increment `webhook_endpoints.failure_count` or auto-disable the endpoint.
 */
export async function testWebhookEndpoint(
  d1: D1Database,
  keyring: Keyring,
  env: WebhookEnv,
  principal: Principal,
  endpointId: string,
  ctx: WebhookMutationContext,
): Promise<AttemptWebhookDeliveryResult> {
  const endpoint = await loadEndpoint(d1, principal, endpointId);
  const { organizationId } = principal;
  const nowMs = Date.now();
  const deliveryId = generateId(ID_PREFIXES.webhookDelivery);
  const payloadJson = JSON.stringify({
    id: deliveryId,
    event: "webhook.test",
    organizationId,
    createdAt: nowMs,
    data: {
      test: true,
      endpointId,
      message: "Rezolv outbound webhook verification event.",
    },
  });

  let responseCode: number | null = null;
  let errorCode: string | null = null;
  try {
    const { url, init } = await buildTestRequest(
      keyring,
      endpoint,
      deliveryId,
      payloadJson,
      nowMs,
      deploymentSsrfOptions(env, ctx),
    );
    const response = await (ctx.fetchFn ?? fetch)(url, {
      ...init,
      method: "POST",
      redirect: "manual",
      signal: AbortSignal.timeout(WEBHOOK_HTTP_TIMEOUT_MS),
    });
    responseCode = response.status;
    await response.body?.cancel().catch(() => undefined);
    if (!response.ok) {
      const redirected = responseCode >= 300 && responseCode < 400;
      errorCode = `${redirected ? "redirect_blocked" : "http"}_${responseCode}`;
    }
  } catch (err: unknown) {
    errorCode = deliveryErrorCode(err);
  }

  const status: WebhookDeliveryStatus = errorCode === null ? "delivered" : "abandoned";
  const { payload } = await encryptColumns(
    keyring,
    { organizationId, tableName: "webhook_deliveries", rowId: deliveryId },
    { payload: payloadJson },
  );
  const row = insertColumns({
    id: deliveryId,
    organization_id: organizationId,
    endpoint_id: endpointId,
    event: "webhook.test",
    payload,
    enc_key_version: keyring.activeKeyId,
    status,
    attempts: 1,
    response_code: responseCode,
    last_error: errorCode,
    created_at: nowMs,
    updated_at: nowMs,
  });
  // Selecting from the endpoint inserts nothing if it was deleted during the request.
  await d1
    .prepare(
      `INSERT INTO webhook_deliveries ${row.sql}
       FROM webhook_endpoints WHERE id = ? AND organization_id = ?`,
    )
    .bind(...row.params, endpointId, organizationId)
    .run();

  return { deliveryId, status, responseCode, errorCode };
}

/**
 * Returns keyset-paginated delivery attempt summaries for an endpoint (zero unredacted secrets).
 */
export async function listWebhookDeliveries(
  d1: D1Database,
  principal: Principal,
  endpointId: string,
  options: { readonly limit?: string | number; readonly cursor?: string } = {},
): Promise<PaginatedResponse<WebhookDeliverySummary>> {
  const limit = clampPaginationLimit(options.limit, 20, 50);
  const cursor = decodeKeysetCursor(options.cursor);
  const scope = [endpointId, principal.organizationId];

  const [endpoints, deliveries] = await d1.batch([
    d1
      .prepare("SELECT id FROM webhook_endpoints WHERE id = ? AND organization_id = ?")
      .bind(...scope),
    d1
      .prepare(
        `SELECT id, endpoint_id, event, status, attempts, response_code,
                last_error, next_attempt_at, created_at, updated_at
         FROM webhook_deliveries
         WHERE endpoint_id = ? AND organization_id = ?
           ${cursor ? "AND (created_at < ? OR (created_at = ? AND id < ?))" : ""}
         ORDER BY created_at DESC, id DESC
         LIMIT ?`,
      )
      .bind(...scope, ...(cursor ? [cursor.sortKey, cursor.sortKey, cursor.id] : []), limit + 1),
  ]);
  if (!endpoints?.results.length) {
    throw new NotFoundError("Webhook endpoint not found.");
  }

  return toKeysetPage(
    deliveries!.results as DbRow<WebhookDeliverySummary>[],
    limit,
    (row) => ({ sortKey: row.created_at, id: row.id }),
    (row) => ({
      ...camelRow(row),
      lastError: row.last_error && redactSensitiveText(row.last_error),
    }),
  );
}
