// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import {
  CryptoIntegrityError,
  decryptField,
  decryptNullableField,
  encodeHex,
  encryptField,
  isEncryptedEnvelope,
  signWebhookPayload,
  type Keyring,
} from "../crypto";
import type { SessionRecord } from "../middleware";
import {
  clampPaginationLimit,
  decodeKeysetCursor,
  encodeKeysetCursor,
  resolveActorLabel,
  resolveActorType,
} from "../repos";
import {
  assertSafeWebhookDestination,
  assertValidSlackWebhookUrl,
  assertValidTelegramConfig,
  redactSensitiveText,
  SsrfBlockedError,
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
  buildActivityLogStatement,
  recordActivity,
  WEBHOOK_DELIVERY_LEASE_MS,
  WEBHOOK_HTTP_TIMEOUT_MS,
  type AttemptWebhookDeliveryResult,
  type WebhookEndpointRow,
  type WebhookEnv,
} from "./primitives";

export const MAX_WEBHOOK_ENDPOINTS_PER_ORG = 10;
export const WEBHOOK_SECRET_BYTES = 32;

export const WEBHOOK_EVENTS = [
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

export type WebhookEventName = (typeof WEBHOOK_EVENTS)[number];

const VALID_WEBHOOK_EVENT_SET = new Set<string>(WEBHOOK_EVENTS);
const VALID_WEBHOOK_KIND_SET = new Set<string>(WEBHOOK_KINDS);

export interface TelegramEndpointConfigInput {
  readonly botToken: string;
  readonly chatId: string | number;
}

export interface WebhookConfigPreview {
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

export interface WebhookMutationContext {
  readonly selfHosts: ReadonlySet<string> | readonly string[];
  readonly session?: SessionRecord;
  readonly requestId?: string | null;
  readonly fetchFn?: typeof fetch;
  readonly dohFetchFn?: typeof fetch;
  readonly allowTestDomains?: boolean;
  readonly nowMs?: number;
}

export interface CreateWebhookEndpointInput {
  readonly kind: WebhookKind;
  readonly url?: string;
  readonly secret?: string;
  readonly config?: TelegramEndpointConfigInput;
  readonly botToken?: string;
  readonly chatId?: string | number;
  readonly events: readonly string[];
  readonly enabled?: boolean;
}

export interface CreateWebhookEndpointResult {
  readonly webhook: WebhookEndpointSummary;
  /** Returned ONCE on creation for `generic` endpoints; `null` for `slack`/`telegram`. */
  readonly secret: string | null;
}

export interface UpdateWebhookEndpointInput {
  readonly url?: string;
  readonly secret?: string;
  readonly rotateSecret?: boolean;
  readonly config?: TelegramEndpointConfigInput;
  readonly botToken?: string;
  readonly chatId?: string | number;
  readonly events?: readonly string[];
  readonly enabled?: boolean;
}

export interface UpdateWebhookEndpointResult {
  readonly webhook: WebhookEndpointSummary;
  /** Returned ONCE only when rotating/updating a `generic` signing secret. */
  readonly secret?: string;
}

export interface ListWebhookDeliveriesOptions {
  readonly limit?: string | number;
  readonly cursor?: string;
}

interface FullWebhookEndpointRow extends WebhookEndpointRow {
  readonly last_success_at: number | null;
  readonly last_error: string | null;
  readonly created_at: number;
  readonly updated_at: number;
}

interface WebhookDeliveryListRow {
  readonly id: string;
  readonly endpoint_id: string;
  readonly event: string;
  readonly status: string;
  readonly attempts: number;
  readonly response_code: number | null;
  readonly last_error: string | null;
  readonly next_attempt_at: number;
  readonly created_at: number;
  readonly updated_at: number;
}

const ENDPOINT_SELECT_COLS = `
  id, organization_id, kind, url, secret, config, enc_key_version,
  events, enabled, failure_count, disabled_at, last_success_at,
  last_error, created_at, updated_at
`;

function normalizeSelfHostsList(selfHosts: ReadonlySet<string> | readonly string[]): string[] {
  return selfHosts instanceof Set ? Array.from(selfHosts) : [...selfHosts];
}

function normalizeWebhookEvents(events: readonly string[]): string[] {
  const unique: string[] = [];
  const seen = new Set<string>();
  for (const raw of events) {
    const trimmed = raw.trim();
    if (!VALID_WEBHOOK_EVENT_SET.has(trimmed)) {
      throw new ValidationError(`Unsupported webhook event: ${trimmed}`);
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      unique.push(trimmed);
    }
  }
  if (unique.length === 0) {
    throw new ValidationError("At least one webhook event must be selected.");
  }
  return unique;
}

function parseStoredEvents(raw: string): string[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter((item): item is string => typeof item === "string");
  } catch {
    return [];
  }
}

function generateWebhookSecretHex(): string {
  const bytes = new Uint8Array(WEBHOOK_SECRET_BYTES);
  crypto.getRandomValues(bytes);
  return encodeHex(bytes);
}

function maskSlackWebhookUrl(normalizedSlackUrl: string): {
  readonly maskedUrl: string;
  readonly host: string;
} {
  try {
    const parsed = new URL(normalizedSlackUrl);
    const segments = parsed.pathname.split("/").filter((seg) => seg.length > 0);
    // Expected: ["services", "T...", "B...", "<secret>"]
    const workspaceHint = segments[1] ? `${segments[1].slice(0, 3)}***` : "T***";
    const appHint = segments[2] ? `${segments[2].slice(0, 3)}***` : "B***";
    return {
      host: parsed.hostname,
      maskedUrl: `https://${parsed.hostname}/services/${workspaceHint}/${appHint}/••••••••`,
    };
  } catch {
    return {
      host: "hooks.slack.com",
      maskedUrl: "https://hooks.slack.com/services/••••••••",
    };
  }
}

function maskTelegramBotToken(botToken: string): string {
  const colonIdx = botToken.indexOf(":");
  if (colonIdx <= 0) {
    return "••••••••";
  }
  const botId = botToken.slice(0, colonIdx);
  const visiblePrefix = botId.slice(0, Math.min(4, botId.length));
  return `${visiblePrefix}***:••••••••`;
}

function buildMaskedTelegramUrl(): string {
  return "https://api.telegram.org/bot••••••••/sendMessage";
}

function buildSsrfOptions(env: WebhookEnv, ctx: WebhookMutationContext) {
  const dohFetchFn: typeof fetch =
    ctx.dohFetchFn ?? ctx.fetchFn ?? ((url, init) => fetch(url, init));
  return {
    selfHosts: normalizeSelfHostsList(ctx.selfHosts),
    appUrl: env.APP_URL,
    additionalSelfHosts: env.ADDITIONAL_SELF_HOSTS,
    appEnv: env.APP_ENV,
    allowLocalWebhooks: env.ALLOW_LOCAL_WEBHOOKS === "true",
    allowTestDomains: ctx.allowTestDomains === true,
    fetchFn: dohFetchFn,
  };
}

function resolveTelegramInput(input: {
  readonly config?: TelegramEndpointConfigInput;
  readonly botToken?: string;
  readonly chatId?: string | number;
}): TelegramEndpointConfigInput {
  if (input.config) {
    return input.config;
  }
  if (input.botToken !== undefined || input.chatId !== undefined) {
    return {
      botToken: input.botToken ?? "",
      chatId: input.chatId ?? "",
    };
  }
  throw new ValidationError("Telegram webhooks require config with botToken and chatId.");
}

async function formatEndpointSummary(
  keyring: Keyring,
  row: FullWebhookEndpointRow,
): Promise<WebhookEndpointSummary> {
  const kind: WebhookKind = VALID_WEBHOOK_KIND_SET.has(row.kind)
    ? (row.kind as WebhookKind)
    : "generic";

  let maskedUrl: string;
  let hasSecret: boolean;
  let configPreview: WebhookConfigPreview | null = null;

  if (kind === "slack") {
    const decryptedUrl = isEncryptedEnvelope(row.url)
      ? await decryptField(
          keyring,
          {
            organizationId: row.organization_id,
            tableName: "webhook_endpoints",
            rowId: row.id,
            columnName: "url",
          },
          row.url,
        )
      : row.url;
    const masked = maskSlackWebhookUrl(decryptedUrl);
    maskedUrl = masked.maskedUrl;
    hasSecret = true;
    configPreview = {
      provider: "slack",
      host: masked.host,
    };
  } else if (kind === "telegram") {
    const configJson = await decryptNullableField(
      keyring,
      {
        organizationId: row.organization_id,
        tableName: "webhook_endpoints",
        rowId: row.id,
        columnName: "config",
      },
      row.config,
    );
    let chatIdPreview: string | undefined;
    let botTokenPreview: string | undefined;
    if (configJson) {
      try {
        const parsed = JSON.parse(configJson) as { botToken?: unknown; chatId?: unknown };
        if (typeof parsed.chatId === "string" || typeof parsed.chatId === "number") {
          chatIdPreview = String(parsed.chatId);
        }
        if (typeof parsed.botToken === "string") {
          botTokenPreview = maskTelegramBotToken(parsed.botToken);
        }
      } catch {
        // Leave preview minimal on corrupt metadata.
      }
    }
    maskedUrl = buildMaskedTelegramUrl();
    hasSecret = true;
    configPreview = {
      provider: "telegram",
      ...(chatIdPreview !== undefined ? { chatId: chatIdPreview } : {}),
      ...(botTokenPreview !== undefined ? { botTokenPreview } : {}),
    };
  } else {
    const plainUrl = isEncryptedEnvelope(row.url)
      ? await decryptField(
          keyring,
          {
            organizationId: row.organization_id,
            tableName: "webhook_endpoints",
            rowId: row.id,
            columnName: "url",
          },
          row.url,
        )
      : row.url;
    maskedUrl = plainUrl;
    hasSecret = row.secret !== null && row.secret.length > 0;
  }

  return {
    id: row.id,
    organizationId: row.organization_id,
    kind,
    url: maskedUrl,
    maskedUrl,
    hasSecret,
    configPreview,
    events: parseStoredEvents(row.events),
    enabled: row.enabled === 1 && row.disabled_at === null,
    failureCount: row.failure_count,
    disabledAt: row.disabled_at,
    lastSuccessAt: row.last_success_at,
    lastError: row.last_error ? redactSensitiveText(row.last_error) : null,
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
      `SELECT ${ENDPOINT_SELECT_COLS}
       FROM webhook_endpoints
       WHERE organization_id = ?
       ORDER BY created_at DESC, id DESC
       LIMIT 50`,
    )
    .bind(principal.organizationId)
    .all<FullWebhookEndpointRow>();

  return Promise.all(res.results.map((row) => formatEndpointSummary(keyring, row)));
}

/**
 * Creates a new outbound webhook endpoint (`generic` | `slack` | `telegram`),
 * runs SSRF / provider validators, FLE-encrypts secrets/config/credentialed URLs,
 * and returns the plaintext signing secret ONCE for `generic` endpoints.
 */
export async function createWebhookEndpoint(
  d1: D1Database,
  keyring: Keyring,
  env: WebhookEnv,
  principal: Principal,
  input: CreateWebhookEndpointInput,
  ctx: WebhookMutationContext,
): Promise<CreateWebhookEndpointResult> {
  const nowMs = ctx.nowMs ?? Date.now();
  const events = normalizeWebhookEvents(input.events);

  const countRow = await d1
    .prepare("SELECT COUNT(*) AS cnt FROM webhook_endpoints WHERE organization_id = ?")
    .bind(principal.organizationId)
    .first<{ cnt: number }>();

  if ((countRow?.cnt ?? 0) >= MAX_WEBHOOK_ENDPOINTS_PER_ORG) {
    throw new ValidationError(
      `Maximum of ${MAX_WEBHOOK_ENDPOINTS_PER_ORG} webhook endpoints reached for this workspace.`,
    );
  }

  const endpointId = generateId(ID_PREFIXES.webhookEndpoint);
  const ssrfOpts = buildSsrfOptions(env, ctx);
  const enabledFlag = input.enabled === false ? 0 : 1;

  let storedUrl: string;
  let storedSecret: string | null = null;
  let storedConfig: string | null = null;
  let revealedSecret: string | null = null;

  if (input.kind === "generic") {
    if (!input.url || input.url.trim().length === 0) {
      throw new ValidationError("A valid HTTPS webhook URL is required.");
    }
    const verified = await assertSafeWebhookDestination(input.url.trim(), ssrfOpts);
    storedUrl = verified.normalizedUrl;

    const rawSecret = input.secret !== undefined ? input.secret.trim() : generateWebhookSecretHex();
    if (rawSecret.length < 16 || rawSecret.length > 256) {
      throw new ValidationError("Webhook signing secret must be between 16 and 256 characters.");
    }
    revealedSecret = rawSecret;
    storedSecret = await encryptField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "webhook_endpoints",
        rowId: endpointId,
        columnName: "secret",
      },
      rawSecret,
    );
  } else if (input.kind === "slack") {
    if (!input.url || input.url.trim().length === 0) {
      throw new ValidationError("A valid Slack webhook URL is required.");
    }
    const slackUrl = assertValidSlackWebhookUrl(input.url.trim());
    const verified = await assertSafeWebhookDestination(slackUrl, ssrfOpts);
    storedUrl = await encryptField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "webhook_endpoints",
        rowId: endpointId,
        columnName: "url",
      },
      verified.normalizedUrl,
    );
  } else if (input.kind === "telegram") {
    const tgInput = resolveTelegramInput(input);
    const validTg = assertValidTelegramConfig(tgInput);
    const verified = await assertSafeWebhookDestination(validTg.apiUrl, ssrfOpts);

    const [encUrl, encConfig] = await Promise.all([
      encryptField(
        keyring,
        {
          organizationId: principal.organizationId,
          tableName: "webhook_endpoints",
          rowId: endpointId,
          columnName: "url",
        },
        verified.normalizedUrl,
      ),
      encryptField(
        keyring,
        {
          organizationId: principal.organizationId,
          tableName: "webhook_endpoints",
          rowId: endpointId,
          columnName: "config",
        },
        JSON.stringify({ botToken: validTg.botToken, chatId: validTg.chatId }),
      ),
    ]);
    storedUrl = encUrl;
    storedConfig = encConfig;
  } else {
    throw new ValidationError("Unsupported webhook kind.");
  }

  const eventsJson = JSON.stringify(events);
  const { statement: auditStmt } = buildActivityLogStatement(d1, {
    organizationId: principal.organizationId,
    actorUserId: principal.userId,
    actorType: resolveActorType(principal),
    actorLabel: resolveActorLabel(principal, ctx.session),
    eventType: "webhook.created",
    entityType: "webhook_endpoint",
    entityId: endpointId,
    metadata: {
      kind: input.kind,
      eventsCount: events.length,
      enabled: enabledFlag === 1,
    },
    requestId: ctx.requestId,
    createdAt: nowMs,
  });

  await d1.batch([
    d1
      .prepare(
        `INSERT INTO webhook_endpoints (
           id, organization_id, kind, url, secret, config, enc_key_version,
           events, enabled, failure_count, disabled_at, last_success_at,
           last_error, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL, NULL, ?, ?)`,
      )
      .bind(
        endpointId,
        principal.organizationId,
        input.kind,
        storedUrl,
        storedSecret,
        storedConfig,
        keyring.activeKeyId,
        eventsJson,
        enabledFlag,
        nowMs,
        nowMs,
      ),
    auditStmt,
  ]);

  const createdRow: FullWebhookEndpointRow = {
    id: endpointId,
    organization_id: principal.organizationId,
    kind: input.kind,
    url: storedUrl,
    secret: storedSecret,
    config: storedConfig,
    enc_key_version: keyring.activeKeyId,
    events: eventsJson,
    enabled: enabledFlag,
    failure_count: 0,
    disabled_at: null,
    last_success_at: null,
    last_error: null,
    created_at: nowMs,
    updated_at: nowMs,
  };

  return {
    webhook: await formatEndpointSummary(keyring, createdRow),
    secret: revealedSecret,
  };
}

/**
 * Updates an outbound webhook endpoint (`url`, `events`, `enabled`, `config`, or secret rotation).
 * Re-validates SSRF/Slack/Telegram rules, re-encrypts FLE columns consistently under
 * `keyring.activeKeyId`, and resets `failure_count = 0, disabled_at = NULL` when re-enabling.
 */
export async function updateWebhookEndpoint(
  d1: D1Database,
  keyring: Keyring,
  env: WebhookEnv,
  principal: Principal,
  endpointId: string,
  input: UpdateWebhookEndpointInput,
  ctx: WebhookMutationContext,
): Promise<UpdateWebhookEndpointResult> {
  const existing = await d1
    .prepare(
      `SELECT ${ENDPOINT_SELECT_COLS}
       FROM webhook_endpoints
       WHERE id = ? AND organization_id = ?
       LIMIT 1`,
    )
    .bind(endpointId, principal.organizationId)
    .first<FullWebhookEndpointRow>();

  if (!existing) {
    throw new NotFoundError("Webhook endpoint not found.");
  }

  const nowMs = ctx.nowMs ?? Date.now();
  const kind = existing.kind as WebhookKind;
  const ssrfOpts = buildSsrfOptions(env, ctx);

  let nextUrl = existing.url;
  let nextSecret = existing.secret;
  let nextConfig = existing.config;
  let nextEncKeyVersion = existing.enc_key_version;
  let revealedSecret: string | undefined;

  const nextEventsJson =
    input.events !== undefined
      ? JSON.stringify(normalizeWebhookEvents(input.events))
      : existing.events;

  let nextEnabled = existing.enabled;
  let nextFailureCount = existing.failure_count;
  let nextDisabledAt = existing.disabled_at;
  let nextLastError = existing.last_error;

  if (input.enabled === true) {
    nextEnabled = 1;
    nextFailureCount = 0;
    nextDisabledAt = null;
    nextLastError = null;
  } else if (input.enabled === false) {
    nextEnabled = 0;
  }

  let reencryptTouched = false;

  if (kind === "generic") {
    if (input.url !== undefined) {
      const verified = await assertSafeWebhookDestination(input.url.trim(), ssrfOpts);
      nextUrl = verified.normalizedUrl;
    }
    if (input.rotateSecret === true || input.secret !== undefined) {
      const rawSecret =
        input.secret !== undefined ? input.secret.trim() : generateWebhookSecretHex();
      if (rawSecret.length < 16 || rawSecret.length > 256) {
        throw new ValidationError("Webhook signing secret must be between 16 and 256 characters.");
      }
      revealedSecret = rawSecret;
      nextSecret = await encryptField(
        keyring,
        {
          organizationId: principal.organizationId,
          tableName: "webhook_endpoints",
          rowId: endpointId,
          columnName: "secret",
        },
        rawSecret,
      );
      reencryptTouched = true;
    }
  } else if (kind === "slack") {
    if (input.url !== undefined) {
      const slackUrl = assertValidSlackWebhookUrl(input.url.trim());
      const verified = await assertSafeWebhookDestination(slackUrl, ssrfOpts);
      nextUrl = await encryptField(
        keyring,
        {
          organizationId: principal.organizationId,
          tableName: "webhook_endpoints",
          rowId: endpointId,
          columnName: "url",
        },
        verified.normalizedUrl,
      );
      reencryptTouched = true;
    }
  } else if (kind === "telegram") {
    if (input.config !== undefined || input.botToken !== undefined || input.chatId !== undefined) {
      const currentConfigJson = await decryptNullableField(
        keyring,
        {
          organizationId: principal.organizationId,
          tableName: "webhook_endpoints",
          rowId: endpointId,
          columnName: "config",
        },
        existing.config,
      );
      const currentParsed = currentConfigJson
        ? (JSON.parse(currentConfigJson) as { botToken?: string; chatId?: string })
        : {};

      const mergedBotToken =
        input.config?.botToken ?? input.botToken ?? currentParsed.botToken ?? "";
      const mergedChatId = input.config?.chatId ?? input.chatId ?? currentParsed.chatId ?? "";

      const validTg = assertValidTelegramConfig({
        botToken: mergedBotToken,
        chatId: mergedChatId,
      });
      const verified = await assertSafeWebhookDestination(validTg.apiUrl, ssrfOpts);
      const [encUrl, encConfig] = await Promise.all([
        encryptField(
          keyring,
          {
            organizationId: principal.organizationId,
            tableName: "webhook_endpoints",
            rowId: endpointId,
            columnName: "url",
          },
          verified.normalizedUrl,
        ),
        encryptField(
          keyring,
          {
            organizationId: principal.organizationId,
            tableName: "webhook_endpoints",
            rowId: endpointId,
            columnName: "config",
          },
          JSON.stringify({ botToken: validTg.botToken, chatId: validTg.chatId }),
        ),
      ]);
      nextUrl = encUrl;
      nextConfig = encConfig;
      reencryptTouched = true;
    }
  }

  if (reencryptTouched) {
    nextEncKeyVersion = keyring.activeKeyId;
  }

  const { statement: auditStmt } = buildActivityLogStatement(d1, {
    organizationId: principal.organizationId,
    actorUserId: principal.userId,
    actorType: resolveActorType(principal),
    actorLabel: resolveActorLabel(principal, ctx.session),
    eventType: "webhook.updated",
    entityType: "webhook_endpoint",
    entityId: endpointId,
    metadata: {
      kind,
      enabled: nextEnabled === 1,
      reencrypted: reencryptTouched,
    },
    requestId: ctx.requestId,
    createdAt: nowMs,
  });

  await d1.batch([
    d1
      .prepare(
        `UPDATE webhook_endpoints
         SET url = ?,
             secret = ?,
             config = ?,
             enc_key_version = ?,
             events = ?,
             enabled = ?,
             failure_count = ?,
             disabled_at = ?,
             last_error = ?,
             updated_at = ?
         WHERE id = ? AND organization_id = ?`,
      )
      .bind(
        nextUrl,
        nextSecret,
        nextConfig,
        nextEncKeyVersion,
        nextEventsJson,
        nextEnabled,
        nextFailureCount,
        nextDisabledAt,
        nextLastError,
        nowMs,
        endpointId,
        principal.organizationId,
      ),
    auditStmt,
  ]);

  const updatedRow: FullWebhookEndpointRow = {
    ...existing,
    url: nextUrl,
    secret: nextSecret,
    config: nextConfig,
    enc_key_version: nextEncKeyVersion,
    events: nextEventsJson,
    enabled: nextEnabled,
    failure_count: nextFailureCount,
    disabled_at: nextDisabledAt,
    last_error: nextLastError,
    updated_at: nowMs,
  };

  return {
    webhook: await formatEndpointSummary(keyring, updatedRow),
    ...(revealedSecret !== undefined ? { secret: revealedSecret } : {}),
  };
}

/**
 * Deletes an outbound webhook endpoint (cascading its delivery rows via FK).
 */
export async function deleteWebhookEndpoint(
  d1: D1Database,
  principal: Principal,
  endpointId: string,
  ctx: Pick<WebhookMutationContext, "session" | "requestId" | "nowMs">,
): Promise<{ readonly deleted: true; readonly id: string }> {
  const nowMs = ctx.nowMs ?? Date.now();
  // Use `RETURNING id` because SQLite `meta.changes` includes cascaded `webhook_deliveries` rows.
  const deletedRow = await d1
    .prepare("DELETE FROM webhook_endpoints WHERE id = ? AND organization_id = ? RETURNING id")
    .bind(endpointId, principal.organizationId)
    .first<{ id: string }>();

  if (!deletedRow) {
    throw new NotFoundError("Webhook endpoint not found.");
  }

  await recordActivity(d1, {
    organizationId: principal.organizationId,
    actorUserId: principal.userId,
    actorType: resolveActorType(principal),
    actorLabel: resolveActorLabel(principal, ctx.session),
    eventType: "webhook.deleted",
    entityType: "webhook_endpoint",
    entityId: endpointId,
    metadata: {},
    requestId: ctx.requestId,
    createdAt: nowMs,
  });

  return { deleted: true, id: endpointId };
}

/**
 * Inserts a durable `webhook.test` delivery row (FLE-encrypted payload) and runs an immediate
 * single-shot test delivery. Failed test deliveries are marked `abandoned` immediately (never
 * retried by cron) and NEVER increment `webhook_endpoints.failure_count` or auto-disable the endpoint.
 */
export async function testWebhookEndpoint(
  d1: D1Database,
  keyring: Keyring,
  env: WebhookEnv,
  principal: Principal,
  endpointId: string,
  ctx: WebhookMutationContext,
): Promise<AttemptWebhookDeliveryResult> {
  const endpoint = await d1
    .prepare(
      `SELECT ${ENDPOINT_SELECT_COLS}
       FROM webhook_endpoints
       WHERE id = ? AND organization_id = ?
       LIMIT 1`,
    )
    .bind(endpointId, principal.organizationId)
    .first<FullWebhookEndpointRow>();

  if (!endpoint) {
    throw new NotFoundError("Webhook endpoint not found.");
  }

  const nowMs = ctx.nowMs ?? Date.now();
  const deliveryId = generateId(ID_PREFIXES.webhookDelivery);
  const leaseUntil = nowMs + WEBHOOK_DELIVERY_LEASE_MS;

  const testPayloadJson = JSON.stringify({
    id: deliveryId,
    event: "webhook.test",
    organizationId: principal.organizationId,
    createdAt: nowMs,
    data: {
      test: true,
      endpointId: endpoint.id,
      message: "Rezolv outbound webhook verification event.",
    },
  });

  const encryptedPayload = await encryptField(
    keyring,
    {
      organizationId: principal.organizationId,
      tableName: "webhook_deliveries",
      rowId: deliveryId,
      columnName: "payload",
    },
    testPayloadJson,
  );

  await d1
    .prepare(
      `INSERT INTO webhook_deliveries (
         id, organization_id, endpoint_id, event, payload, enc_key_version,
         status, attempts, lease_until, next_attempt_at, response_code, last_error,
         created_at, updated_at
       ) VALUES (?, ?, ?, 'webhook.test', ?, ?, 'processing', 0, ?, 0, NULL, NULL, ?, ?)`,
    )
    .bind(
      deliveryId,
      principal.organizationId,
      endpoint.id,
      encryptedPayload,
      keyring.activeKeyId,
      leaseUntil,
      nowMs,
      nowMs,
    )
    .run();

  const ssrfOpts = buildSsrfOptions(env, ctx);
  const fetchFn: typeof fetch = ctx.fetchFn ?? ((url, init) => fetch(url, init));
  const kind = endpoint.kind as WebhookKind;

  let responseCode: number | null = null;
  let errorCode: string | null = null;
  let delivered = false;

  try {
    let targetUrl: string;
    let headers: Record<string, string>;
    let body: string;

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
      const verified = await assertSafeWebhookDestination(slackUrl, ssrfOpts);
      targetUrl = verified.normalizedUrl;
      headers = {
        "Content-Type": "application/json",
        "X-Rezolv-Event": "webhook.test",
        "X-Rezolv-Delivery": deliveryId,
      };
      body = JSON.stringify({ text: "[Rezolv] webhook.test" });
    } else if (kind === "telegram") {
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
        throw new ValidationError("Telegram webhook configuration is missing.");
      }
      const parsedCfg = JSON.parse(configJson) as { botToken?: unknown; chatId?: unknown };
      const validTg = assertValidTelegramConfig({
        botToken: typeof parsedCfg.botToken === "string" ? parsedCfg.botToken : "",
        chatId:
          typeof parsedCfg.chatId === "string" || typeof parsedCfg.chatId === "number"
            ? parsedCfg.chatId
            : "",
      });
      const verified = await assertSafeWebhookDestination(validTg.apiUrl, ssrfOpts);
      targetUrl = verified.normalizedUrl;
      headers = { "Content-Type": "application/json" };
      body = JSON.stringify({
        chat_id: validTg.chatId,
        text: "[Rezolv] webhook.test",
        disable_web_page_preview: true,
      });
    } else {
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
      const verified = await assertSafeWebhookDestination(rawUrl, ssrfOpts);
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
      targetUrl = verified.normalizedUrl;
      headers = {
        "Content-Type": "application/json",
        "X-Rezolv-Event": "webhook.test",
        "X-Rezolv-Delivery": deliveryId,
      };
      if (decryptedSecret && decryptedSecret.length > 0) {
        headers["X-Rezolv-Signature"] = await signWebhookPayload(
          decryptedSecret,
          Math.floor(nowMs / 1_000),
          testPayloadJson,
        );
      }
      body = testPayloadJson;
    }

    const response = await fetchFn(targetUrl, {
      method: "POST",
      headers,
      body,
      redirect: "manual",
      signal: AbortSignal.timeout(WEBHOOK_HTTP_TIMEOUT_MS),
    });

    responseCode = response.status;
    await response.body?.cancel().catch(() => undefined);

    if (response.status >= 200 && response.status < 300) {
      delivered = true;
    } else if (response.status >= 300 && response.status < 400) {
      errorCode = `redirect_blocked_${response.status}`;
    } else {
      errorCode = `http_${response.status}`;
    }
  } catch (err: unknown) {
    if (err instanceof SsrfBlockedError) {
      errorCode = `ssrf_blocked:${err.reason}`;
    } else if (err instanceof ValidationError) {
      errorCode = "invalid_endpoint_config";
    } else if (err instanceof CryptoIntegrityError) {
      errorCode = "crypto_integrity_error";
    } else if (err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError")) {
      errorCode = "timeout";
    } else {
      errorCode = "delivery_error";
    }
  }

  // Test deliveries are strictly single-shot (`delivered` or `abandoned`, `next_attempt_at = 0`)
  // and NEVER increment `webhook_endpoints.failure_count` or disable the endpoint!
  const finalStatus: WebhookDeliveryStatus = delivered ? "delivered" : "abandoned";
  await d1
    .prepare(
      `UPDATE webhook_deliveries
       SET status = ?,
           attempts = 1,
           lease_until = 0,
           next_attempt_at = 0,
           response_code = ?,
           last_error = ?,
           updated_at = ?
       WHERE id = ? AND organization_id = ?`,
    )
    .bind(finalStatus, responseCode, errorCode, nowMs, deliveryId, principal.organizationId)
    .run();

  return {
    deliveryId,
    status: finalStatus,
    responseCode,
    errorCode,
  };
}

/**
 * Returns keyset-paginated delivery attempt summaries for an endpoint (zero unredacted secrets).
 */
export async function listWebhookDeliveries(
  d1: D1Database,
  principal: Principal,
  endpointId: string,
  options: ListWebhookDeliveriesOptions = {},
): Promise<PaginatedResponse<WebhookDeliverySummary>> {
  const exists = await d1
    .prepare(
      `SELECT id
       FROM webhook_endpoints
       WHERE id = ? AND organization_id = ?
       LIMIT 1`,
    )
    .bind(endpointId, principal.organizationId)
    .first<{ id: string }>();

  if (!exists) {
    throw new NotFoundError("Webhook endpoint not found.");
  }

  const limit = clampPaginationLimit(options.limit, 20, 50);
  const cursor = decodeKeysetCursor(options.cursor);

  const whereParts = ["organization_id = ?", "endpoint_id = ?"];
  const params: (string | number)[] = [principal.organizationId, endpointId];

  if (cursor) {
    whereParts.push("(created_at < ? OR (created_at = ? AND id < ?))");
    params.push(cursor.sortKey, cursor.sortKey, cursor.id);
  }

  const res = await d1
    .prepare(
      `SELECT id, endpoint_id, event, status, attempts, response_code,
              last_error, next_attempt_at, created_at, updated_at
       FROM webhook_deliveries
       WHERE ${whereParts.join(" AND ")}
       ORDER BY created_at DESC, id DESC
       LIMIT ?`,
    )
    .bind(...params, limit + 1)
    .all<WebhookDeliveryListRow>();

  const hasMore = res.results.length > limit;
  const slice = hasMore ? res.results.slice(0, limit) : res.results;
  const last = slice[slice.length - 1];

  return {
    items: slice.map((row) => ({
      id: row.id,
      endpointId: row.endpoint_id,
      event: row.event,
      status: row.status as WebhookDeliveryStatus,
      attempts: row.attempts,
      responseCode: row.response_code,
      lastError: row.last_error ? redactSensitiveText(row.last_error) : null,
      nextAttemptAt: row.next_attempt_at,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    })),
    nextCursor:
      hasMore && last ? encodeKeysetCursor({ sortKey: last.created_at, id: last.id }) : null,
    hasMore,
  };
}
