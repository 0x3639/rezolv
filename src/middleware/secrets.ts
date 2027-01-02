// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { Context, MiddlewareHandler } from "hono";
import { createKeyring } from "../crypto";
import type { Env } from "../env";
import { buildSelfHosts, sanitizeLogPayload } from "../security";
import type { AppEnv, RequestWaitUntil } from "./types";

const DEPLOYMENT_HOSTS_CACHE_TTL_MS = 30_000;

/** Subselect exposing the raw `system_state.deployment_hosts` JSON to an auth lookup. */
export const DEPLOYMENT_HOSTS_COLUMN =
  "(SELECT deployment_hosts FROM system_state WHERE id = 1) AS deployment_hosts";

type SelfHostEnv = Pick<Env, "APP_URL" | "ADDITIONAL_SELF_HOSTS">;

let cachedDeploymentHosts: { readonly raw: string; readonly fetchedAtMs: number } | null = null;

/**
 * Clears the per-isolate `system_state.deployment_hosts` cache.
 * Call after bootstrap or host-configuration updates (and in tests).
 */
export function invalidateDeploymentHostsCache(): void {
  cachedDeploymentHosts = null;
}

/**
 * Computes canonical deployment `selfHosts` combining `APP_URL`, `ADDITIONAL_SELF_HOSTS`,
 * and the raw `system_state.deployment_hosts` column.
 */
export function selfHostsFrom(env: SelfHostEnv, deploymentHosts: string | null): Set<string> {
  return buildSelfHosts({
    appUrl: env.APP_URL,
    additionalSelfHosts: env.ADDITIONAL_SELF_HOSTS,
    deploymentHosts: deploymentHosts ?? undefined,
  });
}

/**
 * Loads `selfHosts` outside an authenticated request (Cron, Queue, public CSAT) with a 30s
 * per-isolate TTL cache once bootstrapped.
 */
export async function loadSelfHosts(
  d1: D1Database,
  env: SelfHostEnv,
  options?: { readonly nowMs?: number },
): Promise<ReadonlySet<string>> {
  const nowMs = options?.nowMs ?? Date.now();
  if (
    cachedDeploymentHosts !== null &&
    nowMs - cachedDeploymentHosts.fetchedAtMs < DEPLOYMENT_HOSTS_CACHE_TTL_MS
  ) {
    return selfHostsFrom(env, cachedDeploymentHosts.raw);
  }

  // The table may not exist yet prior to migration application.
  const row = await d1
    .prepare("SELECT deployment_hosts FROM system_state WHERE id = 1 LIMIT 1")
    .first<{ deployment_hosts: string }>()
    .catch(() => null);
  if (row) {
    cachedDeploymentHosts = { raw: row.deployment_hosts, fetchedAtMs: nowMs };
  }
  return selfHostsFrom(env, row?.deployment_hosts ?? null);
}

/** Publishes `selfHosts` for public routes that fetch outbound without an authenticated caller. */
export const selfHostsMiddleware: MiddlewareHandler<AppEnv> = async (c, next) => {
  c.set("selfHosts", await loadSelfHosts(c.env.DB, c.env));
  await next();
};

/**
 * Extracts the normalized client IP address.
 * In production, trusts ONLY Cloudflare's authoritative `CF-Connecting-IP` header.
 * In `development` / `test`, falls back to `X-Forwarded-For` / `X-Real-IP` / `127.0.0.1`.
 */
export function extractClientIp(
  headers: { get(name: string): string | null } | { header(name: string): string | undefined },
  appEnv?: string,
): string {
  const readHeader = (name: string): string | undefined =>
    (("get" in headers ? headers.get(name) : headers.header(name)) ?? "").trim() || undefined;

  const cfIp = readHeader("cf-connecting-ip");
  if (cfIp) {
    return cfIp.slice(0, 128);
  }
  if (appEnv !== "development" && appEnv !== "test") {
    return "unknown";
  }
  const forwardedFor = readHeader("x-forwarded-for")?.split(",")[0]?.trim();
  return (forwardedFor || readHeader("x-real-ip") || "127.0.0.1").slice(0, 128);
}

function tryGetExecutionCtx(
  c: Context<AppEnv>,
): { waitUntil(promise: Promise<unknown>): void } | null {
  try {
    return c.executionCtx;
  } catch {
    return null;
  }
}

function wrapBackgroundPromise(promise: Promise<unknown>, requestId: string): Promise<void> {
  return promise.then(
    () => undefined,
    (err: unknown) => {
      console.error(
        sanitizeLogPayload({
          event: "wait_until_task_failed",
          requestId,
          error: err,
        }),
      );
    },
  );
}

/**
 * Top-level `*` middleware:
 * 1. Fails closed (`503 service_misconfigured`) via `createKeyring(c.env)` if `AUTH_SECRET`
 *    or `ENCRYPTION_KEYS` is missing, weak, malformed, or reuses key material.
 * 2. Initializes the cached HKDF `Keyring` and populates `clientIp` and `waitUntil`. `selfHosts`
 *    comes from the auth lookup (or `selfHostsMiddleware`), so no request pays an extra D1 trip.
 * 3. When `executionCtx` is unavailable (e.g., direct `app.request()` unit tests), tracks `waitUntil`
 *    promises per request and drains them via `Promise.allSettled` before returning — zero fire-and-forget.
 */
export const secretsMiddleware: MiddlewareHandler<AppEnv> = async (c, next) => {
  const keyring = createKeyring(c.env);
  const clientIp = extractClientIp(c.req, c.env.APP_ENV);
  const requestId = c.get("requestId") ?? "unknown";

  const executionCtx = tryGetExecutionCtx(c);
  const fallbackPending: Promise<void>[] = [];

  const waitUntil: RequestWaitUntil = (promise) => {
    const guarded = wrapBackgroundPromise(promise, requestId);
    if (executionCtx !== null) {
      executionCtx.waitUntil(guarded);
    } else {
      fallbackPending.push(guarded);
    }
  };

  c.set("keyring", keyring);
  c.set("clientIp", clientIp);
  c.set("waitUntil", waitUntil);

  try {
    await next();
  } finally {
    if (fallbackPending.length > 0) {
      await Promise.allSettled(fallbackPending);
    }
  }
};
