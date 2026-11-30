// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { Context, MiddlewareHandler } from "hono";
import { assertMasterSecrets, createKeyring } from "../crypto";
import type { Env } from "../env";
import { buildSelfHosts, sanitizeLogPayload } from "../security";
import type { AppEnv, RequestWaitUntil } from "./types";

const DEPLOYMENT_HOSTS_CACHE_TTL_MS = 30_000;

interface CachedDeploymentHosts {
  readonly hosts: readonly string[];
  readonly fetchedAtMs: number;
}

let cachedDeploymentHosts: CachedDeploymentHosts | null = null;

/**
 * Clears the per-isolate `system_state.deployment_hosts` cache.
 * Call after bootstrap or host-configuration updates (and in tests).
 */
export function invalidateDeploymentHostsCache(): void {
  cachedDeploymentHosts = null;
}

function parseDeploymentHostsJson(raw: string | null | undefined): string[] {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    return [];
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    return parsed.filter(
      (item): item is string => typeof item === "string" && item.trim().length > 0,
    );
  } catch {
    return [];
  }
}

/**
 * Loads `system_state.deployment_hosts` (row `id = 1`) with a 30s per-isolate TTL cache once
 * bootstrapped. Gracefully handles unmigrated or unbootstrapped databases so `/api/health`
 * and `/api/ready` remain operational before first setup.
 */
export async function loadDeploymentHosts(
  d1: D1Database | undefined,
  options?: { readonly bypassCache?: boolean; readonly nowMs?: number },
): Promise<readonly string[]> {
  if (!d1) {
    return [];
  }
  const nowMs = options?.nowMs ?? Date.now();
  if (
    !options?.bypassCache &&
    cachedDeploymentHosts !== null &&
    nowMs - cachedDeploymentHosts.fetchedAtMs < DEPLOYMENT_HOSTS_CACHE_TTL_MS
  ) {
    return cachedDeploymentHosts.hosts;
  }

  try {
    const row = await d1
      .prepare("SELECT deployment_hosts FROM system_state WHERE id = 1 LIMIT 1")
      .first<{ deployment_hosts: string | null }>();
    if (!row) {
      return [];
    }
    const hosts = parseDeploymentHostsJson(row.deployment_hosts);
    cachedDeploymentHosts = { hosts, fetchedAtMs: nowMs };
    return hosts;
  } catch {
    // Table may not exist yet prior to migration application.
    return [];
  }
}

/**
 * Computes canonical deployment `selfHosts` combining `APP_URL`, `ADDITIONAL_SELF_HOSTS`,
 * and persisted `system_state.deployment_hosts` for both HTTP and Cron/Queue SSRF guards.
 */
export async function loadSelfHosts(
  d1: D1Database | undefined,
  env: Pick<Env, "APP_URL" | "ADDITIONAL_SELF_HOSTS">,
  options?: { readonly bypassCache?: boolean; readonly nowMs?: number },
): Promise<ReadonlySet<string>> {
  const deploymentHosts = await loadDeploymentHosts(d1, options);
  return buildSelfHosts({
    appUrl: env.APP_URL,
    additionalSelfHosts: env.ADDITIONAL_SELF_HOSTS,
    deploymentHosts,
  });
}

/**
 * Extracts the normalized client IP address.
 * In production, trusts ONLY Cloudflare's authoritative `CF-Connecting-IP` header.
 * In `development` / `test`, falls back to `X-Forwarded-For` / `X-Real-IP` / `127.0.0.1`.
 */
export function extractClientIp(
  headers: { get(name: string): string | null } | { header(name: string): string | undefined },
  appEnv?: string,
): string {
  const readHeader = (name: string): string | undefined => {
    if ("get" in headers) {
      return headers.get(name) ?? undefined;
    }
    return headers.header(name);
  };

  const cfIp = readHeader("cf-connecting-ip")?.trim();
  if (cfIp && cfIp.length > 0) {
    return cfIp.slice(0, 128);
  }

  if (appEnv === "development" || appEnv === "test") {
    const xff = readHeader("x-forwarded-for");
    if (xff) {
      const first = xff.split(",")[0]?.trim();
      if (first && first.length > 0) {
        return first.slice(0, 128);
      }
    }
    const realIp = readHeader("x-real-ip")?.trim();
    if (realIp && realIp.length > 0) {
      return realIp.slice(0, 128);
    }
    return "127.0.0.1";
  }

  return "unknown";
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
 * 1. Fails closed (`503 service_misconfigured`) via `assertMasterSecrets(c.env)` if `AUTH_SECRET`
 *    or `ENCRYPTION_KEYS` is missing, weak, malformed, or reuses key material.
 * 2. Initializes the cached HKDF `Keyring` and populates `selfHosts`, `clientIp`, and `waitUntil`.
 * 3. When `executionCtx` is unavailable (e.g., direct `app.request()` unit tests), tracks `waitUntil`
 *    promises per request and drains them via `Promise.allSettled` before returning — zero fire-and-forget.
 */
export const secretsMiddleware: MiddlewareHandler<AppEnv> = async (c, next) => {
  assertMasterSecrets(c.env);
  const keyring = createKeyring(c.env);
  const selfHosts = await loadSelfHosts(c.env.DB, c.env);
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
  c.set("selfHosts", selfHosts);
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
