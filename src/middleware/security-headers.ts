// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { Context, MiddlewareHandler } from "hono";
import type { Env } from "../env";
import { ERROR_CODES, ForbiddenError } from "../shared/errors";
import { applySecurityHeaders } from "../shared/security-headers";
import type { AppEnv } from "./types";

export const DEFAULT_HELP_CENTER_CACHE_CONTROL = "public, max-age=60, s-maxage=300";

const NULL_BODY_STATUSES = new Set([204, 205, 304]);

export function isLoopbackHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "localhost" || lower === "127.0.0.1" || lower === "[::1]" || lower === "::1";
}

/**
 * Explicitly marks a public Help Center response as edge-cacheable so `securityHeadersMiddleware`
 * preserves its `Cache-Control` instead of forcing `private, no-store`.
 */
export function setPublicCacheControl(
  c: Context<AppEnv>,
  cacheControl: string = DEFAULT_HELP_CENTER_CACHE_CONTROL,
): void {
  c.set("publicCacheable", true);
  c.header("Cache-Control", cacheControl);
}

/**
 * Outermost `*` middleware:
 * - Assigns `requestId` (`CF-Ray` or random UUID) before `next()`.
 * - Post-`next()` clones `c.res` into a mutable `Response` (skipping `101` WebSocket upgrades)
 *   so headers are NEVER lost on raw/streaming `new Response(...)` returns.
 * - Guarantees canonical security headers (`src/shared/security-headers.ts`), `X-Request-Id`,
 *   and `Cache-Control: private, no-store` on `/api/*` unless explicitly marked public Help Center.
 * - Never emits permissive CORS (`Access-Control-Allow-Origin`) headers.
 */
export const securityHeadersMiddleware: MiddlewareHandler<AppEnv> = async (c, next) => {
  const requestId = c.req.header("cf-ray") ?? crypto.randomUUID();
  c.set("requestId", requestId);

  await next();

  if (c.res.status === 101) {
    return;
  }

  const isNullBody = NULL_BODY_STATUSES.has(c.res.status);
  const res = new Response(isNullBody ? null : c.res.body, {
    status: c.res.status,
    statusText: c.res.statusText,
    headers: c.res.headers,
  });

  applySecurityHeaders(res.headers);
  res.headers.set("X-Request-Id", requestId);

  const isApiPath = c.req.path === "/api" || c.req.path.startsWith("/api/");
  if (isApiPath) {
    const isExplicitHelpCenterPublic =
      res.status === 200 &&
      res.headers.has("Cache-Control") &&
      (c.get("publicCacheable") === true || c.req.path.startsWith("/api/help-center/"));

    if (!isExplicitHelpCenterPublic) {
      res.headers.set("Cache-Control", "private, no-store");
    }
  }

  // Clear `c.res` first so Hono 4.x does not merge stale handler-set headers
  // (e.g., bogus Cache-Control or CSP) back over our canonical security headers (M6).
  c.res = undefined as unknown as Response;
  c.res = res;
};

export interface SameOriginCheckResult {
  readonly ok: boolean;
  readonly reason?: string;
}

/**
 * Pure check for strict scheme + hostname + port `Origin` verification (Spec 02 §2.4.3).
 * Loopback dev-proxy cross-port matching is permitted ONLY when `APP_ENV === "development"`
 * and both the `Origin` and request URL are loopback hosts.
 */
export function verifySameOrigin(
  request: Request,
  env: Pick<Env, "APP_URL" | "APP_ENV">,
): SameOriginCheckResult {
  const rawOrigin = request.headers.get("origin");
  if (!rawOrigin || rawOrigin.trim().length === 0) {
    return { ok: false, reason: "missing_origin" };
  }

  let parsedOrigin: URL;
  try {
    parsedOrigin = new URL(rawOrigin);
  } catch {
    return { ok: false, reason: "malformed_origin" };
  }

  if (parsedOrigin.protocol !== "https:" && parsedOrigin.protocol !== "http:") {
    return { ok: false, reason: "disallowed_origin_scheme" };
  }

  let requestUrl: URL;
  try {
    requestUrl = new URL(request.url);
  } catch {
    return { ok: false, reason: "malformed_request_url" };
  }

  // Loopback dev proxy matching (e.g. Vite :5173 -> Wrangler :8787) ONLY in development.
  if (
    env.APP_ENV === "development" &&
    isLoopbackHostname(parsedOrigin.hostname) &&
    isLoopbackHostname(requestUrl.hostname)
  ) {
    return { ok: true };
  }

  let expectedOrigin = requestUrl.origin;
  if (env.APP_URL && env.APP_URL.trim().length > 0) {
    try {
      const appOrigin = new URL(env.APP_URL).origin;
      expectedOrigin = appOrigin;
    } catch {
      return { ok: false, reason: "invalid_app_url" };
    }
  }

  if (parsedOrigin.origin !== expectedOrigin || parsedOrigin.origin !== requestUrl.origin) {
    return { ok: false, reason: "origin_mismatch" };
  }

  return { ok: true };
}

/**
 * Enforces exact scheme+host+port `Origin` verification on state-changing requests.
 * Fails closed with `403 invalid_origin` on missing, malformed, or mismatched `Origin`.
 */
export function assertSameOrigin(request: Request, env: Pick<Env, "APP_URL" | "APP_ENV">): void {
  const result = verifySameOrigin(request, env);
  if (!result.ok) {
    throw new ForbiddenError("Origin verification failed.", ERROR_CODES.INVALID_ORIGIN);
  }
}
