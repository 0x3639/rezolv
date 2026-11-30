// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { Context, MiddlewareHandler } from "hono";
import {
  apiScopesToAuthzScopes,
  authorize,
  checkDualAuth,
  getRoleRank,
  intersectRoles,
  isInboxAllowed,
  isSessionValid,
  principalToAuthzPrincipal,
  scopePermitsOp,
  type AuthzOp,
  type AuthzResource,
  type LiveMembershipState,
} from "../core";
import {
  hashApiKey,
  hashCsrfToken,
  hashSessionToken,
  isApiKeyFormat,
  timingSafeEqualStrings,
} from "../crypto";
import { sanitizeLogPayload } from "../security";
import {
  AppError,
  ERROR_CODES,
  ForbiddenError,
  NotFoundError,
  RateLimitedError,
  UnauthorizedError,
} from "../shared/errors";
import {
  API_SCOPES,
  ROLES,
  type ApiScope,
  type InboxLattice,
  type Principal,
  type Role,
} from "../shared/types";
import {
  buildRateLimitKey,
  checkNativeRateLimit,
  NATIVE_RATE_LIMIT_PERIOD_SEC,
  negativeApiKeyCache,
  throttledApiFailIpCache,
} from "./rate-limit";
import { assertSameOrigin, isLoopbackHostname } from "./security-headers";
import type { AppEnv, SessionRecord } from "./types";

export const SESSION_COOKIE_HOST = "__Host-rezolv_session";
export const CSRF_COOKIE_HOST = "__Host-rezolv_csrf";
export const SESSION_COOKIE_DEV = "rezolv_session";
export const CSRF_COOKIE_DEV = "rezolv_csrf";

export const SESSION_LAST_SEEN_THROTTLE_MS = 5 * 60_000; // 5 minutes
export const API_KEY_LAST_USED_THROTTLE_MS = 5 * 60_000; // 5 minutes
export const UNASSIGNED_INBOX_SENTINEL = "__unassigned_inbox__";

const SAFE_HTTP_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const VALID_ROLE_SET = new Set<string>(ROLES);
const VALID_SCOPE_SET = new Set<string>(API_SCOPES);
const BEARER_PREFIX_RE = /^bearer(?:\s|$)/i;
const BEARER_TOKEN_RE = /^bearer\s+(\S+)$/i;

/**
 * Maximum API key scopes permitted for each live workspace role (aligned with `formal/authz/Authz.bend`:
 * `agent` cannot hold `reports:read`, while `admin` and `owner` may hold all `API_SCOPES`).
 */
export const ROLE_SCOPES: Readonly<Record<Role, ReadonlySet<ApiScope>>> = {
  agent: new Set<ApiScope>([
    "tickets:read",
    "tickets:write",
    "customers:read",
    "customers:write",
    "kb:read",
    "kb:write",
    "mcp:read",
  ]),
  admin: new Set<ApiScope>(API_SCOPES),
  owner: new Set<ApiScope>(API_SCOPES),
};

export interface CookieConfig {
  readonly secure: boolean;
  readonly sessionCookieName: string;
  readonly csrfCookieName: string;
}

/**
 * Resolves strict cookie names & flags:
 * - Always emits `__Host-rezolv_session` & `__Host-rezolv_csrf` with `Secure` on HTTPS/production.
 * - Falls back to `rezolv_session` & `rezolv_csrf` ONLY on localhost HTTP in `development`.
 */
export function resolveCookieConfig(requestUrl: string | URL, appEnv?: string): CookieConfig {
  let parsed: URL;
  try {
    parsed = requestUrl instanceof URL ? requestUrl : new URL(requestUrl);
  } catch {
    return {
      secure: true,
      sessionCookieName: SESSION_COOKIE_HOST,
      csrfCookieName: CSRF_COOKIE_HOST,
    };
  }

  const isDevLoopbackHttp =
    appEnv === "development" && parsed.protocol === "http:" && isLoopbackHostname(parsed.hostname);

  if (isDevLoopbackHttp) {
    return {
      secure: false,
      sessionCookieName: SESSION_COOKIE_DEV,
      csrfCookieName: CSRF_COOKIE_DEV,
    };
  }

  return {
    secure: true,
    sessionCookieName: SESSION_COOKIE_HOST,
    csrfCookieName: CSRF_COOKIE_HOST,
  };
}

/**
 * Parses a `Cookie` request header into a key/value map, keeping the first occurrence of each name.
 */
export function parseCookies(cookieHeader: string | null | undefined): Record<string, string> {
  const result: Record<string, string> = Object.create(null) as Record<string, string>;
  if (!cookieHeader || cookieHeader.length === 0) {
    return result;
  }

  for (const part of cookieHeader.split(";")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const name = part.slice(0, eqIdx).trim();
    if (name.length === 0 || Object.prototype.hasOwnProperty.call(result, name)) {
      continue;
    }
    const rawVal = part.slice(eqIdx + 1).trim();
    try {
      result[name] = decodeURIComponent(rawVal);
    } catch {
      result[name] = rawVal;
    }
  }

  return result;
}

export interface SetSessionCookiesOptions {
  readonly sessionToken: string;
  readonly csrfToken: string;
  readonly maxAgeSeconds: number;
  readonly requestUrl: string | URL;
  readonly appEnv?: string;
}

/**
 * Appends hardened `Set-Cookie` headers for both session (`HttpOnly`) and CSRF (SPA-readable) cookies.
 * Never sets `Domain` (required for `__Host-` prefix enforcement).
 */
export function setSessionCookies(headers: Headers, options: SetSessionCookiesOptions): void {
  const cfg = resolveCookieConfig(options.requestUrl, options.appEnv);
  const maxAge = Math.max(0, Math.floor(options.maxAgeSeconds));
  const secureAttr = cfg.secure ? "; Secure" : "";

  headers.append(
    "Set-Cookie",
    `${cfg.sessionCookieName}=${options.sessionToken}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secureAttr}`,
  );
  headers.append(
    "Set-Cookie",
    `${cfg.csrfCookieName}=${options.csrfToken}; Path=/; SameSite=Lax; Max-Age=${maxAge}${secureAttr}`,
  );
}

export interface ClearSessionCookiesOptions {
  readonly requestUrl: string | URL;
  readonly appEnv?: string;
}

/**
 * Appends `Set-Cookie` expiration headers clearing both session and CSRF cookies.
 */
export function clearSessionCookies(headers: Headers, options: ClearSessionCookiesOptions): void {
  const cfg = resolveCookieConfig(options.requestUrl, options.appEnv);
  const secureAttr = cfg.secure ? "; Secure" : "";

  headers.append(
    "Set-Cookie",
    `${cfg.sessionCookieName}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT${secureAttr}`,
  );
  headers.append(
    "Set-Cookie",
    `${cfg.csrfCookieName}=; Path=/; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT${secureAttr}`,
  );
}

export interface ExtractedBearer {
  readonly present: boolean;
  readonly token: string | null;
}

/**
 * Parses `Authorization: Bearer <token>` case-insensitively per RFC 9110.
 */
export function extractBearerToken(authHeader: string | null | undefined): ExtractedBearer {
  if (!authHeader) {
    return { present: false, token: null };
  }
  const trimmed = authHeader.trim();
  if (!BEARER_PREFIX_RE.test(trimmed)) {
    return { present: false, token: null };
  }
  const match = BEARER_TOKEN_RE.exec(trimmed);
  return {
    present: true,
    token: match?.[1] ?? null,
  };
}

function isValidRole(value: unknown): value is Role {
  return typeof value === "string" && VALID_ROLE_SET.has(value);
}

function isMutatingMethod(method: string): boolean {
  return !SAFE_HTTP_METHODS.has(method.toUpperCase());
}

function parseScopedApiKeyScopes(rawJson: string, liveRole: Role): ReadonlySet<ApiScope> {
  const allowedByRole = ROLE_SCOPES[liveRole];
  const result = new Set<ApiScope>();
  try {
    const parsed: unknown = JSON.parse(rawJson);
    if (!Array.isArray(parsed)) {
      return result;
    }
    for (const item of parsed) {
      if (typeof item === "string" && VALID_SCOPE_SET.has(item)) {
        const scope = item as ApiScope;
        if (allowedByRole.has(scope)) {
          result.add(scope);
        }
      }
    }
  } catch {
    return result;
  }
  return result;
}

function parseInboxLattice(rawJson: string | null): InboxLattice {
  if (rawJson === null) {
    return { kind: "all" };
  }
  try {
    const parsed: unknown = JSON.parse(rawJson);
    if (!Array.isArray(parsed)) {
      return { kind: "restricted", inboxIds: [] };
    }
    const ids = parsed.filter(
      (item): item is string => typeof item === "string" && item.length > 0,
    );
    return { kind: "restricted", inboxIds: ids };
  } catch {
    return { kind: "restricted", inboxIds: [] };
  }
}

interface SessionJoinRow {
  readonly id: string;
  readonly user_id: string;
  readonly organization_id: string;
  readonly csrf_token_hash: string;
  readonly expires_at: number;
  readonly last_seen_at: number;
  readonly created_at: number;
  readonly user_email: string;
  readonly user_name: string;
  readonly user_avatar_url: string | null;
  readonly user_disabled_at: number | null;
  readonly member_role: string;
  readonly member_disabled_at: number | null;
}

interface ApiKeyJoinRow {
  readonly id: string;
  readonly organization_id: string;
  readonly scopes: string;
  readonly inbox_ids: string | null;
  readonly created_by_user_id: string | null;
  readonly last_used_at: number | null;
  readonly expires_at: number | null;
  readonly revoked_at: number | null;
  readonly user_disabled_at: number | null;
  readonly member_role: string | null;
  readonly member_disabled_at: number | null;
}

async function authenticateSession(
  c: Context<AppEnv>,
  sessionToken: string,
  csrfCookie: string | undefined,
): Promise<void> {
  const nowMs = Date.now();
  const keyring = c.get("keyring");
  const tokenHash = await hashSessionToken(keyring, sessionToken);

  const row = await c.env.DB.prepare(
    `SELECT
       s.id,
       s.user_id,
       s.organization_id,
       s.csrf_token_hash,
       s.expires_at,
       s.last_seen_at,
       s.created_at,
       u.email AS user_email,
       u.name AS user_name,
       u.avatar_url AS user_avatar_url,
       u.disabled_at AS user_disabled_at,
       m.role AS member_role,
       m.disabled_at AS member_disabled_at
     FROM sessions s
     INNER JOIN users u ON u.id = s.user_id
     INNER JOIN organization_memberships m
       ON m.organization_id = s.organization_id AND m.user_id = s.user_id
     WHERE s.token_hash = ?
     LIMIT 1`,
  )
    .bind(tokenHash)
    .first<SessionJoinRow>();

  if (!row || row.expires_at <= nowMs || !isValidRole(row.member_role)) {
    throw new UnauthorizedError("Invalid or expired session.");
  }

  const valid = isSessionValid({
    state: "active",
    gen: 1,
    userDisabled: row.user_disabled_at !== null,
    memberDisabled: row.member_disabled_at !== null,
  });
  if (!valid) {
    throw new UnauthorizedError("Account or workspace membership is disabled.");
  }

  // Server-bound CSRF verification on EVERY session-authenticated request (Spec 02 §2.4.2).
  if (!csrfCookie || csrfCookie.length === 0) {
    throw new ForbiddenError("Missing CSRF token cookie.", ERROR_CODES.INVALID_CSRF);
  }
  const computedCsrfHash = await hashCsrfToken(keyring, csrfCookie);
  if (!timingSafeEqualStrings(computedCsrfHash, row.csrf_token_hash)) {
    throw new ForbiddenError(
      "CSRF cookie does not match active session.",
      ERROR_CODES.INVALID_CSRF,
    );
  }

  // State-changing mutations additionally require strict Origin AND matching X-CSRF-Token header.
  if (isMutatingMethod(c.req.method)) {
    assertSameOrigin(c.req.raw, c.env);

    const headerCsrf = c.req.header("x-csrf-token");
    if (!headerCsrf || !timingSafeEqualStrings(headerCsrf, csrfCookie)) {
      throw new ForbiddenError("Missing or invalid X-CSRF-Token header.", ERROR_CODES.INVALID_CSRF);
    }
  }

  // Throttled `last_seen_at` update via `waitUntil` (never fire-and-forget).
  if (nowMs - row.last_seen_at >= SESSION_LAST_SEEN_THROTTLE_MS) {
    const staleCutoff = nowMs - SESSION_LAST_SEEN_THROTTLE_MS + 1;
    const waitUntil = c.get("waitUntil");
    waitUntil(
      c.env.DB.prepare("UPDATE sessions SET last_seen_at = ? WHERE id = ? AND last_seen_at < ?")
        .bind(nowMs, row.id, staleCutoff)
        .run()
        .catch((err: unknown) => {
          console.error(
            sanitizeLogPayload({
              event: "session_last_seen_update_failed",
              sessionId: row.id,
              error: err,
            }),
          );
        }),
    );
  }

  const principal: Principal = {
    authMethod: "session",
    organizationId: row.organization_id,
    userId: row.user_id,
    role: row.member_role,
    scopes: "session_full",
    inboxes: { kind: "all" },
  };
  const liveMembership: LiveMembershipState = {
    liveRole: row.member_role,
    isDisabled: false,
  };
  const session: SessionRecord = {
    id: row.id,
    userId: row.user_id,
    organizationId: row.organization_id,
    csrfTokenHash: row.csrf_token_hash,
    expiresAt: row.expires_at,
    lastSeenAt: row.last_seen_at,
    createdAt: row.created_at,
    userEmail: row.user_email,
    userName: row.user_name,
    userAvatarUrl: row.user_avatar_url,
    role: row.member_role,
  };

  c.set("principal", principal);
  c.set("liveMembership", liveMembership);
  c.set("session", session);
}

async function failInvalidApiKey(
  c: Context<AppEnv>,
  failKey: string,
  keyHash?: string,
  nowMs: number = Date.now(),
): Promise<never> {
  if (keyHash) {
    negativeApiKeyCache.markInvalid(keyHash, nowMs);
  }
  try {
    await checkNativeRateLimit(c.env, "AUTH_RATE_LIMIT", failKey);
  } catch (err: unknown) {
    if (err instanceof RateLimitedError) {
      throttledApiFailIpCache.markInvalid(failKey, nowMs);
    }
    throw err;
  }
  throw new UnauthorizedError("Invalid or revoked API key.", ERROR_CODES.INVALID_API_KEY);
}

async function authenticateApiKey(c: Context<AppEnv>, rawToken: string | null): Promise<void> {
  const nowMs = Date.now();
  const failKey = await buildRateLimitKey("api-auth-fail", c.get("clientIp"));

  // Pre-D1 IP block if this IP has already tripped AUTH_RATE_LIMIT for invalid Bearer keys.
  if (throttledApiFailIpCache.has(failKey, nowMs)) {
    throw new RateLimitedError(
      "Too many invalid authentication attempts. Please try again shortly.",
      NATIVE_RATE_LIMIT_PERIOD_SEC.AUTH_RATE_LIMIT,
    );
  }

  if (!rawToken || !isApiKeyFormat(rawToken)) {
    await failInvalidApiKey(c, failKey, undefined, nowMs);
  }
  const validFormatToken = rawToken as string;

  const keyring = c.get("keyring");
  const keyHash = await hashApiKey(keyring, validFormatToken);

  // Fast-path pre-D1 negative LRU cache (15s TTL, 500 max entries) against brute-force probes.
  if (negativeApiKeyCache.has(keyHash, nowMs)) {
    await failInvalidApiKey(c, failKey, undefined, nowMs);
  }

  const row = await c.env.DB.prepare(
    `SELECT
       k.id,
       k.organization_id,
       k.scopes,
       k.inbox_ids,
       k.created_by_user_id,
       k.last_used_at,
       k.expires_at,
       k.revoked_at,
       u.disabled_at AS user_disabled_at,
       m.role AS member_role,
       m.disabled_at AS member_disabled_at
     FROM api_keys k
     LEFT JOIN users u ON u.id = k.created_by_user_id
     LEFT JOIN organization_memberships m
       ON m.organization_id = k.organization_id AND m.user_id = k.created_by_user_id
     WHERE k.key_hash = ?
     LIMIT 1`,
  )
    .bind(keyHash)
    .first<ApiKeyJoinRow>();

  if (
    !row ||
    row.revoked_at !== null ||
    (row.expires_at !== null && row.expires_at <= nowMs) ||
    row.created_by_user_id === null ||
    row.user_disabled_at !== null ||
    row.member_role === null ||
    row.member_disabled_at !== null ||
    !isValidRole(row.member_role)
  ) {
    await failInvalidApiKey(c, failKey, keyHash, nowMs);
  }

  const validRow = row as ApiKeyJoinRow & {
    readonly created_by_user_id: string;
    readonly member_role: Role;
  };

  // Valid API keys governed by WRITE_RATE_LIMIT keyed on `api-key:<id>` (Spec 02 §4.4).
  await checkNativeRateLimit(c.env, "WRITE_RATE_LIMIT", `api-key:${validRow.id}`);

  const scopes = parseScopedApiKeyScopes(validRow.scopes, validRow.member_role);
  const inboxes = parseInboxLattice(validRow.inbox_ids);

  // Throttled `last_used_at` update via `waitUntil`.
  if (
    validRow.last_used_at === null ||
    nowMs - validRow.last_used_at >= API_KEY_LAST_USED_THROTTLE_MS
  ) {
    const staleCutoff = nowMs - API_KEY_LAST_USED_THROTTLE_MS + 1;
    const waitUntil = c.get("waitUntil");
    waitUntil(
      c.env.DB.prepare(
        "UPDATE api_keys SET last_used_at = ? WHERE id = ? AND (last_used_at IS NULL OR last_used_at < ?)",
      )
        .bind(nowMs, validRow.id, staleCutoff)
        .run()
        .catch((err: unknown) => {
          console.error(
            sanitizeLogPayload({
              event: "api_key_last_used_update_failed",
              apiKeyId: validRow.id,
              error: err,
            }),
          );
        }),
    );
  }

  const principal: Principal = {
    authMethod: "api_key",
    organizationId: validRow.organization_id,
    userId: validRow.created_by_user_id,
    role: validRow.member_role,
    scopes,
    inboxes,
    apiKeyId: validRow.id,
  };
  const liveMembership: LiveMembershipState = {
    liveRole: validRow.member_role,
    isDisabled: false,
  };

  c.set("principal", principal);
  c.set("liveMembership", liveMembership);
}

function readRequestSessionCookies(c: Context<AppEnv>): {
  readonly sessionToken: string | undefined;
  readonly csrfCookie: string | undefined;
} {
  const cfg = resolveCookieConfig(c.req.url, c.env.APP_ENV);
  const cookies = parseCookies(c.req.header("cookie"));
  const sessionToken = cookies[cfg.sessionCookieName];
  const csrfCookie = cookies[cfg.csrfCookieName];
  return {
    sessionToken: sessionToken && sessionToken.length > 0 ? sessionToken : undefined,
    csrfCookie: csrfCookie && csrfCookie.length > 0 ? csrfCookie : undefined,
  };
}

/**
 * `/api/*` browser-session-only guard: rejects any `Authorization: Bearer` header,
 * loads & verifies session + server-bound CSRF + strict Origin on mutations.
 */
export const requireSessionAuth: MiddlewareHandler<AppEnv> = async (c, next) => {
  const bearer = extractBearerToken(c.req.header("authorization"));
  if (bearer.present) {
    throw new UnauthorizedError(
      "Bearer API keys are not accepted on browser session endpoints.",
      ERROR_CODES.UNAUTHENTICATED,
    );
  }

  const { sessionToken, csrfCookie } = readRequestSessionCookies(c);
  if (!sessionToken) {
    throw new UnauthorizedError("Authentication required.");
  }

  await authenticateSession(c, sessionToken, csrfCookie);
  await next();
};

/**
 * `/api/v1/*` dual-auth guard using Bend 2 `checkDualAuth`:
 * accepts EITHER a browser session cookie OR a Bearer API key, failing closed with
 * `400 ambiguous_credentials` if both are presented simultaneously.
 */
export const requireDualAuth: MiddlewareHandler<AppEnv> = async (c, next) => {
  const bearer = extractBearerToken(c.req.header("authorization"));
  const { sessionToken, csrfCookie } = readRequestSessionCookies(c);
  const mode = checkDualAuth(sessionToken !== undefined, bearer.present);

  switch (mode) {
    case "ambiguous":
      throw new AppError(
        ERROR_CODES.AMBIGUOUS_CREDENTIALS,
        "Provide either a session cookie or a Bearer API key, not both.",
        400,
      );
    case "no_credentials":
      throw new UnauthorizedError("Authentication required.");
    case "session_only":
      await authenticateSession(c, sessionToken as string, csrfCookie);
      break;
    case "bearer_only":
      await authenticateApiKey(c, bearer.token);
      break;
  }

  await next();
};

/**
 * `/api/mcp` Bearer-only guard: rejects session cookies and enforces the `mcp:read` scope
 * via both live scope intersection and Bend 2 `scopePermitsOp`.
 */
export const requireMcpAuth: MiddlewareHandler<AppEnv> = async (c, next) => {
  const bearer = extractBearerToken(c.req.header("authorization"));
  const { sessionToken } = readRequestSessionCookies(c);
  const mode = checkDualAuth(sessionToken !== undefined, bearer.present);

  switch (mode) {
    case "ambiguous":
      throw new AppError(
        ERROR_CODES.AMBIGUOUS_CREDENTIALS,
        "MCP accepts Bearer API keys only; do not send a session cookie.",
        400,
      );
    case "session_only":
      throw new UnauthorizedError(
        "MCP requires Bearer API key authentication; session cookies are not accepted.",
        ERROR_CODES.UNAUTHENTICATED,
      );
    case "no_credentials":
      throw new UnauthorizedError("Bearer API key required.", ERROR_CODES.INVALID_API_KEY);
    case "bearer_only":
      await authenticateApiKey(c, bearer.token);
      break;
  }

  const principal = requirePrincipal(c);
  if (
    principal.authMethod !== "api_key" ||
    principal.scopes === "session_full" ||
    !principal.scopes.has("mcp:read") ||
    !scopePermitsOp(apiScopesToAuthzScopes(principal.scopes), "mcp_read")
  ) {
    throw new ForbiddenError("API key lacks required mcp:read scope.");
  }

  await next();
};

/**
 * Typed accessor returning the authenticated `Principal` or throwing `401 unauthenticated`.
 */
export function requirePrincipal(c: Context<AppEnv>): Principal {
  const principal = c.get("principal");
  if (!principal) {
    throw new UnauthorizedError("Authentication required.");
  }
  return principal;
}

/**
 * Typed accessor returning the verified `LiveMembershipState` or throwing `401 unauthenticated`.
 */
export function requireLiveMembership(c: Context<AppEnv>): LiveMembershipState {
  const live = c.get("liveMembership");
  if (!live) {
    throw new UnauthorizedError("Authentication required.");
  }
  return live;
}

/**
 * Typed accessor returning the authenticated browser `SessionRecord` or throwing `401 unauthenticated`.
 */
export function requireSession(c: Context<AppEnv>): SessionRecord {
  const session = c.get("session");
  if (!session) {
    throw new UnauthorizedError("Browser session authentication required.");
  }
  return session;
}

/**
 * Normalizes a nullable ticket `inbox_id` into a non-empty identifier for Bend 2 `authorize`.
 */
export function normalizeAuthzInboxId(inboxId: string | null | undefined): string {
  return typeof inboxId === "string" && inboxId.length > 0 ? inboxId : UNASSIGNED_INBOX_SENTINEL;
}

/**
 * Enforces minimum live workspace role (`"admin"` or `"owner"`) via Bend 2 `intersectRoles` & `getRoleRank`.
 */
export function requireRole(minRole: "admin" | "owner"): MiddlewareHandler<AppEnv> {
  const requiredRank = getRoleRank(minRole);
  return async (c, next) => {
    const principal = requirePrincipal(c);
    const live = requireLiveMembership(c);
    const effectiveRole = live.isDisabled
      ? "disabled"
      : intersectRoles(principal.role, live.liveRole);

    if (getRoleRank(effectiveRole) < requiredRank) {
      throw new ForbiddenError(`Requires ${minRole} role or higher.`);
    }
    await next();
  };
}

/**
 * Enforces a specific `ApiScope` (for API keys, checks live-role-intersected scope set;
 * for browser sessions, checks `ROLE_SCOPES[liveRole]`).
 */
export function requireScope(scope: ApiScope): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const principal = requirePrincipal(c);
    const live = requireLiveMembership(c);
    if (live.isDisabled || live.liveRole === "disabled") {
      throw new UnauthorizedError("Workspace membership is disabled.");
    }
    const roleAllowed = ROLE_SCOPES[live.liveRole];
    if (!roleAllowed.has(scope)) {
      throw new ForbiddenError(`Role lacks permission for ${scope}.`);
    }
    if (principal.scopes !== "session_full" && !principal.scopes.has(scope)) {
      throw new ForbiddenError(`API key lacks required ${scope} scope.`);
    }
    await next();
  };
}

export interface AssertAuthorizedOptions {
  /**
   * Per Spec 02 §2.6.3, out-of-scope tenant or restricted-inbox IDs return `404` (never `403`)
   * so callers cannot probe resource existence. Defaults to `true`.
   */
  readonly notFoundOnScopeMismatch?: boolean;
}

/**
 * Delegates directly to Bend 2 `principalToAuthzPrincipal` + `authorize`.
 * Throws `404 not_found` on cross-tenant or out-of-scope restricted inbox access (default)
 * and `403 forbidden` on role, scope, or internal-note-sink denial.
 */
export function assertAuthorized(
  principal: Principal,
  liveMembership: LiveMembershipState,
  op: AuthzOp,
  resource: AuthzResource,
  options: AssertAuthorizedOptions = {},
): void {
  const authzPrincipal = principalToAuthzPrincipal(principal, liveMembership);
  const decision = authorize(authzPrincipal, op, resource);
  if (decision === "allow") {
    return;
  }

  if (liveMembership.isDisabled || liveMembership.liveRole === "disabled") {
    throw new UnauthorizedError("Workspace membership is disabled.");
  }

  const notFoundOnScope = options.notFoundOnScopeMismatch !== false;
  if (notFoundOnScope) {
    if (resource.organizationId !== principal.organizationId) {
      throw new NotFoundError("Resource not found.");
    }
    if (
      principal.inboxes.kind === "restricted" &&
      !isInboxAllowed(principal.inboxes, resource.inboxId)
    ) {
      throw new NotFoundError("Resource not found.");
    }
  }

  throw new ForbiddenError("You do not have permission to perform this operation.");
}

export type ResourceResolver = (c: Context<AppEnv>) => AuthzResource | Promise<AuthzResource>;

/**
 * Route-level middleware enforcing Bend 2 `authorize` for `(op, resourceResolver(c))`.
 */
export function requireOp(
  op: AuthzOp,
  resourceResolver: ResourceResolver,
  options?: AssertAuthorizedOptions,
): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const principal = requirePrincipal(c);
    const live = requireLiveMembership(c);
    const resource = await resourceResolver(c);
    assertAuthorized(principal, live, op, resource, options);
    await next();
  };
}
