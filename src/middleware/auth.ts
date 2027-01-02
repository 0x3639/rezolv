// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { Context, MiddlewareHandler } from "hono";
import {
  apiScopesToAuthzScopes,
  checkDualAuth,
  getRoleRank,
  intersectRoles,
  isSessionValid,
  scopePermitsOp,
  type LiveMembershipState,
} from "../core";
import {
  hashApiKey,
  hashCsrfToken,
  hashSessionToken,
  isApiKeyFormat,
  timingSafeEqualStrings,
} from "../crypto";
import {
  AppError,
  ERROR_CODES,
  ForbiddenError,
  RateLimitedError,
  UnauthorizedError,
} from "../shared/errors";
import { parseJsonStrings } from "../shared/json";
import {
  API_SCOPES,
  isRole,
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
import { DEPLOYMENT_HOSTS_COLUMN, selfHostsFrom } from "./secrets";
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
  const parsed = URL.parse(String(requestUrl));
  const isDevLoopbackHttp =
    appEnv === "development" && parsed?.protocol === "http:" && isLoopbackHostname(parsed.hostname);

  return isDevLoopbackHttp
    ? { secure: false, sessionCookieName: SESSION_COOKIE_DEV, csrfCookieName: CSRF_COOKIE_DEV }
    : { secure: true, sessionCookieName: SESSION_COOKIE_HOST, csrfCookieName: CSRF_COOKIE_HOST };
}

/**
 * Parses a `Cookie` request header into a key/value map, keeping the first occurrence of each name.
 */
export function parseCookies(cookieHeader: string | null | undefined): Record<string, string> {
  const result: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const part of (cookieHeader ?? "").split(";")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const name = part.slice(0, eqIdx).trim();
    if (name.length === 0 || name in result) {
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

export interface ClearSessionCookiesOptions {
  readonly requestUrl: string | URL;
  readonly appEnv?: string;
}

export interface SetSessionCookiesOptions extends ClearSessionCookiesOptions {
  readonly sessionToken: string;
  readonly csrfToken: string;
  readonly maxAgeSeconds: number;
}

/** Never sets `Domain` (required for `__Host-` prefix enforcement). */
function appendSessionCookies(
  headers: Headers,
  options: ClearSessionCookiesOptions,
  values: { readonly session: string; readonly csrf: string; readonly lifetime: string },
): void {
  const cfg = resolveCookieConfig(options.requestUrl, options.appEnv);
  const attributes = `SameSite=Lax; ${values.lifetime}${cfg.secure ? "; Secure" : ""}`;
  headers.append(
    "Set-Cookie",
    `${cfg.sessionCookieName}=${values.session}; Path=/; HttpOnly; ${attributes}`,
  );
  headers.append("Set-Cookie", `${cfg.csrfCookieName}=${values.csrf}; Path=/; ${attributes}`);
}

/**
 * Appends hardened `Set-Cookie` headers for both session (`HttpOnly`) and CSRF (SPA-readable) cookies.
 */
export function setSessionCookies(headers: Headers, options: SetSessionCookiesOptions): void {
  appendSessionCookies(headers, options, {
    session: options.sessionToken,
    csrf: options.csrfToken,
    lifetime: `Max-Age=${Math.max(0, Math.floor(options.maxAgeSeconds))}`,
  });
}

/**
 * Appends `Set-Cookie` expiration headers clearing both session and CSRF cookies.
 */
export function clearSessionCookies(headers: Headers, options: ClearSessionCookiesOptions): void {
  appendSessionCookies(headers, options, {
    session: "",
    csrf: "",
    lifetime: "Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
  });
}

export interface ExtractedBearer {
  readonly present: boolean;
  readonly token: string | null;
}

/**
 * Parses `Authorization: Bearer <token>` case-insensitively per RFC 9110.
 */
export function extractBearerToken(authHeader: string | null | undefined): ExtractedBearer {
  const trimmed = authHeader?.trim() ?? "";
  return {
    present: BEARER_PREFIX_RE.test(trimmed),
    token: BEARER_TOKEN_RE.exec(trimmed)?.[1] ?? null,
  };
}

function isMutatingMethod(method: string): boolean {
  return !SAFE_HTTP_METHODS.has(method.toUpperCase());
}

/** Scopes stored on the key, narrowed to what the creator's live role still permits. */
function parseApiKeyScopes(rawJson: string, liveRole: Role): ReadonlySet<ApiScope> {
  const stored = new Set(parseJsonStrings(rawJson));
  return new Set([...ROLE_SCOPES[liveRole]].filter((scope) => stored.has(scope)));
}

/** `NULL` means all inboxes; a malformed list fails closed to no inbox at all. */
function parseInboxLattice(rawJson: string | null): InboxLattice {
  return rawJson === null
    ? { kind: "all" }
    : { kind: "restricted", inboxIds: parseJsonStrings(rawJson) };
}

interface SessionJoinRow {
  readonly id: string;
  readonly user_id: string;
  readonly organization_id: string;
  readonly csrf_token_hash: string;
  readonly expires_at: number;
  readonly last_seen_at: number;
  readonly user_email: string;
  readonly user_name: string;
  readonly user_avatar_url: string | null;
  readonly user_disabled_at: number | null;
  readonly member_role: string;
  readonly member_disabled_at: number | null;
  readonly deployment_hosts: string | null;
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
  readonly deployment_hosts: string | null;
}

interface RequestSessionCookies {
  readonly sessionToken: string | undefined;
  readonly csrfCookie: string | undefined;
}

function readRequestSessionCookies(c: Context<AppEnv>): RequestSessionCookies {
  const cfg = resolveCookieConfig(c.req.url, c.env.APP_ENV);
  const cookies = parseCookies(c.req.header("cookie"));
  return {
    sessionToken: cookies[cfg.sessionCookieName] || undefined,
    csrfCookie: cookies[cfg.csrfCookieName] || undefined,
  };
}

/** Loads the unexpired session behind a cookie token together with live user & membership state. */
async function findSession(
  c: Context<AppEnv>,
  sessionToken: string,
): Promise<(SessionJoinRow & { readonly member_role: Role }) | null> {
  const row = await c.env.DB.prepare(
    `SELECT
       s.id,
       s.user_id,
       s.organization_id,
       s.csrf_token_hash,
       s.expires_at,
       s.last_seen_at,
       u.email AS user_email,
       u.name AS user_name,
       u.avatar_url AS user_avatar_url,
       u.disabled_at AS user_disabled_at,
       m.role AS member_role,
       m.disabled_at AS member_disabled_at,
       ${DEPLOYMENT_HOSTS_COLUMN}
     FROM sessions s
     INNER JOIN users u ON u.id = s.user_id
     INNER JOIN organization_memberships m
       ON m.organization_id = s.organization_id AND m.user_id = s.user_id
     WHERE s.token_hash = ?
     LIMIT 1`,
  )
    .bind(await hashSessionToken(c.get("keyring"), sessionToken))
    .first<SessionJoinRow>();

  return row && row.expires_at > Date.now() && isRole(row.member_role)
    ? { ...row, member_role: row.member_role }
    : null;
}

function isLiveSession(row: SessionJoinRow): boolean {
  return isSessionValid({
    state: "active",
    gen: 1,
    userDisabled: row.user_disabled_at !== null,
    memberDisabled: row.member_disabled_at !== null,
  });
}

/**
 * Server-bound CSRF verification on EVERY session-authenticated request (Spec 02 §2.4.2).
 * State-changing mutations additionally require strict Origin AND a matching X-CSRF-Token header.
 */
async function assertCsrf(
  c: Context<AppEnv>,
  session: SessionJoinRow,
  csrfCookie: string | undefined,
): Promise<void> {
  if (!csrfCookie) {
    throw new ForbiddenError("Missing CSRF token cookie.", ERROR_CODES.INVALID_CSRF);
  }
  const computedCsrfHash = await hashCsrfToken(c.get("keyring"), csrfCookie);
  if (!timingSafeEqualStrings(computedCsrfHash, session.csrf_token_hash)) {
    throw new ForbiddenError(
      "CSRF cookie does not match active session.",
      ERROR_CODES.INVALID_CSRF,
    );
  }

  if (isMutatingMethod(c.req.method)) {
    assertSameOrigin(c.req.raw, c.env);

    const headerCsrf = c.req.header("x-csrf-token");
    if (!headerCsrf || !timingSafeEqualStrings(headerCsrf, csrfCookie)) {
      throw new ForbiddenError("Missing or invalid X-CSRF-Token header.", ERROR_CODES.INVALID_CSRF);
    }
  }
}

/** Publishes the authenticated caller, plus the self-host set for handlers that fetch outbound. */
function setCaller(c: Context<AppEnv>, principal: Principal, deploymentHosts: string | null): void {
  c.set("principal", principal);
  c.set("liveMembership", { liveRole: principal.role, isDisabled: false });
  c.set("selfHosts", selfHostsFrom(c.env, deploymentHosts));
}

function toSessionRecord(row: SessionJoinRow): SessionRecord {
  return {
    id: row.id,
    userId: row.user_id,
    organizationId: row.organization_id,
    userEmail: row.user_email,
    userName: row.user_name,
    userAvatarUrl: row.user_avatar_url,
  };
}

async function authenticateSession(
  c: Context<AppEnv>,
  { sessionToken, csrfCookie }: RequestSessionCookies,
): Promise<void> {
  if (!sessionToken) {
    throw new UnauthorizedError("Authentication required.");
  }
  const row = await findSession(c, sessionToken);
  if (!row) {
    throw new UnauthorizedError("Invalid or expired session.");
  }
  if (!isLiveSession(row)) {
    throw new UnauthorizedError("Account or workspace membership is disabled.");
  }
  await assertCsrf(c, row, csrfCookie);

  const nowMs = Date.now();
  if (nowMs - row.last_seen_at >= SESSION_LAST_SEEN_THROTTLE_MS) {
    c.get("waitUntil")(
      c.env.DB.prepare("UPDATE sessions SET last_seen_at = ? WHERE id = ? AND last_seen_at <= ?")
        .bind(nowMs, row.id, nowMs - SESSION_LAST_SEEN_THROTTLE_MS)
        .run(),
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
  setCaller(c, principal, row.deployment_hosts);
  c.set("session", toSessionRecord(row));
}

/**
 * Session lookup for public mutations that behave differently when signed in. Missing, expired or
 * disabled cookies count as signed out, so stale cookies never block onboarding; a live session
 * must pass the full Origin + CSRF verification.
 */
export async function resolveOptionalSession(c: Context<AppEnv>): Promise<SessionRecord | null> {
  const { sessionToken, csrfCookie } = readRequestSessionCookies(c);
  const row = sessionToken ? await findSession(c, sessionToken) : null;
  if (!row || !isLiveSession(row)) {
    return null;
  }
  await assertCsrf(c, row, csrfCookie);
  return toSessionRecord(row);
}

/** Counts a failed Bearer attempt against the caller's IP and returns the `401` to throw. */
async function invalidApiKey(c: Context<AppEnv>, failKey: string): Promise<UnauthorizedError> {
  try {
    await checkNativeRateLimit(c.env, "AUTH_RATE_LIMIT", failKey);
  } catch (err: unknown) {
    if (err instanceof RateLimitedError) {
      throttledApiFailIpCache.markInvalid(failKey);
    }
    throw err;
  }
  return new UnauthorizedError("Invalid or revoked API key.", ERROR_CODES.INVALID_API_KEY);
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
    throw await invalidApiKey(c, failKey);
  }

  // Fast-path pre-D1 negative LRU cache (15s TTL, 500 max entries) against brute-force probes.
  const keyHash = await hashApiKey(c.get("keyring"), rawToken);
  if (negativeApiKeyCache.has(keyHash, nowMs)) {
    throw await invalidApiKey(c, failKey);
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
       m.disabled_at AS member_disabled_at,
       ${DEPLOYMENT_HOSTS_COLUMN}
     FROM api_keys k
     LEFT JOIN users u ON u.id = k.created_by_user_id
     LEFT JOIN organization_memberships m
       ON m.organization_id = k.organization_id AND m.user_id = k.created_by_user_id
     WHERE k.key_hash = ?
     LIMIT 1`,
  )
    .bind(keyHash)
    .first<ApiKeyJoinRow>();

  // Only permanently dead keys are cached: a disabled creator can be re-enabled at any moment, and
  // no isolate could clear the entry held by another one.
  if (
    !row ||
    row.revoked_at !== null ||
    (row.expires_at !== null && row.expires_at <= nowMs) ||
    row.created_by_user_id === null
  ) {
    negativeApiKeyCache.markInvalid(keyHash, nowMs);
    throw await invalidApiKey(c, failKey);
  }
  if (
    row.user_disabled_at !== null ||
    row.member_disabled_at !== null ||
    !isRole(row.member_role)
  ) {
    throw await invalidApiKey(c, failKey);
  }

  // Valid API keys governed by WRITE_RATE_LIMIT keyed on `api-key:<id>` (Spec 02 §4.4).
  await checkNativeRateLimit(c.env, "WRITE_RATE_LIMIT", `api-key:${row.id}`);

  if (row.last_used_at === null || nowMs - row.last_used_at >= API_KEY_LAST_USED_THROTTLE_MS) {
    c.get("waitUntil")(
      c.env.DB.prepare(
        "UPDATE api_keys SET last_used_at = ? WHERE id = ? AND (last_used_at IS NULL OR last_used_at <= ?)",
      )
        .bind(nowMs, row.id, nowMs - API_KEY_LAST_USED_THROTTLE_MS)
        .run(),
    );
  }

  const principal: Principal = {
    authMethod: "api_key",
    organizationId: row.organization_id,
    userId: row.created_by_user_id,
    role: row.member_role,
    scopes: parseApiKeyScopes(row.scopes, row.member_role),
    inboxes: parseInboxLattice(row.inbox_ids),
    apiKeyId: row.id,
  };
  setCaller(c, principal, row.deployment_hosts);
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

  await authenticateSession(c, readRequestSessionCookies(c));
  await next();
};

/**
 * `/api/v1/*` dual-auth guard using Bend 2 `checkDualAuth`:
 * accepts EITHER a browser session cookie OR a Bearer API key, failing closed with
 * `400 ambiguous_credentials` if both are presented simultaneously.
 */
export const requireDualAuth: MiddlewareHandler<AppEnv> = async (c, next) => {
  const bearer = extractBearerToken(c.req.header("authorization"));
  const cookies = readRequestSessionCookies(c);
  const mode = checkDualAuth(cookies.sessionToken !== undefined, bearer.present);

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
      await authenticateSession(c, cookies);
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
