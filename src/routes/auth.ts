// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context } from "hono";
import * as z from "zod";
import { isSessionValid } from "../core";
import {
  generateCsrfToken,
  generateOneTimeToken,
  generateSessionToken,
  hashCsrfToken,
  hashInviteOrResetToken,
  hashPassword,
  hashSessionToken,
  resolveSearchEncryptionMode,
  timingSafeEqualStrings,
  validatePasswordPolicy,
  verifyPasswordOrDecoy,
} from "../crypto";
import {
  assertSingleRowChanged,
  getChangedRowCount,
  isUniqueConstraintError,
} from "../db/d1-helpers";
import type { Env } from "../env";
import {
  assertSameOrigin,
  buildRateLimitKey,
  checkD1RateLimit,
  checkNativeRateLimit,
  clearSessionCookies,
  hashRateLimitPart,
  invalidateDeploymentHostsCache,
  isTurnstileEnabled,
  parseCookies,
  requirePrincipal,
  requireSession,
  requireSessionAuth,
  resolveCookieConfig,
  setSessionCookies,
  verifyTurnstile,
  type AppEnv,
} from "../middleware";
import { sanitizeLogPayload, stripTrailingDotsLinear } from "../security";
import { buildActivityLogStatement, recordActivity } from "../services/primitives";
import {
  ConflictError,
  ERROR_CODES,
  ForbiddenError,
  NotFoundError,
  PayloadTooLargeError,
  UnauthorizedError,
  ValidationError,
} from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import {
  DEPLOYMENT_MODES,
  MAIL_PROVIDERS,
  ROLES,
  type DeploymentMode,
  type InviteRole,
  type MailProviderId,
  type Role,
  type SystemMailKind,
} from "../shared/types";

export const SESSION_TTL_SECONDS = 14 * 24 * 60 * 60; // 14 days
export const SESSION_TTL_MS = SESSION_TTL_SECONDS * 1_000;
export const PASSWORD_RESET_TTL_MS = 30 * 60 * 1_000; // 30 minutes (Spec 02 §2.5)
export const INVITATION_TTL_MS = 7 * 24 * 60 * 60 * 1_000; // 7 days

export const MAX_AUTH_JSON_BODY_BYTES = 64 * 1024;
const FIFTEEN_MINUTES_MS = 15 * 60_000;
const ONE_DAY_MS = 24 * 60 * 60_000;

const EMAIL_LOCAL_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$/;
const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const VALID_ROLE_SET = new Set<string>(ROLES);
const VALID_MAIL_PROVIDER_SET = new Set<string>(MAIL_PROVIDERS);

export interface SystemMailMessage {
  readonly kind: SystemMailKind;
  readonly to: string;
  readonly subject: string;
  readonly text: string;
  readonly html?: string;
  readonly organizationId?: string | null;
  readonly idempotencyKey?: string;
}

export interface SystemMailSender {
  (env: Env, d1: D1Database, message: SystemMailMessage): Promise<unknown>;
}

export interface AuthRoutesDeps {
  readonly sendSystemMail?: SystemMailSender;
  readonly turnstileFetchFn?: typeof fetch;
}

export interface ParsedInboxAddress {
  readonly email: string;
  readonly localPart: string;
  readonly domain: string;
}

/**
 * Resolves `DEPLOYMENT_MODE` fail-closed to `"single_tenant"` (Single Mode default).
 */
export function resolveDeploymentMode(raw: string | undefined | null): DeploymentMode {
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if ((DEPLOYMENT_MODES as readonly string[]).includes(trimmed)) {
      return trimmed as DeploymentMode;
    }
  }
  return "single_tenant";
}

function isValidDomainHostname(domain: string): boolean {
  if (domain.length === 0 || domain.length > 253) {
    return false;
  }
  const labels = domain.split(".");
  if (labels.length < 2) {
    return false;
  }
  return labels.every((label) => DOMAIN_LABEL_RE.test(label));
}

/**
 * Resolves the canonical lowercase allow-list of permitted inbox domains from
 * `ALLOWED_INBOX_DOMAINS`, falling back to `APP_URL`'s hostname and finally `rezolv.help`.
 */
export function resolveAllowedInboxDomains(
  env: Pick<Env, "ALLOWED_INBOX_DOMAINS" | "APP_URL">,
): string[] {
  const seen = new Set<string>();
  const domains: string[] = [];

  if (
    typeof env.ALLOWED_INBOX_DOMAINS === "string" &&
    env.ALLOWED_INBOX_DOMAINS.trim().length > 0
  ) {
    for (const entry of env.ALLOWED_INBOX_DOMAINS.split(",")) {
      const normalized = stripTrailingDotsLinear(entry.trim().toLowerCase());
      if (isValidDomainHostname(normalized) && !seen.has(normalized)) {
        seen.add(normalized);
        domains.push(normalized);
      }
    }
  }

  if (domains.length === 0 && typeof env.APP_URL === "string" && env.APP_URL.trim().length > 0) {
    try {
      const host = stripTrailingDotsLinear(new URL(env.APP_URL).hostname.toLowerCase());
      if (isValidDomainHostname(host)) {
        domains.push(host);
      }
    } catch {
      // Fall through to default domain below.
    }
  }

  if (domains.length === 0) {
    domains.push("rezolv.help");
  }

  return domains;
}

/**
 * Resolves canonical origin URL (no trailing slash) used in reset/invitation links.
 */
export function resolveCanonicalAppUrl(env: Pick<Env, "APP_URL">, requestUrl?: string): string {
  for (const candidate of [env.APP_URL, requestUrl]) {
    if (typeof candidate === "string" && candidate.trim().length > 0) {
      try {
        const parsed = new URL(candidate.trim());
        if (parsed.protocol === "https:" || parsed.protocol === "http:") {
          return parsed.origin;
        }
      } catch {
        // Try next fallback
      }
    }
  }
  return "https://rezolv.help";
}

export function normalizeEmail(raw: string): string {
  return raw.trim().normalize("NFKC").toLowerCase();
}

export function parseEmailParts(raw: string): ParsedInboxAddress {
  const email = normalizeEmail(raw);
  if (email.length === 0 || email.length > 254) {
    throw new ValidationError("Email address is invalid.");
  }
  const atIndex = email.indexOf("@");
  if (atIndex <= 0 || atIndex !== email.lastIndexOf("@")) {
    throw new ValidationError("Email address is invalid.");
  }
  const localPart = email.slice(0, atIndex);
  const domain = stripTrailingDotsLinear(email.slice(atIndex + 1));
  if (
    !EMAIL_LOCAL_RE.test(localPart) ||
    localPart.startsWith(".") ||
    localPart.endsWith(".") ||
    localPart.includes("..") ||
    !isValidDomainHostname(domain)
  ) {
    throw new ValidationError("Email address is invalid.");
  }
  return { email: `${localPart}@${domain}`, localPart, domain };
}

/**
 * Validates an inbox/support email address against Rezolv's bare-address (`+` forbidden)
 * and `ALLOWED_INBOX_DOMAINS` allow-list rules (Spec 02 §1.3).
 */
export function validateInboxEmailAddress(
  raw: string,
  allowedDomains: readonly string[],
): ParsedInboxAddress {
  const parsed = parseEmailParts(raw);
  if (parsed.localPart.includes("+")) {
    throw new ValidationError("Inbox email addresses must not contain '+' plus-addressing tags.");
  }
  if (!allowedDomains.includes(parsed.domain)) {
    throw new ForbiddenError(
      `Inbox domain "${parsed.domain}" is not allowed by ALLOWED_INBOX_DOMAINS.`,
      ERROR_CODES.INBOX_DOMAIN_NOT_ALLOWED,
    );
  }
  return parsed;
}

/**
 * Masks an email address for public invitation previews so raw PII is never exposed.
 */
export function maskEmail(email: string): string {
  const normalized = normalizeEmail(email);
  const atIndex = normalized.indexOf("@");
  if (atIndex <= 0) {
    return "***";
  }
  const local = normalized.slice(0, atIndex);
  const domain = normalized.slice(atIndex + 1);

  const maskedLocal =
    local.length <= 1
      ? "*"
      : local.length === 2
        ? `${local[0]}***`
        : `${local[0]}***${local[local.length - 1]}`;

  const domainParts = domain.split(".");
  if (domainParts.length < 2) {
    return `${maskedLocal}@***`;
  }
  const firstLabel = domainParts[0] ?? "";
  const tld = domainParts.slice(1).join(".");
  const maskedDomainHead = firstLabel.length > 0 ? `${firstLabel[0]}***` : "***";
  return `${maskedLocal}@${maskedDomainHead}.${tld}`;
}

/**
 * Streams a request body up to `maxBytes`, aborting & cancelling the underlying stream
 * immediately on overflow with `413 payload_too_large` (never buffering unbounded bodies).
 */
export async function readBoundedText(
  request: Request,
  maxBytes: number = MAX_AUTH_JSON_BODY_BYTES,
): Promise<string> {
  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const declaredLength = Number(contentLengthHeader.trim());
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
      await request.body?.cancel().catch(() => undefined);
      throw new PayloadTooLargeError("Request body exceeds the maximum allowed size.");
    }
  }

  const body = request.body;
  if (!body) {
    return "";
  }

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value || value.byteLength === 0) {
        continue;
      }
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new PayloadTooLargeError("Request body exceeds the maximum allowed size.");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  if (totalBytes === 0) {
    return "";
  }
  if (chunks.length === 1) {
    return new TextDecoder().decode(chunks[0]);
  }
  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

export async function parseJsonBody<T>(c: Context<AppEnv>, schema: z.ZodType<T>): Promise<T> {
  const rawText = await readBoundedText(c.req.raw, MAX_AUTH_JSON_BODY_BYTES);
  let parsed: unknown;
  try {
    parsed = rawText.length === 0 ? {} : JSON.parse(rawText);
  } catch {
    throw new ValidationError("Request body must be valid JSON.");
  }
  return schema.parse(parsed);
}

function applyCookies(c: Context<AppEnv>, writer: (headers: Headers) => void): void {
  const headers = new Headers();
  writer(headers);
  for (const cookie of headers.getSetCookie()) {
    c.header("Set-Cookie", cookie, { append: true });
  }
}

function buildOrgSlug(workspaceName: string, suffix?: string): string {
  const base = workspaceName
    .trim()
    .normalize("NFKC")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
  const safeBase = base.length > 0 ? base : "workspace";
  return suffix ? `${safeBase}-${suffix}` : safeBase;
}

function randomSlugSuffix(): string {
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function resolveDefaultInboxProvider(env: Pick<Env, "MAIL_PROVIDER">): MailProviderId {
  const candidate = env.MAIL_PROVIDER?.trim();
  if (candidate && VALID_MAIL_PROVIDER_SET.has(candidate)) {
    return candidate as MailProviderId;
  }
  return "cloudflare";
}

function collectDeploymentHosts(env: Pick<Env, "APP_URL">, requestUrl: string): string[] {
  const hosts = new Set<string>();
  for (const candidate of [env.APP_URL, requestUrl]) {
    if (typeof candidate === "string" && candidate.trim().length > 0) {
      try {
        const host = stripTrailingDotsLinear(new URL(candidate).hostname.toLowerCase());
        if (host.length > 0) {
          hosts.add(host);
        }
      } catch {
        // Ignore malformed fallback URL.
      }
    }
  }
  return [...hosts];
}

function isValidRole(value: unknown): value is Role {
  return typeof value === "string" && VALID_ROLE_SET.has(value);
}

function sanitizeUserAgent(raw: string | undefined): string | null {
  if (!raw) {
    return null;
  }
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed.slice(0, 256) : null;
}

// --- Zod Schemas ---

const signupSchema = z
  .object({
    name: z.string().trim().min(1, "Name is required.").max(120),
    email: z.string().trim().min(3).max(254),
    password: z.string().min(1).max(256),
    workspaceName: z.string().trim().min(1).max(120).optional(),
    organizationName: z.string().trim().min(1).max(120).optional(),
    supportEmail: z.string().trim().min(3).max(254).optional(),
    bootstrapToken: z.string().max(256).optional(),
    turnstileToken: z.string().max(4_096).optional(),
    "cf-turnstile-response": z.string().max(4_096).optional(),
  })
  .strict()
  .refine(
    (data) =>
      (typeof data.workspaceName === "string" && data.workspaceName.length > 0) ||
      (typeof data.organizationName === "string" && data.organizationName.length > 0),
    {
      message: "workspaceName is required.",
      path: ["workspaceName"],
    },
  );

const loginSchema = z
  .object({
    email: z.string().trim().min(3).max(254),
    password: z.string().min(1).max(256),
    organizationId: z.string().trim().min(1).max(128).optional(),
    turnstileToken: z.string().max(4_096).optional(),
    "cf-turnstile-response": z.string().max(4_096).optional(),
  })
  .strict();

const forgotPasswordSchema = z
  .object({
    email: z.string().trim().min(3).max(254),
    turnstileToken: z.string().max(4_096).optional(),
    "cf-turnstile-response": z.string().max(4_096).optional(),
  })
  .strict();

const resetPasswordSchema = z
  .object({
    token: z.string().trim().min(8).max(256),
    password: z.string().min(1).max(256).optional(),
    newPassword: z.string().min(1).max(256).optional(),
  })
  .strict()
  .refine(
    (data) =>
      (typeof data.password === "string" && data.password.length > 0) ||
      (typeof data.newPassword === "string" && data.newPassword.length > 0),
    {
      message: "password is required.",
      path: ["password"],
    },
  );

const acceptInvitationSchema = z
  .object({
    token: z.string().trim().min(8).max(256),
    name: z.string().trim().min(1).max(120).optional(),
    password: z.string().min(1).max(256).optional(),
  })
  .strict();

const switchWorkspaceSchema = z
  .object({
    organizationId: z.string().trim().min(1).max(128),
  })
  .strict();

const changePasswordSchema = z
  .object({
    currentPassword: z.string().min(1).max(256),
    newPassword: z.string().min(1).max(256),
  })
  .strict();

// --- DB Row Types ---

interface MembershipWithOrgRow {
  readonly organization_id: string;
  readonly role: string;
  readonly org_name: string;
  readonly org_slug: string;
  readonly org_support_email: string;
}

interface OptionalSignedInUser {
  readonly sessionId: string;
  readonly userId: string;
  readonly email: string;
  readonly name: string;
  readonly avatarUrl: string | null;
}

async function resolveOptionalSignedInSession(
  c: Context<AppEnv>,
): Promise<OptionalSignedInUser | null> {
  const cfg = resolveCookieConfig(c.req.url, c.env.APP_ENV);
  const cookies = parseCookies(c.req.header("cookie"));
  const sessionToken = cookies[cfg.sessionCookieName];
  if (!sessionToken || sessionToken.length === 0) {
    return null;
  }

  const keyring = c.get("keyring");
  const tokenHash = await hashSessionToken(keyring, sessionToken);
  const nowMs = Date.now();

  const row = await c.env.DB.prepare(
    `SELECT
       s.id,
       s.user_id,
       s.csrf_token_hash,
       s.expires_at,
       u.email,
       u.name,
       u.avatar_url,
       u.disabled_at AS user_disabled_at,
       m.disabled_at AS member_disabled_at
     FROM sessions s
     INNER JOIN users u ON u.id = s.user_id
     INNER JOIN organization_memberships m
       ON m.organization_id = s.organization_id AND m.user_id = s.user_id
     WHERE s.token_hash = ?
     LIMIT 1`,
  )
    .bind(tokenHash)
    .first<{
      id: string;
      user_id: string;
      csrf_token_hash: string;
      expires_at: number;
      email: string;
      name: string;
      avatar_url: string | null;
      user_disabled_at: number | null;
      member_disabled_at: number | null;
    }>();

  // Treat expired, invalid, revoked, or disabled HttpOnly cookies as unauthenticated so stale
  // cookies never block invitation acceptance or new-account onboarding.
  if (!row || row.expires_at <= nowMs) {
    return null;
  }

  const valid = isSessionValid({
    state: "active",
    gen: 1,
    userDisabled: row.user_disabled_at !== null,
    memberDisabled: row.member_disabled_at !== null,
  });
  if (!valid) {
    return null;
  }

  // Active session-aware mutation MUST enforce same-origin + server-bound CSRF.
  assertSameOrigin(c.req.raw, c.env);

  const csrfCookie = cookies[cfg.csrfCookieName];
  if (!csrfCookie || csrfCookie.length === 0) {
    throw new ForbiddenError("Missing CSRF token cookie.", ERROR_CODES.INVALID_CSRF);
  }
  const headerCsrf = c.req.header("x-csrf-token");
  if (!headerCsrf || !timingSafeEqualStrings(headerCsrf, csrfCookie)) {
    throw new ForbiddenError("Missing or invalid X-CSRF-Token header.", ERROR_CODES.INVALID_CSRF);
  }

  const computedCsrfHash = await hashCsrfToken(keyring, csrfCookie);
  if (!timingSafeEqualStrings(computedCsrfHash, row.csrf_token_hash)) {
    throw new ForbiddenError(
      "CSRF cookie does not match active session.",
      ERROR_CODES.INVALID_CSRF,
    );
  }

  return {
    sessionId: row.id,
    userId: row.user_id,
    email: row.email,
    name: row.name,
    avatarUrl: row.avatar_url,
  };
}

/**
 * Auth routes sub-app (mount at `/api/auth`).
 */
export function createAuthRoutes(deps?: AuthRoutesDeps): Hono<AppEnv> {
  const router = new Hono<AppEnv>();

  // ---------------------------------------------------------------------------
  // GET /config (public)
  // ---------------------------------------------------------------------------
  router.get("/config", async (c) => {
    const clientIp = c.get("clientIp");
    await checkNativeRateLimit(
      c.env,
      "PUBLIC_RATE_LIMIT",
      await buildRateLimitKey("auth-config:ip", clientIp),
    );

    const deploymentMode = resolveDeploymentMode(c.env.DEPLOYMENT_MODE);
    const turnstileEnabled = isTurnstileEnabled(c.env);
    const turnstileSiteKey = turnstileEnabled ? c.env.TURNSTILE_SITE_KEY!.trim() : null;

    const stateRow = await c.env.DB.prepare(
      "SELECT id FROM system_state WHERE id = 1 LIMIT 1",
    ).first<{ id: number }>();
    const bootstrapped = stateRow !== null;

    const allowSignupsFlag = c.env.ALLOW_SIGNUPS?.trim().toLowerCase();
    let allowSignups: boolean;
    if (allowSignupsFlag === "false") {
      allowSignups = false;
    } else if (deploymentMode === "single_tenant") {
      allowSignups = !bootstrapped;
    } else if (deploymentMode === "invite_only") {
      allowSignups = false;
    } else {
      // multi_tenant requires explicit ALLOW_SIGNUPS="true" (Spec 02 §1.2)
      allowSignups = allowSignupsFlag === "true";
    }

    const allowedInboxDomains = resolveAllowedInboxDomains(c.env);
    const searchEncryptionMode = resolveSearchEncryptionMode(c.env.SEARCH_ENCRYPTION_MODE);

    return c.json(
      {
        deploymentMode,
        bootstrapped,
        allowSignups,
        turnstileSiteKey,
        allowedInboxDomains,
        searchEncryptionMode,
        bootstrapTokenRequired:
          deploymentMode === "single_tenant" &&
          !bootstrapped &&
          typeof c.env.BOOTSTRAP_TOKEN === "string" &&
          c.env.BOOTSTRAP_TOKEN.trim().length > 0,
      },
      200,
    );
  });

  // ---------------------------------------------------------------------------
  // POST /signup (public — atomic single_tenant bootstrap lock)
  // ---------------------------------------------------------------------------
  router.post("/signup", async (c) => {
    const clientIp = c.get("clientIp");
    const requestId = c.get("requestId");
    const keyring = c.get("keyring");

    // 1. Pre-auth rate limiting (native strict + D1 15m & daily windows)
    await checkNativeRateLimit(
      c.env,
      "AUTH_STRICT_RATE_LIMIT",
      await buildRateLimitKey("signup:ip", clientIp),
    );
    await checkD1RateLimit(c.env.DB, {
      key: await buildRateLimitKey("d1:signup:ip:15m", clientIp),
      limit: 15,
      windowMs: FIFTEEN_MINUTES_MS,
    });
    await checkD1RateLimit(c.env.DB, {
      key: await buildRateLimitKey("d1:signup:ip:day", clientIp),
      limit: 30,
      windowMs: ONE_DAY_MS,
    });

    const body = await parseJsonBody(c, signupSchema);

    // 2. Turnstile verification BEFORE DB lookups or PBKDF2
    await verifyTurnstile(c.env, {
      token: body.turnstileToken ?? body["cf-turnstile-response"],
      remoteIp: clientIp,
      expectedAction: "signup",
      fetchFn: deps?.turnstileFetchFn,
    });

    // 3. Deployment mode & signup policy gate
    const deploymentMode = resolveDeploymentMode(c.env.DEPLOYMENT_MODE);
    const allowSignupsFlag = c.env.ALLOW_SIGNUPS?.trim().toLowerCase();

    if (allowSignupsFlag === "false" || deploymentMode === "invite_only") {
      throw new ForbiddenError(
        "Public signups are disabled on this deployment.",
        ERROR_CODES.REGISTRATION_CLOSED,
      );
    }
    if (deploymentMode === "multi_tenant" && allowSignupsFlag !== "true") {
      throw new ForbiddenError(
        "Public signups require ALLOW_SIGNUPS=true in multi-tenant mode.",
        ERROR_CODES.REGISTRATION_CLOSED,
      );
    }

    // 4. Optional timing-safe BOOTSTRAP_TOKEN verification
    const configuredBootstrapToken = c.env.BOOTSTRAP_TOKEN?.trim() ?? "";
    if (deploymentMode === "single_tenant" && configuredBootstrapToken.length > 0) {
      const providedToken = (body.bootstrapToken ?? c.req.header("x-bootstrap-token") ?? "").trim();
      if (
        providedToken.length === 0 ||
        !timingSafeEqualStrings(providedToken, configuredBootstrapToken)
      ) {
        throw new ForbiddenError(
          "Valid bootstrap token is required for initial workspace setup.",
          ERROR_CODES.REGISTRATION_CLOSED,
        );
      }
    }

    // 5. Validate email, password policy (12..128 NFKC), and support inbox domain
    const userEmail = parseEmailParts(body.email).email;
    const normalizedPassword = validatePasswordPolicy(body.password);
    const workspaceName = (body.workspaceName ?? body.organizationName ?? "").trim();
    const allowedDomains = resolveAllowedInboxDomains(c.env);
    const rawSupportEmail = body.supportEmail ?? `support@${allowedDomains[0]!}`;
    const supportInbox = validateInboxEmailAddress(rawSupportEmail, allowedDomains);

    // 6. Fast-path check before PBKDF2 in single_tenant (authoritative lock is atomic PK insert below)
    if (deploymentMode === "single_tenant") {
      const existingState = await c.env.DB.prepare(
        "SELECT id FROM system_state WHERE id = 1 LIMIT 1",
      ).first<{ id: number }>();
      if (existingState !== null) {
        throw new ForbiddenError(
          "Workspace has already been bootstrapped; public signups are disabled.",
          ERROR_CODES.REGISTRATION_CLOSED,
        );
      }
    }

    const passwordHash = await hashPassword(keyring, normalizedPassword);
    const now = Date.now();
    const orgId = generateId(ID_PREFIXES.organization);
    const userId = generateId(ID_PREFIXES.user);
    const inboxId = generateId(ID_PREFIXES.inbox);
    const sessionId = generateId(ID_PREFIXES.session);
    const sessionToken = generateSessionToken();
    const csrfToken = generateCsrfToken();
    const [sessionTokenHash, csrfTokenHash, ipHash] = await Promise.all([
      hashSessionToken(keyring, sessionToken),
      hashCsrfToken(keyring, csrfToken),
      hashRateLimitPart(clientIp),
    ]);
    const expiresAt = now + SESSION_TTL_MS;
    const inboxProvider = resolveDefaultInboxProvider(c.env);
    const deploymentHostsJson = JSON.stringify(collectDeploymentHosts(c.env, c.req.url));
    const userAgent = sanitizeUserAgent(c.req.header("user-agent"));

    const attemptSignupBatch = async (orgSlug: string): Promise<void> => {
      const statements: D1PreparedStatement[] = [
        c.env.DB.prepare(
          `INSERT INTO organizations (id, name, slug, support_email, next_ticket_number, created_at, updated_at)
           VALUES (?, ?, ?, ?, 1001, ?, ?)`,
        ).bind(orgId, workspaceName, orgSlug, supportInbox.email, now, now),
      ];

      if (deploymentMode === "single_tenant") {
        // Atomic singleton bootstrap lock: concurrent signups collide on PRIMARY KEY (id = 1)
        // and roll back the entire D1 batch atomically.
        statements.push(
          c.env.DB.prepare(
            `INSERT INTO system_state (id, bootstrapped_at, primary_org_id, deployment_hosts, updated_at)
             VALUES (1, ?, ?, ?, ?)`,
          ).bind(now, orgId, deploymentHostsJson, now),
        );
      }

      statements.push(
        c.env.DB.prepare(
          `INSERT INTO users (id, email, name, password_hash, avatar_url, disabled_at, last_login_at, created_at, updated_at)
           VALUES (?, ?, ?, ?, NULL, NULL, ?, ?, ?)`,
        ).bind(userId, userEmail, body.name, passwordHash, now, now, now),
        c.env.DB.prepare(
          `INSERT INTO organization_memberships (organization_id, user_id, role, disabled_at, created_at)
           VALUES (?, ?, 'owner', NULL, ?)`,
        ).bind(orgId, userId, now),
        c.env.DB.prepare(
          `INSERT INTO inboxes (id, organization_id, name, email_address, provider, is_default, disabled_at, created_at, updated_at)
           VALUES (?, ?, 'Support', ?, ?, 1, NULL, ?, ?)`,
        ).bind(inboxId, orgId, supportInbox.email, inboxProvider, now, now),
        c.env.DB.prepare(
          `INSERT INTO sessions (id, user_id, organization_id, token_hash, csrf_token_hash, user_agent, ip_hash, expires_at, last_seen_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).bind(
          sessionId,
          userId,
          orgId,
          sessionTokenHash,
          csrfTokenHash,
          userAgent,
          ipHash,
          expiresAt,
          now,
          now,
        ),
        buildActivityLogStatement(c.env.DB, {
          organizationId: orgId,
          actorUserId: userId,
          actorType: "user",
          actorLabel: body.name,
          eventType:
            deploymentMode === "single_tenant" ? "organization.bootstrapped" : "auth.signup",
          entityType: "organization",
          entityId: orgId,
          metadata: { deploymentMode },
          requestId,
          createdAt: now,
        }).statement,
      );

      await c.env.DB.batch(statements);
    };

    let orgSlug = buildOrgSlug(workspaceName);
    try {
      await attemptSignupBatch(orgSlug);
    } catch (err: unknown) {
      if (isUniqueConstraintError(err, "system_state")) {
        throw new ForbiddenError(
          "Workspace has already been bootstrapped; public signups are disabled.",
          ERROR_CODES.REGISTRATION_CLOSED,
        );
      }
      if (isUniqueConstraintError(err, "organizations") && deploymentMode === "multi_tenant") {
        orgSlug = buildOrgSlug(workspaceName, randomSlugSuffix());
        try {
          await attemptSignupBatch(orgSlug);
        } catch (retryErr: unknown) {
          if (isUniqueConstraintError(retryErr, "users")) {
            throw new ConflictError(
              ERROR_CODES.ACCOUNT_EXISTS,
              "An account with this email address already exists.",
            );
          }
          if (isUniqueConstraintError(retryErr, "inboxes")) {
            throw new ConflictError(
              ERROR_CODES.CONFLICT,
              "An active inbox with this support email address already exists.",
            );
          }
          throw retryErr;
        }
      } else if (isUniqueConstraintError(err, "users")) {
        throw new ConflictError(
          ERROR_CODES.ACCOUNT_EXISTS,
          "An account with this email address already exists.",
        );
      } else if (isUniqueConstraintError(err, "inboxes")) {
        throw new ConflictError(
          ERROR_CODES.CONFLICT,
          "An active inbox with this support email address already exists.",
        );
      } else {
        throw err;
      }
    }

    invalidateDeploymentHostsCache();

    applyCookies(c, (headers) => {
      setSessionCookies(headers, {
        sessionToken,
        csrfToken,
        maxAgeSeconds: SESSION_TTL_SECONDS,
        requestUrl: c.req.url,
        appEnv: c.env.APP_ENV,
      });
    });

    return c.json(
      {
        user: {
          id: userId,
          email: userEmail,
          name: body.name,
          avatarUrl: null,
        },
        organization: {
          id: orgId,
          name: workspaceName,
          slug: orgSlug,
          supportEmail: supportInbox.email,
        },
        role: "owner" as const,
        inbox: {
          id: inboxId,
          name: "Support",
          emailAddress: supportInbox.email,
          provider: inboxProvider,
          isDefault: true,
        },
      },
      201,
    );
  });

  // ---------------------------------------------------------------------------
  // POST /login (public — same-origin, IP rate-limited before body read, timing-equalized)
  // ---------------------------------------------------------------------------
  router.post("/login", async (c) => {
    const clientIp = c.get("clientIp");
    const requestId = c.get("requestId");
    const keyring = c.get("keyring");

    // Pre-body Origin check & IP rate limits (M7: never read untrusted body before IP throttle).
    assertSameOrigin(c.req.raw, c.env);

    await checkNativeRateLimit(
      c.env,
      "AUTH_RATE_LIMIT",
      await buildRateLimitKey("login:ip", clientIp),
    );
    await checkD1RateLimit(c.env.DB, {
      key: await buildRateLimitKey("d1:login:ip:15m", clientIp),
      limit: 40,
      windowMs: FIFTEEN_MINUTES_MS,
    });

    const body = await parseJsonBody(c, loginSchema);
    const normalizedEmail = normalizeEmail(body.email);

    // Spec 02 §4.4 email-keyed throttles (IP-email + global 15m per-account counter)
    await checkNativeRateLimit(
      c.env,
      "AUTH_STRICT_RATE_LIMIT",
      await buildRateLimitKey("login:ip-email", clientIp, normalizedEmail),
    );
    await checkD1RateLimit(c.env.DB, {
      key: await buildRateLimitKey("d1:login:email:15m", normalizedEmail),
      limit: 20,
      windowMs: FIFTEEN_MINUTES_MS,
    });

    await verifyTurnstile(c.env, {
      token: body.turnstileToken ?? body["cf-turnstile-response"],
      remoteIp: clientIp,
      expectedAction: "login",
      fetchFn: deps?.turnstileFetchFn,
    });

    const user = await c.env.DB.prepare(
      `SELECT id, email, name, password_hash, avatar_url, disabled_at
       FROM users
       WHERE lower(email) = ?
       LIMIT 1`,
    )
      .bind(normalizedEmail)
      .first<{
        id: string;
        email: string;
        name: string;
        password_hash: string;
        avatar_url: string | null;
        disabled_at: number | null;
      }>();

    // Always execute full PBKDF2-100k derivation for timing equalization even if unknown/disabled.
    const passwordOk = await verifyPasswordOrDecoy(
      keyring,
      body.password,
      user?.password_hash ?? null,
    );

    if (!user || !passwordOk || user.disabled_at !== null) {
      throw new UnauthorizedError("Invalid email or password.", ERROR_CODES.INVALID_CREDENTIALS);
    }

    const membershipResult = await c.env.DB.prepare(
      `SELECT
         m.organization_id,
         m.role,
         o.name AS org_name,
         o.slug AS org_slug,
         o.support_email AS org_support_email
       FROM organization_memberships m
       INNER JOIN organizations o ON o.id = m.organization_id
       WHERE m.user_id = ? AND m.disabled_at IS NULL
       ORDER BY m.created_at ASC, m.organization_id ASC
       LIMIT 50`,
    )
      .bind(user.id)
      .all<MembershipWithOrgRow>();

    const activeMemberships = membershipResult.results.filter((m) => isValidRole(m.role));
    if (activeMemberships.length === 0) {
      throw new UnauthorizedError("Invalid email or password.", ERROR_CODES.INVALID_CREDENTIALS);
    }

    let selected = activeMemberships[0]!;
    if (body.organizationId) {
      const matched = activeMemberships.find((m) => m.organization_id === body.organizationId);
      if (matched) {
        selected = matched;
      }
    }

    const now = Date.now();
    const sessionId = generateId(ID_PREFIXES.session);
    const sessionToken = generateSessionToken();
    const csrfToken = generateCsrfToken();
    const [sessionTokenHash, csrfTokenHash, ipHash] = await Promise.all([
      hashSessionToken(keyring, sessionToken),
      hashCsrfToken(keyring, csrfToken),
      hashRateLimitPart(clientIp),
    ]);
    const expiresAt = now + SESSION_TTL_MS;
    const userAgent = sanitizeUserAgent(c.req.header("user-agent"));

    await c.env.DB.batch([
      c.env.DB.prepare(
        `INSERT INTO sessions (id, user_id, organization_id, token_hash, csrf_token_hash, user_agent, ip_hash, expires_at, last_seen_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(
        sessionId,
        user.id,
        selected.organization_id,
        sessionTokenHash,
        csrfTokenHash,
        userAgent,
        ipHash,
        expiresAt,
        now,
        now,
      ),
      c.env.DB.prepare("UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?").bind(
        now,
        now,
        user.id,
      ),
      buildActivityLogStatement(c.env.DB, {
        organizationId: selected.organization_id,
        actorUserId: user.id,
        actorType: "user",
        actorLabel: user.name,
        eventType: "auth.login",
        entityType: "user",
        entityId: user.id,
        metadata: {},
        requestId,
        createdAt: now,
      }).statement,
    ]);

    applyCookies(c, (headers) => {
      setSessionCookies(headers, {
        sessionToken,
        csrfToken,
        maxAgeSeconds: SESSION_TTL_SECONDS,
        requestUrl: c.req.url,
        appEnv: c.env.APP_ENV,
      });
    });

    return c.json(
      {
        user: {
          id: user.id,
          email: user.email,
          name: user.name,
          avatarUrl: user.avatar_url,
        },
        organization: {
          id: selected.organization_id,
          name: selected.org_name,
          slug: selected.org_slug,
          supportEmail: selected.org_support_email,
        },
        role: selected.role as Role,
        memberships: activeMemberships.map((m) => ({
          organizationId: m.organization_id,
          organizationName: m.org_name,
          organizationSlug: m.org_slug,
          role: m.role as Role,
        })),
      },
      200,
    );
  });

  // ---------------------------------------------------------------------------
  // POST /forgot-password (public — strictly enumeration-safe, IP rate-limited pre-body)
  // ---------------------------------------------------------------------------
  router.post("/forgot-password", async (c) => {
    const clientIp = c.get("clientIp");
    const keyring = c.get("keyring");
    const waitUntil = c.get("waitUntil");

    // Pre-body IP rate limits (M7).
    await checkNativeRateLimit(
      c.env,
      "AUTH_STRICT_RATE_LIMIT",
      await buildRateLimitKey("forgot:ip", clientIp),
    );
    await checkD1RateLimit(c.env.DB, {
      key: await buildRateLimitKey("d1:forgot:ip:day", clientIp),
      limit: 20,
      windowMs: ONE_DAY_MS,
    });

    const body = await parseJsonBody(c, forgotPasswordSchema);
    const normalizedEmail = parseEmailParts(body.email).email;

    await checkD1RateLimit(c.env.DB, {
      key: await buildRateLimitKey("d1:forgot:email:15m", normalizedEmail),
      limit: 3,
      windowMs: FIFTEEN_MINUTES_MS,
    });
    await checkD1RateLimit(c.env.DB, {
      key: await buildRateLimitKey("d1:forgot:email:day", normalizedEmail),
      limit: 10,
      windowMs: ONE_DAY_MS,
    });

    await verifyTurnstile(c.env, {
      token: body.turnstileToken ?? body["cf-turnstile-response"],
      remoteIp: clientIp,
      expectedAction: "forgot_password",
      fetchFn: deps?.turnstileFetchFn,
    });

    const user = await c.env.DB.prepare(
      `SELECT id, email, name, disabled_at
       FROM users
       WHERE lower(email) = ?
       LIMIT 1`,
    )
      .bind(normalizedEmail)
      .first<{
        id: string;
        email: string;
        name: string;
        disabled_at: number | null;
      }>();

    if (user && user.disabled_at === null) {
      const now = Date.now();
      const tokenId = generateId(ID_PREFIXES.passwordResetToken);
      const rawToken = generateOneTimeToken();
      const tokenHash = await hashInviteOrResetToken(keyring, "reset", rawToken);
      const expiresAt = now + PASSWORD_RESET_TTL_MS;

      await c.env.DB.prepare(
        `INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, used_at, created_at)
         VALUES (?, ?, ?, ?, NULL, ?)`,
      )
        .bind(tokenId, user.id, tokenHash, expiresAt, now)
        .run();

      const sendSystemMail = deps?.sendSystemMail;
      if (sendSystemMail) {
        const appUrl = resolveCanonicalAppUrl(c.env, c.req.url);
        const resetUrl = `${appUrl}/reset-password?token=${encodeURIComponent(rawToken)}`;
        const mailMessage: SystemMailMessage = {
          kind: "password_reset",
          to: user.email,
          subject: "Reset your Rezolv password",
          text: `We received a request to reset your password. Use the link below within 30 minutes:\n\n${resetUrl}\n\nIf you did not request this, you can safely ignore this email.`,
          idempotencyKey: tokenId,
        };
        waitUntil(
          Promise.resolve()
            .then(() => sendSystemMail(c.env, c.env.DB, mailMessage))
            .catch((err: unknown) => {
              console.error(
                sanitizeLogPayload({
                  event: "password_reset_mail_dispatch_failed",
                  tokenId,
                  error: err,
                }),
              );
            }),
        );
      }
    }

    // Enumeration-safe: identical response regardless of account existence or mail transport status.
    return c.json({ ok: true }, 200);
  });

  // ---------------------------------------------------------------------------
  // POST /reset-password (public — atomic single-use claim + session purge)
  // ---------------------------------------------------------------------------
  router.post("/reset-password", async (c) => {
    const clientIp = c.get("clientIp");
    const requestId = c.get("requestId");
    const keyring = c.get("keyring");

    await checkNativeRateLimit(
      c.env,
      "AUTH_STRICT_RATE_LIMIT",
      await buildRateLimitKey("token-redeem:ip", clientIp),
    );

    const body = await parseJsonBody(c, resetPasswordSchema);
    const rawNewPassword = body.password ?? body.newPassword ?? "";
    const validatedPassword = validatePasswordPolicy(rawNewPassword);

    const now = Date.now();
    const tokenHash = await hashInviteOrResetToken(keyring, "reset", body.token);

    // Atomic single-use claim eliminates TOCTOU replay.
    const claimed = await c.env.DB.prepare(
      `UPDATE password_reset_tokens
       SET used_at = ?
       WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
       RETURNING id, user_id`,
    )
      .bind(now, tokenHash, now)
      .all<{ id: string; user_id: string }>();

    if (claimed.results.length !== 1 || getChangedRowCount(claimed) !== 1) {
      throw new ValidationError("Password reset token is invalid or has expired.");
    }

    const claimedRow = claimed.results[0]!;
    const user = await c.env.DB.prepare(
      "SELECT id, name, disabled_at FROM users WHERE id = ? LIMIT 1",
    )
      .bind(claimedRow.user_id)
      .first<{ id: string; name: string; disabled_at: number | null }>();

    if (!user || user.disabled_at !== null) {
      // Still purge sibling reset tokens & sessions for defense-in-depth.
      await c.env.DB.batch([
        c.env.DB.prepare(
          "UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
        ).bind(now, claimedRow.user_id),
        c.env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(claimedRow.user_id),
      ]);
      throw new ForbiddenError("Account is disabled.");
    }

    const passwordHash = await hashPassword(keyring, validatedPassword);
    const anyMembership = await c.env.DB.prepare(
      "SELECT organization_id FROM organization_memberships WHERE user_id = ? ORDER BY created_at ASC LIMIT 1",
    )
      .bind(user.id)
      .first<{ organization_id: string }>();

    const statements: D1PreparedStatement[] = [
      c.env.DB.prepare(
        "UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
      ).bind(now, user.id),
      c.env.DB.prepare("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?").bind(
        passwordHash,
        now,
        user.id,
      ),
      c.env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id),
    ];

    if (anyMembership) {
      statements.push(
        buildActivityLogStatement(c.env.DB, {
          organizationId: anyMembership.organization_id,
          actorUserId: user.id,
          actorType: "user",
          actorLabel: user.name,
          eventType: "auth.password_reset",
          entityType: "user",
          entityId: user.id,
          metadata: { reviewApiKeysRecommended: true },
          requestId,
          createdAt: now,
        }).statement,
      );
    }

    await c.env.DB.batch(statements);

    return c.json({ ok: true }, 200);
  });

  // ---------------------------------------------------------------------------
  // GET /invitations/:token (public — PII-safe invite preview)
  // ---------------------------------------------------------------------------
  router.get("/invitations/:token", async (c) => {
    const clientIp = c.get("clientIp");
    const keyring = c.get("keyring");

    await checkNativeRateLimit(
      c.env,
      "PUBLIC_RATE_LIMIT",
      await buildRateLimitKey("invite-preview:ip", clientIp),
    );

    const rawToken = c.req.param("token").trim();
    if (rawToken.length < 8 || rawToken.length > 256) {
      throw new NotFoundError("Invitation not found.");
    }

    const tokenHash = await hashInviteOrResetToken(keyring, "invite", rawToken);
    const row = await c.env.DB.prepare(
      `SELECT
         i.email,
         i.role,
         i.expires_at,
         i.accepted_at,
         o.name AS organization_name
       FROM organization_invitations i
       INNER JOIN organizations o ON o.id = i.organization_id
       WHERE i.token_hash = ?
       LIMIT 1`,
    )
      .bind(tokenHash)
      .first<{
        email: string;
        role: string;
        expires_at: number;
        accepted_at: number | null;
        organization_name: string;
      }>();

    if (!row) {
      throw new NotFoundError("Invitation not found.");
    }

    const now = Date.now();
    return c.json(
      {
        organizationName: row.organization_name,
        role: row.role as InviteRole,
        maskedEmail: maskEmail(row.email),
        expiresAt: row.expires_at,
        expired: row.expires_at <= now,
        accepted: row.accepted_at !== null,
      },
      200,
    );
  });

  // ---------------------------------------------------------------------------
  // POST /accept-invitation (public/session-aware — atomic single-use claim)
  // ---------------------------------------------------------------------------
  router.post("/accept-invitation", async (c) => {
    const clientIp = c.get("clientIp");
    const requestId = c.get("requestId");
    const keyring = c.get("keyring");

    await checkNativeRateLimit(
      c.env,
      "AUTH_STRICT_RATE_LIMIT",
      await buildRateLimitKey("token-redeem:ip", clientIp),
    );

    const body = await parseJsonBody(c, acceptInvitationSchema);
    const signedInUser = await resolveOptionalSignedInSession(c);

    const now = Date.now();
    const tokenHash = await hashInviteOrResetToken(keyring, "invite", body.token);

    // Pre-read invitation so account/password/wrong-account errors never prematurely burn `accepted_at`.
    const invite = await c.env.DB.prepare(
      `SELECT
         i.id,
         i.organization_id,
         i.email,
         i.role,
         i.expires_at,
         i.accepted_at,
         o.name AS org_name,
         o.slug AS org_slug,
         o.support_email AS org_support_email
       FROM organization_invitations i
       INNER JOIN organizations o ON o.id = i.organization_id
       WHERE i.token_hash = ?
       LIMIT 1`,
    )
      .bind(tokenHash)
      .first<{
        id: string;
        organization_id: string;
        email: string;
        role: string;
        expires_at: number;
        accepted_at: number | null;
        org_name: string;
        org_slug: string;
        org_support_email: string;
      }>();

    if (!invite) {
      throw new NotFoundError("Invitation not found.");
    }
    if (invite.accepted_at !== null || invite.expires_at <= now) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        "Invitation has already been accepted or has expired.",
      );
    }
    if (invite.role !== "admin" && invite.role !== "agent") {
      throw new ForbiddenError("Invitation carries an invalid role.");
    }

    const inviteEmail = normalizeEmail(invite.email);

    // If signed in, enforce exact email match before claiming token.
    if (signedInUser !== null && normalizeEmail(signedInUser.email) !== inviteEmail) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        "You are signed in as a different account than this invitation.",
        { reason: "wrong_account" },
      );
    }

    const existingUser = await c.env.DB.prepare(
      `SELECT id, email, name, avatar_url, disabled_at
       FROM users
       WHERE lower(email) = ?
       LIMIT 1`,
    )
      .bind(inviteEmail)
      .first<{
        id: string;
        email: string;
        name: string;
        avatar_url: string | null;
        disabled_at: number | null;
      }>();

    let resolvedUser: {
      readonly id: string;
      readonly email: string;
      readonly name: string;
      readonly avatarUrl: string | null;
      readonly isNew: boolean;
      readonly passwordHash?: string;
    };

    if (signedInUser !== null) {
      resolvedUser = {
        id: signedInUser.userId,
        email: signedInUser.email,
        name: signedInUser.name,
        avatarUrl: signedInUser.avatarUrl,
        isNew: false,
      };
    } else if (existingUser !== null) {
      // Spec 02 §2.5 & B1: Existing accounts MUST sign in first — never verify passwords on
      // /accept-invitation (prevents unthrottled password oracle).
      throw new ConflictError(
        ERROR_CODES.ACCOUNT_EXISTS,
        "An account with this email already exists. Please sign in first to accept this invitation.",
      );
    } else {
      const displayName = body.name?.trim() ?? "";
      if (displayName.length === 0) {
        throw new ValidationError("Name is required to create your account.");
      }
      if (!body.password) {
        throw new ValidationError("Password is required to create your account.");
      }
      const validatedPassword = validatePasswordPolicy(body.password);
      const passwordHash = await hashPassword(keyring, validatedPassword);
      resolvedUser = {
        id: generateId(ID_PREFIXES.user),
        email: inviteEmail,
        name: displayName,
        avatarUrl: null,
        isNew: true,
        passwordHash,
      };
    }

    // B1: NEVER mutate or clear `disabled_at` on an existing `organization_memberships` row!
    // Re-enabling a disabled member is ONLY allowed via PATCH /api/organization/members/:userId.
    if (!resolvedUser.isNew) {
      const existingMembership = await c.env.DB.prepare(
        `SELECT role, disabled_at
         FROM organization_memberships
         WHERE organization_id = ? AND user_id = ?
         LIMIT 1`,
      )
        .bind(invite.organization_id, resolvedUser.id)
        .first<{ role: string; disabled_at: number | null }>();

      if (existingMembership !== null) {
        if (existingMembership.disabled_at !== null) {
          throw new ForbiddenError(
            "Your membership in this workspace is disabled. Contact a workspace administrator.",
          );
        }
        throw new ConflictError(
          ERROR_CODES.CONFLICT,
          "You are already a member of this workspace.",
        );
      }
    }

    // Atomic single-use claim: strictly enforces `meta.changes === 1`.
    const claimed = await c.env.DB.prepare(
      `UPDATE organization_invitations
       SET accepted_at = ?
       WHERE token_hash = ? AND accepted_at IS NULL AND expires_at > ?
       RETURNING id, organization_id, email, role`,
    )
      .bind(now, tokenHash, now)
      .all<{ id: string; organization_id: string; email: string; role: string }>();

    if (claimed.results.length !== 1 || getChangedRowCount(claimed) !== 1) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        "Invitation has already been accepted or has expired.",
      );
    }

    const effectiveRole: Role = invite.role;
    const sessionId = generateId(ID_PREFIXES.session);
    const sessionToken = generateSessionToken();
    const csrfToken = generateCsrfToken();
    const [sessionTokenHash, csrfTokenHash, ipHash] = await Promise.all([
      hashSessionToken(keyring, sessionToken),
      hashCsrfToken(keyring, csrfToken),
      hashRateLimitPart(clientIp),
    ]);
    const expiresAt = now + SESSION_TTL_MS;
    const userAgent = sanitizeUserAgent(c.req.header("user-agent"));

    const batchStatements: D1PreparedStatement[] = [];
    if (resolvedUser.isNew) {
      batchStatements.push(
        c.env.DB.prepare(
          `INSERT INTO users (id, email, name, password_hash, avatar_url, disabled_at, last_login_at, created_at, updated_at)
           VALUES (?, ?, ?, ?, NULL, NULL, ?, ?, ?)`,
        ).bind(
          resolvedUser.id,
          resolvedUser.email,
          resolvedUser.name,
          resolvedUser.passwordHash!,
          now,
          now,
          now,
        ),
      );
    } else {
      batchStatements.push(
        c.env.DB.prepare("UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?").bind(
          now,
          now,
          resolvedUser.id,
        ),
      );
    }

    // Plain INSERT (never ON CONFLICT DO UPDATE) so invitations can NEVER modify an existing
    // or disabled membership row even under concurrent races.
    batchStatements.push(
      c.env.DB.prepare(
        `INSERT INTO organization_memberships (organization_id, user_id, role, disabled_at, created_at)
         VALUES (?, ?, ?, NULL, ?)`,
      ).bind(invite.organization_id, resolvedUser.id, effectiveRole, now),
      c.env.DB.prepare(
        `INSERT INTO sessions (id, user_id, organization_id, token_hash, csrf_token_hash, user_agent, ip_hash, expires_at, last_seen_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(
        sessionId,
        resolvedUser.id,
        invite.organization_id,
        sessionTokenHash,
        csrfTokenHash,
        userAgent,
        ipHash,
        expiresAt,
        now,
        now,
      ),
      buildActivityLogStatement(c.env.DB, {
        organizationId: invite.organization_id,
        actorUserId: resolvedUser.id,
        actorType: "user",
        actorLabel: resolvedUser.name,
        eventType: "invitation.accepted",
        entityType: "invitation",
        entityId: invite.id,
        metadata: { role: effectiveRole },
        requestId,
        createdAt: now,
      }).statement,
    );

    try {
      await c.env.DB.batch(batchStatements);
    } catch (err: unknown) {
      if (resolvedUser.isNew && isUniqueConstraintError(err, "users")) {
        // Restore invitation if user creation raced with concurrent signup of the same email.
        await c.env.DB.prepare(
          "UPDATE organization_invitations SET accepted_at = NULL WHERE id = ? AND accepted_at = ?",
        )
          .bind(invite.id, now)
          .run();
        throw new ConflictError(
          ERROR_CODES.ACCOUNT_EXISTS,
          "An account with this email already exists. Please sign in to accept this invitation.",
        );
      }
      if (isUniqueConstraintError(err, "organization_memberships")) {
        throw new ConflictError(
          ERROR_CODES.CONFLICT,
          "This account already has a membership in this workspace.",
        );
      }
      throw err;
    }

    applyCookies(c, (headers) => {
      setSessionCookies(headers, {
        sessionToken,
        csrfToken,
        maxAgeSeconds: SESSION_TTL_SECONDS,
        requestUrl: c.req.url,
        appEnv: c.env.APP_ENV,
      });
    });

    return c.json(
      {
        user: {
          id: resolvedUser.id,
          email: resolvedUser.email,
          name: resolvedUser.name,
          avatarUrl: resolvedUser.avatarUrl,
        },
        organization: {
          id: invite.organization_id,
          name: invite.org_name,
          slug: invite.org_slug,
          supportEmail: invite.org_support_email,
        },
        role: effectiveRole,
      },
      200,
    );
  });

  // ---------------------------------------------------------------------------
  // Session-authenticated routes (requireSessionAuth)
  // ---------------------------------------------------------------------------

  router.get("/me", requireSessionAuth, async (c) => {
    const principal = requirePrincipal(c);
    const session = requireSession(c);

    const [orgRow, membershipsResult] = await Promise.all([
      c.env.DB.prepare(
        "SELECT id, name, slug, support_email FROM organizations WHERE id = ? LIMIT 1",
      )
        .bind(principal.organizationId)
        .first<{ id: string; name: string; slug: string; support_email: string }>(),
      c.env.DB.prepare(
        `SELECT
           m.organization_id,
           m.role,
           o.name AS org_name,
           o.slug AS org_slug,
           o.support_email AS org_support_email
         FROM organization_memberships m
         INNER JOIN organizations o ON o.id = m.organization_id
         WHERE m.user_id = ? AND m.disabled_at IS NULL
         ORDER BY m.created_at ASC, m.organization_id ASC
         LIMIT 50`,
      )
        .bind(session.userId)
        .all<MembershipWithOrgRow>(),
    ]);

    if (!orgRow) {
      throw new UnauthorizedError("Workspace not found for active session.");
    }

    return c.json(
      {
        user: {
          id: session.userId,
          email: session.userEmail,
          name: session.userName,
          avatarUrl: session.userAvatarUrl,
        },
        organization: {
          id: orgRow.id,
          name: orgRow.name,
          slug: orgRow.slug,
          supportEmail: orgRow.support_email,
        },
        role: principal.role,
        memberships: membershipsResult.results
          .filter((m) => isValidRole(m.role))
          .map((m) => ({
            organizationId: m.organization_id,
            organizationName: m.org_name,
            organizationSlug: m.org_slug,
            role: m.role as Role,
          })),
        deploymentMode: resolveDeploymentMode(c.env.DEPLOYMENT_MODE),
        searchEncryptionMode: resolveSearchEncryptionMode(c.env.SEARCH_ENCRYPTION_MODE),
      },
      200,
    );
  });

  router.post("/logout", requireSessionAuth, async (c) => {
    const principal = requirePrincipal(c);
    const session = requireSession(c);
    const requestId = c.get("requestId");

    await c.env.DB.prepare("DELETE FROM sessions WHERE id = ? AND user_id = ?")
      .bind(session.id, session.userId)
      .run();

    await recordActivity(c.env.DB, {
      organizationId: principal.organizationId,
      actorUserId: session.userId,
      actorType: "user",
      actorLabel: session.userName,
      eventType: "auth.logout",
      entityType: "session",
      entityId: session.id,
      metadata: {},
      requestId,
    });

    applyCookies(c, (headers) => {
      clearSessionCookies(headers, {
        requestUrl: c.req.url,
        appEnv: c.env.APP_ENV,
      });
    });

    return c.json({ ok: true }, 200);
  });

  router.post("/switch-workspace", requireSessionAuth, async (c) => {
    const session = requireSession(c);
    const keyring = c.get("keyring");
    const requestId = c.get("requestId");

    await checkNativeRateLimit(c.env, "WRITE_RATE_LIMIT", `switch-ws:${session.userId}`);

    const body = await parseJsonBody(c, switchWorkspaceSchema);

    const target = await c.env.DB.prepare(
      `SELECT
         m.organization_id,
         m.role,
         o.name AS org_name,
         o.slug AS org_slug,
         o.support_email AS org_support_email
       FROM organization_memberships m
       INNER JOIN organizations o ON o.id = m.organization_id
       WHERE m.user_id = ? AND m.organization_id = ? AND m.disabled_at IS NULL
       LIMIT 1`,
    )
      .bind(session.userId, body.organizationId)
      .first<MembershipWithOrgRow>();

    if (!target || !isValidRole(target.role)) {
      throw new ForbiddenError("You do not have an active membership in that workspace.");
    }

    const now = Date.now();
    const newSessionToken = generateSessionToken();
    const newCsrfToken = generateCsrfToken();
    const [newSessionTokenHash, newCsrfTokenHash] = await Promise.all([
      hashSessionToken(keyring, newSessionToken),
      hashCsrfToken(keyring, newCsrfToken),
    ]);
    const expiresAt = now + SESSION_TTL_MS;

    const batchResults = await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE sessions
         SET organization_id = ?, token_hash = ?, csrf_token_hash = ?, last_seen_at = ?, expires_at = ?
         WHERE id = ? AND user_id = ?`,
      ).bind(
        target.organization_id,
        newSessionTokenHash,
        newCsrfTokenHash,
        now,
        expiresAt,
        session.id,
        session.userId,
      ),
      buildActivityLogStatement(c.env.DB, {
        organizationId: target.organization_id,
        actorUserId: session.userId,
        actorType: "user",
        actorLabel: session.userName,
        eventType: "auth.workspace_switched",
        entityType: "organization",
        entityId: target.organization_id,
        metadata: { fromOrganizationId: session.organizationId },
        requestId,
        createdAt: now,
      }).statement,
    ]);

    assertSingleRowChanged(
      batchResults[0],
      () => new UnauthorizedError("Session is no longer active."),
    );

    applyCookies(c, (headers) => {
      setSessionCookies(headers, {
        sessionToken: newSessionToken,
        csrfToken: newCsrfToken,
        maxAgeSeconds: SESSION_TTL_SECONDS,
        requestUrl: c.req.url,
        appEnv: c.env.APP_ENV,
      });
    });

    return c.json(
      {
        organization: {
          id: target.organization_id,
          name: target.org_name,
          slug: target.org_slug,
          supportEmail: target.org_support_email,
        },
        role: target.role,
      },
      200,
    );
  });

  router.post("/change-password", requireSessionAuth, async (c) => {
    const principal = requirePrincipal(c);
    const session = requireSession(c);
    const keyring = c.get("keyring");
    const requestId = c.get("requestId");

    await checkNativeRateLimit(c.env, "AUTH_STRICT_RATE_LIMIT", `change-pw:${session.userId}`);

    const body = await parseJsonBody(c, changePasswordSchema);
    const validatedNewPassword = validatePasswordPolicy(body.newPassword);

    const userRow = await c.env.DB.prepare(
      "SELECT password_hash, disabled_at FROM users WHERE id = ? LIMIT 1",
    )
      .bind(session.userId)
      .first<{ password_hash: string; disabled_at: number | null }>();

    const currentPasswordOk = await verifyPasswordOrDecoy(
      keyring,
      body.currentPassword,
      userRow?.password_hash ?? null,
    );

    if (!userRow || userRow.disabled_at !== null || !currentPasswordOk) {
      // Uses `invalid_credentials` (never `unauthenticated`) so SPA does not force logout on typo.
      throw new UnauthorizedError(
        "Current password is incorrect.",
        ERROR_CODES.INVALID_CREDENTIALS,
      );
    }

    const now = Date.now();
    const newPasswordHash = await hashPassword(keyring, validatedNewPassword);
    const newSessionToken = generateSessionToken();
    const newCsrfToken = generateCsrfToken();
    const [newSessionTokenHash, newCsrfTokenHash] = await Promise.all([
      hashSessionToken(keyring, newSessionToken),
      hashCsrfToken(keyring, newCsrfToken),
    ]);
    const expiresAt = now + SESSION_TTL_MS;

    const batchResults = await c.env.DB.batch([
      c.env.DB.prepare("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?").bind(
        newPasswordHash,
        now,
        session.userId,
      ),
      c.env.DB.prepare("DELETE FROM sessions WHERE user_id = ? AND id <> ?").bind(
        session.userId,
        session.id,
      ),
      c.env.DB.prepare(
        `UPDATE sessions
         SET token_hash = ?, csrf_token_hash = ?, last_seen_at = ?, expires_at = ?
         WHERE id = ? AND user_id = ?`,
      ).bind(newSessionTokenHash, newCsrfTokenHash, now, expiresAt, session.id, session.userId),
      c.env.DB.prepare(
        "UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
      ).bind(now, session.userId),
      buildActivityLogStatement(c.env.DB, {
        organizationId: principal.organizationId,
        actorUserId: session.userId,
        actorType: "user",
        actorLabel: session.userName,
        eventType: "auth.password_changed",
        entityType: "user",
        entityId: session.userId,
        metadata: {},
        requestId,
        createdAt: now,
      }).statement,
    ]);

    assertSingleRowChanged(
      batchResults[2],
      () => new UnauthorizedError("Session is no longer active."),
    );

    applyCookies(c, (headers) => {
      setSessionCookies(headers, {
        sessionToken: newSessionToken,
        csrfToken: newCsrfToken,
        maxAgeSeconds: SESSION_TTL_SECONDS,
        requestUrl: c.req.url,
        appEnv: c.env.APP_ENV,
      });
    });

    return c.json({ ok: true }, 200);
  });

  return router;
}
