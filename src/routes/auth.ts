// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context } from "hono";
import * as z from "zod";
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
  utf8Decode,
  validatePasswordPolicy,
  verifyPasswordOrDecoy,
} from "../crypto";
import {
  assertSingleRowChanged,
  collectErrorMessages,
  isUniqueConstraintError,
} from "../db/d1-helpers";
import { resolveDeploymentMode, type Env } from "../env";
import {
  assertSameOrigin,
  buildRateLimitKey,
  checkD1RateLimit,
  checkNativeRateLimit,
  clearSessionCookies,
  hashRateLimitPart,
  invalidateDeploymentHostsCache,
  isTurnstileEnabled,
  requirePrincipal,
  requireSession,
  requireSessionAuth,
  resolveOptionalSession,
  setSessionCookies,
  verifyTurnstile,
  type AppEnv,
  type RateLimitBindingName,
  type SessionRecord,
} from "../middleware";
import { readBodyWithByteLimit } from "../repos";
import { stripTrailingDotsLinear } from "../security";
import { buildActivityLogStatement } from "../services/primitives";
import {
  ConflictError,
  ERROR_CODES,
  ForbiddenError,
  NotFoundError,
  PayloadTooLargeError,
  UnauthorizedError,
  ValidationError,
  type AppError,
} from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import {
  isRole,
  MAIL_PROVIDERS,
  type InviteRole,
  type MailProviderId,
  type Role,
  type SystemMailKind,
} from "../shared/types";

const SESSION_TTL_SECONDS = 14 * 24 * 60 * 60; // 14 days
const SESSION_TTL_MS = SESSION_TTL_SECONDS * 1_000;
export const PASSWORD_RESET_TTL_MS = 30 * 60 * 1_000; // 30 minutes (Spec 02 §2.5)
export const INVITATION_TTL_MS = 7 * 24 * 60 * 60 * 1_000; // 7 days

const MAX_AUTH_JSON_BODY_BYTES = 64 * 1024;
const FIFTEEN_MINUTES_MS = 15 * 60_000;
export const ONE_DAY_MS = 24 * 60 * 60_000;

const EMAIL_LOCAL_RE = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$/;
const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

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

/** Whether the deployment accepts signups at all; single_tenant still closes after bootstrap. */
function acceptsSignups(env: Pick<Env, "ALLOW_SIGNUPS" | "DEPLOYMENT_MODE">): boolean {
  const flag = env.ALLOW_SIGNUPS?.trim().toLowerCase();
  switch (resolveDeploymentMode(env.DEPLOYMENT_MODE)) {
    case "single_tenant":
      return flag !== "false";
    case "invite_only":
      return false;
    case "multi_tenant":
      // Requires explicit ALLOW_SIGNUPS="true" (Spec 02 §1.2)
      return flag === "true";
  }
}

function isValidDomainHostname(domain: string): boolean {
  const labels = domain.split(".");
  return (
    domain.length <= 253 &&
    labels.length >= 2 &&
    labels.every((label) => DOMAIN_LABEL_RE.test(label))
  );
}

function hostnameOf(url: string | undefined): string {
  return stripTrailingDotsLinear(URL.parse(url ?? "")?.hostname ?? "");
}

/**
 * Resolves the canonical lowercase allow-list of permitted inbox domains from
 * `ALLOWED_INBOX_DOMAINS`, falling back to `APP_URL`'s hostname and finally `rezolv.help`.
 */
export function resolveAllowedInboxDomains(
  env: Pick<Env, "ALLOWED_INBOX_DOMAINS" | "APP_URL">,
): string[] {
  const configured = (env.ALLOWED_INBOX_DOMAINS ?? "")
    .split(",")
    .map((entry) => stripTrailingDotsLinear(entry.trim().toLowerCase()))
    .filter(isValidDomainHostname);
  if (configured.length > 0) {
    return [...new Set(configured)];
  }
  const appHost = hostnameOf(env.APP_URL);
  return [isValidDomainHostname(appHost) ? appHost : "rezolv.help"];
}

/**
 * Resolves canonical origin URL (no trailing slash) used in reset/invitation links.
 */
export function resolveCanonicalAppUrl(env: Pick<Env, "APP_URL">, requestUrl?: string): string {
  for (const candidate of [env.APP_URL, requestUrl]) {
    const parsed = URL.parse(candidate ?? "");
    if (parsed?.protocol === "https:" || parsed?.protocol === "http:") {
      return parsed.origin;
    }
  }
  return "https://rezolv.help";
}

function normalizeEmail(raw: string): string {
  return raw.trim().normalize("NFKC").toLowerCase();
}

export function parseEmailParts(raw: string): ParsedInboxAddress {
  const email = normalizeEmail(raw);
  const [localPart = "", rawDomain = "", ...rest] = email.split("@");
  const domain = stripTrailingDotsLinear(rawDomain);
  if (
    email.length > 254 ||
    rest.length > 0 ||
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
function maskEmail(email: string): string {
  const [local = "", domain = ""] = normalizeEmail(email).split("@");
  const [firstLabel = "", ...parentLabels] = domain.split(".");
  const maskedLocal =
    local.length <= 1 ? "*" : `${local[0]}***${local.length > 2 ? local.slice(-1) : ""}`;
  return `${maskedLocal}@${firstLabel.slice(0, 1)}***.${parentLabels.join(".")}`;
}

/**
 * Reads and validates a JSON body of at most 64 KiB, streaming so that an oversized or
 * mis-declared body is aborted with `413 payload_too_large` instead of being buffered.
 */
export async function parseJsonBody<T>(c: Context<AppEnv>, schema: z.ZodType<T>): Promise<T> {
  const bytes = await readBodyWithByteLimit(c.req.raw.body, MAX_AUTH_JSON_BODY_BYTES).catch(
    (err: unknown) => {
      throw err instanceof PayloadTooLargeError
        ? new PayloadTooLargeError("Request body exceeds the maximum allowed size.")
        : err;
    },
  );
  let parsed: unknown;
  try {
    parsed = bytes.length === 0 ? {} : JSON.parse(utf8Decode(bytes));
  } catch {
    throw new ValidationError("Request body must be valid JSON.");
  }
  return schema.parse(parsed);
}

/** Native rate limit keyed on hashed request attributes. */
async function limitNative(
  c: Context<AppEnv>,
  binding: RateLimitBindingName,
  prefix: string,
  ...parts: string[]
): Promise<void> {
  await checkNativeRateLimit(c.env, binding, await buildRateLimitKey(prefix, ...parts));
}

/** D1 fixed-window rate limit keyed on a hashed request attribute. */
async function limitD1(
  c: Context<AppEnv>,
  prefix: string,
  part: string,
  limit: number,
  windowMs: number,
): Promise<void> {
  await checkD1RateLimit(c.env.DB, { key: await buildRateLimitKey(prefix, part), limit, windowMs });
}

/**
 * D1 batches cannot branch, so a guarded write yields NULL for a NOT NULL column when its
 * precondition no longer holds. That aborts and rolls back the whole batch, which this detects.
 */
export function isGuardAbort(err: unknown): boolean {
  return /NOT NULL constraint failed/i.test(collectErrorMessages(err));
}

/** Maps a unique violation on one of the named tables to its API error; other errors pass through. */
function mapUniqueViolation(err: unknown, byTable: Readonly<Record<string, AppError>>): unknown {
  const match = Object.entries(byTable).find(([table]) => isUniqueConstraintError(err, table));
  return match ? match[1] : err;
}

interface SessionTokens {
  readonly sessionToken: string;
  readonly csrfToken: string;
  readonly tokenHash: string;
  readonly csrfTokenHash: string;
}

async function issueSessionTokens(c: Context<AppEnv>): Promise<SessionTokens> {
  const keyring = c.get("keyring");
  const sessionToken = generateSessionToken();
  const csrfToken = generateCsrfToken();
  const [tokenHash, csrfTokenHash] = await Promise.all([
    hashSessionToken(keyring, sessionToken),
    hashCsrfToken(keyring, csrfToken),
  ]);
  return { sessionToken, csrfToken, tokenHash, csrfTokenHash };
}

/** Sends the cookies of a session whose token hashes have been committed. */
function sendSessionCookies(c: Context<AppEnv>, tokens: SessionTokens): void {
  setSessionCookies(c.res.headers, {
    sessionToken: tokens.sessionToken,
    csrfToken: tokens.csrfToken,
    maxAgeSeconds: SESSION_TTL_SECONDS,
    requestUrl: c.req.url,
    appEnv: c.env.APP_ENV,
  });
}

async function insertSession(
  c: Context<AppEnv>,
  tokens: SessionTokens,
  userId: string,
  organizationId: string,
  now: number,
): Promise<D1PreparedStatement> {
  return c.env.DB.prepare(
    `INSERT INTO sessions (id, user_id, organization_id, token_hash, csrf_token_hash, user_agent, ip_hash, expires_at, last_seen_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).bind(
    generateId(ID_PREFIXES.session),
    userId,
    organizationId,
    tokens.tokenHash,
    tokens.csrfTokenHash,
    c.req.header("user-agent")?.trim().slice(0, 256) || null,
    await hashRateLimitPart(c.get("clientIp")),
    now + SESSION_TTL_MS,
    now,
    now,
  );
}

/** Replaces the tokens of the caller's session, optionally moving it to another workspace. */
function rotateSession(
  c: Context<AppEnv>,
  tokens: SessionTokens,
  session: SessionRecord,
  organizationId: string,
  now: number,
): D1PreparedStatement {
  return c.env.DB.prepare(
    `UPDATE sessions
     SET organization_id = ?, token_hash = ?, csrf_token_hash = ?, last_seen_at = ?, expires_at = ?
     WHERE id = ? AND user_id = ?`,
  ).bind(
    organizationId,
    tokens.tokenHash,
    tokens.csrfTokenHash,
    now,
    now + SESSION_TTL_MS,
    session.id,
    session.userId,
  );
}

function insertUser(
  db: D1Database,
  user: AccountSummary,
  passwordHash: string,
  now: number,
): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO users (id, email, name, password_hash, avatar_url, disabled_at, last_login_at, created_at, updated_at)
       VALUES (?, ?, ?, ?, NULL, NULL, ?, ?, ?)`,
    )
    .bind(user.id, user.email, user.name, passwordHash, now, now, now);
}

function touchLastLogin(db: D1Database, userId: string, now: number): D1PreparedStatement {
  return db
    .prepare("UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?")
    .bind(now, now, userId);
}

/** Invalidates every outstanding reset token of a user. */
function burnResetTokens(db: D1Database, userId: string, now: number): D1PreparedStatement {
  return db
    .prepare("UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL")
    .bind(now, userId);
}

/** Activity log entry of a user acting on their own account or workspace. */
export function auditStatement(
  c: Context<AppEnv>,
  user: { readonly id: string; readonly name: string },
  organizationId: string,
  eventType: string,
  entity: { readonly type: string; readonly id: string },
  metadata: Record<string, unknown> = {},
): D1PreparedStatement {
  return buildActivityLogStatement(c.env.DB, {
    organizationId,
    actorUserId: user.id,
    actorType: "user",
    actorLabel: user.name,
    eventType,
    entityType: entity.type,
    entityId: entity.id,
    metadata,
    requestId: c.get("requestId"),
  }).statement;
}

function buildOrgSlug(workspaceName: string, suffix?: string): string {
  const base = workspaceName
    .trim()
    .normalize("NFKC")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
  return `${base || "workspace"}${suffix ? `-${suffix}` : ""}`;
}

function resolveDefaultInboxProvider(env: Pick<Env, "MAIL_PROVIDER">): MailProviderId {
  const candidate = env.MAIL_PROVIDER?.trim();
  return MAIL_PROVIDERS.find((provider) => provider === candidate) ?? "cloudflare";
}

// --- Zod Schemas ---

const passwordField = z.string().min(1).max(256);
const emailField = z.string().trim().min(3).max(254);
const nameField = z.string().trim().min(1).max(120);
const tokenField = z.string().trim().min(8).max(256);
const organizationIdField = z.string().trim().min(1).max(128);

const turnstileFields = {
  turnstileToken: z.string().max(4_096).optional(),
  "cf-turnstile-response": z.string().max(4_096).optional(),
};

const signupSchema = z
  .object({
    name: z.string().trim().min(1, "Name is required.").max(120),
    email: emailField,
    password: passwordField,
    workspaceName: nameField.optional(),
    organizationName: nameField.optional(),
    supportEmail: emailField.optional(),
    bootstrapToken: z.string().max(256).optional(),
    ...turnstileFields,
  })
  .strict()
  .refine((data) => Boolean(data.workspaceName ?? data.organizationName), {
    message: "workspaceName is required.",
    path: ["workspaceName"],
  });

const loginSchema = z
  .object({
    email: emailField,
    password: passwordField,
    organizationId: organizationIdField.optional(),
    ...turnstileFields,
  })
  .strict();

const forgotPasswordSchema = z.object({ email: emailField, ...turnstileFields }).strict();

const resetPasswordSchema = z
  .object({
    token: tokenField,
    password: passwordField.optional(),
    newPassword: passwordField.optional(),
  })
  .strict()
  .refine((data) => Boolean(data.password ?? data.newPassword), {
    message: "password is required.",
    path: ["password"],
  });

const acceptInvitationSchema = z
  .object({
    token: tokenField,
    name: nameField.optional(),
    password: passwordField.optional(),
  })
  .strict();

const switchWorkspaceSchema = z.object({ organizationId: organizationIdField }).strict();

const changePasswordSchema = z
  .object({ currentPassword: passwordField, newPassword: passwordField })
  .strict();

// --- Row types & response mapping ---

interface AccountSummary {
  readonly id: string;
  readonly email: string;
  readonly name: string;
  readonly avatarUrl: string | null;
}

interface WorkspaceRow {
  readonly organization_id: string;
  readonly role: string;
  readonly org_name: string;
  readonly org_slug: string;
  readonly org_support_email: string;
}

const ACTIVE_WORKSPACE_SELECT = `SELECT
     m.organization_id,
     m.role,
     o.name AS org_name,
     o.slug AS org_slug,
     o.support_email AS org_support_email
   FROM organization_memberships m
   INNER JOIN organizations o ON o.id = m.organization_id
   WHERE m.user_id = ? AND m.disabled_at IS NULL`;

function listWorkspaces(db: D1Database, userId: string): D1PreparedStatement {
  return db
    .prepare(
      `${ACTIVE_WORKSPACE_SELECT}
       ORDER BY m.created_at ASC, m.organization_id ASC
       LIMIT 50`,
    )
    .bind(userId);
}

function findWorkspace(
  db: D1Database,
  userId: string,
  organizationId: string,
): D1PreparedStatement {
  return db
    .prepare(`${ACTIVE_WORKSPACE_SELECT} AND m.organization_id = ? LIMIT 1`)
    .bind(userId, organizationId);
}

function toOrganization(row: Omit<WorkspaceRow, "role">) {
  return {
    id: row.organization_id,
    name: row.org_name,
    slug: row.org_slug,
    supportEmail: row.org_support_email,
  };
}

function toMembership(row: WorkspaceRow) {
  return {
    organizationId: row.organization_id,
    organizationName: row.org_name,
    organizationSlug: row.org_slug,
    role: row.role as Role,
  };
}

const registrationClosed = (message: string): ForbiddenError =>
  new ForbiddenError(message, ERROR_CODES.REGISTRATION_CLOSED);

const alreadyBootstrapped = (): ForbiddenError =>
  registrationClosed("Workspace has already been bootstrapped; public signups are disabled.");

/**
 * Auth routes sub-app (mount at `/api/auth`).
 */
export function createAuthRoutes(deps?: AuthRoutesDeps): Hono<AppEnv> {
  const router = new Hono<AppEnv>();

  const checkTurnstile = async (
    c: Context<AppEnv>,
    body: { readonly turnstileToken?: string; readonly "cf-turnstile-response"?: string },
    expectedAction: string,
  ): Promise<void> => {
    await verifyTurnstile(c.env, {
      token: body.turnstileToken ?? body["cf-turnstile-response"],
      remoteIp: c.get("clientIp"),
      expectedAction,
      fetchFn: deps?.turnstileFetchFn,
    });
  };

  // ---------------------------------------------------------------------------
  // GET /config (public)
  // ---------------------------------------------------------------------------
  router.get("/config", async (c) => {
    await limitNative(c, "PUBLIC_RATE_LIMIT", "auth-config:ip", c.get("clientIp"));

    const turnstileSiteKey = isTurnstileEnabled(c.env) ? c.env.TURNSTILE_SITE_KEY!.trim() : null;
    const stateRow = await c.env.DB.prepare("SELECT id FROM system_state WHERE id = 1").first();
    const bootstrapped = stateRow !== null;
    const deploymentMode = resolveDeploymentMode(c.env.DEPLOYMENT_MODE);
    const awaitingBootstrap = deploymentMode === "single_tenant" && !bootstrapped;

    return c.json({
      deploymentMode,
      bootstrapped,
      allowSignups:
        acceptsSignups(c.env) && (deploymentMode !== "single_tenant" || awaitingBootstrap),
      turnstileSiteKey,
      allowedInboxDomains: resolveAllowedInboxDomains(c.env),
      searchEncryptionMode: resolveSearchEncryptionMode(c.env.SEARCH_ENCRYPTION_MODE),
      bootstrapTokenRequired: awaitingBootstrap && Boolean(c.env.BOOTSTRAP_TOKEN?.trim()),
    });
  });

  // ---------------------------------------------------------------------------
  // POST /signup (public — atomic single_tenant bootstrap lock)
  // ---------------------------------------------------------------------------
  router.post("/signup", async (c) => {
    const db = c.env.DB;
    const clientIp = c.get("clientIp");

    // 1. Pre-auth rate limiting (native strict + D1 15m & daily windows)
    await limitNative(c, "AUTH_STRICT_RATE_LIMIT", "signup:ip", clientIp);
    await limitD1(c, "d1:signup:ip:15m", clientIp, 15, FIFTEEN_MINUTES_MS);
    await limitD1(c, "d1:signup:ip:day", clientIp, 30, ONE_DAY_MS);

    const body = await parseJsonBody(c, signupSchema);

    // 2. Turnstile verification BEFORE DB lookups or PBKDF2
    await checkTurnstile(c, body, "signup");

    // 3. Deployment mode & signup policy gate
    if (!acceptsSignups(c.env)) {
      throw registrationClosed("Public signups are disabled on this deployment.");
    }
    const deploymentMode = resolveDeploymentMode(c.env.DEPLOYMENT_MODE);
    const isSingleTenant = deploymentMode === "single_tenant";

    // 4. Optional timing-safe BOOTSTRAP_TOKEN verification
    const bootstrapToken = c.env.BOOTSTRAP_TOKEN?.trim() ?? "";
    if (isSingleTenant && bootstrapToken.length > 0) {
      const provided = (body.bootstrapToken ?? c.req.header("x-bootstrap-token") ?? "").trim();
      if (!timingSafeEqualStrings(provided, bootstrapToken)) {
        throw registrationClosed("Valid bootstrap token is required for initial workspace setup.");
      }
    }

    // 5. Validate email, password policy (12..128 NFKC), and support inbox domain
    const user: AccountSummary = {
      id: generateId(ID_PREFIXES.user),
      email: parseEmailParts(body.email).email,
      name: body.name,
      avatarUrl: null,
    };
    const password = validatePasswordPolicy(body.password);
    const workspaceName = body.workspaceName ?? body.organizationName ?? "";
    const allowedDomains = resolveAllowedInboxDomains(c.env);
    const supportEmail = validateInboxEmailAddress(
      body.supportEmail ?? `support@${allowedDomains[0]!}`,
      allowedDomains,
    ).email;

    // 6. Fast-path check before PBKDF2 in single_tenant (authoritative lock is atomic PK insert below)
    if (
      isSingleTenant &&
      (await db.prepare("SELECT id FROM system_state WHERE id = 1").first()) !== null
    ) {
      throw alreadyBootstrapped();
    }

    const passwordHash = await hashPassword(c.get("keyring"), password);
    const tokens = await issueSessionTokens(c);
    const now = Date.now();
    const orgId = generateId(ID_PREFIXES.organization);
    const inbox = {
      id: generateId(ID_PREFIXES.inbox),
      name: "Support",
      emailAddress: supportEmail,
      provider: resolveDefaultInboxProvider(c.env),
      isDefault: true,
    };
    const deploymentHosts = [hostnameOf(c.env.APP_URL), hostnameOf(c.req.url)].filter(Boolean);

    const createWorkspace = async (slug: string): Promise<string> => {
      await db.batch([
        db
          .prepare(
            `INSERT INTO organizations (id, name, slug, support_email, next_ticket_number, created_at, updated_at)
             VALUES (?, ?, ?, ?, 1001, ?, ?)`,
          )
          .bind(orgId, workspaceName, slug, supportEmail, now, now),
        // Atomic singleton bootstrap lock: concurrent signups collide on PRIMARY KEY (id = 1)
        // and roll back the entire D1 batch atomically.
        ...(isSingleTenant
          ? [
              db
                .prepare(
                  `INSERT INTO system_state (id, bootstrapped_at, primary_org_id, deployment_hosts, updated_at)
                   VALUES (1, ?, ?, ?, ?)`,
                )
                .bind(now, orgId, JSON.stringify([...new Set(deploymentHosts)]), now),
            ]
          : []),
        insertUser(db, user, passwordHash, now),
        db
          .prepare(
            `INSERT INTO organization_memberships (organization_id, user_id, role, disabled_at, created_at)
             VALUES (?, ?, 'owner', NULL, ?)`,
          )
          .bind(orgId, user.id, now),
        db
          .prepare(
            `INSERT INTO inboxes (id, organization_id, name, email_address, provider, is_default, disabled_at, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, 1, NULL, ?, ?)`,
          )
          .bind(inbox.id, orgId, inbox.name, supportEmail, inbox.provider, now, now),
        await insertSession(c, tokens, user.id, orgId, now),
        auditStatement(
          c,
          user,
          orgId,
          isSingleTenant ? "organization.bootstrapped" : "auth.signup",
          { type: "organization", id: orgId },
          { deploymentMode },
        ),
      ]);
      return slug;
    };

    let slug: string;
    try {
      slug = await createWorkspace(buildOrgSlug(workspaceName)).catch((err: unknown) => {
        if (!isUniqueConstraintError(err, "organizations")) {
          throw err;
        }
        // Slug taken, possibly by the winner of a concurrent bootstrap: a unique slug lets the
        // retry reach the constraint that decides the outcome.
        return createWorkspace(buildOrgSlug(workspaceName, crypto.randomUUID().slice(0, 8)));
      });
    } catch (err: unknown) {
      throw mapUniqueViolation(err, {
        system_state: alreadyBootstrapped(),
        users: new ConflictError(
          ERROR_CODES.ACCOUNT_EXISTS,
          "An account with this email address already exists.",
        ),
        inboxes: new ConflictError(
          ERROR_CODES.CONFLICT,
          "An active inbox with this support email address already exists.",
        ),
      });
    }

    invalidateDeploymentHostsCache();
    sendSessionCookies(c, tokens);

    return c.json(
      {
        user,
        organization: { id: orgId, name: workspaceName, slug, supportEmail },
        role: "owner" as const,
        inbox,
      },
      201,
    );
  });

  // ---------------------------------------------------------------------------
  // POST /login (public — same-origin, IP rate-limited before body read, timing-equalized)
  // ---------------------------------------------------------------------------
  router.post("/login", async (c) => {
    const db = c.env.DB;
    const clientIp = c.get("clientIp");

    // Pre-body Origin check & IP rate limits (M7: never read untrusted body before IP throttle).
    assertSameOrigin(c.req.raw, c.env);
    await limitNative(c, "AUTH_RATE_LIMIT", "login:ip", clientIp);
    await limitD1(c, "d1:login:ip:15m", clientIp, 40, FIFTEEN_MINUTES_MS);

    const body = await parseJsonBody(c, loginSchema);
    const email = normalizeEmail(body.email);

    // Spec 02 §4.4 email-keyed throttles (IP-email + global 15m per-account counter)
    await limitNative(c, "AUTH_STRICT_RATE_LIMIT", "login:ip-email", clientIp, email);
    await limitD1(c, "d1:login:email:15m", email, 20, FIFTEEN_MINUTES_MS);

    await checkTurnstile(c, body, "login");

    const user = await db
      .prepare(
        `SELECT id, email, name, password_hash, avatar_url, disabled_at
         FROM users
         WHERE lower(email) = ?
         LIMIT 1`,
      )
      .bind(email)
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
      c.get("keyring"),
      body.password,
      user?.password_hash ?? null,
    );
    if (!user || !passwordOk || user.disabled_at !== null) {
      throw new UnauthorizedError("Invalid email or password.", ERROR_CODES.INVALID_CREDENTIALS);
    }

    const { results } = await listWorkspaces(db, user.id).all<WorkspaceRow>();
    const workspaces = results.filter((m) => isRole(m.role));
    const selected =
      workspaces.find((m) => m.organization_id === body.organizationId) ?? workspaces[0];
    if (!selected) {
      throw new UnauthorizedError("Invalid email or password.", ERROR_CODES.INVALID_CREDENTIALS);
    }

    const now = Date.now();
    const tokens = await issueSessionTokens(c);
    await db.batch([
      await insertSession(c, tokens, user.id, selected.organization_id, now),
      touchLastLogin(db, user.id, now),
      auditStatement(c, user, selected.organization_id, "auth.login", {
        type: "user",
        id: user.id,
      }),
    ]);
    sendSessionCookies(c, tokens);

    return c.json({
      user: { id: user.id, email: user.email, name: user.name, avatarUrl: user.avatar_url },
      organization: toOrganization(selected),
      role: selected.role as Role,
      memberships: workspaces.map(toMembership),
    });
  });

  // ---------------------------------------------------------------------------
  // POST /forgot-password (public — strictly enumeration-safe, IP rate-limited pre-body)
  // ---------------------------------------------------------------------------
  router.post("/forgot-password", async (c) => {
    const db = c.env.DB;
    const clientIp = c.get("clientIp");

    // Pre-body IP rate limits (M7).
    await limitNative(c, "AUTH_STRICT_RATE_LIMIT", "forgot:ip", clientIp);
    await limitD1(c, "d1:forgot:ip:day", clientIp, 20, ONE_DAY_MS);

    const body = await parseJsonBody(c, forgotPasswordSchema);
    const { email } = parseEmailParts(body.email);
    await limitD1(c, "d1:forgot:email:15m", email, 3, FIFTEEN_MINUTES_MS);
    await limitD1(c, "d1:forgot:email:day", email, 10, ONE_DAY_MS);

    await checkTurnstile(c, body, "forgot_password");

    const user = await db
      .prepare("SELECT id, email FROM users WHERE lower(email) = ? AND disabled_at IS NULL LIMIT 1")
      .bind(email)
      .first<{ id: string; email: string }>();

    if (user) {
      const now = Date.now();
      const tokenId = generateId(ID_PREFIXES.passwordResetToken);
      const rawToken = generateOneTimeToken();
      const tokenHash = await hashInviteOrResetToken(c.get("keyring"), "reset", rawToken);
      await db
        .prepare(
          `INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at, used_at, created_at)
           VALUES (?, ?, ?, ?, NULL, ?)`,
        )
        .bind(tokenId, user.id, tokenHash, now + PASSWORD_RESET_TTL_MS, now)
        .run();

      if (deps?.sendSystemMail) {
        const appUrl = resolveCanonicalAppUrl(c.env, c.req.url);
        const resetUrl = `${appUrl}/reset-password?token=${encodeURIComponent(rawToken)}`;
        c.get("waitUntil")(
          deps.sendSystemMail(c.env, db, {
            kind: "password_reset",
            to: user.email,
            subject: "Reset your Rezolv password",
            text: `We received a request to reset your password. Use the link below within 30 minutes:\n\n${resetUrl}\n\nIf you did not request this, you can safely ignore this email.`,
            idempotencyKey: tokenId,
          }),
        );
      }
    }

    // Enumeration-safe: identical response regardless of account existence or mail transport status.
    return c.json({ ok: true });
  });

  // ---------------------------------------------------------------------------
  // POST /reset-password (public — atomic single-use claim + session purge)
  // ---------------------------------------------------------------------------
  router.post("/reset-password", async (c) => {
    const db = c.env.DB;
    await limitNative(c, "AUTH_STRICT_RATE_LIMIT", "token-redeem:ip", c.get("clientIp"));

    const body = await parseJsonBody(c, resetPasswordSchema);
    const password = validatePasswordPolicy(body.password ?? body.newPassword ?? "");
    const tokenHash = await hashInviteOrResetToken(c.get("keyring"), "reset", body.token);
    const now = Date.now();
    const invalidToken = () =>
      new ValidationError("Password reset token is invalid or has expired.");

    const user = await db
      .prepare(
        `SELECT
           u.id,
           u.name,
           u.disabled_at,
           (SELECT m.organization_id FROM organization_memberships m
            WHERE m.user_id = u.id ORDER BY m.created_at ASC LIMIT 1) AS organization_id
         FROM password_reset_tokens t
         INNER JOIN users u ON u.id = t.user_id
         WHERE t.token_hash = ? AND t.used_at IS NULL AND t.expires_at > ?
         LIMIT 1`,
      )
      .bind(tokenHash, now)
      .first<{
        id: string;
        name: string;
        disabled_at: number | null;
        organization_id: string | null;
      }>();
    if (!user) {
      throw invalidToken();
    }

    const purgeSessions = db.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id);
    if (user.disabled_at !== null) {
      // Still purge reset tokens & sessions for defense-in-depth.
      await db.batch([burnResetTokens(db, user.id, now), purgeSessions]);
      throw new ForbiddenError("Account is disabled.");
    }

    const passwordHash = await hashPassword(c.get("keyring"), password);
    try {
      await db.batch([
        // Claims the token in the same transaction: a replay finds it used and aborts the batch,
        // while a transient failure leaves it redeemable.
        db
          .prepare(
            `UPDATE users
             SET password_hash = CASE WHEN EXISTS (
                   SELECT 1 FROM password_reset_tokens
                   WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
                 ) THEN ? END,
                 updated_at = ?
             WHERE id = ?`,
          )
          .bind(tokenHash, now, passwordHash, now, user.id),
        burnResetTokens(db, user.id, now),
        purgeSessions,
        ...(user.organization_id
          ? [
              auditStatement(
                c,
                user,
                user.organization_id,
                "auth.password_reset",
                { type: "user", id: user.id },
                { reviewApiKeysRecommended: true },
              ),
            ]
          : []),
      ]);
    } catch (err: unknown) {
      throw isGuardAbort(err) ? invalidToken() : err;
    }

    return c.json({ ok: true });
  });

  // ---------------------------------------------------------------------------
  // GET /invitations/:token (public — PII-safe invite preview)
  // ---------------------------------------------------------------------------
  router.get("/invitations/:token", async (c) => {
    await limitNative(c, "PUBLIC_RATE_LIMIT", "invite-preview:ip", c.get("clientIp"));

    const token = tokenField.safeParse(c.req.param("token"));
    if (!token.success) {
      throw new NotFoundError("Invitation not found.");
    }

    const tokenHash = await hashInviteOrResetToken(c.get("keyring"), "invite", token.data);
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
        role: InviteRole;
        expires_at: number;
        accepted_at: number | null;
        organization_name: string;
      }>();
    if (!row) {
      throw new NotFoundError("Invitation not found.");
    }

    return c.json({
      organizationName: row.organization_name,
      role: row.role,
      maskedEmail: maskEmail(row.email),
      expiresAt: row.expires_at,
      expired: row.expires_at <= Date.now(),
      accepted: row.accepted_at !== null,
    });
  });

  // ---------------------------------------------------------------------------
  // POST /accept-invitation (public/session-aware — atomic single-use claim)
  // ---------------------------------------------------------------------------
  router.post("/accept-invitation", async (c) => {
    const db = c.env.DB;
    await limitNative(c, "AUTH_STRICT_RATE_LIMIT", "token-redeem:ip", c.get("clientIp"));

    const body = await parseJsonBody(c, acceptInvitationSchema);
    const session = await resolveOptionalSession(c);
    const now = Date.now();
    const notRedeemable = () =>
      new ConflictError(
        ERROR_CODES.CONFLICT,
        "Invitation has already been accepted or has expired.",
      );
    // Spec 02 §2.5 & B1: Existing accounts MUST sign in first — never verify passwords on
    // /accept-invitation (prevents unthrottled password oracle).
    const accountExists = () =>
      new ConflictError(
        ERROR_CODES.ACCOUNT_EXISTS,
        "An account with this email already exists. Please sign in first to accept this invitation.",
      );
    const alreadyMember = () =>
      new ConflictError(ERROR_CODES.CONFLICT, "You are already a member of this workspace.");

    const invite = await db
      .prepare(
        `SELECT
           i.id,
           i.organization_id,
           i.email,
           i.role,
           i.expires_at,
           i.accepted_at,
           o.name AS org_name,
           o.slug AS org_slug,
           o.support_email AS org_support_email,
           u.id AS user_id,
           m.user_id AS member_user_id,
           m.disabled_at AS member_disabled_at
         FROM organization_invitations i
         INNER JOIN organizations o ON o.id = i.organization_id
         LEFT JOIN users u ON lower(u.email) = lower(i.email)
         LEFT JOIN organization_memberships m
           ON m.organization_id = i.organization_id AND m.user_id = u.id
         WHERE i.token_hash = ?
         LIMIT 1`,
      )
      .bind(await hashInviteOrResetToken(c.get("keyring"), "invite", body.token))
      .first<
        WorkspaceRow & {
          id: string;
          email: string;
          expires_at: number;
          accepted_at: number | null;
          user_id: string | null;
          member_user_id: string | null;
          member_disabled_at: number | null;
        }
      >();

    if (!invite) {
      throw new NotFoundError("Invitation not found.");
    }
    if (invite.accepted_at !== null || invite.expires_at <= now) {
      throw notRedeemable();
    }
    if (invite.role !== "admin" && invite.role !== "agent") {
      throw new ForbiddenError("Invitation carries an invalid role.");
    }

    const email = normalizeEmail(invite.email);
    let user: AccountSummary;
    let saveUser: D1PreparedStatement;
    if (session) {
      if (normalizeEmail(session.userEmail) !== email) {
        throw new ConflictError(
          ERROR_CODES.CONFLICT,
          "You are signed in as a different account than this invitation.",
          { reason: "wrong_account" },
        );
      }
      // B1: NEVER mutate or clear `disabled_at` on an existing `organization_memberships` row!
      // Re-enabling a disabled member is ONLY allowed via PATCH /api/organization/members/:userId.
      if (invite.member_disabled_at !== null) {
        throw new ForbiddenError(
          "Your membership in this workspace is disabled. Contact a workspace administrator.",
        );
      }
      if (invite.member_user_id !== null) {
        throw alreadyMember();
      }
      user = {
        id: session.userId,
        email: session.userEmail,
        name: session.userName,
        avatarUrl: session.userAvatarUrl,
      };
      saveUser = touchLastLogin(db, user.id, now);
    } else if (invite.user_id !== null) {
      throw accountExists();
    } else {
      if (!body.name) {
        throw new ValidationError("Name is required to create your account.");
      }
      if (!body.password) {
        throw new ValidationError("Password is required to create your account.");
      }
      const password = validatePasswordPolicy(body.password);
      const passwordHash = await hashPassword(c.get("keyring"), password);
      user = { id: generateId(ID_PREFIXES.user), email, name: body.name, avatarUrl: null };
      saveUser = insertUser(db, user, passwordHash, now);
    }

    const tokens = await issueSessionTokens(c);
    try {
      await db.batch([
        saveUser,
        // Plain INSERT (never ON CONFLICT DO UPDATE) so invitations can NEVER modify an existing
        // or disabled membership row even under concurrent races. Reading the role from the still
        // unaccepted invitation claims it in this transaction; a lost claim aborts the batch.
        db
          .prepare(
            `INSERT INTO organization_memberships (organization_id, user_id, role, disabled_at, created_at)
             VALUES (?, ?, (
               SELECT role FROM organization_invitations
               WHERE id = ? AND accepted_at IS NULL AND expires_at > ?
             ), NULL, ?)`,
          )
          .bind(invite.organization_id, user.id, invite.id, now, now),
        db
          .prepare("UPDATE organization_invitations SET accepted_at = ? WHERE id = ?")
          .bind(now, invite.id),
        await insertSession(c, tokens, user.id, invite.organization_id, now),
        auditStatement(
          c,
          user,
          invite.organization_id,
          "invitation.accepted",
          { type: "invitation", id: invite.id },
          { role: invite.role },
        ),
      ]);
    } catch (err: unknown) {
      throw isGuardAbort(err)
        ? notRedeemable()
        : mapUniqueViolation(err, {
            users: accountExists(),
            organization_memberships: alreadyMember(),
          });
    }
    sendSessionCookies(c, tokens);

    return c.json({ user, organization: toOrganization(invite), role: invite.role });
  });

  // ---------------------------------------------------------------------------
  // Session-authenticated routes (requireSessionAuth)
  // ---------------------------------------------------------------------------

  router.get("/me", requireSessionAuth, async (c) => {
    const session = requireSession(c);
    const db = c.env.DB;
    const [current, memberships] = await db.batch<WorkspaceRow>([
      findWorkspace(db, session.userId, session.organizationId),
      listWorkspaces(db, session.userId),
    ]);
    const workspace = current?.results[0];
    if (!workspace) {
      throw new UnauthorizedError("Workspace not found for active session.");
    }

    return c.json({
      user: {
        id: session.userId,
        email: session.userEmail,
        name: session.userName,
        avatarUrl: session.userAvatarUrl,
      },
      organization: toOrganization(workspace),
      role: requirePrincipal(c).role,
      memberships: (memberships?.results ?? []).filter((m) => isRole(m.role)).map(toMembership),
      deploymentMode: resolveDeploymentMode(c.env.DEPLOYMENT_MODE),
      searchEncryptionMode: resolveSearchEncryptionMode(c.env.SEARCH_ENCRYPTION_MODE),
    });
  });

  router.post("/logout", requireSessionAuth, async (c) => {
    const session = requireSession(c);
    const db = c.env.DB;
    await db.batch([
      db
        .prepare("DELETE FROM sessions WHERE id = ? AND user_id = ?")
        .bind(session.id, session.userId),
      auditStatement(
        c,
        { id: session.userId, name: session.userName },
        session.organizationId,
        "auth.logout",
        { type: "session", id: session.id },
      ),
    ]);
    clearSessionCookies(c.res.headers, { requestUrl: c.req.url, appEnv: c.env.APP_ENV });
    return c.json({ ok: true });
  });

  router.post("/switch-workspace", requireSessionAuth, async (c) => {
    const session = requireSession(c);
    const db = c.env.DB;
    await checkNativeRateLimit(c.env, "WRITE_RATE_LIMIT", `switch-ws:${session.userId}`);

    const body = await parseJsonBody(c, switchWorkspaceSchema);
    const target = await findWorkspace(
      db,
      session.userId,
      body.organizationId,
    ).first<WorkspaceRow>();
    if (!target || !isRole(target.role)) {
      throw new ForbiddenError("You do not have an active membership in that workspace.");
    }

    const tokens = await issueSessionTokens(c);
    const [rotated] = await db.batch([
      rotateSession(c, tokens, session, target.organization_id, Date.now()),
      auditStatement(
        c,
        { id: session.userId, name: session.userName },
        target.organization_id,
        "auth.workspace_switched",
        { type: "organization", id: target.organization_id },
        { fromOrganizationId: session.organizationId },
      ),
    ]);
    assertSingleRowChanged(rotated, () => new UnauthorizedError("Session is no longer active."));
    sendSessionCookies(c, tokens);

    return c.json({ organization: toOrganization(target), role: target.role });
  });

  router.post("/change-password", requireSessionAuth, async (c) => {
    const session = requireSession(c);
    const keyring = c.get("keyring");
    const db = c.env.DB;
    await checkNativeRateLimit(c.env, "AUTH_STRICT_RATE_LIMIT", `change-pw:${session.userId}`);

    const body = await parseJsonBody(c, changePasswordSchema);
    const newPassword = validatePasswordPolicy(body.newPassword);

    const user = await db
      .prepare("SELECT password_hash FROM users WHERE id = ? AND disabled_at IS NULL LIMIT 1")
      .bind(session.userId)
      .first<{ password_hash: string }>();
    const currentPasswordOk = await verifyPasswordOrDecoy(
      keyring,
      body.currentPassword,
      user?.password_hash ?? null,
    );
    if (!user || !currentPasswordOk) {
      // Uses `invalid_credentials` (never `unauthenticated`) so SPA does not force logout on typo.
      throw new UnauthorizedError(
        "Current password is incorrect.",
        ERROR_CODES.INVALID_CREDENTIALS,
      );
    }

    const passwordHash = await hashPassword(keyring, newPassword);
    const tokens = await issueSessionTokens(c);
    const now = Date.now();
    const [rotated] = await db.batch([
      rotateSession(c, tokens, session, session.organizationId, now),
      db
        .prepare("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?")
        .bind(passwordHash, now, session.userId),
      db
        .prepare("DELETE FROM sessions WHERE user_id = ? AND id <> ?")
        .bind(session.userId, session.id),
      burnResetTokens(db, session.userId, now),
      auditStatement(
        c,
        { id: session.userId, name: session.userName },
        session.organizationId,
        "auth.password_changed",
        { type: "user", id: session.userId },
      ),
    ]);
    assertSingleRowChanged(rotated, () => new UnauthorizedError("Session is no longer active."));
    sendSessionCookies(c, tokens);

    return c.json({ ok: true });
  });

  return router;
}
