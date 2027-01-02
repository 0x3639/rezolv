// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context } from "hono";
import * as z from "zod";
import { canManageMember, getRoleRank, MAX_INBOX_IDS } from "../core";
import {
  extractApiKeyPrefix,
  generateApiKey,
  generateOneTimeToken,
  hashApiKey,
  hashInviteOrResetToken,
  isR2SsecEnabled,
  resolveSearchEncryptionMode,
} from "../crypto";
import { assertSingleRowChanged, isUniqueConstraintError } from "../db/d1-helpers";
import { camelRow } from "../db/rows";
import { resolveDeploymentMode } from "../env";
import {
  checkD1RateLimit,
  checkNativeRateLimit,
  requirePrincipal,
  requireRole,
  requireSessionAuth,
  ROLE_SCOPES,
  type AppEnv,
} from "../middleware";
import { buildKeysetPage, clampPaginationLimit, decodeKeysetCursor } from "../repos";
import { SATISFACTION_SETTING_KEY } from "../services/primitives";
import {
  AppError,
  ConflictError,
  ERROR_CODES,
  ForbiddenError,
  NotFoundError,
  ValidationError,
} from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import { parseJsonObject, parseJsonStrings } from "../shared/json";
import {
  API_SCOPES,
  INVITE_ROLES,
  isRole,
  MAIL_PROVIDERS,
  ROLES,
  type ApiScope,
  type InviteRole,
  type MailProviderId,
  type PaginatedResponse,
  type Role,
} from "../shared/types";
import {
  auditStatement,
  INVITATION_TTL_MS,
  isGuardAbort,
  ONE_DAY_MS,
  parseEmailParts,
  parseJsonBody,
  resolveAllowedInboxDomains,
  resolveCanonicalAppUrl,
  validateInboxEmailAddress,
  type SystemMailSender,
} from "./auth";
import { buildActor, writeLimit } from "./helpers";

const MAX_ACTIVE_INBOXES_PER_ORG = 25;
const MAX_DAILY_INVITATIONS_PER_ORG = 20;
const DEFAULT_LIST_LIMIT = 50;
const MAX_LIST_LIMIT = 100;

/**
 * Exact allow-list of FLE / R2 SSE-C tables carrying `(organization_id, enc_key_version)`.
 * Table names are compile-time constants (never interpolated from user input).
 */
const FLE_ROTATION_TABLES = [
  "customers",
  "customer_identities",
  "tickets",
  "messages",
  "attachments",
  "ticket_drafts",
  "outbound_mail_jobs",
  "csat_surveys",
  "webhook_endpoints",
  "webhook_deliveries",
  "organization_backups",
] as const;

export interface OrganizationRoutesDeps {
  readonly sendSystemMail?: SystemMailSender;
}

// --- Stored settings: unknown keys are dropped and invalid values fall back to their default ---

const optionalText = z.string().min(1).optional().catch(undefined);
const retentionDays = z.number().int().positive().nullable().catch(null);

const SETTING_SCHEMAS = {
  satisfaction: z.object({ enabled: z.boolean().catch(false), promptText: optionalText }),
  ai: z
    .object({
      aiEnabled: z.boolean().catch(false),
      aiEgressConsent: z.boolean().catch(false),
      aiEgressConsentAt: z.number().nullable().catch(null),
      aiEgressConsentByUserId: z.string().min(1).nullable().catch(null),
      model: optionalText,
    })
    .transform((ai) => ({ ...ai, aiEnabled: ai.aiEnabled && ai.aiEgressConsent })),
  retention: z.object({
    resolvedTicketRetentionDays: retentionDays,
    closedTicketRetentionDays: retentionDays,
    auditLogRetentionDays: retentionDays,
  }),
  general: z.object({
    timezone: optionalText,
    defaultLocale: optionalText,
    brandName: optionalText,
    brandColor: optionalText,
  }),
};

// --- Request schemas ---

const nameField = z.string().trim().min(1).max(120);
const emailField = z.string().trim().min(3).max(254);

/** Rejects a PATCH body whose fields are all absent. */
const hasAnyField = (data: object): boolean =>
  Object.values(data).some((value) => value !== undefined);

const patchSettingsSchema = z
  .object({
    name: nameField.optional(),
    supportEmail: emailField.optional(),
    satisfaction: z
      .object({
        enabled: z.boolean(),
        promptText: z.string().trim().min(1).max(500).optional(),
      })
      .strict()
      .optional(),
    ai: z
      .object({
        aiEnabled: z.boolean(),
        aiEgressConsent: z.boolean().optional(),
        /** `null` clears the model override. */
        model: nameField.nullable().optional(),
      })
      .strict()
      .optional(),
    retention: z
      .object({
        resolvedTicketRetentionDays: z.number().int().min(1).max(3_650).nullable().optional(),
        closedTicketRetentionDays: z.number().int().min(1).max(3_650).nullable().optional(),
        auditLogRetentionDays: z.number().int().min(7).max(3_650).nullable().optional(),
      })
      .strict()
      .optional(),
    general: z
      .object({
        timezone: z.string().trim().min(1).max(80).optional(),
        defaultLocale: z.string().trim().min(2).max(32).optional(),
        brandName: nameField.optional(),
        brandColor: z
          .string()
          .trim()
          .regex(/^#[0-9a-fA-F]{6}$/, "brandColor must be a 6-digit hex color.")
          .optional(),
      })
      .strict()
      .optional(),
  })
  .strict()
  .refine(hasAnyField, { message: "At least one setting field must be provided." });

const patchMemberSchema = z
  .object({ role: z.enum(ROLES).optional(), disabled: z.boolean().optional() })
  .strict()
  .refine(hasAnyField, { message: "At least one of role or disabled must be provided." });

const createInvitationSchema = z
  .object({ email: emailField, role: z.enum(INVITE_ROLES).default("agent") })
  .strict();

const createInboxSchema = z
  .object({
    name: nameField,
    emailAddress: emailField,
    provider: z.enum(MAIL_PROVIDERS).default("cloudflare"),
    isDefault: z.boolean().default(false),
  })
  .strict();

const patchInboxSchema = z
  .object({
    name: nameField.optional(),
    emailAddress: emailField.optional(),
    provider: z.enum(MAIL_PROVIDERS).optional(),
    isDefault: z.boolean().optional(),
    disabled: z.boolean().optional(),
  })
  .strict()
  .refine(hasAnyField, { message: "At least one inbox field must be provided." });

const createApiKeySchema = z
  .object({
    name: nameField,
    scopes: z.array(z.enum(API_SCOPES)).min(1, "At least one scope is required.").max(32),
    inboxIds: z.array(z.string().trim().min(1).max(128)).max(MAX_INBOX_IDS).nullable().optional(),
    expiresAt: z.number().int().positive().nullable().optional(),
    expiresInDays: z.number().int().min(1).max(3_650).optional(),
  })
  .strict();

// --- Helpers ---

/** Activity log entry for the caller acting on their own workspace. */
function auditCaller(
  c: Context<AppEnv>,
  eventType: string,
  entity: { readonly type: string; readonly id: string },
  metadata?: Record<string, unknown>,
): D1PreparedStatement {
  const { principal, actorLabel } = buildActor(c);
  return auditStatement(
    c,
    { id: principal.userId, name: actorLabel },
    principal.organizationId,
    eventType,
    entity,
    metadata,
  );
}

/**
 * Loads one keyset page of workspace rows. `select` ends in the `WHERE <organization> = ?` clause
 * and exposes `id` and `created_at`, whose source columns are named in `keys`.
 */
async function listPage<R extends { readonly id: string; readonly created_at: number }>(
  c: Context<AppEnv>,
  select: string,
  keys: { readonly createdAt: string; readonly id: string; readonly order: "ASC" | "DESC" },
): Promise<PaginatedResponse<R>> {
  const limit = clampPaginationLimit(c.req.query("limit"), DEFAULT_LIST_LIMIT, MAX_LIST_LIMIT);
  const cursor = decodeKeysetCursor(c.req.query("cursor"));
  const { createdAt, id, order } = keys;
  const afterCursor = `AND (${createdAt}, ${id}) ${order === "ASC" ? ">" : "<"} (?, ?)`;

  const { results } = await c.env.DB.prepare(
    `${select} ${cursor ? afterCursor : ""} ORDER BY ${createdAt} ${order}, ${id} ${order} LIMIT ?`,
  )
    .bind(
      requirePrincipal(c).organizationId,
      ...(cursor ? [cursor.sortKey, cursor.id] : []),
      limit + 1,
    )
    .all<R>();

  const { rows, ...page } = buildKeysetPage(results, limit, (row) => ({
    sortKey: row.created_at,
    id: row.id,
  }));
  return { items: [...rows], ...page };
}

/** Reads the workspace and its settings; spread into a batch and hand its results to `toSettings`. */
function selectSettings(db: D1Database, organizationId: string): D1PreparedStatement[] {
  return [
    db
      .prepare(
        "SELECT id, name, slug, support_email, created_at, updated_at FROM organizations WHERE id = ?",
      )
      .bind(organizationId),
    db
      .prepare(
        `SELECT key, value FROM organization_settings
         WHERE organization_id = ? AND key IN (SELECT value FROM json_each(?))`,
      )
      .bind(organizationId, JSON.stringify(Object.keys(SETTING_SCHEMAS))),
  ];
}

function toSettings([organizations, settings]: readonly D1Result[]) {
  const organization = (organizations?.results as OrganizationRow[] | undefined)?.[0];
  if (!organization) {
    throw new NotFoundError("Organization not found.");
  }
  const rows = (settings?.results ?? []) as { key: string; value: string }[];
  const stored = (key: keyof typeof SETTING_SCHEMAS) =>
    parseJsonObject(rows.find((row) => row.key === key)?.value) ?? {};
  return {
    organization: camelRow(organization),
    settings: {
      satisfaction: SETTING_SCHEMAS.satisfaction.parse(stored("satisfaction")),
      ai: SETTING_SCHEMAS.ai.parse(stored("ai")),
      retention: SETTING_SCHEMAS.retention.parse(stored("retention")),
      general: SETTING_SCHEMAS.general.parse(stored("general")),
    },
  };
}

/**
 * Merges `patch` into a stored setting. Only the given keys are written, so fields owned by other
 * endpoints or changed by a concurrent request survive; `null` removes a key (RFC 7396).
 */
function mergeSetting(
  db: D1Database,
  organizationId: string,
  key: string,
  patch: object,
  userId: string,
  now: number,
): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO organization_settings (organization_id, key, value, updated_by_user_id, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(organization_id, key) DO UPDATE SET
         value = json_patch(
           CASE WHEN json_valid(organization_settings.value) THEN organization_settings.value ELSE '{}' END,
           excluded.value
         ),
         updated_by_user_id = excluded.updated_by_user_id,
         updated_at = excluded.updated_at`,
    )
    .bind(organizationId, key, JSON.stringify(patch), userId, now);
}

interface OrganizationRow {
  readonly id: string;
  readonly name: string;
  readonly slug: string;
  readonly support_email: string;
  readonly created_at: number;
  readonly updated_at: number;
}

interface MemberRow {
  /** `user_id` */
  readonly id: string;
  readonly role: Role;
  readonly disabled_at: number | null;
  readonly created_at: number;
  readonly email: string;
  readonly name: string;
  readonly avatar_url: string | null;
  readonly last_login_at: number | null;
  readonly user_disabled_at: number | null;
}

function toMember(row: MemberRow) {
  const { id: userId, userDisabledAt, ...member } = camelRow(row);
  return {
    userId,
    ...member,
    disabled: member.disabledAt !== null || userDisabledAt !== null,
  };
}

const INVITATION_COLUMNS =
  "id, email, role, invited_by_user_id, expires_at, accepted_at, created_at";

interface InvitationRow {
  readonly id: string;
  readonly email: string;
  readonly role: InviteRole;
  readonly invited_by_user_id: string | null;
  readonly expires_at: number;
  readonly accepted_at: number | null;
  readonly created_at: number;
}

function toInvitation(row: InvitationRow) {
  return {
    ...camelRow(row),
    expired: row.expires_at <= Date.now() && row.accepted_at === null,
  };
}

const API_KEY_COLUMNS =
  "id, name, prefix, scopes, inbox_ids, created_by_user_id, last_used_at, expires_at, revoked_at, created_at, updated_at";

interface ApiKeyRow {
  readonly id: string;
  readonly name: string;
  readonly prefix: string;
  readonly scopes: string;
  readonly inbox_ids: string | null;
  readonly created_by_user_id: string | null;
  readonly last_used_at: number | null;
  readonly expires_at: number | null;
  readonly revoked_at: number | null;
  readonly created_at: number;
  readonly updated_at: number;
}

function toApiKey(row: ApiKeyRow) {
  return {
    ...camelRow(row),
    scopes: parseJsonStrings(row.scopes) as ApiScope[],
    inboxIds: row.inbox_ids === null ? null : parseJsonStrings(row.inbox_ids),
  };
}

const INBOX_COLUMNS =
  "id, organization_id, name, email_address, provider, is_default, disabled_at, created_at, updated_at";

interface InboxRow {
  readonly id: string;
  readonly organization_id: string;
  readonly name: string;
  readonly email_address: string;
  readonly provider: MailProviderId;
  readonly is_default: number;
  readonly disabled_at: number | null;
  readonly created_at: number;
  readonly updated_at: number;
}

function toInbox(row: InboxRow) {
  return { ...camelRow(row), isDefault: row.is_default === 1 };
}

function findInbox(db: D1Database, organizationId: string, inboxId: string): D1PreparedStatement {
  return db
    .prepare(`SELECT ${INBOX_COLUMNS} FROM inboxes WHERE id = ? AND organization_id = ? LIMIT 1`)
    .bind(inboxId, organizationId);
}

/**
 * Commits an inbox write together with the invariant that a workspace with active inboxes has
 * exactly one default: `preferredId` if it is active, else the current default, else the oldest.
 */
async function commitInbox(
  c: Context<AppEnv>,
  inboxId: string,
  write: D1PreparedStatement,
  preferredId: string | null,
  audit: D1PreparedStatement,
) {
  const { organizationId } = requirePrincipal(c);
  const db = c.env.DB;
  try {
    const results = await db.batch<InboxRow>([
      write,
      db
        .prepare(
          `UPDATE inboxes
           SET is_default = (inboxes.id = chosen.id), updated_at = ?1
           FROM (
             SELECT id FROM inboxes
             WHERE organization_id = ?2 AND disabled_at IS NULL
             ORDER BY id = ?3 DESC, is_default DESC, created_at ASC, id ASC
             LIMIT 1
           ) AS chosen
           WHERE inboxes.organization_id = ?2
             AND inboxes.is_default <> (inboxes.id = chosen.id)`,
        )
        .bind(Date.now(), organizationId, preferredId),
      audit,
      findInbox(db, organizationId, inboxId),
    ]);
    const row = results[3]?.results[0];
    if (!row) {
      throw new NotFoundError("Inbox not found.");
    }
    return toInbox(row);
  } catch (err: unknown) {
    if (isGuardAbort(err)) {
      throw new ForbiddenError(
        `Maximum of ${MAX_ACTIVE_INBOXES_PER_ORG} active inboxes per workspace reached.`,
      );
    }
    if (isUniqueConstraintError(err, "inboxes")) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        "An active inbox with this base email address already exists.",
      );
    }
    throw err;
  }
}

/** Applies only the given changes, so a concurrent edit of another field is never written back. */
async function updateInbox(
  c: Context<AppEnv>,
  existing: InboxRow,
  changes: z.infer<typeof patchInboxSchema>,
) {
  const now = Date.now();
  const disabled = changes.disabled ?? existing.disabled_at !== null;
  // Re-enabling past the active inbox quota yields a NULL name, which aborts the batch.
  const write = c.env.DB.prepare(
    `UPDATE inboxes SET
       name = CASE
         WHEN ?1 = 0 AND disabled_at IS NOT NULL AND (
           SELECT COUNT(*) FROM inboxes WHERE organization_id = ?2 AND disabled_at IS NULL
         ) >= ${MAX_ACTIVE_INBOXES_PER_ORG} THEN NULL
         ELSE COALESCE(?3, name)
       END,
       email_address = COALESCE(?4, email_address),
       provider = COALESCE(?5, provider),
       is_default = CASE ?1 WHEN 1 THEN 0 ELSE is_default END,
       disabled_at = CASE ?1 WHEN 1 THEN ?6 WHEN 0 THEN NULL ELSE disabled_at END,
       updated_at = ?6
     WHERE id = ?7 AND organization_id = ?2`,
  ).bind(
    changes.disabled === undefined ? null : Number(changes.disabled),
    existing.organization_id,
    changes.name ?? null,
    changes.emailAddress ?? null,
    changes.provider ?? null,
    now,
    existing.id,
  );
  return commitInbox(
    c,
    existing.id,
    write,
    changes.isDefault ? existing.id : null,
    auditCaller(
      c,
      disabled && existing.disabled_at === null ? "inbox.disabled" : "inbox.updated",
      { type: "inbox", id: existing.id },
      {
        provider: changes.provider ?? existing.provider,
        isDefault: !disabled && (changes.isDefault ?? existing.is_default === 1),
        disabled,
      },
    ),
  );
}

/**
 * Organization routes sub-app (mount at `/api/organization`).
 * Every route requires an active browser session (`requireSessionAuth`), with mutations
 * and sensitive operational views gated by `requireRole("admin")` and Bend 2 `canManageMember`.
 */
export function createOrganizationRoutes(deps?: OrganizationRoutesDeps): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  const requireAdmin = requireRole("admin");

  // All organization management routes are strictly browser-session authenticated.
  router.use("*", requireSessionAuth);

  // ---------------------------------------------------------------------------
  // GET /settings (any member) & PATCH /settings (admin+)
  // ---------------------------------------------------------------------------
  router.get("/settings", async (c) => {
    const { organizationId } = requirePrincipal(c);
    return c.json(toSettings(await c.env.DB.batch(selectSettings(c.env.DB, organizationId))));
  });

  router.patch("/settings", requireAdmin, writeLimit("org-settings"), async (c) => {
    const { organizationId, userId } = requirePrincipal(c);
    const db = c.env.DB;
    const body = await parseJsonBody(c, patchSettingsSchema);
    const supportEmail =
      body.supportEmail === undefined
        ? undefined
        : validateInboxEmailAddress(body.supportEmail, resolveAllowedInboxDomains(c.env)).email;

    const current = toSettings(await db.batch(selectSettings(db, organizationId)));
    const now = Date.now();
    const writes: D1PreparedStatement[] = [];
    const updatedKeys: string[] = [];
    const merge = (key: keyof typeof SETTING_SCHEMAS, patch: object): void => {
      writes.push(mergeSetting(db, organizationId, key, patch, userId, now));
      updatedKeys.push(key);
    };

    if (body.name !== undefined && body.name !== current.organization.name) {
      updatedKeys.push("name");
    }
    if (supportEmail !== undefined && supportEmail !== current.organization.supportEmail) {
      updatedKeys.push("supportEmail");
    }
    if (updatedKeys.length > 0) {
      writes.push(
        db
          .prepare(
            `UPDATE organizations
             SET name = COALESCE(?, name), support_email = COALESCE(?, support_email), updated_at = ?
             WHERE id = ?`,
          )
          .bind(body.name ?? null, supportEmail ?? null, now, organizationId),
      );
    }

    if (body.satisfaction) {
      // Surveys read `question`; `promptText` is this endpoint's name for the same text.
      merge(SATISFACTION_SETTING_KEY, {
        ...body.satisfaction,
        question: body.satisfaction.promptText,
      });
    }

    if (body.ai) {
      const { aiEnabled, aiEgressConsent, model } = body.ai;
      const previous = current.settings.ai;
      const alreadyConsented = previous.aiEnabled && previous.aiEgressConsentAt !== null;
      if (aiEnabled && !(aiEgressConsent ?? alreadyConsented)) {
        throw new ValidationError(
          "Enabling AI features requires explicit aiEgressConsent: true acknowledging decrypted ticket egress under FLE.",
        );
      }
      // Turning AI off clears consent so any future re-enable requires fresh explicit consent. An
      // existing consent is not written back, so it cannot undo a concurrent opt-out.
      const consent = aiEnabled
        ? { aiEgressConsent: true, aiEgressConsentAt: now, aiEgressConsentByUserId: userId }
        : { aiEgressConsent: false, aiEgressConsentAt: null, aiEgressConsentByUserId: null };
      merge("ai", { aiEnabled, model, ...(aiEnabled && alreadyConsented ? {} : consent) });
    }

    if (body.retention) {
      merge("retention", body.retention);
    }
    if (body.general) {
      merge("general", body.general);
    }

    if (writes.length === 0) {
      return c.json(current);
    }
    const results = await db.batch([
      ...writes,
      auditCaller(
        c,
        "organization.settings_updated",
        { type: "organization", id: organizationId },
        { updatedKeys },
      ),
      ...selectSettings(db, organizationId),
    ]);
    return c.json(toSettings(results.slice(-2)));
  });

  // ---------------------------------------------------------------------------
  // GET /encryption (admin+) — FLE key status & equality-seek rotation progress
  // ---------------------------------------------------------------------------
  router.get("/encryption", requireAdmin, async (c) => {
    const { organizationId } = requirePrincipal(c);
    const keyring = c.get("keyring");
    const db = c.env.DB;
    const retiredKeyIds = [...keyring.retiredKeyIds()];

    // Zero retired keys => 0 pending across all FLE tables with zero DB queries.
    const counts =
      retiredKeyIds.length === 0
        ? []
        : await db.batch<{ cnt: number }>(
            FLE_ROTATION_TABLES.map((table) =>
              db
                .prepare(
                  `SELECT COUNT(*) AS cnt FROM ${table}
                   WHERE +organization_id = ? AND enc_key_version IN (SELECT value FROM json_each(?))`,
                )
                .bind(organizationId, JSON.stringify(retiredKeyIds)),
            ),
          );
    const byTable = FLE_ROTATION_TABLES.map((table, i) => ({
      table,
      pending: counts[i]?.results[0]?.cnt ?? 0,
    }));

    return c.json({
      activeKeyId: keyring.activeKeyId,
      keyIds: [...keyring.keyIds],
      retiredKeyIds,
      searchEncryptionMode: resolveSearchEncryptionMode(c.env.SEARCH_ENCRYPTION_MODE),
      r2SsecEnabled: isR2SsecEnabled(c.env.R2_SSEC_ENABLED),
      deploymentMode: resolveDeploymentMode(c.env.DEPLOYMENT_MODE),
      allowedInboxDomains: resolveAllowedInboxDomains(c.env),
      rotation: {
        pendingTotal: byTable.reduce((total, { pending }) => total + pending, 0),
        byTable,
      },
    });
  });

  // ---------------------------------------------------------------------------
  // GET /members (any member) & PATCH /members/:userId (admin+ + Bend 2 RBAC)
  // ---------------------------------------------------------------------------
  router.get("/members", async (c) => {
    const page = await listPage<MemberRow>(
      c,
      `SELECT
         m.user_id AS id,
         m.role,
         m.disabled_at,
         m.created_at,
         u.email,
         u.name,
         u.avatar_url,
         u.last_login_at,
         u.disabled_at AS user_disabled_at
       FROM organization_memberships m
       INNER JOIN users u ON u.id = m.user_id
       WHERE m.organization_id = ?`,
      { createdAt: "m.created_at", id: "m.user_id", order: "ASC" },
    );
    return c.json({ ...page, items: page.items.map(toMember) });
  });

  router.patch("/members/:userId", requireAdmin, writeLimit("org-member"), async (c) => {
    const principal = requirePrincipal(c);
    const { organizationId } = principal;
    const db = c.env.DB;
    const targetUserId = c.req.param("userId").trim();
    const body = await parseJsonBody(c, patchMemberSchema);

    // Self-change is strictly forbidden (Spec 02 §2.5).
    if (targetUserId === principal.userId) {
      throw new ForbiddenError(
        "You cannot change your own role or disable your own workspace membership.",
      );
    }

    const target = await db
      .prepare(
        `SELECT m.user_id, m.role, m.disabled_at, u.email, u.name
         FROM organization_memberships m
         INNER JOIN users u ON u.id = m.user_id
         WHERE m.organization_id = ? AND m.user_id = ?
         LIMIT 1`,
      )
      .bind(organizationId, targetUserId)
      .first<{
        user_id: string;
        role: string;
        disabled_at: number | null;
        email: string;
        name: string;
      }>();

    if (!target || !isRole(target.role)) {
      throw new NotFoundError("Member not found.");
    }

    // Strict Bend 2 `canManageMember(actorRole, targetRole)`: owner > admin > agent.
    // Checking against target's stored role prevents admins from modifying peer admins, owners,
    // or re-enabling disabled admins/owners.
    if (canManageMember(principal.role, target.role) !== "allow") {
      throw new ForbiddenError("You do not have permission to manage this member.");
    }

    // Enforce strict non-escalation on target's requested new role.
    if (body.role !== undefined) {
      if (principal.role !== "owner" && canManageMember(principal.role, body.role) !== "allow") {
        throw new ForbiddenError("You cannot assign a role equal to or higher than your own.");
      }
      if (getRoleRank(body.role) > getRoleRank(principal.role)) {
        throw new ForbiddenError("You cannot escalate a member above your own role.");
      }
    }

    const nextRole: Role = body.role ?? target.role;

    // Defense-in-depth last-active-owner invariant check.
    if (target.role === "owner" && (body.disabled === true || nextRole !== "owner")) {
      const activeOwners = await db
        .prepare(
          `SELECT COUNT(*) AS cnt
           FROM organization_memberships
           WHERE organization_id = ? AND role = 'owner' AND disabled_at IS NULL`,
        )
        .bind(organizationId)
        .first<{ cnt: number }>();
      if ((activeOwners?.cnt ?? 0) <= 1) {
        throw new ForbiddenError("Cannot disable or demote the last active owner.");
      }
    }

    const roleChanged = () =>
      new ConflictError(
        ERROR_CODES.CONFLICT,
        "Member role changed concurrently. Refresh and try again.",
      );
    const now = Date.now();
    const statements = [
      // Fenced on the role checked above, so a concurrent role change cannot bypass
      // `canManageMember`: a mismatch yields NULL and aborts the batch. `disabled_at` is written
      // only on request, so a role change never undoes a concurrent disable.
      db
        .prepare(
          `UPDATE organization_memberships
           SET role = CASE WHEN role = ?1 THEN ?2 END,
               disabled_at = CASE ?3 WHEN 1 THEN ?4 WHEN 0 THEN NULL ELSE disabled_at END
           WHERE organization_id = ?5 AND user_id = ?6
           RETURNING role, disabled_at`,
        )
        .bind(
          target.role,
          nextRole,
          body.disabled === undefined ? null : Number(body.disabled),
          now,
          organizationId,
          targetUserId,
        ),
      auditCaller(
        c,
        body.disabled ? "member.disabled" : "member.updated",
        { type: "user", id: targetUserId },
        {
          previousRole: target.role,
          newRole: nextRole,
          disabled: body.disabled ?? target.disabled_at !== null,
        },
      ),
    ];
    if (body.disabled) {
      // Purge ALL sessions for that user in this workspace AND any pending unaccepted invitations
      // for that email so stale cookies or pre-existing invite links can never revive access.
      statements.push(
        db
          .prepare("DELETE FROM sessions WHERE user_id = ? AND organization_id = ?")
          .bind(targetUserId, organizationId),
        db
          .prepare(
            `DELETE FROM organization_invitations
             WHERE organization_id = ? AND lower(email) = lower(?) AND accepted_at IS NULL`,
          )
          .bind(organizationId, target.email),
      );
    }

    const [updated] = await db
      .batch<{ role: Role; disabled_at: number | null }>(statements)
      .catch((err: unknown) => {
        throw isGuardAbort(err) ? roleChanged() : err;
      });
    const member = updated?.results[0];
    if (!member) {
      throw roleChanged();
    }

    return c.json({
      member: {
        userId: target.user_id,
        email: target.email,
        name: target.name,
        role: member.role,
        disabled: member.disabled_at !== null,
        disabledAt: member.disabled_at,
      },
    });
  });

  // ---------------------------------------------------------------------------
  // GET /invitations, POST /invitations, DELETE /invitations/:id (admin+)
  // ---------------------------------------------------------------------------
  router.get("/invitations", requireAdmin, async (c) => {
    const page = await listPage<InvitationRow>(
      c,
      `SELECT ${INVITATION_COLUMNS} FROM organization_invitations WHERE organization_id = ?`,
      { createdAt: "created_at", id: "id", order: "DESC" },
    );
    return c.json({ ...page, items: page.items.map(toInvitation) });
  });

  router.post("/invitations", requireAdmin, async (c) => {
    const { principal, actorLabel } = buildActor(c);
    const { organizationId, userId } = principal;
    const db = c.env.DB;

    // Spec 02 §4.4: WRITE_RATE_LIMIT (`invite:<userId>`) + 20/org/day cap.
    await checkNativeRateLimit(c.env, "WRITE_RATE_LIMIT", `invite:${userId}`);
    await checkD1RateLimit(db, {
      key: `d1:invite:org:day:${organizationId}`,
      limit: MAX_DAILY_INVITATIONS_PER_ORG,
      windowMs: ONE_DAY_MS,
    });

    const body = await parseJsonBody(c, createInvitationSchema);
    const { email } = parseEmailParts(body.email);

    // Non-owner cannot invite role >= actor role (admins can only invite agents).
    if (principal.role !== "owner" && getRoleRank(body.role) >= getRoleRank(principal.role)) {
      throw new ForbiddenError("Only workspace owners can invite administrators.");
    }

    const workspace = await db
      .prepare(
        `SELECT o.name, m.user_id AS member_user_id, m.disabled_at AS member_disabled_at
         FROM organizations o
         LEFT JOIN users u ON lower(u.email) = ?
         LEFT JOIN organization_memberships m ON m.organization_id = o.id AND m.user_id = u.id
         WHERE o.id = ?
         LIMIT 1`,
      )
      .bind(email, organizationId)
      .first<{ name: string; member_user_id: string | null; member_disabled_at: number | null }>();
    if (!workspace) {
      throw new NotFoundError("Organization not found.");
    }

    // B1: Reject inviting ANY email that already has a membership row (active OR disabled!).
    if (workspace.member_user_id !== null) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        workspace.member_disabled_at !== null
          ? "This user has a disabled membership in this workspace. Re-enable them from Members instead of sending a new invitation."
          : "A user with this email is already a member of this workspace.",
      );
    }

    const now = Date.now();
    const invitationId = generateId(ID_PREFIXES.organizationInvitation);
    const rawToken = generateOneTimeToken();
    const tokenHash = await hashInviteOrResetToken(c.get("keyring"), "invite", rawToken);

    const [, inserted] = await db
      .batch<InvitationRow>([
        db
          .prepare(
            `DELETE FROM organization_invitations
             WHERE organization_id = ? AND lower(email) = ? AND accepted_at IS NULL AND expires_at <= ?`,
          )
          .bind(organizationId, email, now),
        // At most 1 pending invitation per (organization_id, lower(email)): with one still pending
        // the email is NULL, which aborts the batch even for concurrent requests.
        db
          .prepare(
            `INSERT INTO organization_invitations (
               id, organization_id, email, role, token_hash,
               invited_by_user_id, expires_at, accepted_at, created_at
             ) VALUES (?1, ?2, CASE WHEN NOT EXISTS (
               SELECT 1 FROM organization_invitations
               WHERE organization_id = ?2 AND lower(email) = ?3 AND accepted_at IS NULL
             ) THEN ?3 END, ?4, ?5, ?6, ?7, NULL, ?8)
             RETURNING ${INVITATION_COLUMNS}`,
          )
          .bind(
            invitationId,
            organizationId,
            email,
            body.role,
            tokenHash,
            userId,
            now + INVITATION_TTL_MS,
            now,
          ),
        auditCaller(
          c,
          "invitation.created",
          { type: "invitation", id: invitationId },
          { role: body.role },
        ),
      ])
      .catch((err: unknown) => {
        throw isGuardAbort(err)
          ? new ConflictError(
              ERROR_CODES.CONFLICT,
              "A pending invitation already exists for this email address.",
            )
          : err;
      });

    const appUrl = resolveCanonicalAppUrl(c.env, c.req.url);
    const inviteUrl = `${appUrl}/accept-invitation?token=${encodeURIComponent(rawToken)}`;
    if (deps?.sendSystemMail) {
      c.get("waitUntil")(
        deps.sendSystemMail(c.env, db, {
          kind: "invitation",
          to: email,
          subject: `You're invited to join ${workspace.name} on Rezolv`,
          text: `${actorLabel} invited you to join ${workspace.name} as ${body.role}.\n\nAccept your invitation within 7 days:\n\n${inviteUrl}`,
          organizationId,
          idempotencyKey: invitationId,
        }),
      );
    }

    return c.json({ invitation: toInvitation(inserted!.results[0]!), inviteUrl }, 201);
  });

  router.delete("/invitations/:id", requireAdmin, writeLimit("org-invite-del"), async (c) => {
    const id = c.req.param("id").trim();
    const deleted = await c.env.DB.prepare(
      `DELETE FROM organization_invitations
       WHERE id = ? AND organization_id = ? AND accepted_at IS NULL`,
    )
      .bind(id, requirePrincipal(c).organizationId)
      .run();
    assertSingleRowChanged(deleted, () => new NotFoundError("Pending invitation not found."));
    await auditCaller(c, "invitation.revoked", { type: "invitation", id }).run();
    return c.json({ ok: true, id });
  });

  // ---------------------------------------------------------------------------
  // GET /inboxes (any member), POST / PATCH / DELETE /inboxes (admin+)
  // ---------------------------------------------------------------------------
  router.get("/inboxes", async (c) => {
    const limit = clampPaginationLimit(c.req.query("limit"), DEFAULT_LIST_LIMIT, MAX_LIST_LIMIT);
    const includeDisabled = c.req.query("includeDisabled") === "true";
    // Active inboxes come first, so disabled ones can never push them past the limit.
    const { results } = await c.env.DB.prepare(
      `SELECT ${INBOX_COLUMNS}
       FROM inboxes
       WHERE organization_id = ? ${includeDisabled ? "" : "AND disabled_at IS NULL"}
       ORDER BY is_default DESC, disabled_at IS NOT NULL, created_at ASC, id ASC
       LIMIT ?`,
    )
      .bind(requirePrincipal(c).organizationId, limit)
      .all<InboxRow>();
    return c.json({ items: results.map(toInbox) });
  });

  router.post("/inboxes", requireAdmin, writeLimit("org-inbox"), async (c) => {
    const { organizationId } = requirePrincipal(c);
    const body = await parseJsonBody(c, createInboxSchema);
    const { email } = validateInboxEmailAddress(
      body.emailAddress,
      resolveAllowedInboxDomains(c.env),
    );

    const inboxId = generateId(ID_PREFIXES.inbox);
    // Once the active inbox quota is used up the name is NULL, which aborts the batch.
    const write = c.env.DB.prepare(
      `INSERT INTO inboxes (
         id, organization_id, name, email_address, provider,
         is_default, disabled_at, created_at, updated_at
       ) VALUES (?1, ?2, CASE WHEN (
         SELECT COUNT(*) FROM inboxes WHERE organization_id = ?2 AND disabled_at IS NULL
       ) < ${MAX_ACTIVE_INBOXES_PER_ORG} THEN ?3 END, ?4, ?5, 0, NULL, ?6, ?6)`,
    ).bind(inboxId, organizationId, body.name, email, body.provider, Date.now());

    const inbox = await commitInbox(
      c,
      inboxId,
      write,
      body.isDefault ? inboxId : null,
      auditCaller(
        c,
        "inbox.created",
        { type: "inbox", id: inboxId },
        { provider: body.provider, isDefault: body.isDefault },
      ),
    );
    return c.json({ inbox }, 201);
  });

  router.patch("/inboxes/:id", requireAdmin, writeLimit("org-inbox"), async (c) => {
    const { organizationId } = requirePrincipal(c);
    const body = await parseJsonBody(c, patchInboxSchema);
    const changes = body.emailAddress
      ? {
          ...body,
          emailAddress: validateInboxEmailAddress(
            body.emailAddress,
            resolveAllowedInboxDomains(c.env),
          ).email,
        }
      : body;

    const existing = await findInbox(
      c.env.DB,
      organizationId,
      c.req.param("id").trim(),
    ).first<InboxRow>();
    if (!existing) {
      throw new NotFoundError("Inbox not found.");
    }

    const disabled = body.disabled ?? existing.disabled_at !== null;
    if (body.isDefault === true && disabled) {
      throw new ValidationError("A disabled inbox cannot be set as the default inbox.");
    }
    if (body.isDefault === false && existing.is_default === 1 && !disabled) {
      throw new ValidationError(
        "Promote another active inbox to default instead of unsetting the default inbox.",
      );
    }

    return c.json({ inbox: await updateInbox(c, existing, changes) });
  });

  router.delete("/inboxes/:id", requireAdmin, writeLimit("org-inbox"), async (c) => {
    const { organizationId } = requirePrincipal(c);
    const existing = await findInbox(
      c.env.DB,
      organizationId,
      c.req.param("id").trim(),
    ).first<InboxRow>();
    if (!existing || existing.disabled_at !== null) {
      throw new NotFoundError("Active inbox not found.");
    }
    const { id, disabledAt } = await updateInbox(c, existing, { disabled: true });
    return c.json({ ok: true, id, disabledAt });
  });

  // ---------------------------------------------------------------------------
  // GET /api-keys, POST /api-keys, DELETE /api-keys/:id (admin+)
  // ---------------------------------------------------------------------------
  router.get("/api-keys", requireAdmin, async (c) => {
    const page = await listPage<ApiKeyRow>(
      c,
      `SELECT ${API_KEY_COLUMNS} FROM api_keys WHERE organization_id = ?`,
      { createdAt: "created_at", id: "id", order: "DESC" },
    );
    return c.json({ ...page, items: page.items.map(toApiKey) });
  });

  router.post("/api-keys", requireAdmin, writeLimit("org-apikey"), async (c) => {
    const { organizationId, userId, role } = requirePrincipal(c);
    const db = c.env.DB;
    const body = await parseJsonBody(c, createApiKeySchema);

    const scopes = [...new Set(body.scopes)];
    const forbiddenScope = scopes.find((scope) => !ROLE_SCOPES[role].has(scope));
    if (forbiddenScope) {
      throw new ForbiddenError(`Your role does not permit granting scope "${forbiddenScope}".`);
    }

    const inboxIds = body.inboxIds ? [...new Set(body.inboxIds)] : null;
    if (inboxIds && inboxIds.length > 0) {
      const found = await db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM inboxes
           WHERE organization_id = ? AND id IN (SELECT value FROM json_each(?))`,
        )
        .bind(organizationId, JSON.stringify(inboxIds))
        .first<{ cnt: number }>();
      if (found?.cnt !== inboxIds.length) {
        throw new AppError(
          ERROR_CODES.INVALID_INBOX_ID,
          "One or more inboxIds do not belong to this workspace.",
          400,
        );
      }
    }

    const now = Date.now();
    if (body.expiresAt && body.expiresAt <= now) {
      throw new ValidationError("expiresAt must be in the future.");
    }
    const expiresAt =
      body.expiresAt ?? (body.expiresInDays ? now + body.expiresInDays * ONE_DAY_MS : null);

    const apiKeyId = generateId(ID_PREFIXES.apiKey);
    const key = generateApiKey();
    const prefix = extractApiKeyPrefix(key);
    const [inserted] = await db.batch<ApiKeyRow>([
      db
        .prepare(
          `INSERT INTO api_keys (
             id, organization_id, name, prefix, key_hash, scopes, inbox_ids,
             created_by_user_id, last_used_at, expires_at, revoked_at, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL, ?, ?)
           RETURNING ${API_KEY_COLUMNS}`,
        )
        .bind(
          apiKeyId,
          organizationId,
          body.name,
          prefix,
          await hashApiKey(c.get("keyring"), key),
          JSON.stringify(scopes),
          inboxIds && JSON.stringify(inboxIds),
          userId,
          expiresAt,
          now,
          now,
        ),
      auditCaller(
        c,
        "api_key.created",
        { type: "api_key", id: apiKeyId },
        { prefix, scopes, inboxRestricted: inboxIds !== null },
      ),
    ]);

    return c.json({ apiKey: toApiKey(inserted!.results[0]!), key }, 201);
  });

  router.delete("/api-keys/:id", requireAdmin, writeLimit("org-apikey"), async (c) => {
    const id = c.req.param("id").trim();
    const now = Date.now();
    const revoked = await c.env.DB.prepare(
      `UPDATE api_keys
       SET revoked_at = ?, updated_at = ?
       WHERE id = ? AND organization_id = ? AND revoked_at IS NULL`,
    )
      .bind(now, now, id, requirePrincipal(c).organizationId)
      .run();
    assertSingleRowChanged(revoked, () => new NotFoundError("Active API key not found."));
    await auditCaller(c, "api_key.revoked", { type: "api_key", id }).run();
    return c.json({ ok: true, id, revokedAt: now });
  });

  return router;
}
