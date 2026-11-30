// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono } from "hono";
import * as z from "zod";
import { canManageMember, chunkD1Params, getRoleRank, MAX_INBOX_IDS } from "../core";
import {
  extractApiKeyPrefix,
  generateApiKey,
  generateOneTimeToken,
  hashApiKey,
  hashInviteOrResetToken,
  isR2SsecEnabled,
  resolveSearchEncryptionMode,
} from "../crypto";
import {
  assertSingleRowChanged,
  getChangedRowCount,
  isUniqueConstraintError,
} from "../db/d1-helpers";
import {
  checkD1RateLimit,
  checkNativeRateLimit,
  negativeApiKeyCache,
  requirePrincipal,
  requireRole,
  requireSession,
  requireSessionAuth,
  ROLE_SCOPES,
  type AppEnv,
} from "../middleware";
import { sanitizeLogPayload } from "../security";
import {
  buildActivityLogStatement,
  recordActivity,
  SATISFACTION_SETTING_KEY,
} from "../services/primitives";
import {
  AppError,
  ConflictError,
  ERROR_CODES,
  ForbiddenError,
  NotFoundError,
  ValidationError,
} from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import {
  API_SCOPES,
  INVITE_ROLES,
  MAIL_PROVIDERS,
  ROLES,
  type ApiScope,
  type InviteRole,
  type MailProviderId,
  type Role,
} from "../shared/types";
import {
  INVITATION_TTL_MS,
  parseEmailParts,
  parseJsonBody,
  resolveAllowedInboxDomains,
  resolveCanonicalAppUrl,
  resolveDeploymentMode,
  validateInboxEmailAddress,
  type SystemMailMessage,
  type SystemMailSender,
} from "./auth";

const ONE_DAY_MS = 24 * 60 * 60_000;
const MAX_ACTIVE_INBOXES_PER_ORG = 25;
const MAX_DAILY_INVITATIONS_PER_ORG = 20;
const DEFAULT_LIST_LIMIT = 50;
const MAX_LIST_LIMIT = 100;
const MAX_D1_IN_CHUNK = 50;

export const AI_SETTING_KEY = "ai";
export const RETENTION_SETTING_KEY = "retention";
export const GENERAL_SETTING_KEY = "general";

/**
 * Exact allow-list of FLE / R2 SSE-C tables carrying `(organization_id, enc_key_version)`.
 * Table names are compile-time constants (never interpolated from user input).
 */
export const FLE_ROTATION_TABLES = [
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

export type FleRotationTable = (typeof FLE_ROTATION_TABLES)[number];

export interface OrganizationRoutesDeps {
  readonly sendSystemMail?: SystemMailSender;
}

export interface SatisfactionSettingValue {
  readonly enabled: boolean;
  readonly promptText?: string;
}

export interface AiSettingValue {
  readonly aiEnabled: boolean;
  readonly aiEgressConsent: boolean;
  readonly aiEgressConsentAt: number | null;
  readonly aiEgressConsentByUserId: string | null;
  readonly model?: string;
}

export interface RetentionSettingValue {
  readonly resolvedTicketRetentionDays: number | null;
  readonly closedTicketRetentionDays: number | null;
  readonly auditLogRetentionDays: number | null;
}

export interface GeneralSettingValue {
  readonly timezone?: string;
  readonly defaultLocale?: string;
  readonly brandName?: string;
  readonly brandColor?: string;
}

export interface OrganizationSettingsPayload {
  readonly satisfaction: SatisfactionSettingValue;
  readonly ai: AiSettingValue;
  readonly retention: RetentionSettingValue;
  readonly general: GeneralSettingValue;
}

const DEFAULT_SATISFACTION_SETTING: SatisfactionSettingValue = {
  enabled: false,
};

const DEFAULT_AI_SETTING: AiSettingValue = {
  aiEnabled: false,
  aiEgressConsent: false,
  aiEgressConsentAt: null,
  aiEgressConsentByUserId: null,
};

const DEFAULT_RETENTION_SETTING: RetentionSettingValue = {
  resolvedTicketRetentionDays: null,
  closedTicketRetentionDays: null,
  auditLogRetentionDays: null,
};

const DEFAULT_GENERAL_SETTING: GeneralSettingValue = {};

// --- Zod Schemas ---

const satisfactionSettingPatchSchema = z
  .object({
    enabled: z.boolean(),
    promptText: z.string().trim().min(1).max(500).optional(),
  })
  .strict();

const aiSettingPatchSchema = z
  .object({
    aiEnabled: z.boolean(),
    aiEgressConsent: z.boolean().optional(),
    model: z.string().trim().min(1).max(120).optional(),
  })
  .strict();

const retentionSettingPatchSchema = z
  .object({
    resolvedTicketRetentionDays: z.number().int().min(1).max(3_650).nullable().optional(),
    closedTicketRetentionDays: z.number().int().min(1).max(3_650).nullable().optional(),
    auditLogRetentionDays: z.number().int().min(7).max(3_650).nullable().optional(),
  })
  .strict();

const generalSettingPatchSchema = z
  .object({
    timezone: z.string().trim().min(1).max(80).optional(),
    defaultLocale: z.string().trim().min(2).max(32).optional(),
    brandName: z.string().trim().min(1).max(120).optional(),
    brandColor: z
      .string()
      .trim()
      .regex(/^#[0-9a-fA-F]{6}$/, "brandColor must be a 6-digit hex color.")
      .optional(),
  })
  .strict();

const patchSettingsSchema = z
  .object({
    name: z.string().trim().min(1).max(120).optional(),
    supportEmail: z.string().trim().min(3).max(254).optional(),
    satisfaction: satisfactionSettingPatchSchema.optional(),
    ai: aiSettingPatchSchema.optional(),
    retention: retentionSettingPatchSchema.optional(),
    general: generalSettingPatchSchema.optional(),
  })
  .strict()
  .refine(
    (data) =>
      data.name !== undefined ||
      data.supportEmail !== undefined ||
      data.satisfaction !== undefined ||
      data.ai !== undefined ||
      data.retention !== undefined ||
      data.general !== undefined,
    { message: "At least one setting field must be provided." },
  );

const patchMemberSchema = z
  .object({
    role: z.enum(ROLES).optional(),
    disabled: z.boolean().optional(),
  })
  .strict()
  .refine((data) => data.role !== undefined || data.disabled !== undefined, {
    message: "At least one of role or disabled must be provided.",
  });

const createInvitationSchema = z
  .object({
    email: z.string().trim().min(3).max(254),
    role: z.enum(INVITE_ROLES).default("agent"),
  })
  .strict();

const createInboxSchema = z
  .object({
    name: z.string().trim().min(1).max(120),
    emailAddress: z.string().trim().min(3).max(254),
    provider: z.enum(MAIL_PROVIDERS).default("cloudflare"),
    isDefault: z.boolean().optional().default(false),
  })
  .strict();

const patchInboxSchema = z
  .object({
    name: z.string().trim().min(1).max(120).optional(),
    emailAddress: z.string().trim().min(3).max(254).optional(),
    provider: z.enum(MAIL_PROVIDERS).optional(),
    isDefault: z.boolean().optional(),
    disabled: z.boolean().optional(),
  })
  .strict()
  .refine(
    (data) =>
      data.name !== undefined ||
      data.emailAddress !== undefined ||
      data.provider !== undefined ||
      data.isDefault !== undefined ||
      data.disabled !== undefined,
    { message: "At least one inbox field must be provided." },
  );

const createApiKeySchema = z
  .object({
    name: z.string().trim().min(1).max(120),
    scopes: z.array(z.enum(API_SCOPES)).min(1, "At least one scope is required.").max(32),
    inboxIds: z.array(z.string().trim().min(1).max(128)).max(MAX_INBOX_IDS).nullable().optional(),
    expiresAt: z.number().int().positive().nullable().optional(),
    expiresInDays: z.number().int().min(1).max(3_650).optional(),
  })
  .strict();

// --- Helpers ---

function parseListLimit(raw: string | undefined): number {
  if (!raw) {
    return DEFAULT_LIST_LIMIT;
  }
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new ValidationError("limit must be a positive integer.");
  }
  return Math.min(parsed, MAX_LIST_LIMIT);
}

function safeJsonParse(raw: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Ignore corrupt JSON and fall back to typed defaults.
  }
  return null;
}

function parseSatisfactionSetting(raw: string | undefined): SatisfactionSettingValue {
  if (!raw) {
    return { ...DEFAULT_SATISFACTION_SETTING };
  }
  const obj = safeJsonParse(raw);
  if (!obj) {
    return { ...DEFAULT_SATISFACTION_SETTING };
  }
  return {
    enabled: obj.enabled === true,
    ...(typeof obj.promptText === "string" && obj.promptText.length > 0
      ? { promptText: obj.promptText }
      : {}),
  };
}

function parseAiSetting(raw: string | undefined): AiSettingValue {
  if (!raw) {
    return { ...DEFAULT_AI_SETTING };
  }
  const obj = safeJsonParse(raw);
  if (!obj) {
    return { ...DEFAULT_AI_SETTING };
  }
  const aiEnabled = obj.aiEnabled === true;
  const aiEgressConsent = obj.aiEgressConsent === true;
  return {
    aiEnabled: aiEnabled && aiEgressConsent,
    aiEgressConsent,
    aiEgressConsentAt:
      typeof obj.aiEgressConsentAt === "number" && Number.isFinite(obj.aiEgressConsentAt)
        ? obj.aiEgressConsentAt
        : null,
    aiEgressConsentByUserId:
      typeof obj.aiEgressConsentByUserId === "string" && obj.aiEgressConsentByUserId.length > 0
        ? obj.aiEgressConsentByUserId
        : null,
    ...(typeof obj.model === "string" && obj.model.length > 0 ? { model: obj.model } : {}),
  };
}

function parseRetentionSetting(raw: string | undefined): RetentionSettingValue {
  if (!raw) {
    return { ...DEFAULT_RETENTION_SETTING };
  }
  const obj = safeJsonParse(raw);
  if (!obj) {
    return { ...DEFAULT_RETENTION_SETTING };
  }
  const readNullableInt = (val: unknown): number | null =>
    typeof val === "number" && Number.isSafeInteger(val) && val > 0 ? val : null;
  return {
    resolvedTicketRetentionDays: readNullableInt(obj.resolvedTicketRetentionDays),
    closedTicketRetentionDays: readNullableInt(obj.closedTicketRetentionDays),
    auditLogRetentionDays: readNullableInt(obj.auditLogRetentionDays),
  };
}

function parseGeneralSetting(raw: string | undefined): GeneralSettingValue {
  if (!raw) {
    return { ...DEFAULT_GENERAL_SETTING };
  }
  const obj = safeJsonParse(raw);
  if (!obj) {
    return { ...DEFAULT_GENERAL_SETTING };
  }
  return {
    ...(typeof obj.timezone === "string" && obj.timezone.length > 0
      ? { timezone: obj.timezone }
      : {}),
    ...(typeof obj.defaultLocale === "string" && obj.defaultLocale.length > 0
      ? { defaultLocale: obj.defaultLocale }
      : {}),
    ...(typeof obj.brandName === "string" && obj.brandName.length > 0
      ? { brandName: obj.brandName }
      : {}),
    ...(typeof obj.brandColor === "string" && obj.brandColor.length > 0
      ? { brandColor: obj.brandColor }
      : {}),
  };
}

async function loadOrganizationAndSettings(
  d1: D1Database,
  organizationId: string,
): Promise<{
  readonly organization: {
    readonly id: string;
    readonly name: string;
    readonly slug: string;
    readonly supportEmail: string;
    readonly createdAt: number;
    readonly updatedAt: number;
  };
  readonly settings: OrganizationSettingsPayload;
}> {
  const [orgRow, settingsResult] = await Promise.all([
    d1
      .prepare(
        `SELECT id, name, slug, support_email, created_at, updated_at
         FROM organizations
         WHERE id = ?
         LIMIT 1`,
      )
      .bind(organizationId)
      .first<{
        id: string;
        name: string;
        slug: string;
        support_email: string;
        created_at: number;
        updated_at: number;
      }>(),
    d1
      .prepare(
        `SELECT key, value
         FROM organization_settings
         WHERE organization_id = ? AND key IN (?, ?, ?, ?)`,
      )
      .bind(
        organizationId,
        SATISFACTION_SETTING_KEY,
        AI_SETTING_KEY,
        RETENTION_SETTING_KEY,
        GENERAL_SETTING_KEY,
      )
      .all<{ key: string; value: string }>(),
  ]);

  if (!orgRow) {
    throw new NotFoundError("Organization not found.");
  }

  const byKey = new Map<string, string>();
  for (const row of settingsResult.results) {
    byKey.set(row.key, row.value);
  }

  return {
    organization: {
      id: orgRow.id,
      name: orgRow.name,
      slug: orgRow.slug,
      supportEmail: orgRow.support_email,
      createdAt: orgRow.created_at,
      updatedAt: orgRow.updated_at,
    },
    settings: {
      satisfaction: parseSatisfactionSetting(byKey.get(SATISFACTION_SETTING_KEY)),
      ai: parseAiSetting(byKey.get(AI_SETTING_KEY)),
      retention: parseRetentionSetting(byKey.get(RETENTION_SETTING_KEY)),
      general: parseGeneralSetting(byKey.get(GENERAL_SETTING_KEY)),
    },
  };
}

function buildSettingUpsertStatement(
  d1: D1Database,
  organizationId: string,
  key: string,
  value: unknown,
  userId: string,
  now: number,
): D1PreparedStatement {
  return d1
    .prepare(
      `INSERT INTO organization_settings (organization_id, key, value, updated_by_user_id, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(organization_id, key) DO UPDATE SET
         value = excluded.value,
         updated_by_user_id = excluded.updated_by_user_id,
         updated_at = excluded.updated_at`,
    )
    .bind(organizationId, key, JSON.stringify(value), userId, now);
}

interface InboxRow {
  readonly id: string;
  readonly organization_id: string;
  readonly name: string;
  readonly email_address: string;
  readonly provider: string;
  readonly is_default: number;
  readonly disabled_at: number | null;
  readonly created_at: number;
  readonly updated_at: number;
}

function formatInbox(row: InboxRow): {
  readonly id: string;
  readonly organizationId: string;
  readonly name: string;
  readonly emailAddress: string;
  readonly provider: MailProviderId;
  readonly isDefault: boolean;
  readonly disabledAt: number | null;
  readonly createdAt: number;
  readonly updatedAt: number;
} {
  return {
    id: row.id,
    organizationId: row.organization_id,
    name: row.name,
    emailAddress: row.email_address,
    provider: row.provider as MailProviderId,
    isDefault: row.is_default === 1,
    disabledAt: row.disabled_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function parseJsonStringArray(raw: string | null): string[] | null {
  if (raw === null) {
    return null;
  }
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

function isValidRole(value: unknown): value is Role {
  return typeof value === "string" && (ROLES as readonly string[]).includes(value);
}

/**
 * Organization routes sub-app (mount at `/api/organization`).
 * Every route requires an active browser session (`requireSessionAuth`), with mutations
 * and sensitive operational views gated by `requireRole("admin")` and Bend 2 `canManageMember`.
 */
export function createOrganizationRoutes(deps?: OrganizationRoutesDeps): Hono<AppEnv> {
  const router = new Hono<AppEnv>();

  // All organization management routes are strictly browser-session authenticated.
  router.use("*", requireSessionAuth);

  // ---------------------------------------------------------------------------
  // GET /settings (any member) & PATCH /settings (admin+)
  // ---------------------------------------------------------------------------
  router.get("/settings", async (c) => {
    const principal = requirePrincipal(c);
    const data = await loadOrganizationAndSettings(c.env.DB, principal.organizationId);
    return c.json(data, 200);
  });

  router.patch("/settings", requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    const session = requireSession(c);
    const requestId = c.get("requestId");

    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `org-settings:${principal.organizationId}:${principal.userId}`,
    );

    const body = await parseJsonBody(c, patchSettingsSchema);
    const current = await loadOrganizationAndSettings(c.env.DB, principal.organizationId);
    const now = Date.now();

    let nextName = current.organization.name;
    let nextSupportEmail = current.organization.supportEmail;
    let orgRowChanged = false;
    const updatedKeys: string[] = [];

    if (body.name !== undefined && body.name !== nextName) {
      nextName = body.name;
      orgRowChanged = true;
      updatedKeys.push("name");
    }

    if (body.supportEmail !== undefined) {
      const allowedDomains = resolveAllowedInboxDomains(c.env);
      const validated = validateInboxEmailAddress(body.supportEmail, allowedDomains);
      if (validated.email !== nextSupportEmail) {
        nextSupportEmail = validated.email;
        orgRowChanged = true;
        updatedKeys.push("supportEmail");
      }
    }

    const statements: D1PreparedStatement[] = [];

    if (orgRowChanged) {
      statements.push(
        c.env.DB.prepare(
          "UPDATE organizations SET name = ?, support_email = ?, updated_at = ? WHERE id = ?",
        ).bind(nextName, nextSupportEmail, now, principal.organizationId),
      );
    }

    if (body.satisfaction !== undefined) {
      const nextSatisfaction: SatisfactionSettingValue = {
        enabled: body.satisfaction.enabled,
        ...(body.satisfaction.promptText !== undefined
          ? { promptText: body.satisfaction.promptText }
          : current.settings.satisfaction.promptText !== undefined
            ? { promptText: current.settings.satisfaction.promptText }
            : {}),
      };
      statements.push(
        buildSettingUpsertStatement(
          c.env.DB,
          principal.organizationId,
          SATISFACTION_SETTING_KEY,
          nextSatisfaction,
          principal.userId,
          now,
        ),
      );
      updatedKeys.push(SATISFACTION_SETTING_KEY);
    }

    if (body.ai !== undefined) {
      const prevAi = current.settings.ai;
      let nextAi: AiSettingValue;

      if (body.ai.aiEnabled) {
        const alreadyConsented =
          prevAi.aiEnabled && prevAi.aiEgressConsent && prevAi.aiEgressConsentAt !== null;

        if (body.ai.aiEgressConsent === false) {
          throw new ValidationError(
            "Enabling AI features requires explicit aiEgressConsent: true acknowledging decrypted ticket egress under FLE.",
          );
        }
        if (!alreadyConsented && body.ai.aiEgressConsent !== true) {
          throw new ValidationError(
            "Enabling AI features requires explicit aiEgressConsent: true acknowledging decrypted ticket egress under FLE.",
          );
        }

        const consentGrantedNow = body.ai.aiEgressConsent === true && !alreadyConsented;
        nextAi = {
          aiEnabled: true,
          aiEgressConsent: true,
          aiEgressConsentAt: consentGrantedNow ? now : (prevAi.aiEgressConsentAt ?? now),
          aiEgressConsentByUserId: consentGrantedNow
            ? principal.userId
            : (prevAi.aiEgressConsentByUserId ?? principal.userId),
          ...(body.ai.model !== undefined
            ? { model: body.ai.model }
            : prevAi.model !== undefined
              ? { model: prevAi.model }
              : {}),
        };
      } else {
        // Turning AI off clears consent so any future re-enable requires fresh explicit consent.
        nextAi = {
          aiEnabled: false,
          aiEgressConsent: false,
          aiEgressConsentAt: null,
          aiEgressConsentByUserId: null,
          ...(body.ai.model !== undefined
            ? { model: body.ai.model }
            : prevAi.model !== undefined
              ? { model: prevAi.model }
              : {}),
        };
      }

      statements.push(
        buildSettingUpsertStatement(
          c.env.DB,
          principal.organizationId,
          AI_SETTING_KEY,
          nextAi,
          principal.userId,
          now,
        ),
      );
      updatedKeys.push(AI_SETTING_KEY);
    }

    if (body.retention !== undefined) {
      const nextRetention: RetentionSettingValue = {
        resolvedTicketRetentionDays:
          body.retention.resolvedTicketRetentionDays !== undefined
            ? body.retention.resolvedTicketRetentionDays
            : current.settings.retention.resolvedTicketRetentionDays,
        closedTicketRetentionDays:
          body.retention.closedTicketRetentionDays !== undefined
            ? body.retention.closedTicketRetentionDays
            : current.settings.retention.closedTicketRetentionDays,
        auditLogRetentionDays:
          body.retention.auditLogRetentionDays !== undefined
            ? body.retention.auditLogRetentionDays
            : current.settings.retention.auditLogRetentionDays,
      };
      statements.push(
        buildSettingUpsertStatement(
          c.env.DB,
          principal.organizationId,
          RETENTION_SETTING_KEY,
          nextRetention,
          principal.userId,
          now,
        ),
      );
      updatedKeys.push(RETENTION_SETTING_KEY);
    }

    if (body.general !== undefined) {
      const nextGeneral: GeneralSettingValue = {
        ...current.settings.general,
        ...(body.general.timezone !== undefined ? { timezone: body.general.timezone } : {}),
        ...(body.general.defaultLocale !== undefined
          ? { defaultLocale: body.general.defaultLocale }
          : {}),
        ...(body.general.brandName !== undefined ? { brandName: body.general.brandName } : {}),
        ...(body.general.brandColor !== undefined ? { brandColor: body.general.brandColor } : {}),
      };
      statements.push(
        buildSettingUpsertStatement(
          c.env.DB,
          principal.organizationId,
          GENERAL_SETTING_KEY,
          nextGeneral,
          principal.userId,
          now,
        ),
      );
      updatedKeys.push(GENERAL_SETTING_KEY);
    }

    if (statements.length > 0) {
      statements.push(
        buildActivityLogStatement(c.env.DB, {
          organizationId: principal.organizationId,
          actorUserId: principal.userId,
          actorType: "user",
          actorLabel: session.userName,
          eventType: "organization.settings_updated",
          entityType: "organization",
          entityId: principal.organizationId,
          metadata: { updatedKeys },
          requestId,
          createdAt: now,
        }).statement,
      );
      await c.env.DB.batch(statements);
    }

    const updated = await loadOrganizationAndSettings(c.env.DB, principal.organizationId);
    return c.json(updated, 200);
  });

  // ---------------------------------------------------------------------------
  // GET /encryption (admin+) — FLE key status & equality-seek rotation progress
  // ---------------------------------------------------------------------------
  router.get("/encryption", requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    const keyring = c.get("keyring");

    const activeKeyId = keyring.activeKeyId;
    const keyIds = [...keyring.keyIds];
    const retiredKeyIds = [...keyring.retiredKeyIds()];
    const searchEncryptionMode = resolveSearchEncryptionMode(c.env.SEARCH_ENCRYPTION_MODE);
    const r2SsecEnabled = isR2SsecEnabled(c.env.R2_SSEC_ENABLED);
    const deploymentMode = resolveDeploymentMode(c.env.DEPLOYMENT_MODE);
    const allowedInboxDomains = resolveAllowedInboxDomains(c.env);

    let byTable: { readonly table: FleRotationTable; readonly pending: number }[];
    let pendingTotal = 0;

    if (retiredKeyIds.length === 0) {
      // Zero retired keys => 0 pending across all FLE tables with zero DB queries.
      byTable = FLE_ROTATION_TABLES.map((table) => ({ table, pending: 0 }));
    } else {
      // Equality seeks `WHERE organization_id = ? AND enc_key_version IN (?, ...)` chunked <= 50 params.
      const retiredChunks = chunkD1Params(retiredKeyIds, MAX_D1_IN_CHUNK);
      const countByTable = new Map<FleRotationTable, number>();
      for (const table of FLE_ROTATION_TABLES) {
        countByTable.set(table, 0);
      }

      for (const chunk of retiredChunks) {
        const placeholders = chunk.map(() => "?").join(", ");
        const statements = FLE_ROTATION_TABLES.map((table) =>
          c.env.DB.prepare(
            `SELECT COUNT(*) AS cnt FROM ${table} WHERE organization_id = ? AND enc_key_version IN (${placeholders})`,
          ).bind(principal.organizationId, ...chunk),
        );

        const batchResults = await c.env.DB.batch<{ cnt: number }>(statements);
        for (let i = 0; i < FLE_ROTATION_TABLES.length; i += 1) {
          const table = FLE_ROTATION_TABLES[i]!;
          const row = batchResults[i]?.results?.[0];
          const count = typeof row?.cnt === "number" ? row.cnt : 0;
          countByTable.set(table, (countByTable.get(table) ?? 0) + count);
        }
      }

      byTable = FLE_ROTATION_TABLES.map((table) => {
        const pending = countByTable.get(table) ?? 0;
        pendingTotal += pending;
        return { table, pending };
      });
    }

    return c.json(
      {
        activeKeyId,
        keyIds,
        retiredKeyIds,
        searchEncryptionMode,
        r2SsecEnabled,
        deploymentMode,
        allowedInboxDomains,
        rotation: {
          pendingTotal,
          byTable,
        },
      },
      200,
    );
  });

  // ---------------------------------------------------------------------------
  // GET /members (any member) & PATCH /members/:userId (admin+ + Bend 2 RBAC)
  // ---------------------------------------------------------------------------
  router.get("/members", async (c) => {
    const principal = requirePrincipal(c);
    const limit = parseListLimit(c.req.query("limit"));

    const result = await c.env.DB.prepare(
      `SELECT
         m.user_id,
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
       WHERE m.organization_id = ?
       ORDER BY m.created_at ASC, m.user_id ASC
       LIMIT ?`,
    )
      .bind(principal.organizationId, limit)
      .all<{
        user_id: string;
        role: string;
        disabled_at: number | null;
        created_at: number;
        email: string;
        name: string;
        avatar_url: string | null;
        last_login_at: number | null;
        user_disabled_at: number | null;
      }>();

    return c.json(
      {
        items: result.results.map((row) => ({
          userId: row.user_id,
          email: row.email,
          name: row.name,
          avatarUrl: row.avatar_url,
          role: row.role as Role,
          disabled: row.disabled_at !== null || row.user_disabled_at !== null,
          disabledAt: row.disabled_at,
          lastLoginAt: row.last_login_at,
          createdAt: row.created_at,
        })),
      },
      200,
    );
  });

  router.patch("/members/:userId", requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    const session = requireSession(c);
    const requestId = c.get("requestId");
    const targetUserId = c.req.param("userId").trim();

    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `org-member:${principal.organizationId}:${principal.userId}`,
    );

    const body = await parseJsonBody(c, patchMemberSchema);

    // Self-change is strictly forbidden (Spec 02 §2.5).
    if (targetUserId === principal.userId) {
      throw new ForbiddenError(
        "You cannot change your own role or disable your own workspace membership.",
      );
    }

    const target = await c.env.DB.prepare(
      `SELECT m.user_id, m.role, m.disabled_at, u.email, u.name
       FROM organization_memberships m
       INNER JOIN users u ON u.id = m.user_id
       WHERE m.organization_id = ? AND m.user_id = ?
       LIMIT 1`,
    )
      .bind(principal.organizationId, targetUserId)
      .first<{
        user_id: string;
        role: string;
        disabled_at: number | null;
        email: string;
        name: string;
      }>();

    if (!target || !isValidRole(target.role)) {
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
    const now = Date.now();
    const nextDisabledAt =
      body.disabled === undefined ? target.disabled_at : body.disabled ? now : null;

    // Defense-in-depth last-active-owner invariant check.
    if (target.role === "owner" && (nextDisabledAt !== null || nextRole !== "owner")) {
      const activeOwners = await c.env.DB.prepare(
        `SELECT COUNT(*) AS cnt
         FROM organization_memberships
         WHERE organization_id = ? AND role = 'owner' AND disabled_at IS NULL`,
      )
        .bind(principal.organizationId)
        .first<{ cnt: number }>();
      if ((activeOwners?.cnt ?? 0) <= 1) {
        throw new ForbiddenError("Cannot disable or demote the last active owner.");
      }
    }

    // Fence membership mutation on `role = target.role` (`meta.changes === 1`) so concurrent role
    // escalations/changes cannot bypass `canManageMember` or spuriously purge sessions/invites.
    const updateRes = await c.env.DB.prepare(
      `UPDATE organization_memberships
       SET role = ?, disabled_at = ?
       WHERE organization_id = ? AND user_id = ? AND role = ?`,
    )
      .bind(nextRole, nextDisabledAt, principal.organizationId, targetUserId, target.role)
      .run();

    assertSingleRowChanged(
      updateRes,
      () =>
        new ConflictError(
          ERROR_CODES.CONFLICT,
          "Member role changed concurrently. Refresh and try again.",
        ),
    );

    const followUpStatements: D1PreparedStatement[] = [];
    if (body.disabled === true) {
      // Purge ALL sessions for that user in this workspace AND any pending unaccepted invitations
      // for that email so stale cookies or pre-existing invite links can never revive access.
      followUpStatements.push(
        c.env.DB.prepare("DELETE FROM sessions WHERE user_id = ? AND organization_id = ?").bind(
          targetUserId,
          principal.organizationId,
        ),
        c.env.DB.prepare(
          `DELETE FROM organization_invitations
           WHERE organization_id = ? AND lower(email) = ? AND accepted_at IS NULL`,
        ).bind(principal.organizationId, target.email.trim().toLowerCase()),
      );
    }

    followUpStatements.push(
      buildActivityLogStatement(c.env.DB, {
        organizationId: principal.organizationId,
        actorUserId: principal.userId,
        actorType: "user",
        actorLabel: session.userName,
        eventType: body.disabled === true ? "member.disabled" : "member.updated",
        entityType: "user",
        entityId: targetUserId,
        metadata: {
          previousRole: target.role,
          newRole: nextRole,
          disabled: nextDisabledAt !== null,
        },
        requestId,
        createdAt: now,
      }).statement,
    );

    await c.env.DB.batch(followUpStatements);

    if (body.disabled === true || (body.role !== undefined && body.role !== target.role)) {
      negativeApiKeyCache.clear();
    }

    return c.json(
      {
        member: {
          userId: target.user_id,
          email: target.email,
          name: target.name,
          role: nextRole,
          disabled: nextDisabledAt !== null,
          disabledAt: nextDisabledAt,
        },
      },
      200,
    );
  });

  // ---------------------------------------------------------------------------
  // GET /invitations, POST /invitations, DELETE /invitations/:id (admin+)
  // ---------------------------------------------------------------------------
  router.get("/invitations", requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    const limit = parseListLimit(c.req.query("limit"));

    const result = await c.env.DB.prepare(
      `SELECT
         id,
         organization_id,
         email,
         role,
         invited_by_user_id,
         expires_at,
         accepted_at,
         created_at
       FROM organization_invitations
       WHERE organization_id = ?
       ORDER BY created_at DESC, id DESC
       LIMIT ?`,
    )
      .bind(principal.organizationId, limit)
      .all<{
        id: string;
        organization_id: string;
        email: string;
        role: string;
        invited_by_user_id: string | null;
        expires_at: number;
        accepted_at: number | null;
        created_at: number;
      }>();

    const now = Date.now();
    return c.json(
      {
        items: result.results.map((row) => ({
          id: row.id,
          email: row.email,
          role: row.role as InviteRole,
          invitedByUserId: row.invited_by_user_id,
          expiresAt: row.expires_at,
          acceptedAt: row.accepted_at,
          expired: row.expires_at <= now && row.accepted_at === null,
          createdAt: row.created_at,
        })),
      },
      200,
    );
  });

  router.post("/invitations", requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    const session = requireSession(c);
    const keyring = c.get("keyring");
    const requestId = c.get("requestId");
    const waitUntil = c.get("waitUntil");

    // Spec 02 §4.4: WRITE_RATE_LIMIT (`invite:<userId>`) + 20/org/day cap.
    await checkNativeRateLimit(c.env, "WRITE_RATE_LIMIT", `invite:${principal.userId}`);
    await checkD1RateLimit(c.env.DB, {
      key: `d1:invite:org:day:${principal.organizationId}`,
      limit: MAX_DAILY_INVITATIONS_PER_ORG,
      windowMs: ONE_DAY_MS,
    });

    const body = await parseJsonBody(c, createInvitationSchema);
    const inviteEmail = parseEmailParts(body.email).email;

    // Non-owner cannot invite role >= actor role (admins can only invite agents).
    if (principal.role !== "owner" && getRoleRank(body.role) >= getRoleRank(principal.role)) {
      throw new ForbiddenError("Only workspace owners can invite administrators.");
    }

    const now = Date.now();
    const [existingMember, pendingInvite] = await Promise.all([
      c.env.DB.prepare(
        `SELECT m.user_id, m.disabled_at
         FROM organization_memberships m
         INNER JOIN users u ON u.id = m.user_id
         WHERE m.organization_id = ? AND lower(u.email) = ?
         LIMIT 1`,
      )
        .bind(principal.organizationId, inviteEmail)
        .first<{ user_id: string; disabled_at: number | null }>(),
      c.env.DB.prepare(
        `SELECT id
         FROM organization_invitations
         WHERE organization_id = ? AND lower(email) = ? AND accepted_at IS NULL AND expires_at > ?
         LIMIT 1`,
      )
        .bind(principal.organizationId, inviteEmail, now)
        .first<{ id: string }>(),
    ]);

    // B1: Reject inviting ANY email that already has a membership row (active OR disabled!).
    if (existingMember !== null) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        existingMember.disabled_at !== null
          ? "This user has a disabled membership in this workspace. Re-enable them from Members instead of sending a new invitation."
          : "A user with this email is already a member of this workspace.",
      );
    }

    // Enforce at most 1 pending unaccepted invitation per (organization_id, lower(email)).
    if (pendingInvite !== null) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        "A pending invitation already exists for this email address.",
      );
    }

    const orgRow = await c.env.DB.prepare("SELECT name FROM organizations WHERE id = ? LIMIT 1")
      .bind(principal.organizationId)
      .first<{ name: string }>();
    if (!orgRow) {
      throw new NotFoundError("Organization not found.");
    }

    const invitationId = generateId(ID_PREFIXES.organizationInvitation);
    const rawToken = generateOneTimeToken();
    const tokenHash = await hashInviteOrResetToken(keyring, "invite", rawToken);
    const expiresAt = now + INVITATION_TTL_MS;

    await c.env.DB.batch([
      c.env.DB.prepare(
        `DELETE FROM organization_invitations
         WHERE organization_id = ? AND lower(email) = ? AND accepted_at IS NULL AND expires_at <= ?`,
      ).bind(principal.organizationId, inviteEmail, now),
      c.env.DB.prepare(
        `INSERT INTO organization_invitations (
           id, organization_id, email, role, token_hash,
           invited_by_user_id, expires_at, accepted_at, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
      ).bind(
        invitationId,
        principal.organizationId,
        inviteEmail,
        body.role,
        tokenHash,
        principal.userId,
        expiresAt,
        now,
      ),
      buildActivityLogStatement(c.env.DB, {
        organizationId: principal.organizationId,
        actorUserId: principal.userId,
        actorType: "user",
        actorLabel: session.userName,
        eventType: "invitation.created",
        entityType: "invitation",
        entityId: invitationId,
        metadata: { role: body.role },
        requestId,
        createdAt: now,
      }).statement,
    ]);

    const appUrl = resolveCanonicalAppUrl(c.env, c.req.url);
    const inviteUrl = `${appUrl}/accept-invitation?token=${encodeURIComponent(rawToken)}`;

    const sendSystemMail = deps?.sendSystemMail;
    if (sendSystemMail) {
      const mailMessage: SystemMailMessage = {
        kind: "invitation",
        to: inviteEmail,
        subject: `You're invited to join ${orgRow.name} on Rezolv`,
        text: `${session.userName} invited you to join ${orgRow.name} as ${body.role}.\n\nAccept your invitation within 7 days:\n\n${inviteUrl}`,
        organizationId: principal.organizationId,
        idempotencyKey: invitationId,
      };
      waitUntil(
        Promise.resolve()
          .then(() => sendSystemMail(c.env, c.env.DB, mailMessage))
          .catch((err: unknown) => {
            console.error(
              sanitizeLogPayload({
                event: "invitation_mail_dispatch_failed",
                invitationId,
                error: err,
              }),
            );
          }),
      );
    }

    return c.json(
      {
        invitation: {
          id: invitationId,
          email: inviteEmail,
          role: body.role,
          invitedByUserId: principal.userId,
          expiresAt,
          acceptedAt: null,
          createdAt: now,
        },
        inviteUrl,
      },
      201,
    );
  });

  router.delete("/invitations/:id", requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    const session = requireSession(c);
    const requestId = c.get("requestId");
    const invitationId = c.req.param("id").trim();

    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `org-invite-del:${principal.organizationId}:${principal.userId}`,
    );

    const res = await c.env.DB.prepare(
      `DELETE FROM organization_invitations
       WHERE id = ? AND organization_id = ? AND accepted_at IS NULL`,
    )
      .bind(invitationId, principal.organizationId)
      .run();

    if (getChangedRowCount(res) !== 1) {
      throw new NotFoundError("Pending invitation not found.");
    }

    await recordActivity(c.env.DB, {
      organizationId: principal.organizationId,
      actorUserId: principal.userId,
      actorType: "user",
      actorLabel: session.userName,
      eventType: "invitation.revoked",
      entityType: "invitation",
      entityId: invitationId,
      metadata: {},
      requestId,
    });

    return c.json({ ok: true, id: invitationId }, 200);
  });

  // ---------------------------------------------------------------------------
  // GET /inboxes (any member), POST / PATCH / DELETE /inboxes (admin+)
  // ---------------------------------------------------------------------------
  router.get("/inboxes", async (c) => {
    const principal = requirePrincipal(c);
    const limit = parseListLimit(c.req.query("limit"));
    const includeDisabled = c.req.query("includeDisabled") === "true";

    const sql = includeDisabled
      ? `SELECT id, organization_id, name, email_address, provider, is_default, disabled_at, created_at, updated_at
         FROM inboxes
         WHERE organization_id = ?
         ORDER BY is_default DESC, created_at ASC, id ASC
         LIMIT ?`
      : `SELECT id, organization_id, name, email_address, provider, is_default, disabled_at, created_at, updated_at
         FROM inboxes
         WHERE organization_id = ? AND disabled_at IS NULL
         ORDER BY is_default DESC, created_at ASC, id ASC
         LIMIT ?`;

    const result = await c.env.DB.prepare(sql)
      .bind(principal.organizationId, limit)
      .all<InboxRow>();

    return c.json({ items: result.results.map(formatInbox) }, 200);
  });

  router.post("/inboxes", requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    const session = requireSession(c);
    const requestId = c.get("requestId");

    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `org-inbox:${principal.organizationId}:${principal.userId}`,
    );

    const body = await parseJsonBody(c, createInboxSchema);
    const allowedDomains = resolveAllowedInboxDomains(c.env);
    const validated = validateInboxEmailAddress(body.emailAddress, allowedDomains);

    const [activeCountRow, collidingInbox] = await Promise.all([
      c.env.DB.prepare(
        "SELECT COUNT(*) AS cnt FROM inboxes WHERE organization_id = ? AND disabled_at IS NULL",
      )
        .bind(principal.organizationId)
        .first<{ cnt: number }>(),
      c.env.DB.prepare(
        "SELECT id FROM inboxes WHERE lower(email_address) = ? AND disabled_at IS NULL LIMIT 1",
      )
        .bind(validated.email)
        .first<{ id: string }>(),
    ]);

    const activeCount = activeCountRow?.cnt ?? 0;
    if (activeCount >= MAX_ACTIVE_INBOXES_PER_ORG) {
      throw new ForbiddenError(
        `Maximum of ${MAX_ACTIVE_INBOXES_PER_ORG} active inboxes per workspace reached.`,
      );
    }
    if (collidingInbox !== null) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        "An active inbox with this base email address already exists.",
      );
    }

    const now = Date.now();
    const inboxId = generateId(ID_PREFIXES.inbox);
    const effectiveIsDefault = activeCount === 0 ? true : body.isDefault;

    const statements: D1PreparedStatement[] = [];
    if (effectiveIsDefault) {
      statements.push(
        c.env.DB.prepare(
          "UPDATE inboxes SET is_default = 0, updated_at = ? WHERE organization_id = ? AND is_default = 1",
        ).bind(now, principal.organizationId),
      );
    }

    statements.push(
      c.env.DB.prepare(
        `INSERT INTO inboxes (
           id, organization_id, name, email_address, provider,
           is_default, disabled_at, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
      ).bind(
        inboxId,
        principal.organizationId,
        body.name,
        validated.email,
        body.provider,
        effectiveIsDefault ? 1 : 0,
        now,
        now,
      ),
      buildActivityLogStatement(c.env.DB, {
        organizationId: principal.organizationId,
        actorUserId: principal.userId,
        actorType: "user",
        actorLabel: session.userName,
        eventType: "inbox.created",
        entityType: "inbox",
        entityId: inboxId,
        metadata: { provider: body.provider, isDefault: effectiveIsDefault },
        requestId,
        createdAt: now,
      }).statement,
    );

    try {
      await c.env.DB.batch(statements);
    } catch (err: unknown) {
      if (isUniqueConstraintError(err, "inboxes")) {
        throw new ConflictError(
          ERROR_CODES.CONFLICT,
          "An active inbox with this base email address already exists.",
        );
      }
      throw err;
    }

    return c.json(
      {
        inbox: {
          id: inboxId,
          organizationId: principal.organizationId,
          name: body.name,
          emailAddress: validated.email,
          provider: body.provider,
          isDefault: effectiveIsDefault,
          disabledAt: null,
          createdAt: now,
          updatedAt: now,
        },
      },
      201,
    );
  });

  router.patch("/inboxes/:id", requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    const session = requireSession(c);
    const requestId = c.get("requestId");
    const inboxId = c.req.param("id").trim();

    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `org-inbox:${principal.organizationId}:${principal.userId}`,
    );

    const body = await parseJsonBody(c, patchInboxSchema);

    const existing = await c.env.DB.prepare(
      `SELECT id, organization_id, name, email_address, provider, is_default, disabled_at, created_at, updated_at
       FROM inboxes
       WHERE id = ? AND organization_id = ?
       LIMIT 1`,
    )
      .bind(inboxId, principal.organizationId)
      .first<InboxRow>();

    if (!existing) {
      throw new NotFoundError("Inbox not found.");
    }

    const now = Date.now();
    const nextName = body.name ?? existing.name;
    const nextProvider = body.provider ?? (existing.provider as MailProviderId);

    let nextEmail = existing.email_address;
    if (body.emailAddress !== undefined) {
      const allowedDomains = resolveAllowedInboxDomains(c.env);
      nextEmail = validateInboxEmailAddress(body.emailAddress, allowedDomains).email;
    }

    const nextDisabledAt =
      body.disabled === undefined ? existing.disabled_at : body.disabled ? now : null;

    if (nextDisabledAt !== null && body.isDefault === true) {
      throw new ValidationError("A disabled inbox cannot be set as the default inbox.");
    }

    if (body.isDefault === false && existing.is_default === 1 && nextDisabledAt === null) {
      throw new ValidationError(
        "Promote another active inbox to default instead of unsetting the default inbox.",
      );
    }

    const nextIsDefault =
      nextDisabledAt !== null
        ? 0
        : body.isDefault !== undefined
          ? body.isDefault
            ? 1
            : 0
          : existing.is_default;

    if (nextDisabledAt === null) {
      const colliding = await c.env.DB.prepare(
        "SELECT id FROM inboxes WHERE lower(email_address) = ? AND disabled_at IS NULL AND id <> ? LIMIT 1",
      )
        .bind(nextEmail, inboxId)
        .first<{ id: string }>();
      if (colliding !== null) {
        throw new ConflictError(
          ERROR_CODES.CONFLICT,
          "An active inbox with this base email address already exists.",
        );
      }
    }

    const statements: D1PreparedStatement[] = [];
    if (nextIsDefault === 1) {
      statements.push(
        c.env.DB.prepare(
          "UPDATE inboxes SET is_default = 0, updated_at = ? WHERE organization_id = ? AND is_default = 1 AND id <> ?",
        ).bind(now, principal.organizationId, inboxId),
      );
    }

    statements.push(
      c.env.DB.prepare(
        `UPDATE inboxes
         SET name = ?, email_address = ?, provider = ?, is_default = ?, disabled_at = ?, updated_at = ?
         WHERE id = ? AND organization_id = ?`,
      ).bind(
        nextName,
        nextEmail,
        nextProvider,
        nextIsDefault,
        nextDisabledAt,
        now,
        inboxId,
        principal.organizationId,
      ),
    );

    // If disabling the current default inbox, promote the oldest remaining active inbox atomically.
    if (existing.is_default === 1 && nextDisabledAt !== null) {
      const fallback = await c.env.DB.prepare(
        `SELECT id FROM inboxes
         WHERE organization_id = ? AND disabled_at IS NULL AND id <> ?
         ORDER BY created_at ASC, id ASC
         LIMIT 1`,
      )
        .bind(principal.organizationId, inboxId)
        .first<{ id: string }>();
      if (fallback) {
        statements.push(
          c.env.DB.prepare(
            "UPDATE inboxes SET is_default = 1, updated_at = ? WHERE id = ? AND organization_id = ?",
          ).bind(now, fallback.id, principal.organizationId),
        );
      }
    }

    statements.push(
      buildActivityLogStatement(c.env.DB, {
        organizationId: principal.organizationId,
        actorUserId: principal.userId,
        actorType: "user",
        actorLabel: session.userName,
        eventType:
          nextDisabledAt !== null && existing.disabled_at === null
            ? "inbox.disabled"
            : "inbox.updated",
        entityType: "inbox",
        entityId: inboxId,
        metadata: {
          provider: nextProvider,
          isDefault: nextIsDefault === 1,
          disabled: nextDisabledAt !== null,
        },
        requestId,
        createdAt: now,
      }).statement,
    );

    try {
      await c.env.DB.batch(statements);
    } catch (err: unknown) {
      if (isUniqueConstraintError(err, "inboxes")) {
        throw new ConflictError(
          ERROR_CODES.CONFLICT,
          "An active inbox with this base email address already exists.",
        );
      }
      throw err;
    }

    return c.json(
      {
        inbox: {
          id: inboxId,
          organizationId: principal.organizationId,
          name: nextName,
          emailAddress: nextEmail,
          provider: nextProvider,
          isDefault: nextIsDefault === 1,
          disabledAt: nextDisabledAt,
          createdAt: existing.created_at,
          updatedAt: now,
        },
      },
      200,
    );
  });

  router.delete("/inboxes/:id", requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    const session = requireSession(c);
    const requestId = c.get("requestId");
    const inboxId = c.req.param("id").trim();

    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `org-inbox:${principal.organizationId}:${principal.userId}`,
    );

    const existing = await c.env.DB.prepare(
      `SELECT id, is_default, disabled_at
       FROM inboxes
       WHERE id = ? AND organization_id = ?
       LIMIT 1`,
    )
      .bind(inboxId, principal.organizationId)
      .first<{ id: string; is_default: number; disabled_at: number | null }>();

    if (!existing || existing.disabled_at !== null) {
      throw new NotFoundError("Active inbox not found.");
    }

    const now = Date.now();
    const statements: D1PreparedStatement[] = [
      c.env.DB.prepare(
        `UPDATE inboxes
         SET disabled_at = ?, is_default = 0, updated_at = ?
         WHERE id = ? AND organization_id = ? AND disabled_at IS NULL`,
      ).bind(now, now, inboxId, principal.organizationId),
    ];

    if (existing.is_default === 1) {
      const fallback = await c.env.DB.prepare(
        `SELECT id FROM inboxes
         WHERE organization_id = ? AND disabled_at IS NULL AND id <> ?
         ORDER BY created_at ASC, id ASC
         LIMIT 1`,
      )
        .bind(principal.organizationId, inboxId)
        .first<{ id: string }>();
      if (fallback) {
        statements.push(
          c.env.DB.prepare(
            "UPDATE inboxes SET is_default = 1, updated_at = ? WHERE id = ? AND organization_id = ?",
          ).bind(now, fallback.id, principal.organizationId),
        );
      }
    }

    statements.push(
      buildActivityLogStatement(c.env.DB, {
        organizationId: principal.organizationId,
        actorUserId: principal.userId,
        actorType: "user",
        actorLabel: session.userName,
        eventType: "inbox.disabled",
        entityType: "inbox",
        entityId: inboxId,
        metadata: {},
        requestId,
        createdAt: now,
      }).statement,
    );

    const results = await c.env.DB.batch(statements);
    if (getChangedRowCount(results[0]) !== 1) {
      throw new NotFoundError("Active inbox not found.");
    }

    return c.json({ ok: true, id: inboxId, disabledAt: now }, 200);
  });

  // ---------------------------------------------------------------------------
  // GET /api-keys, POST /api-keys, DELETE /api-keys/:id (admin+)
  // ---------------------------------------------------------------------------
  router.get("/api-keys", requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    const limit = parseListLimit(c.req.query("limit"));

    const result = await c.env.DB.prepare(
      `SELECT
         id,
         organization_id,
         name,
         prefix,
         scopes,
         inbox_ids,
         created_by_user_id,
         last_used_at,
         expires_at,
         revoked_at,
         created_at,
         updated_at
       FROM api_keys
       WHERE organization_id = ?
       ORDER BY created_at DESC, id DESC
       LIMIT ?`,
    )
      .bind(principal.organizationId, limit)
      .all<{
        id: string;
        organization_id: string;
        name: string;
        prefix: string;
        scopes: string;
        inbox_ids: string | null;
        created_by_user_id: string | null;
        last_used_at: number | null;
        expires_at: number | null;
        revoked_at: number | null;
        created_at: number;
        updated_at: number;
      }>();

    return c.json(
      {
        items: result.results.map((row) => ({
          id: row.id,
          name: row.name,
          prefix: row.prefix,
          scopes: (parseJsonStringArray(row.scopes) ?? []) as ApiScope[],
          inboxIds: parseJsonStringArray(row.inbox_ids),
          createdByUserId: row.created_by_user_id,
          lastUsedAt: row.last_used_at,
          expiresAt: row.expires_at,
          revokedAt: row.revoked_at,
          createdAt: row.created_at,
          updatedAt: row.updated_at,
        })),
      },
      200,
    );
  });

  router.post("/api-keys", requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    const session = requireSession(c);
    const keyring = c.get("keyring");
    const requestId = c.get("requestId");

    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `org-apikey:${principal.organizationId}:${principal.userId}`,
    );

    const body = await parseJsonBody(c, createApiKeySchema);

    // Deduplicate and verify requested scopes against ROLE_SCOPES[actorRole].
    const allowedRoleScopes = ROLE_SCOPES[principal.role];
    const uniqueScopes: ApiScope[] = [];
    const seenScopes = new Set<ApiScope>();
    for (const scope of body.scopes) {
      if (!allowedRoleScopes.has(scope)) {
        throw new ForbiddenError(`Your role does not permit granting scope "${scope}".`);
      }
      if (!seenScopes.has(scope)) {
        seenScopes.add(scope);
        uniqueScopes.push(scope);
      }
    }

    // Validate optional `inboxIds` (<= 128) belong to this organization using bounded D1 chunks.
    let normalizedInboxIds: string[] | null = null;
    if (body.inboxIds !== undefined && body.inboxIds !== null) {
      const deduped = [...new Set(body.inboxIds)];
      if (deduped.length > MAX_INBOX_IDS) {
        throw new ValidationError(`inboxIds cannot exceed ${MAX_INBOX_IDS} entries.`);
      }
      if (deduped.length > 0) {
        const foundIds = new Set<string>();
        const chunks = chunkD1Params(deduped, MAX_D1_IN_CHUNK);
        for (const chunk of chunks) {
          const placeholders = chunk.map(() => "?").join(", ");
          const rows = await c.env.DB.prepare(
            `SELECT id FROM inboxes WHERE organization_id = ? AND id IN (${placeholders})`,
          )
            .bind(principal.organizationId, ...chunk)
            .all<{ id: string }>();
          for (const row of rows.results) {
            foundIds.add(row.id);
          }
        }
        if (foundIds.size !== deduped.length) {
          throw new AppError(
            ERROR_CODES.INVALID_INBOX_ID,
            "One or more inboxIds do not belong to this workspace.",
            400,
          );
        }
      }
      normalizedInboxIds = deduped;
    }

    const now = Date.now();
    let expiresAt: number | null = null;
    if (body.expiresAt !== undefined && body.expiresAt !== null) {
      if (body.expiresAt <= now) {
        throw new ValidationError("expiresAt must be in the future.");
      }
      expiresAt = body.expiresAt;
    } else if (body.expiresInDays !== undefined) {
      expiresAt = now + body.expiresInDays * ONE_DAY_MS;
    }

    const apiKeyId = generateId(ID_PREFIXES.apiKey);
    const rawKey = generateApiKey();
    const prefix = extractApiKeyPrefix(rawKey);
    const keyHash = await hashApiKey(keyring, rawKey);

    await c.env.DB.batch([
      c.env.DB.prepare(
        `INSERT INTO api_keys (
           id, organization_id, name, prefix, key_hash, scopes, inbox_ids,
           created_by_user_id, last_used_at, expires_at, revoked_at, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL, ?, ?)`,
      ).bind(
        apiKeyId,
        principal.organizationId,
        body.name,
        prefix,
        keyHash,
        JSON.stringify(uniqueScopes),
        normalizedInboxIds === null ? null : JSON.stringify(normalizedInboxIds),
        principal.userId,
        expiresAt,
        now,
        now,
      ),
      buildActivityLogStatement(c.env.DB, {
        organizationId: principal.organizationId,
        actorUserId: principal.userId,
        actorType: "user",
        actorLabel: session.userName,
        eventType: "api_key.created",
        entityType: "api_key",
        entityId: apiKeyId,
        metadata: {
          prefix,
          scopes: uniqueScopes,
          inboxRestricted: normalizedInboxIds !== null,
        },
        requestId,
        createdAt: now,
      }).statement,
    ]);

    return c.json(
      {
        apiKey: {
          id: apiKeyId,
          name: body.name,
          prefix,
          scopes: uniqueScopes,
          inboxIds: normalizedInboxIds,
          createdByUserId: principal.userId,
          lastUsedAt: null,
          expiresAt,
          revokedAt: null,
          createdAt: now,
          updatedAt: now,
        },
        key: rawKey,
      },
      201,
    );
  });

  router.delete("/api-keys/:id", requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    const session = requireSession(c);
    const requestId = c.get("requestId");
    const apiKeyId = c.req.param("id").trim();

    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `org-apikey:${principal.organizationId}:${principal.userId}`,
    );

    const now = Date.now();
    const res = await c.env.DB.prepare(
      `UPDATE api_keys
       SET revoked_at = ?, updated_at = ?
       WHERE id = ? AND organization_id = ? AND revoked_at IS NULL`,
    )
      .bind(now, now, apiKeyId, principal.organizationId)
      .run();

    if (getChangedRowCount(res) !== 1) {
      throw new NotFoundError("Active API key not found.");
    }

    negativeApiKeyCache.clear();

    await recordActivity(c.env.DB, {
      organizationId: principal.organizationId,
      actorUserId: principal.userId,
      actorType: "user",
      actorLabel: session.userName,
      eventType: "api_key.revoked",
      entityType: "api_key",
      entityId: apiKeyId,
      metadata: {},
      requestId,
      createdAt: now,
    });

    return c.json({ ok: true, id: apiKeyId, revokedAt: now }, 200);
  });

  return router;
}
