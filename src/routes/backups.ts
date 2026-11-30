// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context } from "hono";
import * as z from "zod";
import {
  checkNativeRateLimit,
  requirePrincipal,
  requireRole,
  requireSessionAuth,
  type AppEnv,
} from "../middleware";
import { resolveActorLabel, resolveActorType } from "../repos";
import {
  createBackup,
  downloadBackupTableStream,
  getBackupSchedule,
  listBackups,
  updateBackupSchedule,
} from "../services/backups";
import { recordActivity } from "../services/primitives";
import { ValidationError } from "../shared/errors";

const createBackupSchema = z
  .object({
    passphrase: z.string().min(12).max(128).optional(),
  })
  .strict();

const updateBackupScheduleSchema = z
  .object({
    enabled: z.boolean(),
    dayOfWeek: z.number().int().min(0).max(6).default(0),
    hourUtc: z.number().int().min(0).max(23).default(3),
  })
  .strict();

async function parseOptionalJson<T>(
  c: Context<AppEnv>,
  schema: z.ZodType<T>,
  defaultValue: T,
): Promise<T> {
  const text = await c.req.text();
  if (text.trim().length === 0) {
    return defaultValue;
  }
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new ValidationError("Request body must be valid JSON.");
  }
  return schema.parse(raw);
}

async function parseJson<T>(c: Context<AppEnv>, schema: z.ZodType<T>): Promise<T> {
  let raw: unknown;
  try {
    raw = await c.req.json();
  } catch {
    throw new ValidationError("Request body must be valid JSON.");
  }
  return schema.parse(raw);
}

/**
 * Mountable encrypted backups admin sub-app (`/api/organization/backups`).
 * Strictly session-authenticated + `admin` role or higher.
 */
export function createBackupsRoutes(): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", requireSessionAuth, requireRole("admin"));

  routes.get("/", async (c) => {
    const principal = requirePrincipal(c);
    const result = await listBackups(c.env.DB, principal, {
      limit: c.req.query("limit"),
      cursor: c.req.query("cursor"),
    });
    return c.json(result, 200);
  });

  routes.post("/", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `backups:${principal.organizationId}:${principal.userId}`,
    );

    const body = await parseOptionalJson(c, createBackupSchema, {});
    const backup = await createBackup(
      c.env.DB,
      c.env.ATTACHMENTS,
      c.get("keyring"),
      principal,
      body,
      {
        session: c.get("session"),
        requestId: c.get("requestId"),
      },
    );

    return c.json({ backup }, backup.status === "completed" ? 201 : 202);
  });

  // Static `/schedule` routes registered before `/:id/*`
  routes.get("/schedule", async (c) => {
    const principal = requirePrincipal(c);
    const schedule = await getBackupSchedule(c.env.DB, principal);
    return c.json({ schedule }, 200);
  });

  routes.put("/schedule", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `backups-schedule:${principal.organizationId}:${principal.userId}`,
    );

    const body = await parseJson(c, updateBackupScheduleSchema);
    const schedule = await updateBackupSchedule(c.env.DB, principal, body, {
      session: c.get("session"),
      requestId: c.get("requestId"),
    });
    return c.json({ schedule }, 200);
  });

  routes.get("/:id/download/:table", async (c) => {
    const principal = requirePrincipal(c);
    const backupId = c.req.param("id");
    const tableName = c.req.param("table");
    const passphrase = c.req.header("x-backup-passphrase") ?? undefined;

    const result = await downloadBackupTableStream(
      c.env.DB,
      c.env.ATTACHMENTS,
      c.get("keyring"),
      principal,
      backupId,
      tableName,
      { passphrase },
    );

    await recordActivity(c.env.DB, {
      organizationId: principal.organizationId,
      actorUserId: principal.userId,
      actorType: resolveActorType(principal),
      actorLabel: resolveActorLabel(principal, c.get("session")),
      eventType: "backup.downloaded",
      entityType: "organization_backup",
      entityId: backupId,
      metadata: {
        tableName,
        expectedChunkCount: result.expectedChunkCount,
        rowCount: result.rowCount,
      },
      requestId: c.get("requestId"),
    });

    return new Response(result.stream, {
      status: 200,
      headers: {
        "Content-Type": "application/x-ndjson; charset=utf-8",
        "Content-Disposition": `attachment; filename="${result.filename}"`,
        "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff",
      },
    });
  });

  return routes;
}
