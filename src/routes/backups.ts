// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context } from "hono";
import * as z from "zod";
import { requirePrincipal, requireRole, requireSessionAuth, type AppEnv } from "../middleware";
import { resolveActorType } from "../repos";
import {
  createBackup,
  downloadBackupTableStream,
  getBackupSchedule,
  listBackups,
  updateBackupSchedule,
} from "../services/backups";
import { recordActivity } from "../services/primitives";
import { ValidationError } from "../shared/errors";
import { buildActor, parseJson, writeLimit } from "./helpers";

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

/**
 * Header values are trimmed and limited to Latin-1, so clients send the passphrase
 * percent-encoded; the raw header is still accepted for existing API scripts.
 */
function readBackupPassphrase(c: Context<AppEnv>): string | undefined {
  const encoded = c.req.header("x-backup-passphrase-encoded");
  if (encoded === undefined) {
    return c.req.header("x-backup-passphrase");
  }
  try {
    return decodeURIComponent(encoded);
  } catch {
    throw new ValidationError("X-Backup-Passphrase-Encoded must be percent-encoded UTF-8.");
  }
}

/**
 * Mountable encrypted backups admin sub-app (`/api/organization/backups`).
 * Strictly session-authenticated + `admin` role or higher.
 */
export function createBackupsRoutes(): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", requireSessionAuth, requireRole("admin"));

  routes.get("/", async (c) => {
    const result = await listBackups(c.env.DB, requirePrincipal(c), {
      limit: c.req.query("limit"),
      cursor: c.req.query("cursor"),
    });
    return c.json(result, 200);
  });

  routes.post("/", writeLimit("backups"), async (c) => {
    // The body is optional: an empty request creates an org-key backup.
    const hasBody = (await c.req.text()).trim().length > 0;
    const backup = await createBackup(
      c.env.DB,
      c.env.ATTACHMENTS,
      c.get("keyring"),
      requirePrincipal(c),
      hasBody ? await parseJson(c, createBackupSchema) : {},
      { session: c.get("session"), requestId: c.get("requestId") },
    );
    return c.json({ backup }, backup.status === "completed" ? 201 : 202);
  });

  // Static `/schedule` routes registered before `/:id/*`
  routes.get("/schedule", async (c) => {
    const schedule = await getBackupSchedule(c.env.DB, requirePrincipal(c));
    return c.json({ schedule }, 200);
  });

  routes.put("/schedule", writeLimit("backups-schedule"), async (c) => {
    const schedule = await updateBackupSchedule(
      c.env.DB,
      requirePrincipal(c),
      await parseJson(c, updateBackupScheduleSchema),
      { session: c.get("session"), requestId: c.get("requestId") },
    );
    return c.json({ schedule }, 200);
  });

  routes.get("/:id/download/:table", async (c) => {
    const { principal, actorLabel, requestId } = buildActor(c);
    const backupId = c.req.param("id");
    const tableName = c.req.param("table");

    const result = await downloadBackupTableStream(
      c.env.DB,
      c.env.ATTACHMENTS,
      c.get("keyring"),
      principal,
      backupId,
      tableName,
      { passphrase: readBackupPassphrase(c) },
    );

    await recordActivity(c.env.DB, {
      organizationId: principal.organizationId,
      actorUserId: principal.userId,
      actorType: resolveActorType(principal),
      actorLabel,
      eventType: "backup.downloaded",
      entityType: "organization_backup",
      entityId: backupId,
      metadata: {
        tableName,
        expectedChunkCount: result.expectedChunkCount,
        rowCount: result.rowCount,
      },
      requestId,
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
