// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context, type MiddlewareHandler } from "hono";
import * as z from "zod";
import {
  assertSingleRowChanged,
  getChangedRowCount,
  isUniqueConstraintError,
} from "../db/d1-helpers";
import {
  checkNativeRateLimit,
  requirePrincipal,
  requireRole,
  requireScope,
  type AppEnv,
} from "../middleware";
import { clampPaginationLimit, normalizeTagName, safeRefreshTicketSearchDocument } from "../repos";
import { ConflictError, ERROR_CODES, NotFoundError, ValidationError } from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";

const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;
const INLINE_TAG_DELETE_SEARCH_REFRESH_CAP = 20;

const createTagSchema = z
  .object({
    name: z.string().trim().min(1).max(64),
    color: z.string().regex(HEX_COLOR_RE).optional(),
  })
  .strict();

const updateTagSchema = z
  .object({
    name: z.string().trim().min(1).max(64).optional(),
    color: z.string().regex(HEX_COLOR_RE).optional(),
  })
  .strict();

interface TagRow {
  readonly id: string;
  readonly organization_id: string;
  readonly name: string;
  readonly color: string;
  readonly created_at: number;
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
 * Mountable tags CRUD sub-app supporting `/api/tags` (`requireSessionAuth`) and `/api/v1/tags` (`requireDualAuth`).
 * Tag deletion requires `admin|owner` and refreshes affected tickets' FTS5 indexes (<= 20 inline,
 * enqueueing a durable `maintenance_tasks` search sweep if more are affected, per Spec 01 §3.6).
 */
export function createTagsRoutes(authGuard: MiddlewareHandler<AppEnv>): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", authGuard);

  routes.get("/", requireScope("tickets:read"), async (c) => {
    const principal = requirePrincipal(c);
    const limit = clampPaginationLimit(c.req.query("limit"), 100, 100);
    const res = await c.env.DB.prepare(
      `SELECT id, organization_id, name, color, created_at
       FROM tags
       WHERE organization_id = ?
       ORDER BY name ASC, id ASC
       LIMIT ?`,
    )
      .bind(principal.organizationId, limit)
      .all<TagRow>();

    return c.json(
      {
        items: res.results.map((r) => ({
          id: r.id,
          organizationId: r.organization_id,
          name: r.name,
          color: r.color,
          createdAt: r.created_at,
        })),
      },
      200,
    );
  });

  routes.post("/", requireScope("tickets:write"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const body = await parseJson(c, createTagSchema);
    const normalizedName = normalizeTagName(body.name);
    const color = body.color ?? "#696569";
    const id = generateId(ID_PREFIXES.tag);
    const nowMs = Date.now();

    try {
      await c.env.DB.prepare(
        `INSERT INTO tags (id, organization_id, name, color, created_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
        .bind(id, principal.organizationId, normalizedName, color, nowMs)
        .run();
    } catch (err: unknown) {
      if (isUniqueConstraintError(err)) {
        throw new ConflictError(
          ERROR_CODES.CONFLICT,
          `Tag "${normalizedName}" already exists in this organization.`,
        );
      }
      throw err;
    }

    return c.json(
      {
        tag: {
          id,
          organizationId: principal.organizationId,
          name: normalizedName,
          color,
          createdAt: nowMs,
        },
      },
      201,
    );
  });

  routes.patch("/:id", requireScope("tickets:write"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const body = await parseJson(c, updateTagSchema);
    const tagId = c.req.param("id");

    const existing = await c.env.DB.prepare(
      `SELECT id, organization_id, name, color, created_at
       FROM tags
       WHERE organization_id = ? AND id = ?
       LIMIT 1`,
    )
      .bind(principal.organizationId, tagId)
      .first<TagRow>();

    if (!existing) {
      throw new NotFoundError("Tag not found.");
    }

    const nextName = body.name !== undefined ? normalizeTagName(body.name) : existing.name;
    const nextColor = body.color ?? existing.color;
    const nameChanged = nextName !== existing.name;

    try {
      const res = await c.env.DB.prepare(
        `UPDATE tags
         SET name = ?, color = ?
         WHERE organization_id = ? AND id = ?`,
      )
        .bind(nextName, nextColor, principal.organizationId, tagId)
        .run();
      assertSingleRowChanged(res, () => new NotFoundError("Tag not found."));
    } catch (err: unknown) {
      if (isUniqueConstraintError(err)) {
        throw new ConflictError(
          ERROR_CODES.CONFLICT,
          `Tag "${nextName}" already exists in this organization.`,
        );
      }
      throw err;
    }

    if (nameChanged) {
      const affected = await c.env.DB.prepare(
        `SELECT ticket_id
         FROM ticket_tags
         WHERE organization_id = ? AND tag_id = ?
         LIMIT ?`,
      )
        .bind(principal.organizationId, tagId, INLINE_TAG_DELETE_SEARCH_REFRESH_CAP + 1)
        .all<{ ticket_id: string }>();
      const inlineIds = affected.results
        .slice(0, INLINE_TAG_DELETE_SEARCH_REFRESH_CAP)
        .map((r) => r.ticket_id);
      for (const tid of inlineIds) {
        await safeRefreshTicketSearchDocument(
          c.env.DB,
          c.get("keyring"),
          c.env,
          principal.organizationId,
          tid,
        );
      }
      if (affected.results.length > INLINE_TAG_DELETE_SEARCH_REFRESH_CAP) {
        const nowMs = Date.now();
        await c.env.DB.prepare(
          `INSERT INTO maintenance_tasks (
             id, kind, organization_id, customer_id, cursor, generation,
             status, attempts, lease_until, dispatch_until, next_attempt_at,
             created_at, updated_at
           ) VALUES (?, 'search', ?, NULL, NULL, 1, 'pending', 0, 0, 0, ?, ?, ?)`,
        )
          .bind(
            generateId(ID_PREFIXES.maintenanceTask),
            principal.organizationId,
            nowMs,
            nowMs,
            nowMs,
          )
          .run();
      }
    }

    return c.json(
      {
        tag: {
          id: existing.id,
          organizationId: existing.organization_id,
          name: nextName,
          color: nextColor,
          createdAt: existing.created_at,
        },
      },
      200,
    );
  });

  routes.delete("/:id", requireRole("admin"), requireScope("tickets:write"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const tagId = c.req.param("id");

    const affected = await c.env.DB.prepare(
      `SELECT ticket_id
       FROM ticket_tags
       WHERE organization_id = ? AND tag_id = ?
       LIMIT ?`,
    )
      .bind(principal.organizationId, tagId, INLINE_TAG_DELETE_SEARCH_REFRESH_CAP + 1)
      .all<{ ticket_id: string }>();

    const delRes = await c.env.DB.prepare("DELETE FROM tags WHERE organization_id = ? AND id = ?")
      .bind(principal.organizationId, tagId)
      .run();

    if (getChangedRowCount(delRes) !== 1) {
      throw new NotFoundError("Tag not found.");
    }

    const inlineIds = affected.results
      .slice(0, INLINE_TAG_DELETE_SEARCH_REFRESH_CAP)
      .map((r) => r.ticket_id);
    for (const tid of inlineIds) {
      await safeRefreshTicketSearchDocument(
        c.env.DB,
        c.get("keyring"),
        c.env,
        principal.organizationId,
        tid,
      );
    }

    if (affected.results.length > INLINE_TAG_DELETE_SEARCH_REFRESH_CAP) {
      const nowMs = Date.now();
      await c.env.DB.prepare(
        `INSERT INTO maintenance_tasks (
           id, kind, organization_id, customer_id, cursor, generation,
           status, attempts, lease_until, dispatch_until, next_attempt_at,
           created_at, updated_at
         ) VALUES (?, 'search', ?, NULL, NULL, 1, 'pending', 0, 0, 0, ?, ?, ?)`,
      )
        .bind(
          generateId(ID_PREFIXES.maintenanceTask),
          principal.organizationId,
          nowMs,
          nowMs,
          nowMs,
        )
        .run();
    }

    return c.json({ ok: true, deletedId: tagId }, 200);
  });

  return routes;
}
