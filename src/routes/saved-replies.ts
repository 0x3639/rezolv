// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context, type MiddlewareHandler } from "hono";
import * as z from "zod";
import { assertSingleRowChanged, getChangedRowCount } from "../db/d1-helpers";
import { checkNativeRateLimit, requirePrincipal, requireScope, type AppEnv } from "../middleware";
import { clampPaginationLimit, decodeKeysetCursor, encodeKeysetCursor } from "../repos";
import { NotFoundError, ValidationError } from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";

const createSavedReplySchema = z
  .object({
    name: z.string().trim().min(1).max(200),
    content: z.string().min(1).max(50_000),
    category: z.string().trim().min(1).max(100).nullable().optional(),
  })
  .strict();

const updateSavedReplySchema = z
  .object({
    name: z.string().trim().min(1).max(200).optional(),
    content: z.string().min(1).max(50_000).optional(),
    category: z.string().trim().min(1).max(100).nullable().optional(),
  })
  .strict();

interface SavedReplyRow {
  readonly id: string;
  readonly organization_id: string;
  readonly name: string;
  readonly content: string;
  readonly category: string | null;
  readonly created_by_user_id: string | null;
  readonly created_at: number;
  readonly updated_at: number;
}

function mapSavedReplyRow(row: SavedReplyRow) {
  return {
    id: row.id,
    organizationId: row.organization_id,
    name: row.name,
    content: row.content,
    category: row.category,
    createdByUserId: row.created_by_user_id,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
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
 * Mountable saved replies CRUD sub-app supporting `/api/saved-replies` (`requireSessionAuth`)
 * and `/api/v1/saved-replies` (`requireDualAuth`). Bounded keyset pagination (`limit <= 100`)
 * and `meta.changes === 1` (`404` on missing ID) per Spec 01 §3.6.
 */
export function createSavedRepliesRoutes(authGuard: MiddlewareHandler<AppEnv>): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", authGuard);

  routes.get("/", requireScope("tickets:read"), async (c) => {
    const principal = requirePrincipal(c);
    const limit = clampPaginationLimit(c.req.query("limit"), 50, 100);
    const cursor = decodeKeysetCursor(c.req.query("cursor"));
    const category = c.req.query("category")?.trim();

    const whereClauses: string[] = ["organization_id = ?"];
    const params: (string | number)[] = [principal.organizationId];

    if (category && category.length > 0) {
      whereClauses.push("category = ?");
      params.push(category);
    }
    if (cursor) {
      whereClauses.push("(updated_at < ? OR (updated_at = ? AND id < ?))");
      params.push(cursor.sortKey, cursor.sortKey, cursor.id);
    }

    const res = await c.env.DB.prepare(
      `SELECT id, organization_id, name, content, category, created_by_user_id, created_at, updated_at
       FROM saved_replies
       WHERE ${whereClauses.join(" AND ")}
       ORDER BY updated_at DESC, id DESC
       LIMIT ?`,
    )
      .bind(...params, limit + 1)
      .all<SavedReplyRow>();

    const hasMore = res.results.length > limit;
    const slice = hasMore ? res.results.slice(0, limit) : res.results;
    const last = slice[slice.length - 1];

    return c.json(
      {
        items: slice.map(mapSavedReplyRow),
        nextCursor:
          hasMore && last ? encodeKeysetCursor({ sortKey: last.updated_at, id: last.id }) : null,
        hasMore,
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
    const body = await parseJson(c, createSavedReplySchema);
    const id = generateId(ID_PREFIXES.savedReply);
    const nowMs = Date.now();
    const category = body.category ?? null;

    await c.env.DB.prepare(
      `INSERT INTO saved_replies (
         id, organization_id, name, content, category, created_by_user_id, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        id,
        principal.organizationId,
        body.name,
        body.content,
        category,
        principal.userId,
        nowMs,
        nowMs,
      )
      .run();

    return c.json(
      {
        savedReply: {
          id,
          organizationId: principal.organizationId,
          name: body.name,
          content: body.content,
          category,
          createdByUserId: principal.userId,
          createdAt: nowMs,
          updatedAt: nowMs,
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
    const body = await parseJson(c, updateSavedReplySchema);
    const id = c.req.param("id");

    const existing = await c.env.DB.prepare(
      `SELECT id, organization_id, name, content, category, created_by_user_id, created_at, updated_at
       FROM saved_replies
       WHERE organization_id = ? AND id = ?
       LIMIT 1`,
    )
      .bind(principal.organizationId, id)
      .first<SavedReplyRow>();

    if (!existing) {
      throw new NotFoundError("Saved reply not found.");
    }

    const nextName = body.name ?? existing.name;
    const nextContent = body.content ?? existing.content;
    const nextCategory = body.category !== undefined ? body.category : existing.category;
    const nowMs = Date.now();

    const res = await c.env.DB.prepare(
      `UPDATE saved_replies
       SET name = ?, content = ?, category = ?, updated_at = ?
       WHERE organization_id = ? AND id = ?`,
    )
      .bind(nextName, nextContent, nextCategory, nowMs, principal.organizationId, id)
      .run();

    assertSingleRowChanged(res, () => new NotFoundError("Saved reply not found."));

    return c.json(
      {
        savedReply: {
          id: existing.id,
          organizationId: existing.organization_id,
          name: nextName,
          content: nextContent,
          category: nextCategory,
          createdByUserId: existing.created_by_user_id,
          createdAt: existing.created_at,
          updatedAt: nowMs,
        },
      },
      200,
    );
  });

  routes.delete("/:id", requireScope("tickets:write"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const id = c.req.param("id");

    const res = await c.env.DB.prepare(
      "DELETE FROM saved_replies WHERE organization_id = ? AND id = ?",
    )
      .bind(principal.organizationId, id)
      .run();

    if (getChangedRowCount(res) !== 1) {
      throw new NotFoundError("Saved reply not found.");
    }

    return c.json({ ok: true, deletedId: id }, 200);
  });

  return routes;
}
