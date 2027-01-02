// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type MiddlewareHandler } from "hono";
import * as z from "zod";
import { getChangedRowCount } from "../db/d1-helpers";
import { camelRow, type DbRow } from "../db/rows";
import { requirePrincipal, requireScope, type AppEnv } from "../middleware";
import {
  buildKeysetClause,
  buildKeysetPage,
  clampPaginationLimit,
  decodeKeysetCursor,
} from "../repos";
import { NotFoundError } from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import { parseJson, writeLimit } from "./helpers";

const createSavedReplySchema = z
  .object({
    name: z.string().trim().min(1).max(200),
    content: z.string().min(1).max(50_000),
    category: z.string().trim().min(1).max(100).nullable().optional(),
  })
  .strict();

const updateSavedReplySchema = createSavedReplySchema.partial();

interface SavedReplyRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly name: string;
  readonly content: string;
  readonly category: string | null;
  readonly createdByUserId: string | null;
  readonly createdAt: number;
  readonly updatedAt: number;
}

type SavedReplyRow = DbRow<SavedReplyRecord>;

const SAVED_REPLY_COLS =
  "id, organization_id, name, content, category, created_by_user_id, created_at, updated_at";

/**
 * Mountable saved replies CRUD sub-app supporting `/api/saved-replies` (`requireSessionAuth`)
 * and `/api/v1/saved-replies` (`requireDualAuth`). Bounded keyset pagination (`limit <= 100`)
 * and `meta.changes === 1` (`404` on missing ID) per Spec 01 §3.6.
 */
export function createSavedRepliesRoutes(authGuard: MiddlewareHandler<AppEnv>): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", authGuard);

  const canWrite = requireScope("tickets:write");

  routes.get("/", requireScope("tickets:read"), async (c) => {
    const limit = clampPaginationLimit(c.req.query("limit"), 50, 100);
    const after = buildKeysetClause(decodeKeysetCursor(c.req.query("cursor")), "updated_at, id");
    const category = c.req.query("category")?.trim() || null;

    const res = await c.env.DB.prepare(
      `SELECT ${SAVED_REPLY_COLS}
       FROM saved_replies
       WHERE organization_id = ? AND category IS coalesce(?, category) AND ${after.sql}
       ORDER BY updated_at DESC, id DESC
       LIMIT ?`,
    )
      .bind(requirePrincipal(c).organizationId, category, ...after.params, limit + 1)
      .all<SavedReplyRow>();

    const { rows, ...page } = buildKeysetPage(res.results, limit, (row) => ({
      sortKey: row.updated_at,
      id: row.id,
    }));
    return c.json({ items: rows.map(camelRow), ...page }, 200);
  });

  routes.post("/", canWrite, writeLimit(), async (c) => {
    const { organizationId, userId } = requirePrincipal(c);
    const body = await parseJson(c, createSavedReplySchema);
    const nowMs = Date.now();
    const savedReply: SavedReplyRecord = {
      id: generateId(ID_PREFIXES.savedReply),
      organizationId,
      name: body.name,
      content: body.content,
      category: body.category ?? null,
      createdByUserId: userId,
      createdAt: nowMs,
      updatedAt: nowMs,
    };
    await c.env.DB.prepare(
      `INSERT INTO saved_replies (${SAVED_REPLY_COLS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        savedReply.id,
        organizationId,
        savedReply.name,
        savedReply.content,
        savedReply.category,
        userId,
        nowMs,
        nowMs,
      )
      .run();
    return c.json({ savedReply }, 201);
  });

  routes.patch("/:id", canWrite, writeLimit(), async (c) => {
    const body = await parseJson(c, updateSavedReplySchema);
    // `category` is nullable, so "leave it alone" needs its own flag instead of `coalesce`.
    const row = await c.env.DB.prepare(
      `UPDATE saved_replies
       SET name = coalesce(?, name),
           content = coalesce(?, content),
           category = iif(?, ?, category),
           updated_at = ?
       WHERE organization_id = ? AND id = ?
       RETURNING ${SAVED_REPLY_COLS}`,
    )
      .bind(
        body.name ?? null,
        body.content ?? null,
        body.category === undefined ? 0 : 1,
        body.category ?? null,
        Date.now(),
        requirePrincipal(c).organizationId,
        c.req.param("id"),
      )
      .first<SavedReplyRow>();
    if (!row) {
      throw new NotFoundError("Saved reply not found.");
    }
    return c.json({ savedReply: camelRow(row) }, 200);
  });

  routes.delete("/:id", canWrite, writeLimit(), async (c) => {
    const id = c.req.param("id");
    const res = await c.env.DB.prepare(
      "DELETE FROM saved_replies WHERE organization_id = ? AND id = ?",
    )
      .bind(requirePrincipal(c).organizationId, id)
      .run();
    if (getChangedRowCount(res) !== 1) {
      throw new NotFoundError("Saved reply not found.");
    }
    return c.json({ ok: true, deletedId: id }, 200);
  });

  return routes;
}
