// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context, type MiddlewareHandler } from "hono";
import * as z from "zod";
import { isUniqueConstraintError, resultRows } from "../db/d1-helpers";
import { camelRow, type DbRow } from "../db/rows";
import { requirePrincipal, requireRole, requireScope, type AppEnv } from "../middleware";
import {
  buildKeysetClause,
  buildKeysetPage,
  clampPaginationLimit,
  decodeKeysetCursor,
  normalizeTagName,
  safeRefreshTicketSearchDocument,
} from "../repos";
import { ConflictError, ERROR_CODES, NotFoundError } from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import { parseJson, writeLimit } from "./helpers";

const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;
const INLINE_SEARCH_REFRESH_CAP = 20;

const createTagSchema = z
  .object({
    name: z.string().trim().min(1).max(64),
    color: z.string().regex(HEX_COLOR_RE).optional(),
  })
  .strict();

const updateTagSchema = createTagSchema.partial();

interface TagRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly name: string;
  readonly color: string;
  readonly createdAt: number;
}

type TagRow = DbRow<TagRecord>;

/** Runs a write on `tags.name`, mapping a duplicate to `409 conflict`. */
async function rejectDuplicateName<T>(name: string | null, write: Promise<T>): Promise<T> {
  try {
    return await write;
  } catch (err: unknown) {
    if (isUniqueConstraintError(err)) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        `Tag "${name}" already exists in this organization.`,
      );
    }
    throw err;
  }
}

/**
 * Runs `write` (a rename or delete of the tag, `RETURNING` the row) and refreshes the FTS5 index of
 * the tickets that carried the old name: up to 20 inline, plus one durable `maintenance_tasks` sweep
 * if there are more (Spec 01 §3.6). The tickets are collected and the sweep is queued in the same
 * batch, before `write`, because deleting a tag cascades to `ticket_tags`.
 */
async function writeTagAndRefreshSearch(
  c: Context<AppEnv>,
  tagId: string,
  nextName: string | null,
  write: D1PreparedStatement,
): Promise<TagRow | null> {
  const db = c.env.DB;
  const { organizationId } = requirePrincipal(c);
  const nowMs = Date.now();
  const affectedSql = `SELECT tt.ticket_id
    FROM ticket_tags tt
    INNER JOIN tags t ON t.id = tt.tag_id
    WHERE tt.organization_id = ? AND tt.tag_id = ? AND t.name IS NOT ?
    LIMIT ${INLINE_SEARCH_REFRESH_CAP + 1}`;

  const [affected, , written] = await rejectDuplicateName(
    nextName,
    db.batch([
      db.prepare(affectedSql).bind(organizationId, tagId, nextName),
      db
        .prepare(
          `INSERT INTO maintenance_tasks (
             id, kind, organization_id, next_attempt_at, created_at, updated_at
           )
           SELECT ?, 'search', ?, ?, ?, ?
           WHERE (SELECT COUNT(*) FROM (${affectedSql})) > ${INLINE_SEARCH_REFRESH_CAP}`,
        )
        .bind(
          generateId(ID_PREFIXES.maintenanceTask),
          organizationId,
          nowMs,
          nowMs,
          nowMs,
          organizationId,
          tagId,
          nextName,
        ),
      write,
    ]),
  );
  const ticketIds = resultRows<{ ticket_id: string }>(affected)
    .slice(0, INLINE_SEARCH_REFRESH_CAP)
    .map((row) => row.ticket_id);
  if (ticketIds.length > 0) {
    await safeRefreshTicketSearchDocument(
      db,
      c.get("keyring"),
      c.env,
      organizationId,
      ...ticketIds,
    );
  }
  return resultRows<TagRow>(written)[0] ?? null;
}

/**
 * Mountable tags CRUD sub-app supporting `/api/tags` (`requireSessionAuth`) and `/api/v1/tags` (`requireDualAuth`).
 * Tag deletion requires `admin|owner` and refreshes affected tickets' FTS5 indexes (<= 20 inline,
 * enqueueing a durable `maintenance_tasks` search sweep if more are affected, per Spec 01 §3.6).
 */
export function createTagsRoutes(authGuard: MiddlewareHandler<AppEnv>): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", authGuard);

  const canWrite = requireScope("tickets:write");

  routes.get("/", requireScope("tickets:read"), async (c) => {
    const limit = clampPaginationLimit(c.req.query("limit"), 100, 100);
    const after = buildKeysetClause(
      decodeKeysetCursor(c.req.query("cursor"), "string"),
      "name, id",
      ">",
    );
    const res = await c.env.DB.prepare(
      `SELECT id, organization_id, name, color, created_at
       FROM tags
       WHERE organization_id = ? AND ${after.sql}
       ORDER BY name ASC, id ASC
       LIMIT ?`,
    )
      .bind(requirePrincipal(c).organizationId, ...after.params, limit + 1)
      .all<TagRow>();

    const { rows, ...page } = buildKeysetPage(res.results, limit, (row) => ({
      sortKey: row.name,
      id: row.id,
    }));
    return c.json({ items: rows.map(camelRow), ...page }, 200);
  });

  routes.post("/", canWrite, writeLimit(), async (c) => {
    const body = await parseJson(c, createTagSchema);
    const tag: TagRecord = {
      id: generateId(ID_PREFIXES.tag),
      organizationId: requirePrincipal(c).organizationId,
      name: normalizeTagName(body.name),
      color: body.color ?? "#696569",
      createdAt: Date.now(),
    };
    await rejectDuplicateName(
      tag.name,
      c.env.DB.prepare(
        `INSERT INTO tags (id, organization_id, name, color, created_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
        .bind(tag.id, tag.organizationId, tag.name, tag.color, tag.createdAt)
        .run(),
    );
    return c.json({ tag }, 201);
  });

  routes.patch("/:id", canWrite, writeLimit(), async (c) => {
    const body = await parseJson(c, updateTagSchema);
    const tagId = c.req.param("id");
    const name = body.name === undefined ? null : normalizeTagName(body.name);
    const update = c.env.DB.prepare(
      `UPDATE tags
       SET name = coalesce(?, name), color = coalesce(?, color)
       WHERE organization_id = ? AND id = ?
       RETURNING id, organization_id, name, color, created_at`,
    ).bind(name, body.color ?? null, requirePrincipal(c).organizationId, tagId);

    const tag =
      name === null
        ? await update.first<TagRow>()
        : await writeTagAndRefreshSearch(c, tagId, name, update);
    if (!tag) {
      throw new NotFoundError("Tag not found.");
    }
    return c.json({ tag: camelRow(tag) }, 200);
  });

  routes.delete("/:id", requireRole("admin"), canWrite, writeLimit(), async (c) => {
    const tagId = c.req.param("id");
    const deleted = await writeTagAndRefreshSearch(
      c,
      tagId,
      null,
      c.env.DB.prepare("DELETE FROM tags WHERE organization_id = ? AND id = ? RETURNING id").bind(
        requirePrincipal(c).organizationId,
        tagId,
      ),
    );
    if (!deleted) {
      throw new NotFoundError("Tag not found.");
    }
    return c.json({ ok: true, deletedId: tagId }, 200);
  });

  return routes;
}
