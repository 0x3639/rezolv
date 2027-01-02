// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono } from "hono";
import * as z from "zod";
import { decryptRow, encryptColumns } from "../crypto";
import { getChangedRowCount, isUniqueConstraintError, resultRows } from "../db/d1-helpers";
import { camelRow, type DbRow } from "../db/rows";
import { requirePrincipal, requireRole, requireSessionAuth, type AppEnv } from "../middleware";
import {
  buildDraftFleRowId,
  buildKeysetClause,
  buildKeysetPage,
  buildTicketInboxClause,
  buildTicketQueueClause,
  clampPaginationLimit,
  decodeKeysetCursor,
  TICKET_QUEUES,
  type SqlClause,
} from "../repos";
import {
  ConflictError,
  ERROR_CODES,
  ForbiddenError,
  NotFoundError,
  ValidationError,
} from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import { parseJsonObject } from "../shared/json";
import {
  BODY_FORMATS,
  MESSAGE_KINDS,
  SAVED_VIEW_VISIBILITIES,
  type BodyFormat,
  type MessageKind,
  type Principal,
  type SavedViewVisibility,
  type TicketPriority,
  type TicketStatus,
} from "../shared/types";
import { parseJson, writeLimit } from "./helpers";

const saveDraftSchema = z
  .object({
    kind: z.enum(MESSAGE_KINDS).optional(),
    bodyFormat: z.enum(BODY_FORMATS).optional(),
    body: z.string().max(500_000),
    revision: z.number().int().min(0).default(0),
  })
  .strict();

const createViewSchema = z
  .object({
    name: z.string().trim().min(1).max(120),
    visibility: z.enum(SAVED_VIEW_VISIBILITIES).optional(),
    filters: z.record(z.string(), z.unknown()),
  })
  .strict();

const teamSchema = z
  .object({
    name: z.string().trim().min(1).max(120),
  })
  .strict();

const addTeamMemberSchema = z
  .object({
    userId: z.string().trim().min(1).max(128),
  })
  .strict();

interface RecentTicket {
  readonly id: string;
  readonly number: number;
  readonly customerId: string;
  readonly inboxId: string | null;
  readonly subject: string;
  readonly status: TicketStatus;
  readonly priority: TicketPriority;
  readonly assignedUserId: string | null;
  readonly lastMessagePreview: string | null;
  readonly slaState: string;
  readonly version: number;
  readonly createdAt: number;
  readonly updatedAt: number;
}

interface RecentActivity {
  readonly id: string;
  readonly ticketId: string | null;
  readonly actorUserId: string | null;
  readonly actorType: string;
  readonly actorLabel: string;
  readonly eventType: string;
  readonly entityType: string;
  readonly entityId: string;
  /** JSON text in D1, parsed in the response. */
  readonly metadata: string;
  readonly createdAt: number;
}

interface NotificationItem {
  readonly id: string;
  readonly ticketId: string;
  readonly type: string;
  readonly title: string;
  readonly readAt: number | null;
  readonly createdAt: number;
}

interface TicketDraft {
  readonly ticketId: string;
  readonly userId: string;
  readonly kind: MessageKind;
  readonly bodyFormat: BodyFormat;
  readonly body: string;
  readonly revision: number;
  readonly updatedAt: number;
}

interface SavedView {
  readonly id: string;
  readonly organizationId: string;
  readonly ownerUserId: string;
  readonly name: string;
  readonly visibility: SavedViewVisibility;
  /** JSON text in D1, parsed in the response. */
  readonly filters: string;
  readonly createdAt: number;
  readonly updatedAt: number;
}

interface Team {
  readonly id: string;
  readonly organizationId: string;
  readonly name: string;
  readonly createdAt: number;
  readonly updatedAt: number;
}

interface TeamListRow extends DbRow<Team> {
  readonly sort_name: string;
  readonly members: string;
}

const UNREAD_COUNT_SQL = `SELECT COUNT(*) AS unread_count
  FROM notifications
  WHERE organization_id = ? AND user_id = ? AND read_at IS NULL`;

function readUnreadCount(result: D1Result | undefined): number {
  return resultRows<{ unread_count: number }>(result)[0]?.unread_count ?? 0;
}

/**
 * `FROM tickets t WHERE ...` matching the ticket only inside the caller's organization and inboxes.
 * Writes select from it instead of checking first, so scope check and write are one statement.
 */
function scopedTicket(principal: Principal, ticketId: string): SqlClause {
  const inbox = buildTicketInboxClause(principal, "t");
  return {
    sql: `FROM tickets t WHERE t.organization_id = ? AND t.id = ? AND ${inbox.sql}`,
    params: [principal.organizationId, ticketId, ...inbox.params],
  };
}

function scopedTicketStatement(d1: D1Database, scope: SqlClause): D1PreparedStatement {
  return d1.prepare(`SELECT t.id ${scope.sql}`).bind(...scope.params);
}

/** Runs a write on `teams.name`, mapping a duplicate to `409 conflict`. */
async function rejectDuplicateTeam<T>(name: string, write: Promise<T>): Promise<T> {
  try {
    return await write;
  } catch (err: unknown) {
    if (isUniqueConstraintError(err)) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        `Team "${name}" already exists in this organization.`,
      );
    }
    throw err;
  }
}

/**
 * Strictly session-only workspace operations sub-app (`/api/operations/*`):
 * - `GET /dashboard` (batched KPIs, recent tickets, recent activity)
 * - `GET /notifications`, `POST /notifications/read-all`, `POST /notifications/:id/read`
 * - `GET/PUT/DELETE /tickets/:id/draft` (FLE `body`, explicit `bodyFormat`, conflict-guarded `revision` -> `409 draft_revision_conflict`)
 * - `POST /tickets/:id/read`
 * - `GET/POST/DELETE /views[/:id]`
 * - `GET/POST/PATCH/DELETE /teams[/:id]` (+ member add/remove)
 */
export function createOperationsRoutes(): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", requireSessionAuth);

  // --- Dashboard (Single D1.batch for KPIs, unread count, recent tickets & recent activity) ---

  routes.get("/dashboard", async (c) => {
    const principal = requirePrincipal(c);
    const { organizationId, userId } = principal;
    const db = c.env.DB;
    const nowMs = Date.now();
    const inbox = buildTicketInboxClause(principal, "t");
    const queues = TICKET_QUEUES.map((q) => buildTicketQueueClause(q, principal, nowMs, "t"));
    const counts = queues.map(
      ({ sql }, i) =>
        `COALESCE(SUM(CASE WHEN ${sql} THEN 1 ELSE 0 END), 0) AS "${TICKET_QUEUES[i]}"`,
    );

    const [countRes, unreadRes, ticketRes, activityRes] = await db.batch([
      db
        .prepare(
          `SELECT ${counts.join(", ")}
           FROM tickets t
           WHERE t.organization_id = ? AND ${inbox.sql}`,
        )
        .bind(...queues.flatMap(({ params }) => params), organizationId, ...inbox.params),
      db.prepare(UNREAD_COUNT_SQL).bind(organizationId, userId),
      db
        .prepare(
          `SELECT
             t.id, t.number, t.customer_id, t.inbox_id, t.subject, t.status, t.priority,
             t.assigned_user_id, t.last_message_preview, t.sla_state, t.version,
             t.created_at, t.updated_at
           FROM tickets t
           WHERE t.organization_id = ? AND ${inbox.sql}
           ORDER BY t.updated_at DESC, t.id DESC
           LIMIT 10`,
        )
        .bind(organizationId, ...inbox.params),
      db
        .prepare(
          `SELECT
             id, ticket_id, actor_user_id, actor_type, actor_label,
             event_type, entity_type, entity_id, metadata, created_at
           FROM activity_logs
           WHERE organization_id = ?
           ORDER BY created_at DESC, id DESC
           LIMIT 15`,
        )
        .bind(organizationId),
    ]);

    const recentTickets = await Promise.all(
      resultRows<DbRow<RecentTicket>>(ticketRes).map(async (row) =>
        camelRow(
          await decryptRow(c.get("keyring"), "tickets", row, ["subject", "last_message_preview"], {
            organizationId,
          }),
        ),
      ),
    );
    return c.json(
      {
        kpis: {
          ...resultRows<Record<(typeof TICKET_QUEUES)[number], number>>(countRes)[0],
          unreadNotifications: readUnreadCount(unreadRes),
        },
        recentTickets,
        recentActivity: resultRows<DbRow<RecentActivity>>(activityRes).map((row) => ({
          ...camelRow(row),
          metadata: parseJsonObject(row.metadata) ?? {},
        })),
      },
      200,
    );
  });

  // --- Notifications (Bounded list + SQL COUNT for unread, never slice length!) ---

  routes.get("/notifications", async (c) => {
    const { organizationId, userId } = requirePrincipal(c);
    const limit = clampPaginationLimit(c.req.query("limit"), 30, 100);
    const after = buildKeysetClause(decodeKeysetCursor(c.req.query("cursor")), "created_at, id");
    const unread = c.req.query("unreadOnly") === "true" ? "AND read_at IS NULL" : "";

    const [listRes, unreadRes] = await c.env.DB.batch([
      c.env.DB.prepare(
        `SELECT id, ticket_id, type, title, read_at, created_at
         FROM notifications
         WHERE organization_id = ? AND user_id = ? ${unread} AND ${after.sql}
         ORDER BY created_at DESC, id DESC
         LIMIT ?`,
      ).bind(organizationId, userId, ...after.params, limit + 1),
      c.env.DB.prepare(UNREAD_COUNT_SQL).bind(organizationId, userId),
    ]);

    const { rows, ...page } = buildKeysetPage(
      resultRows<DbRow<NotificationItem>>(listRes),
      limit,
      (row) => ({ sortKey: row.created_at, id: row.id }),
    );
    return c.json(
      { items: rows.map(camelRow), unreadCount: readUnreadCount(unreadRes), ...page },
      200,
    );
  });

  // Static `/notifications/read-all` MUST precede `/notifications/:id/read`!
  routes.post("/notifications/read-all", writeLimit(), async (c) => {
    const { organizationId, userId } = requirePrincipal(c);
    const res = await c.env.DB.prepare(
      `UPDATE notifications
       SET read_at = ?
       WHERE organization_id = ? AND user_id = ? AND read_at IS NULL`,
    )
      .bind(Date.now(), organizationId, userId)
      .run();

    return c.json({ ok: true, updatedCount: getChangedRowCount(res) }, 200);
  });

  routes.post("/notifications/:id/read", writeLimit(), async (c) => {
    const { organizationId, userId } = requirePrincipal(c);
    const nowMs = Date.now();
    const id = c.req.param("id");
    const res = await c.env.DB.prepare(
      `UPDATE notifications
       SET read_at = COALESCE(read_at, ?)
       WHERE organization_id = ? AND user_id = ? AND id = ?`,
    )
      .bind(nowMs, organizationId, userId, id)
      .run();

    if (getChangedRowCount(res) !== 1) {
      throw new NotFoundError("Notification not found.");
    }
    return c.json({ ok: true, id, readAt: nowMs }, 200);
  });

  // --- Ticket Drafts (FLE `body`, explicit `bodyFormat`, conflict-guarded `revision` -> `409 draft_revision_conflict`) ---

  routes.get("/tickets/:id/draft", async (c) => {
    const principal = requirePrincipal(c);
    const { organizationId, userId } = principal;
    const ticketId = c.req.param("id");
    const db = c.env.DB;
    const [ticketRes, draftRes] = await db.batch([
      scopedTicketStatement(db, scopedTicket(principal, ticketId)),
      db
        .prepare(
          `SELECT ticket_id, user_id, kind, body_format, body, revision, updated_at
           FROM ticket_drafts
           WHERE organization_id = ? AND ticket_id = ? AND user_id = ?`,
        )
        .bind(organizationId, ticketId, userId),
    ]);
    if (resultRows(ticketRes).length === 0) {
      throw new NotFoundError("Ticket not found.");
    }
    const row = resultRows<DbRow<TicketDraft>>(draftRes)[0];
    if (!row) {
      return c.json({ draft: null }, 200);
    }
    const rowId = buildDraftFleRowId(ticketId, userId);
    const draft = camelRow(
      await decryptRow(c.get("keyring"), "ticket_drafts", row, ["body"], { organizationId, rowId }),
    );
    return c.json({ draft }, 200);
  });

  routes.put("/tickets/:id/draft", writeLimit(), async (c) => {
    const principal = requirePrincipal(c);
    const { organizationId, userId } = principal;
    const ticketId = c.req.param("id");
    const input = await parseJson(c, saveDraftSchema);
    const keyring = c.get("keyring");
    const draft: TicketDraft = {
      ticketId,
      userId,
      kind: input.kind ?? "message",
      bodyFormat: input.bodyFormat ?? "plain",
      body: input.body,
      revision: input.revision + 1,
      updatedAt: Date.now(),
    };
    const encrypted = await encryptColumns(
      keyring,
      {
        organizationId,
        tableName: "ticket_drafts",
        rowId: buildDraftFleRowId(ticketId, userId),
      },
      { body: draft.body },
    );

    // Spec 01 §2.3C conflict-guarded upsert (`WHERE ticket_drafts.revision <= :inputRevision`)
    const scope = scopedTicket(principal, ticketId);
    const res = await c.env.DB.prepare(
      `INSERT INTO ticket_drafts (
         organization_id, ticket_id, user_id, kind, body_format,
         body, enc_key_version, revision, updated_at
       )
       SELECT t.organization_id, t.id, ?, ?, ?, ?, ?, ?, ? ${scope.sql}
       ON CONFLICT(ticket_id, user_id) DO UPDATE SET
         kind = excluded.kind,
         body_format = excluded.body_format,
         body = excluded.body,
         enc_key_version = excluded.enc_key_version,
         revision = excluded.revision,
         updated_at = excluded.updated_at
       WHERE ticket_drafts.organization_id = excluded.organization_id
         AND ticket_drafts.revision <= ?`,
    )
      .bind(
        userId,
        draft.kind,
        draft.bodyFormat,
        encrypted.body,
        keyring.activeKeyId,
        draft.revision,
        draft.updatedAt,
        ...scope.params,
        input.revision,
      )
      .run();

    if (getChangedRowCount(res) !== 1) {
      if (!(await scopedTicketStatement(c.env.DB, scope).first())) {
        throw new NotFoundError("Ticket not found.");
      }
      throw new ConflictError(
        ERROR_CODES.DRAFT_REVISION_CONFLICT,
        "Draft changed in another tab or session. Refresh and try again.",
        { expectedRevision: input.revision },
      );
    }
    return c.json({ draft }, 200);
  });

  routes.delete("/tickets/:id/draft", writeLimit(), async (c) => {
    const principal = requirePrincipal(c);
    const scope = scopedTicket(principal, c.req.param("id"));
    const [ticketRes, deleteRes] = await c.env.DB.batch([
      scopedTicketStatement(c.env.DB, scope),
      c.env.DB.prepare(
        `DELETE FROM ticket_drafts
         WHERE organization_id = ? AND user_id = ? AND ticket_id IN (SELECT t.id ${scope.sql})`,
      ).bind(principal.organizationId, principal.userId, ...scope.params),
    ]);
    if (resultRows(ticketRes).length === 0) {
      throw new NotFoundError("Ticket not found.");
    }
    return c.json({ ok: true, deleted: getChangedRowCount(deleteRes) > 0 }, 200);
  });

  // --- Ticket Read State ---

  routes.post("/tickets/:id/read", writeLimit(), async (c) => {
    const principal = requirePrincipal(c);
    const ticketId = c.req.param("id");
    const nowMs = Date.now();
    const scope = scopedTicket(principal, ticketId);
    const res = await c.env.DB.prepare(
      `INSERT INTO ticket_read_states (organization_id, ticket_id, user_id, last_read_at)
       SELECT t.organization_id, t.id, ?, ? ${scope.sql}
       ON CONFLICT(ticket_id, user_id) DO UPDATE SET last_read_at = excluded.last_read_at`,
    )
      .bind(principal.userId, nowMs, ...scope.params)
      .run();

    if (getChangedRowCount(res) !== 1) {
      throw new NotFoundError("Ticket not found.");
    }
    return c.json({ ok: true, ticketId, lastReadAt: nowMs }, 200);
  });

  // --- Saved Views ---

  routes.get("/views", async (c) => {
    const { organizationId, userId } = requirePrincipal(c);
    const limit = clampPaginationLimit(c.req.query("limit"), 100, 100);
    const after = buildKeysetClause(decodeKeysetCursor(c.req.query("cursor")), "created_at, id");
    const res = await c.env.DB.prepare(
      `SELECT id, organization_id, owner_user_id, name, visibility, filters, created_at, updated_at
       FROM saved_views
       WHERE organization_id = ?
         AND (visibility = 'shared' OR owner_user_id = ?)
         AND ${after.sql}
       ORDER BY created_at DESC, id DESC
       LIMIT ?`,
    )
      .bind(organizationId, userId, ...after.params, limit + 1)
      .all<DbRow<SavedView>>();

    const { rows, ...page } = buildKeysetPage(res.results, limit, (row) => ({
      sortKey: row.created_at,
      id: row.id,
    }));
    return c.json(
      {
        items: rows.map((row) => ({
          ...camelRow(row),
          filters: parseJsonObject(row.filters) ?? {},
        })),
        ...page,
      },
      200,
    );
  });

  routes.post("/views", writeLimit(), async (c) => {
    const principal = requirePrincipal(c);
    const body = await parseJson(c, createViewSchema);
    const visibility: SavedViewVisibility = body.visibility ?? "personal";
    if (visibility === "shared" && principal.role === "agent") {
      throw new ForbiddenError("Only admins or owners can create shared views.");
    }

    const nowMs = Date.now();
    const view = {
      id: generateId(ID_PREFIXES.savedView),
      organizationId: principal.organizationId,
      ownerUserId: principal.userId,
      name: body.name,
      visibility,
      filters: body.filters,
      createdAt: nowMs,
      updatedAt: nowMs,
    };
    await c.env.DB.prepare(
      `INSERT INTO saved_views (
         id, organization_id, owner_user_id, name, visibility, filters, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        view.id,
        view.organizationId,
        view.ownerUserId,
        view.name,
        visibility,
        JSON.stringify(view.filters),
        nowMs,
        nowMs,
      )
      .run();
    return c.json({ view }, 201);
  });

  routes.delete("/views/:id", writeLimit(), async (c) => {
    const { organizationId, userId, role } = requirePrincipal(c);
    const viewId = c.req.param("id");
    const [viewRes, deleteRes] = await c.env.DB.batch([
      c.env.DB.prepare("SELECT id FROM saved_views WHERE organization_id = ? AND id = ?").bind(
        organizationId,
        viewId,
      ),
      c.env.DB.prepare(
        `DELETE FROM saved_views
         WHERE organization_id = ? AND id = ? AND (owner_user_id = ? OR ? <> 'agent')`,
      ).bind(organizationId, viewId, userId, role),
    ]);
    if (resultRows(viewRes).length === 0) {
      throw new NotFoundError("Saved view not found.");
    }
    if (getChangedRowCount(deleteRes) !== 1) {
      throw new ForbiddenError("You can only delete your own saved views.");
    }
    return c.json({ ok: true, deletedId: viewId }, 200);
  });

  // --- Teams & Team Members ---

  routes.get("/teams", async (c) => {
    const limit = clampPaginationLimit(c.req.query("limit"), 100, 100);
    const after = buildKeysetClause(
      decodeKeysetCursor(c.req.query("cursor"), "string"),
      "lower(t.name), t.id",
      ">",
    );
    const res = await c.env.DB.prepare(
      `SELECT t.id, t.organization_id, t.name, t.created_at, t.updated_at,
              lower(t.name) AS sort_name,
              (SELECT json_group_array(
                        json_object('userId', tm.user_id, 'name', u.name, 'email', u.email,
                                    'createdAt', tm.created_at)
                        ORDER BY tm.created_at, tm.user_id)
               FROM team_members tm
               INNER JOIN users u ON u.id = tm.user_id
               WHERE tm.organization_id = t.organization_id AND tm.team_id = t.id) AS members
       FROM teams t
       WHERE t.organization_id = ? AND ${after.sql}
       ORDER BY lower(t.name) ASC, t.id ASC
       LIMIT ?`,
    )
      .bind(requirePrincipal(c).organizationId, ...after.params, limit + 1)
      .all<TeamListRow>();

    const { rows, ...page } = buildKeysetPage(res.results, limit, (row) => ({
      sortKey: row.sort_name,
      id: row.id,
    }));
    return c.json(
      {
        items: rows.map(({ sort_name: _, members, ...team }) => ({
          ...camelRow(team),
          members: JSON.parse(members) as unknown[],
        })),
        ...page,
      },
      200,
    );
  });

  routes.post("/teams", requireRole("admin"), writeLimit(), async (c) => {
    const { name } = await parseJson(c, teamSchema);
    const { organizationId } = requirePrincipal(c);
    const id = generateId(ID_PREFIXES.team);
    const nowMs = Date.now();
    await rejectDuplicateTeam(
      name,
      c.env.DB.prepare(
        `INSERT INTO teams (id, organization_id, name, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
        .bind(id, organizationId, name, nowMs, nowMs)
        .run(),
    );
    const team = { id, organizationId, name, members: [], createdAt: nowMs, updatedAt: nowMs };
    return c.json({ team }, 201);
  });

  routes.patch("/teams/:id", requireRole("admin"), writeLimit(), async (c) => {
    const { name } = await parseJson(c, teamSchema);
    const team = await rejectDuplicateTeam(
      name,
      c.env.DB.prepare(
        `UPDATE teams
         SET name = ?, updated_at = ?
         WHERE organization_id = ? AND id = ?
         RETURNING id, organization_id, name, created_at, updated_at`,
      )
        .bind(name, Date.now(), requirePrincipal(c).organizationId, c.req.param("id"))
        .first<DbRow<Team>>(),
    );
    if (!team) {
      throw new NotFoundError("Team not found.");
    }
    return c.json({ team: camelRow(team) }, 200);
  });

  routes.delete("/teams/:id", requireRole("admin"), writeLimit(), async (c) => {
    const teamId = c.req.param("id");
    // `RETURNING`, because `meta.changes` also counts the cascaded `team_members` rows.
    const deleted = await c.env.DB.prepare(
      "DELETE FROM teams WHERE organization_id = ? AND id = ? RETURNING id",
    )
      .bind(requirePrincipal(c).organizationId, teamId)
      .first();
    if (!deleted) {
      throw new NotFoundError("Team not found.");
    }
    return c.json({ ok: true, deletedId: teamId }, 200);
  });

  routes.post("/teams/:id/members", requireRole("admin"), writeLimit(), async (c) => {
    const { organizationId } = requirePrincipal(c);
    const teamId = c.req.param("id");
    const { userId } = await parseJson(c, addTeamMemberSchema);
    const teamSql = "SELECT id FROM teams WHERE organization_id = ?1 AND id = ?2";
    const memberSql = `SELECT m.user_id
      FROM organization_memberships m
      INNER JOIN users u ON u.id = m.user_id
      WHERE m.organization_id = ?1 AND m.user_id = ?3
        AND m.disabled_at IS NULL AND u.disabled_at IS NULL`;

    const [teamRes, memberRes] = await c.env.DB.batch([
      c.env.DB.prepare(teamSql).bind(organizationId, teamId),
      c.env.DB.prepare(memberSql).bind(organizationId, teamId, userId),
      c.env.DB.prepare(
        `INSERT INTO team_members (organization_id, team_id, user_id, created_at)
         SELECT ?1, ?2, ?3, ?4
         WHERE EXISTS (${teamSql}) AND EXISTS (${memberSql})
         ON CONFLICT(team_id, user_id) DO NOTHING`,
      ).bind(organizationId, teamId, userId, Date.now()),
    ]);
    if (resultRows(teamRes).length === 0) {
      throw new NotFoundError("Team not found.");
    }
    if (resultRows(memberRes).length === 0) {
      throw new ValidationError("User is not an active member of this organization.");
    }
    return c.json({ ok: true, teamId, userId }, 201);
  });

  routes.delete("/teams/:id/members/:userId", requireRole("admin"), writeLimit(), async (c) => {
    const teamId = c.req.param("id");
    const userId = c.req.param("userId");
    const res = await c.env.DB.prepare(
      `DELETE FROM team_members
       WHERE organization_id = ? AND team_id = ? AND user_id = ?`,
    )
      .bind(requirePrincipal(c).organizationId, teamId, userId)
      .run();

    if (getChangedRowCount(res) !== 1) {
      throw new NotFoundError("Team member not found.");
    }
    return c.json({ ok: true, teamId, userId }, 200);
  });

  return routes;
}
