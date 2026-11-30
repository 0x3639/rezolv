// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context } from "hono";
import * as z from "zod";
import { decryptField, decryptNullableField, encryptField } from "../crypto";
import {
  assertSingleRowChanged,
  getChangedRowCount,
  isUniqueConstraintError,
} from "../db/d1-helpers";
import {
  checkNativeRateLimit,
  requirePrincipal,
  requireRole,
  requireSessionAuth,
  type AppEnv,
} from "../middleware";
import {
  assertInboxAllowedOrNotFound,
  buildDraftFleRowId,
  buildTicketInboxClause,
  buildTicketQueueClause,
  clampPaginationLimit,
  decodeKeysetCursor,
  encodeKeysetCursor,
  TICKET_QUEUES,
} from "../repos";
import {
  ConflictError,
  ERROR_CODES,
  ForbiddenError,
  NotFoundError,
  ValidationError,
} from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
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

const createTeamSchema = z
  .object({
    name: z.string().trim().min(1).max(120),
  })
  .strict();

const updateTeamSchema = z
  .object({
    name: z.string().trim().min(1).max(120),
  })
  .strict();

const addTeamMemberSchema = z
  .object({
    userId: z.string().trim().min(1).max(128),
  })
  .strict();

interface DashboardRecentTicketRow {
  readonly id: string;
  readonly organization_id: string;
  readonly number: number;
  readonly customer_id: string;
  readonly inbox_id: string | null;
  readonly subject: string;
  readonly status: string;
  readonly priority: string;
  readonly assigned_user_id: string | null;
  readonly last_message_preview: string | null;
  readonly sla_state: string;
  readonly version: number;
  readonly created_at: number;
  readonly updated_at: number;
}

interface DashboardActivityRow {
  readonly id: string;
  readonly ticket_id: string | null;
  readonly actor_user_id: string | null;
  readonly actor_type: string;
  readonly actor_label: string;
  readonly event_type: string;
  readonly entity_type: string;
  readonly entity_id: string;
  readonly metadata: string;
  readonly created_at: number;
}

interface NotificationRow {
  readonly id: string;
  readonly organization_id: string;
  readonly user_id: string;
  readonly ticket_id: string;
  readonly type: string;
  readonly title: string;
  readonly read_at: number | null;
  readonly created_at: number;
}

interface SavedViewRow {
  readonly id: string;
  readonly organization_id: string;
  readonly owner_user_id: string;
  readonly name: string;
  readonly visibility: string;
  readonly filters: string;
  readonly created_at: number;
  readonly updated_at: number;
}

interface TeamRow {
  readonly id: string;
  readonly organization_id: string;
  readonly name: string;
  readonly created_at: number;
  readonly updated_at: number;
}

interface TeamMemberRow {
  readonly team_id: string;
  readonly user_id: string;
  readonly user_name: string;
  readonly user_email: string;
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

async function assertTicketInScope(
  d1: D1Database,
  principal: Principal,
  ticketId: string,
): Promise<void> {
  const inboxClause = buildTicketInboxClause(principal, "t");
  const row = await d1
    .prepare(
      `SELECT t.id, t.inbox_id
       FROM tickets t
       WHERE t.organization_id = ?
         AND t.id = ?
         AND ${inboxClause.sql}
       LIMIT 1`,
    )
    .bind(principal.organizationId, ticketId, ...inboxClause.params)
    .first<{ id: string; inbox_id: string | null }>();

  if (!row) {
    throw new NotFoundError("Ticket not found.");
  }
  assertInboxAllowedOrNotFound(principal, row.inbox_id, "Ticket not found.");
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
    const keyring = c.get("keyring");
    const nowMs = Date.now();
    const inboxClause = buildTicketInboxClause(principal, "t");

    const queueClauses = TICKET_QUEUES.map((q) => ({
      queue: q,
      clause: buildTicketQueueClause(q, principal, nowMs, "t"),
    }));
    const countSelects = queueClauses.map(
      ({ queue, clause }) =>
        `COALESCE(SUM(CASE WHEN ${clause.sql} THEN 1 ELSE 0 END), 0) AS cnt_${queue}`,
    );
    const countParams: (string | number)[] = [];
    for (const { clause } of queueClauses) {
      countParams.push(...clause.params);
    }

    const batchResults = await c.env.DB.batch([
      c.env.DB.prepare(
        `SELECT ${countSelects.join(", ")}
         FROM tickets t
         WHERE t.organization_id = ?
           AND ${inboxClause.sql}`,
      ).bind(...countParams, principal.organizationId, ...inboxClause.params),
      c.env.DB.prepare(
        `SELECT COUNT(*) AS unread_count
         FROM notifications
         WHERE organization_id = ? AND user_id = ? AND read_at IS NULL`,
      ).bind(principal.organizationId, principal.userId),
      c.env.DB.prepare(
        `SELECT
           t.id, t.organization_id, t.number, t.customer_id, t.inbox_id,
           t.subject, t.status, t.priority, t.assigned_user_id,
           t.last_message_preview, t.sla_state, t.version,
           t.created_at, t.updated_at
         FROM tickets t
         WHERE t.organization_id = ?
           AND ${inboxClause.sql}
         ORDER BY t.updated_at DESC, t.id DESC
         LIMIT 10`,
      ).bind(principal.organizationId, ...inboxClause.params),
      c.env.DB.prepare(
        `SELECT
           id, ticket_id, actor_user_id, actor_type, actor_label,
           event_type, entity_type, entity_id, metadata, created_at
         FROM activity_logs
         WHERE organization_id = ?
         ORDER BY created_at DESC, id DESC
         LIMIT 15`,
      ).bind(principal.organizationId),
    ]);

    const countsRow = (batchResults[0]?.results?.[0] ?? {}) as Record<string, number>;
    const unreadRow = (batchResults[1]?.results?.[0] ?? { unread_count: 0 }) as {
      unread_count: number;
    };
    const recentTicketRows = (batchResults[2]?.results ?? []) as DashboardRecentTicketRow[];
    const recentActivityRows = (batchResults[3]?.results ?? []) as DashboardActivityRow[];

    const recentTickets = await Promise.all(
      recentTicketRows.map(async (row) => {
        const [subject, lastMessagePreview] = await Promise.all([
          decryptField(
            keyring,
            {
              organizationId: row.organization_id,
              tableName: "tickets",
              rowId: row.id,
              columnName: "subject",
            },
            row.subject,
          ),
          decryptNullableField(
            keyring,
            {
              organizationId: row.organization_id,
              tableName: "tickets",
              rowId: row.id,
              columnName: "last_message_preview",
            },
            row.last_message_preview,
          ),
        ]);
        return {
          id: row.id,
          number: row.number,
          customerId: row.customer_id,
          inboxId: row.inbox_id,
          subject,
          status: row.status as TicketStatus,
          priority: row.priority as TicketPriority,
          assignedUserId: row.assigned_user_id,
          lastMessagePreview,
          slaState: row.sla_state,
          version: row.version,
          createdAt: row.created_at,
          updatedAt: row.updated_at,
        };
      }),
    );

    const recentActivity = recentActivityRows.map((a) => {
      let metadata: Record<string, unknown> = {};
      try {
        const parsed: unknown = JSON.parse(a.metadata);
        if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
          metadata = parsed as Record<string, unknown>;
        }
      } catch {
        metadata = {};
      }
      return {
        id: a.id,
        ticketId: a.ticket_id,
        actorUserId: a.actor_user_id,
        actorType: a.actor_type,
        actorLabel: a.actor_label,
        eventType: a.event_type,
        entityType: a.entity_type,
        entityId: a.entity_id,
        metadata,
        createdAt: a.created_at,
      };
    });

    return c.json(
      {
        kpis: {
          all: countsRow.cnt_all ?? 0,
          open: countsRow.cnt_open ?? 0,
          overdue: countsRow.cnt_overdue ?? 0,
          due_soon: countsRow.cnt_due_soon ?? 0,
          pending: countsRow.cnt_pending ?? 0,
          unassigned: countsRow.cnt_unassigned ?? 0,
          mine: countsRow.cnt_mine ?? 0,
          waiting: countsRow.cnt_waiting ?? 0,
          snoozed: countsRow.cnt_snoozed ?? 0,
          resolved: countsRow.cnt_resolved ?? 0,
          closed: countsRow.cnt_closed ?? 0,
          unreadNotifications: unreadRow.unread_count ?? 0,
        },
        recentTickets,
        recentActivity,
      },
      200,
    );
  });

  // --- Notifications (Bounded list + SQL COUNT for unread, never slice length!) ---

  routes.get("/notifications", async (c) => {
    const principal = requirePrincipal(c);
    const limit = clampPaginationLimit(c.req.query("limit"), 30, 100);
    const cursor = decodeKeysetCursor(c.req.query("cursor"));
    const unreadOnly = c.req.query("unreadOnly") === "true";

    const whereParts: string[] = ["organization_id = ?", "user_id = ?"];
    const params: (string | number)[] = [principal.organizationId, principal.userId];

    if (unreadOnly) {
      whereParts.push("read_at IS NULL");
    }
    if (cursor) {
      whereParts.push("(created_at < ? OR (created_at = ? AND id < ?))");
      params.push(cursor.sortKey, cursor.sortKey, cursor.id);
    }

    const batchRes = await c.env.DB.batch([
      c.env.DB.prepare(
        `SELECT id, organization_id, user_id, ticket_id, type, title, read_at, created_at
         FROM notifications
         WHERE ${whereParts.join(" AND ")}
         ORDER BY created_at DESC, id DESC
         LIMIT ?`,
      ).bind(...params, limit + 1),
      c.env.DB.prepare(
        `SELECT COUNT(*) AS unread_count
         FROM notifications
         WHERE organization_id = ? AND user_id = ? AND read_at IS NULL`,
      ).bind(principal.organizationId, principal.userId),
    ]);

    const rows = (batchRes[0]?.results ?? []) as NotificationRow[];
    const unreadRow = (batchRes[1]?.results?.[0] ?? { unread_count: 0 }) as {
      unread_count: number;
    };

    const hasMore = rows.length > limit;
    const slice = hasMore ? rows.slice(0, limit) : rows;
    const last = slice[slice.length - 1];

    return c.json(
      {
        items: slice.map((r) => ({
          id: r.id,
          ticketId: r.ticket_id,
          type: r.type,
          title: r.title,
          readAt: r.read_at,
          createdAt: r.created_at,
        })),
        unreadCount: unreadRow.unread_count ?? 0,
        nextCursor:
          hasMore && last ? encodeKeysetCursor({ sortKey: last.created_at, id: last.id }) : null,
        hasMore,
      },
      200,
    );
  });

  // Static `/notifications/read-all` MUST precede `/notifications/:id/read`!
  routes.post("/notifications/read-all", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const nowMs = Date.now();
    const res = await c.env.DB.prepare(
      `UPDATE notifications
       SET read_at = ?
       WHERE organization_id = ? AND user_id = ? AND read_at IS NULL`,
    )
      .bind(nowMs, principal.organizationId, principal.userId)
      .run();

    return c.json({ ok: true, updatedCount: getChangedRowCount(res) }, 200);
  });

  routes.post("/notifications/:id/read", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const nowMs = Date.now();
    const id = c.req.param("id");
    const res = await c.env.DB.prepare(
      `UPDATE notifications
       SET read_at = COALESCE(read_at, ?)
       WHERE organization_id = ? AND user_id = ? AND id = ?`,
    )
      .bind(nowMs, principal.organizationId, principal.userId, id)
      .run();

    if (getChangedRowCount(res) !== 1) {
      throw new NotFoundError("Notification not found.");
    }
    return c.json({ ok: true, id, readAt: nowMs }, 200);
  });

  // --- Ticket Drafts (FLE `body`, explicit `bodyFormat`, conflict-guarded `revision` -> `409 draft_revision_conflict`) ---

  routes.get("/tickets/:id/draft", async (c) => {
    const principal = requirePrincipal(c);
    const ticketId = c.req.param("id");
    await assertTicketInScope(c.env.DB, principal, ticketId);

    const row = await c.env.DB.prepare(
      `SELECT ticket_id, user_id, kind, body_format, body, revision, updated_at
       FROM ticket_drafts
       WHERE organization_id = ? AND ticket_id = ? AND user_id = ?
       LIMIT 1`,
    )
      .bind(principal.organizationId, ticketId, principal.userId)
      .first<{
        ticket_id: string;
        user_id: string;
        kind: string;
        body_format: string;
        body: string;
        revision: number;
        updated_at: number;
      }>();

    if (!row) {
      return c.json({ draft: null }, 200);
    }

    const decryptedBody = await decryptField(
      c.get("keyring"),
      {
        organizationId: principal.organizationId,
        tableName: "ticket_drafts",
        rowId: buildDraftFleRowId(row.ticket_id, row.user_id),
        columnName: "body",
      },
      row.body,
    );

    return c.json(
      {
        draft: {
          ticketId: row.ticket_id,
          userId: row.user_id,
          kind: row.kind as MessageKind,
          bodyFormat: row.body_format as BodyFormat,
          body: decryptedBody,
          revision: row.revision,
          updatedAt: row.updated_at,
        },
      },
      200,
    );
  });

  routes.put("/tickets/:id/draft", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const ticketId = c.req.param("id");
    await assertTicketInScope(c.env.DB, principal, ticketId);

    const input = await parseJson(c, saveDraftSchema);
    const kind: MessageKind = input.kind ?? "message";
    const bodyFormat: BodyFormat = input.bodyFormat ?? "plain";
    const nextRevision = input.revision + 1;
    const nowMs = Date.now();
    const keyring = c.get("keyring");

    const encryptedBody = await encryptField(
      keyring,
      {
        organizationId: principal.organizationId,
        tableName: "ticket_drafts",
        rowId: buildDraftFleRowId(ticketId, principal.userId),
        columnName: "body",
      },
      input.body,
    );

    // Spec 01 §2.3C conflict-guarded upsert (`WHERE ticket_drafts.revision <= :inputRevision`)
    const res = await c.env.DB.prepare(
      `INSERT INTO ticket_drafts (
         organization_id, ticket_id, user_id, kind, body_format,
         body, enc_key_version, revision, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        principal.organizationId,
        ticketId,
        principal.userId,
        kind,
        bodyFormat,
        encryptedBody,
        keyring.activeKeyId,
        nextRevision,
        nowMs,
        input.revision,
      )
      .run();

    assertSingleRowChanged(
      res,
      () =>
        new ConflictError(
          ERROR_CODES.DRAFT_REVISION_CONFLICT,
          "Draft changed in another tab or session. Refresh and try again.",
          { expectedRevision: input.revision },
        ),
    );

    return c.json(
      {
        draft: {
          ticketId,
          userId: principal.userId,
          kind,
          bodyFormat,
          body: input.body,
          revision: nextRevision,
          updatedAt: nowMs,
        },
      },
      200,
    );
  });

  routes.delete("/tickets/:id/draft", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const ticketId = c.req.param("id");
    await assertTicketInScope(c.env.DB, principal, ticketId);

    const res = await c.env.DB.prepare(
      `DELETE FROM ticket_drafts
       WHERE organization_id = ? AND ticket_id = ? AND user_id = ?`,
    )
      .bind(principal.organizationId, ticketId, principal.userId)
      .run();

    return c.json({ ok: true, deleted: getChangedRowCount(res) > 0 }, 200);
  });

  // --- Ticket Read State ---

  routes.post("/tickets/:id/read", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const ticketId = c.req.param("id");
    await assertTicketInScope(c.env.DB, principal, ticketId);

    const nowMs = Date.now();
    await c.env.DB.prepare(
      `INSERT INTO ticket_read_states (organization_id, ticket_id, user_id, last_read_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(ticket_id, user_id) DO UPDATE SET
         last_read_at = excluded.last_read_at
       WHERE ticket_read_states.organization_id = excluded.organization_id`,
    )
      .bind(principal.organizationId, ticketId, principal.userId, nowMs)
      .run();

    return c.json({ ok: true, ticketId, lastReadAt: nowMs }, 200);
  });

  // --- Saved Views ---

  routes.get("/views", async (c) => {
    const principal = requirePrincipal(c);
    const limit = clampPaginationLimit(c.req.query("limit"), 100, 100);
    const res = await c.env.DB.prepare(
      `SELECT id, organization_id, owner_user_id, name, visibility, filters, created_at, updated_at
       FROM saved_views
       WHERE organization_id = ?
         AND (visibility = 'shared' OR owner_user_id = ?)
       ORDER BY created_at DESC, id DESC
       LIMIT ?`,
    )
      .bind(principal.organizationId, principal.userId, limit)
      .all<SavedViewRow>();

    return c.json(
      {
        items: res.results.map((r) => {
          let filters: Record<string, unknown> = {};
          try {
            const parsed: unknown = JSON.parse(r.filters);
            if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
              filters = parsed as Record<string, unknown>;
            }
          } catch {
            filters = {};
          }
          return {
            id: r.id,
            organizationId: r.organization_id,
            ownerUserId: r.owner_user_id,
            name: r.name,
            visibility: r.visibility as SavedViewVisibility,
            filters,
            createdAt: r.created_at,
            updatedAt: r.updated_at,
          };
        }),
      },
      200,
    );
  });

  routes.post("/views", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const body = await parseJson(c, createViewSchema);
    const visibility: SavedViewVisibility = body.visibility ?? "personal";
    if (visibility === "shared" && principal.role === "agent") {
      throw new ForbiddenError("Only admins or owners can create shared views.");
    }

    const id = generateId(ID_PREFIXES.savedView);
    const nowMs = Date.now();
    await c.env.DB.prepare(
      `INSERT INTO saved_views (
         id, organization_id, owner_user_id, name, visibility, filters, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        id,
        principal.organizationId,
        principal.userId,
        body.name,
        visibility,
        JSON.stringify(body.filters),
        nowMs,
        nowMs,
      )
      .run();

    return c.json(
      {
        view: {
          id,
          organizationId: principal.organizationId,
          ownerUserId: principal.userId,
          name: body.name,
          visibility,
          filters: body.filters,
          createdAt: nowMs,
          updatedAt: nowMs,
        },
      },
      201,
    );
  });

  routes.delete("/views/:id", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const viewId = c.req.param("id");
    const existing = await c.env.DB.prepare(
      `SELECT id, owner_user_id, visibility
       FROM saved_views
       WHERE organization_id = ? AND id = ?
       LIMIT 1`,
    )
      .bind(principal.organizationId, viewId)
      .first<{ id: string; owner_user_id: string; visibility: string }>();

    if (!existing) {
      throw new NotFoundError("Saved view not found.");
    }
    const isAdminOrOwner = principal.role === "admin" || principal.role === "owner";
    if (existing.owner_user_id !== principal.userId && !isAdminOrOwner) {
      throw new ForbiddenError("You can only delete your own saved views.");
    }

    const res = await c.env.DB.prepare(
      "DELETE FROM saved_views WHERE organization_id = ? AND id = ?",
    )
      .bind(principal.organizationId, viewId)
      .run();

    if (getChangedRowCount(res) !== 1) {
      throw new NotFoundError("Saved view not found.");
    }

    return c.json({ ok: true, deletedId: viewId }, 200);
  });

  // --- Teams & Team Members ---

  routes.get("/teams", async (c) => {
    const principal = requirePrincipal(c);
    const limit = clampPaginationLimit(c.req.query("limit"), 100, 100);

    const [teamsRes, membersRes] = await Promise.all([
      c.env.DB.prepare(
        `SELECT id, organization_id, name, created_at, updated_at
         FROM teams
         WHERE organization_id = ?
         ORDER BY lower(name) ASC, id ASC
         LIMIT ?`,
      )
        .bind(principal.organizationId, limit)
        .all<TeamRow>(),
      c.env.DB.prepare(
        `SELECT tm.team_id, tm.user_id, u.name AS user_name, u.email AS user_email, tm.created_at
         FROM team_members tm
         INNER JOIN users u ON u.id = tm.user_id
         WHERE tm.organization_id = ?
         ORDER BY tm.created_at ASC
         LIMIT 500`,
      )
        .bind(principal.organizationId)
        .all<TeamMemberRow>(),
    ]);

    const membersByTeam = new Map<
      string,
      Array<{
        readonly userId: string;
        readonly name: string;
        readonly email: string;
        readonly createdAt: number;
      }>
    >();
    for (const m of membersRes.results) {
      const list = membersByTeam.get(m.team_id) ?? [];
      list.push({
        userId: m.user_id,
        name: m.user_name,
        email: m.user_email,
        createdAt: m.created_at,
      });
      membersByTeam.set(m.team_id, list);
    }

    return c.json(
      {
        items: teamsRes.results.map((t) => ({
          id: t.id,
          organizationId: t.organization_id,
          name: t.name,
          members: membersByTeam.get(t.id) ?? [],
          createdAt: t.created_at,
          updatedAt: t.updated_at,
        })),
      },
      200,
    );
  });

  routes.post("/teams", requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const body = await parseJson(c, createTeamSchema);
    const id = generateId(ID_PREFIXES.team);
    const nowMs = Date.now();

    try {
      await c.env.DB.prepare(
        `INSERT INTO teams (id, organization_id, name, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
        .bind(id, principal.organizationId, body.name, nowMs, nowMs)
        .run();
    } catch (err: unknown) {
      if (isUniqueConstraintError(err)) {
        throw new ConflictError(
          ERROR_CODES.CONFLICT,
          `Team "${body.name}" already exists in this organization.`,
        );
      }
      throw err;
    }

    return c.json(
      {
        team: {
          id,
          organizationId: principal.organizationId,
          name: body.name,
          members: [],
          createdAt: nowMs,
          updatedAt: nowMs,
        },
      },
      201,
    );
  });

  routes.patch("/teams/:id", requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const body = await parseJson(c, updateTeamSchema);
    const teamId = c.req.param("id");
    const nowMs = Date.now();

    try {
      const res = await c.env.DB.prepare(
        `UPDATE teams
         SET name = ?, updated_at = ?
         WHERE organization_id = ? AND id = ?`,
      )
        .bind(body.name, nowMs, principal.organizationId, teamId)
        .run();
      assertSingleRowChanged(res, () => new NotFoundError("Team not found."));
    } catch (err: unknown) {
      if (isUniqueConstraintError(err)) {
        throw new ConflictError(
          ERROR_CODES.CONFLICT,
          `Team "${body.name}" already exists in this organization.`,
        );
      }
      throw err;
    }

    const updated = await c.env.DB.prepare(
      `SELECT id, organization_id, name, created_at, updated_at
       FROM teams
       WHERE organization_id = ? AND id = ?
       LIMIT 1`,
    )
      .bind(principal.organizationId, teamId)
      .first<TeamRow>();

    if (!updated) {
      throw new NotFoundError("Team not found.");
    }

    return c.json(
      {
        team: {
          id: updated.id,
          organizationId: updated.organization_id,
          name: updated.name,
          createdAt: updated.created_at,
          updatedAt: updated.updated_at,
        },
      },
      200,
    );
  });

  routes.delete("/teams/:id", requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const teamId = c.req.param("id");
    const res = await c.env.DB.prepare("DELETE FROM teams WHERE organization_id = ? AND id = ?")
      .bind(principal.organizationId, teamId)
      .run();

    if (getChangedRowCount(res) !== 1) {
      throw new NotFoundError("Team not found.");
    }

    return c.json({ ok: true, deletedId: teamId }, 200);
  });

  routes.post("/teams/:id/members", requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const teamId = c.req.param("id");
    const body = await parseJson(c, addTeamMemberSchema);

    const [teamRow, memberRow] = await Promise.all([
      c.env.DB.prepare("SELECT id FROM teams WHERE organization_id = ? AND id = ? LIMIT 1")
        .bind(principal.organizationId, teamId)
        .first<{ id: string }>(),
      c.env.DB.prepare(
        `SELECT m.user_id
         FROM organization_memberships m
         INNER JOIN users u ON u.id = m.user_id
         WHERE m.organization_id = ?
           AND m.user_id = ?
           AND m.disabled_at IS NULL
           AND u.disabled_at IS NULL
         LIMIT 1`,
      )
        .bind(principal.organizationId, body.userId)
        .first<{ user_id: string }>(),
    ]);

    if (!teamRow) {
      throw new NotFoundError("Team not found.");
    }
    if (!memberRow) {
      throw new ValidationError("User is not an active member of this organization.");
    }

    const nowMs = Date.now();
    await c.env.DB.prepare(
      `INSERT INTO team_members (organization_id, team_id, user_id, created_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(team_id, user_id) DO NOTHING`,
    )
      .bind(principal.organizationId, teamId, body.userId, nowMs)
      .run();

    return c.json({ ok: true, teamId, userId: body.userId }, 201);
  });

  routes.delete("/teams/:id/members/:userId", requireRole("admin"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const teamId = c.req.param("id");
    const userId = c.req.param("userId");

    const res = await c.env.DB.prepare(
      `DELETE FROM team_members
       WHERE organization_id = ? AND team_id = ? AND user_id = ?`,
    )
      .bind(principal.organizationId, teamId, userId)
      .run();

    if (getChangedRowCount(res) !== 1) {
      throw new NotFoundError("Team member not found.");
    }

    return c.json({ ok: true, teamId, userId }, 200);
  });

  return routes;
}
