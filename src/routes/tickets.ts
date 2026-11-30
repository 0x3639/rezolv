// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context, type MiddlewareHandler } from "hono";
import * as z from "zod";
import { checkNativeRateLimit, requirePrincipal, requireScope, type AppEnv } from "../middleware";
import {
  addTicketMessage,
  addTicketTag,
  bulkUpdateTickets,
  createTicket,
  getTicketCounts,
  getTicketDetail,
  listTickets,
  MAX_BULK_TICKET_IDS,
  removeTicketTag,
  snoozeTicket,
  TICKET_QUEUES,
  updateTicket,
  wakeTicket,
  type TicketQueue,
} from "../repos";
import { ValidationError } from "../shared/errors";
import {
  BODY_FORMATS,
  MESSAGE_AUTHOR_TYPES,
  MESSAGE_KINDS,
  TICKET_PRIORITIES,
  TICKET_STATUSES,
  type TicketPriority,
  type TicketStatus,
} from "../shared/types";

const ticketQueueSchema = z.enum(TICKET_QUEUES);
const ticketStatusSchema = z.enum(TICKET_STATUSES);
const ticketPrioritySchema = z.enum(TICKET_PRIORITIES);
const messageKindSchema = z.enum(MESSAGE_KINDS);
const bodyFormatSchema = z.enum(BODY_FORMATS);
const authorTypeSchema = z.enum(MESSAGE_AUTHOR_TYPES);

const createTicketSchema = z
  .object({
    customerId: z.string().trim().min(1).max(128).optional(),
    customerEmail: z.string().trim().email().max(320).optional(),
    customerName: z.string().trim().min(1).max(200).optional(),
    inboxId: z.string().trim().min(1).max(128).nullable().optional(),
    subject: z.string().trim().min(1).max(500),
    body: z.string().max(500_000).optional(),
    bodyText: z.string().max(500_000).optional(),
    bodyHtml: z.string().max(500_000).nullable().optional(),
    bodyFormat: bodyFormatSchema.optional(),
    kind: messageKindSchema.optional(),
    authorType: authorTypeSchema.optional(),
    status: ticketStatusSchema.optional(),
    priority: ticketPrioritySchema.optional(),
    assignedUserId: z.string().trim().min(1).max(128).nullable().optional(),
    assignedTeamId: z.string().trim().min(1).max(128).nullable().optional(),
    tagIds: z.array(z.string().trim().min(1).max(128)).max(20).optional(),
    sendEmail: z.boolean().optional(),
  })
  .strict();

const updateTicketSchema = z
  .object({
    subject: z.string().trim().min(1).max(500).optional(),
    status: ticketStatusSchema.optional(),
    priority: ticketPrioritySchema.optional(),
    inboxId: z.string().trim().min(1).max(128).nullable().optional(),
    assignedUserId: z.string().trim().min(1).max(128).nullable().optional(),
    assignedTeamId: z.string().trim().min(1).max(128).nullable().optional(),
    version: z.number().int().min(1).optional(),
  })
  .strict();

const bulkUpdateTicketsSchema = z
  .object({
    ticketIds: z.array(z.string().trim().min(1).max(128)).min(1).max(MAX_BULK_TICKET_IDS),
    status: ticketStatusSchema.optional(),
    priority: ticketPrioritySchema.optional(),
    assignedUserId: z.string().trim().min(1).max(128).nullable().optional(),
    assignedTeamId: z.string().trim().min(1).max(128).nullable().optional(),
    addTagId: z.string().trim().min(1).max(128).optional(),
    removeTagId: z.string().trim().min(1).max(128).optional(),
    versions: z.record(z.string(), z.number().int().min(1)).optional(),
  })
  .strict();

const snoozeTicketSchema = z
  .object({
    until: z.number().int().positive(),
    reason: z.string().max(500).nullable().optional(),
    version: z.number().int().min(1).optional(),
  })
  .strict();

const wakeTicketBodySchema = z
  .object({
    version: z.number().int().min(1).optional(),
  })
  .strict();

const addMessageSchema = z
  .object({
    body: z.string().max(500_000).optional(),
    bodyText: z.string().max(500_000).optional(),
    bodyHtml: z.string().max(500_000).nullable().optional(),
    bodyFormat: bodyFormatSchema.optional(),
    kind: messageKindSchema.optional(),
    clientMessageId: z.string().trim().min(8).max(100).nullable().optional(),
    attachmentIds: z.array(z.string().trim().min(1).max(128)).max(20).optional(),
    status: ticketStatusSchema.optional(),
    sendEmail: z.boolean().optional(),
    version: z.number().int().min(1).optional(),
  })
  .strict();

const addTagSchema = z
  .object({
    tagId: z.string().trim().min(1).max(128).optional(),
    name: z.string().trim().min(1).max(64).optional(),
    color: z
      .string()
      .regex(/^#[0-9a-fA-F]{6}$/)
      .optional(),
  })
  .strict();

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
 * Mountable ticket management sub-app supporting both `/api/tickets` (`requireSessionAuth`)
 * and `/api/v1/tickets` (`requireDualAuth`) with canonical `/bulk` path (M8).
 */
export function createTicketsRoutes(authGuard: MiddlewareHandler<AppEnv>): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", authGuard);

  routes.get("/", requireScope("tickets:read"), async (c) => {
    const principal = requirePrincipal(c);
    const rawQueue = c.req.query("queue");
    const rawStatus = c.req.query("status");
    const rawPriority = c.req.query("priority");

    let queue: TicketQueue | undefined;
    if (rawQueue !== undefined && rawQueue.length > 0) {
      queue = ticketQueueSchema.parse(rawQueue);
    }
    let status: TicketStatus | undefined;
    if (rawStatus !== undefined && rawStatus.length > 0) {
      status = ticketStatusSchema.parse(rawStatus);
    }
    let priority: TicketPriority | undefined;
    if (rawPriority !== undefined && rawPriority.length > 0) {
      priority = ticketPrioritySchema.parse(rawPriority);
    }

    const result = await listTickets(c.env.DB, c.get("keyring"), principal, {
      queue,
      status,
      priority,
      inboxId: c.req.query("inboxId"),
      assignedUserId: c.req.query("assignedUserId"),
      assignedTeamId: c.req.query("assignedTeamId"),
      customerId: c.req.query("customerId"),
      tagId: c.req.query("tagId"),
      limit: c.req.query("limit"),
      cursor: c.req.query("cursor"),
    });
    return c.json(result, 200);
  });

  // Static routes MUST be registered before `/:id`!
  routes.get("/counts", requireScope("tickets:read"), async (c) => {
    const principal = requirePrincipal(c);
    const counts = await getTicketCounts(c.env.DB, principal);
    return c.json({ counts }, 200);
  });

  routes.post("/bulk", requireScope("tickets:write"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const body = await parseJson(c, bulkUpdateTicketsSchema);
    const result = await bulkUpdateTickets(c.env.DB, c.get("keyring"), c.env, principal, body, {
      selfHosts: c.get("selfHosts"),
      waitUntil: c.get("waitUntil"),
      session: c.get("session"),
      requestId: c.get("requestId"),
    });
    return c.json(result, 200);
  });

  routes.post("/", requireScope("tickets:write"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const body = await parseJson(c, createTicketSchema);
    const result = await createTicket(c.env.DB, c.get("keyring"), c.env, principal, body, {
      selfHosts: c.get("selfHosts"),
      waitUntil: c.get("waitUntil"),
      session: c.get("session"),
      requestId: c.get("requestId"),
    });
    return c.json(result, 201);
  });

  routes.get("/:id", requireScope("tickets:read"), async (c) => {
    const principal = requirePrincipal(c);
    const detail = await getTicketDetail(c.env.DB, c.get("keyring"), principal, c.req.param("id"));
    return c.json(detail, 200);
  });

  routes.patch("/:id", requireScope("tickets:write"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const body = await parseJson(c, updateTicketSchema);
    const ticket = await updateTicket(
      c.env.DB,
      c.get("keyring"),
      c.env,
      principal,
      c.req.param("id"),
      body,
      {
        selfHosts: c.get("selfHosts"),
        waitUntil: c.get("waitUntil"),
        session: c.get("session"),
        requestId: c.get("requestId"),
      },
    );
    return c.json({ ticket }, 200);
  });

  routes.post("/:id/snooze", requireScope("tickets:write"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const body = await parseJson(c, snoozeTicketSchema);
    const ticket = await snoozeTicket(
      c.env.DB,
      c.get("keyring"),
      principal,
      c.req.param("id"),
      body,
      {
        selfHosts: c.get("selfHosts"),
        waitUntil: c.get("waitUntil"),
        session: c.get("session"),
        requestId: c.get("requestId"),
      },
    );
    return c.json({ ticket }, 200);
  });

  routes.delete("/:id/snooze", requireScope("tickets:write"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );

    let version: number | undefined;
    const rawVersionQuery = c.req.query("version");
    if (rawVersionQuery !== undefined && rawVersionQuery.length > 0) {
      const parsed = Number(rawVersionQuery);
      if (!Number.isInteger(parsed) || parsed < 1) {
        throw new ValidationError("version query parameter must be a positive integer.");
      }
      version = parsed;
    } else {
      const contentLength = c.req.header("content-length");
      if (contentLength && Number(contentLength) > 0) {
        const parsedBody = await parseJson(c, wakeTicketBodySchema);
        version = parsedBody.version;
      }
    }

    const result = await wakeTicket(
      c.env.DB,
      c.get("keyring"),
      principal,
      c.req.param("id"),
      { version },
      {
        selfHosts: c.get("selfHosts"),
        waitUntil: c.get("waitUntil"),
        session: c.get("session"),
        requestId: c.get("requestId"),
      },
    );
    return c.json(result, 200);
  });

  routes.post("/:id/messages", requireScope("tickets:write"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const body = await parseJson(c, addMessageSchema);
    const result = await addTicketMessage(
      c.env.DB,
      c.get("keyring"),
      c.env,
      principal,
      c.req.param("id"),
      body,
      {
        selfHosts: c.get("selfHosts"),
        waitUntil: c.get("waitUntil"),
        session: c.get("session"),
        requestId: c.get("requestId"),
      },
    );
    return c.json(result, result.duplicate ? 200 : 201);
  });

  routes.post("/:id/tags", requireScope("tickets:write"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const body = await parseJson(c, addTagSchema);
    const ticketId = c.req.param("id");
    const tag = await addTicketTag(c.env.DB, c.get("keyring"), c.env, principal, ticketId, body, {
      selfHosts: c.get("selfHosts"),
      waitUntil: c.get("waitUntil"),
      session: c.get("session"),
      requestId: c.get("requestId"),
    });
    return c.json({ ticketId, tag }, 200);
  });

  routes.delete("/:id/tags/:tagId", requireScope("tickets:write"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const result = await removeTicketTag(
      c.env.DB,
      c.get("keyring"),
      c.env,
      principal,
      c.req.param("id"),
      c.req.param("tagId"),
      {
        selfHosts: c.get("selfHosts"),
        waitUntil: c.get("waitUntil"),
        session: c.get("session"),
        requestId: c.get("requestId"),
      },
    );
    return c.json({ ok: true, ...result }, 200);
  });

  return routes;
}
