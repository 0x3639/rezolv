// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context, type MiddlewareHandler } from "hono";
import * as z from "zod";
import { requirePrincipal, requireScope, type AppEnv } from "../middleware";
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
  type TicketMutationContext,
} from "../repos";
import { ValidationError } from "../shared/errors";
import {
  BODY_FORMATS,
  MESSAGE_AUTHOR_TYPES,
  MESSAGE_KINDS,
  TICKET_PRIORITIES,
  TICKET_STATUSES,
} from "../shared/types";
import { parseJson, writeLimit } from "./helpers";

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

/** Optional enum query parameter; an empty value means "not set". */
function parseEnumQuery<T extends string>(
  c: Context<AppEnv>,
  name: string,
  schema: z.ZodType<T>,
): T | undefined {
  return schema.optional().parse(c.req.query(name) || undefined);
}

function mutationContext(c: Context<AppEnv>): TicketMutationContext {
  return {
    selfHosts: c.get("selfHosts"),
    waitUntil: c.get("waitUntil"),
    env: c.env,
    session: c.get("session"),
    requestId: c.get("requestId"),
  };
}

/** Version a wake request pins, from `?version=` or an optional JSON body. */
async function parseWakeVersion(c: Context<AppEnv>): Promise<number | undefined> {
  const rawVersion = c.req.query("version");
  if (rawVersion) {
    const version = Number(rawVersion);
    if (!Number.isInteger(version) || version < 1) {
      throw new ValidationError("version query parameter must be a positive integer.");
    }
    return version;
  }
  const hasBody = Number(c.req.header("content-length") ?? 0) > 0;
  return hasBody ? (await parseJson(c, wakeTicketBodySchema)).version : undefined;
}

/**
 * Mountable ticket management sub-app supporting both `/api/tickets` (`requireSessionAuth`)
 * and `/api/v1/tickets` (`requireDualAuth`) with canonical `/bulk` path (M8).
 */
export function createTicketsRoutes(authGuard: MiddlewareHandler<AppEnv>): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();
  const canRead = requireScope("tickets:read");
  const canWrite = requireScope("tickets:write");
  const limited = writeLimit();

  routes.use("*", authGuard);

  routes.get("/", canRead, async (c) => {
    const result = await listTickets(c.env.DB, c.get("keyring"), requirePrincipal(c), {
      queue: parseEnumQuery(c, "queue", ticketQueueSchema),
      status: parseEnumQuery(c, "status", ticketStatusSchema),
      priority: parseEnumQuery(c, "priority", ticketPrioritySchema),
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
  routes.get("/counts", canRead, async (c) => {
    return c.json({ counts: await getTicketCounts(c.env.DB, requirePrincipal(c)) }, 200);
  });

  routes.post("/bulk", canWrite, limited, async (c) => {
    const result = await bulkUpdateTickets(
      c.env.DB,
      c.get("keyring"),
      c.env,
      requirePrincipal(c),
      await parseJson(c, bulkUpdateTicketsSchema),
      mutationContext(c),
    );
    return c.json(result, 200);
  });

  routes.post("/", canWrite, limited, async (c) => {
    const result = await createTicket(
      c.env.DB,
      c.get("keyring"),
      c.env,
      requirePrincipal(c),
      await parseJson(c, createTicketSchema),
      mutationContext(c),
    );
    return c.json(result, 201);
  });

  routes.get("/:id", canRead, async (c) => {
    const detail = await getTicketDetail(
      c.env.DB,
      c.get("keyring"),
      requirePrincipal(c),
      c.req.param("id"),
      { before: c.req.query("before") },
    );
    return c.json(detail, 200);
  });

  routes.patch("/:id", canWrite, limited, async (c) => {
    const ticket = await updateTicket(
      c.env.DB,
      c.get("keyring"),
      c.env,
      requirePrincipal(c),
      c.req.param("id"),
      await parseJson(c, updateTicketSchema),
      mutationContext(c),
    );
    return c.json({ ticket }, 200);
  });

  routes.post("/:id/snooze", canWrite, limited, async (c) => {
    const ticket = await snoozeTicket(
      c.env.DB,
      c.get("keyring"),
      requirePrincipal(c),
      c.req.param("id"),
      await parseJson(c, snoozeTicketSchema),
      mutationContext(c),
    );
    return c.json({ ticket }, 200);
  });

  routes.delete("/:id/snooze", canWrite, limited, async (c) => {
    const result = await wakeTicket(
      c.env.DB,
      c.get("keyring"),
      requirePrincipal(c),
      c.req.param("id"),
      { version: await parseWakeVersion(c) },
      mutationContext(c),
    );
    return c.json(result, 200);
  });

  routes.post("/:id/messages", canWrite, limited, async (c) => {
    const result = await addTicketMessage(
      c.env.DB,
      c.get("keyring"),
      c.env,
      requirePrincipal(c),
      c.req.param("id"),
      await parseJson(c, addMessageSchema),
      mutationContext(c),
    );
    return c.json(result, result.duplicate ? 200 : 201);
  });

  routes.post("/:id/tags", canWrite, limited, async (c) => {
    const ticketId = c.req.param("id");
    const tag = await addTicketTag(
      c.env.DB,
      c.get("keyring"),
      c.env,
      requirePrincipal(c),
      ticketId,
      await parseJson(c, addTagSchema),
      mutationContext(c),
    );
    return c.json({ ticketId, tag }, 200);
  });

  routes.delete("/:id/tags/:tagId", canWrite, limited, async (c) => {
    const result = await removeTicketTag(
      c.env.DB,
      c.get("keyring"),
      c.env,
      requirePrincipal(c),
      c.req.param("id"),
      c.req.param("tagId"),
      mutationContext(c),
    );
    return c.json({ ok: true, ...result }, 200);
  });

  return routes;
}
