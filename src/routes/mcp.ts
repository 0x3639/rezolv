// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context } from "hono";
import * as z from "zod";
import { decryptField, decryptNullableField, utf8Decode, type Keyring } from "../crypto";
import type { Env } from "../env";
import { requireMcpAuth, requirePrincipal, type AppEnv } from "../middleware";
import {
  buildTicketInboxClause,
  escapeSqlLike,
  findCustomerByEmailBlindIndex,
  getTicketCounts,
  getTicketsByIds,
  isCustomerVisibleToPrincipal,
  listCustomerTickets,
  readBodyWithByteLimit,
  searchTicketIds,
} from "../repos";
import { sanitizeLogPayload } from "../security";
import { NotFoundError, PayloadTooLargeError } from "../shared/errors";
import { TICKET_STATUSES, type Principal } from "../shared/types";

export const MCP_PROTOCOL_VERSION = "2025-03-26";
export const MCP_SERVER_NAME = "rezolv-mcp";
export const MCP_SERVER_VERSION = "1.0.0";
export const MAX_MCP_BATCH_SIZE = 20;
export const MAX_MCP_BODY_BYTES = 256 * 1024; // 256 KiB
export const MAX_MCP_MESSAGES_PER_TICKET = 30;
export const MAX_MCP_BODY_CHARS = 4_000;
export const UNTRUSTED_CONTENT_TRUST_TAG = "untrusted_customer_content" as const;

const JSONRPC_PARSE_ERROR = -32700;
const JSONRPC_INVALID_REQUEST = -32600;
const JSONRPC_METHOD_NOT_FOUND = -32601;
const JSONRPC_INVALID_PARAMS = -32602;
const JSONRPC_INTERNAL_ERROR = -32603;

type JsonRpcId = string | number | null;

interface JsonRpcSuccess {
  readonly jsonrpc: "2.0";
  readonly id: JsonRpcId;
  readonly result: unknown;
}

interface JsonRpcFailure {
  readonly jsonrpc: "2.0";
  readonly id: JsonRpcId;
  readonly error: {
    readonly code: number;
    readonly message: string;
    readonly data?: unknown;
  };
}

type JsonRpcResponse = JsonRpcSuccess | JsonRpcFailure;

export const MCP_V1_TOOLS = [
  {
    name: "search_tickets",
    description:
      "Search tickets within the authorized workspace and inbox scope honoring SEARCH_ENCRYPTION_MODE.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", minLength: 1, maxLength: 500 },
        status: { type: "string", enum: [...TICKET_STATUSES] },
        limit: { type: "integer", minimum: 1, maximum: 50 },
      },
      required: ["query"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
  {
    name: "get_ticket",
    description:
      "Retrieve a single ticket and its external customer-visible messages (internal notes are never returned).",
    inputSchema: {
      type: "object",
      properties: {
        ticketId: { type: "string", minLength: 1, maxLength: 128 },
        number: { type: "integer", minimum: 1 },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
  {
    name: "list_queues",
    description: "Return exact ticket counts across all 11 support queues within scope.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
  {
    name: "get_customer",
    description:
      "Retrieve a customer profile by customerId or email (via blind index) within inbox scope; private team notes are omitted.",
    inputSchema: {
      type: "object",
      properties: {
        customerId: { type: "string", minLength: 1, maxLength: 128 },
        email: { type: "string", format: "email", maxLength: 320 },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
  {
    name: "search_knowledge_base",
    description: "Search published Knowledge Base articles (draft articles are never returned).",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", minLength: 1, maxLength: 500 },
        limit: { type: "integer", minimum: 1, maximum: 50 },
      },
      required: ["query"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
  },
] as const;

const searchTicketsArgsSchema = z
  .object({
    query: z.string().trim().min(1).max(500),
    status: z.enum(TICKET_STATUSES).optional(),
    limit: z.number().int().min(1).max(50).optional(),
  })
  .strict();

const getTicketArgsSchema = z
  .object({
    ticketId: z.string().trim().min(1).max(128).optional(),
    number: z.number().int().positive().optional(),
  })
  .strict()
  .refine((v) => v.ticketId !== undefined || v.number !== undefined, {
    message: "Provide either ticketId or number.",
  });

const listQueuesArgsSchema = z.object({}).strict();

const getCustomerArgsSchema = z
  .object({
    customerId: z.string().trim().min(1).max(128).optional(),
    email: z.string().trim().email().max(320).optional(),
  })
  .strict()
  .refine((v) => v.customerId !== undefined || v.email !== undefined, {
    message: "Provide either customerId or email.",
  });

const searchKbArgsSchema = z
  .object({
    query: z.string().trim().min(1).max(500),
    limit: z.number().int().min(1).max(50).optional(),
  })
  .strict();

const toolCallParamsSchema = z
  .object({
    name: z.string().trim().min(1).max(64),
    arguments: z.record(z.string(), z.unknown()).optional(),
  })
  .strict();

function makeError(id: JsonRpcId, code: number, message: string, data?: unknown): JsonRpcFailure {
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code,
      message,
      ...(data !== undefined ? { data } : {}),
    },
  };
}

function makeToolResult(payload: Record<string, unknown>, isError = false) {
  return {
    content: [
      {
        type: "text",
        text: JSON.stringify(payload),
      },
    ],
    structuredContent: payload,
    ...(isError ? { isError: true } : {}),
  };
}

function truncateText(text: string, maxChars: number): string {
  return text.length > maxChars ? `${text.slice(0, maxChars)}…` : text;
}

async function runSearchTicketsTool(
  d1: D1Database,
  keyring: Keyring,
  env: Env,
  principal: Principal,
  rawArgs: Record<string, unknown>,
) {
  const args = searchTicketsArgsSchema.parse(rawArgs);
  const limit = args.limit ?? 20;

  const { mode, ticketIds } = await searchTicketIds(
    d1,
    keyring,
    env,
    principal.organizationId,
    args.query,
    limit,
    principal.inboxes,
  );
  const hydrated = await getTicketsByIds(d1, keyring, principal, ticketIds);
  const filtered = args.status ? hydrated.filter((t) => t.status === args.status) : hydrated;

  return makeToolResult({
    _trust: UNTRUSTED_CONTENT_TRUST_TAG,
    mode,
    count: filtered.length,
    tickets: filtered.map((t) => ({
      id: t.id,
      number: t.number,
      subject: truncateText(t.subject, 500),
      status: t.status,
      priority: t.priority,
      inboxId: t.inboxId,
      customerId: t.customerId,
      assignedUserId: t.assignedUserId,
      lastMessagePreview: t.lastMessagePreview ? truncateText(t.lastMessagePreview, 300) : null,
      slaState: t.slaState,
      createdAt: t.createdAt,
      updatedAt: t.updatedAt,
    })),
  });
}

async function runGetTicketTool(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  rawArgs: Record<string, unknown>,
) {
  const args = getTicketArgsSchema.parse(rawArgs);
  const orgId = principal.organizationId;
  const inboxClause = buildTicketInboxClause(principal, "t");

  const lookupCond = args.ticketId !== undefined ? "t.id = ?" : "t.number = ?";
  const lookupParam: string | number = args.ticketId !== undefined ? args.ticketId : args.number!;

  const ticketRow = await d1
    .prepare(
      `SELECT t.id, t.number, t.customer_id, t.inbox_id, t.subject, t.status, t.priority,
              t.assigned_user_id, t.assigned_team_id, t.last_message_preview, t.sla_state,
              t.created_at, t.updated_at, t.resolved_at, t.closed_at
       FROM tickets t
       WHERE t.organization_id = ?
         AND ${lookupCond}
         AND ${inboxClause.sql}
       LIMIT 1`,
    )
    .bind(orgId, lookupParam, ...inboxClause.params)
    .first<{
      id: string;
      number: number;
      customer_id: string;
      inbox_id: string | null;
      subject: string;
      status: string;
      priority: string;
      assigned_user_id: string | null;
      assigned_team_id: string | null;
      last_message_preview: string | null;
      sla_state: string;
      created_at: number;
      updated_at: number;
      resolved_at: number | null;
      closed_at: number | null;
    }>();

  if (!ticketRow) {
    throw new NotFoundError("Ticket not found.");
  }

  // Strictly fetch external messages ONLY (`AND kind = 'message'`) — zero `internal_note` access!
  const [custRow, msgsRes, tagsRes, attRes] = await Promise.all([
    d1
      .prepare(
        `SELECT id, name, email, company
         FROM customers
         WHERE organization_id = ? AND id = ?
         LIMIT 1`,
      )
      .bind(orgId, ticketRow.customer_id)
      .first<{ id: string; name: string; email: string; company: string | null }>(),
    d1
      .prepare(
        `SELECT id, author_type, kind, body_format, body_text, delivery_status, created_at
         FROM messages
         WHERE organization_id = ?
           AND ticket_id = ?
           AND kind = 'message'
         ORDER BY created_at ASC, id ASC
         LIMIT ?`,
      )
      .bind(orgId, ticketRow.id, MAX_MCP_MESSAGES_PER_TICKET)
      .all<{
        id: string;
        author_type: string;
        kind: string;
        body_format: string;
        body_text: string;
        delivery_status: string;
        created_at: number;
      }>(),
    d1
      .prepare(
        `SELECT t.id, t.name
         FROM ticket_tags tt
         INNER JOIN tags t ON t.id = tt.tag_id
         WHERE tt.organization_id = ? AND tt.ticket_id = ?
         ORDER BY t.name ASC
         LIMIT 50`,
      )
      .bind(orgId, ticketRow.id)
      .all<{ id: string; name: string }>(),
    d1
      .prepare(
        `SELECT a.id, a.message_id, a.filename, a.content_type, a.size, a.created_at
         FROM attachments a
         INNER JOIN messages m
           ON m.id = a.message_id
          AND m.organization_id = a.organization_id
         WHERE a.organization_id = ?
           AND a.ticket_id = ?
           AND a.message_id IS NOT NULL
           AND m.kind = 'message'
         ORDER BY a.created_at ASC, a.id ASC
         LIMIT 50`,
      )
      .bind(orgId, ticketRow.id)
      .all<{
        id: string;
        message_id: string | null;
        filename: string;
        content_type: string;
        size: number;
        created_at: number;
      }>(),
  ]);

  const [subject, lastMessagePreview, customer, messages] = await Promise.all([
    decryptField(
      keyring,
      { organizationId: orgId, tableName: "tickets", rowId: ticketRow.id, columnName: "subject" },
      ticketRow.subject,
    ),
    decryptNullableField(
      keyring,
      {
        organizationId: orgId,
        tableName: "tickets",
        rowId: ticketRow.id,
        columnName: "last_message_preview",
      },
      ticketRow.last_message_preview,
    ),
    custRow
      ? Promise.all([
          decryptField(
            keyring,
            {
              organizationId: orgId,
              tableName: "customers",
              rowId: custRow.id,
              columnName: "name",
            },
            custRow.name,
          ),
          decryptField(
            keyring,
            {
              organizationId: orgId,
              tableName: "customers",
              rowId: custRow.id,
              columnName: "email",
            },
            custRow.email,
          ),
        ]).then(([name, email]) => ({
          id: custRow.id,
          name,
          email,
          company: custRow.company,
        }))
      : Promise.resolve(null),
    Promise.all(
      msgsRes.results.map(async (m) => ({
        id: m.id,
        authorType: m.author_type,
        kind: m.kind,
        bodyFormat: m.body_format,
        bodyText: truncateText(
          await decryptField(
            keyring,
            { organizationId: orgId, tableName: "messages", rowId: m.id, columnName: "body_text" },
            m.body_text,
          ),
          MAX_MCP_BODY_CHARS,
        ),
        deliveryStatus: m.delivery_status,
        createdAt: m.created_at,
      })),
    ),
  ]);

  return makeToolResult({
    _trust: UNTRUSTED_CONTENT_TRUST_TAG,
    ticket: {
      id: ticketRow.id,
      number: ticketRow.number,
      subject: truncateText(subject, 500),
      status: ticketRow.status,
      priority: ticketRow.priority,
      inboxId: ticketRow.inbox_id,
      assignedUserId: ticketRow.assigned_user_id,
      assignedTeamId: ticketRow.assigned_team_id,
      lastMessagePreview: lastMessagePreview ? truncateText(lastMessagePreview, 300) : null,
      slaState: ticketRow.sla_state,
      createdAt: ticketRow.created_at,
      updatedAt: ticketRow.updated_at,
      resolvedAt: ticketRow.resolved_at,
      closedAt: ticketRow.closed_at,
    },
    customer,
    messages,
    attachments: attRes.results.map((a) => ({
      id: a.id,
      messageId: a.message_id,
      filename: a.filename,
      contentType: a.content_type,
      size: a.size,
      createdAt: a.created_at,
    })),
    tags: tagsRes.results,
  });
}

async function runListQueuesTool(
  d1: D1Database,
  principal: Principal,
  rawArgs: Record<string, unknown>,
) {
  listQueuesArgsSchema.parse(rawArgs);
  const counts = await getTicketCounts(d1, principal);
  return makeToolResult({
    _trust: UNTRUSTED_CONTENT_TRUST_TAG,
    counts,
  });
}

async function runGetCustomerTool(
  d1: D1Database,
  keyring: Keyring,
  principal: Principal,
  rawArgs: Record<string, unknown>,
) {
  const args = getCustomerArgsSchema.parse(rawArgs);
  const orgId = principal.organizationId;

  let customerId: string;
  let customerData: {
    readonly id: string;
    readonly name: string;
    readonly email: string;
    readonly company: string | null;
    readonly phone: string | null;
    readonly lastContactedAt: number | null;
    readonly createdAt: number;
    readonly updatedAt: number;
  };

  if (args.email !== undefined) {
    const found = await findCustomerByEmailBlindIndex(d1, keyring, orgId, args.email);
    if (!found) {
      throw new NotFoundError("Customer not found.");
    }
    const visible = await isCustomerVisibleToPrincipal(d1, principal, found.id);
    if (!visible) {
      throw new NotFoundError("Customer not found.");
    }
    customerId = found.id;
    customerData = {
      id: found.id,
      name: found.name,
      email: found.email,
      company: found.company,
      phone: found.phone,
      lastContactedAt: found.lastContactedAt,
      createdAt: found.createdAt,
      updatedAt: found.updatedAt,
    };
  } else {
    customerId = args.customerId!;
    const visible = await isCustomerVisibleToPrincipal(d1, principal, customerId);
    if (!visible) {
      throw new NotFoundError("Customer not found.");
    }
    // Intentionally omit `notes` from SELECT — private team notes are NEVER exposed via MCP!
    const row = await d1
      .prepare(
        `SELECT id, name, email, company, phone, last_contacted_at, created_at, updated_at
         FROM customers
         WHERE organization_id = ? AND id = ?
         LIMIT 1`,
      )
      .bind(orgId, customerId)
      .first<{
        id: string;
        name: string;
        email: string;
        company: string | null;
        phone: string | null;
        last_contacted_at: number | null;
        created_at: number;
        updated_at: number;
      }>();

    if (!row) {
      throw new NotFoundError("Customer not found.");
    }

    const [name, email, phone] = await Promise.all([
      decryptField(
        keyring,
        { organizationId: orgId, tableName: "customers", rowId: row.id, columnName: "name" },
        row.name,
      ),
      decryptField(
        keyring,
        { organizationId: orgId, tableName: "customers", rowId: row.id, columnName: "email" },
        row.email,
      ),
      decryptNullableField(
        keyring,
        { organizationId: orgId, tableName: "customers", rowId: row.id, columnName: "phone" },
        row.phone,
      ),
    ]);

    customerData = {
      id: row.id,
      name,
      email,
      company: row.company,
      phone,
      lastContactedAt: row.last_contacted_at,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  const [identRes, tagRes, recentTickets] = await Promise.all([
    d1
      .prepare(
        `SELECT id, kind, address, is_primary
         FROM customer_identities
         WHERE organization_id = ? AND customer_id = ?
         ORDER BY is_primary DESC, created_at ASC
         LIMIT 50`,
      )
      .bind(orgId, customerId)
      .all<{ id: string; kind: string; address: string; is_primary: number }>(),
    d1
      .prepare(
        `SELECT t.id, t.name
         FROM customer_tags ct
         INNER JOIN tags t ON t.id = ct.tag_id
         WHERE ct.organization_id = ? AND ct.customer_id = ?
         ORDER BY t.name ASC
         LIMIT 50`,
      )
      .bind(orgId, customerId)
      .all<{ id: string; name: string }>(),
    listCustomerTickets(d1, keyring, principal, customerId, { limit: 20 }),
  ]);

  const identities = await Promise.all(
    identRes.results.map(async (ident) => ({
      id: ident.id,
      kind: ident.kind,
      address: await decryptField(
        keyring,
        {
          organizationId: orgId,
          tableName: "customer_identities",
          rowId: ident.id,
          columnName: "address",
        },
        ident.address,
      ),
      isPrimary: ident.is_primary === 1,
    })),
  );

  return makeToolResult({
    _trust: UNTRUSTED_CONTENT_TRUST_TAG,
    customer: customerData,
    identities,
    tags: tagRes.results,
    recentTickets: recentTickets.items.map((t) => ({
      id: t.id,
      number: t.number,
      inboxId: t.inboxId,
      subject: truncateText(t.subject, 500),
      status: t.status,
      priority: t.priority,
      createdAt: t.createdAt,
      updatedAt: t.updatedAt,
    })),
  });
}

async function runSearchKnowledgeBaseTool(
  d1: D1Database,
  principal: Principal,
  rawArgs: Record<string, unknown>,
) {
  const args = searchKbArgsSchema.parse(rawArgs);
  const limit = args.limit ?? 10;
  const likePattern = `%${escapeSqlLike(args.query)}%`;

  // Strictly `AND status = 'published'` — draft articles are NEVER returned!
  const res = await d1
    .prepare(
      `SELECT id, title, slug, category, body_format, body, published_at, updated_at
       FROM kb_articles
       WHERE organization_id = ?
         AND status = 'published'
         AND (
           title LIKE ? ESCAPE '\\'
           OR category LIKE ? ESCAPE '\\'
           OR body LIKE ? ESCAPE '\\'
         )
       ORDER BY updated_at DESC, id DESC
       LIMIT ?`,
    )
    .bind(principal.organizationId, likePattern, likePattern, likePattern, limit)
    .all<{
      id: string;
      title: string;
      slug: string;
      category: string;
      body_format: string;
      body: string;
      published_at: number | null;
      updated_at: number;
    }>();

  return makeToolResult({
    _trust: UNTRUSTED_CONTENT_TRUST_TAG,
    count: res.results.length,
    articles: res.results.map((a) => ({
      id: a.id,
      title: a.title,
      slug: a.slug,
      category: a.category,
      bodyFormat: a.body_format,
      body: truncateText(a.body, MAX_MCP_BODY_CHARS),
      publishedAt: a.published_at,
      updatedAt: a.updated_at,
    })),
  });
}

async function dispatchJsonRpcRequest(
  c: Context<AppEnv>,
  rawItem: unknown,
): Promise<JsonRpcResponse | null> {
  if (rawItem === null || typeof rawItem !== "object" || Array.isArray(rawItem)) {
    return makeError(null, JSONRPC_INVALID_REQUEST, "Invalid Request");
  }

  const req = rawItem as Record<string, unknown>;
  const hasId = Object.prototype.hasOwnProperty.call(req, "id");
  const rawId = req.id;

  if (
    hasId &&
    rawId !== null &&
    typeof rawId !== "string" &&
    (typeof rawId !== "number" || !Number.isFinite(rawId))
  ) {
    return makeError(null, JSONRPC_INVALID_REQUEST, "Invalid Request: invalid id type.");
  }
  const id: JsonRpcId = hasId ? (rawId as JsonRpcId) : null;

  if (req.jsonrpc !== "2.0" || typeof req.method !== "string" || req.method.length === 0) {
    return makeError(id, JSONRPC_INVALID_REQUEST, "Invalid Request");
  }

  // Notifications (no `id` property) return no JSON-RPC response object
  if (!hasId) {
    if (req.method === "notifications/initialized" || req.method === "notifications/cancelled") {
      return null;
    }
    return null;
  }

  const principal = requirePrincipal(c);
  const keyring = c.get("keyring");

  switch (req.method) {
    case "initialize":
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: {
            tools: { listChanged: false },
          },
          serverInfo: {
            name: MCP_SERVER_NAME,
            version: MCP_SERVER_VERSION,
          },
        },
      };

    case "ping":
      return {
        jsonrpc: "2.0",
        id,
        result: {},
      };

    case "tools/list":
      return {
        jsonrpc: "2.0",
        id,
        result: {
          tools: MCP_V1_TOOLS,
        },
      };

    case "tools/call": {
      const parsedParams = toolCallParamsSchema.safeParse(req.params);
      if (!parsedParams.success) {
        return makeError(id, JSONRPC_INVALID_PARAMS, "Invalid params", {
          issues: parsedParams.error.issues.map((i) => ({
            path: i.path.join("."),
            message: i.message,
          })),
        });
      }

      const toolName = parsedParams.data.name;
      const toolArgs = parsedParams.data.arguments ?? {};

      try {
        let toolResult: unknown;
        switch (toolName) {
          case "search_tickets":
            toolResult = await runSearchTicketsTool(c.env.DB, keyring, c.env, principal, toolArgs);
            break;
          case "get_ticket":
            toolResult = await runGetTicketTool(c.env.DB, keyring, principal, toolArgs);
            break;
          case "list_queues":
            toolResult = await runListQueuesTool(c.env.DB, principal, toolArgs);
            break;
          case "get_customer":
            toolResult = await runGetCustomerTool(c.env.DB, keyring, principal, toolArgs);
            break;
          case "search_knowledge_base":
            toolResult = await runSearchKnowledgeBaseTool(c.env.DB, principal, toolArgs);
            break;
          default:
            return makeError(id, JSONRPC_INVALID_PARAMS, `Unknown tool: ${toolName}`);
        }
        return {
          jsonrpc: "2.0",
          id,
          result: toolResult,
        };
      } catch (err: unknown) {
        if (err instanceof z.ZodError) {
          return makeError(id, JSONRPC_INVALID_PARAMS, "Invalid tool arguments", {
            issues: err.issues.map((i) => ({
              path: i.path.join("."),
              message: i.message,
            })),
          });
        }
        if (err instanceof NotFoundError) {
          return {
            jsonrpc: "2.0",
            id,
            result: makeToolResult(
              {
                _trust: UNTRUSTED_CONTENT_TRUST_TAG,
                error: "not_found",
                message: err.message,
              },
              true,
            ),
          };
        }
        console.error(
          sanitizeLogPayload({
            event: "mcp_tool_execution_error",
            toolName,
            organizationId: principal.organizationId,
            requestId: c.get("requestId"),
            error: err,
          }),
        );
        return makeError(id, JSONRPC_INTERNAL_ERROR, "Internal tool execution error");
      }
    }

    default:
      return makeError(id, JSONRPC_METHOD_NOT_FOUND, `Method not found: ${req.method}`);
  }
}

/**
 * Mountable Read-Only MCP JSON-RPC 2.0 server (`/api/mcp`).
 * Strictly Bearer API key authenticated (`requireMcpAuth`, carrying `mcp:read`).
 * Supports single and batched JSON-RPC 2.0 requests (max 20), 5 read-only v1.0 tools,
 * `_trust: "untrusted_customer_content"` tagging, `organization_id` + `InboxLattice`
 * enforcement, and zero `internal_note` / `customer.notes` / draft-KB leakage.
 */
export function createMcpRoutes(): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", requireMcpAuth);

  routes.post("/", async (c) => {
    let rawBody: string;
    try {
      const bodyBytes = await readBodyWithByteLimit(c.req.raw.body, MAX_MCP_BODY_BYTES);
      rawBody = utf8Decode(bodyBytes);
    } catch (err: unknown) {
      if (err instanceof PayloadTooLargeError) {
        return c.json(
          makeError(null, JSONRPC_INVALID_REQUEST, "Request payload exceeds 256 KiB limit."),
          413,
        );
      }
      return c.json(makeError(null, JSONRPC_PARSE_ERROR, "Parse error"), 200);
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      return c.json(makeError(null, JSONRPC_PARSE_ERROR, "Parse error"), 200);
    }

    if (Array.isArray(parsed)) {
      if (parsed.length === 0) {
        return c.json(
          makeError(null, JSONRPC_INVALID_REQUEST, "Invalid Request: empty batch."),
          200,
        );
      }
      if (parsed.length > MAX_MCP_BATCH_SIZE) {
        return c.json(
          makeError(
            null,
            JSONRPC_INVALID_REQUEST,
            `Invalid Request: batch size exceeds maximum of ${MAX_MCP_BATCH_SIZE}.`,
          ),
          200,
        );
      }

      const responses: JsonRpcResponse[] = [];
      for (const item of parsed) {
        const res = await dispatchJsonRpcRequest(c, item);
        if (res !== null) {
          responses.push(res);
        }
      }

      if (responses.length === 0) {
        return c.body(null, 204);
      }
      return c.json(responses, 200);
    }

    const singleRes = await dispatchJsonRpcRequest(c, parsed);
    if (singleRes === null) {
      return c.body(null, 204);
    }
    return c.json(singleRes, 200);
  });

  return routes;
}
