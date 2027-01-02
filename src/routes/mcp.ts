// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context } from "hono";
import * as z from "zod";
import { decryptRow, utf8Decode, type Keyring } from "../crypto";
import { camelRow } from "../db/rows";
import type { Env } from "../env";
import { requireMcpAuth, requirePrincipal, type AppEnv } from "../middleware";
import {
  buildCustomerInboxClause,
  buildTicketInboxClause,
  findEmailOwnerCustomerId,
  getTicketCounts,
  getTicketsByIds,
  readBodyWithByteLimit,
  searchTicketIds,
} from "../repos";
import { sanitizeLogPayload } from "../security";
import { textSearchFilter } from "../services/kb";
import { NotFoundError, PayloadTooLargeError } from "../shared/errors";
import { TICKET_STATUSES, type Principal } from "../shared/types";

const MCP_PROTOCOL_VERSION = "2025-03-26";
const MCP_SERVER_INFO = { name: "rezolv-mcp", version: "1.0.0" };
const MAX_MCP_BATCH_SIZE = 20;
const MAX_MCP_BODY_BYTES = 256 * 1024; // 256 KiB
const MAX_MCP_MESSAGES_PER_TICKET = 30;
const MAX_MCP_BODY_CHARS = 4_000;
const UNTRUSTED_CONTENT_TRUST_TAG = "untrusted_customer_content";

const JSONRPC_PARSE_ERROR = -32700;
const JSONRPC_INVALID_REQUEST = -32600;
const JSONRPC_METHOD_NOT_FOUND = -32601;
const JSONRPC_INVALID_PARAMS = -32602;
const JSONRPC_INTERNAL_ERROR = -32603;

type JsonRpcId = string | number | null;

type JsonRpcResponse = {
  readonly jsonrpc: "2.0";
  readonly id: JsonRpcId;
} & (
  | { readonly result: unknown }
  | { readonly error: { readonly code: number; readonly message: string; readonly data?: unknown } }
);

interface ToolContext {
  readonly env: Env;
  readonly keyring: Keyring;
  readonly principal: Principal;
}

type ToolPayload = Record<string, unknown>;

const limitSchema = z.int().min(1).max(50).optional();
const idSchema = z.string().trim().min(1).max(128).optional();
const querySchema = z.string().trim().min(1).max(500);

const toolCallParamsSchema = z
  .object({
    name: z.string().trim().min(1).max(64),
    arguments: z.record(z.string(), z.unknown()).default({}),
    // Reserved by the protocol for request metadata such as `progressToken`.
    _meta: z.record(z.string(), z.unknown()).optional(),
  })
  .strict();

function makeResult(id: JsonRpcId, result: unknown): JsonRpcResponse {
  return { jsonrpc: "2.0", id, result };
}

function makeError(id: JsonRpcId, code: number, message: string, data?: unknown): JsonRpcResponse {
  return { jsonrpc: "2.0", id, error: { code, message, data } };
}

function makeToolResult(fields: ToolPayload, isError?: true) {
  const payload = { _trust: UNTRUSTED_CONTENT_TRUST_TAG, ...fields };
  return {
    content: [{ type: "text", text: JSON.stringify(payload) }],
    structuredContent: payload,
    isError,
  };
}

function issueData(error: z.ZodError) {
  return {
    issues: error.issues.map(({ path, message }) => ({ path: path.join("."), message })),
  };
}

function truncateText(text: string, maxChars: number): string {
  return text.length > maxChars ? `${text.slice(0, maxChars)}…` : text;
}

/** Pairs a tool's published description with its argument schema and implementation. */
function defineTool<Args>(
  name: string,
  description: string,
  schema: z.ZodType<Args>,
  run: (ctx: ToolContext, args: Args) => Promise<ToolPayload>,
) {
  return {
    name,
    describe: () => ({
      name,
      description,
      inputSchema: { ...z.toJSONSchema(schema, { io: "input" }), $schema: undefined },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
    }),
    run: (ctx: ToolContext, rawArgs: unknown) => run(ctx, schema.parse(rawArgs)),
  };
}

const searchTicketsTool = defineTool(
  "search_tickets",
  "Search tickets within the authorized workspace and inbox scope honoring SEARCH_ENCRYPTION_MODE.",
  z
    .object({ query: querySchema, status: z.enum(TICKET_STATUSES).optional(), limit: limitSchema })
    .strict(),
  async ({ env, keyring, principal }, { query, status, limit = 20 }) => {
    const { mode, ticketIds } = await searchTicketIds(
      env.DB,
      keyring,
      env,
      principal.organizationId,
      query,
      { limit, inboxes: principal.inboxes, status, publicOnly: true },
    );
    const [tickets, replied] = await Promise.all([
      getTicketsByIds(env.DB, keyring, principal, ticketIds),
      // Without an external message, the stored preview can only quote an internal note.
      env.DB.prepare(
        `SELECT DISTINCT ticket_id FROM messages
         WHERE organization_id = ?
           AND ticket_id IN (SELECT value FROM json_each(?))
           AND kind = 'message'`,
      )
        .bind(principal.organizationId, JSON.stringify(ticketIds))
        .all<{ ticket_id: string }>(),
    ]);
    const previewable = new Set(replied.results.map((row) => row.ticket_id));

    return {
      mode,
      count: tickets.length,
      tickets: tickets.map((t) => ({
        id: t.id,
        number: t.number,
        subject: truncateText(t.subject, 500),
        status: t.status,
        priority: t.priority,
        inboxId: t.inboxId,
        customerId: t.customerId,
        assignedUserId: t.assignedUserId,
        lastMessagePreview:
          t.lastMessagePreview && previewable.has(t.id)
            ? truncateText(t.lastMessagePreview, 300)
            : null,
        slaState: t.slaState,
        createdAt: t.createdAt,
        updatedAt: t.updatedAt,
      })),
    };
  },
);

interface TicketDetailRow {
  readonly id: string;
  readonly subject: string;
  readonly last_message_preview: string | null;
}

const getTicketTool = defineTool(
  "get_ticket",
  "Retrieve a single ticket and its newest external customer-visible messages, oldest first " +
    "(`truncated` is true when older ones were left out; internal notes are never returned).",
  z
    .object({ ticketId: idSchema, number: z.int().min(1).optional() })
    .strict()
    .refine((v) => v.ticketId !== undefined || v.number !== undefined, {
      message: "Provide either ticketId or number.",
    }),
  async ({ env, keyring, principal }, { ticketId, number }) => {
    const organizationId = principal.organizationId;
    const inboxClause = buildTicketInboxClause(principal, "t");
    const scopedTicket = `FROM tickets t
       WHERE t.organization_id = ?
         AND ${ticketId === undefined ? "t.number" : "t.id"} = ?
         AND ${inboxClause.sql}`;
    const scopeParams = [organizationId, ticketId ?? number!, ...inboxClause.params];
    const detail = (sql: string, ...limit: number[]) =>
      env.DB.prepare(sql).bind(organizationId, ...scopeParams, ...limit);

    // Strictly fetch external messages ONLY (`AND kind = 'message'`) — zero `internal_note` access!
    const results = await env.DB.batch([
      env.DB.prepare(
        `SELECT t.id, t.number, t.subject, t.status, t.priority, t.inbox_id, t.assigned_user_id,
                t.assigned_team_id, t.last_message_preview, t.sla_state, t.created_at,
                t.updated_at, t.resolved_at, t.closed_at
         ${scopedTicket}`,
      ).bind(...scopeParams),
      detail(
        `SELECT id, name, email, company
         FROM customers
         WHERE organization_id = ? AND id = (SELECT t.customer_id ${scopedTicket})`,
      ),
      detail(
        `SELECT id, author_type, kind, body_format, body_text, delivery_status, created_at
         FROM messages
         WHERE organization_id = ?
           AND ticket_id = (SELECT t.id ${scopedTicket})
           AND kind = 'message'
         ORDER BY created_at DESC, id DESC
         LIMIT ?`,
        MAX_MCP_MESSAGES_PER_TICKET + 1,
      ),
      detail(
        `SELECT a.id, a.message_id, a.filename, a.content_type, a.size, a.created_at
         FROM attachments a
         INNER JOIN messages m
           ON m.id = a.message_id
          AND m.organization_id = a.organization_id
         WHERE a.organization_id = ?
           AND a.ticket_id = (SELECT t.id ${scopedTicket})
           AND m.kind = 'message'
         ORDER BY a.created_at DESC, a.id DESC
         LIMIT 50`,
      ),
      detail(
        `SELECT tg.id, tg.name
         FROM ticket_tags tt
         INNER JOIN tags tg ON tg.id = tt.tag_id
         WHERE +tt.organization_id = ? AND tt.ticket_id = (SELECT t.id ${scopedTicket})
         ORDER BY tg.name ASC
         LIMIT 50`,
      ),
    ]);
    const [[ticketRow], [customerRow], messageRows, attachmentRows, tags] = results.map(
      (res) => res.results,
    ) as [
      TicketDetailRow[],
      { id: string; name: string; email: string }[],
      { id: string; body_text: string }[],
      object[],
      object[],
    ];
    if (!ticketRow) {
      throw new NotFoundError("Ticket not found.");
    }

    const ids = { organizationId };
    const [ticket, customer, messages] = await Promise.all([
      decryptRow(keyring, "tickets", ticketRow, ["subject", "last_message_preview"], ids),
      customerRow && decryptRow(keyring, "customers", customerRow, ["name", "email"], ids),
      Promise.all(
        messageRows
          .slice(0, MAX_MCP_MESSAGES_PER_TICKET)
          .reverse()
          .map((row) => decryptRow(keyring, "messages", row, ["body_text"], ids)),
      ),
    ]);

    return {
      ticket: {
        ...camelRow(ticket),
        subject: truncateText(ticket.subject, 500),
        // Without an external message, the stored preview can only quote an internal note.
        lastMessagePreview:
          ticket.last_message_preview && messages.length > 0
            ? truncateText(ticket.last_message_preview, 300)
            : null,
      },
      customer: customer ?? null,
      messages: messages.map((message) => ({
        ...camelRow(message),
        bodyText: truncateText(message.body_text, MAX_MCP_BODY_CHARS),
      })),
      truncated: messageRows.length > MAX_MCP_MESSAGES_PER_TICKET,
      attachments: attachmentRows.reverse().map(camelRow),
      tags,
    };
  },
);

const listQueuesTool = defineTool(
  "list_queues",
  "Return exact ticket counts across all 11 support queues within scope.",
  z.object({}).strict(),
  async ({ env, principal }) => ({ counts: await getTicketCounts(env.DB, principal) }),
);

const getCustomerTool = defineTool(
  "get_customer",
  "Retrieve a customer profile by customerId or email (via blind index) within inbox scope; private team notes are omitted.",
  z
    .object({ customerId: idSchema, email: z.string().trim().email().max(320).optional() })
    .strict()
    .refine((v) => v.customerId !== undefined || v.email !== undefined, {
      message: "Provide either customerId or email.",
    }),
  async ({ env, keyring, principal }, args) => {
    const organizationId = principal.organizationId;
    const customerId =
      args.email === undefined
        ? args.customerId
        : (await findEmailOwnerCustomerId(env.DB, keyring, organizationId, args.email))?.customerId;
    if (customerId === undefined) {
      throw new NotFoundError("Customer not found.");
    }

    const customerScope = buildCustomerInboxClause(principal, "c");
    const ticketScope = buildTicketInboxClause(principal, "t");
    const results = await env.DB.batch([
      // Intentionally omit `notes` from SELECT — private team notes are NEVER exposed via MCP!
      env.DB.prepare(
        `SELECT c.id, c.name, c.email, c.company, c.phone, c.last_contacted_at, c.created_at,
                c.updated_at
         FROM customers c
         WHERE c.organization_id = ? AND c.id = ? AND ${customerScope.sql}`,
      ).bind(organizationId, customerId, ...customerScope.params),
      env.DB.prepare(
        `SELECT id, kind, address, is_primary
         FROM customer_identities
         WHERE organization_id = ? AND customer_id = ?
         ORDER BY is_primary DESC, created_at ASC
         LIMIT 50`,
      ).bind(organizationId, customerId),
      env.DB.prepare(
        `SELECT tg.id, tg.name
         FROM customer_tags ct
         INNER JOIN tags tg ON tg.id = ct.tag_id
         WHERE +ct.organization_id = ? AND ct.customer_id = ?
         ORDER BY tg.name ASC
         LIMIT 50`,
      ).bind(organizationId, customerId),
      env.DB.prepare(
        `SELECT t.id, t.number, t.inbox_id, t.subject, t.status, t.priority, t.created_at,
                t.updated_at
         FROM tickets t
         WHERE t.organization_id = ? AND t.customer_id = ? AND ${ticketScope.sql}
         ORDER BY +t.updated_at DESC, t.id DESC
         LIMIT 20`,
      ).bind(organizationId, customerId, ...ticketScope.params),
    ]);
    const [[customerRow], identityRows, tags, ticketRows] = results.map((res) => res.results) as [
      { id: string; name: string; email: string; phone: string | null }[],
      { id: string; address: string; is_primary: number }[],
      object[],
      { id: string; subject: string }[],
    ];
    // Out of inbox scope looks exactly like missing; the other results are dropped with it.
    if (!customerRow) {
      throw new NotFoundError("Customer not found.");
    }

    const ids = { organizationId };
    const [customer, identities, tickets] = await Promise.all([
      decryptRow(keyring, "customers", customerRow, ["name", "email", "phone"], ids),
      Promise.all(
        identityRows.map((row) =>
          decryptRow(keyring, "customer_identities", row, ["address"], ids),
        ),
      ),
      Promise.all(ticketRows.map((row) => decryptRow(keyring, "tickets", row, ["subject"], ids))),
    ]);

    return {
      customer: camelRow(customer),
      identities: identities.map((row) => ({ ...camelRow(row), isPrimary: row.is_primary === 1 })),
      tags,
      recentTickets: tickets.map((row) => ({
        ...camelRow(row),
        subject: truncateText(row.subject, 500),
      })),
    };
  },
);

const searchKnowledgeBaseTool = defineTool(
  "search_knowledge_base",
  "Search published Knowledge Base articles (draft articles are never returned).",
  z.object({ query: querySchema, limit: limitSchema }).strict(),
  async ({ env, principal }, { query, limit = 10 }) => {
    const filter = textSearchFilter(["title", "category", "body"], query);
    // Strictly `AND status = 'published'` — draft articles are NEVER returned!
    const { results } = await env.DB.prepare(
      `SELECT id, title, slug, category, body_format, body, published_at, updated_at
       FROM kb_articles
       WHERE organization_id = ? AND status = 'published' AND ${filter.sql}
       ORDER BY updated_at DESC, id DESC
       LIMIT ?`,
    )
      .bind(principal.organizationId, ...filter.params, limit)
      .all<{ body: string }>();
    return {
      count: results.length,
      articles: results.map((row) => ({
        ...camelRow(row),
        body: truncateText(row.body, MAX_MCP_BODY_CHARS),
      })),
    };
  },
);

const MCP_V1_TOOLS = [
  searchTicketsTool,
  getTicketTool,
  listQueuesTool,
  getCustomerTool,
  searchKnowledgeBaseTool,
];

async function callTool(
  c: Context<AppEnv>,
  id: JsonRpcId,
  rawParams: unknown,
): Promise<JsonRpcResponse> {
  const params = toolCallParamsSchema.safeParse(rawParams);
  if (!params.success) {
    return makeError(id, JSONRPC_INVALID_PARAMS, "Invalid params", issueData(params.error));
  }
  const { name, arguments: args } = params.data;
  const tool = MCP_V1_TOOLS.find((candidate) => candidate.name === name);
  if (!tool) {
    return makeError(id, JSONRPC_INVALID_PARAMS, `Unknown tool: ${name}`);
  }

  const principal = requirePrincipal(c);
  try {
    const payload = await tool.run({ env: c.env, keyring: c.get("keyring"), principal }, args);
    return makeResult(id, makeToolResult(payload));
  } catch (err: unknown) {
    if (err instanceof z.ZodError) {
      return makeError(id, JSONRPC_INVALID_PARAMS, "Invalid tool arguments", issueData(err));
    }
    if (err instanceof NotFoundError) {
      return makeResult(id, makeToolResult({ error: "not_found", message: err.message }, true));
    }
    console.error(
      sanitizeLogPayload({
        event: "mcp_tool_execution_error",
        toolName: name,
        organizationId: principal.organizationId,
        requestId: c.get("requestId"),
        error: err,
      }),
    );
    return makeError(id, JSONRPC_INTERNAL_ERROR, "Internal tool execution error");
  }
}

/** Answers one JSON-RPC item, or returns `null` for a notification. */
async function dispatchJsonRpcRequest(
  c: Context<AppEnv>,
  item: unknown,
): Promise<JsonRpcResponse | null> {
  if (item === null || typeof item !== "object" || Array.isArray(item)) {
    return makeError(null, JSONRPC_INVALID_REQUEST, "Invalid Request");
  }
  const { jsonrpc, id = null, method, params } = item as Record<string, unknown>;
  const isValidId =
    id === null || typeof id === "string" || (typeof id === "number" && Number.isFinite(id));
  if (!isValidId) {
    return makeError(null, JSONRPC_INVALID_REQUEST, "Invalid Request: invalid id type.");
  }
  if (jsonrpc !== "2.0" || typeof method !== "string" || method.length === 0) {
    return makeError(id, JSONRPC_INVALID_REQUEST, "Invalid Request");
  }
  if (!Object.hasOwn(item, "id")) {
    return null;
  }

  switch (method) {
    case "initialize":
      return makeResult(id, {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: MCP_SERVER_INFO,
      });
    case "ping":
      return makeResult(id, {});
    case "tools/list":
      return makeResult(id, { tools: MCP_V1_TOOLS.map((tool) => tool.describe()) });
    case "tools/call":
      return callTool(c, id, params);
    default:
      return makeError(id, JSONRPC_METHOD_NOT_FOUND, `Method not found: ${method}`);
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
    let parsed: unknown;
    try {
      parsed = JSON.parse(
        utf8Decode(await readBodyWithByteLimit(c.req.raw.body, MAX_MCP_BODY_BYTES)),
      );
    } catch (err: unknown) {
      if (err instanceof PayloadTooLargeError) {
        return c.json(
          makeError(null, JSONRPC_INVALID_REQUEST, "Request payload exceeds 256 KiB limit."),
          413,
        );
      }
      return c.json(makeError(null, JSONRPC_PARSE_ERROR, "Parse error"), 200);
    }

    const items: unknown[] = Array.isArray(parsed) ? parsed : [parsed];
    if (items.length === 0 || items.length > MAX_MCP_BATCH_SIZE) {
      const reason =
        items.length === 0
          ? "empty batch."
          : `batch size exceeds maximum of ${MAX_MCP_BATCH_SIZE}.`;
      return c.json(makeError(null, JSONRPC_INVALID_REQUEST, `Invalid Request: ${reason}`), 200);
    }

    const responses = (
      await Promise.all(items.map((item) => dispatchJsonRpcRequest(c, item)))
    ).filter((response) => response !== null);
    if (responses.length === 0) {
      // Streamable HTTP transport: input made only of notifications is accepted without a body.
      return c.body(null, 202);
    }
    return c.json(Array.isArray(parsed) ? responses : responses[0]!, 200);
  });

  return routes;
}
