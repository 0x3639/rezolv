// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context } from "hono";
import * as z from "zod";
import {
  checkNativeRateLimit,
  requirePrincipal,
  requireSessionAuth,
  type AppEnv,
} from "../middleware";
import {
  classifyTicket,
  draftTicketReply,
  summarizeTicket,
  translateTicketContent,
} from "../services/assistant";
import { ValidationError } from "../shared/errors";

export interface AssistantRoutesOptions {
  readonly fetchFn?: typeof fetch;
  readonly dohFetchFn?: typeof fetch;
  readonly externalEndpointUrl?: string;
  readonly allowTestDomains?: boolean;
}

const summarizeSchema = z
  .object({
    ticketId: z.string().trim().min(1).max(128),
  })
  .strict();

const draftSchema = z
  .object({
    ticketId: z.string().trim().min(1).max(128),
    instructions: z.string().trim().max(500).optional(),
    tone: z.enum(["professional", "friendly", "concise"]).optional(),
  })
  .strict();

const classifySchema = z
  .object({
    ticketId: z.string().trim().min(1).max(128),
  })
  .strict();

const translateSchema = z
  .object({
    ticketId: z.string().trim().min(1).max(128),
    messageId: z.string().trim().min(1).max(128).optional(),
    text: z.string().max(10_000).optional(),
    targetLanguage: z.string().trim().min(2).max(64),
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
 * Mountable AI Assistant sub-app (`/api/assistant`).
 * Strictly browser-session-authenticated (`requireSessionAuth`), fail-closed on AI FLE egress
 * consent (`organization_settings` `key = 'ai'`), and structurally excludes `internal_note`
 * rows at the SQL query boundary (`AND kind = 'message'`).
 */
export function createAssistantRoutes(options: AssistantRoutesOptions = {}): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", requireSessionAuth);

  routes.post("/summarize", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `ai:${principal.organizationId}:${principal.userId}`,
    );

    const body = await parseJson(c, summarizeSchema);
    const result = await summarizeTicket(c.env.DB, c.get("keyring"), c.env, principal, body, {
      selfHosts: c.get("selfHosts"),
      requestId: c.get("requestId"),
      fetchFn: options.fetchFn,
      dohFetchFn: options.dohFetchFn,
      externalEndpointUrl: options.externalEndpointUrl,
      allowTestDomains: options.allowTestDomains,
    });
    return c.json(result, 200);
  });

  routes.post("/draft", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `ai:${principal.organizationId}:${principal.userId}`,
    );

    const body = await parseJson(c, draftSchema);
    const result = await draftTicketReply(c.env.DB, c.get("keyring"), c.env, principal, body, {
      selfHosts: c.get("selfHosts"),
      requestId: c.get("requestId"),
      fetchFn: options.fetchFn,
      dohFetchFn: options.dohFetchFn,
      externalEndpointUrl: options.externalEndpointUrl,
      allowTestDomains: options.allowTestDomains,
    });
    return c.json(result, 200);
  });

  routes.post("/classify", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `ai:${principal.organizationId}:${principal.userId}`,
    );

    const body = await parseJson(c, classifySchema);
    const result = await classifyTicket(c.env.DB, c.get("keyring"), c.env, principal, body, {
      selfHosts: c.get("selfHosts"),
      requestId: c.get("requestId"),
      fetchFn: options.fetchFn,
      dohFetchFn: options.dohFetchFn,
      externalEndpointUrl: options.externalEndpointUrl,
      allowTestDomains: options.allowTestDomains,
    });
    return c.json(result, 200);
  });

  routes.post("/translate", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `ai:${principal.organizationId}:${principal.userId}`,
    );

    const body = await parseJson(c, translateSchema);
    const result = await translateTicketContent(
      c.env.DB,
      c.get("keyring"),
      c.env,
      principal,
      body,
      {
        selfHosts: c.get("selfHosts"),
        requestId: c.get("requestId"),
        fetchFn: options.fetchFn,
        dohFetchFn: options.dohFetchFn,
        externalEndpointUrl: options.externalEndpointUrl,
        allowTestDomains: options.allowTestDomains,
      },
    );
    return c.json(result, 200);
  });

  return routes;
}
