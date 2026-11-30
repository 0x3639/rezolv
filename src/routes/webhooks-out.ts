// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context } from "hono";
import * as z from "zod";
import {
  checkNativeRateLimit,
  requirePrincipal,
  requireRole,
  requireSessionAuth,
  type AppEnv,
} from "../middleware";
import {
  createWebhookEndpoint,
  deleteWebhookEndpoint,
  listWebhookDeliveries,
  listWebhookEndpoints,
  testWebhookEndpoint,
  updateWebhookEndpoint,
  WEBHOOK_EVENTS,
} from "../services/webhooks-out";
import { ValidationError } from "../shared/errors";
import { WEBHOOK_KINDS } from "../shared/types";

export interface WebhooksOutRoutesOptions {
  readonly fetchFn?: typeof fetch;
  readonly dohFetchFn?: typeof fetch;
  readonly allowTestDomains?: boolean;
}

const webhookKindSchema = z.enum(WEBHOOK_KINDS);
const webhookEventSchema = z.enum(WEBHOOK_EVENTS);

const telegramConfigSchema = z
  .object({
    botToken: z.string().trim().min(10).max(120),
    chatId: z.union([z.string().trim().min(1).max(64), z.number().int()]),
  })
  .strict();

const createWebhookSchema = z
  .object({
    kind: webhookKindSchema.default("generic"),
    url: z.string().trim().min(1).max(4_096).optional(),
    secret: z.string().trim().min(16).max(256).optional(),
    config: telegramConfigSchema.optional(),
    botToken: z.string().trim().min(10).max(120).optional(),
    chatId: z.union([z.string().trim().min(1).max(64), z.number().int()]).optional(),
    events: z.array(webhookEventSchema).min(1).max(32),
    enabled: z.boolean().optional(),
  })
  .strict();

const updateWebhookSchema = z
  .object({
    url: z.string().trim().min(1).max(4_096).optional(),
    secret: z.string().trim().min(16).max(256).optional(),
    rotateSecret: z.boolean().optional(),
    config: telegramConfigSchema.optional(),
    botToken: z.string().trim().min(10).max(120).optional(),
    chatId: z.union([z.string().trim().min(1).max(64), z.number().int()]).optional(),
    events: z.array(webhookEventSchema).min(1).max(32).optional(),
    enabled: z.boolean().optional(),
  })
  .strict()
  .refine(
    (data) =>
      data.url !== undefined ||
      data.secret !== undefined ||
      data.rotateSecret !== undefined ||
      data.config !== undefined ||
      data.botToken !== undefined ||
      data.chatId !== undefined ||
      data.events !== undefined ||
      data.enabled !== undefined,
    { message: "At least one webhook field must be provided." },
  );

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
 * Mountable outbound webhooks admin sub-app (`/api/organization/webhooks`).
 * Strictly session-authenticated + `admin` role or higher.
 */
export function createWebhooksOutRoutes(options: WebhooksOutRoutesOptions = {}): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", requireSessionAuth, requireRole("admin"));

  routes.get("/", async (c) => {
    const principal = requirePrincipal(c);
    const items = await listWebhookEndpoints(c.env.DB, c.get("keyring"), principal);
    return c.json({ items }, 200);
  });

  routes.post("/", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `webhooks:${principal.organizationId}:${principal.userId}`,
    );

    const body = await parseJson(c, createWebhookSchema);
    const result = await createWebhookEndpoint(c.env.DB, c.get("keyring"), c.env, principal, body, {
      selfHosts: c.get("selfHosts"),
      session: c.get("session"),
      requestId: c.get("requestId"),
      fetchFn: options.fetchFn,
      dohFetchFn: options.dohFetchFn,
      allowTestDomains: options.allowTestDomains,
    });

    return c.json(result, 201);
  });

  routes.patch("/:id", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `webhooks:${principal.organizationId}:${principal.userId}`,
    );

    const body = await parseJson(c, updateWebhookSchema);
    const result = await updateWebhookEndpoint(
      c.env.DB,
      c.get("keyring"),
      c.env,
      principal,
      c.req.param("id"),
      body,
      {
        selfHosts: c.get("selfHosts"),
        session: c.get("session"),
        requestId: c.get("requestId"),
        fetchFn: options.fetchFn,
        dohFetchFn: options.dohFetchFn,
        allowTestDomains: options.allowTestDomains,
      },
    );

    return c.json(result, 200);
  });

  routes.delete("/:id", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `webhooks:${principal.organizationId}:${principal.userId}`,
    );

    const result = await deleteWebhookEndpoint(c.env.DB, principal, c.req.param("id"), {
      session: c.get("session"),
      requestId: c.get("requestId"),
    });

    return c.json(result, 200);
  });

  routes.post("/:id/test", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `webhooks-test:${principal.organizationId}:${principal.userId}`,
    );

    const delivery = await testWebhookEndpoint(
      c.env.DB,
      c.get("keyring"),
      c.env,
      principal,
      c.req.param("id"),
      {
        selfHosts: c.get("selfHosts"),
        session: c.get("session"),
        requestId: c.get("requestId"),
        fetchFn: options.fetchFn,
        dohFetchFn: options.dohFetchFn,
        allowTestDomains: options.allowTestDomains,
      },
    );

    return c.json({ delivery }, 200);
  });

  routes.get("/:id/deliveries", async (c) => {
    const principal = requirePrincipal(c);
    const result = await listWebhookDeliveries(c.env.DB, principal, c.req.param("id"), {
      limit: c.req.query("limit"),
      cursor: c.req.query("cursor"),
    });

    return c.json(result, 200);
  });

  return routes;
}
