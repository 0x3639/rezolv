// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context } from "hono";
import { requirePrincipal, requireRole, requireSessionAuth, type AppEnv } from "../middleware";
import type { OutboundFetchOverrides } from "../security";
import {
  createWebhookEndpoint,
  createWebhookSchema,
  deleteWebhookEndpoint,
  listWebhookDeliveries,
  listWebhookEndpoints,
  testWebhookEndpoint,
  updateWebhookEndpoint,
  updateWebhookSchema,
} from "../services/webhooks-out";
import { parseJson, writeLimit } from "./helpers";

/**
 * Mountable outbound webhooks admin sub-app (`/api/organization/webhooks`).
 * Strictly session-authenticated + `admin` role or higher.
 */
export function createWebhooksOutRoutes(options: OutboundFetchOverrides = {}): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();
  const limited = writeLimit("webhooks");

  const mutationContext = (c: Context<AppEnv>) => ({
    ...options,
    selfHosts: c.get("selfHosts"),
    session: c.get("session"),
    requestId: c.get("requestId"),
  });

  routes.use("*", requireSessionAuth, requireRole("admin"));

  routes.get("/", async (c) => {
    const items = await listWebhookEndpoints(c.env.DB, c.get("keyring"), requirePrincipal(c));
    return c.json({ items }, 200);
  });

  routes.post("/", limited, async (c) => {
    const result = await createWebhookEndpoint(
      c.env.DB,
      c.get("keyring"),
      c.env,
      requirePrincipal(c),
      await parseJson(c, createWebhookSchema),
      mutationContext(c),
    );
    return c.json(result, 201);
  });

  routes.patch("/:id", limited, async (c) => {
    const result = await updateWebhookEndpoint(
      c.env.DB,
      c.get("keyring"),
      c.env,
      requirePrincipal(c),
      c.req.param("id"),
      await parseJson(c, updateWebhookSchema),
      mutationContext(c),
    );
    return c.json(result, 200);
  });

  routes.delete("/:id", limited, async (c) => {
    const id = c.req.param("id");
    const principal = requirePrincipal(c);
    return c.json(await deleteWebhookEndpoint(c.env.DB, principal, id, mutationContext(c)), 200);
  });

  routes.post("/:id/test", writeLimit("webhooks-test"), async (c) => {
    const delivery = await testWebhookEndpoint(
      c.env.DB,
      c.get("keyring"),
      c.env,
      requirePrincipal(c),
      c.req.param("id"),
      mutationContext(c),
    );
    return c.json({ delivery }, 200);
  });

  routes.get("/:id/deliveries", async (c) => {
    const { limit, cursor } = c.req.query();
    const principal = requirePrincipal(c);
    const options = { limit, cursor };
    return c.json(
      await listWebhookDeliveries(c.env.DB, principal, c.req.param("id"), options),
      200,
    );
  });

  return routes;
}
