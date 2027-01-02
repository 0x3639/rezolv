// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context, type MiddlewareHandler } from "hono";
import {
  requirePrincipal,
  requireRole,
  requireScope,
  requireSessionAuth,
  type AppEnv,
} from "../middleware";
import {
  createSlaPolicy,
  deleteSlaPolicy,
  getSatisfactionSettings,
  getSlaOverview,
  updateOrgBusinessHours,
  updateSatisfactionSettings,
  updateSlaPolicy,
} from "../services/sla";
import { buildActor, readJson, writeLimit } from "./helpers";

const requireAdmin = requireRole("admin");
const requireRead = requireScope("tickets:read");
const requireWrite = requireScope("tickets:write");

/**
 * SLA management routes sub-app (mount at `/api/sla` and, dual-auth, `/api/v1/sla`).
 * - `GET /` (`tickets:read`): `{ businessHours, policies }` (`loadOrgBusinessHours` + ordered `sla_policies`).
 * - `PUT /business-hours` (`admin+`, `tickets:write`): validates & persists IANA business hours.
 * - `POST /policies`, `PATCH /policies/:id`, `DELETE /policies/:id` (`admin+`, `tickets:write`):
 *   priority & default SLA policies.
 */
export function createSlaRoutes(
  authGuard: MiddlewareHandler<AppEnv> = requireSessionAuth,
): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();
  const limit = writeLimit("sla");

  routes.use("*", authGuard);

  routes.get("/", requireRead, async (c) =>
    c.json(await getSlaOverview(c.env.DB, requirePrincipal(c).organizationId)),
  );

  routes.put("/business-hours", requireAdmin, requireWrite, limit, async (c) => {
    const businessHours = await updateOrgBusinessHours(c.env.DB, buildActor(c), await readJson(c));
    return c.json({ businessHours });
  });

  routes.post("/policies", requireAdmin, requireWrite, limit, async (c) => {
    const policy = await createSlaPolicy(c.env.DB, buildActor(c), await readJson(c));
    return c.json({ policy }, 201);
  });

  routes.patch("/policies/:id", requireAdmin, requireWrite, limit, async (c) => {
    const policy = await updateSlaPolicy(
      c.env.DB,
      buildActor(c),
      c.req.param("id"),
      await readJson(c),
    );
    return c.json({ policy });
  });

  routes.delete("/policies/:id", requireAdmin, requireWrite, limit, async (c) =>
    c.json(await deleteSlaPolicy(c.env.DB, buildActor(c), c.req.param("id"))),
  );

  return routes;
}

/**
 * CSAT Satisfaction settings routes sub-app (mount at `/api/satisfaction` and, dual-auth,
 * `/api/v1/satisfaction`).
 * - `GET /settings` (`tickets:read`): reads `organization_settings` `key = 'satisfaction'`.
 * - `PATCH /settings` (and `PUT /settings`) (`admin+`, `tickets:write`): updates satisfaction
 *   settings and logs activity.
 */
export function createSatisfactionRoutes(
  authGuard: MiddlewareHandler<AppEnv> = requireSessionAuth,
): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", authGuard);

  routes.get("/settings", requireRead, async (c) =>
    c.json(await getSatisfactionSettings(c.env.DB, requirePrincipal(c).organizationId)),
  );

  routes.on(
    ["PATCH", "PUT"],
    "/settings",
    requireAdmin,
    requireWrite,
    writeLimit("satisfaction"),
    async (c: Context<AppEnv>) =>
      c.json(await updateSatisfactionSettings(c.env.DB, buildActor(c), await readJson(c))),
  );

  return routes;
}
