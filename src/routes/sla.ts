// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context, type MiddlewareHandler } from "hono";
import {
  checkNativeRateLimit,
  requirePrincipal,
  requireRole,
  requireSessionAuth,
  type AppEnv,
} from "../middleware";
import { resolveActorLabel } from "../repos";
import {
  createSlaPolicy,
  deleteSlaPolicy,
  getSatisfactionSettings,
  getSlaOverview,
  updateOrgBusinessHours,
  updateSatisfactionSettings,
  updateSlaPolicy,
  type SlaActorContext,
} from "../services/sla";
import { ValidationError } from "../shared/errors";

async function readJsonBody(c: Context<AppEnv>): Promise<unknown> {
  try {
    return await c.req.json();
  } catch {
    throw new ValidationError("Request body must be valid JSON.");
  }
}

function buildActor(c: Context<AppEnv>): SlaActorContext {
  const principal = requirePrincipal(c);
  return {
    principal,
    actorLabel: resolveActorLabel(principal, c.get("session")),
    requestId: c.get("requestId"),
  };
}

/**
 * SLA management routes sub-app (mount at `/api/sla`).
 * - `GET /`: returns `{ businessHours, policies }` (`loadOrgBusinessHours` + ordered `sla_policies`).
 * - `PUT /business-hours` (`admin+`): validates & persists IANA business hours.
 * - `POST /policies`, `PATCH /policies/:id`, `DELETE /policies/:id` (`admin+`): priority & default SLA policies.
 */
export function createSlaRoutes(
  authGuard: MiddlewareHandler<AppEnv> = requireSessionAuth,
): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", authGuard);

  routes.get("/", async (c) => {
    const principal = requirePrincipal(c);
    const overview = await getSlaOverview(c.env.DB, principal.organizationId);
    return c.json(overview, 200);
  });

  routes.put("/business-hours", requireRole("admin"), async (c) => {
    const actor = buildActor(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `sla:${actor.principal.organizationId}:${actor.principal.userId}`,
    );
    const rawBody = await readJsonBody(c);
    const businessHours = await updateOrgBusinessHours(c.env.DB, actor, rawBody);
    return c.json({ businessHours }, 200);
  });

  routes.post("/policies", requireRole("admin"), async (c) => {
    const actor = buildActor(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `sla:${actor.principal.organizationId}:${actor.principal.userId}`,
    );
    const rawBody = await readJsonBody(c);
    const policy = await createSlaPolicy(c.env.DB, actor, rawBody);
    return c.json({ policy }, 201);
  });

  routes.patch("/policies/:id", requireRole("admin"), async (c) => {
    const actor = buildActor(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `sla:${actor.principal.organizationId}:${actor.principal.userId}`,
    );
    const rawBody = await readJsonBody(c);
    const policyId = c.req.param("id");
    const policy = await updateSlaPolicy(c.env.DB, actor, policyId, rawBody);
    return c.json({ policy }, 200);
  });

  routes.delete("/policies/:id", requireRole("admin"), async (c) => {
    const actor = buildActor(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `sla:${actor.principal.organizationId}:${actor.principal.userId}`,
    );
    const policyId = c.req.param("id");
    const result = await deleteSlaPolicy(c.env.DB, actor, policyId);
    return c.json(result, 200);
  });

  return routes;
}

/**
 * CSAT Satisfaction settings routes sub-app (mount at `/api/satisfaction`).
 * - `GET /settings`: reads `organization_settings` `key = 'satisfaction'`.
 * - `PATCH /settings` (and `PUT /settings`) (`admin+`): updates satisfaction settings and logs activity.
 */
export function createSatisfactionRoutes(
  authGuard: MiddlewareHandler<AppEnv> = requireSessionAuth,
): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", authGuard);

  routes.get("/settings", async (c) => {
    const principal = requirePrincipal(c);
    const settings = await getSatisfactionSettings(c.env.DB, principal.organizationId);
    return c.json(settings, 200);
  });

  const handleUpdateSettings = async (c: Context<AppEnv>) => {
    const actor = buildActor(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `satisfaction:${actor.principal.organizationId}:${actor.principal.userId}`,
    );
    const rawBody = await readJsonBody(c);
    const settings = await updateSatisfactionSettings(c.env.DB, actor, rawBody);
    return c.json(settings, 200);
  };

  routes.patch("/settings", requireRole("admin"), handleUpdateSettings);
  routes.put("/settings", requireRole("admin"), handleUpdateSettings);

  return routes;
}
