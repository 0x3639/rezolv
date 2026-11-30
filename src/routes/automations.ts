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
  createAutomationRule,
  deleteAutomationRule,
  listAutomationRules,
  listAutomationRuns,
  updateAutomationRule,
  type AutomationActorContext,
} from "../services/automations";
import { ValidationError } from "../shared/errors";

async function readJsonBody(c: Context<AppEnv>): Promise<unknown> {
  try {
    return await c.req.json();
  } catch {
    throw new ValidationError("Request body must be valid JSON.");
  }
}

function buildActor(c: Context<AppEnv>): AutomationActorContext {
  const principal = requirePrincipal(c);
  return {
    principal,
    actorLabel: resolveActorLabel(principal, c.get("session")),
    requestId: c.get("requestId"),
  };
}

/**
 * Automations routes sub-app (mount at `/api/automations`, all routes `requireSessionAuth`).
 * - `GET /`: lists ordered `automation_rules` (`position ASC, created_at ASC`).
 * - `GET /runs`: paginated recent `automation_runs` joined with rule name & ticket number (respects `InboxLattice`).
 * - `POST /`, `PATCH /:id`, `DELETE /:id` (`admin+`): CRUD enforcing 50-rule cap & org-scoped references.
 */
export function createAutomationsRoutes(
  authGuard: MiddlewareHandler<AppEnv> = requireSessionAuth,
): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", authGuard);

  routes.get("/", async (c) => {
    const principal = requirePrincipal(c);
    const items = await listAutomationRules(c.env.DB, principal.organizationId);
    return c.json({ items }, 200);
  });

  routes.get("/runs", async (c) => {
    const principal = requirePrincipal(c);
    const result = await listAutomationRuns(c.env.DB, principal, {
      ruleId: c.req.query("ruleId"),
      ticketId: c.req.query("ticketId"),
      limit: c.req.query("limit"),
      cursor: c.req.query("cursor"),
    });
    return c.json(result, 200);
  });

  routes.post("/", requireRole("admin"), async (c) => {
    const actor = buildActor(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `automations:${actor.principal.organizationId}:${actor.principal.userId}`,
    );
    const rawBody = await readJsonBody(c);
    const rule = await createAutomationRule(c.env.DB, actor, rawBody);
    return c.json({ rule }, 201);
  });

  routes.patch("/:id", requireRole("admin"), async (c) => {
    const actor = buildActor(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `automations:${actor.principal.organizationId}:${actor.principal.userId}`,
    );
    const rawBody = await readJsonBody(c);
    const ruleId = c.req.param("id");
    const rule = await updateAutomationRule(c.env.DB, actor, ruleId, rawBody);
    return c.json({ rule }, 200);
  });

  routes.delete("/:id", requireRole("admin"), async (c) => {
    const actor = buildActor(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `automations:${actor.principal.organizationId}:${actor.principal.userId}`,
    );
    const ruleId = c.req.param("id");
    const result = await deleteAutomationRule(c.env.DB, actor, ruleId);
    return c.json(result, 200);
  });

  return routes;
}
