// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type MiddlewareHandler } from "hono";
import { requirePrincipal, requireRole, requireSessionAuth, type AppEnv } from "../middleware";
import {
  createAutomationRule,
  deleteAutomationRule,
  listAutomationRules,
  listAutomationRuns,
  updateAutomationRule,
} from "../services/automations";
import { buildActor, readJson, writeLimit } from "./helpers";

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
  const limited = writeLimit("automations");

  routes.use("*", authGuard);

  routes.get("/", async (c) => {
    const items = await listAutomationRules(c.env.DB, requirePrincipal(c).organizationId);
    return c.json({ items }, 200);
  });

  routes.get("/runs", async (c) => {
    const { ruleId, ticketId, limit, cursor } = c.req.query();
    const options = { ruleId, ticketId, limit, cursor };
    return c.json(await listAutomationRuns(c.env.DB, requirePrincipal(c), options), 200);
  });

  routes.post("/", requireRole("admin"), limited, async (c) => {
    const rule = await createAutomationRule(c.env.DB, buildActor(c), await readJson(c));
    return c.json({ rule }, 201);
  });

  routes.patch("/:id", requireRole("admin"), limited, async (c) => {
    const ruleId = c.req.param("id");
    const rule = await updateAutomationRule(c.env.DB, buildActor(c), ruleId, await readJson(c));
    return c.json({ rule }, 200);
  });

  routes.delete("/:id", requireRole("admin"), limited, async (c) => {
    return c.json(await deleteAutomationRule(c.env.DB, buildActor(c), c.req.param("id")), 200);
  });

  return routes;
}
