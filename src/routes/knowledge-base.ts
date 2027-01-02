// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type MiddlewareHandler } from "hono";
import { requirePrincipal, requireRole, requireScope, type AppEnv } from "../middleware";
import {
  createKbArticle,
  deleteKbArticle,
  getKbArticle,
  listKbArticles,
  updateKbArticle,
} from "../services/kb";
import { buildActor, readJson, writeLimit } from "./helpers";

/**
 * Mountable Knowledge Base routes sub-app supporting `/api/knowledge-base` (`requireSessionAuth`)
 * and `/api/v1/knowledge-base` (`requireDualAuth`):
 * - `GET /`, `GET /:id`: requires `kb:read` scope; returns explicit `bodyFormat: "plain" | "html"`.
 * - `POST /`, `PATCH /:id`, `DELETE /:id`: requires `admin+` role AND `kb:write` scope;
 *   sanitizes HTML bodies via `sanitizeHtml`, enforces slug uniqueness (`409 conflict`) and
 *   mandatory optimistic concurrency (`409 kb_version_conflict`) on `PATCH`.
 */
export function createKnowledgeBaseRoutes(authGuard: MiddlewareHandler<AppEnv>): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();
  const canWrite = [requireRole("admin"), requireScope("kb:write"), writeLimit("kb")] as const;

  routes.use("*", authGuard);

  routes.get("/", requireScope("kb:read"), async (c) => {
    const { status, category, q, limit, cursor } = c.req.query();
    const options = { status, category, q, limit, cursor };
    return c.json(await listKbArticles(c.env.DB, requirePrincipal(c).organizationId, options), 200);
  });

  routes.get("/:id", requireScope("kb:read"), async (c) => {
    const { organizationId } = requirePrincipal(c);
    const article = await getKbArticle(c.env.DB, organizationId, c.req.param("id"));
    return c.json({ article }, 200);
  });

  routes.post("/", ...canWrite, async (c) => {
    const article = await createKbArticle(c.env.DB, buildActor(c), await readJson(c));
    return c.json({ article }, 201);
  });

  routes.patch("/:id", ...canWrite, async (c) => {
    const articleId = c.req.param("id");
    const article = await updateKbArticle(c.env.DB, buildActor(c), articleId, await readJson(c));
    return c.json({ article }, 200);
  });

  routes.delete("/:id", ...canWrite, async (c) => {
    return c.json(await deleteKbArticle(c.env.DB, buildActor(c), c.req.param("id")), 200);
  });

  return routes;
}
