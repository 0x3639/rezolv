// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context, type MiddlewareHandler } from "hono";
import {
  checkNativeRateLimit,
  requirePrincipal,
  requireRole,
  requireScope,
  type AppEnv,
} from "../middleware";
import { resolveActorLabel } from "../repos";
import {
  createKbArticle,
  deleteKbArticle,
  getKbArticle,
  listKbArticles,
  updateKbArticle,
  type KbActorContext,
} from "../services/kb";
import { ValidationError } from "../shared/errors";

async function readJsonBody(c: Context<AppEnv>): Promise<unknown> {
  try {
    return await c.req.json();
  } catch {
    throw new ValidationError("Request body must be valid JSON.");
  }
}

function buildActor(c: Context<AppEnv>): KbActorContext {
  const principal = requirePrincipal(c);
  return {
    principal,
    actorLabel: resolveActorLabel(principal, c.get("session")),
    requestId: c.get("requestId"),
  };
}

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

  routes.use("*", authGuard);

  routes.get("/", requireScope("kb:read"), async (c) => {
    const principal = requirePrincipal(c);
    const result = await listKbArticles(c.env.DB, principal.organizationId, {
      status: c.req.query("status"),
      category: c.req.query("category"),
      q: c.req.query("q"),
      limit: c.req.query("limit"),
      cursor: c.req.query("cursor"),
    });
    return c.json(result, 200);
  });

  routes.get("/:id", requireScope("kb:read"), async (c) => {
    const principal = requirePrincipal(c);
    const articleId = c.req.param("id");
    const article = await getKbArticle(c.env.DB, principal.organizationId, articleId);
    return c.json({ article }, 200);
  });

  routes.post("/", requireRole("admin"), requireScope("kb:write"), async (c) => {
    const actor = buildActor(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `kb:${actor.principal.organizationId}:${actor.principal.userId}`,
    );
    const rawBody = await readJsonBody(c);
    const article = await createKbArticle(c.env.DB, actor, rawBody);
    return c.json({ article }, 201);
  });

  routes.patch("/:id", requireRole("admin"), requireScope("kb:write"), async (c) => {
    const actor = buildActor(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `kb:${actor.principal.organizationId}:${actor.principal.userId}`,
    );
    const rawBody = await readJsonBody(c);
    const articleId = c.req.param("id");
    const article = await updateKbArticle(c.env.DB, actor, articleId, rawBody);
    return c.json({ article }, 200);
  });

  routes.delete("/:id", requireRole("admin"), requireScope("kb:write"), async (c) => {
    const actor = buildActor(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `kb:${actor.principal.organizationId}:${actor.principal.userId}`,
    );
    const articleId = c.req.param("id");
    const result = await deleteKbArticle(c.env.DB, actor, articleId);
    return c.json(result, 200);
  });

  return routes;
}
