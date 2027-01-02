// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono } from "hono";
import {
  buildRateLimitKey,
  nativeRateLimitMiddleware,
  setPublicCacheControl,
  type AppEnv,
} from "../middleware";
import { getPublicHelpCenterArticle, listPublicHelpCenterArticles } from "../services/kb";

/**
 * Public unauthenticated Help Center routes sub-app (mount at `/api/help-center`):
 * - `GET /:workspace` (`PUBLIC_RATE_LIMIT`): returns ONLY `status = 'published'` articles,
 *   categories, and org name; sets `Cache-Control: public, max-age=60, s-maxage=300` ONLY on 200.
 * - `GET /:workspace/:slug` (`PUBLIC_RATE_LIMIT`): returns single published article with explicit
 *   `bodyFormat`; returns `404` (`private, no-store`) for drafts or unknown slugs/workspaces.
 */
export function createHelpCenterRoutes(): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  const publicLimit = nativeRateLimitMiddleware("PUBLIC_RATE_LIMIT", (c) =>
    buildRateLimitKey("help-center", c.get("clientIp")),
  );

  routes.get("/:workspace", publicLimit, async (c) => {
    const { category, q, limit, cursor } = c.req.query();
    const options = { category, q, limit, cursor };
    const result = await listPublicHelpCenterArticles(c.env.DB, c.req.param("workspace"), options);
    setPublicCacheControl(c);
    return c.json(result, 200);
  });

  routes.get("/:workspace/:slug", publicLimit, async (c) => {
    const { workspace, slug } = c.req.param();
    const result = await getPublicHelpCenterArticle(c.env.DB, workspace, slug);
    setPublicCacheControl(c);
    return c.json(result, 200);
  });

  return routes;
}
