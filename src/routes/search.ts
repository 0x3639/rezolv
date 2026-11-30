// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type MiddlewareHandler } from "hono";
import { requirePrincipal, requireScope, type AppEnv } from "../middleware";
import { clampPaginationLimit, getTicketsByIds, searchTicketIds } from "../repos";
import { ValidationError } from "../shared/errors";

const MAX_SEARCH_QUERY_CHARS = 500;

/**
 * Mountable mode-aware search sub-app supporting `/api/search` (`requireSessionAuth`)
 * and `/api/v1/search` (`requireDualAuth`).
 * Honors `SEARCH_ENCRYPTION_MODE` (`blind_tokens` | `metadata_only` | `plaintext_fts`)
 * and filters every returned ticket through BOTH `organization_id` AND `InboxLattice`.
 */
export function createSearchRoutes(authGuard: MiddlewareHandler<AppEnv>): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", authGuard);

  routes.get("/", requireScope("tickets:read"), async (c) => {
    const principal = requirePrincipal(c);
    const keyring = c.get("keyring");
    const rawQuery = c.req.query("q") ?? c.req.query("query") ?? "";
    if (rawQuery.length > MAX_SEARCH_QUERY_CHARS) {
      throw new ValidationError(
        `Search query must be at most ${MAX_SEARCH_QUERY_CHARS} characters.`,
      );
    }

    const limit = clampPaginationLimit(c.req.query("limit"), 20, 50);
    const { mode, ticketIds } = await searchTicketIds(
      c.env.DB,
      keyring,
      c.env,
      principal.organizationId,
      rawQuery,
      limit,
      principal.inboxes,
    );

    const items = await getTicketsByIds(c.env.DB, keyring, principal, ticketIds);

    return c.json(
      {
        mode,
        items,
        total: items.length,
      },
      200,
    );
  });

  return routes;
}
