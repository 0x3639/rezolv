// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type MiddlewareHandler } from "hono";
import { requirePrincipal, requireRole, requireScope, type AppEnv } from "../middleware";
import {
  createReportCsvStream,
  getReportSummary,
  parseReportWindowDays,
} from "../services/reports";

/**
 * Mountable analytics & CSV export sub-app supporting BOTH `/api/reports`
 * (`requireSessionAuth`) and `/api/v1/reports` (`requireDualAuth`).
 * Strictly requires `admin` role or higher AND `reports:read` scope,
 * enforcing `organization_id` and `InboxLattice` on every query.
 */
export function createReportsRoutes(authGuard: MiddlewareHandler<AppEnv>): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", authGuard, requireRole("admin"), requireScope("reports:read"));

  routes.get("/summary", async (c) => {
    const principal = requirePrincipal(c);
    const days = parseReportWindowDays(c.req.query("days"));
    const summary = await getReportSummary(c.env.DB, principal, days);
    return c.json(summary, 200);
  });

  routes.get("/export", async (c) => {
    const principal = requirePrincipal(c);
    const days = parseReportWindowDays(c.req.query("days"));
    const stream = createReportCsvStream(c.env.DB, c.get("keyring"), principal, days);

    return new Response(stream, {
      status: 200,
      headers: {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": `attachment; filename="rezolv-report-${days}d.csv"`,
        "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff",
      },
    });
  });

  return routes;
}
