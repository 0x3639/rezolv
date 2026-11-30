// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono } from "hono";
import {
  checkNativeRateLimit,
  requireLiveMembership,
  requirePrincipal,
  requireRole,
  requireSessionAuth,
  type AppEnv,
} from "../middleware";
import {
  eraseCustomer,
  eraseTicket,
  exportCustomerDsar,
  parseDsarAudience,
} from "../services/privacy";

/**
 * Mountable GDPR / Privacy sub-app (`/api/privacy`).
 * Strictly session-authenticated + `admin` role or higher
 * (`?audience=internal` DSAR exports additionally enforce `owner` role).
 */
export function createPrivacyRoutes(): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", requireSessionAuth, requireRole("admin"));

  routes.get("/customers/:id/export", async (c) => {
    const principal = requirePrincipal(c);
    const liveMembership = requireLiveMembership(c);
    const audience = parseDsarAudience(c.req.query("audience"));
    const customerId = c.req.param("id");

    const payload = await exportCustomerDsar(
      c.env.DB,
      c.get("keyring"),
      principal,
      liveMembership,
      customerId,
      audience,
      {
        session: c.get("session"),
        requestId: c.get("requestId"),
      },
    );

    const filename = `rezolv-dsar-${audience}-${customerId}.json`;
    return new Response(JSON.stringify(payload, null, 2), {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="${filename}"`,
        "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff",
      },
    });
  });

  routes.delete("/tickets/:id", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `privacy-erase:${principal.organizationId}:${principal.userId}`,
    );

    const result = await eraseTicket(c.env.DB, c.env.ATTACHMENTS, principal, c.req.param("id"), {
      session: c.get("session"),
      requestId: c.get("requestId"),
    });
    return c.json(result, 200);
  });

  routes.delete("/customers/:id", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `privacy-erase:${principal.organizationId}:${principal.userId}`,
    );

    const result = await eraseCustomer(
      c.env.DB,
      c.env.ATTACHMENTS,
      c.env,
      principal,
      c.req.param("id"),
      {
        session: c.get("session"),
        requestId: c.get("requestId"),
        waitUntil: c.get("waitUntil"),
      },
    );

    return c.json(result, result.status === "scheduled" ? 202 : 200);
  });

  return routes;
}
