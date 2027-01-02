// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context } from "hono";
import {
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
  type PrivacyMutationContext,
} from "../services/privacy";
import { writeLimit } from "./helpers";

function mutationContext(c: Context<AppEnv>): PrivacyMutationContext {
  return {
    session: c.get("session"),
    requestId: c.get("requestId"),
    waitUntil: c.get("waitUntil"),
    keyring: c.get("keyring"),
  };
}

/**
 * Mountable GDPR / Privacy sub-app (`/api/privacy`).
 * Strictly session-authenticated + `admin` role or higher
 * (`?audience=internal` DSAR exports additionally enforce `owner` role).
 */
export function createPrivacyRoutes(): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", requireSessionAuth, requireRole("admin"));

  routes.get("/customers/:id/export", async (c) => {
    const audience = parseDsarAudience(c.req.query("audience"));
    const customerId = c.req.param("id");
    const payload = await exportCustomerDsar(
      c.env.DB,
      c.get("keyring"),
      requirePrincipal(c),
      requireLiveMembership(c),
      customerId,
      audience,
      mutationContext(c),
    );
    return new Response(JSON.stringify(payload, null, 2), {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="rezolv-dsar-${audience}-${customerId}.json"`,
        "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff",
      },
    });
  });

  routes.delete("/tickets/:id", writeLimit("privacy-erase"), async (c) => {
    const result = await eraseTicket(
      c.env.DB,
      c.env.ATTACHMENTS,
      requirePrincipal(c),
      c.req.param("id"),
      mutationContext(c),
    );
    return c.json(result, 200);
  });

  routes.delete("/customers/:id", writeLimit("privacy-erase"), async (c) => {
    const result = await eraseCustomer(
      c.env.DB,
      c.env.ATTACHMENTS,
      c.env,
      requirePrincipal(c),
      c.req.param("id"),
      mutationContext(c),
    );
    return c.json(result, result.status === "scheduled" ? 202 : 200);
  });

  return routes;
}
