// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context, type MiddlewareHandler } from "hono";
import * as z from "zod";
import {
  checkNativeRateLimit,
  requirePrincipal,
  requireRole,
  requireScope,
  type AppEnv,
} from "../middleware";
import {
  addCustomerIdentity,
  createCustomer,
  deleteCustomerIdentity,
  getCustomerById,
  listCustomers,
  listCustomerTickets,
  mergeCustomers,
  setPrimaryCustomerIdentity,
  updateCustomer,
} from "../repos";
import { ValidationError } from "../shared/errors";

const createCustomerSchema = z
  .object({
    name: z.string().trim().min(1).max(200),
    email: z.string().trim().email().max(320),
    company: z.string().trim().max(200).nullable().optional(),
    phone: z.string().trim().max(64).nullable().optional(),
    notes: z.string().max(10_000).nullable().optional(),
  })
  .strict();

const updateCustomerSchema = z
  .object({
    name: z.string().trim().min(1).max(200).optional(),
    email: z.string().trim().email().max(320).optional(),
    company: z.string().trim().max(200).nullable().optional(),
    phone: z.string().trim().max(64).nullable().optional(),
    notes: z.string().max(10_000).nullable().optional(),
  })
  .strict();

const addIdentitySchema = z
  .object({
    address: z.string().trim().email().max(320),
    kind: z.literal("email").optional(),
    isPrimary: z.boolean().optional(),
  })
  .strict();

const mergeCustomerSchema = z
  .object({
    sourceCustomerId: z.string().trim().min(1).max(128),
  })
  .strict();

async function parseJson<T>(c: Context<AppEnv>, schema: z.ZodType<T>): Promise<T> {
  let raw: unknown;
  try {
    raw = await c.req.json();
  } catch {
    throw new ValidationError("Request body must be valid JSON.");
  }
  return schema.parse(raw);
}

/**
 * Mountable customer directory, multi-identity & atomic merge sub-app.
 * Mounts cleanly on both `/api/customers` (`requireSessionAuth`) and `/api/v1/customers` (`requireDualAuth`).
 */
export function createCustomersRoutes(authGuard: MiddlewareHandler<AppEnv>): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", authGuard);

  routes.get("/", requireScope("customers:read"), async (c) => {
    const principal = requirePrincipal(c);
    const keyring = c.get("keyring");
    const result = await listCustomers(c.env.DB, keyring, c.env, principal, {
      search: c.req.query("search") ?? c.req.query("q"),
      limit: c.req.query("limit"),
      cursor: c.req.query("cursor"),
    });
    return c.json(result, 200);
  });

  routes.post("/", requireScope("customers:write"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const body = await parseJson(c, createCustomerSchema);
    const customer = await createCustomer(c.env.DB, c.get("keyring"), c.env, principal, body);
    return c.json({ customer }, 201);
  });

  routes.get("/:id", requireScope("customers:read"), async (c) => {
    const principal = requirePrincipal(c);
    const detail = await getCustomerById(c.env.DB, c.get("keyring"), principal, c.req.param("id"));
    return c.json(detail, 200);
  });

  routes.patch("/:id", requireScope("customers:write"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const body = await parseJson(c, updateCustomerSchema);
    const customer = await updateCustomer(
      c.env.DB,
      c.get("keyring"),
      c.env,
      principal,
      c.req.param("id"),
      body,
    );
    return c.json({ customer }, 200);
  });

  routes.get("/:id/tickets", requireScope("customers:read"), async (c) => {
    const principal = requirePrincipal(c);
    const result = await listCustomerTickets(
      c.env.DB,
      c.get("keyring"),
      principal,
      c.req.param("id"),
      {
        limit: c.req.query("limit"),
        cursor: c.req.query("cursor"),
      },
    );
    return c.json(result, 200);
  });

  routes.post("/:id/identities", requireScope("customers:write"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const body = await parseJson(c, addIdentitySchema);
    const identity = await addCustomerIdentity(
      c.env.DB,
      c.get("keyring"),
      c.env,
      principal,
      c.req.param("id"),
      body,
    );
    return c.json({ identity }, 201);
  });

  routes.patch(
    "/:id/identities/:identityId/primary",
    requireScope("customers:write"),
    async (c) => {
      const principal = requirePrincipal(c);
      await checkNativeRateLimit(
        c.env,
        "WRITE_RATE_LIMIT",
        `write:${principal.organizationId}:${principal.userId}`,
      );
      const result = await setPrimaryCustomerIdentity(
        c.env.DB,
        c.get("keyring"),
        c.env,
        principal,
        c.req.param("id"),
        c.req.param("identityId"),
      );
      return c.json(result, 200);
    },
  );

  routes.delete("/:id/identities/:identityId", requireScope("customers:write"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const result = await deleteCustomerIdentity(
      c.env.DB,
      principal,
      c.req.param("id"),
      c.req.param("identityId"),
    );
    return c.json({ ok: true, deletedId: result.deletedId }, 200);
  });

  routes.post("/:id/merge", requireRole("admin"), requireScope("customers:write"), async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `write:${principal.organizationId}:${principal.userId}`,
    );
    const body = await parseJson(c, mergeCustomerSchema);
    const result = await mergeCustomers(
      c.env.DB,
      c.get("keyring"),
      c.env,
      principal,
      c.req.param("id"),
      body.sourceCustomerId,
      {
        session: c.get("session"),
        requestId: c.get("requestId"),
      },
    );
    return c.json(result, 200);
  });

  return routes;
}
