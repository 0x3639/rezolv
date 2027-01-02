// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type MiddlewareHandler } from "hono";
import * as z from "zod";
import { requirePrincipal, requireRole, requireScope, type AppEnv } from "../middleware";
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
import { parseJson, writeLimit } from "./helpers";

const createCustomerSchema = z
  .object({
    name: z.string().trim().min(1).max(200),
    email: z.string().trim().email().max(320),
    company: z.string().trim().max(200).nullable().optional(),
    phone: z.string().trim().max(64).nullable().optional(),
    notes: z.string().max(10_000).nullable().optional(),
  })
  .strict();

const updateCustomerSchema = createCustomerSchema.partial();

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

/**
 * Mountable customer directory, multi-identity & atomic merge sub-app.
 * Mounts cleanly on both `/api/customers` (`requireSessionAuth`) and `/api/v1/customers` (`requireDualAuth`).
 */
export function createCustomersRoutes(authGuard: MiddlewareHandler<AppEnv>): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.use("*", authGuard);

  const canRead = requireScope("customers:read");
  const canWrite = requireScope("customers:write");

  routes.get("/", canRead, async (c) => {
    const result = await listCustomers(c.env.DB, c.get("keyring"), c.env, requirePrincipal(c), {
      search: c.req.query("search") ?? c.req.query("q"),
      limit: c.req.query("limit"),
      cursor: c.req.query("cursor"),
    });
    return c.json(result, 200);
  });

  routes.post("/", canWrite, writeLimit(), async (c) => {
    const customer = await createCustomer(
      c.env.DB,
      c.get("keyring"),
      c.env,
      requirePrincipal(c),
      await parseJson(c, createCustomerSchema),
    );
    return c.json({ customer }, 201);
  });

  routes.get("/:id", canRead, async (c) => {
    const detail = await getCustomerById(
      c.env.DB,
      c.get("keyring"),
      requirePrincipal(c),
      c.req.param("id"),
    );
    return c.json(detail, 200);
  });

  routes.patch("/:id", canWrite, writeLimit(), async (c) => {
    const customer = await updateCustomer(
      c.env.DB,
      c.get("keyring"),
      c.env,
      requirePrincipal(c),
      c.req.param("id"),
      await parseJson(c, updateCustomerSchema),
    );
    return c.json({ customer }, 200);
  });

  routes.get("/:id/tickets", canRead, async (c) => {
    const result = await listCustomerTickets(
      c.env.DB,
      c.get("keyring"),
      requirePrincipal(c),
      c.req.param("id"),
      { limit: c.req.query("limit"), cursor: c.req.query("cursor") },
    );
    return c.json(result, 200);
  });

  routes.post("/:id/identities", canWrite, writeLimit(), async (c) => {
    const identity = await addCustomerIdentity(
      c.env.DB,
      c.get("keyring"),
      c.env,
      requirePrincipal(c),
      c.req.param("id"),
      await parseJson(c, addIdentitySchema),
    );
    return c.json({ identity }, 201);
  });

  routes.patch("/:id/identities/:identityId/primary", canWrite, writeLimit(), async (c) => {
    const result = await setPrimaryCustomerIdentity(
      c.env.DB,
      c.get("keyring"),
      c.env,
      requirePrincipal(c),
      c.req.param("id"),
      c.req.param("identityId"),
    );
    return c.json(result, 200);
  });

  routes.delete("/:id/identities/:identityId", canWrite, writeLimit(), async (c) => {
    const { deletedId } = await deleteCustomerIdentity(
      c.env.DB,
      requirePrincipal(c),
      c.req.param("id"),
      c.req.param("identityId"),
    );
    return c.json({ ok: true, deletedId }, 200);
  });

  routes.post("/:id/merge", requireRole("admin"), canWrite, writeLimit(), async (c) => {
    const { sourceCustomerId } = await parseJson(c, mergeCustomerSchema);
    const result = await mergeCustomers(
      c.env.DB,
      c.get("keyring"),
      c.env,
      requirePrincipal(c),
      c.req.param("id"),
      sourceCustomerId,
      { session: c.get("session"), requestId: c.get("requestId") },
    );
    return c.json(result, 200);
  });

  return routes;
}
