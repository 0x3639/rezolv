// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { Context, MiddlewareHandler } from "hono";
import type * as z from "zod";
import { nativeRateLimitMiddleware, requirePrincipal, type AppEnv } from "../middleware";
import { resolveActorLabel } from "../repos/shared";
import { ValidationError } from "../shared/errors";
import type { Principal } from "../shared/types";

/** Reads a JSON request body, mapping malformed JSON to `400 validation_error`. */
export async function readJson(c: Context<AppEnv>): Promise<unknown> {
  try {
    return await c.req.json();
  } catch {
    throw new ValidationError("Request body must be valid JSON.");
  }
}

/** Reads and validates a JSON request body against `schema`. */
export async function parseJson<T>(c: Context<AppEnv>, schema: z.ZodType<T>): Promise<T> {
  return schema.parse(await readJson(c));
}

export interface ActorContext {
  readonly principal: Principal;
  readonly actorLabel: string;
  readonly requestId: string;
}

/** Actor fields recorded with activity logs for the authenticated caller. */
export function buildActor(c: Context<AppEnv>): ActorContext {
  const principal = requirePrincipal(c);
  return {
    principal,
    actorLabel: resolveActorLabel(principal, c.get("session")),
    requestId: c.get("requestId"),
  };
}

/** Per-user write throttle; mount after the auth guard and any role / scope checks. */
export function writeLimit(prefix = "write"): MiddlewareHandler<AppEnv> {
  return nativeRateLimitMiddleware("WRITE_RATE_LIMIT", (c) => {
    const { organizationId, userId } = requirePrincipal(c);
    return `${prefix}:${organizationId}:${userId}`;
  });
}
