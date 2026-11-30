// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import type { Env } from "../env";
import { AppError, ERROR_CODES } from "../shared/errors";
import { applySecurityHeaders } from "../shared/security-headers";

export interface AppVariables {
  requestId: string;
}

export interface AppEnv {
  Bindings: Env;
  Variables: AppVariables;
}

export type RouteRegistrar = (app: Hono<AppEnv>) => void;

const registeredRoutes: RouteRegistrar[] = [];

/**
 * Registers a route module to be mounted onto the canonical Worker Hono app.
 * Phase 3/4 modules call this or pass registrars directly into createApp().
 */
export function registerRoutes(registrar: RouteRegistrar): void {
  registeredRoutes.push(registrar);
}

export function createApp(extraRegistrars: readonly RouteRegistrar[] = []): Hono<AppEnv> {
  const app = new Hono<AppEnv>();

  // Post-next() mutable response wrapping guarantees headers are never lost on raw Response returns.
  app.use("*", async (c, next) => {
    const requestId = c.req.header("cf-ray") ?? crypto.randomUUID();
    c.set("requestId", requestId);
    await next();

    if (c.res.status === 101) {
      return;
    }

    const res = new Response(c.res.body, c.res);
    applySecurityHeaders(res.headers);
    res.headers.set("X-Request-Id", requestId);

    if (c.req.path.startsWith("/api/") && !res.headers.has("Cache-Control")) {
      res.headers.set("Cache-Control", "private, no-store");
    }

    c.res = res;
  });

  app.onError((err, c) => {
    const requestId = c.get("requestId") ?? crypto.randomUUID();
    if (err instanceof AppError) {
      const headers: Record<string, string> = {};
      if ("retryAfterSeconds" in err && typeof err.retryAfterSeconds === "number") {
        headers["Retry-After"] = String(Math.max(1, Math.ceil(err.retryAfterSeconds)));
      }
      return c.json(err.toEnvelope(requestId), err.status as ContentfulStatusCode, headers);
    }
    console.error({
      event: "unhandled_worker_error",
      requestId,
      message: err instanceof Error ? err.message : "unknown_error",
    });
    return c.json(
      {
        error: {
          code: ERROR_CODES.INTERNAL_ERROR,
          message: "An unexpected internal error occurred.",
          requestId,
        },
      },
      500,
    );
  });

  app.get("/api/health", (c) => {
    return c.json({ ok: true, service: "rezolv" }, 200);
  });

  for (const registrar of registeredRoutes) {
    registrar(app);
  }
  for (const registrar of extraRegistrars) {
    registrar(app);
  }

  app.notFound((c) => {
    const requestId = c.get("requestId") ?? crypto.randomUUID();
    return c.json(
      {
        error: {
          code: ERROR_CODES.NOT_FOUND,
          message: "Endpoint not found.",
          requestId,
        },
      },
      404,
    );
  });

  return app;
}

export const app = createApp();
