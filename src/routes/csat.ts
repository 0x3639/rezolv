// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono } from "hono";
import { utf8Decode } from "../crypto";
import {
  buildRateLimitKey,
  checkD1RateLimit,
  nativeRateLimitMiddleware,
  type AppEnv,
} from "../middleware";
import { readBodyWithByteLimit } from "../repos";
import type { OutboundFetchOverrides } from "../security";
import { getCsatSurveyState, submitCsatSurvey } from "../services/csat";
import { PayloadTooLargeError, ValidationError } from "../shared/errors";

const CSAT_MAX_BODY_BYTES = 16 * 1024; // 16 KiB
const CSAT_D1_POST_RATE_LIMIT = 30;
const CSAT_D1_POST_WINDOW_MS = 15 * 60_000; // 15 minutes

export interface CsatRoutesDeps extends OutboundFetchOverrides {
  readonly nowMs?: () => number;
}

/** Reads the small JSON body of a public form post; an empty body stands for `{}`. */
async function readBoundedCsatBody(req: Request): Promise<unknown> {
  const bytes = await readBodyWithByteLimit(req.body, CSAT_MAX_BODY_BYTES).catch((err: unknown) => {
    throw err instanceof PayloadTooLargeError
      ? new PayloadTooLargeError(`CSAT payload exceeds the ${CSAT_MAX_BODY_BYTES}-byte limit.`)
      : err;
  });
  let parsed: unknown;
  try {
    parsed = JSON.parse(utf8Decode(bytes).trim() || "{}");
  } catch {
    throw new ValidationError("Request body must be valid JSON.");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new ValidationError("Request body must be a JSON object.");
  }
  return parsed;
}

/**
 * Public unauthenticated CSAT routes sub-app (mount at `/api/csat`):
 * - `GET /:token` (`PUBLIC_RATE_LIMIT`): link-scanner-safe read performing ZERO DB mutations
 *   and never exposing customer PII or comment text.
 * - `POST /:token` (`PUBLIC_RATE_LIMIT` + D1 rate limit, 16 KiB body cap): atomic two-phase
 *   submission (single-use rating + 15-minute write-once FLE-encrypted follow-up comment).
 */
export function createCsatRoutes(deps: CsatRoutesDeps = {}): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();
  const getNowMs = deps.nowMs ?? (() => Date.now());
  const publicLimit = (name: string) =>
    nativeRateLimitMiddleware("PUBLIC_RATE_LIMIT", (c) =>
      buildRateLimitKey(name, c.get("clientIp")),
    );

  routes.get("/:token", publicLimit("csat-get"), async (c) => {
    const token = c.req.param("token");
    return c.json(await getCsatSurveyState(c.env.DB, c.get("keyring"), token, getNowMs()), 200);
  });

  routes.post("/:token", publicLimit("csat-post"), async (c) => {
    const nowMs = getNowMs();
    await checkD1RateLimit(c.env.DB, {
      key: await buildRateLimitKey("csat-post-d1", c.get("clientIp")),
      limit: CSAT_D1_POST_RATE_LIMIT,
      windowMs: CSAT_D1_POST_WINDOW_MS,
      nowMs,
    });
    const result = await submitCsatSurvey(c.env.DB, c.get("keyring"), c.env, {
      token: c.req.param("token"),
      rawBody: await readBoundedCsatBody(c.req.raw),
      selfHosts: c.get("selfHosts"),
      waitUntil: c.get("waitUntil"),
      requestId: c.get("requestId"),
      nowMs,
      fetchFn: deps.fetchFn,
      dohFetchFn: deps.dohFetchFn,
      allowTestDomains: deps.allowTestDomains,
    });
    return c.json(result, 200);
  });

  return routes;
}
