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
import { CSAT_MAX_BODY_BYTES, getCsatSurveyState, submitCsatSurvey } from "../services/csat";
import { PayloadTooLargeError, ValidationError } from "../shared/errors";

export const CSAT_D1_POST_RATE_LIMIT = 30;
export const CSAT_D1_POST_WINDOW_MS = 15 * 60_000; // 15 minutes

export interface CsatRoutesDeps {
  readonly nowMs?: () => number;
  readonly fetchFn?: typeof fetch;
  readonly dohFetchFn?: typeof fetch;
  readonly allowTestDomains?: boolean;
}

async function readBoundedCsatBody(req: Request): Promise<unknown> {
  const contentLength = req.headers.get("content-length");
  if (contentLength !== null) {
    const declared = Number(contentLength);
    if (Number.isFinite(declared) && declared > CSAT_MAX_BODY_BYTES) {
      throw new PayloadTooLargeError(`CSAT payload exceeds the ${CSAT_MAX_BODY_BYTES}-byte limit.`);
    }
  }

  let rawBytes: Uint8Array<ArrayBuffer>;
  try {
    rawBytes = await readBodyWithByteLimit(req.body, CSAT_MAX_BODY_BYTES);
  } catch (err: unknown) {
    if (err instanceof PayloadTooLargeError) {
      throw new PayloadTooLargeError(`CSAT payload exceeds the ${CSAT_MAX_BODY_BYTES}-byte limit.`);
    }
    throw err;
  }

  const text = utf8Decode(rawBytes).trim();
  if (text.length === 0) {
    return {};
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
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

  routes.get(
    "/:token",
    nativeRateLimitMiddleware("PUBLIC_RATE_LIMIT", (c) =>
      buildRateLimitKey("csat-get", c.get("clientIp")),
    ),
    async (c) => {
      const token = c.req.param("token");
      const state = await getCsatSurveyState(c.env.DB, c.get("keyring"), token, getNowMs());
      return c.json(state, 200);
    },
  );

  routes.post(
    "/:token",
    nativeRateLimitMiddleware("PUBLIC_RATE_LIMIT", (c) =>
      buildRateLimitKey("csat-post", c.get("clientIp")),
    ),
    async (c) => {
      const nowMs = getNowMs();
      const d1Key = await buildRateLimitKey("csat-post-d1", c.get("clientIp"));
      await checkD1RateLimit(c.env.DB, {
        key: d1Key,
        limit: CSAT_D1_POST_RATE_LIMIT,
        windowMs: CSAT_D1_POST_WINDOW_MS,
        nowMs,
      });

      const rawBody = await readBoundedCsatBody(c.req.raw);
      const token = c.req.param("token");
      const result = await submitCsatSurvey(c.env.DB, c.get("keyring"), c.env, {
        token,
        rawBody,
        selfHosts: c.get("selfHosts"),
        waitUntil: c.get("waitUntil"),
        requestId: c.get("requestId"),
        nowMs,
        fetchFn: deps.fetchFn,
        dohFetchFn: deps.dohFetchFn,
        allowTestDomains: deps.allowTestDomains,
      });

      return c.json(result, 200);
    },
  );

  return routes;
}
