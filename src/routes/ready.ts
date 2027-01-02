// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono } from "hono";
import journal from "../../drizzle/migrations/meta/_journal.json";
import { assertMasterSecrets, timingSafeEqualStrings } from "../crypto";
import {
  checkNativeRateLimit,
  extractBearerToken,
  extractClientIp,
  type AppEnv,
} from "../middleware";
import { sanitizeLogPayload } from "../security";

export const READY_CACHE_TTL_MS = 30_000;

export const EXPECTED_MIGRATION_TAGS: readonly string[] = Object.freeze(
  journal.entries.map((entry) => entry.tag),
);

export interface ReadinessMigrationStatus {
  readonly ready: boolean;
  readonly migrationsApplied: number;
  readonly migrationsExpected: number;
  readonly missingMigrations: readonly string[];
}

let readinessCache = new WeakMap<
  D1Database,
  { readonly checkedAtMs: number; readonly status: ReadinessMigrationStatus }
>();

/**
 * Clears the 30-second per-isolate `/api/ready` migration verification cache (for tests).
 */
export function clearReadyProbeCache(): void {
  readinessCache = new WeakMap();
}

async function loadAppliedTags(d1: D1Database): Promise<ReadonlySet<string>> {
  try {
    const { results } = await d1
      .prepare("SELECT name FROM d1_migrations WHERE name IS NOT NULL")
      .all<{ name: string }>();
    return new Set(results.map((row) => row.name.trim().replace(/\.sql$/, "")));
  } catch (err: unknown) {
    console.warn(sanitizeLogPayload({ event: "ready_probe_migrations_query_failed", error: err }));
    return new Set();
  }
}

async function checkD1Migrations(d1: D1Database, nowMs: number): Promise<ReadinessMigrationStatus> {
  const cached = readinessCache.get(d1);
  if (cached && nowMs - cached.checkedAtMs < READY_CACHE_TTL_MS) {
    return cached.status;
  }

  const appliedTags = await loadAppliedTags(d1);
  const missingMigrations = EXPECTED_MIGRATION_TAGS.filter((tag) => !appliedTags.has(tag));
  const status: ReadinessMigrationStatus = {
    ready: missingMigrations.length === 0,
    migrationsApplied: EXPECTED_MIGRATION_TAGS.length - missingMigrations.length,
    migrationsExpected: EXPECTED_MIGRATION_TAGS.length,
    missingMigrations,
  };
  readinessCache.set(d1, { checkedAtMs: nowMs, status });
  return status;
}

function isAuthorizedForDetailedProbe(
  expectedTokenRaw: string | undefined,
  authorizationHeader: string | undefined,
): boolean {
  const expectedToken = expectedTokenRaw?.trim();
  const token = extractBearerToken(authorizationHeader)?.token;
  return expectedToken && token ? timingSafeEqualStrings(token, expectedToken) : false;
}

/**
 * Public readiness probe route (`GET /api/ready`, Spec 01 §2.5 / §4.1, Spec 02 §4.4):
 * - Protected by `PUBLIC_RATE_LIMIT` per client IP.
 * - Verifies `assertMasterSecrets(env)` and checks D1 `d1_migrations` against bundled
 *   `drizzle/migrations/meta/_journal.json` tags with a 30s per-isolate cache.
 * - Returns full diagnostic `{ ready, migrationsApplied, migrationsExpected, missingMigrations }`
 *   ONLY when `READY_PROBE_TOKEN` is configured AND matched in constant time via
 *   `Authorization: Bearer <token>`, returning minimal `{ ready }` otherwise.
 */
export function createReadyRoutes(): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  routes.get("/", async (c) => {
    const clientIp = c.get("clientIp") ?? extractClientIp(c.req, c.env.APP_ENV);
    await checkNativeRateLimit(c.env, "PUBLIC_RATE_LIMIT", `ready:${clientIp}`);

    // Defense-in-depth master secret validation (also enforced by top-level `secretsMiddleware`).
    assertMasterSecrets(c.env);

    const status = await checkD1Migrations(c.env.DB, Date.now());
    const includeDetails = isAuthorizedForDetailedProbe(
      c.env.READY_PROBE_TOKEN,
      c.req.header("authorization"),
    );
    return c.json(includeDetails ? status : { ready: status.ready }, status.ready ? 200 : 503);
  });

  return routes;
}
