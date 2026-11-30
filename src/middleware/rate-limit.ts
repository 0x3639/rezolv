// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { Context, MiddlewareHandler } from "hono";
import { encodeBase64Url, utf8Encode } from "../crypto";
import type { Env } from "../env";
import { RateLimitedError, ServiceMisconfiguredError, ValidationError } from "../shared/errors";
import type { AppEnv } from "./types";

export type RateLimitBindingName =
  "AUTH_RATE_LIMIT" | "AUTH_STRICT_RATE_LIMIT" | "WRITE_RATE_LIMIT" | "PUBLIC_RATE_LIMIT";

export const NATIVE_RATE_LIMIT_PERIOD_SEC: Readonly<Record<RateLimitBindingName, number>> = {
  AUTH_RATE_LIMIT: 60,
  AUTH_STRICT_RATE_LIMIT: 60,
  WRITE_RATE_LIMIT: 60,
  PUBLIC_RATE_LIMIT: 60,
};

export const NEGATIVE_AUTH_CACHE_MAX_ENTRIES = 500;
export const NEGATIVE_AUTH_CACHE_TTL_MS = 15_000;

/**
 * Normalizes and SHA-256-hashes a rate-limit identifier (IP, email, etc.) so plaintext PII
 * never enters D1 `rate_limit_counters.key` or platform rate-limit keys.
 */
export async function hashRateLimitPart(raw: string): Promise<string> {
  const normalized = raw.trim().normalize("NFKC").toLowerCase();
  const digest = await crypto.subtle.digest("SHA-256", utf8Encode(normalized));
  // 16 bytes (128 bits) -> 22 base64url chars: compact and collision-resistant for throttling keys.
  return encodeBase64Url(new Uint8Array(digest).subarray(0, 16));
}

/**
 * Builds a collision-resistant, PII-free rate-limit key `<prefix>:<hash1>[:<hash2>...]`.
 */
export async function buildRateLimitKey(prefix: string, ...rawParts: string[]): Promise<string> {
  const hashed = await Promise.all(rawParts.map((part) => hashRateLimitPart(part)));
  return hashed.length === 0 ? prefix : `${prefix}:${hashed.join(":")}`;
}

/**
 * Checks one of the 4 native Cloudflare Workers Rate Limiting bindings.
 * Throws `RateLimitedError` (`429 rate_limited` with `Retry-After`) when throttled.
 */
export async function checkNativeRateLimit(
  env: Pick<Env, RateLimitBindingName>,
  bindingName: RateLimitBindingName,
  key: string,
  retryAfterSeconds: number = NATIVE_RATE_LIMIT_PERIOD_SEC[bindingName],
): Promise<void> {
  const limiter = env[bindingName];
  if (!limiter || typeof limiter.limit !== "function") {
    throw new ServiceMisconfiguredError(`Rate limit binding ${bindingName} is not configured.`);
  }
  const outcome = await limiter.limit({ key });
  if (!outcome.success) {
    throw new RateLimitedError(
      "Too many requests. Please try again shortly.",
      Math.max(1, Math.ceil(retryAfterSeconds)),
    );
  }
}

/**
 * Hono middleware factory applying a native Cloudflare Workers rate-limit binding.
 */
export function nativeRateLimitMiddleware(
  bindingName: RateLimitBindingName,
  keyResolver: (c: Context<AppEnv>) => string | Promise<string>,
  retryAfterSeconds?: number,
): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const key = await keyResolver(c);
    await checkNativeRateLimit(c.env, bindingName, key, retryAfterSeconds);
    await next();
  };
}

export interface D1RateLimitOptions {
  readonly key: string;
  readonly limit: number;
  readonly windowMs: number;
  readonly nowMs?: number;
  /** Defaults to `true`: throws `RateLimitedError` (429 with `Retry-After`) when exceeded. */
  readonly throwOnLimit?: boolean;
}

export interface D1RateLimitResult {
  readonly allowed: boolean;
  readonly count: number;
  readonly remaining: number;
  readonly resetAtMs: number;
  readonly retryAfterSec: number;
}

/**
 * Atomic D1-backed fixed-window rate limiter using `rate_limit_counters` for 15-minute and
 * daily windows (Spec 02 §4.4). Handles window rollover atomically inside a single SQL statement.
 */
export async function checkD1RateLimit(
  d1: D1Database,
  options: D1RateLimitOptions,
): Promise<D1RateLimitResult> {
  if (
    typeof options.key !== "string" ||
    options.key.trim().length === 0 ||
    options.key.length > 256
  ) {
    throw new ValidationError("Rate limit key must be a non-empty string up to 256 characters.");
  }
  if (!Number.isSafeInteger(options.limit) || options.limit < 1) {
    throw new ValidationError("Rate limit must be a positive integer.");
  }
  if (!Number.isSafeInteger(options.windowMs) || options.windowMs < 1_000) {
    throw new ValidationError("Rate limit windowMs must be an integer of at least 1000ms.");
  }

  const nowMs = options.nowMs ?? Date.now();
  const nextExpiresAt = nowMs + options.windowMs;

  const row = await d1
    .prepare(
      `INSERT INTO rate_limit_counters (key, window_start, count, expires_at)
       VALUES (?1, ?2, 1, ?3)
       ON CONFLICT(key) DO UPDATE SET
         window_start = CASE
           WHEN rate_limit_counters.expires_at <= ?2 THEN ?2
           ELSE rate_limit_counters.window_start
         END,
         count = CASE
           WHEN rate_limit_counters.expires_at <= ?2 THEN 1
           ELSE rate_limit_counters.count + 1
         END,
         expires_at = CASE
           WHEN rate_limit_counters.expires_at <= ?2 THEN ?3
           ELSE rate_limit_counters.expires_at
         END
       RETURNING window_start, count, expires_at`,
    )
    .bind(options.key, nowMs, nextExpiresAt)
    .first<{ window_start: number; count: number; expires_at: number }>();

  const count = row?.count ?? 1;
  const resetAtMs = row?.expires_at ?? nextExpiresAt;
  const allowed = count <= options.limit;
  const remaining = Math.max(0, options.limit - count);
  const retryAfterSec = Math.max(1, Math.ceil((resetAtMs - nowMs) / 1_000));

  if (!allowed && options.throwOnLimit !== false) {
    throw new RateLimitedError("Too many requests. Please try again later.", retryAfterSec);
  }

  return {
    allowed,
    count,
    remaining,
    resetAtMs,
    retryAfterSec,
  };
}

export interface NegativeAuthCacheOptions {
  readonly maxEntries?: number;
  readonly ttlMs?: number;
}

/**
 * Bounded per-isolate negative LRU cache (default: 500 entries, 15s TTL) for invalid API key
 * hashes so brute-force Bearer probes fail fast before hitting D1 (Spec 02 §4.4).
 */
export class NegativeAuthCache {
  private readonly entries = new Map<string, number>();
  private readonly maxEntries: number;
  private readonly ttlMs: number;

  constructor(options: NegativeAuthCacheOptions = {}) {
    this.maxEntries = options.maxEntries ?? NEGATIVE_AUTH_CACHE_MAX_ENTRIES;
    this.ttlMs = options.ttlMs ?? NEGATIVE_AUTH_CACHE_TTL_MS;
  }

  has(keyHash: string, nowMs: number = Date.now()): boolean {
    const expiresAt = this.entries.get(keyHash);
    if (expiresAt === undefined) {
      return false;
    }
    if (expiresAt <= nowMs) {
      this.entries.delete(keyHash);
      return false;
    }
    // Refresh LRU order
    this.entries.delete(keyHash);
    this.entries.set(keyHash, expiresAt);
    return true;
  }

  markInvalid(keyHash: string, nowMs: number = Date.now()): void {
    if (this.entries.has(keyHash)) {
      this.entries.delete(keyHash);
    } else if (this.entries.size >= this.maxEntries) {
      // First try evicting any expired entries; if still full, evict LRU oldest entry.
      for (const [k, exp] of this.entries) {
        if (exp <= nowMs) {
          this.entries.delete(k);
        }
        if (this.entries.size < this.maxEntries) {
          break;
        }
      }
      if (this.entries.size >= this.maxEntries) {
        const oldestKey = this.entries.keys().next().value;
        if (oldestKey !== undefined) {
          this.entries.delete(oldestKey);
        }
      }
    }
    this.entries.set(keyHash, nowMs + this.ttlMs);
  }

  delete(keyHash: string): void {
    this.entries.delete(keyHash);
  }

  clear(): void {
    this.entries.clear();
  }

  get size(): number {
    return this.entries.size;
  }
}

export const negativeApiKeyCache = new NegativeAuthCache({
  maxEntries: NEGATIVE_AUTH_CACHE_MAX_ENTRIES,
  ttlMs: NEGATIVE_AUTH_CACHE_TTL_MS,
});

export const throttledApiFailIpCache = new NegativeAuthCache({
  maxEntries: NEGATIVE_AUTH_CACHE_MAX_ENTRIES,
  ttlMs: NATIVE_RATE_LIMIT_PERIOD_SEC.AUTH_RATE_LIMIT * 1_000,
});

export function clearNegativeAuthCache(): void {
  negativeApiKeyCache.clear();
  throttledApiFailIpCache.clear();
}
