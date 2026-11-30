// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { Env } from "../env";
import { stripTrailingDotsLinear } from "../security";
import { ERROR_CODES, ForbiddenError, ServiceMisconfiguredError } from "../shared/errors";

export const TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
export const TURNSTILE_TIMEOUT_MS = 5_000;
const MAX_TURNSTILE_TOKEN_LENGTH = 4_096;

export type TurnstileEnv = Pick<
  Env,
  "TURNSTILE_SITE_KEY" | "TURNSTILE_SECRET_KEY" | "APP_URL" | "APP_ENV" | "DEPLOYMENT_MODE"
>;

export interface VerifyTurnstileInput {
  readonly token: string | null | undefined;
  readonly remoteIp?: string;
  readonly expectedAction: string;
  readonly expectedHostname?: string;
  readonly fetchFn?: typeof fetch;
}

export interface VerifyTurnstileResult {
  readonly verified: true;
  readonly skipped: boolean;
  readonly hostname?: string;
  readonly action?: string;
}

interface TurnstileSiteverifyResponse {
  readonly success?: unknown;
  readonly hostname?: unknown;
  readonly action?: unknown;
  readonly "error-codes"?: unknown;
}

function isNonEmptySecret(value: string | undefined): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

/**
 * Checks whether Turnstile is active for the current environment.
 * Fails closed with `503 auth_misconfigured` if only one of `TURNSTILE_SITE_KEY` /
 * `TURNSTILE_SECRET_KEY` is configured, or if `multi_tenant` production lacks Turnstile.
 */
export function isTurnstileEnabled(env: TurnstileEnv): boolean {
  const hasSiteKey = isNonEmptySecret(env.TURNSTILE_SITE_KEY);
  const hasSecretKey = isNonEmptySecret(env.TURNSTILE_SECRET_KEY);

  if (hasSiteKey !== hasSecretKey) {
    throw new ServiceMisconfiguredError(
      "Both TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY must be configured together.",
      ERROR_CODES.AUTH_MISCONFIGURED,
    );
  }

  if (!hasSecretKey) {
    if (env.DEPLOYMENT_MODE === "multi_tenant" && env.APP_ENV === "production") {
      throw new ServiceMisconfiguredError(
        "Turnstile keys are required in production multi-tenant mode.",
        ERROR_CODES.AUTH_MISCONFIGURED,
      );
    }
    return false;
  }

  return true;
}

function resolveExpectedHostname(env: TurnstileEnv, explicit?: string): string {
  if (typeof explicit === "string" && explicit.trim().length > 0) {
    return stripTrailingDotsLinear(explicit.trim().toLowerCase());
  }
  if (typeof env.APP_URL === "string" && env.APP_URL.trim().length > 0) {
    try {
      const host = new URL(env.APP_URL).hostname.toLowerCase();
      const stripped = stripTrailingDotsLinear(host);
      if (stripped.length > 0) {
        return stripped;
      }
    } catch {
      // Fall through to misconfiguration error below.
    }
  }
  throw new ServiceMisconfiguredError(
    "Cannot verify Turnstile hostname without APP_URL or explicit expectedHostname.",
    ERROR_CODES.AUTH_MISCONFIGURED,
  );
}

/**
 * Verifies a Cloudflare Turnstile token before DB lookups or PBKDF2 execution (Spec 02 §2.3).
 * Verifies `response.ok`, `body.success === true`, canonical `body.hostname`, and `body.action`.
 * Fails closed when `TURNSTILE_SECRET_KEY` is configured; skips cleanly when unset in dev/test.
 */
export async function verifyTurnstile(
  env: TurnstileEnv,
  input: VerifyTurnstileInput,
): Promise<VerifyTurnstileResult> {
  if (!isTurnstileEnabled(env)) {
    return { verified: true, skipped: true };
  }

  const secretKey = env.TURNSTILE_SECRET_KEY!.trim();
  const expectedHostname = resolveExpectedHostname(env, input.expectedHostname);

  if (
    typeof input.token !== "string" ||
    input.token.trim().length === 0 ||
    input.token.length > MAX_TURNSTILE_TOKEN_LENGTH
  ) {
    throw new ForbiddenError(
      "Bot verification challenge token is required.",
      ERROR_CODES.TURNSTILE_FAILED,
    );
  }

  const fetchFn: typeof fetch = input.fetchFn ?? ((url, init) => fetch(url, init));
  let response: Response;
  try {
    response = await fetchFn(TURNSTILE_VERIFY_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        secret: secretKey,
        response: input.token.trim(),
        ...(input.remoteIp && input.remoteIp !== "unknown" ? { remoteip: input.remoteIp } : {}),
        idempotency_key: crypto.randomUUID(),
      }),
      signal: AbortSignal.timeout(TURNSTILE_TIMEOUT_MS),
    });
  } catch {
    throw new ForbiddenError(
      "Turnstile verification request failed.",
      ERROR_CODES.TURNSTILE_FAILED,
    );
  }

  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    throw new ForbiddenError(
      "Turnstile verification service returned an error.",
      ERROR_CODES.TURNSTILE_FAILED,
    );
  }

  let body: TurnstileSiteverifyResponse;
  try {
    body = (await response.json()) as TurnstileSiteverifyResponse;
  } catch {
    throw new ForbiddenError(
      "Turnstile verification returned an invalid response.",
      ERROR_CODES.TURNSTILE_FAILED,
    );
  }

  if (body.success !== true) {
    throw new ForbiddenError(
      "Turnstile challenge verification failed.",
      ERROR_CODES.TURNSTILE_FAILED,
    );
  }

  const actualHostname =
    typeof body.hostname === "string"
      ? stripTrailingDotsLinear(body.hostname.trim().toLowerCase())
      : "";
  if (actualHostname !== expectedHostname) {
    throw new ForbiddenError(
      "Turnstile challenge hostname mismatch.",
      ERROR_CODES.TURNSTILE_FAILED,
    );
  }

  const actualAction = typeof body.action === "string" ? body.action.trim() : "";
  if (actualAction !== input.expectedAction) {
    throw new ForbiddenError("Turnstile challenge action mismatch.", ERROR_CODES.TURNSTILE_FAILED);
  }

  return {
    verified: true,
    skipped: false,
    hostname: actualHostname,
    action: actualAction,
  };
}
