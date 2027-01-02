// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { Env } from "../env";
import { stripTrailingDotsLinear } from "../security";
import { ERROR_CODES, ForbiddenError, ServiceMisconfiguredError } from "../shared/errors";

const TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const TURNSTILE_TIMEOUT_MS = 5_000;
const MAX_TURNSTILE_TOKEN_LENGTH = 4_096;

export type TurnstileEnv = Pick<
  Env,
  "TURNSTILE_SITE_KEY" | "TURNSTILE_SECRET_KEY" | "APP_URL" | "APP_ENV" | "DEPLOYMENT_MODE"
>;

export interface VerifyTurnstileInput {
  readonly token: string | null | undefined;
  readonly remoteIp?: string;
  readonly expectedAction: string;
  readonly fetchFn?: typeof fetch;
}

export interface VerifyTurnstileResult {
  readonly verified: true;
  readonly skipped: boolean;
  readonly hostname?: string;
  readonly action?: string;
}

function turnstileError(message: string): ForbiddenError {
  return new ForbiddenError(message, ERROR_CODES.TURNSTILE_FAILED);
}

/**
 * Checks whether Turnstile is active for the current environment.
 * Fails closed with `503 auth_misconfigured` if only one of `TURNSTILE_SITE_KEY` /
 * `TURNSTILE_SECRET_KEY` is configured, or if `multi_tenant` production lacks Turnstile.
 */
export function isTurnstileEnabled(env: TurnstileEnv): boolean {
  const hasSiteKey = Boolean(env.TURNSTILE_SITE_KEY?.trim());
  const hasSecretKey = Boolean(env.TURNSTILE_SECRET_KEY?.trim());

  if (hasSiteKey !== hasSecretKey) {
    throw new ServiceMisconfiguredError(
      "Both TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY must be configured together.",
      ERROR_CODES.AUTH_MISCONFIGURED,
    );
  }

  if (!hasSecretKey && env.DEPLOYMENT_MODE === "multi_tenant" && env.APP_ENV === "production") {
    throw new ServiceMisconfiguredError(
      "Turnstile keys are required in production multi-tenant mode.",
      ERROR_CODES.AUTH_MISCONFIGURED,
    );
  }

  return hasSecretKey;
}

function resolveExpectedHostname(env: TurnstileEnv): string {
  const host = stripTrailingDotsLinear(URL.parse(env.APP_URL ?? "")?.hostname ?? "");
  if (host.length === 0) {
    throw new ServiceMisconfiguredError(
      "Cannot verify Turnstile hostname without APP_URL.",
      ERROR_CODES.AUTH_MISCONFIGURED,
    );
  }
  return host;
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

  const expectedHostname = resolveExpectedHostname(env);
  const token = input.token?.trim() ?? "";
  if (token.length === 0 || token.length > MAX_TURNSTILE_TOKEN_LENGTH) {
    throw turnstileError("Bot verification challenge token is required.");
  }

  const fetchFn: typeof fetch = input.fetchFn ?? ((url, init) => fetch(url, init));
  const response = await fetchFn(TURNSTILE_VERIFY_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      secret: env.TURNSTILE_SECRET_KEY!.trim(),
      response: token,
      ...(input.remoteIp && input.remoteIp !== "unknown" ? { remoteip: input.remoteIp } : {}),
      idempotency_key: crypto.randomUUID(),
    }),
    signal: AbortSignal.timeout(TURNSTILE_TIMEOUT_MS),
  }).catch(() => {
    throw turnstileError("Turnstile verification request failed.");
  });

  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    throw turnstileError("Turnstile verification service returned an error.");
  }

  const body: { success?: unknown; hostname?: unknown; action?: unknown } | null = await response
    .json<Record<string, unknown>>()
    .catch(() => null);
  if (body?.success !== true) {
    throw turnstileError("Turnstile challenge verification failed.");
  }

  const hostname = stripTrailingDotsLinear(
    String(body.hostname ?? "")
      .trim()
      .toLowerCase(),
  );
  if (hostname !== expectedHostname) {
    throw turnstileError("Turnstile challenge hostname mismatch.");
  }

  const action = String(body.action ?? "").trim();
  if (action !== input.expectedAction) {
    throw turnstileError("Turnstile challenge action mismatch.");
  }

  return { verified: true, skipped: false, hostname, action };
}
