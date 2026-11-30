// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

export type { AppEnv, AppVariables, RequestWaitUntil, SessionRecord } from "./types";

export {
  extractClientIp,
  invalidateDeploymentHostsCache,
  loadDeploymentHosts,
  loadSelfHosts,
  secretsMiddleware,
} from "./secrets";

export {
  assertSameOrigin,
  DEFAULT_HELP_CENTER_CACHE_CONTROL,
  isLoopbackHostname,
  securityHeadersMiddleware,
  setPublicCacheControl,
  verifySameOrigin,
  type SameOriginCheckResult,
} from "./security-headers";

export {
  buildRateLimitKey,
  checkD1RateLimit,
  checkNativeRateLimit,
  clearNegativeAuthCache,
  hashRateLimitPart,
  NATIVE_RATE_LIMIT_PERIOD_SEC,
  nativeRateLimitMiddleware,
  NEGATIVE_AUTH_CACHE_MAX_ENTRIES,
  NEGATIVE_AUTH_CACHE_TTL_MS,
  negativeApiKeyCache,
  NegativeAuthCache,
  throttledApiFailIpCache,
  type D1RateLimitOptions,
  type D1RateLimitResult,
  type NegativeAuthCacheOptions,
  type RateLimitBindingName,
} from "./rate-limit";

export {
  API_KEY_LAST_USED_THROTTLE_MS,
  assertAuthorized,
  clearSessionCookies,
  CSRF_COOKIE_DEV,
  CSRF_COOKIE_HOST,
  extractBearerToken,
  normalizeAuthzInboxId,
  parseCookies,
  requireDualAuth,
  requireLiveMembership,
  requireMcpAuth,
  requireOp,
  requirePrincipal,
  requireRole,
  requireScope,
  requireSession,
  requireSessionAuth,
  resolveCookieConfig,
  ROLE_SCOPES,
  SESSION_COOKIE_DEV,
  SESSION_COOKIE_HOST,
  SESSION_LAST_SEEN_THROTTLE_MS,
  setSessionCookies,
  UNASSIGNED_INBOX_SENTINEL,
  type AssertAuthorizedOptions,
  type ClearSessionCookiesOptions,
  type CookieConfig,
  type ExtractedBearer,
  type ResourceResolver,
  type SetSessionCookiesOptions,
} from "./auth";

export {
  isTurnstileEnabled,
  TURNSTILE_TIMEOUT_MS,
  TURNSTILE_VERIFY_URL,
  verifyTurnstile,
  type TurnstileEnv,
  type VerifyTurnstileInput,
  type VerifyTurnstileResult,
} from "./turnstile";
