// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { ValidationError } from "../shared/errors";
import { CSAT_RATINGS, type CsatRating } from "../shared/types";
import {
  concatBytes,
  decodeBase64Url,
  decodeHex,
  encodeBase32,
  encodeBase64Url,
  encodeHex,
  timingSafeEqualBytes,
  timingSafeEqualStrings,
  toArrayBufferBytes,
  utf8Decode,
  utf8Encode,
} from "./encoding";
import type { Keyring } from "./keys";

export const API_KEY_PREFIX = "rzv_live_";
export const CSAT_DEFAULT_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 days
export const WEBHOOK_SIGNATURE_TOLERANCE_SECONDS = 300; // +/- 5 minutes

const SESSION_TOKEN_BYTES = 32; // 256 bits -> 43 base64url chars
const CSRF_TOKEN_BYTES = 32; // 256 bits -> 43 base64url chars
const ONE_TIME_TOKEN_BYTES = 32; // 256 bits -> 43 base64url chars
const API_KEY_RANDOM_BYTES = 24; // 192 bits -> exact 32 base64url chars
const API_KEY_DISPLAY_SUFFIX_CHARS = 4;
const HMAC_SHA256_BYTES = 32;
const REPLY_TO_TAG_BYTES = 10; // 80 bits -> exact 16 lowercase base32 chars

const API_KEY_REGEX = /^rzv_live_[A-Za-z0-9_-]{32}$/;
const SAFE_TOKEN_ID_REGEX = /^[A-Za-z0-9_-]{1,128}$/;
const POSITIVE_INT_REGEX = /^[1-9][0-9]{0,14}$/;
const NON_NEGATIVE_INT_REGEX = /^(?:0|[1-9][0-9]{0,14})$/;
const REPLY_TO_TAG_REGEX = /^[a-z2-7]{16}$/;
const LOWER_HEX_64_REGEX = /^[0-9a-f]{64}$/;
const MAX_WEBHOOK_V1_SIGNATURES = 8;

const VALID_CSAT_RATINGS = new Set<number>(CSAT_RATINGS);

function randomBase64Url(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return encodeBase64Url(bytes);
}

async function hmacSha256(key: CryptoKey, data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const mac = await crypto.subtle.sign("HMAC", key, toArrayBufferBytes(data));
  return new Uint8Array(mac);
}

function assertNonEmptyString(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new ValidationError(`${fieldName} must be a non-empty string.`);
  }
  return value;
}

// --- Session, CSRF, API Key & Invite/Reset Tokens ---

/**
 * Generates a 256-bit URL-safe session token.
 */
export function generateSessionToken(): string {
  return randomBase64Url(SESSION_TOKEN_BYTES);
}

/**
 * Computes the domain-separated HMAC-SHA-256 hash of a session token (`rezolv:session-token:v1`).
 */
export async function hashSessionToken(keyring: Keyring, rawToken: string): Promise<string> {
  assertNonEmptyString(rawToken, "rawToken");
  const key = await keyring.getSessionTokenKey();
  return encodeBase64Url(await hmacSha256(key, utf8Encode(rawToken)));
}

/**
 * Generates a 256-bit URL-safe CSRF token.
 */
export function generateCsrfToken(): string {
  return randomBase64Url(CSRF_TOKEN_BYTES);
}

/**
 * Computes the domain-separated HMAC-SHA-256 hash of a CSRF token (`rezolv:csrf-token:v1`).
 */
export async function hashCsrfToken(keyring: Keyring, rawToken: string): Promise<string> {
  assertNonEmptyString(rawToken, "rawToken");
  const key = await keyring.getCsrfTokenKey();
  return encodeBase64Url(await hmacSha256(key, utf8Encode(rawToken)));
}

/**
 * Generates a capability-scoped API key in canonical format `rzv_live_<32-char-base64url>` (192-bit secret).
 */
export function generateApiKey(): string {
  return `${API_KEY_PREFIX}${randomBase64Url(API_KEY_RANDOM_BYTES)}`;
}

/**
 * Returns true if `value` matches the canonical `rzv_live_<32-b64url>` API key format.
 */
export function isApiKeyFormat(value: unknown): value is string {
  return typeof value === "string" && API_KEY_REGEX.test(value);
}

/**
 * Safely extracts the non-secret display prefix (`rzv_live_` + first 4 random characters).
 * Rejects malformed keys with `ValidationError`.
 */
export function extractApiKeyPrefix(rawApiKey: string): string {
  if (!isApiKeyFormat(rawApiKey)) {
    throw new ValidationError("API key does not match canonical rzv_live_ format.");
  }
  return rawApiKey.slice(0, API_KEY_PREFIX.length + API_KEY_DISPLAY_SUFFIX_CHARS);
}

/**
 * Computes the domain-separated HMAC-SHA-256 hash of an API key (`rezolv:api-key:v1`).
 */
export async function hashApiKey(keyring: Keyring, rawApiKey: string): Promise<string> {
  assertNonEmptyString(rawApiKey, "rawApiKey");
  const key = await keyring.getApiKeyHashKey();
  return encodeBase64Url(await hmacSha256(key, utf8Encode(rawApiKey)));
}

/**
 * Generates a 256-bit URL-safe one-time token for invitations or password resets.
 */
export function generateOneTimeToken(): string {
  return randomBase64Url(ONE_TIME_TOKEN_BYTES);
}

export type OneTimeTokenPurpose = "invite" | "reset";

/**
 * Computes the purpose-bound HMAC-SHA-256 hash of an invite or password-reset token
 * (`HMAC-SHA-256(authTokenKey, "<purpose>:<rawToken>")`).
 */
export async function hashInviteOrResetToken(
  keyring: Keyring,
  purpose: OneTimeTokenPurpose,
  rawToken: string,
): Promise<string> {
  if (purpose !== "invite" && purpose !== "reset") {
    throw new ValidationError('Token purpose must be "invite" or "reset".');
  }
  assertNonEmptyString(rawToken, "rawToken");
  const key = await keyring.getAuthTokenKey();
  return encodeBase64Url(await hmacSha256(key, utf8Encode(`${purpose}:${rawToken}`)));
}

// --- Signed Attachment Upload Intent Tokens ---

export interface UploadIntentPayload {
  readonly intentId: string;
  readonly organizationId: string;
  readonly ticketId: string;
  readonly userId: string;
  readonly objectKey: string;
  readonly expiresAt: number; // Unix timestamp in milliseconds
}

const UPLOAD_INTENT_TOKEN_VERSION = 1;

/**
 * Signs an attachment upload intent token binding `intentId`, `organizationId`, `ticketId`,
 * `userId`, `objectKey`, and `expiresAt` (ms) using `uploadIntentKey`.
 */
export async function signUploadIntentToken(
  keyring: Keyring,
  payload: UploadIntentPayload,
): Promise<string> {
  assertNonEmptyString(payload.intentId, "intentId");
  assertNonEmptyString(payload.organizationId, "organizationId");
  assertNonEmptyString(payload.ticketId, "ticketId");
  assertNonEmptyString(payload.userId, "userId");
  assertNonEmptyString(payload.objectKey, "objectKey");
  if (!Number.isSafeInteger(payload.expiresAt) || payload.expiresAt <= 0) {
    throw new ValidationError("expiresAt must be a positive integer timestamp.");
  }

  const encodedPayload = encodeBase64Url(
    utf8Encode(
      JSON.stringify([
        UPLOAD_INTENT_TOKEN_VERSION,
        payload.intentId,
        payload.organizationId,
        payload.ticketId,
        payload.userId,
        payload.objectKey,
        payload.expiresAt,
      ]),
    ),
  );
  const key = await keyring.getUploadIntentKey();
  const sig = encodeBase64Url(await hmacSha256(key, utf8Encode(encodedPayload)));
  return `${encodedPayload}.${sig}`;
}

/**
 * Verifies a signed attachment upload intent token in constant time and enforces expiration.
 * Returns the verified payload or `null` if malformed, tampered, or expired.
 */
export async function verifyUploadIntentToken(
  keyring: Keyring,
  token: string,
  nowMs: number = Date.now(),
): Promise<UploadIntentPayload | null> {
  if (typeof token !== "string" || !Number.isFinite(nowMs)) {
    return null;
  }
  const parts = token.split(".");
  if (parts.length !== 2) {
    return null;
  }
  const [encodedPayload, sigB64] = parts as [string, string];
  if (encodedPayload.length === 0 || sigB64.length === 0) {
    return null;
  }

  let presentedSig: Uint8Array<ArrayBuffer>;
  try {
    presentedSig = decodeBase64Url(sigB64);
  } catch {
    return null;
  }
  if (presentedSig.byteLength !== HMAC_SHA256_BYTES) {
    return null;
  }

  const key = await keyring.getUploadIntentKey();
  const expectedSig = await hmacSha256(key, utf8Encode(encodedPayload));
  if (!timingSafeEqualBytes(presentedSig, expectedSig)) {
    return null;
  }

  let decoded: unknown;
  try {
    decoded = JSON.parse(utf8Decode(decodeBase64Url(encodedPayload)));
  } catch {
    return null;
  }

  if (!Array.isArray(decoded) || decoded.length !== 7) {
    return null;
  }

  const [version, intentId, organizationId, ticketId, userId, objectKey, expiresAt] = decoded as [
    unknown,
    unknown,
    unknown,
    unknown,
    unknown,
    unknown,
    unknown,
  ];
  if (
    version !== UPLOAD_INTENT_TOKEN_VERSION ||
    typeof intentId !== "string" ||
    intentId.length === 0 ||
    typeof organizationId !== "string" ||
    organizationId.length === 0 ||
    typeof ticketId !== "string" ||
    ticketId.length === 0 ||
    typeof userId !== "string" ||
    userId.length === 0 ||
    typeof objectKey !== "string" ||
    objectKey.length === 0 ||
    typeof expiresAt !== "number" ||
    !Number.isSafeInteger(expiresAt) ||
    expiresAt <= 0
  ) {
    return null;
  }

  if (nowMs >= expiresAt) {
    return null;
  }

  return {
    intentId,
    organizationId,
    ticketId,
    userId,
    objectKey,
    expiresAt,
  };
}

// --- Signed Expirable CSAT Tokens ---

export interface SignCsatTokenInput {
  readonly ticketId: string;
  readonly rating: CsatRating;
  readonly expiresAtSec?: number;
  readonly ttlSeconds?: number;
  readonly nowSec?: number;
}

export interface CsatTokenPayload {
  readonly ticketId: string;
  readonly rating: CsatRating;
  readonly expiresAtSec: number;
}

/**
 * Signs a CSAT survey token in canonical format `<ticketId>.<rating>.<exp>.<sig>`
 * with a default 30-day TTL and strict rating validation (`1 | 3 | 5`).
 */
export async function signCsatToken(keyring: Keyring, input: SignCsatTokenInput): Promise<string> {
  if (typeof input.ticketId !== "string" || !SAFE_TOKEN_ID_REGEX.test(input.ticketId)) {
    throw new ValidationError("CSAT ticketId must match safe identifier characters.");
  }
  if (typeof input.rating !== "number" || !VALID_CSAT_RATINGS.has(input.rating)) {
    throw new ValidationError("CSAT rating must be one of 1, 3, or 5.");
  }

  let expiresAtSec: number;
  if (input.expiresAtSec !== undefined) {
    expiresAtSec = input.expiresAtSec;
  } else {
    const baseNowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
    const ttlSeconds = input.ttlSeconds ?? CSAT_DEFAULT_TTL_SECONDS;
    if (!Number.isFinite(baseNowSec) || !Number.isSafeInteger(ttlSeconds) || ttlSeconds <= 0) {
      throw new ValidationError("Invalid CSAT token TTL or timestamp.");
    }
    expiresAtSec = Math.floor(baseNowSec) + ttlSeconds;
  }

  if (!Number.isSafeInteger(expiresAtSec) || expiresAtSec <= 0) {
    throw new ValidationError("CSAT expiresAtSec must be a positive integer Unix timestamp.");
  }

  const signingInput = `${input.ticketId}.${input.rating}.${expiresAtSec}`;
  const key = await keyring.getCsatTokenKey();
  const sig = encodeBase64Url(await hmacSha256(key, utf8Encode(signingInput)));
  return `${signingInput}.${sig}`;
}

/**
 * Verifies a `<ticketId>.<rating>.<exp>.<sig>` CSAT token in constant time, validating
 * rating ∈ `{1, 3, 5}` and expiry (`nowSec < expiresAtSec`). Returns `null` on any failure.
 */
export async function verifyCsatToken(
  keyring: Keyring,
  token: string,
  nowSec: number = Math.floor(Date.now() / 1000),
): Promise<CsatTokenPayload | null> {
  if (typeof token !== "string" || !Number.isFinite(nowSec)) {
    return null;
  }
  const parts = token.split(".");
  if (parts.length !== 4) {
    return null;
  }
  const [ticketId, ratingStr, expStr, sigB64] = parts as [string, string, string, string];
  if (!SAFE_TOKEN_ID_REGEX.test(ticketId)) {
    return null;
  }
  if (ratingStr !== "1" && ratingStr !== "3" && ratingStr !== "5") {
    return null;
  }
  if (!POSITIVE_INT_REGEX.test(expStr)) {
    return null;
  }

  let presentedSig: Uint8Array<ArrayBuffer>;
  try {
    presentedSig = decodeBase64Url(sigB64);
  } catch {
    return null;
  }
  if (presentedSig.byteLength !== HMAC_SHA256_BYTES) {
    return null;
  }

  const signingInput = `${ticketId}.${ratingStr}.${expStr}`;
  const key = await keyring.getCsatTokenKey();
  const expectedSig = await hmacSha256(key, utf8Encode(signingInput));
  if (!timingSafeEqualBytes(presentedSig, expectedSig)) {
    return null;
  }

  const expiresAtSec = Number(expStr);
  if (!Number.isSafeInteger(expiresAtSec) || nowSec >= expiresAtSec) {
    return null;
  }

  return {
    ticketId,
    rating: Number(ratingStr) as CsatRating,
    expiresAtSec,
  };
}

// --- Signed 80-Bit Base32 Inbound Reply-To Tags ---

/**
 * Signs an 80-bit HMAC-SHA-256 Reply-To tag binding `organizationId` and `ticketId`,
 * encoded as 16 lowercase unpadded RFC 4648 base32 characters (`[a-z2-7]{16}`).
 */
export async function signReplyToTag(
  keyring: Keyring,
  organizationId: string,
  ticketId: string,
): Promise<string> {
  if (
    typeof organizationId !== "string" ||
    !SAFE_TOKEN_ID_REGEX.test(organizationId) ||
    typeof ticketId !== "string" ||
    !SAFE_TOKEN_ID_REGEX.test(ticketId)
  ) {
    throw new ValidationError("Reply-To tag requires safe non-empty organizationId and ticketId.");
  }
  const key = await keyring.getReplyTokenKey();
  const mac = await hmacSha256(key, utf8Encode(`${organizationId}:${ticketId}`));
  return encodeBase32(mac.subarray(0, REPLY_TO_TAG_BYTES));
}

/**
 * Verifies a 16-character lowercase RFC 4648 base32 Reply-To tag in constant time.
 */
export async function verifyReplyToTag(
  keyring: Keyring,
  organizationId: string,
  ticketId: string,
  tag: string,
): Promise<boolean> {
  if (
    typeof tag !== "string" ||
    typeof organizationId !== "string" ||
    !SAFE_TOKEN_ID_REGEX.test(organizationId) ||
    typeof ticketId !== "string" ||
    !SAFE_TOKEN_ID_REGEX.test(ticketId)
  ) {
    return false;
  }
  const expected = await signReplyToTag(keyring, organizationId, ticketId);
  const formatOk = REPLY_TO_TAG_REGEX.test(tag);
  return timingSafeEqualStrings(tag, expected) && formatOk;
}

// --- Outbound Webhook HMAC-SHA-256 Signing & Verification ---

async function computeWebhookMac(
  secret: string | Uint8Array,
  timestampSec: number,
  rawBody: string | Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const secretBytes = typeof secret === "string" ? utf8Encode(secret) : toArrayBufferBytes(secret);
  if (secretBytes.byteLength === 0) {
    throw new ValidationError("Webhook signing secret must not be empty.");
  }
  const bodyBytes = typeof rawBody === "string" ? utf8Encode(rawBody) : toArrayBufferBytes(rawBody);
  const signingInput = concatBytes(utf8Encode(`${timestampSec}.`), bodyBytes);
  const key = await crypto.subtle.importKey(
    "raw",
    secretBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return hmacSha256(key, signingInput);
}

/**
 * Signs an outbound webhook payload as `t=<timestampSec>,v1=<hex(HMAC-SHA-256(secret, "<ts>." || rawBody))>`.
 */
export async function signWebhookPayload(
  secret: string | Uint8Array,
  timestampSec: number,
  rawBody: string | Uint8Array,
): Promise<string> {
  if (!Number.isSafeInteger(timestampSec) || timestampSec < 0) {
    throw new ValidationError("Webhook timestampSec must be a non-negative safe integer.");
  }
  const mac = await computeWebhookMac(secret, timestampSec, rawBody);
  return `t=${timestampSec},v1=${encodeHex(mac)}`;
}

/**
 * Verifies an `X-Rezolv-Signature` header (`t=<ts>,v1=<hex>`) in constant time,
 * enforcing a replay/clock-skew window of `±toleranceSec` (default 300s).
 */
export async function verifyWebhookSignature(
  secret: string | Uint8Array,
  header: string,
  rawBody: string | Uint8Array,
  nowSec: number = Math.floor(Date.now() / 1000),
  toleranceSec: number = WEBHOOK_SIGNATURE_TOLERANCE_SECONDS,
): Promise<boolean> {
  if (
    typeof header !== "string" ||
    header.length === 0 ||
    !Number.isFinite(nowSec) ||
    !Number.isFinite(toleranceSec) ||
    toleranceSec < 0
  ) {
    return false;
  }

  const secretBytes = typeof secret === "string" ? utf8Encode(secret) : toArrayBufferBytes(secret);
  if (secretBytes.byteLength === 0) {
    return false;
  }

  let timestampStr: string | null = null;
  const v1Signatures: string[] = [];

  for (const segment of header.split(",")) {
    const trimmed = segment.trim();
    if (trimmed.length === 0) {
      return false;
    }
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx <= 0) {
      return false;
    }
    const key = trimmed.slice(0, eqIdx);
    const val = trimmed.slice(eqIdx + 1);
    if (key === "t") {
      if (timestampStr !== null || !NON_NEGATIVE_INT_REGEX.test(val)) {
        return false;
      }
      timestampStr = val;
    } else if (key === "v1") {
      if (!LOWER_HEX_64_REGEX.test(val) || v1Signatures.length >= MAX_WEBHOOK_V1_SIGNATURES) {
        return false;
      }
      v1Signatures.push(val);
    } else {
      return false;
    }
  }

  if (timestampStr === null || v1Signatures.length === 0) {
    return false;
  }

  const timestampSec = Number(timestampStr);
  if (!Number.isSafeInteger(timestampSec)) {
    return false;
  }

  if (Math.abs(nowSec - timestampSec) > toleranceSec) {
    return false;
  }

  const expectedMac = await computeWebhookMac(secretBytes, timestampSec, rawBody);
  let matched = false;
  for (const sigHex of v1Signatures) {
    const candidateMac = decodeHex(sigHex);
    if (timingSafeEqualBytes(candidateMac, expectedMac)) {
      matched = true;
    }
  }

  return matched;
}
