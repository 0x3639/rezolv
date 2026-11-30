// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { ValidationError } from "../shared/errors";
import { decodeBase64Url, encodeBase64Url, timingSafeEqualBytes, utf8Encode } from "./encoding";
import type { Keyring } from "./keys";

export const PBKDF2_ITERATIONS = 100_000;
export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 128;

const PASSWORD_HASH_SCHEME = "pbkdf2-sha256";
const PASSWORD_HASH_VERSION = "v=1";
const PASSWORD_HASH_ITERATIONS_PART = `i=${PBKDF2_ITERATIONS}`;
const PASSWORD_SALT_BYTES = 16;
const PASSWORD_DK_BYTES = 32;

/**
 * Static pre-formatted PHC hash executed for unknown/disabled accounts so login verification
 * always pays a full PBKDF2-SHA-256 (100,000 iterations) derivation for timing equalization.
 */
export const DECOY_HASH =
  "$pbkdf2-sha256$v=1$i=100000$cmV6b2x2LWRlY295LXNhbA$cmV6b2x2LWRlY295LWRrLW5ldmVyLW1hdGNoZXMtMDE";

export interface ParsedPasswordHash {
  readonly scheme: "pbkdf2-sha256";
  readonly version: 1;
  readonly iterations: 100_000;
  readonly salt: Uint8Array<ArrayBuffer>;
  readonly derivedKey: Uint8Array<ArrayBuffer>;
}

/**
 * Normalizes a password using Unicode NFKC.
 */
export function normalizePassword(password: string): string {
  return password.normalize("NFKC");
}

/**
 * Enforces Rezolv's password policy (NFKC normalized, 12..128 characters) and returns the normalized password.
 * Throws `ValidationError` on policy violation.
 */
export function validatePasswordPolicy(password: string): string {
  if (typeof password !== "string") {
    throw new ValidationError("Password must be a string.");
  }
  const normalized = normalizePassword(password);
  if (normalized.length < PASSWORD_MIN_LENGTH || normalized.length > PASSWORD_MAX_LENGTH) {
    throw new ValidationError(
      `Password must be between ${PASSWORD_MIN_LENGTH} and ${PASSWORD_MAX_LENGTH} characters.`,
    );
  }
  return normalized;
}

/**
 * Strictly parses a stored `$pbkdf2-sha256$v=1$i=100000$<salt>$<dk>` hash.
 * Returns `null` if malformed or if parameters violate the exact workerd 100,000-iteration contract.
 */
export function parsePasswordHash(storedHash: unknown): ParsedPasswordHash | null {
  if (typeof storedHash !== "string") {
    return null;
  }
  const parts = storedHash.split("$");
  if (parts.length !== 6) {
    return null;
  }
  const [leading, scheme, version, iterations, saltB64, dkB64] = parts as [
    string,
    string,
    string,
    string,
    string,
    string,
  ];
  if (
    leading !== "" ||
    scheme !== PASSWORD_HASH_SCHEME ||
    version !== PASSWORD_HASH_VERSION ||
    iterations !== PASSWORD_HASH_ITERATIONS_PART
  ) {
    return null;
  }

  let salt: Uint8Array<ArrayBuffer>;
  let derivedKey: Uint8Array<ArrayBuffer>;
  try {
    salt = decodeBase64Url(saltB64);
    derivedKey = decodeBase64Url(dkB64);
  } catch {
    return null;
  }

  if (salt.byteLength !== PASSWORD_SALT_BYTES || derivedKey.byteLength !== PASSWORD_DK_BYTES) {
    return null;
  }

  return {
    scheme: "pbkdf2-sha256",
    version: 1,
    iterations: PBKDF2_ITERATIONS,
    salt,
    derivedKey,
  };
}

async function derivePepperedPbkdf2(
  keyring: Keyring,
  normalizedPassword: string,
  salt: Uint8Array<ArrayBuffer>,
): Promise<Uint8Array<ArrayBuffer>> {
  const pepperKey = await keyring.getPasswordPepperKey();
  const pepperedBuf = await crypto.subtle.sign("HMAC", pepperKey, utf8Encode(normalizedPassword));
  const pbkdf2BaseKey = await crypto.subtle.importKey("raw", pepperedBuf, "PBKDF2", false, [
    "deriveBits",
  ]);
  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt,
      iterations: PBKDF2_ITERATIONS,
    },
    pbkdf2BaseKey,
    PASSWORD_DK_BYTES * 8,
  );
  return new Uint8Array(derivedBits);
}

/**
 * Validates password policy, HMAC-peppers with `passwordPepperKey`, and hashes with PBKDF2-SHA-256 (100,000 iterations).
 */
export async function hashPassword(keyring: Keyring, password: string): Promise<string> {
  const normalized = validatePasswordPolicy(password);
  const salt = new Uint8Array(PASSWORD_SALT_BYTES);
  crypto.getRandomValues(salt);
  const dk = await derivePepperedPbkdf2(keyring, normalized, salt);
  return `$${PASSWORD_HASH_SCHEME}$${PASSWORD_HASH_VERSION}$${PASSWORD_HASH_ITERATIONS_PART}$${encodeBase64Url(salt)}$${encodeBase64Url(dk)}`;
}

/**
 * Verifies a candidate password against a stored PBKDF2-SHA-256 hash in constant time.
 * Returns `false` if the stored hash is malformed or the candidate does not match.
 */
export async function verifyPassword(
  keyring: Keyring,
  candidate: string,
  storedHash: string,
): Promise<boolean> {
  if (typeof candidate !== "string") {
    return false;
  }
  const parsed = parsePasswordHash(storedHash);
  if (!parsed) {
    return false;
  }
  const normalized = normalizePassword(candidate);
  const derived = await derivePepperedPbkdf2(keyring, normalized, parsed.salt);
  return timingSafeEqualBytes(derived, parsed.derivedKey);
}

/**
 * Verifies a candidate password against `storedHash` or runs full PBKDF2-100k timing equalization
 * against `DECOY_HASH` when `storedHash` is `null`, `undefined`, or malformed (always returning `false`).
 */
export async function verifyPasswordOrDecoy(
  keyring: Keyring,
  candidate: string,
  storedHash: string | null | undefined,
): Promise<boolean> {
  const safeCandidate = typeof candidate === "string" ? candidate : "";
  const parsed = storedHash ? parsePasswordHash(storedHash) : null;
  const decoy = parsePasswordHash(DECOY_HASH)!;
  const target = parsed ?? decoy;
  const normalized = normalizePassword(safeCandidate);
  const derived = await derivePepperedPbkdf2(keyring, normalized, target.salt);
  const matched = timingSafeEqualBytes(derived, target.derivedKey);
  return parsed !== null && matched;
}
