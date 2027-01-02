// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { ValidationError } from "../shared/errors";
import { decodeBase64Url, encodeBase64Url, timingSafeEqualBytes, utf8Encode } from "./encoding";
import type { Keyring } from "./keys";

export const PBKDF2_ITERATIONS = 100_000;
export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 128;

const PASSWORD_HASH_HEADER = `$pbkdf2-sha256$v=1$i=${PBKDF2_ITERATIONS}$`;
const PASSWORD_SALT_BYTES = 16;
const PASSWORD_DK_BYTES = 32;

/**
 * Static pre-formatted PHC hash executed for unknown/disabled accounts so login verification
 * always pays a full PBKDF2-SHA-256 (100,000 iterations) derivation for timing equalization.
 */
export const DECOY_HASH =
  "$pbkdf2-sha256$v=1$i=100000$cmV6b2x2LWRlY295LXNhbA$cmV6b2x2LWRlY295LWRrLW5ldmVyLW1hdGNoZXMtMDE";

export interface ParsedPasswordHash {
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
export function parsePasswordHash(storedHash: string): ParsedPasswordHash | null {
  if (!storedHash.startsWith(PASSWORD_HASH_HEADER)) {
    return null;
  }
  const [salt64 = "", derivedKey64 = "", ...rest] = storedHash
    .slice(PASSWORD_HASH_HEADER.length)
    .split("$");
  try {
    const salt = decodeBase64Url(salt64);
    const derivedKey = decodeBase64Url(derivedKey64);
    const wellFormed =
      rest.length === 0 &&
      salt.byteLength === PASSWORD_SALT_BYTES &&
      derivedKey.byteLength === PASSWORD_DK_BYTES;
    return wellFormed ? { salt, derivedKey } : null;
  } catch {
    return null;
  }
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
  return `${PASSWORD_HASH_HEADER}${encodeBase64Url(salt)}$${encodeBase64Url(dk)}`;
}

/**
 * Verifies a candidate password against `storedHash` in constant time. A missing or malformed hash
 * is checked against `DECOY_HASH` instead, so it costs the same PBKDF2-100k derivation but never matches.
 */
export async function verifyPasswordOrDecoy(
  keyring: Keyring,
  candidate: string,
  storedHash: string | null | undefined,
): Promise<boolean> {
  const parsed = storedHash ? parsePasswordHash(storedHash) : null;
  const target = parsed ?? parsePasswordHash(DECOY_HASH)!;
  const derived = await derivePepperedPbkdf2(keyring, normalizePassword(candidate), target.salt);
  const matched = timingSafeEqualBytes(derived, target.derivedKey);
  return parsed !== null && matched;
}
