// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { CryptoIntegrityError } from "../shared/errors";
import { encodeBase64Url, utf8Encode } from "./encoding";
import type { Keyring } from "./keys";

export interface BlindIndexInput {
  readonly keyId?: string;
  readonly organizationId: string;
  readonly tableName: string;
  readonly columnName: string;
  readonly value: string;
}

/**
 * Canonical normalization for deterministic blind indexes: trim + NFKC + lowercase.
 */
export function normalizeBlindIndexValue(value: string): string {
  return value.trim().normalize("NFKC").toLowerCase();
}

function assertBlindIndexContext(input: Omit<BlindIndexInput, "keyId">): void {
  if (
    typeof input.organizationId !== "string" ||
    input.organizationId.trim().length === 0 ||
    typeof input.tableName !== "string" ||
    input.tableName.trim().length === 0 ||
    typeof input.columnName !== "string" ||
    input.columnName.trim().length === 0 ||
    typeof input.value !== "string"
  ) {
    throw new CryptoIntegrityError(
      "Blind index computation requires non-empty organizationId, tableName, columnName, and string value.",
    );
  }
}

/**
 * Computes a 32-byte (256-bit) base64url-encoded domain-bound HMAC-SHA-256 blind index.
 */
export async function computeBlindIndex(keyring: Keyring, input: BlindIndexInput): Promise<string> {
  assertBlindIndexContext(input);
  const keyId = input.keyId ?? keyring.activeKeyId;
  const key = await keyring.getBlindIndexKey(keyId);
  const normalized = normalizeBlindIndexValue(input.value);
  const payload = utf8Encode(
    JSON.stringify([input.organizationId, input.tableName, input.columnName, normalized]),
  );
  const mac = await crypto.subtle.sign("HMAC", key, payload);
  return encodeBase64Url(new Uint8Array(mac));
}

/**
 * Computes deduplicated blind index candidates across the active key and all retired keys
 * (active key first) for zero-downtime key-rotation lookups and pre-insert uniqueness checks.
 */
export async function computeBlindIndexCandidates(
  keyring: Keyring,
  input: Omit<BlindIndexInput, "keyId">,
): Promise<string[]> {
  assertBlindIndexContext(input);
  const orderedKeyIds = [keyring.activeKeyId, ...keyring.retiredKeyIds()];
  const seen = new Set<string>();
  for (const keyId of orderedKeyIds) {
    const idx = await computeBlindIndex(keyring, { ...input, keyId });
    seen.add(idx);
  }
  return [...seen];
}
