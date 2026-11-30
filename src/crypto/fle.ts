// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { CryptoIntegrityError } from "../shared/errors";
import { decodeBase64Url, encodeBase64Url, utf8Decode, utf8Encode } from "./encoding";
import { isValidKeyId, type Keyring } from "./keys";

export { CryptoIntegrityError };

export const FLE_ENVELOPE_PREFIX = "enc";
export const FLE_ENVELOPE_VERSION = "v1";
const FLE_IV_BYTES = 12;
const FLE_GCM_TAG_BYTES = 16;

export interface FleFieldContext {
  readonly organizationId: string;
  readonly tableName: string;
  readonly rowId: string;
  readonly columnName: string;
}

export interface ParsedEnvelopeHeader {
  readonly version: "v1";
  readonly keyId: string;
}

interface ParsedEnvelope extends ParsedEnvelopeHeader {
  readonly iv: Uint8Array<ArrayBuffer>;
  readonly ciphertext: Uint8Array<ArrayBuffer>;
}

function assertValidFieldContext(ctx: FleFieldContext): void {
  if (
    typeof ctx.organizationId !== "string" ||
    ctx.organizationId.trim().length === 0 ||
    typeof ctx.tableName !== "string" ||
    ctx.tableName.trim().length === 0 ||
    typeof ctx.rowId !== "string" ||
    ctx.rowId.trim().length === 0 ||
    typeof ctx.columnName !== "string" ||
    ctx.columnName.trim().length === 0
  ) {
    throw new CryptoIntegrityError(
      "FLE field context requires non-empty organizationId, tableName, rowId, and columnName.",
    );
  }
}

/**
 * Builds canonical 6-field AAD binding ciphertext to version, keyId, tenant, table, row, and column.
 */
export function buildFleAad(keyId: string, ctx: FleFieldContext): Uint8Array<ArrayBuffer> {
  if (!isValidKeyId(keyId)) {
    throw new CryptoIntegrityError("Invalid FLE key identifier.");
  }
  assertValidFieldContext(ctx);
  return utf8Encode(
    JSON.stringify([
      FLE_ENVELOPE_VERSION,
      keyId,
      ctx.organizationId,
      ctx.tableName,
      ctx.rowId,
      ctx.columnName,
    ]),
  );
}

function parseEnvelopeStrict(envelope: unknown): ParsedEnvelope {
  if (typeof envelope !== "string") {
    throw new CryptoIntegrityError("Encrypted envelope must be a string.");
  }

  const parts = envelope.split(":");
  if (parts.length !== 5) {
    throw new CryptoIntegrityError("Malformed encrypted envelope structure.");
  }

  const [prefix, version, keyId, ivB64, ctB64] = parts as [string, string, string, string, string];
  if (prefix !== FLE_ENVELOPE_PREFIX || version !== FLE_ENVELOPE_VERSION) {
    throw new CryptoIntegrityError("Unsupported or missing FLE envelope version prefix.");
  }

  if (!isValidKeyId(keyId)) {
    throw new CryptoIntegrityError("Invalid key identifier in FLE envelope.");
  }

  let iv: Uint8Array<ArrayBuffer>;
  let ciphertext: Uint8Array<ArrayBuffer>;
  try {
    iv = decodeBase64Url(ivB64);
    ciphertext = decodeBase64Url(ctB64);
  } catch {
    throw new CryptoIntegrityError("Malformed base64url payload in FLE envelope.");
  }

  if (iv.byteLength !== FLE_IV_BYTES) {
    throw new CryptoIntegrityError("Invalid IV length in FLE envelope.");
  }

  if (ciphertext.byteLength < FLE_GCM_TAG_BYTES) {
    throw new CryptoIntegrityError("Invalid ciphertext/tag length in FLE envelope.");
  }

  return {
    version: "v1",
    keyId,
    iv,
    ciphertext,
  };
}

/**
 * Validates an `enc:v1:...` envelope strictly and returns its version and embedded key ID.
 * Throws `CryptoIntegrityError` if malformed.
 */
export function parseEnvelopeHeader(envelope: string): ParsedEnvelopeHeader {
  const parsed = parseEnvelopeStrict(envelope);
  return {
    version: parsed.version,
    keyId: parsed.keyId,
  };
}

/**
 * Returns true if and only if `value` is a structurally valid `enc:v1:...` FLE envelope.
 */
export function isEncryptedEnvelope(value: unknown): value is string {
  try {
    parseEnvelopeStrict(value);
    return true;
  } catch {
    return false;
  }
}

/**
 * Encrypts a string field with AES-256-GCM using a fresh 96-bit random IV and 6-field AAD.
 * Always emits `enc:v1:<keyId>:<b64url(12B-iv)>:<b64url(ct||16B-tag)>` and fails closed with
 * `CryptoIntegrityError` if a retired/non-active `keyId` is requested for a new write.
 */
export async function encryptField(
  keyring: Keyring,
  ctx: FleFieldContext,
  plaintext: string,
  keyId: string = keyring.activeKeyId,
): Promise<string> {
  if (typeof plaintext !== "string") {
    throw new CryptoIntegrityError("FLE plaintext must be a string.");
  }
  if (keyId !== keyring.activeKeyId) {
    throw new CryptoIntegrityError("New FLE writes must encrypt under the active encryption key.");
  }
  const aad = buildFleAad(keyId, ctx);
  const aesKey = await keyring.getFleDataKey(keyId, ctx.organizationId);
  const iv = new Uint8Array(FLE_IV_BYTES);
  crypto.getRandomValues(iv);

  const ciphertextBuf = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aad,
      tagLength: FLE_GCM_TAG_BYTES * 8,
    },
    aesKey,
    utf8Encode(plaintext),
  );

  return `${FLE_ENVELOPE_PREFIX}:${FLE_ENVELOPE_VERSION}:${keyId}:${encodeBase64Url(iv)}:${encodeBase64Url(new Uint8Array(ciphertextBuf))}`;
}

/**
 * Decrypts and authenticates an `enc:v1:...` FLE envelope under its embedded `keyId` and 6-field AAD.
 * Rejects plaintext strings, unknown key IDs, malformed envelopes, tampered ciphertexts/tags,
 * or any AAD field mismatch with `CryptoIntegrityError`.
 */
export async function decryptField(
  keyring: Keyring,
  ctx: FleFieldContext,
  envelope: string,
): Promise<string> {
  assertValidFieldContext(ctx);
  const parsed = parseEnvelopeStrict(envelope);
  if (!keyring.hasKey(parsed.keyId)) {
    throw new CryptoIntegrityError("FLE envelope references an unknown encryption key.");
  }

  const aad = buildFleAad(parsed.keyId, ctx);
  const aesKey = await keyring.getFleDataKey(parsed.keyId, ctx.organizationId);

  let plaintextBuf: ArrayBuffer;
  try {
    plaintextBuf = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: parsed.iv,
        additionalData: aad,
        tagLength: FLE_GCM_TAG_BYTES * 8,
      },
      aesKey,
      parsed.ciphertext,
    );
  } catch {
    throw new CryptoIntegrityError("FLE ciphertext authentication or decryption failed.");
  }

  try {
    return utf8Decode(new Uint8Array(plaintextBuf));
  } catch {
    throw new CryptoIntegrityError("Decrypted FLE payload is not valid UTF-8.");
  }
}

/**
 * Encrypts a nullable string field, returning `null` for `null` or `undefined`.
 */
export async function encryptNullableField(
  keyring: Keyring,
  ctx: FleFieldContext,
  plaintext: string | null | undefined,
  keyId: string = keyring.activeKeyId,
): Promise<string | null> {
  if (plaintext === null || plaintext === undefined) {
    return null;
  }
  return encryptField(keyring, ctx, plaintext, keyId);
}

/**
 * Decrypts a nullable FLE envelope, returning `null` for `null` or `undefined`.
 * Non-null non-envelope strings (including `""`) still fail closed with `CryptoIntegrityError`.
 */
export async function decryptNullableField(
  keyring: Keyring,
  ctx: FleFieldContext,
  envelope: string | null | undefined,
): Promise<string | null> {
  if (envelope === null || envelope === undefined) {
    return null;
  }
  return decryptField(keyring, ctx, envelope);
}

/**
 * Decrypts an FLE envelope under its embedded key ID and re-encrypts it under `keyring.activeKeyId`
 * with a fresh 96-bit IV.
 */
export async function reencryptField(
  keyring: Keyring,
  ctx: FleFieldContext,
  envelope: string,
): Promise<string> {
  const plaintext = await decryptField(keyring, ctx, envelope);
  return encryptField(keyring, ctx, plaintext, keyring.activeKeyId);
}

/**
 * Nullable variant of `reencryptField`.
 */
export async function reencryptNullableField(
  keyring: Keyring,
  ctx: FleFieldContext,
  envelope: string | null | undefined,
): Promise<string | null> {
  if (envelope === null || envelope === undefined) {
    return null;
  }
  return reencryptField(keyring, ctx, envelope);
}
