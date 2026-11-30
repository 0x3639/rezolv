// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { CryptoIntegrityError } from "../shared/errors";
import {
  decodeBase64Url,
  encodeBase64Url,
  toArrayBufferBytes,
  utf8Decode,
  utf8Encode,
} from "./encoding";
import { isValidKeyId, type Keyring } from "./keys";
import { normalizePassword, PBKDF2_ITERATIONS, validatePasswordPolicy } from "./passwords";

const BACKUP_DEK_BYTES = 32;
const BACKUP_SALT_BYTES = 16;
const BACKUP_IV_BYTES = 12;
const BACKUP_TAG_BYTES = 16;
const BACKUP_DEK_CT_BYTES = BACKUP_DEK_BYTES + BACKUP_TAG_BYTES;

const BACKUP_CHUNK_MAGIC = new Uint8Array([0x52, 0x5a, 0x42, 0x31]); // "RZB1"
const BACKUP_MANIFEST_MAGIC = new Uint8Array([0x52, 0x5a, 0x4d, 0x31]); // "RZM1"
const BACKUP_FRAME_HEADER_BYTES = BACKUP_CHUNK_MAGIC.byteLength + BACKUP_IV_BYTES;
const BACKUP_FRAME_MIN_BYTES = BACKUP_FRAME_HEADER_BYTES + BACKUP_TAG_BYTES;

const BACKUP_CHUNK_AAD_VERSION = "backup-v1";
const BACKUP_DEK_AAD_VERSION = "backup-dek-v1";
const BACKUP_MANIFEST_AAD_VERSION = "backup-manifest-v1";
const BACKUP_MANIFEST_SCHEMA_VERSION = 1;

const ORG_WRAPPED_DEK_PREFIX = "bkp-org";
const PASSPHRASE_WRAPPED_DEK_PREFIX = "bkp-pbkdf2";
const WRAPPED_DEK_VERSION = "v1";
const WRAPPED_DEK_ITERATIONS_PART = `i=${PBKDF2_ITERATIONS}`;

/**
 * Resolves `R2_SSEC_ENABLED` fail-closed to `true` unless explicitly `"false"`.
 */
export function isR2SsecEnabled(raw: string | undefined | null): boolean {
  return raw?.trim().toLowerCase() !== "false";
}

/**
 * Derives a deterministic 32-byte per-(keyId, organizationId) key via HKDF (`rezolv:r2-ssec:v1:<orgId>`)
 * with a dedicated 32-byte backing `ArrayBuffer` suitable for Cloudflare R2 native SSE-C (`ssecKey: key.buffer`).
 */
export async function deriveR2SsecKey(
  keyring: Keyring,
  keyId: string,
  organizationId: string,
): Promise<Uint8Array<ArrayBuffer>> {
  return keyring.getR2SsecKey(keyId, organizationId);
}

export interface BackupScopeContext {
  readonly organizationId: string;
  readonly backupId: string;
}

export interface BackupChunkMeta {
  readonly tableName: string;
  readonly chunkSeq: number;
  readonly isFinalChunk: boolean;
}

export interface BackupTableManifestEntry {
  readonly expectedChunkCount: number;
  readonly rowCount?: number;
}

export interface BackupArchiveManifest {
  readonly version: 1;
  readonly backupId: string;
  readonly organizationId: string;
  readonly createdAt?: number;
  readonly tables: Readonly<Record<string, BackupTableManifestEntry>>;
}

export type CreateBackupArchiveCryptoOptions =
  | {
      readonly keyring: Keyring;
      readonly organizationId: string;
      readonly backupId: string;
      readonly wrappedDek?: string;
      readonly keyId?: string;
      readonly passphrase?: undefined;
    }
  | {
      readonly passphrase: string;
      readonly organizationId: string;
      readonly backupId: string;
      readonly wrappedDek?: string;
      readonly keyring?: undefined;
      readonly keyId?: undefined;
    };

export interface BackupArchiveCrypto {
  readonly organizationId: string;
  readonly backupId: string;
  readonly wrappedDek: string;
  readonly encKeyVersion: string;
  encryptChunk(chunk: Uint8Array | string, meta: BackupChunkMeta): Promise<Uint8Array<ArrayBuffer>>;
  decryptChunk(encryptedChunk: Uint8Array, meta: BackupChunkMeta): Promise<Uint8Array<ArrayBuffer>>;
  decryptChunkText(encryptedChunk: Uint8Array, meta: BackupChunkMeta): Promise<string>;
  encryptTableChunks(
    tableName: string,
    chunks: readonly (Uint8Array | string)[],
  ): Promise<Uint8Array<ArrayBuffer>[]>;
  decryptTableChunks(
    tableName: string,
    encryptedChunks: readonly Uint8Array[],
    expectedChunkCount: number,
  ): Promise<Uint8Array<ArrayBuffer>[]>;
  encryptBackupManifest(
    tables: Readonly<Record<string, BackupTableManifestEntry>>,
    options?: { readonly createdAt?: number },
  ): Promise<Uint8Array<ArrayBuffer>>;
  decryptBackupManifest(encryptedManifest: Uint8Array): Promise<BackupArchiveManifest>;
}

function assertBackupIds(organizationId: string, backupId: string): void {
  if (
    typeof organizationId !== "string" ||
    organizationId.trim().length === 0 ||
    typeof backupId !== "string" ||
    backupId.trim().length === 0
  ) {
    throw new CryptoIntegrityError("Backup crypto requires non-empty organizationId and backupId.");
  }
}

/**
 * Builds canonical 3-field AAD binding a wrapped backup DEK to `(backupId, organizationId)`:
 * `UTF8(JSON.stringify(["backup-dek-v1", backupId, organizationId]))`.
 */
export function buildBackupDekAad(
  backupId: string,
  organizationId: string,
): Uint8Array<ArrayBuffer> {
  assertBackupIds(organizationId, backupId);
  return utf8Encode(JSON.stringify([BACKUP_DEK_AAD_VERSION, backupId, organizationId]));
}

/**
 * Builds canonical 3-field AAD binding an encrypted backup manifest to `(backupId, organizationId)`:
 * `UTF8(JSON.stringify(["backup-manifest-v1", backupId, organizationId]))`.
 */
export function buildBackupManifestAad(
  backupId: string,
  organizationId: string,
): Uint8Array<ArrayBuffer> {
  assertBackupIds(organizationId, backupId);
  return utf8Encode(JSON.stringify([BACKUP_MANIFEST_AAD_VERSION, backupId, organizationId]));
}

/**
 * Builds canonical 5-field AAD for encrypted backup NDJSON chunks:
 * `UTF8(JSON.stringify(["backup-v1", backupId, tableName, chunkSeq, isFinalChunk]))`.
 */
export function buildBackupChunkAad(
  backupId: string,
  meta: BackupChunkMeta,
): Uint8Array<ArrayBuffer> {
  if (
    typeof backupId !== "string" ||
    backupId.trim().length === 0 ||
    typeof meta.tableName !== "string" ||
    meta.tableName.trim().length === 0 ||
    !Number.isSafeInteger(meta.chunkSeq) ||
    meta.chunkSeq < 0 ||
    typeof meta.isFinalChunk !== "boolean"
  ) {
    throw new CryptoIntegrityError("Invalid backup chunk metadata for AAD construction.");
  }
  return utf8Encode(
    JSON.stringify([
      BACKUP_CHUNK_AAD_VERSION,
      backupId,
      meta.tableName,
      meta.chunkSeq,
      meta.isFinalChunk,
    ]),
  );
}

async function derivePassphraseKek(
  normalizedPassphrase: string,
  salt: Uint8Array<ArrayBuffer>,
): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    utf8Encode(normalizedPassphrase),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt,
      iterations: PBKDF2_ITERATIONS,
    },
    baseKey,
    {
      name: "AES-GCM",
      length: 256,
    },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Wraps a 256-bit backup DEK under the organization's active FLE key with canonical AAD
 * `["backup-dek-v1", backupId, organizationId]`. Fails closed if a retired `keyId` is requested.
 */
export async function wrapBackupDekWithOrgKey(
  keyring: Keyring,
  rawDek: Uint8Array,
  context: BackupScopeContext,
  keyId: string = keyring.activeKeyId,
): Promise<string> {
  assertBackupIds(context.organizationId, context.backupId);
  if (keyId !== keyring.activeKeyId) {
    throw new CryptoIntegrityError("New backups must wrap their DEK under the active key.");
  }
  const dekBytes = toArrayBufferBytes(rawDek);
  if (dekBytes.byteLength !== BACKUP_DEK_BYTES) {
    throw new CryptoIntegrityError("Backup DEK must be exactly 32 bytes (256 bits).");
  }

  const kek = await keyring.getFleDataKey(keyId, context.organizationId);
  const iv = new Uint8Array(BACKUP_IV_BYTES);
  crypto.getRandomValues(iv);
  const aad = buildBackupDekAad(context.backupId, context.organizationId);

  const ciphertextBuf = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aad,
      tagLength: BACKUP_TAG_BYTES * 8,
    },
    kek,
    dekBytes,
  );

  return `${ORG_WRAPPED_DEK_PREFIX}:${WRAPPED_DEK_VERSION}:${keyId}:${encodeBase64Url(iv)}:${encodeBase64Url(new Uint8Array(ciphertextBuf))}`;
}

/**
 * Unwraps an org-key-wrapped backup DEK (`bkp-org:v1:<keyId>:<iv>:<ct>`) and returns both
 * the raw 32-byte DEK and the embedded `keyId`.
 */
export async function unwrapBackupDekWithOrgKey(
  keyring: Keyring,
  wrappedDek: string,
  context: BackupScopeContext,
): Promise<{ readonly dek: Uint8Array<ArrayBuffer>; readonly keyId: string }> {
  assertBackupIds(context.organizationId, context.backupId);
  if (typeof wrappedDek !== "string") {
    throw new CryptoIntegrityError("Wrapped backup DEK must be a string.");
  }

  const parts = wrappedDek.split(":");
  if (parts.length !== 5) {
    throw new CryptoIntegrityError("Malformed org-wrapped backup DEK format.");
  }
  const [prefix, version, keyId, ivB64, ctB64] = parts as [string, string, string, string, string];
  if (
    prefix !== ORG_WRAPPED_DEK_PREFIX ||
    version !== WRAPPED_DEK_VERSION ||
    !isValidKeyId(keyId)
  ) {
    throw new CryptoIntegrityError("Invalid org-wrapped backup DEK header.");
  }
  if (!keyring.hasKey(keyId)) {
    throw new CryptoIntegrityError("Wrapped backup DEK references an unknown encryption key.");
  }

  let iv: Uint8Array<ArrayBuffer>;
  let ciphertext: Uint8Array<ArrayBuffer>;
  try {
    iv = decodeBase64Url(ivB64);
    ciphertext = decodeBase64Url(ctB64);
  } catch {
    throw new CryptoIntegrityError("Malformed base64url payload in wrapped backup DEK.");
  }

  if (iv.byteLength !== BACKUP_IV_BYTES || ciphertext.byteLength !== BACKUP_DEK_CT_BYTES) {
    throw new CryptoIntegrityError("Invalid IV or ciphertext length in wrapped backup DEK.");
  }

  const kek = await keyring.getFleDataKey(keyId, context.organizationId);
  const aad = buildBackupDekAad(context.backupId, context.organizationId);

  try {
    const plainBuf = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: aad,
        tagLength: BACKUP_TAG_BYTES * 8,
      },
      kek,
      ciphertext,
    );
    const dek = new Uint8Array(plainBuf);
    if (dek.byteLength !== BACKUP_DEK_BYTES) {
      dek.fill(0);
      throw new CryptoIntegrityError("Unwrapped backup DEK has invalid key length.");
    }
    return { dek, keyId };
  } catch (err) {
    if (err instanceof CryptoIntegrityError) {
      throw err;
    }
    throw new CryptoIntegrityError("Org-wrapped backup DEK authentication failed.");
  }
}

/**
 * Wraps a 256-bit backup DEK using an operator passphrase via PBKDF2-SHA-256 (100,000 iterations,
 * random 16-byte salt) -> AES-256-GCM with canonical AAD `["backup-dek-v1", backupId, organizationId]`.
 */
export async function wrapBackupDekWithPassphrase(
  rawDek: Uint8Array,
  passphrase: string,
  context: BackupScopeContext,
): Promise<string> {
  assertBackupIds(context.organizationId, context.backupId);
  const normalizedPassphrase = validatePasswordPolicy(passphrase);
  const dekBytes = toArrayBufferBytes(rawDek);
  if (dekBytes.byteLength !== BACKUP_DEK_BYTES) {
    throw new CryptoIntegrityError("Backup DEK must be exactly 32 bytes (256 bits).");
  }

  const salt = new Uint8Array(BACKUP_SALT_BYTES);
  const iv = new Uint8Array(BACKUP_IV_BYTES);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);

  const kek = await derivePassphraseKek(normalizedPassphrase, salt);
  const aad = buildBackupDekAad(context.backupId, context.organizationId);
  const ciphertextBuf = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: aad,
      tagLength: BACKUP_TAG_BYTES * 8,
    },
    kek,
    dekBytes,
  );

  return `${PASSPHRASE_WRAPPED_DEK_PREFIX}:${WRAPPED_DEK_VERSION}:${WRAPPED_DEK_ITERATIONS_PART}:${encodeBase64Url(salt)}:${encodeBase64Url(iv)}:${encodeBase64Url(new Uint8Array(ciphertextBuf))}`;
}

/**
 * Unwraps a passphrase-wrapped backup DEK (`bkp-pbkdf2:v1:i=100000:<salt>:<iv>:<ct>`)
 * using PBKDF2-SHA-256 (100,000 iterations) and canonical AAD `["backup-dek-v1", backupId, organizationId]`.
 */
export async function unwrapBackupDekWithPassphrase(
  wrappedDek: string,
  passphrase: string,
  context: BackupScopeContext,
): Promise<Uint8Array<ArrayBuffer>> {
  assertBackupIds(context.organizationId, context.backupId);
  if (typeof wrappedDek !== "string" || typeof passphrase !== "string") {
    throw new CryptoIntegrityError("Wrapped backup DEK and passphrase must be strings.");
  }

  const parts = wrappedDek.split(":");
  if (parts.length !== 6) {
    throw new CryptoIntegrityError("Malformed passphrase-wrapped backup DEK format.");
  }
  const [prefix, version, iterationsPart, saltB64, ivB64, ctB64] = parts as [
    string,
    string,
    string,
    string,
    string,
    string,
  ];
  if (
    prefix !== PASSPHRASE_WRAPPED_DEK_PREFIX ||
    version !== WRAPPED_DEK_VERSION ||
    iterationsPart !== WRAPPED_DEK_ITERATIONS_PART
  ) {
    throw new CryptoIntegrityError("Unsupported passphrase-wrapped backup DEK header.");
  }

  let salt: Uint8Array<ArrayBuffer>;
  let iv: Uint8Array<ArrayBuffer>;
  let ciphertext: Uint8Array<ArrayBuffer>;
  try {
    salt = decodeBase64Url(saltB64);
    iv = decodeBase64Url(ivB64);
    ciphertext = decodeBase64Url(ctB64);
  } catch {
    throw new CryptoIntegrityError("Malformed base64url payload in passphrase-wrapped DEK.");
  }

  if (
    salt.byteLength !== BACKUP_SALT_BYTES ||
    iv.byteLength !== BACKUP_IV_BYTES ||
    ciphertext.byteLength !== BACKUP_DEK_CT_BYTES
  ) {
    throw new CryptoIntegrityError("Invalid salt, IV, or ciphertext length in wrapped backup DEK.");
  }

  const kek = await derivePassphraseKek(normalizePassword(passphrase), salt);
  const aad = buildBackupDekAad(context.backupId, context.organizationId);

  try {
    const plainBuf = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: aad,
        tagLength: BACKUP_TAG_BYTES * 8,
      },
      kek,
      ciphertext,
    );
    const dek = new Uint8Array(plainBuf);
    if (dek.byteLength !== BACKUP_DEK_BYTES) {
      dek.fill(0);
      throw new CryptoIntegrityError("Unwrapped backup DEK has invalid key length.");
    }
    return dek;
  } catch (err) {
    if (err instanceof CryptoIntegrityError) {
      throw err;
    }
    throw new CryptoIntegrityError("Passphrase-wrapped backup DEK authentication failed.");
  }
}

/**
 * Re-wraps an org-key-wrapped backup DEK under `keyring.activeKeyId` during key rotation.
 */
export async function rewrapBackupDek(
  keyring: Keyring,
  organizationId: string,
  backupId: string,
  wrappedDek: string,
): Promise<string> {
  const context: BackupScopeContext = { organizationId, backupId };
  const { dek } = await unwrapBackupDekWithOrgKey(keyring, wrappedDek, context);
  try {
    return await wrapBackupDekWithOrgKey(keyring, dek, context, keyring.activeKeyId);
  } finally {
    dek.fill(0);
  }
}

function encodeFrame(
  magic: Uint8Array,
  iv: Uint8Array<ArrayBuffer>,
  ciphertext: Uint8Array<ArrayBuffer>,
): Uint8Array<ArrayBuffer> {
  const frame = new Uint8Array(magic.byteLength + iv.byteLength + ciphertext.byteLength);
  frame.set(magic, 0);
  frame.set(iv, magic.byteLength);
  frame.set(ciphertext, magic.byteLength + iv.byteLength);
  return frame;
}

function decodeFrame(
  encryptedFrame: Uint8Array,
  expectedMagic: Uint8Array,
  label: string,
): { readonly iv: Uint8Array<ArrayBuffer>; readonly ciphertext: Uint8Array<ArrayBuffer> } {
  const frame = toArrayBufferBytes(encryptedFrame);
  if (frame.byteLength < BACKUP_FRAME_MIN_BYTES) {
    throw new CryptoIntegrityError(`Encrypted backup ${label} is truncated or malformed.`);
  }
  for (let i = 0; i < expectedMagic.byteLength; i++) {
    if (frame[i] !== expectedMagic[i]) {
      throw new CryptoIntegrityError(`Encrypted backup ${label} has invalid magic header.`);
    }
  }
  return {
    iv: frame.subarray(expectedMagic.byteLength, BACKUP_FRAME_HEADER_BYTES),
    ciphertext: frame.subarray(BACKUP_FRAME_HEADER_BYTES),
  };
}

function normalizeAndValidateManifestTables(
  tables: unknown,
): Record<string, BackupTableManifestEntry> {
  if (tables === null || typeof tables !== "object" || Array.isArray(tables)) {
    throw new CryptoIntegrityError("Backup manifest tables must be a JSON object.");
  }
  const normalized: Record<string, BackupTableManifestEntry> = {};
  for (const [tableName, entry] of Object.entries(tables as Record<string, unknown>)) {
    if (tableName.trim().length === 0) {
      throw new CryptoIntegrityError("Backup manifest contains an empty table name.");
    }
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
      throw new CryptoIntegrityError("Backup manifest table entry must be an object.");
    }
    const rec = entry as Record<string, unknown>;
    const expectedChunkCount = rec.expectedChunkCount;
    const rowCount = rec.rowCount;
    if (
      typeof expectedChunkCount !== "number" ||
      !Number.isSafeInteger(expectedChunkCount) ||
      expectedChunkCount < 0
    ) {
      throw new CryptoIntegrityError(
        "Backup manifest expectedChunkCount must be a non-negative integer.",
      );
    }
    if (
      rowCount !== undefined &&
      (typeof rowCount !== "number" || !Number.isSafeInteger(rowCount) || rowCount < 0)
    ) {
      throw new CryptoIntegrityError("Backup manifest rowCount must be a non-negative integer.");
    }
    normalized[tableName] =
      rowCount === undefined ? { expectedChunkCount } : { expectedChunkCount, rowCount };
  }
  return normalized;
}

/**
 * Encrypts an authenticated backup manifest binding per-table `expectedChunkCount` values
 * to `["backup-manifest-v1", backupId, organizationId]`.
 */
export async function encryptBackupManifest(
  archive: BackupArchiveCrypto,
  tables: Readonly<Record<string, BackupTableManifestEntry>>,
  options?: { readonly createdAt?: number },
): Promise<Uint8Array<ArrayBuffer>> {
  return archive.encryptBackupManifest(tables, options);
}

/**
 * Decrypts and authenticates an encrypted backup manifest, verifying its AAD and schema.
 */
export async function decryptBackupManifest(
  archive: BackupArchiveCrypto,
  encryptedManifest: Uint8Array,
): Promise<BackupArchiveManifest> {
  return archive.decryptBackupManifest(encryptedManifest);
}

/**
 * Creates a chunked AES-256-GCM backup archive crypto session supporting either org-key DEK
 * wrapping (`keyring`) or operator passphrase DEK wrapping (`passphrase`, PBKDF2-SHA-256 100k).
 *
 * - DEK wrapping AAD: `["backup-dek-v1", backupId, organizationId]`
 * - Manifest AAD: `["backup-manifest-v1", backupId, organizationId]`
 * - Chunk AAD: `["backup-v1", backupId, tableName, chunkSeq, isFinalChunk]`
 *
 * `decryptTableChunks` requires `expectedChunkCount` (from the authenticated manifest) so
 * deleting all chunks of a non-empty table, reordering, truncating, duplicating, or swapping
 * chunks always throws `CryptoIntegrityError`.
 */
export async function createBackupArchiveCrypto(
  options: CreateBackupArchiveCryptoOptions,
): Promise<BackupArchiveCrypto> {
  const { organizationId, backupId } = options;
  assertBackupIds(organizationId, backupId);
  const scope: BackupScopeContext = { organizationId, backupId };

  let wrappedDek: string;
  let encKeyVersion: string;
  let rawDekBytes: Uint8Array<ArrayBuffer>;

  if (options.passphrase !== undefined) {
    if (options.wrappedDek === undefined) {
      rawDekBytes = new Uint8Array(BACKUP_DEK_BYTES);
      crypto.getRandomValues(rawDekBytes);
      try {
        wrappedDek = await wrapBackupDekWithPassphrase(rawDekBytes, options.passphrase, scope);
      } catch (err) {
        rawDekBytes.fill(0);
        throw err;
      }
      encKeyVersion = "passphrase";
    } else {
      wrappedDek = options.wrappedDek;
      rawDekBytes = await unwrapBackupDekWithPassphrase(wrappedDek, options.passphrase, scope);
      encKeyVersion = "passphrase";
    }
  } else {
    const { keyring } = options;
    if (options.wrappedDek === undefined) {
      const requestedKeyId = options.keyId ?? keyring.activeKeyId;
      if (requestedKeyId !== keyring.activeKeyId) {
        throw new CryptoIntegrityError("New backups must wrap their DEK under the active key.");
      }
      rawDekBytes = new Uint8Array(BACKUP_DEK_BYTES);
      crypto.getRandomValues(rawDekBytes);
      try {
        wrappedDek = await wrapBackupDekWithOrgKey(keyring, rawDekBytes, scope, requestedKeyId);
      } catch (err) {
        rawDekBytes.fill(0);
        throw err;
      }
      encKeyVersion = requestedKeyId;
    } else {
      wrappedDek = options.wrappedDek;
      const unwrapped = await unwrapBackupDekWithOrgKey(keyring, wrappedDek, scope);
      rawDekBytes = unwrapped.dek;
      encKeyVersion = unwrapped.keyId;
    }
  }

  let dekKey: CryptoKey;
  try {
    dekKey = await crypto.subtle.importKey("raw", rawDekBytes, { name: "AES-GCM" }, false, [
      "encrypt",
      "decrypt",
    ]);
  } finally {
    rawDekBytes.fill(0);
  }

  async function encryptChunk(
    chunk: Uint8Array | string,
    meta: BackupChunkMeta,
  ): Promise<Uint8Array<ArrayBuffer>> {
    const aad = buildBackupChunkAad(backupId, meta);
    const plaintext = typeof chunk === "string" ? utf8Encode(chunk) : toArrayBufferBytes(chunk);
    const iv = new Uint8Array(BACKUP_IV_BYTES);
    crypto.getRandomValues(iv);

    const ciphertextBuf = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: aad,
        tagLength: BACKUP_TAG_BYTES * 8,
      },
      dekKey,
      plaintext,
    );
    return encodeFrame(BACKUP_CHUNK_MAGIC, iv, new Uint8Array(ciphertextBuf));
  }

  async function decryptChunk(
    encryptedChunk: Uint8Array,
    meta: BackupChunkMeta,
  ): Promise<Uint8Array<ArrayBuffer>> {
    const aad = buildBackupChunkAad(backupId, meta);
    const { iv, ciphertext } = decodeFrame(encryptedChunk, BACKUP_CHUNK_MAGIC, "chunk");

    try {
      const plaintextBuf = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv,
          additionalData: aad,
          tagLength: BACKUP_TAG_BYTES * 8,
        },
        dekKey,
        ciphertext,
      );
      return new Uint8Array(plaintextBuf);
    } catch {
      throw new CryptoIntegrityError(
        "Encrypted backup chunk authentication failed (reordered, truncated, or tampered).",
      );
    }
  }

  async function decryptChunkText(
    encryptedChunk: Uint8Array,
    meta: BackupChunkMeta,
  ): Promise<string> {
    const bytes = await decryptChunk(encryptedChunk, meta);
    try {
      return utf8Decode(bytes);
    } catch {
      throw new CryptoIntegrityError("Decrypted backup chunk is not valid UTF-8.");
    }
  }

  async function encryptTableChunks(
    tableName: string,
    chunks: readonly (Uint8Array | string)[],
  ): Promise<Uint8Array<ArrayBuffer>[]> {
    if (typeof tableName !== "string" || tableName.trim().length === 0) {
      throw new CryptoIntegrityError("Backup tableName must be a non-empty string.");
    }
    const out: Uint8Array<ArrayBuffer>[] = [];
    for (let i = 0; i < chunks.length; i++) {
      out.push(
        await encryptChunk(chunks[i]!, {
          tableName,
          chunkSeq: i,
          isFinalChunk: i === chunks.length - 1,
        }),
      );
    }
    return out;
  }

  async function decryptTableChunks(
    tableName: string,
    encryptedChunks: readonly Uint8Array[],
    expectedChunkCount: number,
  ): Promise<Uint8Array<ArrayBuffer>[]> {
    if (typeof tableName !== "string" || tableName.trim().length === 0) {
      throw new CryptoIntegrityError("Backup tableName must be a non-empty string.");
    }
    if (!Number.isSafeInteger(expectedChunkCount) || expectedChunkCount < 0) {
      throw new CryptoIntegrityError("Backup expectedChunkCount must be a non-negative integer.");
    }
    if (encryptedChunks.length !== expectedChunkCount) {
      throw new CryptoIntegrityError(
        "Backup table chunk count does not match authenticated expectedChunkCount.",
      );
    }
    const out: Uint8Array<ArrayBuffer>[] = [];
    for (let i = 0; i < encryptedChunks.length; i++) {
      out.push(
        await decryptChunk(encryptedChunks[i]!, {
          tableName,
          chunkSeq: i,
          isFinalChunk: i === encryptedChunks.length - 1,
        }),
      );
    }
    return out;
  }

  async function encryptManifest(
    tables: Readonly<Record<string, BackupTableManifestEntry>>,
    manifestOptions?: { readonly createdAt?: number },
  ): Promise<Uint8Array<ArrayBuffer>> {
    const normalizedTables = normalizeAndValidateManifestTables(tables);
    const createdAt = manifestOptions?.createdAt;
    if (
      createdAt !== undefined &&
      (typeof createdAt !== "number" || !Number.isSafeInteger(createdAt) || createdAt < 0)
    ) {
      throw new CryptoIntegrityError("Backup manifest createdAt must be a non-negative integer.");
    }

    const manifestPayload: BackupArchiveManifest = {
      version: BACKUP_MANIFEST_SCHEMA_VERSION,
      backupId,
      organizationId,
      ...(createdAt !== undefined ? { createdAt } : {}),
      tables: normalizedTables,
    };

    const aad = buildBackupManifestAad(backupId, organizationId);
    const iv = new Uint8Array(BACKUP_IV_BYTES);
    crypto.getRandomValues(iv);
    const ciphertextBuf = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: aad,
        tagLength: BACKUP_TAG_BYTES * 8,
      },
      dekKey,
      utf8Encode(JSON.stringify(manifestPayload)),
    );
    return encodeFrame(BACKUP_MANIFEST_MAGIC, iv, new Uint8Array(ciphertextBuf));
  }

  async function decryptManifest(encryptedManifest: Uint8Array): Promise<BackupArchiveManifest> {
    const aad = buildBackupManifestAad(backupId, organizationId);
    const { iv, ciphertext } = decodeFrame(encryptedManifest, BACKUP_MANIFEST_MAGIC, "manifest");

    let plainBuf: ArrayBuffer;
    try {
      plainBuf = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv,
          additionalData: aad,
          tagLength: BACKUP_TAG_BYTES * 8,
        },
        dekKey,
        ciphertext,
      );
    } catch {
      throw new CryptoIntegrityError("Encrypted backup manifest authentication failed.");
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(utf8Decode(new Uint8Array(plainBuf)));
    } catch {
      throw new CryptoIntegrityError("Decrypted backup manifest is not valid JSON.");
    }

    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new CryptoIntegrityError("Decrypted backup manifest must be an object.");
    }
    const rec = parsed as Record<string, unknown>;
    if (
      rec.version !== BACKUP_MANIFEST_SCHEMA_VERSION ||
      rec.backupId !== backupId ||
      rec.organizationId !== organizationId
    ) {
      throw new CryptoIntegrityError("Decrypted backup manifest identity or version mismatch.");
    }
    const createdAt = rec.createdAt;
    if (
      createdAt !== undefined &&
      (typeof createdAt !== "number" || !Number.isSafeInteger(createdAt) || createdAt < 0)
    ) {
      throw new CryptoIntegrityError("Decrypted backup manifest has invalid createdAt.");
    }
    const tables = normalizeAndValidateManifestTables(rec.tables);

    return {
      version: 1,
      backupId,
      organizationId,
      ...(createdAt !== undefined ? { createdAt } : {}),
      tables,
    };
  }

  return {
    organizationId,
    backupId,
    wrappedDek,
    encKeyVersion,
    encryptChunk,
    decryptChunk,
    decryptChunkText,
    encryptTableChunks,
    decryptTableChunks,
    encryptBackupManifest: encryptManifest,
    decryptBackupManifest: decryptManifest,
  };
}
