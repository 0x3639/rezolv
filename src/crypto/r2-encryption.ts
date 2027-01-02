// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { CryptoIntegrityError } from "../shared/errors";
import {
  concatBytes,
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

function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(length));
}

function aesGcmParams(
  iv: Uint8Array<ArrayBuffer>,
  aad: Uint8Array<ArrayBuffer>,
): SubtleCryptoEncryptAlgorithm {
  return { name: "AES-GCM", iv, additionalData: aad, tagLength: BACKUP_TAG_BYTES * 8 };
}

/** AES-256-GCM encrypts under a fresh random IV. */
async function seal(
  key: CryptoKey,
  aad: Uint8Array<ArrayBuffer>,
  plaintext: Uint8Array<ArrayBuffer>,
): Promise<{ readonly iv: Uint8Array<ArrayBuffer>; readonly ciphertext: Uint8Array<ArrayBuffer> }> {
  const iv = randomBytes(BACKUP_IV_BYTES);
  const ciphertext = await crypto.subtle.encrypt(aesGcmParams(iv, aad), key, plaintext);
  return { iv, ciphertext: new Uint8Array(ciphertext) };
}

/** AES-256-GCM decrypts, throwing `CryptoIntegrityError(failure)` when authentication fails. */
async function open(
  key: CryptoKey,
  aad: Uint8Array<ArrayBuffer>,
  sealed: { readonly iv: Uint8Array<ArrayBuffer>; readonly ciphertext: Uint8Array<ArrayBuffer> },
  failure: string,
): Promise<Uint8Array<ArrayBuffer>> {
  try {
    return new Uint8Array(
      await crypto.subtle.decrypt(aesGcmParams(sealed.iv, aad), key, sealed.ciphertext),
    );
  } catch {
    throw new CryptoIntegrityError(failure);
  }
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
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/** Encrypts a 32-byte DEK and returns the `<iv>:<ct>` tail shared by both wrapped formats. */
async function sealDek(
  kek: CryptoKey,
  rawDek: Uint8Array,
  context: BackupScopeContext,
): Promise<string> {
  if (rawDek.byteLength !== BACKUP_DEK_BYTES) {
    throw new CryptoIntegrityError("Backup DEK must be exactly 32 bytes (256 bits).");
  }
  const { iv, ciphertext } = await seal(
    kek,
    buildBackupDekAad(context.backupId, context.organizationId),
    toArrayBufferBytes(rawDek),
  );
  return `${encodeBase64Url(iv)}:${encodeBase64Url(ciphertext)}`;
}

/** Decodes one base64url field of a wrapped DEK, which must have exactly `byteLength` bytes. */
function decodeWrappedField(value: string, byteLength: number): Uint8Array<ArrayBuffer> {
  let bytes: Uint8Array<ArrayBuffer>;
  try {
    bytes = decodeBase64Url(value);
  } catch {
    throw new CryptoIntegrityError("Malformed base64url payload in wrapped backup DEK.");
  }
  if (bytes.byteLength !== byteLength) {
    throw new CryptoIntegrityError("Invalid field length in wrapped backup DEK.");
  }
  return bytes;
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
  if (keyId !== keyring.activeKeyId) {
    throw new CryptoIntegrityError("New backups must wrap their DEK under the active key.");
  }
  assertBackupIds(context.organizationId, context.backupId);
  const kek = await keyring.getFleDataKey(keyId, context.organizationId);
  const sealed = await sealDek(kek, rawDek, context);
  return `${ORG_WRAPPED_DEK_PREFIX}:${WRAPPED_DEK_VERSION}:${keyId}:${sealed}`;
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

  const sealed = {
    iv: decodeWrappedField(ivB64, BACKUP_IV_BYTES),
    ciphertext: decodeWrappedField(ctB64, BACKUP_DEK_CT_BYTES),
  };
  const dek = await open(
    await keyring.getFleDataKey(keyId, context.organizationId),
    buildBackupDekAad(context.backupId, context.organizationId),
    sealed,
    "Org-wrapped backup DEK authentication failed.",
  );
  return { dek, keyId };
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
  const salt = randomBytes(BACKUP_SALT_BYTES);
  const sealed = await sealDek(
    await derivePassphraseKek(normalizedPassphrase, salt),
    rawDek,
    context,
  );
  return `${PASSPHRASE_WRAPPED_DEK_PREFIX}:${WRAPPED_DEK_VERSION}:${WRAPPED_DEK_ITERATIONS_PART}:${encodeBase64Url(salt)}:${sealed}`;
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

  const salt = decodeWrappedField(saltB64, BACKUP_SALT_BYTES);
  const sealed = {
    iv: decodeWrappedField(ivB64, BACKUP_IV_BYTES),
    ciphertext: decodeWrappedField(ctB64, BACKUP_DEK_CT_BYTES),
  };
  return open(
    await derivePassphraseKek(normalizePassword(passphrase), salt),
    buildBackupDekAad(context.backupId, context.organizationId),
    sealed,
    "Passphrase-wrapped backup DEK authentication failed.",
  );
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

function isNonNegativeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function requireJsonObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new CryptoIntegrityError(`${label} must be a JSON object.`);
  }
  return value as Record<string, unknown>;
}

function normalizeAndValidateManifestTables(
  tables: unknown,
): Record<string, BackupTableManifestEntry> {
  const normalized: Record<string, BackupTableManifestEntry> = {};
  for (const [tableName, entry] of Object.entries(
    requireJsonObject(tables, "Backup manifest tables"),
  )) {
    if (tableName.trim().length === 0) {
      throw new CryptoIntegrityError("Backup manifest contains an empty table name.");
    }
    const { expectedChunkCount, rowCount } = requireJsonObject(
      entry,
      "Backup manifest table entry",
    );
    if (!isNonNegativeInteger(expectedChunkCount)) {
      throw new CryptoIntegrityError(
        "Backup manifest expectedChunkCount must be a non-negative integer.",
      );
    }
    if (rowCount !== undefined && !isNonNegativeInteger(rowCount)) {
      throw new CryptoIntegrityError("Backup manifest rowCount must be a non-negative integer.");
    }
    normalized[tableName] =
      rowCount === undefined ? { expectedChunkCount } : { expectedChunkCount, rowCount };
  }
  return normalized;
}

function buildManifest(
  scope: BackupScopeContext,
  tables: unknown,
  createdAt: unknown,
): BackupArchiveManifest {
  if (createdAt !== undefined && !isNonNegativeInteger(createdAt)) {
    throw new CryptoIntegrityError("Backup manifest createdAt must be a non-negative integer.");
  }
  return {
    version: BACKUP_MANIFEST_SCHEMA_VERSION,
    backupId: scope.backupId,
    organizationId: scope.organizationId,
    ...(createdAt !== undefined ? { createdAt } : {}),
    tables: normalizeAndValidateManifestTables(tables),
  };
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
 * The chunk AAD makes reordering, truncating, duplicating, or swapping chunks throw
 * `CryptoIntegrityError`. Readers must also compare the number of chunks with the authenticated
 * manifest's `expectedChunkCount`, which is what detects deleting every chunk of a table.
 */
export async function createBackupArchiveCrypto(
  options: CreateBackupArchiveCryptoOptions,
): Promise<BackupArchiveCrypto> {
  const { organizationId, backupId } = options;
  assertBackupIds(organizationId, backupId);
  const scope: BackupScopeContext = { organizationId, backupId };

  // Reopens the archive when a wrapped DEK is given, otherwise wraps a fresh random DEK.
  let wrappedDek = options.wrappedDek;
  let encKeyVersion = "passphrase";
  let rawDek: Uint8Array<ArrayBuffer>;
  if (wrappedDek === undefined) {
    rawDek = randomBytes(BACKUP_DEK_BYTES);
    if (options.passphrase !== undefined) {
      wrappedDek = await wrapBackupDekWithPassphrase(rawDek, options.passphrase, scope);
    } else {
      const { keyring, keyId = keyring.activeKeyId } = options;
      wrappedDek = await wrapBackupDekWithOrgKey(keyring, rawDek, scope, keyId);
      encKeyVersion = keyId;
    }
  } else if (options.passphrase !== undefined) {
    rawDek = await unwrapBackupDekWithPassphrase(wrappedDek, options.passphrase, scope);
  } else {
    const unwrapped = await unwrapBackupDekWithOrgKey(options.keyring, wrappedDek, scope);
    rawDek = unwrapped.dek;
    encKeyVersion = unwrapped.keyId;
  }

  let dekKey: CryptoKey;
  try {
    dekKey = await crypto.subtle.importKey("raw", rawDek, { name: "AES-GCM" }, false, [
      "encrypt",
      "decrypt",
    ]);
  } finally {
    rawDek.fill(0);
  }

  return {
    organizationId,
    backupId,
    wrappedDek,
    encKeyVersion,

    async encryptChunk(chunk, meta) {
      const { iv, ciphertext } = await seal(
        dekKey,
        buildBackupChunkAad(backupId, meta),
        typeof chunk === "string" ? utf8Encode(chunk) : toArrayBufferBytes(chunk),
      );
      return concatBytes(BACKUP_CHUNK_MAGIC, iv, ciphertext);
    },

    async decryptChunk(encryptedChunk, meta) {
      return open(
        dekKey,
        buildBackupChunkAad(backupId, meta),
        decodeFrame(encryptedChunk, BACKUP_CHUNK_MAGIC, "chunk"),
        "Encrypted backup chunk authentication failed (reordered, truncated, or tampered).",
      );
    },

    async encryptBackupManifest(tables, manifestOptions) {
      const { iv, ciphertext } = await seal(
        dekKey,
        buildBackupManifestAad(backupId, organizationId),
        utf8Encode(JSON.stringify(buildManifest(scope, tables, manifestOptions?.createdAt))),
      );
      return concatBytes(BACKUP_MANIFEST_MAGIC, iv, ciphertext);
    },

    async decryptBackupManifest(encryptedManifest) {
      const plaintext = await open(
        dekKey,
        buildBackupManifestAad(backupId, organizationId),
        decodeFrame(encryptedManifest, BACKUP_MANIFEST_MAGIC, "manifest"),
        "Encrypted backup manifest authentication failed.",
      );
      let parsed: unknown;
      try {
        parsed = JSON.parse(utf8Decode(plaintext));
      } catch {
        throw new CryptoIntegrityError("Decrypted backup manifest is not valid JSON.");
      }
      const manifest = requireJsonObject(parsed, "Decrypted backup manifest");
      if (
        manifest.version !== BACKUP_MANIFEST_SCHEMA_VERSION ||
        manifest.backupId !== backupId ||
        manifest.organizationId !== organizationId
      ) {
        throw new CryptoIntegrityError("Decrypted backup manifest identity or version mismatch.");
      }
      return buildManifest(scope, manifest.tables, manifest.createdAt);
    },
  };
}
