// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { Env } from "../env";
import { CryptoIntegrityError, ServiceMisconfiguredError } from "../shared/errors";
import {
  decodeBase64Url,
  decodeHex,
  encodeBase64Url,
  timingSafeEqualBytes,
  utf8Encode,
} from "./encoding";

export const KEY_ID_REGEX = /^[a-zA-Z0-9_-]{1,32}$/;

const FORBIDDEN_KEY_IDS = new Set(["__proto__", "constructor", "prototype"]);
const HEX_ONLY_REGEX = /^[0-9a-fA-F]+$/;
const MIN_AUTH_SECRET_BYTES = 32;
const EXACT_AES_KEY_BYTES = 32;

/**
 * Fixed domain-separation HKDF salt (RFC 5869 §3.1).
 * Master secrets (`AUTH_SECRET`, `ENCRYPTION_KEYS[*]`) are already high-entropy >= 256-bit IKM,
 * and subkeys must derive deterministically across Worker isolates and requests; a non-empty
 * protocol-scoped constant salt separates Rezolv's HKDF extract stage from other protocols
 * while prefix-free `HKDF_INFO` strings separate all 12 subkey domains in the expand stage.
 */
const HKDF_SALT = utf8Encode("rezolv:hkdf-salt:v1");

export const HKDF_INFO = {
  passwordPepper: "rezolv:password-pepper:v1",
  sessionToken: "rezolv:session-token:v1",
  csrfToken: "rezolv:csrf-token:v1",
  apiKey: "rezolv:api-key:v1",
  inviteResetToken: "rezolv:invite-reset-token:v1",
  uploadIntent: "rezolv:upload-intent:v1",
  csatToken: "rezolv:csat-token:v1",
  replyToken: "rezolv:reply-token:v1",
  fleDataPrefix: "rezolv:fle-data:v1:",
  blindIndex: "rezolv:blind-index:v1",
  searchToken: "rezolv:search-token:v1",
  r2SsecPrefix: "rezolv:r2-ssec:v1:",
} as const;

export type MasterSecretEnv = Partial<Pick<Env, "AUTH_SECRET" | "ENCRYPTION_KEYS">>;

export interface MasterSecretsSummary {
  readonly activeKeyId: string;
  readonly keyIds: readonly string[];
}

interface ParsedMasterSecrets {
  readonly authSecretBytes: Uint8Array<ArrayBuffer>;
  readonly activeKeyId: string;
  readonly keyIds: readonly string[];
  readonly encryptionKeys: ReadonlyMap<string, Uint8Array<ArrayBuffer>>;
}

interface BaseSecretHandle {
  readonly digest: string;
  readonly hkdfKey: CryptoKey;
}

interface ImportedMasterHandles {
  readonly authHandle: BaseSecretHandle;
  readonly encHandles: ReadonlyMap<string, BaseSecretHandle>;
}

class BoundedLruCache<K, V> {
  private readonly map = new Map<K, V>();
  private readonly maxEntries: number;

  constructor(maxEntries: number) {
    this.maxEntries = maxEntries;
  }

  get(key: K): V | undefined {
    const value = this.map.get(key);
    if (value === undefined) {
      return undefined;
    }
    this.map.delete(key);
    this.map.set(key, value);
    return value;
  }

  set(key: K, value: V): void {
    if (this.map.has(key)) {
      this.map.delete(key);
    } else if (this.map.size >= this.maxEntries) {
      const oldestKey = this.map.keys().next().value;
      if (oldestKey !== undefined) {
        this.map.delete(oldestKey);
      }
    }
    this.map.set(key, value);
  }

  clear(): void {
    this.map.clear();
  }

  get size(): number {
    return this.map.size;
  }
}

const MAX_BASE_KEY_CACHE_SIZE = 64;
const MAX_DERIVED_KEY_CACHE_SIZE = 512;
const MAX_R2_KEY_CACHE_SIZE = 256;

const baseHkdfKeyCache = new BoundedLruCache<string, CryptoKey>(MAX_BASE_KEY_CACHE_SIZE);
const derivedCryptoKeyCache = new BoundedLruCache<string, CryptoKey>(MAX_DERIVED_KEY_CACHE_SIZE);
const derivedR2KeyCache = new BoundedLruCache<string, Uint8Array<ArrayBuffer>>(
  MAX_R2_KEY_CACHE_SIZE,
);

/**
 * Clears per-isolate derived key caches (for unit tests verifying cache/eviction behavior).
 */
export function clearKeyringCache(): void {
  baseHkdfKeyCache.clear();
  derivedCryptoKeyCache.clear();
  derivedR2KeyCache.clear();
}

/**
 * Returns current per-isolate cache occupancy metrics (non-sensitive counters).
 */
export function getKeyringCacheStats(): {
  readonly baseKeys: number;
  readonly derivedKeys: number;
  readonly r2Keys: number;
} {
  return {
    baseKeys: baseHkdfKeyCache.size,
    derivedKeys: derivedCryptoKeyCache.size,
    r2Keys: derivedR2KeyCache.size,
  };
}

export function isValidKeyId(keyId: unknown): keyId is string {
  return typeof keyId === "string" && KEY_ID_REGEX.test(keyId) && !FORBIDDEN_KEY_IDS.has(keyId);
}

function zeroParsedSecrets(parsed: ParsedMasterSecrets): void {
  parsed.authSecretBytes.fill(0);
  for (const rawKey of parsed.encryptionKeys.values()) {
    rawKey.fill(0);
  }
}

function decodeAuthSecret(raw: unknown): Uint8Array<ArrayBuffer> {
  if (typeof raw !== "string" || raw.length === 0) {
    throw new ServiceMisconfiguredError("AUTH_SECRET is missing or empty.");
  }

  // Pure hex strings must provide >= 64 even hex characters (>= 32 bytes = 256 bits)
  // so 44..62-char hex secrets cannot bypass entropy validation via base64url decoding.
  if (HEX_ONLY_REGEX.test(raw)) {
    if (raw.length < MIN_AUTH_SECRET_BYTES * 2 || raw.length % 2 !== 0) {
      throw new ServiceMisconfiguredError(
        "AUTH_SECRET hex value must contain at least 32 bytes (64 hex characters).",
      );
    }
    return decodeHex(raw);
  }

  let decoded: Uint8Array<ArrayBuffer>;
  try {
    decoded = decodeBase64Url(raw);
  } catch {
    throw new ServiceMisconfiguredError(
      "AUTH_SECRET must be a valid unpadded base64url or hex secret of at least 32 bytes.",
    );
  }

  if (decoded.byteLength < MIN_AUTH_SECRET_BYTES) {
    throw new ServiceMisconfiguredError(
      "AUTH_SECRET must decode to at least 32 bytes (256 bits) of entropy.",
    );
  }

  return decoded;
}

function parseMasterSecrets(env: MasterSecretEnv): ParsedMasterSecrets {
  const authSecretBytes = decodeAuthSecret(env.AUTH_SECRET);

  if (typeof env.ENCRYPTION_KEYS !== "string" || env.ENCRYPTION_KEYS.trim().length === 0) {
    authSecretBytes.fill(0);
    throw new ServiceMisconfiguredError("ENCRYPTION_KEYS is missing or empty.");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(env.ENCRYPTION_KEYS);
  } catch {
    authSecretBytes.fill(0);
    throw new ServiceMisconfiguredError("ENCRYPTION_KEYS must be valid JSON.");
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    authSecretBytes.fill(0);
    throw new ServiceMisconfiguredError("ENCRYPTION_KEYS must be a JSON object.");
  }

  const record = parsed as Record<string, unknown>;
  const active = record.active;
  const keysRaw = record.keys;

  if (!isValidKeyId(active)) {
    authSecretBytes.fill(0);
    throw new ServiceMisconfiguredError("ENCRYPTION_KEYS.active must be a valid key identifier.");
  }

  if (keysRaw === null || typeof keysRaw !== "object" || Array.isArray(keysRaw)) {
    authSecretBytes.fill(0);
    throw new ServiceMisconfiguredError("ENCRYPTION_KEYS.keys must be a JSON object.");
  }

  const keysRecord = keysRaw as Record<string, unknown>;
  const keyEntries = Object.entries(keysRecord);
  if (keyEntries.length === 0) {
    authSecretBytes.fill(0);
    throw new ServiceMisconfiguredError("ENCRYPTION_KEYS.keys must define at least one key.");
  }

  const encryptionKeys = new Map<string, Uint8Array<ArrayBuffer>>();
  const keyIds: string[] = [];

  try {
    for (const [keyId, encodedKey] of keyEntries) {
      if (!isValidKeyId(keyId)) {
        throw new ServiceMisconfiguredError("ENCRYPTION_KEYS contains an invalid key identifier.");
      }
      if (typeof encodedKey !== "string" || encodedKey.length === 0) {
        throw new ServiceMisconfiguredError("ENCRYPTION_KEYS contains a non-string key entry.");
      }
      let decodedKey: Uint8Array<ArrayBuffer>;
      try {
        decodedKey = decodeBase64Url(encodedKey);
      } catch {
        throw new ServiceMisconfiguredError(
          "ENCRYPTION_KEYS contains a key that is not valid strict base64url.",
        );
      }
      if (decodedKey.byteLength !== EXACT_AES_KEY_BYTES) {
        decodedKey.fill(0);
        throw new ServiceMisconfiguredError(
          "Every key in ENCRYPTION_KEYS must decode to exactly 32 bytes (256 bits).",
        );
      }
      if (timingSafeEqualBytes(authSecretBytes, decodedKey)) {
        decodedKey.fill(0);
        throw new ServiceMisconfiguredError(
          "AUTH_SECRET must not be reused as an encryption key in ENCRYPTION_KEYS.",
        );
      }
      encryptionKeys.set(keyId, decodedKey);
      keyIds.push(keyId);
    }

    if (!Object.prototype.hasOwnProperty.call(keysRecord, active) || !encryptionKeys.has(active)) {
      throw new ServiceMisconfiguredError(
        "ENCRYPTION_KEYS.active must reference an existing key in ENCRYPTION_KEYS.keys.",
      );
    }
  } catch (err) {
    authSecretBytes.fill(0);
    for (const rawKey of encryptionKeys.values()) {
      rawKey.fill(0);
    }
    throw err;
  }

  return {
    authSecretBytes,
    activeKeyId: active,
    keyIds,
    encryptionKeys,
  };
}

/**
 * Fails closed with `ServiceMisconfiguredError` (HTTP 503, `service_misconfigured`)
 * if `AUTH_SECRET` or `ENCRYPTION_KEYS` is missing, weak, malformed, or reuses key material.
 */
export function assertMasterSecrets(env: MasterSecretEnv): MasterSecretsSummary {
  const parsed = parseMasterSecrets(env);
  try {
    return {
      activeKeyId: parsed.activeKeyId,
      keyIds: parsed.keyIds,
    };
  } finally {
    zeroParsedSecrets(parsed);
  }
}

function assertNonEmptyOrgId(organizationId: string): void {
  if (typeof organizationId !== "string" || organizationId.trim().length === 0) {
    throw new CryptoIntegrityError("Organization ID is required for tenant-scoped key derivation.");
  }
}

async function resolveBaseSecretHandle(
  rawBytes: Uint8Array<ArrayBuffer>,
): Promise<BaseSecretHandle> {
  const digestBuffer = await crypto.subtle.digest("SHA-256", rawBytes);
  const digest = encodeBase64Url(new Uint8Array(digestBuffer));

  const cached = baseHkdfKeyCache.get(digest);
  if (cached) {
    return { digest, hkdfKey: cached };
  }

  const hkdfKey = await crypto.subtle.importKey("raw", rawBytes, "HKDF", false, [
    "deriveKey",
    "deriveBits",
  ]);
  baseHkdfKeyCache.set(digest, hkdfKey);
  return { digest, hkdfKey };
}

async function importAndZeroMasterSecrets(
  parsed: ParsedMasterSecrets,
): Promise<ImportedMasterHandles> {
  try {
    const authHandle = await resolveBaseSecretHandle(parsed.authSecretBytes);
    const encHandles = new Map<string, BaseSecretHandle>();
    for (const [keyId, rawKey] of parsed.encryptionKeys) {
      encHandles.set(keyId, await resolveBaseSecretHandle(rawKey));
    }
    return { authHandle, encHandles };
  } finally {
    zeroParsedSecrets(parsed);
  }
}

async function deriveCachedHmacKey(handle: BaseSecretHandle, info: string): Promise<CryptoKey> {
  const cacheKey = `${handle.digest}\0hmac\0${info}`;
  const cached = derivedCryptoKeyCache.get(cacheKey);
  if (cached) {
    return cached;
  }

  const derived = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: HKDF_SALT,
      info: utf8Encode(info),
    },
    handle.hkdfKey,
    {
      name: "HMAC",
      hash: "SHA-256",
      length: 256,
    },
    false,
    ["sign"],
  );
  derivedCryptoKeyCache.set(cacheKey, derived);
  return derived;
}

async function deriveCachedAesGcmKey(handle: BaseSecretHandle, info: string): Promise<CryptoKey> {
  const cacheKey = `${handle.digest}\0aes-gcm\0${info}`;
  const cached = derivedCryptoKeyCache.get(cacheKey);
  if (cached) {
    return cached;
  }

  const derived = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: HKDF_SALT,
      info: utf8Encode(info),
    },
    handle.hkdfKey,
    {
      name: "AES-GCM",
      length: 256,
    },
    false,
    ["encrypt", "decrypt"],
  );
  derivedCryptoKeyCache.set(cacheKey, derived);
  return derived;
}

async function deriveCachedRaw32Bytes(
  handle: BaseSecretHandle,
  info: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const cacheKey = `${handle.digest}\0raw32\0${info}`;
  const cached = derivedR2KeyCache.get(cacheKey);
  if (cached) {
    return new Uint8Array(cached);
  }

  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: HKDF_SALT,
      info: utf8Encode(info),
    },
    handle.hkdfKey,
    256,
  );
  const derived = new Uint8Array(bits);
  derivedR2KeyCache.set(cacheKey, derived);
  return new Uint8Array(derived);
}

/**
 * Domain-separated HKDF-SHA-256 keyring deriving and caching non-extractable Web Crypto subkeys.
 * Immediately imports master secrets into non-extractable HKDF `CryptoKey` handles and zeroes
 * all temporary raw byte buffers without retaining raw master secrets on the instance.
 */
export class Keyring {
  readonly activeKeyId: string;
  readonly keyIds: readonly string[];

  private readonly keyIdSet: ReadonlySet<string>;
  private resolvedHandles: ImportedMasterHandles | null = null;
  private handlesPromise: Promise<ImportedMasterHandles> | null;

  constructor(parsed: ParsedMasterSecrets) {
    this.activeKeyId = parsed.activeKeyId;
    this.keyIds = Object.freeze([...parsed.keyIds]);
    this.keyIdSet = new Set(parsed.keyIds);

    const pending = importAndZeroMasterSecrets(parsed);
    this.handlesPromise = pending;
    void pending.then(
      (handles) => {
        this.resolvedHandles = handles;
        this.handlesPromise = null;
      },
      () => {
        // Error will be surfaced when a caller awaits `getHandles()`.
      },
    );
  }

  hasKey(keyId: string): boolean {
    return this.keyIdSet.has(keyId);
  }

  /**
   * Returns all key IDs other than `activeKeyId` for equality-seek key-rotation queries.
   */
  retiredKeyIds(): readonly string[] {
    return this.keyIds.filter((id) => id !== this.activeKeyId);
  }

  private async getHandles(): Promise<ImportedMasterHandles> {
    if (this.resolvedHandles) {
      return this.resolvedHandles;
    }
    if (!this.handlesPromise) {
      throw new CryptoIntegrityError("Keyring handles are unavailable.");
    }
    const handles = await this.handlesPromise;
    this.resolvedHandles = handles;
    this.handlesPromise = null;
    return handles;
  }

  private async getAuthHandle(): Promise<BaseSecretHandle> {
    return (await this.getHandles()).authHandle;
  }

  private async getEncryptionHandle(keyId: string): Promise<BaseSecretHandle> {
    const handle = (await this.getHandles()).encHandles.get(keyId);
    if (!handle) {
      throw new CryptoIntegrityError("Unknown encryption key identifier.");
    }
    return handle;
  }

  // --- AUTH_SECRET derived subkeys (8 domain-separated HMAC-SHA-256 keys) ---

  async getPasswordPepperKey(): Promise<CryptoKey> {
    return deriveCachedHmacKey(await this.getAuthHandle(), HKDF_INFO.passwordPepper);
  }

  async getSessionTokenKey(): Promise<CryptoKey> {
    return deriveCachedHmacKey(await this.getAuthHandle(), HKDF_INFO.sessionToken);
  }

  async getCsrfTokenKey(): Promise<CryptoKey> {
    return deriveCachedHmacKey(await this.getAuthHandle(), HKDF_INFO.csrfToken);
  }

  async getApiKeyHashKey(): Promise<CryptoKey> {
    return deriveCachedHmacKey(await this.getAuthHandle(), HKDF_INFO.apiKey);
  }

  async getAuthTokenKey(): Promise<CryptoKey> {
    return deriveCachedHmacKey(await this.getAuthHandle(), HKDF_INFO.inviteResetToken);
  }

  async getUploadIntentKey(): Promise<CryptoKey> {
    return deriveCachedHmacKey(await this.getAuthHandle(), HKDF_INFO.uploadIntent);
  }

  async getCsatTokenKey(): Promise<CryptoKey> {
    return deriveCachedHmacKey(await this.getAuthHandle(), HKDF_INFO.csatToken);
  }

  async getReplyTokenKey(): Promise<CryptoKey> {
    return deriveCachedHmacKey(await this.getAuthHandle(), HKDF_INFO.replyToken);
  }

  // --- ENCRYPTION_KEYS[keyId] derived subkeys (4 domain-separated families) ---

  async getFleDataKey(keyId: string, organizationId: string): Promise<CryptoKey> {
    assertNonEmptyOrgId(organizationId);
    return deriveCachedAesGcmKey(
      await this.getEncryptionHandle(keyId),
      `${HKDF_INFO.fleDataPrefix}${organizationId}`,
    );
  }

  async getBlindIndexKey(keyId: string = this.activeKeyId): Promise<CryptoKey> {
    return deriveCachedHmacKey(await this.getEncryptionHandle(keyId), HKDF_INFO.blindIndex);
  }

  async getSearchTokenKey(keyId: string = this.activeKeyId): Promise<CryptoKey> {
    return deriveCachedHmacKey(await this.getEncryptionHandle(keyId), HKDF_INFO.searchToken);
  }

  async getR2SsecKey(keyId: string, organizationId: string): Promise<Uint8Array<ArrayBuffer>> {
    assertNonEmptyOrgId(organizationId);
    return deriveCachedRaw32Bytes(
      await this.getEncryptionHandle(keyId),
      `${HKDF_INFO.r2SsecPrefix}${organizationId}`,
    );
  }
}

/**
 * Validates master secrets and constructs a `Keyring` instance backed by per-isolate LRU caches.
 */
export function createKeyring(env: MasterSecretEnv): Keyring {
  return new Keyring(parseMasterSecrets(env));
}
