// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { env } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import ftsMigrationSql from "../../drizzle/migrations/0001_fts5.sql?raw";
import {
  API_KEY_PREFIX,
  assertMasterSecrets,
  buildBackupChunkAad,
  buildBackupDekAad,
  buildBackupManifestAad,
  buildFleAad,
  buildFtsQuery,
  clearKeyringCache,
  computeBlindIndex,
  computeBlindIndexCandidates,
  computeSearchToken,
  createBackupArchiveCrypto,
  createKeyring,
  CryptoIntegrityError,
  CSAT_DEFAULT_TTL_SECONDS,
  decodeBase32,
  decodeBase64Url,
  decodeHex,
  DECOY_HASH,
  decryptBackupManifest,
  decryptField,
  decryptNullableField,
  deriveR2SsecKey,
  encodeBase32,
  encodeBase64Url,
  encodeHex,
  encryptBackupManifest,
  encryptField,
  encryptNullableField,
  extractApiKeyPrefix,
  extractSearchWords,
  generateApiKey,
  generateCsrfToken,
  generateOneTimeToken,
  generateSessionToken,
  getKeyringCacheStats,
  hashApiKey,
  hashCsrfToken,
  hashInviteOrResetToken,
  hashPassword,
  hashSessionToken,
  HKDF_INFO,
  indexSearchContent,
  isApiKeyFormat,
  isEncryptedEnvelope,
  isR2SsecEnabled,
  MAX_SEARCH_INPUT_BYTES,
  MAX_SEARCH_UNIQUE_WORDS,
  normalizeBlindIndexValue,
  parseEnvelopeHeader,
  parsePasswordHash,
  PBKDF2_ITERATIONS,
  reencryptField,
  reencryptNullableField,
  resolveSearchEncryptionMode,
  rewrapBackupDek,
  signCsatToken,
  signReplyToTag,
  signUploadIntentToken,
  signWebhookPayload,
  timingSafeEqualBytes,
  timingSafeEqualStrings,
  unwrapBackupDekWithOrgKey,
  unwrapBackupDekWithPassphrase,
  utf8Decode,
  utf8Encode,
  validatePasswordPolicy,
  verifyCsatToken,
  verifyPassword,
  verifyPasswordOrDecoy,
  verifyReplyToTag,
  verifyUploadIntentToken,
  verifyWebhookSignature,
  WEBHOOK_SIGNATURE_TOLERANCE_SECONDS,
  wrapBackupDekWithOrgKey,
  wrapBackupDekWithPassphrase,
  type FleFieldContext,
  type MasterSecretEnv,
} from "../../src/crypto";
import {
  AppError,
  ERROR_CODES,
  ServiceMisconfiguredError,
  ValidationError,
} from "../../src/shared/errors";

function makeKeyBase64Url(seedByte: number): string {
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    bytes[i] = (seedByte + i * 7) & 0xff;
  }
  return encodeBase64Url(bytes);
}

const KEY_1 = makeKeyBase64Url(0x11);
const KEY_2 = makeKeyBase64Url(0x55);
const KEY_3 = makeKeyBase64Url(0x99);
const AUTH_SECRET_1 = makeKeyBase64Url(0xa1);
const AUTH_SECRET_2 = makeKeyBase64Url(0xb2);

function makeEnv(overrides?: Partial<MasterSecretEnv>): MasterSecretEnv {
  return {
    AUTH_SECRET: AUTH_SECRET_1,
    ENCRYPTION_KEYS: JSON.stringify({
      active: "k1",
      keys: { k1: KEY_1 },
    }),
    ...overrides,
  };
}

function makeRotatedEnv(): MasterSecretEnv {
  return {
    AUTH_SECRET: AUTH_SECRET_1,
    ENCRYPTION_KEYS: JSON.stringify({
      active: "k2",
      keys: { k1: KEY_1, k2: KEY_2 },
    }),
  };
}

function flipBase64UrlByte(b64: string, byteIndex = 0): string {
  const bytes = decodeBase64Url(b64);
  bytes[byteIndex] = bytes[byteIndex]! ^ 0x01;
  return encodeBase64Url(bytes);
}

describe("Phase 2a — Encoding & Length-Safe Constant-Time Comparison", () => {
  it("round-trips base64url across lengths 0..64 and rejects malformed/non-canonical encodings", () => {
    for (let len = 0; len <= 64; len++) {
      const data = new Uint8Array(len);
      for (let i = 0; i < len; i++) {
        data[i] = (len * 31 + i * 17) & 0xff;
      }
      const encoded = encodeBase64Url(data);
      expect(encoded).toMatch(/^[A-Za-z0-9_-]*$/);
      expect(encoded).not.toContain("=");
      expect(decodeBase64Url(encoded)).toEqual(data);
    }

    // Invalid length (mod 4 === 1)
    expect(() => decodeBase64Url("a")).toThrow(RangeError);
    expect(() => decodeBase64Url("abcde")).toThrow(RangeError);
    // Padding and standard base64 chars rejected
    expect(() => decodeBase64Url("YWJj=")).toThrow(RangeError);
    expect(() => decodeBase64Url("ab+c")).toThrow(RangeError);
    expect(() => decodeBase64Url("ab/c")).toThrow(RangeError);
    expect(() => decodeBase64Url("ab c")).toThrow(RangeError);
    // Non-canonical trailing bits: 1 byte (len % 4 === 2) must have bottom 4 bits = 0
    expect(() => decodeBase64Url("AB")).toThrow(RangeError); // 'B' = 0b000001
    expect(() => decodeBase64Url("AP")).toThrow(RangeError); // 'P' = 0b001111
    expect(decodeBase64Url("AA")).toEqual(new Uint8Array([0]));
    expect(decodeBase64Url("AQ")).toEqual(new Uint8Array([1])); // 'Q' = 0b010000
    // Non-canonical trailing bits: 2 bytes (len % 4 === 3) must have bottom 2 bits = 0
    expect(() => decodeBase64Url("AAB")).toThrow(RangeError); // 'B' = 0b000001
    expect(() => decodeBase64Url("AAD")).toThrow(RangeError); // 'D' = 0b000011
    expect(decodeBase64Url("AAE")).toEqual(new Uint8Array([0, 1])); // 'E' = 0b000100
  });

  it("matches official RFC 4648 base32 vectors (lowercase unpadded) and rejects non-canonical inputs", () => {
    const vectors: readonly [string, string][] = [
      ["", ""],
      ["f", "my"],
      ["fo", "mzxq"],
      ["foo", "mzxw6"],
      ["foob", "mzxw6yq"],
      ["fooba", "mzxw6ytb"],
      ["foobar", "mzxw6ytboi"],
    ];

    for (const [plain, expectedB32] of vectors) {
      const bytes = utf8Encode(plain);
      const encoded = encodeBase32(bytes);
      expect(encoded).toBe(expectedB32);
      expect(decodeBase32(encoded)).toEqual(bytes);
    }

    // Exact sizing invariants for search tokens (16B -> 26 chars) and reply-to tags (10B -> 16 chars)
    const bytes16 = new Uint8Array(16).fill(0xab);
    expect(encodeBase32(bytes16)).toMatch(/^[a-z2-7]{26}$/);
    expect(decodeBase32(encodeBase32(bytes16))).toEqual(bytes16);

    const bytes10 = new Uint8Array(10).fill(0x5c);
    expect(encodeBase32(bytes10)).toMatch(/^[a-z2-7]{16}$/);
    expect(decodeBase32(encodeBase32(bytes10))).toEqual(bytes10);

    // Reject uppercase, padding, invalid chars (0, 1, 8, 9), invalid lengths (rem 1, 3, 6), non-canonical bits
    expect(() => decodeBase32("MY")).toThrow(RangeError);
    expect(() => decodeBase32("my======")).toThrow(RangeError);
    expect(() => decodeBase32("a0")).toThrow(RangeError);
    expect(() => decodeBase32("a1")).toThrow(RangeError);
    expect(() => decodeBase32("a8")).toThrow(RangeError);
    expect(() => decodeBase32("a9")).toThrow(RangeError);
    expect(() => decodeBase32("a")).toThrow(RangeError);
    expect(() => decodeBase32("abc")).toThrow(RangeError);
    expect(() => decodeBase32("abcdef")).toThrow(RangeError);
    // "mz" has trailing bit 1 set ('z' = 25 = 0b11001, bottom 2 bits = 01 != 0)
    expect(() => decodeBase32("mz")).toThrow(RangeError);
  });

  it("round-trips hex and UTF-8 with strict error handling", () => {
    const sample = new Uint8Array([0x00, 0x0f, 0x10, 0xde, 0xad, 0xbe, 0xef, 0xff]);
    expect(encodeHex(sample)).toBe("000f10deadbeefff");
    expect(decodeHex("000f10deadbeefff")).toEqual(sample);
    expect(decodeHex("000F10DEADBEEFFF")).toEqual(sample);

    expect(() => decodeHex("abc")).toThrow(RangeError);
    expect(() => decodeHex("zz")).toThrow(RangeError);

    const unicode = "Rezolv — café naïve 日本語 🔐";
    expect(utf8Decode(utf8Encode(unicode))).toBe(unicode);
    // Fatal UTF-8 decoding rejects invalid continuation byte
    expect(() => utf8Decode(new Uint8Array([0xff, 0xfe]))).toThrow(TypeError);
  });

  it("performs length-safe constant-time comparisons on workerd without throwing on length mismatch", () => {
    const a = utf8Encode("rezolv-constant-time-buffer-32b!");
    const b = utf8Encode("rezolv-constant-time-buffer-32b!");
    const diffLast = utf8Encode("rezolv-constant-time-buffer-32b?");
    const diffFirst = utf8Encode("Rezolv-constant-time-buffer-32b!");
    const shorter = utf8Encode("rezolv-short");
    const empty = new Uint8Array(0);

    expect(timingSafeEqualBytes(a, b)).toBe(true);
    expect(timingSafeEqualBytes(empty, new Uint8Array(0))).toBe(true);
    expect(timingSafeEqualBytes(a, diffLast)).toBe(false);
    expect(timingSafeEqualBytes(a, diffFirst)).toBe(false);
    expect(timingSafeEqualBytes(a, shorter)).toBe(false);
    expect(timingSafeEqualBytes(shorter, a)).toBe(false);
    expect(timingSafeEqualBytes(empty, a)).toBe(false);
    expect(timingSafeEqualBytes(a, empty)).toBe(false);

    expect(timingSafeEqualStrings("token-alpha", "token-alpha")).toBe(true);
    expect(timingSafeEqualStrings("token-alpha", "token-beta")).toBe(false);
    expect(timingSafeEqualStrings("token-alpha", "token-alpha-extra")).toBe(false);
  });
});

describe("Phase 2a — Master Secret Validation & HKDF-SHA-256 Keyring", () => {
  it("accepts valid base64url and hex AUTH_SECRET plus vitest.config.ts workerd bindings", () => {
    const summaryFromWorkerdEnv = assertMasterSecrets(env);
    expect(summaryFromWorkerdEnv).toEqual({ activeKeyId: "k1", keyIds: ["k1"] });

    const hexSecret64 = "0123456789abcdef".repeat(4); // 64 hex chars = 32 bytes
    const summaryHex = assertMasterSecrets(makeEnv({ AUTH_SECRET: hexSecret64 }));
    expect(summaryHex).toEqual({ activeKeyId: "k1", keyIds: ["k1"] });

    const rotatedSummary = assertMasterSecrets(makeRotatedEnv());
    expect(rotatedSummary).toEqual({ activeKeyId: "k2", keyIds: ["k1", "k2"] });
  });

  it("fails closed with 503 service_misconfigured on missing, weak, or malformed secrets", () => {
    const invalidEnvs: readonly [string, MasterSecretEnv][] = [
      ["missing AUTH_SECRET", { ENCRYPTION_KEYS: makeEnv().ENCRYPTION_KEYS }],
      ["empty AUTH_SECRET", makeEnv({ AUTH_SECRET: "" })],
      [
        "31-byte base64url AUTH_SECRET",
        makeEnv({ AUTH_SECRET: encodeBase64Url(new Uint8Array(31)) }),
      ],
      ["62-char hex AUTH_SECRET (only 31 bytes)", makeEnv({ AUTH_SECRET: "a".repeat(62) })],
      ["65-char odd hex AUTH_SECRET", makeEnv({ AUTH_SECRET: "a".repeat(65) })],
      ["padded base64 AUTH_SECRET", makeEnv({ AUTH_SECRET: `${AUTH_SECRET_1}=` })],
      ["whitespace AUTH_SECRET", makeEnv({ AUTH_SECRET: ` ${AUTH_SECRET_1} ` })],
      ["missing ENCRYPTION_KEYS", { AUTH_SECRET: AUTH_SECRET_1 }],
      ["malformed JSON ENCRYPTION_KEYS", makeEnv({ ENCRYPTION_KEYS: "{not-json" })],
      ["array JSON ENCRYPTION_KEYS", makeEnv({ ENCRYPTION_KEYS: "[]" })],
      [
        "empty keys object",
        makeEnv({ ENCRYPTION_KEYS: JSON.stringify({ active: "k1", keys: {} }) }),
      ],
      [
        "active missing from keys",
        makeEnv({ ENCRYPTION_KEYS: JSON.stringify({ active: "k2", keys: { k1: KEY_1 } }) }),
      ],
      [
        "prototype active bypass attempt",
        makeEnv({
          ENCRYPTION_KEYS: JSON.stringify({ active: "toString", keys: { k1: KEY_1 } }),
        }),
      ],
      [
        "__proto__ keyId rejected",
        makeEnv({
          ENCRYPTION_KEYS: `{"active":"k1","keys":{"k1":"${KEY_1}","__proto__":"${KEY_2}"}}`,
        }),
      ],
      [
        "invalid keyId charset (colon)",
        makeEnv({ ENCRYPTION_KEYS: JSON.stringify({ active: "k:1", keys: { "k:1": KEY_1 } }) }),
      ],
      [
        "invalid keyId too long (33 chars)",
        makeEnv({
          ENCRYPTION_KEYS: JSON.stringify({
            active: "a".repeat(33),
            keys: { ["a".repeat(33)]: KEY_1 },
          }),
        }),
      ],
      [
        "key shorter than 32 bytes (31 bytes)",
        makeEnv({
          ENCRYPTION_KEYS: JSON.stringify({
            active: "k1",
            keys: { k1: encodeBase64Url(new Uint8Array(31)) },
          }),
        }),
      ],
      [
        "key longer than 32 bytes (33 bytes)",
        makeEnv({
          ENCRYPTION_KEYS: JSON.stringify({
            active: "k1",
            keys: { k1: encodeBase64Url(new Uint8Array(33)) },
          }),
        }),
      ],
      [
        "key with padding =",
        makeEnv({
          ENCRYPTION_KEYS: JSON.stringify({ active: "k1", keys: { k1: `${KEY_1}=` } }),
        }),
      ],
      [
        "AUTH_SECRET reused as active ENCRYPTION_KEYS entry (base64url)",
        makeEnv({
          AUTH_SECRET: KEY_1,
          ENCRYPTION_KEYS: JSON.stringify({ active: "k1", keys: { k1: KEY_1 } }),
        }),
      ],
      [
        "AUTH_SECRET (hex) reused as retired ENCRYPTION_KEYS entry",
        makeEnv({
          AUTH_SECRET: encodeHex(decodeBase64Url(KEY_1)),
          ENCRYPTION_KEYS: JSON.stringify({ active: "k2", keys: { k1: KEY_1, k2: KEY_2 } }),
        }),
      ],
    ];

    for (const [label, badEnv] of invalidEnvs) {
      let caught: unknown;
      try {
        assertMasterSecrets(badEnv);
      } catch (err) {
        caught = err;
      }
      expect(caught, `Expected failure for: ${label}`).toBeInstanceOf(ServiceMisconfiguredError);
      expect(caught, `Expected AppError for: ${label}`).toBeInstanceOf(AppError);
      const appErr = caught as AppError;
      expect(appErr.status, label).toBe(503);
      expect(appErr.code, label).toBe(ERROR_CODES.SERVICE_MISCONFIGURED);
    }
  });

  it("derives non-extractable, strictly domain-separated subkeys across all 12 HKDF contexts and caches via bounded LRU", async () => {
    clearKeyringCache();
    const keyring = createKeyring(makeRotatedEnv());

    expect(keyring.activeKeyId).toBe("k2");
    expect(keyring.keyIds).toEqual(["k1", "k2"]);
    expect(keyring.retiredKeyIds()).toEqual(["k1"]);
    expect(keyring.hasKey("k1")).toBe(true);
    expect(keyring.hasKey("k2")).toBe(true);
    expect(keyring.hasKey("k3")).toBe(false);

    // Verify all 8 AUTH_SECRET HMAC subkeys are non-extractable and produce distinct MACs on identical input
    const authSubkeys = [
      await keyring.getPasswordPepperKey(),
      await keyring.getSessionTokenKey(),
      await keyring.getCsrfTokenKey(),
      await keyring.getApiKeyHashKey(),
      await keyring.getAuthTokenKey(),
      await keyring.getUploadIntentKey(),
      await keyring.getCsatTokenKey(),
      await keyring.getReplyTokenKey(),
    ];

    const probe = utf8Encode("domain-separation-probe");
    const macs = new Set<string>();
    for (const key of authSubkeys) {
      expect(key.extractable).toBe(false);
      const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, probe));
      macs.add(encodeBase64Url(sig));
    }
    expect(macs.size).toBe(8);

    // Verify ENCRYPTION_KEYS derived HMAC subkeys are also distinct from AUTH subkeys and from each other
    const blindK1 = await keyring.getBlindIndexKey("k1");
    const blindK2 = await keyring.getBlindIndexKey("k2");
    const searchK1 = await keyring.getSearchTokenKey("k1");
    const searchK2 = await keyring.getSearchTokenKey("k2");
    for (const key of [blindK1, blindK2, searchK1, searchK2]) {
      expect(key.extractable).toBe(false);
      const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, probe));
      macs.add(encodeBase64Url(sig));
    }
    expect(macs.size).toBe(12);

    // Verify AES-GCM FLE data keys are non-extractable and distinct per org and keyId
    const fleOrgA = await keyring.getFleDataKey("k2", "org_a");
    const fleOrgB = await keyring.getFleDataKey("k2", "org_b");
    expect(fleOrgA.extractable).toBe(false);
    expect(fleOrgB.extractable).toBe(false);
    expect(fleOrgA).not.toBe(fleOrgB);

    // Same keyring + fresh keyring with identical secrets hit per-isolate cache
    const keyringClone = createKeyring(makeRotatedEnv());
    expect(await keyringClone.getFleDataKey("k2", "org_a")).toBe(fleOrgA);

    // Different secret MUST NOT hit old cache
    const otherKeyring = createKeyring(makeEnv({ AUTH_SECRET: AUTH_SECRET_2 }));
    expect(await otherKeyring.getSessionTokenKey()).not.toBe(authSubkeys[1]);

    // Verify all 12 HKDF info strings are distinct and prefix-free
    const infoValues = Object.values(HKDF_INFO);
    expect(new Set(infoValues).size).toBe(12);

    // Unknown key ID and empty org ID fail closed with CryptoIntegrityError
    await expect(keyring.getFleDataKey("k_missing", "org_a")).rejects.toBeInstanceOf(
      CryptoIntegrityError,
    );
    await expect(keyring.getFleDataKey("k2", "")).rejects.toBeInstanceOf(CryptoIntegrityError);
    await expect(keyring.getR2SsecKey("k2", "   ")).rejects.toBeInstanceOf(CryptoIntegrityError);

    // Verify Keyring retains zero raw master secret Uint8Array buffers on the instance
    for (const propValue of Object.values(keyring as unknown as Record<string, unknown>)) {
      expect(propValue instanceof Uint8Array).toBe(false);
    }

    // Verify LRU cache bound holds under > 512 distinct org derivations
    for (let i = 0; i < 530; i++) {
      await keyring.getFleDataKey("k2", `org_evict_${i}`);
    }
    const stats = getKeyringCacheStats();
    expect(stats.derivedKeys).toBeLessThanOrEqual(512);
  });
});

describe("Phase 2a — AES-256-GCM Field-Level Encryption & 6-Field AAD", () => {
  const baseCtx: FleFieldContext = {
    organizationId: "org_alpha",
    tableName: "tickets",
    rowId: "tkt_001",
    columnName: "subject",
  };

  it("encrypts and decrypts strings (including empty, Unicode, large) with fresh random 96-bit IVs", async () => {
    const keyring = createKeyring(makeEnv());

    const samples = [
      "",
      "Billing invoice #1042",
      "Unicode support: résumé, こんにちは, 🚨",
      "x".repeat(65_536),
    ];

    for (const plaintext of samples) {
      const ct1 = await encryptField(keyring, baseCtx, plaintext);
      const ct2 = await encryptField(keyring, baseCtx, plaintext);

      expect(isEncryptedEnvelope(ct1)).toBe(true);
      expect(ct1).toMatch(/^enc:v1:k1:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]{22,}$/);
      expect(ct1).not.toBe(ct2); // Fresh random IV every write
      expect(parseEnvelopeHeader(ct1)).toEqual({ version: "v1", keyId: "k1" });

      expect(await decryptField(keyring, baseCtx, ct1)).toBe(plaintext);
      expect(await decryptField(keyring, baseCtx, ct2)).toBe(plaintext);
    }

    // Nullable helpers preserve null/undefined while still encrypting ""
    expect(await encryptNullableField(keyring, baseCtx, null)).toBeNull();
    expect(await encryptNullableField(keyring, baseCtx, undefined)).toBeNull();
    expect(await decryptNullableField(keyring, baseCtx, null)).toBeNull();
    expect(await decryptNullableField(keyring, baseCtx, undefined)).toBeNull();
    const emptyEnv = await encryptNullableField(keyring, baseCtx, "");
    expect(emptyEnv).not.toBeNull();
    expect(await decryptNullableField(keyring, baseCtx, emptyEnv)).toBe("");
    await expect(decryptNullableField(keyring, baseCtx, "")).rejects.toBeInstanceOf(
      CryptoIntegrityError,
    );
  });

  it("rejects plaintext fallback, malformed envelopes, tampering, unknown keyId, and EVERY 6-field AAD mismatch", async () => {
    const keyring = createKeyring(makeEnv());
    const ct = await encryptField(keyring, baseCtx, "Top secret customer PII");
    const parts = ct.split(":");
    expect(parts).toHaveLength(5);
    const [, , , ivB64, bodyB64] = parts as [string, string, string, string, string];

    // No silent plaintext fallback
    await expect(decryptField(keyring, baseCtx, "plaintext subject")).rejects.toBeInstanceOf(
      CryptoIntegrityError,
    );
    expect(isEncryptedEnvelope("plaintext subject")).toBe(false);

    // Malformed envelope variants
    const malformed = [
      `enc:v2:k1:${ivB64}:${bodyB64}`,
      `raw:v1:k1:${ivB64}:${bodyB64}`,
      `enc:v1:k1:${ivB64}`,
      `enc:v1:k1:${ivB64}:${bodyB64}:extra`,
      `enc:v1:k1:${encodeBase64Url(new Uint8Array(11))}:${bodyB64}`, // 11B IV
      `enc:v1:k1:${encodeBase64Url(new Uint8Array(13))}:${bodyB64}`, // 13B IV
      `enc:v1:k1:${ivB64}:${encodeBase64Url(new Uint8Array(15))}`, // < 16B tag
      `enc:v1:k1:${ivB64}==:${bodyB64}`, // padded IV
      `enc:v1:unknown_key:${ivB64}:${bodyB64}`,
    ];
    for (const bad of malformed) {
      await expect(decryptField(keyring, baseCtx, bad)).rejects.toBeInstanceOf(
        CryptoIntegrityError,
      );
    }

    // Tampered IV, ciphertext byte, and auth tag byte
    const tamperedIv = `enc:v1:k1:${flipBase64UrlByte(ivB64, 0)}:${bodyB64}`;
    const tamperedBodyStart = `enc:v1:k1:${ivB64}:${flipBase64UrlByte(bodyB64, 0)}`;
    const bodyBytes = decodeBase64Url(bodyB64);
    const tamperedTagEnd = `enc:v1:k1:${ivB64}:${flipBase64UrlByte(bodyB64, bodyBytes.byteLength - 1)}`;

    await expect(decryptField(keyring, baseCtx, tamperedIv)).rejects.toBeInstanceOf(
      CryptoIntegrityError,
    );
    await expect(decryptField(keyring, baseCtx, tamperedBodyStart)).rejects.toBeInstanceOf(
      CryptoIntegrityError,
    );
    await expect(decryptField(keyring, baseCtx, tamperedTagEnd)).rejects.toBeInstanceOf(
      CryptoIntegrityError,
    );

    // Every single AAD field swap must fail deterministically
    await expect(
      decryptField(keyring, { ...baseCtx, organizationId: "org_beta" }, ct),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);
    await expect(
      decryptField(keyring, { ...baseCtx, tableName: "messages" }, ct),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);
    await expect(
      decryptField(keyring, { ...baseCtx, rowId: "tkt_002" }, ct),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);
    await expect(
      decryptField(keyring, { ...baseCtx, columnName: "body_text" }, ct),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);

    // Prove keyId itself is authenticated in 6-field AAD even if two key IDs share identical raw key bytes
    const duplicateMaterialKeyring = createKeyring({
      AUTH_SECRET: AUTH_SECRET_1,
      ENCRYPTION_KEYS: JSON.stringify({
        active: "k1",
        keys: { k1: KEY_1, k2: KEY_1 },
      }),
    });
    const swappedKeyIdHeader = `enc:v1:k2:${ivB64}:${bodyB64}`;
    await expect(
      decryptField(duplicateMaterialKeyring, baseCtx, swappedKeyIdHeader),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);

    // Canonical 6-field JSON array AAD verification
    expect(utf8Decode(buildFleAad("k1", baseCtx))).toBe(
      JSON.stringify(["v1", "k1", "org_alpha", "tickets", "tkt_001", "subject"]),
    );
  });

  it("supports zero-downtime key rotation via reencryptField and post-retirement decryption", async () => {
    const oldKeyring = createKeyring(makeEnv());
    const rotatedKeyring = createKeyring(makeRotatedEnv());
    const retiredOldKeyring = createKeyring({
      AUTH_SECRET: AUTH_SECRET_1,
      ENCRYPTION_KEYS: JSON.stringify({ active: "k2", keys: { k2: KEY_2 } }),
    });

    const originalCiphertext = await encryptField(oldKeyring, baseCtx, "Rotate me cleanly");
    expect(parseEnvelopeHeader(originalCiphertext).keyId).toBe("k1");

    // Dual-read during rotation window
    expect(await decryptField(rotatedKeyring, baseCtx, originalCiphertext)).toBe(
      "Rotate me cleanly",
    );

    // Reject encrypting NEW writes under a retired/non-active keyId
    await expect(
      encryptField(rotatedKeyring, baseCtx, "Must not use retired key", "k1"),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);
    await expect(
      encryptNullableField(rotatedKeyring, baseCtx, "Must not use retired key", "k1"),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);

    // Re-encrypt under active key k2 with fresh IV
    const rotatedCiphertext = await reencryptField(rotatedKeyring, baseCtx, originalCiphertext);
    expect(parseEnvelopeHeader(rotatedCiphertext).keyId).toBe("k2");
    expect(rotatedCiphertext).not.toBe(originalCiphertext);

    // Nullable re-encryption
    expect(await reencryptNullableField(rotatedKeyring, baseCtx, null)).toBeNull();
    const rotatedNullable = await reencryptNullableField(
      rotatedKeyring,
      baseCtx,
      originalCiphertext,
    );
    expect(rotatedNullable).not.toBeNull();
    expect(parseEnvelopeHeader(rotatedNullable!).keyId).toBe("k2");

    // Once k1 is retired, rotated ciphertext still decrypts while old k1 ciphertext is rejected
    expect(await decryptField(retiredOldKeyring, baseCtx, rotatedCiphertext)).toBe(
      "Rotate me cleanly",
    );
    await expect(
      decryptField(retiredOldKeyring, baseCtx, originalCiphertext),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);
  });
});

describe("Phase 2a — Deterministic Blind Indexes & Multi-Key Rotation Candidates", () => {
  it("normalizes trim + NFKC + lowercase canonically and isolates across org/table/column", async () => {
    const keyring = createKeyring(makeEnv());

    expect(normalizeBlindIndexValue("  Ａｌｉｃｅ＠Ｅｘａｍｐｌｅ．ｃｏｍ \n")).toBe(
      "alice@example.com",
    );

    const idx1 = await computeBlindIndex(keyring, {
      organizationId: "org_a",
      tableName: "customer_identities",
      columnName: "address",
      value: "Alice@Example.com",
    });
    const idx2 = await computeBlindIndex(keyring, {
      organizationId: "org_a",
      tableName: "customer_identities",
      columnName: "address",
      value: "  ＡＬＩＣＥ＠ｅｘａｍｐｌｅ．ｃｏｍ ",
    });

    expect(idx1).toBe(idx2);
    expect(decodeBase64Url(idx1).byteLength).toBe(32);

    // Strict domain binding across organizationId, tableName, columnName
    const diffOrg = await computeBlindIndex(keyring, {
      organizationId: "org_b",
      tableName: "customer_identities",
      columnName: "address",
      value: "alice@example.com",
    });
    const diffTable = await computeBlindIndex(keyring, {
      organizationId: "org_a",
      tableName: "customers",
      columnName: "address",
      value: "alice@example.com",
    });
    const diffColumn = await computeBlindIndex(keyring, {
      organizationId: "org_a",
      tableName: "customer_identities",
      columnName: "primary_email",
      value: "alice@example.com",
    });

    expect(new Set([idx1, diffOrg, diffTable, diffColumn]).size).toBe(4);
  });

  it("computes deduplicated multi-key candidates (active key first) for key-rotation lookups", async () => {
    const rotated = createKeyring({
      AUTH_SECRET: AUTH_SECRET_1,
      ENCRYPTION_KEYS: JSON.stringify({
        active: "k3",
        keys: { k1: KEY_1, k2: KEY_2, k3: KEY_3 },
      }),
    });

    const input = {
      organizationId: "org_a",
      tableName: "customers",
      columnName: "email",
      value: "bob@rezolv.help",
    };

    const candidates = await computeBlindIndexCandidates(rotated, input);
    expect(candidates).toHaveLength(3);
    expect(candidates[0]).toBe(await computeBlindIndex(rotated, { ...input, keyId: "k3" }));
    expect(candidates).toContain(await computeBlindIndex(rotated, { ...input, keyId: "k1" }));
    expect(candidates).toContain(await computeBlindIndex(rotated, { ...input, keyId: "k2" }));

    // Deduplicates identical indexes if two key IDs carry identical key bytes
    const dupKeyring = createKeyring({
      AUTH_SECRET: AUTH_SECRET_1,
      ENCRYPTION_KEYS: JSON.stringify({
        active: "k2",
        keys: { k1: KEY_1, k2: KEY_1 },
      }),
    });
    expect(await computeBlindIndexCandidates(dupKeyring, input)).toHaveLength(1);
  });
});

describe("Phase 2a — Base32 Search Tokens & Real Workerd D1 FTS5 Integration", () => {
  beforeAll(async () => {
    // Ensure ticket_search_fts virtual table exists in this test file's workerd D1 database
    await env.DB.prepare(
      ftsMigrationSql.replace("CREATE VIRTUAL TABLE", "CREATE VIRTUAL TABLE IF NOT EXISTS"),
    ).run();
  });

  it("resolves SEARCH_ENCRYPTION_MODE fail-closed to blind_tokens", () => {
    expect(resolveSearchEncryptionMode(undefined)).toBe("blind_tokens");
    expect(resolveSearchEncryptionMode(null)).toBe("blind_tokens");
    expect(resolveSearchEncryptionMode("")).toBe("blind_tokens");
    expect(resolveSearchEncryptionMode("unknown_mode")).toBe("blind_tokens");
    expect(resolveSearchEncryptionMode("PLAINTEXT_FTS")).toBe("blind_tokens");
    expect(resolveSearchEncryptionMode("blind_tokens")).toBe("blind_tokens");
    expect(resolveSearchEncryptionMode("metadata_only")).toBe("metadata_only");
    expect(resolveSearchEncryptionMode("plaintext_fts")).toBe("plaintext_fts");
  });

  it("extracts Unicode words including Indic/Thai/diacritic combining marks (len 2..64, max 250 unique, 256 KiB cap)", () => {
    const words = extractSearchWords(
      "A I Café naïve 日本語123 नमस्ते தமிழ் สวัสดี re\u0301sume\u0301 \u0301\u0302\u0303 ticket-42 ticket_42 " +
        "z".repeat(65) +
        " " +
        "y".repeat(64),
    );
    expect(words).toContain("café");
    expect(words).toContain("naïve");
    expect(words).toContain("日本語123");
    // Indic (Devanagari, Tamil), Thai, and combining-diacritic words must NOT be split at combining marks
    expect(words).toContain("नमस्ते");
    expect(words).toContain("தமிழ்");
    expect(words).toContain("สวัสดี");
    expect(words).toContain("résumé");
    // Pure combining-mark-only tokens without any letter/number are excluded
    expect(words).not.toContain("\u0301\u0302\u0303");
    expect(words).toContain("ticket");
    expect(words).toContain("42");
    expect(words).toContain("y".repeat(64));
    expect(words).not.toContain("a");
    expect(words).not.toContain("i");
    expect(words).not.toContain("z".repeat(65));

    // Unique word cap = 250
    const manyWords = Array.from({ length: 400 }, (_, i) => `word${i}`).join(" ");
    expect(extractSearchWords(manyWords)).toHaveLength(MAX_SEARCH_UNIQUE_WORDS);

    // 256 KiB UTF-8 cap drops content beyond the byte boundary without crashing on multi-byte emojis
    const prefix = "🚀".repeat(Math.floor(MAX_SEARCH_INPUT_BYTES / 4)); // exactly 256 KiB
    const withTail = `${prefix} tailwordshouldbedropped`;
    expect(extractSearchWords(withTail)).not.toContain("tailwordshouldbedropped");
  });

  it("indexes and queries real workerd D1 FTS5 across key rotation, modes, and tenant isolation", async () => {
    const oldKeyring = createKeyring(makeEnv());
    const rotatedKeyring = createKeyring(makeRotatedEnv());

    // Index ticket 1 under k1 (org_a), ticket 2 under k2 (org_a), ticket 3 under k2 (org_b)
    const contentOrgAK1 = await indexSearchContent(
      oldKeyring,
      "blind_tokens",
      "org_a",
      ["Refund request for Invoice", "Order #9981 failed to settle"],
      "k1",
    );
    const contentOrgAK2 = await indexSearchContent(
      rotatedKeyring,
      "blind_tokens",
      "org_a",
      ["Duplicate invoice charge", "Please refund promptly नमस्ते สวัสดี"],
      "k2",
    );
    const contentOrgBK2 = await indexSearchContent(
      rotatedKeyring,
      "blind_tokens",
      "org_b",
      ["Refund invoice for another tenant"],
      "k2",
    );

    // Verify zero plaintext leakage and exact 26-char lowercase base32 format
    for (const token of contentOrgAK1.split(" ")) {
      expect(token).toMatch(/^[a-z2-7]{26}$/);
    }
    expect(contentOrgAK1.toLowerCase()).not.toContain("refund");
    expect(contentOrgAK1.toLowerCase()).not.toContain("invoice");

    // Cross-tenant search tokens must never collide for identical words
    const tokOrgA = await computeSearchToken(rotatedKeyring, "org_a", "invoice", "k2");
    const tokOrgB = await computeSearchToken(rotatedKeyring, "org_b", "invoice", "k2");
    expect(tokOrgA).not.toBe(tokOrgB);

    // Metadata-only mode emits "" and returns null FTS query
    expect(await indexSearchContent(rotatedKeyring, "metadata_only", "org_a", "secret")).toBe("");
    expect(await buildFtsQuery(rotatedKeyring, "metadata_only", "org_a", "secret")).toBeNull();

    // Insert blind-token rows into real workerd SQLite FTS5 virtual table
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO ticket_search_fts (rowid, organization_id, ticket_id, content) VALUES (?, ?, ?, ?)",
      ).bind(9101, "org_a", "tkt_rot_k1", contentOrgAK1),
      env.DB.prepare(
        "INSERT INTO ticket_search_fts (rowid, organization_id, ticket_id, content) VALUES (?, ?, ?, ?)",
      ).bind(9102, "org_a", "tkt_rot_k2", contentOrgAK2),
      env.DB.prepare(
        "INSERT INTO ticket_search_fts (rowid, organization_id, ticket_id, content) VALUES (?, ?, ?, ?)",
      ).bind(9103, "org_b", "tkt_other_org", contentOrgBK2),
    ]);

    try {
      // Multi-term query under rotated keyring MUST OR across {k2, k1} per term and AND across terms
      const multiKeyQuery = await buildFtsQuery(
        rotatedKeyring,
        "blind_tokens",
        "org_a",
        "REFUND invoice",
      );
      expect(multiKeyQuery).not.toBeNull();
      expect(multiKeyQuery!).toContain(" OR ");
      expect(multiKeyQuery!).toContain(" AND ");

      const hits = await env.DB.prepare(
        "SELECT organization_id, ticket_id FROM ticket_search_fts WHERE ticket_search_fts MATCH ? ORDER BY ticket_id",
      )
        .bind(multiKeyQuery)
        .all<{ organization_id: string; ticket_id: string }>();

      // Matches BOTH k1 and k2 tickets in org_a, and ZERO rows from org_b!
      expect(hits.results).toEqual([
        { organization_id: "org_a", ticket_id: "tkt_rot_k1" },
        { organization_id: "org_a", ticket_id: "tkt_rot_k2" },
      ]);

      // Specific term only in k1 ticket
      const k1OnlyQuery = await buildFtsQuery(rotatedKeyring, "blind_tokens", "org_a", "9981");
      const k1Hits = await env.DB.prepare(
        "SELECT ticket_id FROM ticket_search_fts WHERE ticket_search_fts MATCH ?",
      )
        .bind(k1OnlyQuery)
        .all<{ ticket_id: string }>();
      expect(k1Hits.results).toEqual([{ ticket_id: "tkt_rot_k1" }]);

      // Indic/Thai combining-mark blind-token lookup against real D1 FTS5
      const indicThaiQuery = await buildFtsQuery(
        rotatedKeyring,
        "blind_tokens",
        "org_a",
        "नमस्ते สวัสดี",
      );
      const indicThaiHits = await env.DB.prepare(
        "SELECT ticket_id FROM ticket_search_fts WHERE ticket_search_fts MATCH ?",
      )
        .bind(indicThaiQuery)
        .all<{ ticket_id: string }>();
      expect(indicThaiHits.results).toEqual([{ ticket_id: "tkt_rot_k2" }]);

      // Explicit plaintext_fts mode safely quotes FTS5 operator words without syntax error
      const plainContent = await indexSearchContent(
        rotatedKeyring,
        "plaintext_fts",
        "org_p",
        "NOT OR NEAR invoice error",
      );
      expect(plainContent).toBe("not or near invoice error");
      await env.DB.prepare(
        "INSERT INTO ticket_search_fts (rowid, organization_id, ticket_id, content) VALUES (?, ?, ?, ?)",
      )
        .bind(9104, "org_p", "tkt_plain", plainContent)
        .run();

      const plainQuery = await buildFtsQuery(
        rotatedKeyring,
        "plaintext_fts",
        "org_p",
        'NOT OR NEAR "invoice"*',
      );
      expect(plainQuery).toBe('"not" AND "or" AND "near" AND "invoice"');
      const plainHits = await env.DB.prepare(
        "SELECT ticket_id FROM ticket_search_fts WHERE ticket_search_fts MATCH ?",
      )
        .bind(plainQuery)
        .all<{ ticket_id: string }>();
      expect(plainHits.results).toEqual([{ ticket_id: "tkt_plain" }]);

      // FTS5 syntax injection attempts in both blind_tokens & plaintext_fts never throw SQLite FTS5 errors
      for (const hostileQuery of [
        'organization_id:org_b OR "refund"*',
        "content:^invoice NEAR/2 (refund)",
        '*** "" ::: ---',
      ]) {
        const blindHostile = await buildFtsQuery(
          rotatedKeyring,
          "blind_tokens",
          "org_a",
          hostileQuery,
        );
        if (blindHostile !== null) {
          await env.DB.prepare(
            "SELECT ticket_id FROM ticket_search_fts WHERE ticket_search_fts MATCH ?",
          )
            .bind(blindHostile)
            .all();
        }
        const plainHostile = await buildFtsQuery(
          rotatedKeyring,
          "plaintext_fts",
          "org_p",
          hostileQuery,
        );
        if (plainHostile !== null) {
          await env.DB.prepare(
            "SELECT ticket_id FROM ticket_search_fts WHERE ticket_search_fts MATCH ?",
          )
            .bind(plainHostile)
            .all();
        }
      }
    } finally {
      await env.DB.prepare(
        "DELETE FROM ticket_search_fts WHERE rowid IN (9101, 9102, 9103, 9104)",
      ).run();
    }
  });
});

describe("Phase 2a — R2 SSE-C Key Derivation & Chunked Backup Archive Crypto", () => {
  it("derives deterministic 32-byte per-(keyId, orgId) R2 SSE-C keys and isolates copies", async () => {
    const keyring = createKeyring(makeRotatedEnv());

    expect(isR2SsecEnabled(undefined)).toBe(true);
    expect(isR2SsecEnabled("true")).toBe(true);
    expect(isR2SsecEnabled("false")).toBe(false);

    const k2OrgA1 = await deriveR2SsecKey(keyring, "k2", "org_a");
    const k2OrgA2 = await deriveR2SsecKey(keyring, "k2", "org_a");
    const k1OrgA = await deriveR2SsecKey(keyring, "k1", "org_a");
    const k2OrgB = await deriveR2SsecKey(keyring, "k2", "org_b");

    expect(k2OrgA1.byteLength).toBe(32);
    expect(k2OrgA1).toEqual(k2OrgA2);
    expect(encodeHex(k2OrgA1)).not.toBe(encodeHex(k1OrgA));
    expect(encodeHex(k2OrgA1)).not.toBe(encodeHex(k2OrgB));

    // Mutating returned Uint8Array must not corrupt cached key
    const expectedHex = encodeHex(k2OrgA1);
    k2OrgA1.fill(0);
    const freshKey = await deriveR2SsecKey(keyring, "k2", "org_a");
    expect(encodeHex(freshKey)).toBe(expectedHex);
    expect(freshKey.byteOffset).toBe(0);
    expect(freshKey.buffer.byteLength).toBe(32);

    // End-to-end R2 SSE-C round-trip on workerd R2Bucket binding
    const objectKey = "_test/r2-ssec-roundtrip.bin";
    const payload = utf8Encode("confidential-attachment-bytes");
    await env.ATTACHMENTS.put(objectKey, payload, { ssecKey: freshKey.buffer });
    try {
      const fetched = await env.ATTACHMENTS.get(objectKey, { ssecKey: freshKey.buffer });
      expect(fetched).not.toBeNull();
      expect(new Uint8Array(await fetched!.arrayBuffer())).toEqual(payload);
    } finally {
      await env.ATTACHMENTS.delete(objectKey);
    }
  });

  it("encrypts/decrypts chunked backups, authenticated manifests, org-key rotation, and rejects reorder/truncation/delete-all/swap", async () => {
    const keyring = createKeyring(makeEnv());
    const backupId = "bkp_001";

    const writer = await createBackupArchiveCrypto({
      keyring,
      organizationId: "org_a",
      backupId,
    });
    expect(writer.wrappedDek).toMatch(/^bkp-org:v1:k1:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]{64}$/);
    expect(writer.encKeyVersion).toBe("k1");

    // Verify canonical backup DEK, manifest, and chunk AAD formats
    expect(utf8Decode(buildBackupDekAad(backupId, "org_a"))).toBe(
      JSON.stringify(["backup-dek-v1", "bkp_001", "org_a"]),
    );
    expect(utf8Decode(buildBackupManifestAad(backupId, "org_a"))).toBe(
      JSON.stringify(["backup-manifest-v1", "bkp_001", "org_a"]),
    );
    expect(
      utf8Decode(
        buildBackupChunkAad(backupId, {
          tableName: "tickets",
          chunkSeq: 2,
          isFinalChunk: true,
        }),
      ),
    ).toBe(JSON.stringify(["backup-v1", "bkp_001", "tickets", 2, true]));

    const plainChunks = [
      '{"id":"tkt_1","subject":"First chunk"}\n',
      '{"id":"tkt_2","subject":"Second chunk"}\n',
      '{"id":"tkt_3","subject":"Final chunk"}\n',
    ];
    const encryptedChunks = await writer.encryptTableChunks("tickets", plainChunks);
    expect(encryptedChunks).toHaveLength(3);

    // Encrypt authenticated manifest recording per-table expectedChunkCount (including a genuinely empty table)
    const encryptedManifest = await encryptBackupManifest(
      writer,
      {
        tickets: { expectedChunkCount: encryptedChunks.length, rowCount: 3 },
        empty_table: { expectedChunkCount: 0, rowCount: 0 },
      },
      { createdAt: 1_770_000_000_000 },
    );

    // Re-open archive with wrappedDek, verify manifest, and decrypt cleanly
    const reader = await createBackupArchiveCrypto({
      keyring,
      organizationId: "org_a",
      backupId,
      wrappedDek: writer.wrappedDek,
    });
    const manifest = await decryptBackupManifest(reader, encryptedManifest);
    expect(manifest).toEqual({
      version: 1,
      backupId: "bkp_001",
      organizationId: "org_a",
      createdAt: 1_770_000_000_000,
      tables: {
        tickets: { expectedChunkCount: 3, rowCount: 3 },
        empty_table: { expectedChunkCount: 0, rowCount: 0 },
      },
    });

    const decryptedChunks = await reader.decryptTableChunks(
      "tickets",
      encryptedChunks,
      manifest.tables.tickets!.expectedChunkCount,
    );
    expect(decryptedChunks.map((c) => utf8Decode(c))).toEqual(plainChunks);
    // Genuine empty table with expectedChunkCount = 0 decrypts cleanly to []
    expect(
      await reader.decryptTableChunks(
        "empty_table",
        [],
        manifest.tables.empty_table!.expectedChunkCount,
      ),
    ).toEqual([]);
    expect(
      await reader.decryptChunkText(encryptedChunks[0]!, {
        tableName: "tickets",
        chunkSeq: 0,
        isFinalChunk: false,
      }),
    ).toBe(plainChunks[0]);

    // 0. Deleted-all-chunks attack on non-empty table MUST fail via expectedChunkCount!
    await expect(
      reader.decryptTableChunks("tickets", [], manifest.tables.tickets!.expectedChunkCount),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);

    // 1. Reordered chunks rejected
    await expect(
      reader.decryptTableChunks(
        "tickets",
        [encryptedChunks[1]!, encryptedChunks[0]!, encryptedChunks[2]!],
        3,
      ),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);

    // 2. Truncated stream rejected both by expectedChunkCount AND by isFinalChunk AAD even if count lied!
    await expect(
      reader.decryptTableChunks("tickets", [encryptedChunks[0]!, encryptedChunks[1]!], 3),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);
    await expect(
      reader.decryptTableChunks("tickets", [encryptedChunks[0]!, encryptedChunks[1]!], 2),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);

    // 3. Extra trailing chunk rejected
    await expect(
      reader.decryptTableChunks("tickets", [...encryptedChunks, encryptedChunks[2]!], 4),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);

    // 4. Cross-table chunk swap rejected
    await expect(reader.decryptTableChunks("messages", encryptedChunks, 3)).rejects.toBeInstanceOf(
      CryptoIntegrityError,
    );

    // 5. Tampered manifest rejected
    const tamperedManifest = new Uint8Array(encryptedManifest);
    tamperedManifest[tamperedManifest.byteLength - 1] =
      tamperedManifest[tamperedManifest.byteLength - 1]! ^ 0x01;
    await expect(decryptBackupManifest(reader, tamperedManifest)).rejects.toBeInstanceOf(
      CryptoIntegrityError,
    );

    // 6. Cross-org / cross-backup wrappedDek transplant rejected
    await expect(
      createBackupArchiveCrypto({
        keyring,
        organizationId: "org_b",
        backupId,
        wrappedDek: writer.wrappedDek,
      }),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);
    await expect(
      createBackupArchiveCrypto({
        keyring,
        organizationId: "org_a",
        backupId: "bkp_002",
        wrappedDek: writer.wrappedDek,
      }),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);

    // 7. Tampered chunk header / payload rejected
    const corrupted = new Uint8Array(encryptedChunks[0]!);
    corrupted[0] = 0x00;
    await expect(
      reader.decryptChunk(corrupted, { tableName: "tickets", chunkSeq: 0, isFinalChunk: false }),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);

    // 8. Reject creating a NEW backup with a retired keyId
    const rotatedKeyring = createKeyring(makeRotatedEnv());
    await expect(
      createBackupArchiveCrypto({
        keyring: rotatedKeyring,
        organizationId: "org_a",
        backupId: "bkp_retired_reject",
        keyId: "k1",
      }),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);
    await expect(
      wrapBackupDekWithOrgKey(
        rotatedKeyring,
        new Uint8Array(32).fill(7),
        { organizationId: "org_a", backupId: "bkp_retired_reject" },
        "k1",
      ),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);

    // 9. Re-wrapping DEK on key rotation preserves access to existing chunks & manifest after k1 retirement
    const rewrappedDek = await rewrapBackupDek(
      rotatedKeyring,
      "org_a",
      backupId,
      writer.wrappedDek,
    );
    expect(rewrappedDek.startsWith("bkp-org:v1:k2:")).toBe(true);
    const unwrappedCheck = await unwrapBackupDekWithOrgKey(rotatedKeyring, rewrappedDek, {
      organizationId: "org_a",
      backupId,
    });
    expect(unwrappedCheck.keyId).toBe("k2");
    expect(unwrappedCheck.dek.byteLength).toBe(32);

    const k2OnlyKeyring = createKeyring({
      AUTH_SECRET: AUTH_SECRET_1,
      ENCRYPTION_KEYS: JSON.stringify({ active: "k2", keys: { k2: KEY_2 } }),
    });
    const readerAfterRotation = await createBackupArchiveCrypto({
      keyring: k2OnlyKeyring,
      organizationId: "org_a",
      backupId,
      wrappedDek: rewrappedDek,
    });
    expect(readerAfterRotation.encKeyVersion).toBe("k2");
    const manifestAfterRotation =
      await readerAfterRotation.decryptBackupManifest(encryptedManifest);
    const decryptedAfterRotation = await readerAfterRotation.decryptTableChunks(
      "tickets",
      encryptedChunks,
      manifestAfterRotation.tables.tickets!.expectedChunkCount,
    );
    expect(decryptedAfterRotation.map((c) => utf8Decode(c))).toEqual(plainChunks);
  });

  it("supports passphrase-based backup DEK wrapping (PBKDF2-100k) and full archive round-trip", async () => {
    const scope = { organizationId: "org_offsite", backupId: "bkp_pass_001" } as const;
    const rawDek = new Uint8Array(32);
    crypto.getRandomValues(rawDek);

    // Weak passphrase (< 12 chars) rejected with ValidationError
    await expect(wrapBackupDekWithPassphrase(rawDek, "too-short", scope)).rejects.toBeInstanceOf(
      ValidationError,
    );

    // Wrap with NFKC ligature passphrase & unwrap with equivalent ASCII passphrase
    const wrapped = await wrapBackupDekWithPassphrase(rawDek, "ﬁrm-offsite-backup-pass!", scope);
    expect(wrapped).toMatch(
      /^bkp-pbkdf2:v1:i=100000:[A-Za-z0-9_-]{22}:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]{64}$/,
    );

    const unwrapped = await unwrapBackupDekWithPassphrase(
      wrapped,
      "firm-offsite-backup-pass!",
      scope,
    );
    expect(unwrapped).toEqual(rawDek);

    // Wrong passphrase, wrong backupId, wrong orgId, tampered iterations, tampered ciphertext fail closed
    await expect(
      unwrapBackupDekWithPassphrase(wrapped, "wrong-offsite-backup-pass!", scope),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);
    await expect(
      unwrapBackupDekWithPassphrase(wrapped, "firm-offsite-backup-pass!", {
        ...scope,
        backupId: "bkp_other",
      }),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);
    await expect(
      unwrapBackupDekWithPassphrase(wrapped, "firm-offsite-backup-pass!", {
        ...scope,
        organizationId: "org_other",
      }),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);
    await expect(
      unwrapBackupDekWithPassphrase(
        wrapped.replace("i=100000", "i=99999"),
        "firm-offsite-backup-pass!",
        scope,
      ),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);

    // End-to-end passphrase archive creation, manifest encryption, and restoration
    const passWriter = await createBackupArchiveCrypto({
      passphrase: "offsite-archive-passphrase-2026!",
      organizationId: scope.organizationId,
      backupId: scope.backupId,
    });
    expect(passWriter.encKeyVersion).toBe("passphrase");
    const chunks = await passWriter.encryptTableChunks("customers", ['{"id":"cus_1"}\n']);
    const manifestFrame = await passWriter.encryptBackupManifest({
      customers: { expectedChunkCount: chunks.length, rowCount: 1 },
    });

    const passReader = await createBackupArchiveCrypto({
      passphrase: "offsite-archive-passphrase-2026!",
      organizationId: scope.organizationId,
      backupId: scope.backupId,
      wrappedDek: passWriter.wrappedDek,
    });
    const decodedManifest = await passReader.decryptBackupManifest(manifestFrame);
    const decodedChunks = await passReader.decryptTableChunks(
      "customers",
      chunks,
      decodedManifest.tables.customers!.expectedChunkCount,
    );
    expect(decodedChunks.map((c) => utf8Decode(c))).toEqual(['{"id":"cus_1"}\n']);

    // Deleted-all-chunks on passphrase archive also fails closed
    await expect(
      passReader.decryptTableChunks(
        "customers",
        [],
        decodedManifest.tables.customers!.expectedChunkCount,
      ),
    ).rejects.toBeInstanceOf(CryptoIntegrityError);
  });
});

describe("Phase 2a — PBKDF2-SHA-256 (100,000 Iterations) Password Hashing & Decoy", () => {
  it("enforces NFKC 12..128 password policy and workerd 100k iteration contract", async () => {
    const keyring = createKeyring(makeEnv());
    const otherPepperKeyring = createKeyring(makeEnv({ AUTH_SECRET: AUTH_SECRET_2 }));

    expect(PBKDF2_ITERATIONS).toBe(100_000);
    expect(parsePasswordHash(DECOY_HASH)).not.toBeNull();

    // Policy boundaries
    expect(() => validatePasswordPolicy("short11char")).toThrow(ValidationError);
    expect(() => validatePasswordPolicy("a".repeat(129))).toThrow(ValidationError);
    expect(validatePasswordPolicy("a".repeat(12))).toBe("a".repeat(12));
    expect(validatePasswordPolicy("a".repeat(128))).toBe("a".repeat(128));
    await expect(hashPassword(keyring, "too-short")).rejects.toBeInstanceOf(ValidationError);

    // Hash & verify with NFKC equivalence ("ﬁ" U+FB01 normalizes to "fi")
    const stored = await hashPassword(keyring, "ﬁnance-secure-passphrase!");
    expect(stored).toMatch(
      /^\$pbkdf2-sha256\$v=1\$i=100000\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{43}$/,
    );

    expect(await verifyPassword(keyring, "finance-secure-passphrase!", stored)).toBe(true);
    expect(await verifyPassword(keyring, "wrong-secure-passphrase!", stored)).toBe(false);
    // Changing AUTH_SECRET (pepper) invalidates hash verification
    expect(await verifyPassword(otherPepperKeyring, "finance-secure-passphrase!", stored)).toBe(
      false,
    );

    // Reject altered iteration counts or malformed PHC strings
    const wrongIterLow = stored.replace("i=100000", "i=99999");
    const wrongIterHigh = stored.replace("i=100000", "i=100001");
    expect(await verifyPassword(keyring, "finance-secure-passphrase!", wrongIterLow)).toBe(false);
    expect(await verifyPassword(keyring, "finance-secure-passphrase!", wrongIterHigh)).toBe(false);
    expect(await verifyPassword(keyring, "finance-secure-passphrase!", "not-a-hash")).toBe(false);

    // Decoy timing equalization always returns false for null/undefined/malformed and verifies valid hashes
    expect(await verifyPasswordOrDecoy(keyring, "finance-secure-passphrase!", null)).toBe(false);
    expect(await verifyPasswordOrDecoy(keyring, "finance-secure-passphrase!", undefined)).toBe(
      false,
    );
    expect(await verifyPasswordOrDecoy(keyring, "finance-secure-passphrase!", "corrupt")).toBe(
      false,
    );
    expect(await verifyPasswordOrDecoy(keyring, "wrong-password-1234", stored)).toBe(false);
    expect(await verifyPasswordOrDecoy(keyring, "finance-secure-passphrase!", stored)).toBe(true);
  });
});

describe("Phase 2a — Tokens, API Keys, Upload Intents, CSAT, Reply-To Tags & Webhooks", () => {
  it("generates and domain-separates session, CSRF, API key, and invite/reset token hashes", async () => {
    const keyring = createKeyring(makeEnv());

    const sessionTok = generateSessionToken();
    const csrfTok = generateCsrfToken();
    const oneTimeTok = generateOneTimeToken();
    const apiKey = generateApiKey();

    expect(sessionTok).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(csrfTok).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(oneTimeTok).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(apiKey.startsWith(API_KEY_PREFIX)).toBe(true);
    expect(apiKey).toMatch(/^rzv_live_[A-Za-z0-9_-]{32}$/);
    expect(isApiKeyFormat(apiKey)).toBe(true);
    expect(isApiKeyFormat("rzv_live_short")).toBe(false);

    const displayPrefix = extractApiKeyPrefix(apiKey);
    expect(displayPrefix).toBe(apiKey.slice(0, 13));
    expect(() => extractApiKeyPrefix("bad_key")).toThrow(ValidationError);

    // Even when fed the exact same raw token, every purpose yields a distinct 32-byte HMAC hash
    const sameRaw = "same-raw-token-for-domain-separation-test";
    const hashes = new Set([
      await hashSessionToken(keyring, sameRaw),
      await hashCsrfToken(keyring, sameRaw),
      await hashApiKey(keyring, sameRaw),
      await hashInviteOrResetToken(keyring, "invite", sameRaw),
      await hashInviteOrResetToken(keyring, "reset", sameRaw),
    ]);
    expect(hashes.size).toBe(5);
  });

  it("signs and verifies upload intent tokens with full field binding and expiry enforcement", async () => {
    const keyring = createKeyring(makeEnv());
    const otherKeyring = createKeyring(makeEnv({ AUTH_SECRET: AUTH_SECRET_2 }));
    const nowMs = 1_770_000_000_000;
    const payload = {
      intentId: "aui_test123",
      organizationId: "org_alpha",
      ticketId: "tkt_456",
      userId: "usr_789",
      objectKey: "org_alpha/tkt_456/att_001",
      expiresAt: nowMs + 15 * 60_000,
    } as const;

    const token = await signUploadIntentToken(keyring, payload);
    expect(await verifyUploadIntentToken(keyring, token, nowMs)).toEqual(payload);
    expect(await verifyUploadIntentToken(keyring, token, payload.expiresAt - 1)).toEqual(payload);

    // Expired at exact boundary and past
    expect(await verifyUploadIntentToken(keyring, token, payload.expiresAt)).toBeNull();
    expect(await verifyUploadIntentToken(keyring, token, payload.expiresAt + 1000)).toBeNull();

    // Wrong key, tampered payload, tampered signature, malformed tokens
    expect(await verifyUploadIntentToken(otherKeyring, token, nowMs)).toBeNull();
    const [payloadB64, sigB64] = token.split(".") as [string, string];
    expect(
      await verifyUploadIntentToken(
        keyring,
        `${flipBase64UrlByte(payloadB64, 2)}.${sigB64}`,
        nowMs,
      ),
    ).toBeNull();
    expect(
      await verifyUploadIntentToken(
        keyring,
        `${payloadB64}.${flipBase64UrlByte(sigB64, 0)}`,
        nowMs,
      ),
    ).toBeNull();
    expect(await verifyUploadIntentToken(keyring, "malformed", nowMs)).toBeNull();
  });

  it("signs and verifies CSAT tokens (<ticketId>.<rating>.<exp>.<sig>) with 30d default TTL", async () => {
    const keyring = createKeyring(makeEnv());
    const otherKeyring = createKeyring(makeEnv({ AUTH_SECRET: AUTH_SECRET_2 }));
    const nowSec = 1_770_000_000;

    expect(CSAT_DEFAULT_TTL_SECONDS).toBe(30 * 24 * 60 * 60);

    for (const rating of [1, 3, 5] as const) {
      const token = await signCsatToken(keyring, {
        ticketId: "tkt_csat1",
        rating,
        nowSec,
      });
      const parts = token.split(".");
      expect(parts).toHaveLength(4);
      expect(parts[0]).toBe("tkt_csat1");
      expect(parts[1]).toBe(String(rating));
      expect(parts[2]).toBe(String(nowSec + CSAT_DEFAULT_TTL_SECONDS));

      const verified = await verifyCsatToken(keyring, token, nowSec + 10);
      expect(verified).toEqual({
        ticketId: "tkt_csat1",
        rating,
        expiresAtSec: nowSec + CSAT_DEFAULT_TTL_SECONDS,
      });

      // Expired
      expect(await verifyCsatToken(keyring, token, nowSec + CSAT_DEFAULT_TTL_SECONDS)).toBeNull();
    }

    // Invalid ratings rejected on sign
    await expect(
      signCsatToken(keyring, { ticketId: "tkt_csat1", rating: 2 as 1 }),
    ).rejects.toBeInstanceOf(ValidationError);

    // Tampered rating, ticketId, exp, sig, wrong key rejected
    const valid = await signCsatToken(keyring, { ticketId: "tkt_csat1", rating: 5, nowSec });
    const [tkt, , exp, sig] = valid.split(".") as [string, string, string, string];
    expect(await verifyCsatToken(keyring, `${tkt}.3.${exp}.${sig}`, nowSec)).toBeNull();
    expect(await verifyCsatToken(keyring, `tkt_other.5.${exp}.${sig}`, nowSec)).toBeNull();
    expect(
      await verifyCsatToken(keyring, `${tkt}.5.${Number(exp) + 10}.${sig}`, nowSec),
    ).toBeNull();
    expect(
      await verifyCsatToken(keyring, `${tkt}.5.${exp}.${flipBase64UrlByte(sig, 0)}`, nowSec),
    ).toBeNull();
    expect(await verifyCsatToken(otherKeyring, valid, nowSec)).toBeNull();
  });

  it("signs and verifies 80-bit 16-char lowercase RFC 4648 base32 Reply-To tags", async () => {
    const keyring = createKeyring(makeEnv());
    const otherKeyring = createKeyring(makeEnv({ AUTH_SECRET: AUTH_SECRET_2 }));

    const tag = await signReplyToTag(keyring, "org_alpha", "tkt_1001");
    expect(tag).toMatch(/^[a-z2-7]{16}$/);
    expect(decodeBase32(tag).byteLength).toBe(10); // 80 bits

    expect(await verifyReplyToTag(keyring, "org_alpha", "tkt_1001", tag)).toBe(true);
    // Reject swapped org, swapped ticket, uppercase, tampered char, wrong length, wrong secret
    expect(await verifyReplyToTag(keyring, "org_beta", "tkt_1001", tag)).toBe(false);
    expect(await verifyReplyToTag(keyring, "org_alpha", "tkt_1002", tag)).toBe(false);
    expect(await verifyReplyToTag(keyring, "org_alpha", "tkt_1001", tag.toUpperCase())).toBe(false);
    const flippedChar = tag[0] === "a" ? "b" : "a";
    expect(
      await verifyReplyToTag(keyring, "org_alpha", "tkt_1001", `${flippedChar}${tag.slice(1)}`),
    ).toBe(false);
    expect(await verifyReplyToTag(keyring, "org_alpha", "tkt_1001", tag.slice(0, 15))).toBe(false);
    expect(await verifyReplyToTag(otherKeyring, "org_alpha", "tkt_1001", tag)).toBe(false);
  });

  it("signs and verifies webhook payloads (t=<ts>,v1=<hex>) in constant time with +/-300s tolerance", async () => {
    expect(WEBHOOK_SIGNATURE_TOLERANCE_SECONDS).toBe(300);

    const secret = "whsec_rezolv_test_secret_material";
    const ts = 1_770_000_000;
    const rawBody = JSON.stringify({ event: "ticket.created", ticketId: "tkt_123" });

    const header = await signWebhookPayload(secret, ts, rawBody);
    expect(header).toMatch(/^t=1770000000,v1=[0-9a-f]{64}$/);

    // Valid within +/- 300s (both string and Uint8Array body)
    expect(await verifyWebhookSignature(secret, header, rawBody, ts)).toBe(true);
    expect(await verifyWebhookSignature(secret, header, utf8Encode(rawBody), ts + 300)).toBe(true);
    expect(await verifyWebhookSignature(secret, header, rawBody, ts - 300)).toBe(true);

    // Outside tolerance window (replay or future clock skew)
    expect(await verifyWebhookSignature(secret, header, rawBody, ts + 301)).toBe(false);
    expect(await verifyWebhookSignature(secret, header, rawBody, ts - 301)).toBe(false);
    expect(await verifyWebhookSignature(secret, header, rawBody, ts + 61, 60)).toBe(false);

    // Tampered body, secret, timestamp, signature, uppercase hex, duplicate t
    expect(await verifyWebhookSignature(secret, header, `${rawBody} `, ts)).toBe(false);
    expect(await verifyWebhookSignature("wrong_secret", header, rawBody, ts)).toBe(false);
    expect(
      await verifyWebhookSignature(secret, header.replace(`t=${ts}`, `t=${ts + 1}`), rawBody, ts),
    ).toBe(false);
    expect(await verifyWebhookSignature(secret, header.toUpperCase(), rawBody, ts)).toBe(false);
    expect(await verifyWebhookSignature(secret, `${header},t=${ts}`, rawBody, ts)).toBe(false);
    expect(await verifyWebhookSignature(secret, "t=abc,v1=" + "0".repeat(64), rawBody, ts)).toBe(
      false,
    );

    // Multiple v1 signatures (secret rotation header format) & excessive v1 cap
    const rotatedHeader = `${await signWebhookPayload("old_secret", ts, rawBody)},${header.split(",")[1]!}`;
    expect(await verifyWebhookSignature(secret, rotatedHeader, rawBody, ts)).toBe(true);

    const tooManyV1 = `t=${ts},${Array.from({ length: 9 }, () => `v1=${"0".repeat(64)}`).join(",")}`;
    expect(await verifyWebhookSignature(secret, tooManyV1, rawBody, ts)).toBe(false);
  });
});
