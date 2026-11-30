// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

export {
  concatBytes,
  decodeBase32,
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

export {
  assertMasterSecrets,
  clearKeyringCache,
  createKeyring,
  getKeyringCacheStats,
  HKDF_INFO,
  isValidKeyId,
  KEY_ID_REGEX,
  Keyring,
  type MasterSecretEnv,
  type MasterSecretsSummary,
} from "./keys";

export {
  buildFleAad,
  CryptoIntegrityError,
  decryptField,
  decryptNullableField,
  encryptField,
  encryptNullableField,
  FLE_ENVELOPE_PREFIX,
  FLE_ENVELOPE_VERSION,
  isEncryptedEnvelope,
  parseEnvelopeHeader,
  reencryptField,
  reencryptNullableField,
  type FleFieldContext,
  type ParsedEnvelopeHeader,
} from "./fle";

export {
  computeBlindIndex,
  computeBlindIndexCandidates,
  normalizeBlindIndexValue,
  type BlindIndexInput,
} from "./blind-index";

export {
  buildFtsQuery,
  computeSearchToken,
  DEFAULT_SEARCH_ENCRYPTION_MODE,
  extractSearchWords,
  indexSearchContent,
  MAX_SEARCH_INPUT_BYTES,
  MAX_SEARCH_QUERY_TERMS,
  MAX_SEARCH_UNIQUE_WORDS,
  MAX_SEARCH_WORD_LENGTH,
  MIN_SEARCH_WORD_LENGTH,
  resolveSearchEncryptionMode,
  SEARCH_ENCRYPTION_MODES,
  type SearchEncryptionMode,
} from "./search-tokens";

export {
  buildBackupChunkAad,
  buildBackupDekAad,
  buildBackupManifestAad,
  createBackupArchiveCrypto,
  decryptBackupManifest,
  deriveR2SsecKey,
  encryptBackupManifest,
  isR2SsecEnabled,
  rewrapBackupDek,
  unwrapBackupDekWithOrgKey,
  unwrapBackupDekWithPassphrase,
  wrapBackupDekWithOrgKey,
  wrapBackupDekWithPassphrase,
  type BackupArchiveCrypto,
  type BackupArchiveManifest,
  type BackupChunkMeta,
  type BackupScopeContext,
  type BackupTableManifestEntry,
  type CreateBackupArchiveCryptoOptions,
} from "./r2-encryption";

export {
  DECOY_HASH,
  hashPassword,
  normalizePassword,
  parsePasswordHash,
  PASSWORD_MAX_LENGTH,
  PASSWORD_MIN_LENGTH,
  PBKDF2_ITERATIONS,
  validatePasswordPolicy,
  verifyPassword,
  verifyPasswordOrDecoy,
  type ParsedPasswordHash,
} from "./passwords";

export {
  API_KEY_PREFIX,
  CSAT_DEFAULT_TTL_SECONDS,
  extractApiKeyPrefix,
  generateApiKey,
  generateCsrfToken,
  generateOneTimeToken,
  generateSessionToken,
  hashApiKey,
  hashCsrfToken,
  hashInviteOrResetToken,
  hashSessionToken,
  isApiKeyFormat,
  signCsatToken,
  signReplyToTag,
  signUploadIntentToken,
  signWebhookPayload,
  verifyCsatToken,
  verifyReplyToTag,
  verifyUploadIntentToken,
  verifyWebhookSignature,
  WEBHOOK_SIGNATURE_TOLERANCE_SECONDS,
  type CsatTokenPayload,
  type OneTimeTokenPurpose,
  type SignCsatTokenInput,
  type UploadIntentPayload,
} from "./tokens";
