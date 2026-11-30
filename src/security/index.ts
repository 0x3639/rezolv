// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

export {
  assertSafeWebhookDestination,
  assertValidSlackWebhookUrl,
  assertValidTelegramConfig,
  buildSelfHosts,
  buildTelegramSendMessageUrl,
  classifyDestinationUrl,
  CLOUD_METADATA_HOSTS,
  DEFAULT_DOH_TIMEOUT_MS,
  DEFAULT_DOH_URL,
  ipv4OctetsToU32,
  isObfuscatedIpv4Literal,
  MAX_URL_LENGTH,
  parseIpv4Strict,
  parseIpv6Strict,
  PRIVATE_HOST_SUFFIXES,
  SLACK_WEBHOOK_HOSTS,
  SLACK_WEBHOOK_PATH_REGEX,
  SsrfBlockedError,
  stripTrailingDotsLinear,
  TELEGRAM_BOT_TOKEN_REGEX,
  TELEGRAM_CHAT_ID_REGEX,
  TELEGRAM_NUMERIC_CHAT_ID_REGEX,
  TEST_RESERVED_SUFFIXES,
  u32ToIpv4Octets,
  validateSlackWebhookUrl,
  validateTelegramConfig,
  type AssertSafeWebhookOptions,
  type SlackWebhookValidationResult,
  type SsrfBlockReason,
  type SsrfClassification,
  type SsrfClassifyOptions,
  type SsrfSelfHostSources,
  type TelegramConfigInput,
  type TelegramConfigValidationResult,
  type VerifiedWebhookDestination,
} from "./ssrf";

export { isSafeRedirectPath, safeRedirectPath } from "./safe-redirect";

export { createCsvReadableStream, escapeCsvCell, formatCsvRow } from "./csv";

export {
  BINARY_REDACTED_VALUE,
  isDeniedPiiKey,
  PII_DENYLIST_KEYS,
  REDACTED_API_KEY_VALUE,
  REDACTED_EMAIL_VALUE,
  REDACTED_VALUE,
  redactSensitiveText,
  sanitizeAuditMetadata,
  sanitizeLogPayload,
} from "./pii-logger";
