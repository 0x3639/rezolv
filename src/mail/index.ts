// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

export * from "./transports";

export {
  canonicalizeRecipientAddress,
  computeMailRetryBackoffMs,
  computeMailSuppressionBlindIndex,
  computeMailSuppressionBlindIndexCandidates,
  decodeBase64Standard,
  encodeBase64Standard,
  extractDomainFromEmail,
  extractSubjectTicketNumber,
  formatSignedReplyToAddress,
  hasHeaderControlChars,
  isSafeInboundAttachment,
  MAIL_SUPPRESSION_BLIND_INDEX_COLUMN,
  MAIL_SUPPRESSION_BLIND_INDEX_TABLE,
  MAX_HEADER_REFERENCES,
  MAX_MESSAGE_ID_LENGTH,
  normalizeMessageId,
  parseMessageIdList,
  parseSignedReplyPlusTag,
  readStreamWithLimit,
  sanitizeAttachmentFilename,
  sha256Hex,
  type CanonicalEmailRecipient,
  type ParsedSignedReplyTag,
} from "./utils";

export {
  sendSystemMail,
  type SendSystemMailOptions,
  type SendSystemMailResult,
  type SystemMailEnv,
  type SystemMailInput,
} from "./system-mail";

export {
  encryptOutboundEnvelope,
  jobRowToBendDeliveryStatus,
  mapDbTerminalReasonToBend,
  OUTBOUND_LEASE_MS,
  OUTBOUND_MAX_ATTEMPTS,
  OUTBOUND_MAX_RETRY_WINDOW_MS,
  outboundMailEnvelopeAttachmentSchema,
  outboundMailEnvelopeSchema,
  PLAIN_R2_ENC_VERSION,
  processOutboundMailJob,
  type OutboundMailEnv,
  type OutboundMailEnvelope,
  type OutboundMailEnvelopeAttachmentRef,
  type ProcessOutboundMailJobOptions,
  type ProcessOutboundMailJobResult,
} from "./outbound";

export {
  handleInboundEmail,
  INBOUND_ATTACHMENT_CHUNK_SIZE,
  INBOUND_LEASE_MS,
  INBOUND_MAX_ATTACHMENT_BYTES,
  INBOUND_MAX_ATTEMPTS,
  INBOUND_MAX_RAW_BYTES,
  INBOUND_MIME_MAX_HEADERS_SIZE,
  INBOUND_MIME_MAX_NESTING_DEPTH,
  processInboundMailEvent,
  type HandleInboundEmailEnv,
  type HandleInboundEmailResult,
  type InboundWorkerEnv,
  type ProcessInboundMailEventOptions,
  type ProcessInboundMailEventResult,
} from "./inbound";

export {
  applyNormalizedDeliveryEvent,
  CLOUDFLARE_EMAIL_EVENT_TYPES,
  parseCloudflareEmailEvent,
  processEmailEventsBatch,
  type ApplyDeliveryEventResult,
  type CloudflareEmailEventType,
  type NormalizedDeliveryEvent,
  type NormalizedDeliveryKind,
  type ProcessEmailEventsBatchResult,
} from "./events";

export {
  checkDeploymentReadiness,
  type CheckDeploymentReadinessOptions,
  type DeploymentReadinessReport,
  type ReadinessCheck,
  type ReadinessCheckStatus,
} from "./readiness";
