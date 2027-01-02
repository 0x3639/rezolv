// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

export * from "./transports";

export {
  canonicalizeRecipientAddress,
  computeMailSuppressionBlindIndex,
  computeMailSuppressionBlindIndexCandidates,
  decodeBase64Standard,
  encodeBase64Standard,
  extractDomainFromEmail,
  formatSignedReplyToAddress,
  isSafeInboundAttachment,
  normalizeMessageId,
  parseSignedReplyPlusTag,
  readStreamWithLimit,
  sanitizeAttachmentFilename,
  sha256Hex,
} from "./utils";

export { sendSystemMail, type SystemMailEnv } from "./system-mail";

export {
  jobRowToBendDeliveryStatus,
  PLAIN_R2_ENC_VERSION,
  processOutboundMailJob,
  type OutboundMailEnvelope,
  type OutboundMailEnvelopeAttachmentRef,
} from "./outbound";

export { handleInboundEmail, processInboundMailEvent, readStagedMailAuthors } from "./inbound";

export {
  applyNormalizedDeliveryEvent,
  isHardBounceSignal,
  processEmailEventsBatch,
  type NormalizedDeliveryEvent,
  type NormalizedDeliveryKind,
} from "./events";

export { checkDeploymentReadiness, type DeploymentReadinessReport } from "./readiness";
