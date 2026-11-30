// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

export {
  API_FIELD_FORBIDDEN_HEADERS,
  AUTO_GENERATED_FORBIDDEN_HEADERS,
  CLOUDFLARE_MAX_RAW_ATTACHMENT_BYTES,
  HTTP_MAX_RAW_ATTACHMENT_BYTES,
  MAX_CUSTOM_HEADERS_BYTES,
  MAX_OUTGOING_ATTACHMENTS,
  MAX_OUTGOING_SUBJECT_CHARS,
  OutgoingMailTransportError,
  precheckOutgoingMessage,
  type OutgoingMailAttachment,
  type OutgoingMailFailureClass,
  type OutgoingMailMessage,
  type OutgoingMailResult,
  type OutgoingMailSendOptions,
  type OutgoingMailTransport,
} from "./types";

export {
  buildCloudflareEmailMessage,
  classifyCloudflareSendError,
  CLOUDFLARE_SEND_TIMEOUT_MS,
  CloudflareEmailTransport,
} from "./cloudflare";

export {
  RESEND_API_ENDPOINT,
  RESEND_TIMEOUT_MS,
  ResendHttpTransport,
  type ResendHttpTransportOptions,
} from "./http-resend";

export {
  POSTMARK_API_ENDPOINT,
  POSTMARK_TIMEOUT_MS,
  PostmarkHttpTransport,
  type PostmarkHttpTransportOptions,
} from "./http-postmark";

export {
  CUSTOM_HTTP_TIMEOUT_MS,
  CustomHttpTransport,
  type CustomHttpTransportOptions,
} from "./http-custom";

export { LocalCaptureTransport } from "./capture";

export {
  resolveMailTransport,
  type MailTransportEnv,
  type ResolveMailTransportOptions,
} from "./resolver";
