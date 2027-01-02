// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

export {
  CLOUDFLARE_MAX_RAW_ATTACHMENT_BYTES,
  HTTP_MAX_RAW_ATTACHMENT_BYTES,
  OutgoingMailTransportError,
  type OutgoingMailAttachment,
  type OutgoingMailFailureClass,
  type OutgoingMailMessage,
  type OutgoingMailResult,
  type OutgoingMailSendOptions,
  type OutgoingMailTransport,
} from "./types";

export { LocalCaptureTransport } from "./capture";
export { classifyCloudflareSendError, CloudflareEmailTransport } from "./cloudflare";
export { CustomHttpTransport, type CustomHttpTransportOptions } from "./http-custom";
export { PostmarkHttpTransport } from "./http-postmark";
export { ResendHttpTransport } from "./http-resend";

export {
  resolveMailTransport,
  type MailTransportEnv,
  type ResolveMailTransportOptions,
} from "./resolver";
