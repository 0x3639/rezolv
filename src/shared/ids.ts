// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

export const ID_PREFIXES = {
  organization: "org_",
  user: "usr_",
  inbox: "inb_",
  team: "tem_",
  customer: "cus_",
  customerIdentity: "cid_",
  ticket: "tkt_",
  message: "msg_",
  attachment: "att_",
  attachmentUploadIntent: "aui_",
  tag: "tag_",
  ticketAssignment: "tas_",
  slaPolicy: "slp_",
  automationRule: "rul_",
  automationRun: "run_",
  csatSurvey: "csat_",
  apiKey: "apk_",
  webhookEndpoint: "whe_",
  webhookDelivery: "whd_",
  kbArticle: "kb_",
  savedReply: "rpl_",
  savedView: "viw_",
  notification: "ntf_",
  activityLog: "act_",
  inboundMailEvent: "ime_",
  outboundMailJob: "omj_",
  organizationBackup: "bkp_",
  session: "ses_",
  organizationInvitation: "inv_",
  passwordResetToken: "rst_",
  maintenanceTask: "mnt_",
  mailDlqRecord: "dlq_",
  mailCapture: "cap_",
  providerDeliveryEvent: "pde_",
  systemMailDelivery: "smd_",
  mailSuppression: "sup_",
} as const;

export type IdEntity = keyof typeof ID_PREFIXES;
export type IdPrefix = (typeof ID_PREFIXES)[IdEntity];

const BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

function encodeBase64Url(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out +=
      BASE64URL_ALPHABET[(n >> 18) & 63]! +
      BASE64URL_ALPHABET[(n >> 12) & 63]! +
      BASE64URL_ALPHABET[(n >> 6) & 63]! +
      BASE64URL_ALPHABET[n & 63]!;
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = bytes[i]! << 16;
    out += BASE64URL_ALPHABET[(n >> 18) & 63]! + BASE64URL_ALPHABET[(n >> 12) & 63]!;
  } else if (rem === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out +=
      BASE64URL_ALPHABET[(n >> 18) & 63]! +
      BASE64URL_ALPHABET[(n >> 12) & 63]! +
      BASE64URL_ALPHABET[(n >> 6) & 63]!;
  }
  return out;
}

/**
 * Generates an opaque, URL-safe, cryptographically random ID carrying the canonical entity prefix.
 * Uses 16 random bytes (128 bits of entropy) encoded as 22 unpadded base64url characters.
 */
export function generateId(prefix: IdPrefix): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return `${prefix}${encodeBase64Url(bytes)}`;
}

const OPAQUE_SUFFIX_RE = /^[A-Za-z0-9_-]{8,64}$/;

export function isPrefixedId(value: unknown, prefix: IdPrefix): value is string {
  return (
    typeof value === "string" &&
    value.startsWith(prefix) &&
    OPAQUE_SUFFIX_RE.test(value.slice(prefix.length))
  );
}
