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

/**
 * Generates an opaque, URL-safe, cryptographically random ID carrying the canonical entity prefix.
 * Uses 16 random bytes (128 bits of entropy) encoded as 22 unpadded base64url characters.
 */
export function generateId(prefix: IdPrefix): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  const base64 = btoa(String.fromCharCode(...bytes));
  return `${prefix}${base64.replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "")}`;
}

const OPAQUE_SUFFIX_RE = /^[A-Za-z0-9_-]{8,64}$/;

export function isPrefixedId(value: unknown, prefix: IdPrefix): value is string {
  return (
    typeof value === "string" &&
    value.startsWith(prefix) &&
    OPAQUE_SUFFIX_RE.test(value.slice(prefix.length))
  );
}
