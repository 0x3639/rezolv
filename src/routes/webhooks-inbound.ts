// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono } from "hono";
import * as z from "zod";
import {
  decodeHex,
  timingSafeEqualBytes,
  toArrayBufferBytes,
  utf8Decode,
  utf8Encode,
  verifyWebhookSignature,
  WEBHOOK_SIGNATURE_TOLERANCE_SECONDS,
} from "../crypto";
import {
  applyNormalizedDeliveryEvent,
  decodeBase64Standard,
  normalizeMessageId,
  readStreamWithLimit,
  type NormalizedDeliveryEvent,
  type NormalizedDeliveryKind,
} from "../mail";
import { buildRateLimitKey, nativeRateLimitMiddleware, type AppEnv } from "../middleware";
import {
  NotFoundError,
  PayloadTooLargeError,
  ServiceMisconfiguredError,
  UnauthorizedError,
  ValidationError,
} from "../shared/errors";

export const INBOUND_WEBHOOK_MAX_BODY_BYTES = 256 * 1024; // 256 KiB streaming cap (Spec 02 §4.4)
const NON_NEGATIVE_INT_RE = /^(?:0|[1-9][0-9]{0,14})$/;
const LOWER_HEX_64_RE = /^[0-9a-f]{64}$/i;
const MAX_SVIX_SIGNATURES = 8;

export interface InboundWebhooksRoutesDeps {
  readonly nowMs?: () => number;
}

async function hmacSha256Raw(
  secretBytes: Uint8Array,
  message: string | Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const key = await crypto.subtle.importKey(
    "raw",
    toArrayBufferBytes(secretBytes),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const data = typeof message === "string" ? utf8Encode(message) : toArrayBufferBytes(message);
  const sig = await crypto.subtle.sign("HMAC", key, data);
  return new Uint8Array(sig);
}

/**
 * Verifies a Resend / Svix HMAC-SHA-256 webhook signature (`svix-id`, `svix-timestamp`,
 * `svix-signature` with `whsec_` base64 secret) in constant time with a `±300s` replay window.
 */
export async function verifySvixSignature(
  secret: string,
  svixId: string | undefined,
  svixTimestamp: string | undefined,
  svixSignature: string | undefined,
  rawBody: string,
  nowSec: number = Math.floor(Date.now() / 1_000),
  toleranceSec: number = WEBHOOK_SIGNATURE_TOLERANCE_SECONDS,
): Promise<boolean> {
  if (
    !secret ||
    !svixId ||
    !svixTimestamp ||
    !svixSignature ||
    !NON_NEGATIVE_INT_RE.test(svixTimestamp.trim())
  ) {
    return false;
  }

  const timestampSec = Number(svixTimestamp.trim());
  if (!Number.isSafeInteger(timestampSec) || Math.abs(nowSec - timestampSec) > toleranceSec) {
    return false;
  }

  const rawSecretPart = secret.startsWith("whsec_") ? secret.slice("whsec_".length) : secret;
  let secretBytes: Uint8Array<ArrayBuffer>;
  try {
    secretBytes = decodeBase64Standard(rawSecretPart);
  } catch {
    return false;
  }
  if (secretBytes.byteLength === 0) {
    return false;
  }

  const signedContent = `${svixId.trim()}.${svixTimestamp.trim()}.${rawBody}`;
  const expectedMac = await hmacSha256Raw(secretBytes, signedContent);

  const entries = svixSignature.trim().split(/\s+/).slice(0, MAX_SVIX_SIGNATURES);
  let matched = false;

  for (const entry of entries) {
    const commaIdx = entry.indexOf(",");
    if (commaIdx <= 0) {
      continue;
    }
    const version = entry.slice(0, commaIdx);
    const sigB64 = entry.slice(commaIdx + 1);
    if (version !== "v1" || sigB64.length === 0) {
      continue;
    }
    try {
      const candidate = decodeBase64Standard(sigB64);
      if (timingSafeEqualBytes(candidate, expectedMac)) {
        matched = true;
      }
    } catch {
      // Malformed candidate signature entry; ignore and continue constant-time check
    }
  }

  return matched;
}

/**
 * Verifies a Postmark inbound webhook HMAC-SHA-256 signature with a `±300s` replay window:
 * - Accepts `X-Rezolv-Signature: t=<unix>,v1=<hex>` OR `X-Postmark-Timestamp` + `X-Postmark-Signature`
 *   (hex or base64 HMAC-SHA-256 over `"<timestamp>.<rawBody>"`) in constant time.
 */
export async function verifyPostmarkHmacSignature(
  secret: string,
  headers: {
    readonly rezolvSignature?: string;
    readonly postmarkTimestamp?: string;
    readonly postmarkSignature?: string;
  },
  rawBody: string,
  nowSec: number = Math.floor(Date.now() / 1_000),
  toleranceSec: number = WEBHOOK_SIGNATURE_TOLERANCE_SECONDS,
): Promise<boolean> {
  if (!secret || secret.length === 0) {
    return false;
  }

  if (headers.rezolvSignature) {
    return verifyWebhookSignature(secret, headers.rezolvSignature, rawBody, nowSec, toleranceSec);
  }

  const tsRaw = headers.postmarkTimestamp?.trim();
  const sigRaw = headers.postmarkSignature?.trim();
  if (!tsRaw || !sigRaw || !NON_NEGATIVE_INT_RE.test(tsRaw)) {
    return false;
  }

  const timestampSec = Number(tsRaw);
  if (!Number.isSafeInteger(timestampSec) || Math.abs(nowSec - timestampSec) > toleranceSec) {
    return false;
  }

  const expectedMac = await hmacSha256Raw(utf8Encode(secret), `${tsRaw}.${rawBody}`);

  let candidate: Uint8Array<ArrayBuffer>;
  try {
    if (LOWER_HEX_64_RE.test(sigRaw)) {
      candidate = decodeHex(sigRaw.toLowerCase());
    } else {
      candidate = decodeBase64Standard(sigRaw);
    }
  } catch {
    return false;
  }

  return timingSafeEqualBytes(candidate, expectedMac);
}

const resendWebhookSchema = z.object({
  type: z.string().min(1).max(128),
  created_at: z.union([z.string(), z.number()]).optional(),
  data: z.object({
    email_id: z.string().min(1).max(512),
    bounce: z
      .object({
        type: z.string().max(64).optional(),
        subType: z.string().max(64).optional(),
      })
      .optional(),
  }),
});

const postmarkWebhookSchema = z.object({
  RecordType: z.string().min(1).max(64),
  MessageID: z.string().min(1).max(512),
  ID: z.union([z.string(), z.number()]).optional(),
  Type: z.string().max(64).optional(),
  TypeCode: z.number().int().optional(),
  DeliveredAt: z.string().optional(),
  BouncedAt: z.string().optional(),
  ReceivedAt: z.string().optional(),
});

const customWebhookSchema = z.object({
  eventId: z.string().min(1).max(256),
  eventType: z.string().min(1).max(128),
  messageId: z.string().min(1).max(998),
  smtpCode: z.string().max(32).optional(),
  category: z.string().max(64).optional(),
  timestamp: z.union([z.string(), z.number()]).optional(),
});

function parseResendEvent(payload: unknown, svixId: string): NormalizedDeliveryEvent | null {
  const parsed = resendWebhookSchema.safeParse(payload);
  if (!parsed.success) {
    return null;
  }
  const { type, data, created_at } = parsed.data;
  const providerMessageId = normalizeMessageId(data.email_id);
  if (!providerMessageId) {
    return null;
  }

  let kind: NormalizedDeliveryKind;
  switch (type) {
    case "email.delivered":
      kind = "delivered";
      break;
    case "email.bounced":
      kind = "bounced";
      break;
    case "email.complained":
      kind = "complained";
      break;
    case "email.delivery_delayed":
      kind = "deferred";
      break;
    case "email.failed":
      kind = "failed";
      break;
    default:
      return null;
  }

  const bounceType = data.bounce?.type?.toLowerCase() ?? null;
  const isHardBounce =
    kind === "bounced" &&
    (bounceType === null || (!bounceType.includes("transient") && !bounceType.includes("soft")));

  return {
    provider: "http-resend",
    externalEventId: svixId,
    eventType: type,
    kind,
    providerMessageId,
    smtpCode: null,
    category: bounceType ?? data.bounce?.subType ?? null,
    isHardBounce,
    timestamp: created_at ?? null,
  };
}

function parsePostmarkEvent(payload: unknown): NormalizedDeliveryEvent | null {
  const parsed = postmarkWebhookSchema.safeParse(payload);
  if (!parsed.success) {
    return null;
  }
  const data = parsed.data;
  const providerMessageId = normalizeMessageId(data.MessageID);
  if (!providerMessageId) {
    return null;
  }

  let kind: NormalizedDeliveryKind;
  switch (data.RecordType) {
    case "Delivery":
      kind = "delivered";
      break;
    case "Bounce":
      kind = "bounced";
      break;
    case "SpamComplaint":
      kind = "complained";
      break;
    default:
      return null;
  }

  const externalEventId =
    data.ID !== undefined
      ? `pm:${data.RecordType}:${String(data.ID)}`
      : `pm:${data.RecordType}:${data.MessageID}`;

  const typeLower = (data.Type ?? "").toLowerCase();
  const isHardBounce =
    kind === "bounced" &&
    (data.TypeCode === 1 ||
      typeLower === "hardbounce" ||
      (!typeLower.includes("soft") && !typeLower.includes("transient")));

  return {
    provider: "http-postmark",
    externalEventId,
    eventType: `postmark.${data.RecordType.toLowerCase()}`,
    kind,
    providerMessageId,
    smtpCode: null,
    category: data.Type ?? null,
    isHardBounce,
    timestamp: data.BouncedAt ?? data.DeliveredAt ?? data.ReceivedAt ?? null,
  };
}

const SAFE_SMTP_CODE_RE = /^[A-Za-z0-9._-]{1,40}$/;

function sanitizeWebhookSmtpCode(raw: string | undefined): string | null {
  if (typeof raw !== "string") {
    return null;
  }
  const trimmed = raw.trim();
  return SAFE_SMTP_CODE_RE.test(trimmed) ? trimmed : null;
}

function parseCustomEvent(payload: unknown): NormalizedDeliveryEvent | null {
  const parsed = customWebhookSchema.safeParse(payload);
  if (!parsed.success) {
    return null;
  }
  const data = parsed.data;
  const providerMessageId = normalizeMessageId(data.messageId);
  if (!providerMessageId) {
    return null;
  }

  const lower = data.eventType.toLowerCase();
  let kind: NormalizedDeliveryKind;
  if (lower.includes("deliver")) {
    kind = "delivered";
  } else if (lower.includes("complain")) {
    kind = "complained";
  } else if (lower.includes("bounce")) {
    kind = "bounced";
  } else if (lower.includes("reject")) {
    kind = "rejected";
  } else if (lower.includes("defer") || lower.includes("delay")) {
    kind = "deferred";
  } else if (lower.includes("fail")) {
    kind = "failed";
  } else {
    return null;
  }

  const catLower = (data.category ?? "").toLowerCase();
  const isHardBounce =
    kind === "bounced" && !catLower.includes("soft") && !catLower.includes("transient");

  return {
    provider: "http-custom",
    externalEventId: data.eventId,
    eventType: data.eventType,
    kind,
    providerMessageId,
    smtpCode: sanitizeWebhookSmtpCode(data.smtpCode),
    category: data.category ?? null,
    isHardBounce,
    timestamp: data.timestamp ?? null,
  };
}

async function readBodyWithStreamingCap(req: Request, maxBytes: number): Promise<string> {
  const contentLengthHeader = req.headers.get("content-length");
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new PayloadTooLargeError(`Webhook body exceeds ${maxBytes}-byte limit.`);
    }
  }

  if (!req.body) {
    return "";
  }

  const readRes = await readStreamWithLimit(req.body, maxBytes);
  if (readRes.exceeded) {
    throw new PayloadTooLargeError(`Webhook body exceeds ${maxBytes}-byte limit.`);
  }

  return utf8Decode(readRes.bytes);
}

/**
 * Signed Inbound Mail Delivery Webhooks (mount at `/api/webhooks`):
 * - `POST /:provider` (`resend` | `postmark` | `custom`):
 *   - Protected by `PUBLIC_RATE_LIMIT`
 *   - Enforces streaming 256 KiB body size cap BEFORE buffering/hashing
 *   - Constant-time HMAC-SHA-256 signature verification with ±300s replay window
 *   - Deduplicates in `provider_delivery_events` with PII-redacted JSON payload ONLY
 *   - Updates `outbound_mail_jobs`, `system_mail_deliveries`, and `mail_suppressions`
 */
export function createInboundWebhooksRoutes(deps: InboundWebhooksRoutesDeps = {}): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  const getNowMs = deps.nowMs ?? (() => Date.now());

  router.post(
    "/:provider",
    nativeRateLimitMiddleware("PUBLIC_RATE_LIMIT", (c) =>
      buildRateLimitKey("webhook-in", c.req.param("provider") ?? "unknown", c.get("clientIp")),
    ),
    async (c) => {
      const provider = c.req.param("provider").toLowerCase();
      if (provider !== "resend" && provider !== "postmark" && provider !== "custom") {
        throw new NotFoundError("Unknown mail webhook provider.");
      }

      // Enforce streaming 256 KiB body cap BEFORE buffering or HMAC verification
      const rawBody = await readBodyWithStreamingCap(c.req.raw, INBOUND_WEBHOOK_MAX_BODY_BYTES);
      const nowMs = getNowMs();
      const nowSec = Math.floor(nowMs / 1_000);

      let normalizedEvent: NormalizedDeliveryEvent | null = null;

      if (provider === "resend") {
        const secret = c.env.RESEND_WEBHOOK_SECRET?.trim() ?? "";
        if (secret.length === 0) {
          throw new ServiceMisconfiguredError("RESEND_WEBHOOK_SECRET is not configured.");
        }

        const svixId = c.req.header("svix-id") ?? c.req.header("webhook-id");
        const svixTimestamp = c.req.header("svix-timestamp") ?? c.req.header("webhook-timestamp");
        const svixSignature = c.req.header("svix-signature") ?? c.req.header("webhook-signature");

        const valid = await verifySvixSignature(
          secret,
          svixId,
          svixTimestamp,
          svixSignature,
          rawBody,
          nowSec,
        );
        if (!valid || !svixId) {
          throw new UnauthorizedError("Invalid or expired Resend webhook signature.");
        }

        let jsonBody: unknown;
        try {
          jsonBody = JSON.parse(rawBody);
        } catch {
          throw new ValidationError("Webhook payload must be valid JSON.");
        }
        normalizedEvent = parseResendEvent(jsonBody, svixId.trim());
      } else if (provider === "postmark") {
        const secret = c.env.POSTMARK_WEBHOOK_TOKEN?.trim() ?? "";
        if (secret.length === 0) {
          throw new ServiceMisconfiguredError("POSTMARK_WEBHOOK_TOKEN is not configured.");
        }

        const valid = await verifyPostmarkHmacSignature(
          secret,
          {
            rezolvSignature: c.req.header("x-rezolv-signature"),
            postmarkTimestamp: c.req.header("x-postmark-timestamp"),
            postmarkSignature: c.req.header("x-postmark-signature"),
          },
          rawBody,
          nowSec,
        );
        if (!valid) {
          throw new UnauthorizedError("Invalid or expired Postmark webhook signature.");
        }

        let jsonBody: unknown;
        try {
          jsonBody = JSON.parse(rawBody);
        } catch {
          throw new ValidationError("Webhook payload must be valid JSON.");
        }
        normalizedEvent = parsePostmarkEvent(jsonBody);
      } else {
        const secret = c.env.MAIL_HTTP_WEBHOOK_SECRET?.trim() ?? "";
        if (secret.length === 0) {
          throw new ServiceMisconfiguredError("MAIL_HTTP_WEBHOOK_SECRET is not configured.");
        }

        const sigHeader = c.req.header("x-rezolv-signature") ?? "";
        const valid = await verifyWebhookSignature(secret, sigHeader, rawBody, nowSec);
        if (!valid) {
          throw new UnauthorizedError("Invalid or expired custom mail webhook signature.");
        }

        let jsonBody: unknown;
        try {
          jsonBody = JSON.parse(rawBody);
        } catch {
          throw new ValidationError("Webhook payload must be valid JSON.");
        }
        normalizedEvent = parseCustomEvent(jsonBody);
      }

      if (!normalizedEvent) {
        return c.json({ ok: true, ignored: true }, 200);
      }

      const keyring = c.get("keyring");
      const result = await applyNormalizedDeliveryEvent(c.env.DB, keyring, normalizedEvent, nowMs);

      return c.json(
        {
          ok: true,
          deduplicated: result.deduplicated,
          matched: result.matched,
          target: result.target,
        },
        200,
      );
    },
  );

  return router;
}
