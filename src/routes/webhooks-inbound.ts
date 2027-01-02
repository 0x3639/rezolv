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
import type { Env } from "../env";
import {
  applyNormalizedDeliveryEvent,
  decodeBase64Standard,
  isHardBounceSignal,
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

const INBOUND_WEBHOOK_MAX_BODY_BYTES = 256 * 1024; // 256 KiB streaming cap (Spec 02 §4.4)
const MAX_SVIX_SIGNATURES = 8;

export interface InboundWebhooksRoutesDeps {
  readonly nowMs?: () => number;
}

type HeaderReader = (name: string) => string | undefined;

async function hmacSha256Raw(
  secretBytes: Uint8Array,
  message: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const key = await crypto.subtle.importKey(
    "raw",
    toArrayBufferBytes(secretBytes),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, utf8Encode(message)));
}

/** Enforces the `±300s` replay window on a unix-seconds header value. */
function isFreshTimestamp(raw: string, nowSec: number): boolean {
  return (
    /^(?:0|[1-9]\d{0,14})$/.test(raw) &&
    Math.abs(nowSec - Number(raw)) <= WEBHOOK_SIGNATURE_TOLERANCE_SECONDS
  );
}

/** Malformed Base64 / hex never matches instead of throwing. */
function decodeOrNull(decode: () => Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> | null {
  try {
    return decode();
  } catch {
    return null;
  }
}

/**
 * Verifies a Resend / Svix HMAC-SHA-256 webhook signature (`svix-id`, `svix-timestamp`,
 * `svix-signature` with `whsec_` base64 secret) in constant time.
 */
async function verifySvixSignature(
  secret: string,
  header: HeaderReader,
  rawBody: string,
  nowSec: number,
): Promise<boolean> {
  const svixHeader = (name: string) =>
    (header(`svix-${name}`) ?? header(`webhook-${name}`))?.trim();
  const id = svixHeader("id");
  const timestamp = svixHeader("timestamp");
  const signature = svixHeader("signature");
  const secretBytes = decodeOrNull(() => decodeBase64Standard(secret.replace(/^whsec_/, "")));
  if (
    !id ||
    !timestamp ||
    !signature ||
    !secretBytes?.byteLength ||
    !isFreshTimestamp(timestamp, nowSec)
  ) {
    return false;
  }

  const expected = await hmacSha256Raw(secretBytes, `${id}.${timestamp}.${rawBody}`);
  let matched = false;
  for (const entry of signature.split(/\s+/).slice(0, MAX_SVIX_SIGNATURES)) {
    const candidate = entry.startsWith("v1,")
      ? decodeOrNull(() => decodeBase64Standard(entry.slice("v1,".length)))
      : null;
    if (candidate && timingSafeEqualBytes(candidate, expected)) {
      matched = true;
    }
  }
  return matched;
}

/**
 * Verifies a Postmark webhook HMAC-SHA-256 signature in constant time: either
 * `X-Rezolv-Signature: t=<unix>,v1=<hex>` or `X-Postmark-Timestamp` + `X-Postmark-Signature`
 * (hex or base64 HMAC-SHA-256 over `"<timestamp>.<rawBody>"`).
 */
async function verifyPostmarkSignature(
  secret: string,
  header: HeaderReader,
  rawBody: string,
  nowSec: number,
): Promise<boolean> {
  const rezolvSignature = header("x-rezolv-signature");
  if (rezolvSignature) {
    return verifyWebhookSignature(secret, rezolvSignature, rawBody, nowSec);
  }
  const timestamp = header("x-postmark-timestamp")?.trim() ?? "";
  const signature = header("x-postmark-signature")?.trim() ?? "";
  if (!signature || !isFreshTimestamp(timestamp, nowSec)) {
    return false;
  }
  const expected = await hmacSha256Raw(utf8Encode(secret), `${timestamp}.${rawBody}`);
  const candidate = decodeOrNull(() =>
    /^[0-9a-f]{64}$/i.test(signature)
      ? decodeHex(signature.toLowerCase())
      : decodeBase64Standard(signature),
  );
  return candidate !== null && timingSafeEqualBytes(candidate, expected);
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

const RESEND_KINDS: ReadonlyMap<string, NormalizedDeliveryKind> = new Map([
  ["email.delivered", "delivered"],
  ["email.bounced", "bounced"],
  ["email.complained", "complained"],
  ["email.delivery_delayed", "deferred"],
  ["email.failed", "failed"],
]);

function parseResendEvent(
  payload: unknown,
  header: HeaderReader,
): Omit<NormalizedDeliveryEvent, "provider"> | null {
  const parsed = resendWebhookSchema.safeParse(payload);
  const kind = RESEND_KINDS.get(parsed.data?.type ?? "");
  if (!parsed.success || !kind) {
    return null;
  }
  const { type, data, created_at } = parsed.data;
  const category = data.bounce?.type?.toLowerCase() ?? data.bounce?.subType ?? null;
  return {
    // The Svix id is part of the signed content, so it is present on every verified request.
    externalEventId: (header("svix-id") ?? header("webhook-id") ?? "").trim(),
    eventType: type,
    kind,
    providerMessageId: data.email_id,
    smtpCode: null,
    category,
    isHardBounce: isHardBounceSignal(kind, null, category),
    timestamp: created_at ?? null,
  };
}

const POSTMARK_KINDS: ReadonlyMap<string, NormalizedDeliveryKind> = new Map([
  ["Delivery", "delivered"],
  ["Bounce", "bounced"],
  ["SpamComplaint", "complained"],
]);

/** Postmark bounce types that mean "this address does not accept mail", by `Type` and `TypeCode`. */
const POSTMARK_HARD_TYPES: readonly unknown[] = ["HardBounce", 1, "BadEmailAddress", 100_000];

/**
 * Records that Postmark files under `Bounce` although the reply was delivered: list requests and
 * automatic answers such as an out-of-office note.
 */
const POSTMARK_DELIVERED_TYPES: readonly unknown[] = [
  ...["Unsubscribe", 16],
  ...["Subscribe", 32],
  ...["AutoResponder", 64],
  ...["AddressChange", 128],
  ...["ChallengeVerification", 16_384],
];

function parsePostmarkEvent(payload: unknown): Omit<NormalizedDeliveryEvent, "provider"> | null {
  const parsed = postmarkWebhookSchema.safeParse(payload);
  const kind = POSTMARK_KINDS.get(parsed.data?.RecordType ?? "");
  if (!parsed.success || !kind) {
    return null;
  }
  const { RecordType, MessageID, ID, Type, TypeCode, ...times } = parsed.data;
  const isBounceType = (types: readonly unknown[]) =>
    types.includes(Type) || types.includes(TypeCode);
  if (kind === "bounced" && isBounceType(POSTMARK_DELIVERED_TYPES)) {
    return null;
  }
  return {
    externalEventId: `pm:${RecordType}:${ID ?? MessageID}`,
    eventType: `postmark.${RecordType.toLowerCase()}`,
    kind,
    providerMessageId: MessageID,
    smtpCode: null,
    category: Type ?? null,
    // Everything else with a type (SoftBounce, Transient, DnsError, SpamNotification, ...) is temporary.
    isHardBounce:
      kind === "bounced" &&
      (isBounceType(POSTMARK_HARD_TYPES) || (Type === undefined && TypeCode === undefined)),
    timestamp: times.BouncedAt ?? times.DeliveredAt ?? times.ReceivedAt ?? null,
  };
}

/** Checked in order: `deliver` comes last because `delivery_failed` / `delivery_delayed` hold it too. */
const CUSTOM_KINDS: ReadonlyArray<readonly [RegExp, NormalizedDeliveryKind]> = [
  [/complain/i, "complained"],
  [/bounce/i, "bounced"],
  [/reject/i, "rejected"],
  [/defer|delay/i, "deferred"],
  [/fail|undeliver|not.?deliver/i, "failed"],
  [/deliver/i, "delivered"],
];

function parseCustomEvent(payload: unknown): Omit<NormalizedDeliveryEvent, "provider"> | null {
  const parsed = customWebhookSchema.safeParse(payload);
  const kind = CUSTOM_KINDS.find(([pattern]) => pattern.test(parsed.data?.eventType ?? ""))?.[1];
  if (!parsed.success || !kind) {
    return null;
  }
  const { eventId, eventType, messageId, category, timestamp } = parsed.data;
  const smtpCode = parsed.data.smtpCode?.trim() ?? null;
  return {
    externalEventId: eventId,
    eventType,
    kind,
    providerMessageId: messageId,
    smtpCode,
    category: category ?? null,
    // Relays often put the class into the event name (`soft_bounce`) instead of `category`.
    isHardBounce: isHardBounceSignal(kind, smtpCode, `${category ?? ""} ${eventType}`),
    timestamp: timestamp ?? null,
  };
}

interface WebhookProvider {
  readonly id: NormalizedDeliveryEvent["provider"];
  readonly label: string;
  readonly secretName:
    "RESEND_WEBHOOK_SECRET" | "POSTMARK_WEBHOOK_TOKEN" | "MAIL_HTTP_WEBHOOK_SECRET";
  readonly verify: typeof verifySvixSignature;
  readonly parse: (
    payload: unknown,
    header: HeaderReader,
  ) => Omit<NormalizedDeliveryEvent, "provider"> | null;
}

const WEBHOOK_PROVIDERS: ReadonlyMap<string, WebhookProvider> = new Map<string, WebhookProvider>([
  [
    "resend",
    {
      id: "http-resend",
      label: "Resend",
      secretName: "RESEND_WEBHOOK_SECRET",
      verify: verifySvixSignature,
      parse: parseResendEvent,
    },
  ],
  [
    "postmark",
    {
      id: "http-postmark",
      label: "Postmark",
      secretName: "POSTMARK_WEBHOOK_TOKEN",
      verify: verifyPostmarkSignature,
      parse: parsePostmarkEvent,
    },
  ],
  [
    "custom",
    {
      id: "http-custom",
      label: "custom mail",
      secretName: "MAIL_HTTP_WEBHOOK_SECRET",
      verify: (secret, header, rawBody, nowSec) =>
        verifyWebhookSignature(secret, header("x-rezolv-signature") ?? "", rawBody, nowSec),
      parse: parseCustomEvent,
    },
  ],
]);

/** Returns the trimmed shared secret, failing closed when the provider is not set up. */
function requireSecret(env: Env, name: WebhookProvider["secretName"]): string {
  const secret = env[name]?.trim();
  if (!secret) {
    throw new ServiceMisconfiguredError(`${name} is not configured.`);
  }
  return secret;
}

async function readBodyWithStreamingCap(req: Request): Promise<string> {
  const tooLarge = () =>
    new PayloadTooLargeError(`Webhook body exceeds ${INBOUND_WEBHOOK_MAX_BODY_BYTES}-byte limit.`);
  if (Number(req.headers.get("content-length") ?? 0) > INBOUND_WEBHOOK_MAX_BODY_BYTES) {
    throw tooLarge();
  }
  if (!req.body) {
    return "";
  }
  const read = await readStreamWithLimit(req.body, INBOUND_WEBHOOK_MAX_BODY_BYTES);
  if (read.exceeded) {
    throw tooLarge();
  }
  return utf8Decode(read.bytes);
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
      const provider = WEBHOOK_PROVIDERS.get(c.req.param("provider").toLowerCase());
      if (!provider) {
        throw new NotFoundError("Unknown mail webhook provider.");
      }

      // Enforce streaming 256 KiB body cap BEFORE buffering or HMAC verification
      const rawBody = await readBodyWithStreamingCap(c.req.raw);
      const nowMs = getNowMs();
      const header: HeaderReader = (name) => c.req.header(name);
      const secret = requireSecret(c.env, provider.secretName);
      if (!(await provider.verify(secret, header, rawBody, Math.floor(nowMs / 1_000)))) {
        throw new UnauthorizedError(`Invalid or expired ${provider.label} webhook signature.`);
      }

      let payload: unknown;
      try {
        payload = JSON.parse(rawBody);
      } catch {
        throw new ValidationError("Webhook payload must be valid JSON.");
      }

      const event = provider.parse(payload, header);
      if (!event || !normalizeMessageId(event.providerMessageId)) {
        return c.json({ ok: true, ignored: true }, 200);
      }

      const { deduplicated, matched, target } = await applyNormalizedDeliveryEvent(
        c.env.DB,
        c.get("keyring"),
        { ...event, provider: provider.id },
        nowMs,
      );
      return c.json({ ok: true, deduplicated, matched, target }, 200);
    },
  );

  return router;
}
