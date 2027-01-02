// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import {
  DEPLOYMENT_MODES,
  type DeploymentMode,
  type MailProviderId,
  type SearchEncryptionMode,
} from "./shared/types";

export interface Env {
  // Cloudflare platform bindings (synchronized with wrangler.jsonc)
  ASSETS?: Fetcher;
  DB: D1Database;
  ATTACHMENTS: R2Bucket;
  EMAIL?: SendEmail;
  AI?: Ai;

  // Cloudflare Queues producers
  INBOUND_MAIL_QUEUE: Queue<unknown>;
  OUTBOUND_MAIL_QUEUE: Queue<unknown>;
  INBOUND_MAIL_DLQ: Queue<unknown>;
  OUTBOUND_MAIL_DLQ: Queue<unknown>;
  MAINTENANCE_QUEUE?: Queue<unknown>;
  MAINTENANCE_DLQ?: Queue<unknown>;

  // Native Cloudflare Workers Rate Limiting bindings
  AUTH_RATE_LIMIT: RateLimit;
  AUTH_STRICT_RATE_LIMIT: RateLimit;
  WRITE_RATE_LIMIT: RateLimit;
  PUBLIC_RATE_LIMIT: RateLimit;

  // Required cryptographic secrets (fail-closed if absent or malformed)
  AUTH_SECRET: string;
  ENCRYPTION_KEYS: string;

  // Core deployment & security configuration
  APP_URL?: string;
  APP_ENV?: "production" | "staging" | "development" | "test" | string;
  DEPLOYMENT_MODE?: DeploymentMode | string;
  ALLOW_SIGNUPS?: string;
  BOOTSTRAP_TOKEN?: string;
  ALLOWED_INBOX_DOMAINS?: string;
  ADDITIONAL_SELF_HOSTS?: string;
  ALLOW_LOCAL_WEBHOOKS?: string;
  SEARCH_ENCRYPTION_MODE?: SearchEncryptionMode | string;
  R2_SSEC_ENABLED?: string;
  PASSWORD_KDF?: string;
  READY_PROBE_TOKEN?: string;

  // Email delivery & telemetry configuration
  EMAIL_EVENTS_QUEUE_NAME?: string;
  DEV_MAIL_MODE?: "capture" | "disabled" | string;
  MAIL_PROVIDER?: MailProviderId | string;
  SYSTEM_MAIL_FROM?: string;
  OUTBOUND_REPLY_TOKEN?: string;

  // Optional pluggable HTTP mail providers
  RESEND_API_KEY?: string;
  RESEND_WEBHOOK_SECRET?: string;
  POSTMARK_SERVER_TOKEN?: string;
  POSTMARK_WEBHOOK_TOKEN?: string;
  MAIL_HTTP_ENDPOINT?: string;
  MAIL_HTTP_API_KEY?: string;
  MAIL_HTTP_WEBHOOK_SECRET?: string;

  // Optional bot protection & external AI
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
  OPENAI_API_KEY?: string;
  OPENAI_BASE_URL?: string;
}

/** Resolves `DEPLOYMENT_MODE` fail-closed to `"single_tenant"` (Single Mode default). */
export function resolveDeploymentMode(raw: string | undefined | null): DeploymentMode {
  const mode = raw?.trim();
  return DEPLOYMENT_MODES.find((candidate) => candidate === mode) ?? "single_tenant";
}
