// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { Env } from "../../env";
import { ERROR_CODES, ServiceMisconfiguredError } from "../../shared/errors";
import { LocalCaptureTransport } from "./capture";
import { CloudflareEmailTransport } from "./cloudflare";
import { CustomHttpTransport } from "./http-custom";
import { PostmarkHttpTransport } from "./http-postmark";
import { ResendHttpTransport } from "./http-resend";
import type { OutgoingMailTransport } from "./types";

export type MailTransportEnv = Partial<
  Pick<
    Env,
    | "EMAIL"
    | "MAIL_PROVIDER"
    | "DEV_MAIL_MODE"
    | "RESEND_API_KEY"
    | "POSTMARK_SERVER_TOKEN"
    | "MAIL_HTTP_ENDPOINT"
    | "MAIL_HTTP_API_KEY"
    | "MAIL_HTTP_WEBHOOK_SECRET"
    | "APP_URL"
    | "APP_ENV"
    | "ADDITIONAL_SELF_HOSTS"
    | "ALLOW_LOCAL_WEBHOOKS"
  >
>;

export interface ResolveMailTransportOptions {
  readonly organizationId?: string | null;
  readonly selfHosts?: ReadonlySet<string> | readonly string[];
  readonly fetchFn?: typeof fetch;
  readonly dohFetchFn?: typeof fetch;
  readonly allowTestDomains?: boolean;
  readonly cloudflareTimeoutMs?: number;
}

function normalizeSelfHostsList(
  selfHosts: ReadonlySet<string> | readonly string[] | undefined,
): string[] | undefined {
  if (!selfHosts) {
    return undefined;
  }
  return selfHosts instanceof Set ? Array.from(selfHosts) : [...selfHosts];
}

function nonEmpty(value: string | undefined | null): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/**
 * Resolves the active `OutgoingMailTransport` following Spec 05 §1.4 exact precedence:
 * 1. Explicit `MAIL_PROVIDER` override wins unconditionally (fails closed with `provider_misconfigured`
 *    if required bindings/credentials are absent or provider ID is unknown).
 * 2. Automatic fallback when `MAIL_PROVIDER` is unset:
 *    - `DEV_MAIL_MODE === "capture"` -> `LocalCaptureTransport`
 *    - `env.EMAIL` -> `CloudflareEmailTransport`
 *    - `env.RESEND_API_KEY` -> `ResendHttpTransport`
 *    - `env.POSTMARK_SERVER_TOKEN` -> `PostmarkHttpTransport`
 *    - `env.MAIL_HTTP_ENDPOINT && env.MAIL_HTTP_API_KEY` -> `CustomHttpTransport`
 *    - Otherwise -> `null`
 */
export function resolveMailTransport(
  env: MailTransportEnv,
  d1: D1Database | null,
  opts: ResolveMailTransportOptions = {},
): OutgoingMailTransport | null {
  const explicitProvider = nonEmpty(env.MAIL_PROVIDER)?.toLowerCase() ?? null;
  const resendKey = nonEmpty(env.RESEND_API_KEY);
  const postmarkToken = nonEmpty(env.POSTMARK_SERVER_TOKEN);
  const customEndpoint = nonEmpty(env.MAIL_HTTP_ENDPOINT);
  const customApiKey = nonEmpty(env.MAIL_HTTP_API_KEY);
  const customWebhookSecret = nonEmpty(env.MAIL_HTTP_WEBHOOK_SECRET) ?? undefined;
  const selfHosts = normalizeSelfHostsList(opts.selfHosts);

  const buildCustomTransport = (endpoint: string, apiKey: string): CustomHttpTransport =>
    new CustomHttpTransport({
      endpoint,
      apiKey,
      webhookSecret: customWebhookSecret,
      selfHosts,
      appUrl: env.APP_URL,
      additionalSelfHosts: env.ADDITIONAL_SELF_HOSTS,
      appEnv: env.APP_ENV,
      allowLocalWebhooks: env.ALLOW_LOCAL_WEBHOOKS === "true",
      allowTestDomains: opts.allowTestDomains === true,
      fetchFn: opts.fetchFn,
      dohFetchFn: opts.dohFetchFn,
    });

  if (explicitProvider !== null) {
    switch (explicitProvider) {
      case "cloudflare": {
        if (!env.EMAIL) {
          throw new ServiceMisconfiguredError(
            'MAIL_PROVIDER is set to "cloudflare" but the EMAIL send_email binding is missing.',
            ERROR_CODES.PROVIDER_MISCONFIGURED,
          );
        }
        return new CloudflareEmailTransport(env.EMAIL, opts.cloudflareTimeoutMs);
      }
      case "http-resend": {
        if (!resendKey) {
          throw new ServiceMisconfiguredError(
            'MAIL_PROVIDER is set to "http-resend" but RESEND_API_KEY is missing.',
            ERROR_CODES.PROVIDER_MISCONFIGURED,
          );
        }
        return new ResendHttpTransport(resendKey, { fetchFn: opts.fetchFn });
      }
      case "http-postmark": {
        if (!postmarkToken) {
          throw new ServiceMisconfiguredError(
            'MAIL_PROVIDER is set to "http-postmark" but POSTMARK_SERVER_TOKEN is missing.',
            ERROR_CODES.PROVIDER_MISCONFIGURED,
          );
        }
        return new PostmarkHttpTransport(postmarkToken, { fetchFn: opts.fetchFn });
      }
      case "http-custom": {
        if (!customEndpoint || !customApiKey) {
          throw new ServiceMisconfiguredError(
            'MAIL_PROVIDER is set to "http-custom" but MAIL_HTTP_ENDPOINT or MAIL_HTTP_API_KEY is missing.',
            ERROR_CODES.PROVIDER_MISCONFIGURED,
          );
        }
        return buildCustomTransport(customEndpoint, customApiKey);
      }
      case "capture": {
        return new LocalCaptureTransport(d1, opts.organizationId ?? null);
      }
      default: {
        throw new ServiceMisconfiguredError(
          `Unsupported MAIL_PROVIDER value: "${explicitProvider}".`,
          ERROR_CODES.PROVIDER_MISCONFIGURED,
        );
      }
    }
  }

  // Automatic fallback when MAIL_PROVIDER is unset
  if (nonEmpty(env.DEV_MAIL_MODE)?.toLowerCase() === "capture") {
    return new LocalCaptureTransport(d1, opts.organizationId ?? null);
  }
  if (env.EMAIL) {
    return new CloudflareEmailTransport(env.EMAIL, opts.cloudflareTimeoutMs);
  }
  if (resendKey) {
    return new ResendHttpTransport(resendKey, { fetchFn: opts.fetchFn });
  }
  if (postmarkToken) {
    return new PostmarkHttpTransport(postmarkToken, { fetchFn: opts.fetchFn });
  }
  if (customEndpoint && customApiKey) {
    return buildCustomTransport(customEndpoint, customApiKey);
  }

  return null;
}
