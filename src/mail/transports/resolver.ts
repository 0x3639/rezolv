// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { Env } from "../../env";
import { ERROR_CODES, ServiceMisconfiguredError } from "../../shared/errors";
import type { MailProviderId } from "../../shared/types";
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

const REQUIRED_CONFIG: Readonly<Record<MailProviderId, string>> = {
  capture: "D1",
  cloudflare: "the EMAIL send_email binding",
  "http-resend": "RESEND_API_KEY",
  "http-postmark": "POSTMARK_SERVER_TOKEN",
  "http-custom": "MAIL_HTTP_ENDPOINT or MAIL_HTTP_API_KEY",
};

function nonEmpty(value: string | undefined): string | undefined {
  return value?.trim() || undefined;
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
  const organizationId = opts.organizationId ?? null;
  const resendKey = nonEmpty(env.RESEND_API_KEY);
  const postmarkToken = nonEmpty(env.POSTMARK_SERVER_TOKEN);
  const endpoint = nonEmpty(env.MAIL_HTTP_ENDPOINT);
  const apiKey = nonEmpty(env.MAIL_HTTP_API_KEY);

  /** One builder per provider; `null` when its binding or credentials are absent. */
  const builders: Readonly<Record<MailProviderId, () => OutgoingMailTransport | null>> = {
    capture: () => new LocalCaptureTransport(d1, organizationId),
    cloudflare: () =>
      env.EMAIL ? new CloudflareEmailTransport(env.EMAIL, opts.cloudflareTimeoutMs) : null,
    "http-resend": () =>
      resendKey ? new ResendHttpTransport(resendKey, { fetchFn: opts.fetchFn }) : null,
    "http-postmark": () =>
      postmarkToken ? new PostmarkHttpTransport(postmarkToken, { fetchFn: opts.fetchFn }) : null,
    "http-custom": () =>
      endpoint && apiKey
        ? new CustomHttpTransport({
            endpoint,
            apiKey,
            webhookSecret: nonEmpty(env.MAIL_HTTP_WEBHOOK_SECRET),
            selfHosts: opts.selfHosts ? [...opts.selfHosts] : undefined,
            appUrl: env.APP_URL,
            additionalSelfHosts: env.ADDITIONAL_SELF_HOSTS,
            appEnv: env.APP_ENV,
            allowLocalWebhooks: env.ALLOW_LOCAL_WEBHOOKS === "true",
            allowTestDomains: opts.allowTestDomains === true,
            fetchFn: opts.fetchFn,
            dohFetchFn: opts.dohFetchFn,
          })
        : null,
  };

  const explicit = nonEmpty(env.MAIL_PROVIDER)?.toLowerCase();
  if (explicit !== undefined) {
    if (!Object.hasOwn(builders, explicit)) {
      throw new ServiceMisconfiguredError(
        `Unsupported MAIL_PROVIDER value: "${explicit}".`,
        ERROR_CODES.PROVIDER_MISCONFIGURED,
      );
    }
    const provider = explicit as MailProviderId;
    const transport = builders[provider]();
    if (!transport) {
      throw new ServiceMisconfiguredError(
        `MAIL_PROVIDER is set to "${provider}" but ${REQUIRED_CONFIG[provider]} is missing.`,
        ERROR_CODES.PROVIDER_MISCONFIGURED,
      );
    }
    return transport;
  }

  // Automatic fallback when MAIL_PROVIDER is unset
  if (nonEmpty(env.DEV_MAIL_MODE)?.toLowerCase() === "capture") {
    return builders.capture();
  }
  return (
    builders.cloudflare() ??
    builders["http-resend"]() ??
    builders["http-postmark"]() ??
    builders["http-custom"]()
  );
}
