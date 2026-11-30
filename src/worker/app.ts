// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import { ZodError } from "zod";
import { sendSystemMail as dispatchSystemMail } from "../mail";
import {
  requireDualAuth,
  requireSessionAuth,
  secretsMiddleware,
  securityHeadersMiddleware,
  type AppEnv,
  type AppVariables,
  type RequestWaitUntil,
  type SessionRecord,
} from "../middleware";
import { createAssistantRoutes } from "../routes/assistant";
import { createAttachmentsRoutes } from "../routes/attachments";
import { createAuthRoutes, type SystemMailSender } from "../routes/auth";
import { createAutomationsRoutes } from "../routes/automations";
import { createBackupsRoutes } from "../routes/backups";
import { createCsatRoutes } from "../routes/csat";
import { createCustomersRoutes } from "../routes/customers";
import { createHelpCenterRoutes } from "../routes/help-center";
import { createKnowledgeBaseRoutes } from "../routes/knowledge-base";
import { createMailRecoveryRoutes, createReadinessAndDevMailRoutes } from "../routes/mail-recovery";
import { createMcpRoutes } from "../routes/mcp";
import { createOperationsRoutes } from "../routes/operations";
import { createOrganizationRoutes } from "../routes/organization";
import { createPrivacyRoutes } from "../routes/privacy";
import { createReadyRoutes } from "../routes/ready";
import { createReportsRoutes } from "../routes/reports";
import { createSavedRepliesRoutes } from "../routes/saved-replies";
import { createSearchRoutes } from "../routes/search";
import { createSatisfactionRoutes, createSlaRoutes } from "../routes/sla";
import { createTagsRoutes } from "../routes/tags";
import { createTicketsRoutes } from "../routes/tickets";
import { createInboundWebhooksRoutes } from "../routes/webhooks-inbound";
import { createWebhooksOutRoutes } from "../routes/webhooks-out";
import { sanitizeLogPayload } from "../security";
import { AppError, ERROR_CODES, RateLimitedError } from "../shared/errors";

export type { AppEnv, AppVariables, RequestWaitUntil, SessionRecord };

export type RouteRegistrar = (app: Hono<AppEnv>) => void;

export interface CreateAppOptions {
  readonly registrars?: readonly RouteRegistrar[];
  readonly includeGlobalRegistrars?: boolean;
  readonly includeDefaultRoutes?: boolean;
  readonly sendSystemMail?: SystemMailSender;
}

const registeredRoutes: RouteRegistrar[] = [];
const namedRouteRegistrars = new Map<string, RouteRegistrar>();

/**
 * Default bridge connecting Auth & Organization routes to `src/mail/system-mail.ts`.
 */
export const defaultSystemMailSender: SystemMailSender = (env, d1, message) =>
  dispatchSystemMail(env, d1, message);

/**
 * Registers a route module to be mounted onto the canonical Worker Hono app.
 * Phase 4 route modules call this or `registerNamedRoutes` (or pass registrars into `createApp`).
 */
export function registerRoutes(registrar: RouteRegistrar): void {
  registeredRoutes.push(registrar);
}

/**
 * Registers a named route group idempotently so repeated module evaluation never mounts duplicates.
 */
export function registerNamedRoutes(name: string, registrar: RouteRegistrar): void {
  namedRouteRegistrars.set(name, registrar);
}

/**
 * Clears globally registered route modules (for isolated tests).
 */
export function clearRegisteredRoutes(): void {
  registeredRoutes.length = 0;
  namedRouteRegistrars.clear();
}

function mountDefaultRoutes(app: Hono<AppEnv>, systemMailSender: SystemMailSender): void {
  // Public readiness, Help Center & CSAT surfaces
  app.route("/api/ready", createReadyRoutes());
  app.route("/api/help-center", createHelpCenterRoutes());
  app.route("/api/csat", createCsatRoutes());

  // Browser SPA session-only surface `/api/*`
  app.route("/api/auth", createAuthRoutes({ sendSystemMail: systemMailSender }));

  // Mount `/api/organization/webhooks` & `/api/organization/backups` AHEAD of `/api/organization`
  // so Hono routes all three surfaces cleanly with zero middleware/route shadowing.
  app.route("/api/organization/webhooks", createWebhooksOutRoutes());
  app.route("/api/organization/backups", createBackupsRoutes());
  app.route("/api/organization", createOrganizationRoutes({ sendSystemMail: systemMailSender }));

  app.route("/api/tickets", createTicketsRoutes(requireSessionAuth));
  app.route("/api/customers", createCustomersRoutes(requireSessionAuth));

  // Mount readiness & dev-mail routes BEFORE operations wildcard middleware so every
  // `/api/operations/*` endpoint executes `requireSessionAuth` once with zero shadowing.
  app.route("/api/operations", createReadinessAndDevMailRoutes());
  app.route("/api/operations", createOperationsRoutes());

  app.route("/api/tags", createTagsRoutes(requireSessionAuth));
  app.route("/api/saved-replies", createSavedRepliesRoutes(requireSessionAuth));
  app.route("/api/search", createSearchRoutes(requireSessionAuth));
  app.route("/api/sla", createSlaRoutes());
  app.route("/api/satisfaction", createSatisfactionRoutes());
  app.route("/api/automations", createAutomationsRoutes());
  app.route("/api/knowledge-base", createKnowledgeBaseRoutes(requireSessionAuth));
  app.route("/api/privacy", createPrivacyRoutes());
  app.route("/api/reports", createReportsRoutes(requireSessionAuth));
  app.route("/api/assistant", createAssistantRoutes());

  // M8: Attachments are strictly session-only — NEVER mounted on `/api/v1/*`.
  app.route("/api/attachments", createAttachmentsRoutes());

  app.route("/api/mail-recovery", createMailRecoveryRoutes());
  app.route("/api/webhooks", createInboundWebhooksRoutes());

  // Read-only MCP JSON-RPC 2.0 surface (Bearer API key with `mcp:read` only)
  app.route("/api/mcp", createMcpRoutes());

  // Dual-auth programmatic surface `/api/v1/*` (Bearer API key XOR browser session)
  app.route("/api/v1/tickets", createTicketsRoutes(requireDualAuth));
  app.route("/api/v1/customers", createCustomersRoutes(requireDualAuth));
  app.route("/api/v1/tags", createTagsRoutes(requireDualAuth));
  app.route("/api/v1/saved-replies", createSavedRepliesRoutes(requireDualAuth));
  app.route("/api/v1/search", createSearchRoutes(requireDualAuth));
  app.route("/api/v1/sla", createSlaRoutes(requireDualAuth));
  app.route("/api/v1/satisfaction", createSatisfactionRoutes(requireDualAuth));
  app.route("/api/v1/knowledge-base", createKnowledgeBaseRoutes(requireDualAuth));
  app.route("/api/v1/reports", createReportsRoutes(requireDualAuth));
}

export function createApp(
  registrarsOrOptions: readonly RouteRegistrar[] | CreateAppOptions = [],
): Hono<AppEnv> {
  const options: CreateAppOptions = Array.isArray(registrarsOrOptions)
    ? { registrars: registrarsOrOptions, includeGlobalRegistrars: true }
    : (registrarsOrOptions as CreateAppOptions);

  const includeGlobal = options.includeGlobalRegistrars !== false;
  const includeDefaultRoutes = options.includeDefaultRoutes ?? includeGlobal;
  const extraRegistrars = options.registrars ?? [];
  const systemMailSender = options.sendSystemMail ?? defaultSystemMailSender;

  const app = new Hono<AppEnv>();

  // 1. Outermost: Request ID assignment + post-next() mutable security header / Cache-Control wrapper.
  app.use("*", securityHeadersMiddleware);

  // 2. Fail-closed master secret validation, HKDF keyring initialization, selfHosts & waitUntil capture.
  app.use("*", secretsMiddleware);

  app.onError((err, c) => {
    const requestId = c.get("requestId") ?? crypto.randomUUID();

    if (err instanceof AppError) {
      const headers: Record<string, string> = {};
      if (err instanceof RateLimitedError && typeof err.retryAfterSeconds === "number") {
        headers["Retry-After"] = String(Math.max(1, Math.ceil(err.retryAfterSeconds)));
      }
      return c.json(err.toEnvelope(requestId), err.status as ContentfulStatusCode, headers);
    }

    if (err instanceof ZodError) {
      return c.json(
        {
          error: {
            code: ERROR_CODES.VALIDATION_ERROR,
            message: "Request validation failed.",
            details: {
              issues: err.issues.map((issue) => ({
                path: issue.path.join("."),
                message: issue.message,
              })),
            },
            requestId,
          },
        },
        400,
      );
    }

    console.error(
      sanitizeLogPayload({
        event: "unhandled_worker_error",
        requestId,
        error: err,
      }),
    );

    return c.json(
      {
        error: {
          code: ERROR_CODES.INTERNAL_ERROR,
          message: "An unexpected internal error occurred.",
          requestId,
        },
      },
      500,
    );
  });

  app.get("/api/health", (c) => {
    return c.json({ ok: true, service: "rezolv" }, 200);
  });

  // Mount caller-supplied registrars first so test overrides take precedence cleanly.
  for (const registrar of extraRegistrars) {
    registrar(app);
  }
  if (includeGlobal) {
    for (const registrar of namedRouteRegistrars.values()) {
      registrar(app);
    }
    for (const registrar of registeredRoutes) {
      registrar(app);
    }
  }
  if (includeDefaultRoutes) {
    mountDefaultRoutes(app, systemMailSender);
  }

  app.notFound((c) => {
    const requestId = c.get("requestId") ?? crypto.randomUUID();
    return c.json(
      {
        error: {
          code: ERROR_CODES.NOT_FOUND,
          message: "Endpoint not found.",
          requestId,
        },
      },
      404,
    );
  });

  return app;
}

export const app = createApp();
