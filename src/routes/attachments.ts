// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context } from "hono";
import * as z from "zod";
import {
  checkNativeRateLimit,
  requirePrincipal,
  requireSessionAuth,
  type AppEnv,
} from "../middleware";
import {
  completeUploadIntent,
  createUploadIntent,
  getAttachmentForDownload,
  MAX_ATTACHMENT_BYTES,
  MIN_ATTACHMENT_BYTES,
  readBodyWithByteLimit,
} from "../repos";
import { PayloadTooLargeError, ValidationError } from "../shared/errors";

const createUploadIntentSchema = z
  .object({
    ticketId: z.string().trim().min(1).max(128),
    filename: z.string().trim().min(1).max(255),
    contentType: z.string().trim().min(1).max(200),
    size: z.number().int().min(MIN_ATTACHMENT_BYTES),
  })
  .strict();

async function parseJson<T>(c: Context<AppEnv>, schema: z.ZodType<T>): Promise<T> {
  let raw: unknown;
  try {
    raw = await c.req.json();
  } catch {
    throw new ValidationError("Request body must be valid JSON.");
  }
  return schema.parse(raw);
}

/**
 * Strictly session-only attachments sub-app (per Build Plan M8 & Spec 01 §4.2):
 * NEVER mounted on `/api/v1/*`, rejects `Authorization: Bearer` with `401 unauthenticated`,
 * and enforces BOTH `organization_id` AND `InboxLattice` (`tickets.inbox_id` join -> `404` out-of-scope)
 * on upload-intent, upload completion, and download!
 */
export function createAttachmentsRoutes(): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  // M8 Lock: strictly browser session auth only (never accepts Bearer API keys!)
  routes.use("*", requireSessionAuth);

  routes.post("/upload-intent", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `attach-intent:${principal.organizationId}:${principal.userId}`,
    );

    const body = await parseJson(c, createUploadIntentSchema);
    const result = await createUploadIntent(c.env.DB, c.get("keyring"), principal, body);
    return c.json(result, 201);
  });

  routes.put("/upload/:token", async (c) => {
    const principal = requirePrincipal(c);
    await checkNativeRateLimit(
      c.env,
      "WRITE_RATE_LIMIT",
      `attach-upload:${principal.organizationId}:${principal.userId}`,
    );

    const rawContentLength = c.req.header("content-length");
    if (rawContentLength !== undefined) {
      const parsedLength = Number(rawContentLength);
      if (Number.isFinite(parsedLength) && parsedLength > MAX_ATTACHMENT_BYTES) {
        throw new PayloadTooLargeError(
          `Attachment exceeds the maximum limit of ${MAX_ATTACHMENT_BYTES} bytes (15 MiB).`,
        );
      }
    }

    const token = c.req.param("token");
    const filename =
      c.req.header("x-attachment-filename") ?? c.req.query("filename") ?? "attachment.bin";
    const contentType = c.req.header("content-type") ?? "application/octet-stream";

    const bytes = await readBodyWithByteLimit(c.req.raw.body, MAX_ATTACHMENT_BYTES);
    const attachment = await completeUploadIntent(
      c.env.DB,
      c.env.ATTACHMENTS,
      c.get("keyring"),
      c.env,
      principal,
      {
        token,
        body: bytes,
        filename,
        contentType,
      },
    );

    return c.json({ attachment }, 201);
  });

  routes.get("/:id", async (c) => {
    const principal = requirePrincipal(c);
    const { attachment, object, contentDisposition } = await getAttachmentForDownload(
      c.env.DB,
      c.env.ATTACHMENTS,
      c.get("keyring"),
      c.env,
      principal,
      c.req.param("id"),
    );

    return new Response(object.body, {
      status: 200,
      headers: {
        "Content-Type": attachment.contentType,
        "Content-Disposition": contentDisposition,
        "X-Content-Type-Options": "nosniff",
        "Content-Length": String(attachment.size),
      },
    });
  });

  return routes;
}
