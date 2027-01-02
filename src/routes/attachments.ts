// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono } from "hono";
import * as z from "zod";
import { requirePrincipal, requireSessionAuth, type AppEnv } from "../middleware";
import {
  completeUploadIntent,
  createUploadIntent,
  getAttachmentForDownload,
  MAX_ATTACHMENT_BYTES,
  MIN_ATTACHMENT_BYTES,
  readBodyWithByteLimit,
} from "../repos";
import { PayloadTooLargeError } from "../shared/errors";
import { parseJson, writeLimit } from "./helpers";

const createUploadIntentSchema = z
  .object({
    ticketId: z.string().trim().min(1).max(128),
    filename: z.string().trim().min(1).max(255),
    contentType: z.string().trim().min(1).max(200),
    size: z.number().int().min(MIN_ATTACHMENT_BYTES),
  })
  .strict();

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

  routes.post("/upload-intent", writeLimit("attach-intent"), async (c) => {
    const principal = requirePrincipal(c);
    const body = await parseJson(c, createUploadIntentSchema);
    const result = await createUploadIntent(c.env.DB, c.get("keyring"), principal, body);
    return c.json(result, 201);
  });

  routes.put("/upload/:token", writeLimit("attach-upload"), async (c) => {
    // Refuse a declared oversize before reading; the byte limit below covers a missing or false one.
    if (Number(c.req.header("content-length")) > MAX_ATTACHMENT_BYTES) {
      throw new PayloadTooLargeError(
        `Attachment exceeds the maximum limit of ${MAX_ATTACHMENT_BYTES} bytes (15 MiB).`,
      );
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
      requirePrincipal(c),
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
    const { attachment, object, contentDisposition } = await getAttachmentForDownload(
      c.env.DB,
      c.env.ATTACHMENTS,
      c.get("keyring"),
      requirePrincipal(c),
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
