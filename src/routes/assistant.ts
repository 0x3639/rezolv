// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { Hono, type Context } from "hono";
import * as z from "zod";
import { requirePrincipal, requireSessionAuth, type AppEnv } from "../middleware";
import {
  classifyTicket,
  draftTicketReply,
  MAX_TRANSLATE_CHARS,
  summarizeTicket,
  translateTicketContent,
  type AssistantCall,
  type AssistantResult,
  type AssistantRoutesOptions,
} from "../services/assistant";
import { parseJson, writeLimit } from "./helpers";

const ticketSchema = z.object({ ticketId: z.string().trim().min(1).max(128) }).strict();

const draftSchema = ticketSchema.extend({
  instructions: z.string().trim().max(500).optional(),
  tone: z.enum(["professional", "friendly", "concise"]).optional(),
});

const translateSchema = ticketSchema.extend({
  messageId: z.string().trim().min(1).max(128).optional(),
  text: z.string().max(MAX_TRANSLATE_CHARS).optional(),
  targetLanguage: z.string().trim().min(2).max(64),
});

/**
 * Mountable AI Assistant sub-app (`/api/assistant`).
 * Strictly browser-session-authenticated (`requireSessionAuth`), fail-closed on AI FLE egress
 * consent (`organization_settings` `key = 'ai'`), and structurally excludes `internal_note`
 * rows at the SQL query boundary (`AND kind = 'message'`).
 */
export function createAssistantRoutes(options: AssistantRoutesOptions = {}): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();

  const handle =
    <Input>(
      schema: z.ZodType<Input>,
      action: (call: AssistantCall, input: Input) => Promise<AssistantResult<unknown>>,
    ) =>
    async (c: Context<AppEnv>) => {
      const input = await parseJson(c, schema);
      const call = {
        ...options,
        env: c.env,
        keyring: c.get("keyring"),
        principal: requirePrincipal(c),
        selfHosts: c.get("selfHosts"),
        requestId: c.get("requestId"),
      };
      return c.json(await action(call, input), 200);
    };

  routes.use("*", requireSessionAuth, writeLimit("ai"));
  routes.post("/summarize", handle(ticketSchema, summarizeTicket));
  routes.post("/draft", handle(draftSchema, draftTicketReply));
  routes.post("/classify", handle(ticketSchema, classifyTicket));
  routes.post("/translate", handle(translateSchema, translateTicketContent));

  return routes;
}
