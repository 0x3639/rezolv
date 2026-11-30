// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { Env } from "../env";
import { app } from "./app";

const worker: ExportedHandler<Env> = {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/") || url.pathname === "/api") {
      return app.fetch(request, env, ctx);
    }
    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return app.fetch(request, env, ctx);
  },

  async email(message: ForwardableEmailMessage, _env: Env, _ctx: ExecutionContext): Promise<void> {
    // Fail closed until Phase 3b (`backend-mail`) wires inbound email staging & RFC 3834 loop suppression.
    message.setReject("Inbound mail ingestion not yet implemented");
  },

  async queue(batch: MessageBatch<unknown>, _env: Env, _ctx: ExecutionContext): Promise<void> {
    // Fail closed (never silently acknowledge/drop queued work) until Phase 3b/4b wires consumers.
    batch.retryAll();
  },

  async scheduled(
    _controller: ScheduledController,
    _env: Env,
    _ctx: ExecutionContext,
  ): Promise<void> {
    // Phase 4b (`backend-cron-entry`) wires the fault-isolated <=35-query maintenance runner.
  },
};

export default worker;
export { app };
