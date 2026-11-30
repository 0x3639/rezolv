// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { runScheduledMaintenance } from "../cron";
import { assertMasterSecrets } from "../crypto";
import type { Env } from "../env";
import { handleInboundEmail } from "../mail";
import { routeQueueBatch } from "../queues/router";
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

  async email(message: ForwardableEmailMessage, env: Env, ctx: ExecutionContext): Promise<void> {
    try {
      assertMasterSecrets(env);
    } catch (err: unknown) {
      message.setReject("Service is temporarily misconfigured.");
      throw err;
    }
    await handleInboundEmail(message, env, ctx);
  },

  async queue(batch: MessageBatch<unknown>, env: Env, ctx: ExecutionContext): Promise<void> {
    assertMasterSecrets(env);
    await routeQueueBatch(batch, env, ctx);
  },

  async scheduled(
    _controller: ScheduledController,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<void> {
    assertMasterSecrets(env);
    await runScheduledMaintenance(env, ctx);
  },
};

export default worker;
export { app };
