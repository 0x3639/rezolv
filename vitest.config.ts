// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import path from "node:path";
import { cloudflareTest } from "@cloudflare/vitest-pool-workers";
import { defineConfig } from "vitest/config";

const rootDir = import.meta.dirname;

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: path.resolve(rootDir, "wrangler.jsonc") },
      miniflare: {
        bindings: {
          APP_URL: "https://rezolv.help",
          APP_ENV: "test",
          DEPLOYMENT_MODE: "single_tenant",
          ALLOWED_INBOX_DOMAINS: "rezolv.help",
          SEARCH_ENCRYPTION_MODE: "blind_tokens",
          R2_SSEC_ENABLED: "true",
          DEV_MAIL_MODE: "disabled",
          EMAIL_EVENTS_QUEUE_NAME: "rezolv-email-events",
          SYSTEM_MAIL_FROM: "no-reply@rezolv.help",
          AUTH_SECRET: "cmV6b2x2LXRlc3QtYXV0aC1zZWNyZXQtMzJieXRlczE",
          ENCRYPTION_KEYS: JSON.stringify({
            active: "k1",
            keys: { k1: "cmV6b2x2LXRlc3QtZmxlLWtleS12MS0zMmJ5dGVzMDA" },
          }),
        },
      },
    }),
  ],
  test: {
    include: ["tests/worker/**/*.test.ts"],
  },
});
