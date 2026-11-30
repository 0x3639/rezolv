// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { defineConfig, devices } from "@playwright/test";

const E2E_PORT = 8787;
const E2E_BASE_URL = process.env.E2E_BASE_URL ?? `http://127.0.0.1:${E2E_PORT}`;
const E2E_PERSIST_DIR = ".wrangler/e2e-state";

const wranglerWebServerCommand = [
  "(test -f dist/client/index.html || npm run build)",
  `rm -rf ${E2E_PERSIST_DIR}`,
  `CI=1 npx wrangler d1 migrations apply DB --local --persist-to ${E2E_PERSIST_DIR} < /dev/null`,
  [
    "npx wrangler dev",
    "--ip 0.0.0.0",
    `--port ${E2E_PORT}`,
    `--persist-to ${E2E_PERSIST_DIR}`,
    "--env-file .dev.vars.local.example",
    `--var APP_URL:http://127.0.0.1:${E2E_PORT}`,
    "--var APP_ENV:development",
    "--var DEV_MAIL_MODE:capture",
    "--show-interactive-dev-session=false",
  ].join(" "),
].join(" && ");

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  timeout: 60_000,
  expect: {
    timeout: 15_000,
  },
  reporter: process.env.CI ? [["html", { open: "never" }], ["list"]] : "list",
  use: {
    baseURL: E2E_BASE_URL,
    trace: "on-first-retry",
    screenshot: "only-on-failure",
  },
  projects: [
    {
      name: "desktop-light",
      use: {
        ...devices["Desktop Chrome"],
        viewport: { width: 1280, height: 800 },
        colorScheme: "light",
      },
    },
    {
      name: "desktop-dark",
      use: {
        ...devices["Desktop Chrome"],
        viewport: { width: 1280, height: 800 },
        colorScheme: "dark",
      },
    },
    {
      name: "mobile-light",
      use: {
        ...devices["Pixel 7"],
        viewport: { width: 390, height: 844 },
        colorScheme: "light",
      },
    },
    {
      name: "mobile-dark",
      use: {
        ...devices["Pixel 7"],
        viewport: { width: 390, height: 844 },
        colorScheme: "dark",
      },
    },
  ],
  webServer: process.env.E2E_BASE_URL
    ? undefined
    : {
        command: wranglerWebServerCommand,
        url: `http://127.0.0.1:${E2E_PORT}/api/health`,
        reuseExistingServer: false,
        timeout: 120_000,
      },
});
