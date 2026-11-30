// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: ["tests/formal-differential/**/*.test.ts"],
    globals: false,
    testTimeout: 60_000,
  },
});
