// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { ROOT_DIR, runWrangler, withFallbackCaEnv } from "./wrangler-local.mjs";

const DEV_PORTS = [5173, 8787];
const PATHS_TO_CLEAR = [
  path.join(ROOT_DIR, ".wrangler", "state", "v3", "d1"),
  path.join(ROOT_DIR, ".wrangler", "state", "v3", "r2"),
  path.join(ROOT_DIR, "e2e", ".auth"),
];

function parseArgs(argv) {
  let force = false;
  for (const arg of argv) {
    if (arg === "--force" || arg === "-f") {
      force = true;
    } else if (arg === "--help" || arg === "-h") {
      console.log("Usage: node scripts/db-reset-local.mjs [--force]");
      process.exit(0);
    } else {
      console.error(`[db:reset:local] Unknown argument: ${arg}`);
      process.exit(1);
    }
  }
  return { force };
}

function probePortOnHost(host, port, timeoutMs = 250) {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    const done = (listening) => {
      socket.destroy();
      resolve(listening);
    };
    socket.setTimeout(timeoutMs);
    socket.once("connect", () => done(true));
    socket.once("timeout", () => done(false));
    socket.once("error", () => done(false));
  });
}

async function isPortListening(port) {
  const probes = await Promise.all(["127.0.0.1", "::1"].map((host) => probePortOnHost(host, port)));
  return probes.includes(true);
}

function assertSucceeded(res, label) {
  if (res.error) {
    console.error(`[db:reset:local] FAIL: Could not start ${label}: ${res.error.message}`);
  } else if (res.status !== 0) {
    console.error(`[db:reset:local] FAIL: ${label} exited with status ${res.status}.`);
  } else {
    return;
  }
  process.exit(res.status || 1);
}

async function main() {
  const { force } = parseArgs(process.argv.slice(2));

  const listening = await Promise.all(DEV_PORTS.map(isPortListening));
  const activePorts = DEV_PORTS.filter((_, i) => listening[i]);
  if (activePorts.length > 0) {
    const portList = activePorts.join(", ");
    if (!force) {
      console.error(
        `[db:reset:local] Refusing to reset local D1/R2 while dev server port(s) ${portList} are listening.`,
      );
      console.error(
        "  Stop running Vite/Wrangler dev servers first, or re-run with --force to override.",
      );
      process.exit(1);
    }
    console.warn(
      `[db:reset:local] WARNING: Active dev server detected on port(s) ${portList}; continuing because --force was provided.`,
    );
  }

  for (const target of PATHS_TO_CLEAR) {
    fs.rmSync(target, { recursive: true, force: true });
    console.log(`[db:reset:local] Cleared ${path.relative(ROOT_DIR, target)}`);
  }

  const ca = withFallbackCaEnv(process.env);
  // `process.exit` in `assertSucceeded` skips `finally` blocks, so clean up on exit instead.
  process.once("exit", ca.cleanup);

  assertSucceeded(
    runWrangler(["d1", "migrations", "apply", "DB", "--local"], {
      env: ca.env,
      stdio: "inherit",
    }),
    "wrangler d1 migrations apply DB --local",
  );
  assertSucceeded(
    spawnSync(process.execPath, [path.join(import.meta.dirname, "db-seed-local.mjs")], {
      cwd: ROOT_DIR,
      stdio: "inherit",
      env: { ...ca.env, CI: "true" },
    }),
    "node scripts/db-seed-local.mjs",
  );

  console.log(
    "[db:reset:local] OK: Local D1/R2 state reset, migrations applied, and seed complete.",
  );
}

main().catch((err) => {
  console.error(`[db:reset:local] FAIL: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
