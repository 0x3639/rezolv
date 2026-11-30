// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";

const ROOT_DIR = path.resolve(import.meta.dirname, "..");
const LINUX_CA_PATHS = [
  "/etc/ssl/certs/ca-certificates.crt",
  "/etc/pki/tls/certs/ca-bundle.crt",
  "/etc/ssl/ca-bundle.pem",
  "/etc/ssl/cert.pem",
];

function withFallbackCaEnv(baseEnv) {
  if (
    process.platform !== "linux" ||
    baseEnv.SSL_CERT_FILE ||
    LINUX_CA_PATHS.some((caPath) => fs.existsSync(caPath))
  ) {
    return { env: baseEnv, cleanup: () => {} };
  }
  const caPath = path.join(
    os.tmpdir(),
    `rezolv-ca-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}.pem`,
  );
  fs.writeFileSync(caPath, `${tls.rootCertificates.join("\n")}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });
  return {
    env: { ...baseEnv, SSL_CERT_FILE: caPath },
    cleanup: () => fs.rmSync(caPath, { force: true }),
  };
}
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
    let settled = false;

    const done = (listening) => {
      if (settled) {
        return;
      }
      settled = true;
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
  const [ipv4, ipv6] = await Promise.all([
    probePortOnHost("127.0.0.1", port),
    probePortOnHost("::1", port),
  ]);
  return ipv4 || ipv6;
}

function runCommand(cmd, args, label, extraEnv = process.env) {
  const res = spawnSync(cmd, args, {
    cwd: ROOT_DIR,
    stdio: "inherit",
    env: { ...extraEnv, CI: "true" },
  });
  if (res.error) {
    console.error(`[db:reset:local] FAIL: Could not start ${label}: ${res.error.message}`);
    process.exit(1);
  }
  if (res.status !== 0) {
    console.error(`[db:reset:local] FAIL: ${label} exited with status ${res.status}.`);
    process.exit(res.status ?? 1);
  }
}

async function main() {
  const { force } = parseArgs(process.argv.slice(2));

  const activePorts = [];
  for (const port of DEV_PORTS) {
    if (await isPortListening(port)) {
      activePorts.push(port);
    }
  }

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
    const rel = path.relative(ROOT_DIR, target);
    fs.rmSync(target, { recursive: true, force: true });
    console.log(`[db:reset:local] Cleared ${rel}`);
  }

  const ca = withFallbackCaEnv(process.env);
  try {
    const localWranglerBin = path.join(ROOT_DIR, "node_modules", "wrangler", "bin", "wrangler.js");
    if (fs.existsSync(localWranglerBin)) {
      runCommand(
        process.execPath,
        [localWranglerBin, "d1", "migrations", "apply", "DB", "--local"],
        "wrangler d1 migrations apply DB --local",
        ca.env,
      );
    } else {
      const npxCmd = process.platform === "win32" ? "npx.cmd" : "npx";
      runCommand(
        npxCmd,
        ["wrangler", "d1", "migrations", "apply", "DB", "--local"],
        "npx wrangler d1 migrations apply DB --local",
        ca.env,
      );
    }

    const seedScriptPath = path.join(import.meta.dirname, "db-seed-local.mjs");
    runCommand(process.execPath, [seedScriptPath], "node scripts/db-seed-local.mjs", ca.env);
  } finally {
    ca.cleanup();
  }

  console.log(
    "[db:reset:local] OK: Local D1/R2 state reset, migrations applied, and seed complete.",
  );
}

main().catch((err) => {
  console.error(`[db:reset:local] FAIL: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
