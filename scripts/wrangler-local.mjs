// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";

export const ROOT_DIR = path.resolve(import.meta.dirname, "..");

const LINUX_CA_PATHS = [
  "/etc/ssl/certs/ca-certificates.crt",
  "/etc/pki/tls/certs/ca-bundle.crt",
  "/etc/ssl/ca-bundle.pem",
  "/etc/ssl/cert.pem",
];

/** Returns a unique path in the OS temp directory. */
export function tempFilePath(prefix, extension) {
  const suffix = Math.random().toString(36).slice(2, 8);
  return path.join(os.tmpdir(), `${prefix}-${process.pid}-${Date.now()}-${suffix}.${extension}`);
}

/**
 * workerd needs a CA bundle on disk, which minimal Linux images do not have. Writes Node's own
 * root certificates to a temp file in that case; call `cleanup` when done.
 */
export function withFallbackCaEnv(baseEnv) {
  if (
    process.platform !== "linux" ||
    baseEnv.SSL_CERT_FILE ||
    LINUX_CA_PATHS.some((caPath) => fs.existsSync(caPath))
  ) {
    return { env: baseEnv, cleanup: () => {} };
  }
  const caPath = tempFilePath("rezolv-ca", "pem");
  fs.writeFileSync(caPath, `${tls.rootCertificates.join("\n")}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });
  return {
    env: { ...baseEnv, SSL_CERT_FILE: caPath },
    cleanup: () => fs.rmSync(caPath, { force: true }),
  };
}

/** Runs the project's own wrangler (or `npx wrangler` when it is not installed). */
export function runWrangler(args, { env = process.env, stdio = "pipe" } = {}) {
  const localBin = path.join(ROOT_DIR, "node_modules", "wrangler", "bin", "wrangler.js");
  const npx = process.platform === "win32" ? "npx.cmd" : "npx";
  const [command, ...prefix] = fs.existsSync(localBin)
    ? [process.execPath, localBin]
    : [npx, "wrangler"];
  return spawnSync(command, [...prefix, ...args], {
    cwd: ROOT_DIR,
    encoding: "utf8",
    stdio,
    env: { ...env, CI: "true" },
  });
}
