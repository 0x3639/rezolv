// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { parseArgs } from "node:util";

const DEFAULT_TIMEOUT_MS = 15_000;
const VALID_DEPLOYMENT_MODES = ["single_tenant", "invite_only", "multi_tenant"];
const VALID_SEARCH_MODES = ["blind_tokens", "metadata_only", "plaintext_fts"];
const REQUIRED_CSP_DIRECTIVES = [
  "script-src 'self'",
  "frame-ancestors 'none'",
  "object-src 'none'",
];

function fail(message) {
  console.error(`[smoke] FAIL: ${message}`);
  process.exit(1);
}

function readOptions() {
  let parsedArgs;
  try {
    parsedArgs = parseArgs({
      allowPositionals: true,
      options: {
        url: { type: "string" },
        "ready-token": { type: "string" },
        "timeout-ms": { type: "string" },
        help: { type: "boolean", short: "h" },
      },
    });
  } catch (err) {
    fail(err.message);
  }
  const { values, positionals } = parsedArgs;
  if (values.help) {
    console.log(
      "Usage: node scripts/smoke.mjs --url <baseUrl> [--ready-token <token>] [--timeout-ms <ms>]",
    );
    process.exit(0);
  }

  const baseUrl = values.url || process.env.SMOKE_BASE_URL || positionals.shift();
  if (positionals.length > 0) {
    fail(`Unknown argument: ${positionals[0]}`);
  }
  if (!baseUrl) {
    fail("Target base URL is required. Pass --url <baseUrl> or set SMOKE_BASE_URL.");
  }
  if (!URL.canParse(baseUrl)) {
    fail(`Invalid base URL "${baseUrl}".`);
  }
  const url = new URL(baseUrl);
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    fail(`Unsupported URL protocol "${url.protocol}".`);
  }

  const timeoutMs = Number.parseInt(values["timeout-ms"] ?? String(DEFAULT_TIMEOUT_MS), 10);
  if (!Number.isFinite(timeoutMs) || timeoutMs < 1000) {
    fail(`Invalid --timeout-ms value (${timeoutMs}).`);
  }

  return {
    baseUrl: url.origin + url.pathname.replace(/\/+$/, ""),
    readyToken: (values["ready-token"] ?? process.env.READY_PROBE_TOKEN ?? "").trim(),
    timeoutMs,
  };
}

function checkSecurityHeaders(headers, error) {
  const csp = headers.get("content-security-policy");
  if (!csp) {
    error("missing Content-Security-Policy header");
  } else {
    for (const directive of REQUIRED_CSP_DIRECTIVES) {
      if (!csp.includes(directive)) {
        error(`Content-Security-Policy missing "${directive}"`);
      }
    }
  }
  for (const [name, expected] of [
    ["X-Content-Type-Options", "nosniff"],
    ["X-Frame-Options", "DENY"],
  ]) {
    const actual = headers.get(name);
    if (actual !== expected) {
      error(`expected ${name}="${expected}", got ${JSON.stringify(actual)}`);
    }
  }
}

function checkApiHeaders(headers, error) {
  if (!headers.get("x-request-id")?.trim()) {
    error("missing X-Request-Id header");
  }
  const cacheControl = headers.get("cache-control") ?? "";
  if (!cacheControl.toLowerCase().includes("no-store")) {
    error(`expected Cache-Control to include "no-store", got ${JSON.stringify(cacheControl)}`);
  }
}

/** Adds the header and JSON checks that every API endpoint needs to a check of its body. */
function apiCheck(checkBody) {
  return ({ headers, text, error }) => {
    checkApiHeaders(headers, error);
    let body;
    try {
      body = JSON.parse(text);
    } catch (err) {
      error(`response body is not valid JSON (${err.message})`);
      return "invalid JSON";
    }
    return checkBody(body, error, text.slice(0, 200));
  };
}

function checkHealth(body, error, excerpt) {
  if (body?.ok !== true) {
    error(`expected JSON { ok: true }, got ${excerpt}`);
  }
  return `ok=${body?.ok} service=${body?.service ?? "n/a"}`;
}

function checkReady(body, error, excerpt) {
  if (body?.ready !== true) {
    error(`expected JSON { ready: true }, got ${excerpt}`);
  }
  if (!Array.isArray(body?.missingMigrations)) {
    return `ready=${body?.ready}`;
  }
  if (body.missingMigrations.length > 0) {
    error(`missing migrations reported: ${body.missingMigrations.join(", ")}`);
  }
  return `ready=${body.ready} migrations=${body.migrationsApplied}/${body.migrationsExpected}`;
}

function checkAuthConfig(body, error) {
  if (!VALID_DEPLOYMENT_MODES.includes(body?.deploymentMode)) {
    error(`unexpected deploymentMode=${JSON.stringify(body?.deploymentMode)}`);
  }
  for (const flag of ["bootstrapped", "allowSignups"]) {
    if (typeof body?.[flag] !== "boolean") {
      error(`expected boolean ${flag}`);
    }
  }
  if (!VALID_SEARCH_MODES.includes(body?.searchEncryptionMode)) {
    error(`unexpected searchEncryptionMode=${JSON.stringify(body?.searchEncryptionMode)}`);
  }
  return `mode=${body?.deploymentMode} bootstrapped=${body?.bootstrapped} search=${body?.searchEncryptionMode}`;
}

function checkSpaShell({ headers, text, error }) {
  const contentType = headers.get("content-type") ?? "";
  if (!contentType.toLowerCase().includes("text/html")) {
    error(`expected Content-Type text/html, got ${JSON.stringify(contentType)}`);
  }
  const scripts = [...text.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  const inline = scripts.filter(
    ([, attrs, body]) => !/\bsrc\s*=/.test(attrs) || body.trim().length > 0,
  );
  if (inline.length > 0) {
    error("SPA HTML contains an inline <script> tag, violating strict CSP.");
  }
  if (!text.includes('<script src="/theme-init.js"></script>')) {
    error('SPA HTML is missing external <script src="/theme-init.js"></script>.');
  }
  return `html=${text.length}B inlineScripts=${inline.length}`;
}

async function main() {
  const { baseUrl, readyToken, timeoutMs } = readOptions();
  const json = { Accept: "application/json" };
  const probes = [
    { path: "/api/health", headers: json, check: apiCheck(checkHealth) },
    {
      path: "/api/ready",
      headers: readyToken ? { ...json, Authorization: `Bearer ${readyToken}` } : json,
      check: apiCheck(checkReady),
    },
    { path: "/api/auth/config", headers: json, check: apiCheck(checkAuthConfig) },
    { path: "/", headers: { Accept: "text/html" }, check: checkSpaShell },
  ];

  console.log(`\n[smoke] Target: ${baseUrl}`);
  const failures = [];
  for (const { path, headers, check } of probes) {
    const endpoint = `GET ${path}`;
    const errors = [];
    const error = (message) => errors.push(`${endpoint}: ${message}`);

    const startedAt = Date.now();
    const response = await fetch(`${baseUrl}${path}`, {
      headers,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await response.text();
    const latencyMs = Date.now() - startedAt;

    if (response.status !== 200) {
      error(`expected HTTP 200, got ${response.status}`);
    }
    checkSecurityHeaders(response.headers, error);
    const detail = check({ headers: response.headers, text, error });

    failures.push(...errors);
    const tag = errors.length === 0 ? "PASS" : "FAIL";
    console.log(
      `  [${tag}] ${endpoint.padEnd(22)} HTTP ${String(response.status).padEnd(4)} ${String(latencyMs).padStart(4)}ms  (${detail})`,
    );
  }
  console.log("");

  if (failures.length > 0) {
    console.error("[smoke] FAIL:");
    for (const failure of failures) {
      console.error(`  - ${failure}`);
    }
    process.exit(1);
  }

  console.log(
    "[smoke] OK: All post-deploy health, readiness, auth config, and SPA security probes passed.",
  );
}

main().catch((err) => fail(err instanceof Error ? err.message : String(err)));
