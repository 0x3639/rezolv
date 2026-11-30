// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

const DEFAULT_TIMEOUT_MS = 15_000;
const VALID_DEPLOYMENT_MODES = new Set(["single_tenant", "invite_only", "multi_tenant"]);
const VALID_SEARCH_MODES = new Set(["blind_tokens", "metadata_only", "plaintext_fts"]);

function parseArgs(argv) {
  let baseUrl = process.env.SMOKE_BASE_URL || "";
  let readyToken = process.env.READY_PROBE_TOKEN || "";
  let timeoutMs = DEFAULT_TIMEOUT_MS;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--url" && argv[i + 1]) {
      baseUrl = argv[++i];
    } else if (arg.startsWith("--url=")) {
      baseUrl = arg.slice("--url=".length);
    } else if (arg === "--ready-token" && argv[i + 1]) {
      readyToken = argv[++i];
    } else if (arg.startsWith("--ready-token=")) {
      readyToken = arg.slice("--ready-token=".length);
    } else if (arg === "--timeout-ms" && argv[i + 1]) {
      timeoutMs = Number.parseInt(argv[++i], 10);
    } else if (arg.startsWith("--timeout-ms=")) {
      timeoutMs = Number.parseInt(arg.slice("--timeout-ms=".length), 10);
    } else if (arg === "--help" || arg === "-h") {
      console.log(
        "Usage: node scripts/smoke.mjs --url <baseUrl> [--ready-token <token>] [--timeout-ms <ms>]",
      );
      process.exit(0);
    } else if (!arg.startsWith("-") && !baseUrl) {
      baseUrl = arg;
    } else {
      console.error(`[smoke] Unknown argument: ${arg}`);
      process.exit(1);
    }
  }

  if (!baseUrl) {
    console.error(
      "[smoke] FAIL: Target base URL is required. Pass --url <baseUrl> or set SMOKE_BASE_URL.",
    );
    process.exit(1);
  }

  let parsed;
  try {
    parsed = new URL(baseUrl);
  } catch {
    console.error(`[smoke] FAIL: Invalid base URL "${baseUrl}".`);
    process.exit(1);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    console.error(`[smoke] FAIL: Unsupported URL protocol "${parsed.protocol}".`);
    process.exit(1);
  }

  if (!Number.isFinite(timeoutMs) || timeoutMs < 1000) {
    console.error(`[smoke] FAIL: Invalid --timeout-ms value (${timeoutMs}).`);
    process.exit(1);
  }

  return {
    baseUrl: parsed.origin + parsed.pathname.replace(/\/+$/, ""),
    readyToken: readyToken.trim(),
    timeoutMs,
  };
}

function assertSecurityHeaders(endpoint, headers, { requireRequestId, requireNoStore }) {
  const errors = [];

  const csp = headers.get("content-security-policy") ?? "";
  if (!csp) {
    errors.push(`${endpoint}: missing Content-Security-Policy header`);
  } else {
    if (!csp.includes("script-src 'self'")) {
      errors.push(`${endpoint}: Content-Security-Policy missing "script-src 'self'"`);
    }
    if (!csp.includes("frame-ancestors 'none'")) {
      errors.push(`${endpoint}: Content-Security-Policy missing "frame-ancestors 'none'"`);
    }
    if (!csp.includes("object-src 'none'")) {
      errors.push(`${endpoint}: Content-Security-Policy missing "object-src 'none'"`);
    }
  }

  const xcto = headers.get("x-content-type-options");
  if (xcto !== "nosniff") {
    errors.push(
      `${endpoint}: expected X-Content-Type-Options="nosniff", got ${JSON.stringify(xcto)}`,
    );
  }

  const xfo = headers.get("x-frame-options");
  if (xfo !== "DENY") {
    errors.push(`${endpoint}: expected X-Frame-Options="DENY", got ${JSON.stringify(xfo)}`);
  }

  if (requireRequestId) {
    const requestId = headers.get("x-request-id");
    if (!requestId || requestId.trim().length === 0) {
      errors.push(`${endpoint}: missing X-Request-Id header`);
    }
  }

  if (requireNoStore) {
    const cacheControl = headers.get("cache-control") ?? "";
    if (!cacheControl.toLowerCase().includes("no-store")) {
      errors.push(
        `${endpoint}: expected Cache-Control to include "no-store", got ${JSON.stringify(cacheControl)}`,
      );
    }
  }

  return errors;
}

function assertNoInlineScripts(html) {
  const errors = [];
  const scriptMatches = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  for (const [, attrs, body] of scriptMatches) {
    if (!/\bsrc\s*=/.test(attrs) || body.trim().length > 0) {
      errors.push("GET /: SPA HTML contains an inline <script> tag, violating strict CSP.");
      break;
    }
  }
  if (!html.includes('<script src="/theme-init.js"></script>')) {
    errors.push('GET /: SPA HTML is missing external <script src="/theme-init.js"></script>.');
  }
  return errors;
}

async function fetchEndpoint(baseUrl, pathName, options, timeoutMs) {
  const url = `${baseUrl}${pathName}`;
  const startedAt = Date.now();
  const response = await fetch(url, {
    method: "GET",
    redirect: "manual",
    signal: AbortSignal.timeout(timeoutMs),
    ...options,
  });
  const text = await response.text();
  return {
    response,
    text,
    latencyMs: Date.now() - startedAt,
  };
}

function parseJsonSafe(endpoint, text) {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch (err) {
    return {
      ok: false,
      error: `${endpoint}: response body is not valid JSON (${err instanceof Error ? err.message : String(err)})`,
    };
  }
}

async function main() {
  const { baseUrl, readyToken, timeoutMs } = parseArgs(process.argv.slice(2));
  const failures = [];
  const results = [];

  // 1. GET /api/health
  {
    const endpoint = "GET /api/health";
    const { response, text, latencyMs } = await fetchEndpoint(
      baseUrl,
      "/api/health",
      { headers: { Accept: "application/json" } },
      timeoutMs,
    );
    const errs = [];
    if (response.status !== 200) {
      errs.push(`${endpoint}: expected HTTP 200, got ${response.status}`);
    }
    errs.push(
      ...assertSecurityHeaders(endpoint, response.headers, {
        requireRequestId: true,
        requireNoStore: true,
      }),
    );
    const json = parseJsonSafe(endpoint, text);
    if (!json.ok) {
      errs.push(json.error);
    } else if (json.value?.ok !== true) {
      errs.push(`${endpoint}: expected JSON { ok: true }, got ${text.slice(0, 200)}`);
    }
    failures.push(...errs);
    results.push({
      endpoint,
      status: response.status,
      latencyMs,
      detail: json.ok
        ? `ok=${json.value?.ok} service=${json.value?.service ?? "n/a"}`
        : "invalid JSON",
      passed: errs.length === 0,
    });
  }

  // 2. GET /api/ready
  {
    const endpoint = "GET /api/ready";
    const headers = { Accept: "application/json" };
    if (readyToken) {
      headers.Authorization = `Bearer ${readyToken}`;
    }
    const { response, text, latencyMs } = await fetchEndpoint(
      baseUrl,
      "/api/ready",
      { headers },
      timeoutMs,
    );
    const errs = [];
    if (response.status !== 200) {
      errs.push(`${endpoint}: expected HTTP 200, got ${response.status}`);
    }
    errs.push(
      ...assertSecurityHeaders(endpoint, response.headers, {
        requireRequestId: true,
        requireNoStore: true,
      }),
    );
    const json = parseJsonSafe(endpoint, text);
    let detail = "invalid JSON";
    if (!json.ok) {
      errs.push(json.error);
    } else {
      if (json.value?.ready !== true) {
        errs.push(`${endpoint}: expected JSON { ready: true }, got ${text.slice(0, 200)}`);
      }
      if (Array.isArray(json.value?.missingMigrations)) {
        if (json.value.missingMigrations.length > 0) {
          errs.push(
            `${endpoint}: missing migrations reported: ${json.value.missingMigrations.join(", ")}`,
          );
        }
        detail = `ready=${json.value.ready} migrations=${json.value.migrationsApplied}/${json.value.migrationsExpected}`;
      } else {
        detail = `ready=${json.value?.ready}`;
      }
    }
    failures.push(...errs);
    results.push({
      endpoint,
      status: response.status,
      latencyMs,
      detail,
      passed: errs.length === 0,
    });
  }

  // 3. GET /api/auth/config
  {
    const endpoint = "GET /api/auth/config";
    const { response, text, latencyMs } = await fetchEndpoint(
      baseUrl,
      "/api/auth/config",
      { headers: { Accept: "application/json" } },
      timeoutMs,
    );
    const errs = [];
    if (response.status !== 200) {
      errs.push(`${endpoint}: expected HTTP 200, got ${response.status}`);
    }
    errs.push(
      ...assertSecurityHeaders(endpoint, response.headers, {
        requireRequestId: true,
        requireNoStore: true,
      }),
    );
    const json = parseJsonSafe(endpoint, text);
    let detail = "invalid JSON";
    if (!json.ok) {
      errs.push(json.error);
    } else {
      const cfg = json.value;
      if (!VALID_DEPLOYMENT_MODES.has(cfg?.deploymentMode)) {
        errs.push(`${endpoint}: unexpected deploymentMode=${JSON.stringify(cfg?.deploymentMode)}`);
      }
      if (typeof cfg?.bootstrapped !== "boolean") {
        errs.push(`${endpoint}: expected boolean bootstrapped`);
      }
      if (typeof cfg?.allowSignups !== "boolean") {
        errs.push(`${endpoint}: expected boolean allowSignups`);
      }
      if (!VALID_SEARCH_MODES.has(cfg?.searchEncryptionMode)) {
        errs.push(
          `${endpoint}: unexpected searchEncryptionMode=${JSON.stringify(cfg?.searchEncryptionMode)}`,
        );
      }
      detail = `mode=${cfg?.deploymentMode} bootstrapped=${cfg?.bootstrapped} search=${cfg?.searchEncryptionMode}`;
    }
    failures.push(...errs);
    results.push({
      endpoint,
      status: response.status,
      latencyMs,
      detail,
      passed: errs.length === 0,
    });
  }

  // 4. GET / (SPA HTML shell)
  {
    const endpoint = "GET /";
    const { response, text, latencyMs } = await fetchEndpoint(
      baseUrl,
      "/",
      { headers: { Accept: "text/html" } },
      timeoutMs,
    );
    const errs = [];
    if (response.status !== 200) {
      errs.push(`${endpoint}: expected HTTP 200, got ${response.status}`);
    }
    const contentType = response.headers.get("content-type") ?? "";
    if (!contentType.toLowerCase().includes("text/html")) {
      errs.push(`${endpoint}: expected Content-Type text/html, got ${JSON.stringify(contentType)}`);
    }
    errs.push(
      ...assertSecurityHeaders(endpoint, response.headers, {
        requireRequestId: false,
        requireNoStore: false,
      }),
    );
    errs.push(...assertNoInlineScripts(text));
    failures.push(...errs);
    results.push({
      endpoint,
      status: response.status,
      latencyMs,
      detail: `html=${text.length}B inlineScripts=0`,
      passed: errs.length === 0,
    });
  }

  console.log(`\n[smoke] Target: ${baseUrl}`);
  for (const row of results) {
    const tag = row.passed ? "PASS" : "FAIL";
    console.log(
      `  [${tag}] ${row.endpoint.padEnd(22)} HTTP ${String(row.status).padEnd(4)} ${String(row.latencyMs).padStart(4)}ms  (${row.detail})`,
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

main().catch((err) => {
  console.error(`[smoke] FAIL: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
