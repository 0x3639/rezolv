// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import fs from "node:fs";
import path from "node:path";
import ts from "typescript";

const rootDir = path.resolve(import.meta.dirname, "..");
const headersFilePath = path.join(rootDir, "public", "_headers");
const securityModulePath = path.join(rootDir, "src", "shared", "security-headers.ts");
const indexHtmlPath = path.join(rootDir, "index.html");
const themeInitPath = path.join(rootDir, "public", "theme-init.js");

function fail(message) {
  console.error(`[security:check] FAIL: ${message}`);
  process.exit(1);
}

async function loadSecurityHeaders() {
  const tsSource = fs.readFileSync(securityModulePath, "utf8");
  const { outputText } = ts.transpileModule(tsSource, {
    compilerOptions: {
      module: ts.ModuleKind.ESNext,
      target: ts.ScriptTarget.ES2022,
    },
  });
  const dataUrl = `data:text/javascript;base64,${Buffer.from(outputText, "utf8").toString("base64")}`;
  const mod = await import(dataUrl);
  if (!mod.SECURITY_HEADERS || typeof mod.SECURITY_HEADERS !== "object") {
    fail("src/shared/security-headers.ts must export SECURITY_HEADERS");
  }
  return mod.SECURITY_HEADERS;
}

function parsePublicHeaders(filePath) {
  if (!fs.existsSync(filePath)) {
    fail(`Missing ${filePath}`);
  }
  const lines = fs.readFileSync(filePath, "utf8").split(/\r?\n/);
  const headers = new Map();
  let inGlobalBlock = false;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    if (!rawLine.startsWith(" ") && !rawLine.startsWith("\t")) {
      inGlobalBlock = trimmed === "/*";
      continue;
    }

    if (!inGlobalBlock) continue;
    const colonIdx = trimmed.indexOf(":");
    if (colonIdx <= 0) {
      fail(`Malformed header line in public/_headers: ${rawLine}`);
    }
    const name = trimmed.slice(0, colonIdx).trim();
    const value = trimmed.slice(colonIdx + 1).trim();
    if (headers.has(name)) {
      fail(`Duplicate header "${name}" in public/_headers`);
    }
    headers.set(name, value);
  }

  return headers;
}

const canonical = await loadSecurityHeaders();
const publicHeaders = parsePublicHeaders(headersFilePath);

const canonicalKeys = Object.keys(canonical).sort();
const publicKeys = [...publicHeaders.keys()].sort();

if (JSON.stringify(canonicalKeys) !== JSON.stringify(publicKeys)) {
  fail(
    `Header set mismatch between src/shared/security-headers.ts and public/_headers.\n` +
      `  security-headers.ts: ${canonicalKeys.join(", ")}\n` +
      `  public/_headers:     ${publicKeys.join(", ")}`,
  );
}

for (const key of canonicalKeys) {
  const expected = canonical[key];
  const actual = publicHeaders.get(key);
  if (actual !== expected) {
    fail(
      `Header value mismatch for "${key}":\n` +
        `  security-headers.ts: ${expected}\n` +
        `  public/_headers:     ${actual}`,
    );
  }
}

// Verify CSP-safe theme initialization (no inline scripts in index.html)
if (!fs.existsSync(themeInitPath)) {
  fail("Missing public/theme-init.js");
}
if (!fs.existsSync(indexHtmlPath)) {
  fail("Missing index.html");
}
const indexHtml = fs.readFileSync(indexHtmlPath, "utf8");
if (!indexHtml.includes('<script src="/theme-init.js"></script>')) {
  fail('index.html must include <script src="/theme-init.js"></script>');
}
const scriptTagMatches = [...indexHtml.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
for (const [, attrs, body] of scriptTagMatches) {
  if (!/\bsrc\s*=/.test(attrs) || body.trim().length > 0) {
    fail("index.html contains an inline <script>, violating strict script-src 'self' CSP.");
  }
}

console.log(
  `[security:check] OK: ${canonicalKeys.length} security headers match 1:1 between public/_headers and src/shared/security-headers.ts; index.html is inline-script free.`,
);
