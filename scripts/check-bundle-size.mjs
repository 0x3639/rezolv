// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const ROOT_DIR = path.resolve(import.meta.dirname, "..");
const DEFAULT_ASSETS_DIR = path.join(ROOT_DIR, "dist", "client", "assets");
const LIGHT_ROUTE_MAX_BYTES = 20 * 1024; // 20 KiB raw
const WORKER_MAX_RAW_KIB = 2048; // 2 MiB uncompressed
const WORKER_MAX_GZIP_KIB = 500; // 500 KiB gzip

const LIGHT_ROUTE_CHUNKS = ["LoginPage", "SignupPage", "HelpCenterPage", "RatePage"];
const FORBIDDEN_STATIC_IMPORTS = ["RichComposer", "InboxPage"];

function parseArgs(argv) {
  let assetsDir = DEFAULT_ASSETS_DIR;
  let outdir = null;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--outdir" && argv[i + 1]) {
      outdir = path.resolve(argv[++i]);
    } else if (arg.startsWith("--outdir=")) {
      outdir = path.resolve(arg.slice("--outdir=".length));
    } else if (arg === "--assets-dir" && argv[i + 1]) {
      assetsDir = path.resolve(argv[++i]);
    } else if (arg.startsWith("--assets-dir=")) {
      assetsDir = path.resolve(arg.slice("--assets-dir=".length));
    } else if (arg === "--help" || arg === "-h") {
      console.log(
        "Usage: node scripts/check-bundle-size.mjs [--assets-dir <dir>] [--outdir <dir>]",
      );
      process.exit(0);
    } else {
      console.error(`[bundle:check] Unknown argument: ${arg}`);
      process.exit(1);
    }
  }

  return { assetsDir, outdir };
}

function stripAnsi(text) {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 27 && text[i + 1] === "[") {
      i += 2;
      while (i < text.length && text[i] !== "m") {
        i++;
      }
      continue;
    }
    out += text[i];
  }
  return out;
}

function formatKiB(bytes) {
  return `${(bytes / 1024).toFixed(2)} KiB`;
}

function toKiB(value, unit) {
  switch (unit) {
    case "B":
      return value / 1024;
    case "KiB":
    case "kB":
      return value;
    case "MiB":
    case "MB":
      return value * 1024;
    default:
      throw new Error(`Unsupported size unit: ${unit}`);
  }
}

function findChunkByPrefix(jsFiles, prefix) {
  const hashedRe = new RegExp(`^${prefix}-[A-Za-z0-9_-]+\\.js$`);
  const exact = `${prefix}.js`;
  return jsFiles.filter((file) => hashedRe.test(file) || file === exact);
}

function extractStaticImports(code) {
  const imports = new Set();

  // Side-effect static imports: `import "./foo.js"` or `import"./foo.js"`
  const sideEffectRe = /\bimport\s*["'](\.\/[^"']+\.js)["']/g;
  for (const match of code.matchAll(sideEffectRe)) {
    imports.add(match[1].slice(2));
  }

  // Named / default / namespace static imports and re-exports:
  // `import { ... } from "./foo.js"`, `import x from "./foo.js"`, `export { ... } from "./foo.js"`
  const fromRe =
    /\b(?:import|export)\s*(?:\*\s*(?:as\s+[\w$]+)?|\{[^}]*\}|[\w$]+(?:\s*,\s*(?:\{[^}]*\}|\*\s*as\s+[\w$]+))?)\s*from\s*["'](\.\/[^"']+\.js)["']/g;
  for (const match of code.matchAll(fromRe)) {
    imports.add(match[1].slice(2));
  }

  return imports;
}

function collectTransitiveStaticImports(startFile, staticGraph) {
  const visited = new Set();
  const stack = [...(staticGraph.get(startFile) ?? [])];

  while (stack.length > 0) {
    const next = stack.pop();
    if (visited.has(next)) {
      continue;
    }
    visited.add(next);
    const deps = staticGraph.get(next);
    if (deps) {
      for (const dep of deps) {
        if (!visited.has(dep)) {
          stack.push(dep);
        }
      }
    }
  }

  return visited;
}

function runWranglerDryRun(outdir) {
  const localWranglerBin = path.join(ROOT_DIR, "node_modules", "wrangler", "bin", "wrangler.js");
  const wranglerArgs = ["deploy", "--dry-run"];
  if (outdir) {
    wranglerArgs.push("--outdir", outdir);
  }

  const useLocalBin = fs.existsSync(localWranglerBin);
  const cmd = useLocalBin ? process.execPath : process.platform === "win32" ? "npx.cmd" : "npx";
  const args = useLocalBin ? [localWranglerBin, ...wranglerArgs] : ["wrangler", ...wranglerArgs];

  const res = spawnSync(cmd, args, {
    cwd: ROOT_DIR,
    encoding: "utf8",
    env: { ...process.env, CI: "true" },
  });

  if (res.error) {
    throw new Error(`Failed to execute wrangler deploy --dry-run: ${res.error.message}`);
  }

  const combined = stripAnsi(`${res.stdout ?? ""}\n${res.stderr ?? ""}`);
  if (res.status !== 0) {
    throw new Error(`wrangler deploy --dry-run exited with status ${res.status}:\n${combined}`);
  }

  const match = combined.match(
    /Total Upload:\s*([0-9]+(?:\.[0-9]+)?)\s*(B|KiB|MiB|kB|MB)\s*\/\s*gzip:\s*([0-9]+(?:\.[0-9]+)?)\s*(B|KiB|MiB|kB|MB)/,
  );
  if (!match) {
    throw new Error(
      `Could not parse "Total Upload: ... / gzip: ..." from wrangler deploy --dry-run output:\n${combined}`,
    );
  }

  const rawKiB = toKiB(Number.parseFloat(match[1]), match[2]);
  const gzipKiB = toKiB(Number.parseFloat(match[3]), match[4]);
  return { rawKiB, gzipKiB };
}

function printSummaryTable(rows) {
  const headers = ["Check", "Raw", "Gzip", "Budget", "Status"];
  const widths = headers.map((header, idx) =>
    Math.max(header.length, ...rows.map((row) => String(row[idx]).length)),
  );
  const formatRow = (row) =>
    `| ${row.map((cell, idx) => String(cell).padEnd(widths[idx])).join(" | ")} |`;
  const separator = `+-${widths.map((w) => "-".repeat(w)).join("-+-")}-+`;

  console.log("");
  console.log(separator);
  console.log(formatRow(headers));
  console.log(separator);
  for (const row of rows) {
    console.log(formatRow(row));
  }
  console.log(separator);
  console.log("");
}

function main() {
  const { assetsDir, outdir } = parseArgs(process.argv.slice(2));
  const failures = [];
  const summaryRows = [];

  if (!fs.existsSync(assetsDir) || !fs.statSync(assetsDir).isDirectory()) {
    console.error(
      `[bundle:check] FAIL: Client assets directory not found at ${assetsDir}. Run "npm run build" first.`,
    );
    process.exit(1);
  }

  const allEntries = fs.readdirSync(assetsDir);
  const jsFiles = allEntries.filter((name) => name.endsWith(".js")).sort();
  if (jsFiles.length === 0) {
    console.error(`[bundle:check] FAIL: No JavaScript chunks found in ${assetsDir}.`);
    process.exit(1);
  }

  const chunkContents = new Map();
  const chunkStats = new Map();
  const staticGraph = new Map();

  for (const file of jsFiles) {
    const fullPath = path.join(assetsDir, file);
    const buffer = fs.readFileSync(fullPath);
    const code = buffer.toString("utf8");
    const gzipBytes = zlib.gzipSync(buffer).byteLength;
    chunkContents.set(file, code);
    chunkStats.set(file, { rawBytes: buffer.byteLength, gzipBytes });
    staticGraph.set(file, extractStaticImports(code));
  }

  // 1. Verify isolated RichComposer async chunk
  const richComposerMatches = findChunkByPrefix(jsFiles, "RichComposer");
  if (richComposerMatches.length !== 1) {
    const msg = `Expected exactly 1 isolated RichComposer chunk, found ${richComposerMatches.length} (${richComposerMatches.join(", ") || "none"}).`;
    failures.push(msg);
    summaryRows.push(["RichComposer (async chunk)", "-", "-", "isolated async", "FAIL"]);
  } else {
    const richChunk = richComposerMatches[0];
    const stats = chunkStats.get(richChunk);
    const staticImporters = jsFiles.filter((file) => staticGraph.get(file).has(richChunk));
    const dynamicReferencers = jsFiles.filter(
      (file) => file !== richChunk && chunkContents.get(file).includes(richChunk),
    );

    const isolatedOk = staticImporters.length === 0 && dynamicReferencers.length > 0;
    if (staticImporters.length > 0) {
      failures.push(
        `RichComposer chunk (${richChunk}) is statically imported by: ${staticImporters.join(", ")}`,
      );
    }
    if (dynamicReferencers.length === 0) {
      failures.push(
        `RichComposer chunk (${richChunk}) is not dynamically referenced by any chunk.`,
      );
    }

    summaryRows.push([
      `RichComposer (${richChunk})`,
      formatKiB(stats.rawBytes),
      formatKiB(stats.gzipBytes),
      "isolated async",
      isolatedOk ? "PASS" : "FAIL",
    ]);
  }

  // 2. Verify light route chunks (< 20 KiB raw, zero static imports of RichComposer or InboxPage)
  const forbiddenChunkSets = new Map(
    FORBIDDEN_STATIC_IMPORTS.map((prefix) => [prefix, new Set(findChunkByPrefix(jsFiles, prefix))]),
  );

  for (const routeName of LIGHT_ROUTE_CHUNKS) {
    const matches = findChunkByPrefix(jsFiles, routeName);
    if (matches.length !== 1) {
      failures.push(
        `Expected exactly 1 chunk for ${routeName}, found ${matches.length} (${matches.join(", ") || "none"}).`,
      );
      summaryRows.push([routeName, "-", "-", "< 20.00 KiB raw", "FAIL"]);
      continue;
    }

    const chunkFile = matches[0];
    const stats = chunkStats.get(chunkFile);
    const underBudget = stats.rawBytes < LIGHT_ROUTE_MAX_BYTES;
    if (!underBudget) {
      failures.push(
        `${routeName} (${chunkFile}) exceeds 20 KiB raw budget: ${formatKiB(stats.rawBytes)} (${stats.rawBytes} B).`,
      );
    }

    const transitiveDeps = collectTransitiveStaticImports(chunkFile, staticGraph);
    const forbiddenHits = [];
    for (const [forbiddenName, forbiddenFiles] of forbiddenChunkSets) {
      for (const dep of transitiveDeps) {
        if (
          forbiddenFiles.has(dep) ||
          dep.startsWith(`${forbiddenName}-`) ||
          dep === `${forbiddenName}.js`
        ) {
          forbiddenHits.push(`${forbiddenName} (${dep})`);
        }
      }
    }

    if (forbiddenHits.length > 0) {
      failures.push(
        `${routeName} (${chunkFile}) statically imports forbidden chunk(s): ${forbiddenHits.join(", ")}`,
      );
    }

    const passed = underBudget && forbiddenHits.length === 0;
    summaryRows.push([
      `${routeName} (${chunkFile})`,
      formatKiB(stats.rawBytes),
      formatKiB(stats.gzipBytes),
      "< 20.00 KiB raw, no RichComposer/InboxPage",
      passed ? "PASS" : "FAIL",
    ]);
  }

  // 3. Verify Worker upload bundle via wrangler deploy --dry-run
  try {
    const worker = runWranglerDryRun(outdir);
    const rawOk = worker.rawKiB < WORKER_MAX_RAW_KIB;
    const gzipOk = worker.gzipKiB < WORKER_MAX_GZIP_KIB;

    if (!rawOk) {
      failures.push(
        `Worker Total Upload exceeds ${WORKER_MAX_RAW_KIB} KiB uncompressed budget: ${worker.rawKiB.toFixed(2)} KiB.`,
      );
    }
    if (!gzipOk) {
      failures.push(
        `Worker Total Upload exceeds ${WORKER_MAX_GZIP_KIB} KiB gzip budget: ${worker.gzipKiB.toFixed(2)} KiB.`,
      );
    }

    summaryRows.push([
      "Worker Total Upload",
      `${worker.rawKiB.toFixed(2)} KiB`,
      `${worker.gzipKiB.toFixed(2)} KiB`,
      `< ${WORKER_MAX_RAW_KIB} KiB raw / < ${WORKER_MAX_GZIP_KIB} KiB gzip`,
      rawOk && gzipOk ? "PASS" : "FAIL",
    ]);
  } catch (err) {
    failures.push(err instanceof Error ? err.message : String(err));
    summaryRows.push([
      "Worker Total Upload",
      "-",
      "-",
      `< ${WORKER_MAX_RAW_KIB} KiB raw / < ${WORKER_MAX_GZIP_KIB} KiB gzip`,
      "FAIL",
    ]);
  }

  printSummaryTable(summaryRows);

  if (failures.length > 0) {
    console.error("[bundle:check] FAIL:");
    for (const failure of failures) {
      console.error(`  - ${failure}`);
    }
    process.exit(1);
  }

  console.log("[bundle:check] OK: All client route & Worker bundle budgets passed.");
}

main();
