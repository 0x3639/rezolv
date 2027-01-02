// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import fs from "node:fs";
import path from "node:path";
import { parseArgs, stripVTControlCharacters } from "node:util";
import zlib from "node:zlib";
import { ROOT_DIR, runWrangler } from "./wrangler-local.mjs";

const DEFAULT_ASSETS_DIR = path.join(ROOT_DIR, "dist", "client", "assets");
const WORKER_MAX_RAW_KIB = 2048; // 2 MiB uncompressed
const WORKER_MAX_GZIP_KIB = 500; // 500 KiB gzip

/**
 * JavaScript a first visit must load before the page appears: the entry, the named chunks, and
 * everything those import statically. Chunks fetched later on demand do not count. The budgets
 * sit about 3% above the sizes at the time of writing; raise one only for a deliberate addition.
 */
const ROUTES = [
  { path: "/login", chunks: ["LoginPage"], light: true, maxRawKiB: 340, maxGzipKiB: 111 },
  { path: "/signup", chunks: ["SignupPage"], light: true, maxRawKiB: 340, maxGzipKiB: 111 },
  { path: "/help", chunks: ["HelpCenterPage"], light: true, maxRawKiB: 345, maxGzipKiB: 113 },
  { path: "/rate", chunks: ["RatePage"], light: true, maxRawKiB: 336, maxGzipKiB: 109 },
  { path: "/inbox", chunks: ["AppShell", "InboxPage"], maxRawKiB: 475, maxGzipKiB: 161 },
  {
    path: "/settings",
    chunks: ["AppShell", "SettingsPage", "ReadinessSection"],
    maxRawKiB: 472,
    maxGzipKiB: 159,
  },
];

/** Code that the public and sign-in pages must not load, by a string that survives minification. */
const HEAVY_LIBRARIES = {
  TipTap: "ProseMirror",
  DOMPurify: "ALLOWED_URI_REGEXP",
  "Radix overlays": "data-radix-focus-guard",
};

function readOptions() {
  let values;
  try {
    ({ values } = parseArgs({
      options: {
        "assets-dir": { type: "string", default: DEFAULT_ASSETS_DIR },
        outdir: { type: "string" },
        help: { type: "boolean", short: "h" },
      },
    }));
  } catch (err) {
    console.error(`[bundle:check] ${err.message}`);
    process.exit(1);
  }
  if (values.help) {
    console.log("Usage: node scripts/check-bundle-size.mjs [--assets-dir <dir>] [--outdir <dir>]");
    process.exit(0);
  }
  return {
    assetsDir: path.resolve(values["assets-dir"]),
    outdir: values.outdir ? path.resolve(values.outdir) : null,
  };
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
  // A Set visits entries added during iteration, so this walks the whole import graph.
  const reachable = new Set(staticGraph.get(startFile));
  for (const file of reachable) {
    for (const dep of staticGraph.get(file) ?? []) {
      reachable.add(dep);
    }
  }
  return reachable;
}

function runWranglerDryRun(outdir) {
  const res = runWrangler(["deploy", "--dry-run", ...(outdir ? ["--outdir", outdir] : [])]);

  if (res.error) {
    throw new Error(`Failed to execute wrangler deploy --dry-run: ${res.error.message}`);
  }

  const combined = stripVTControlCharacters(`${res.stdout ?? ""}\n${res.stderr ?? ""}`);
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
  const { assetsDir, outdir } = readOptions();
  const failures = [];
  const summaryRows = [];

  /** Adds one summary row and its problems; the row passes when there are none. */
  function report(label, { rawBytes, gzipBytes }, budget, problems) {
    failures.push(...problems.map((problem) => `${label}: ${problem}`));
    summaryRows.push([
      label,
      rawBytes === undefined ? "-" : formatKiB(rawBytes),
      gzipBytes === undefined ? "-" : formatKiB(gzipBytes),
      budget,
      problems.length === 0 ? "PASS" : "FAIL",
    ]);
  }

  if (!fs.existsSync(assetsDir) || !fs.statSync(assetsDir).isDirectory()) {
    console.error(
      `[bundle:check] FAIL: Client assets directory not found at ${assetsDir}. Run "npm run build" first.`,
    );
    process.exit(1);
  }

  const jsFiles = fs
    .readdirSync(assetsDir)
    .filter((name) => name.endsWith(".js"))
    .sort();
  if (jsFiles.length === 0) {
    console.error(`[bundle:check] FAIL: No JavaScript chunks found in ${assetsDir}.`);
    process.exit(1);
  }

  const chunkContents = new Map();
  const chunkSizes = new Map();
  const staticGraph = new Map();
  for (const file of jsFiles) {
    const buffer = fs.readFileSync(path.join(assetsDir, file));
    const code = buffer.toString("utf8");
    chunkContents.set(file, code);
    chunkSizes.set(file, {
      rawBytes: buffer.byteLength,
      gzipBytes: zlib.gzipSync(buffer).byteLength,
    });
    staticGraph.set(file, extractStaticImports(code));
  }

  // 1. Verify isolated RichComposer async chunk
  const richComposerMatches = findChunkByPrefix(jsFiles, "RichComposer");
  if (richComposerMatches.length !== 1) {
    report("RichComposer (async chunk)", {}, "isolated async", [
      `Expected exactly 1 isolated RichComposer chunk, found ${richComposerMatches.length} (${richComposerMatches.join(", ") || "none"}).`,
    ]);
  } else {
    const richChunk = richComposerMatches[0];
    const problems = [];
    const staticImporters = jsFiles.filter((file) => staticGraph.get(file).has(richChunk));
    if (staticImporters.length > 0) {
      problems.push(
        `RichComposer chunk (${richChunk}) is statically imported by: ${staticImporters.join(", ")}`,
      );
    }
    if (!jsFiles.some((f) => f !== richChunk && chunkContents.get(f).includes(richChunk))) {
      problems.push(
        `RichComposer chunk (${richChunk}) is not dynamically referenced by any chunk.`,
      );
    }
    report(`RichComposer (${richChunk})`, chunkSizes.get(richChunk), "isolated async", problems);
  }

  // 2. Verify what each route loads on a first visit
  const entry = /src="\/assets\/([^"]+\.js)"/.exec(
    fs.readFileSync(path.join(assetsDir, "..", "index.html"), "utf8"),
  )?.[1];
  if (!entry || !staticGraph.has(entry)) {
    failures.push("Could not find the entry chunk in index.html.");
  }

  for (const route of ROUTES) {
    const label = `${route.path} first load`;
    const budget = `< ${route.maxRawKiB} KiB raw / < ${route.maxGzipKiB} KiB gzip`;
    const roots = route.chunks.flatMap((prefix) => findChunkByPrefix(jsFiles, prefix));
    if (!entry || roots.length !== route.chunks.length) {
      report(label, {}, budget, [
        `expected one chunk each for ${route.chunks.join(", ")}, found ${roots.join(", ") || "none"}.`,
      ]);
      continue;
    }

    const files = new Set([entry, ...roots]);
    for (const root of [...files]) {
      for (const file of collectTransitiveStaticImports(root, staticGraph)) {
        files.add(file);
      }
    }
    const sum = (key) => [...files].reduce((total, file) => total + chunkSizes.get(file)[key], 0);
    const rawBytes = sum("rawBytes");
    const gzipBytes = sum("gzipBytes");

    const problems = [];
    if (rawBytes >= route.maxRawKiB * 1024 || gzipBytes >= route.maxGzipKiB * 1024) {
      problems.push(`${formatKiB(rawBytes)} raw / ${formatKiB(gzipBytes)} gzip exceeds ${budget}`);
    }
    if (route.light) {
      for (const [library, marker] of Object.entries(HEAVY_LIBRARIES)) {
        const hits = [...files].filter((file) => chunkContents.get(file).includes(marker));
        if (hits.length > 0) {
          problems.push(`loads ${library} (${hits.join(", ")})`);
        }
      }
    }
    report(label, { rawBytes, gzipBytes }, budget, problems);
  }

  // 3. Verify Worker upload bundle via wrangler deploy --dry-run
  const workerBudget = `< ${WORKER_MAX_RAW_KIB} KiB raw / < ${WORKER_MAX_GZIP_KIB} KiB gzip`;
  try {
    const { rawKiB, gzipKiB } = runWranglerDryRun(outdir);
    const overBudget = rawKiB >= WORKER_MAX_RAW_KIB || gzipKiB >= WORKER_MAX_GZIP_KIB;
    report(
      "Worker Total Upload",
      { rawBytes: rawKiB * 1024, gzipBytes: gzipKiB * 1024 },
      workerBudget,
      overBudget ? [`exceeds ${workerBudget}`] : [],
    );
  } catch (err) {
    report("Worker Total Upload", {}, workerBudget, [
      err instanceof Error ? err.message : String(err),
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
