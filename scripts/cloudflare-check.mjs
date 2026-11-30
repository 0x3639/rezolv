// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import fs from "node:fs";
import path from "node:path";

const rootDir = path.resolve(import.meta.dirname, "..");
const wranglerPath = path.join(rootDir, "wrangler.jsonc");
const deploymentDocPath = path.join(rootDir, "docs", "deployment.md");
const devVarsExamplePath = path.join(rootDir, ".dev.vars.example");
const devVarsLocalExamplePath = path.join(rootDir, ".dev.vars.local.example");

function stripJsonComments(input) {
  let out = "";
  let inString = false;
  let escaped = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const next = input[i + 1];

    if (inLineComment) {
      if (ch === "\n") {
        inLineComment = false;
        out += ch;
      }
      continue;
    }

    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i++;
      }
      continue;
    }

    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }

    if (ch === "/" && next === "/") {
      inLineComment = true;
      i++;
      continue;
    }

    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i++;
      continue;
    }

    out += ch;
  }

  return out;
}

const errors = [];
function assert(condition, message) {
  if (!condition) {
    errors.push(message);
  }
}

if (!fs.existsSync(wranglerPath)) {
  console.error("[cloudflare:check] FAIL: wrangler.jsonc not found.");
  process.exit(1);
}

const config = JSON.parse(stripJsonComments(fs.readFileSync(wranglerPath, "utf8")));

// Core metadata & runtime flags
assert(config.name === "rezolv", `Expected name="rezolv", got ${JSON.stringify(config.name)}`);
assert(
  config.main === "worker.ts",
  `Expected main="worker.ts", got ${JSON.stringify(config.main)}`,
);
assert(
  config.compatibility_date === "2026-08-01",
  `Expected compatibility_date="2026-08-01", got ${JSON.stringify(config.compatibility_date)}`,
);
assert(
  Array.isArray(config.compatibility_flags) &&
    config.compatibility_flags.includes("nodejs_compat") &&
    config.compatibility_flags.includes("global_fetch_strictly_public"),
  "compatibility_flags must include both nodejs_compat and global_fetch_strictly_public",
);

// SPA Static Assets
assert(config.assets?.directory === "./dist/client", 'assets.directory must be "./dist/client"');
assert(config.assets?.binding === "ASSETS", 'assets.binding must be "ASSETS"');
assert(
  config.assets?.not_found_handling === "single-page-application",
  'assets.not_found_handling must be "single-page-application"',
);
assert(
  Array.isArray(config.assets?.run_worker_first) &&
    config.assets.run_worker_first.includes("/api/*"),
  'assets.run_worker_first must include "/api/*"',
);

// Observability & deployment flags
assert(config.observability?.enabled === true, "observability.enabled must be true");
assert(
  config.observability?.logs?.invocation_logs === false,
  "observability.logs.invocation_logs must be false to avoid PII log leakage",
);
assert(config.upload_source_maps === true, "upload_source_maps must be true");
assert(config.keep_vars === true, "keep_vars must be true");

// D1, R2, Email Sending
const d1 = config.d1_databases?.find((d) => d.binding === "DB");
assert(Boolean(d1), "d1_databases must declare binding DB");
assert(
  d1?.migrations_dir === "drizzle/migrations",
  'DB binding must declare migrations_dir="drizzle/migrations"',
);
assert(
  Boolean(config.r2_buckets?.find((b) => b.binding === "ATTACHMENTS")),
  "r2_buckets must declare binding ATTACHMENTS",
);
assert(
  Boolean(config.send_email?.find((e) => e.name === "EMAIL")),
  "send_email must declare binding EMAIL",
);

// Queues: 6 producers & 8 consumers (including DLQs + explicit max_retries)
const expectedProducers = [
  ["INBOUND_MAIL_QUEUE", "rezolv-mail-inbound"],
  ["OUTBOUND_MAIL_QUEUE", "rezolv-mail-outbound"],
  ["INBOUND_MAIL_DLQ", "rezolv-mail-inbound-dlq"],
  ["OUTBOUND_MAIL_DLQ", "rezolv-mail-outbound-dlq"],
  ["MAINTENANCE_QUEUE", "rezolv-maintenance"],
  ["MAINTENANCE_DLQ", "rezolv-maintenance-dlq"],
];
const producers = config.queues?.producers ?? [];
assert(
  producers.length === expectedProducers.length,
  `Expected ${expectedProducers.length} queue producers, found ${producers.length}`,
);
for (const [binding, queue] of expectedProducers) {
  assert(
    producers.some((p) => p.binding === binding && p.queue === queue),
    `Missing queue producer ${binding} -> ${queue}`,
  );
}

const expectedConsumers = [
  {
    queue: "rezolv-mail-inbound",
    dlq: "rezolv-mail-inbound-dlq",
    max_batch_size: 1,
    max_retries: 5,
  },
  {
    queue: "rezolv-mail-outbound",
    dlq: "rezolv-mail-outbound-dlq",
    max_batch_size: 1,
    max_retries: 5,
  },
  { queue: "rezolv-maintenance", dlq: "rezolv-maintenance-dlq", max_batch_size: 1, max_retries: 5 },
  { queue: "rezolv-mail-inbound-dlq", max_retries: 0 },
  { queue: "rezolv-mail-outbound-dlq", max_retries: 0 },
  { queue: "rezolv-maintenance-dlq", max_retries: 0 },
  { queue: "rezolv-email-events", dlq: "rezolv-email-events-dlq", max_retries: 3 },
  { queue: "rezolv-email-events-dlq", max_retries: 0 },
];
const consumers = config.queues?.consumers ?? [];
assert(
  consumers.length === expectedConsumers.length,
  `Expected ${expectedConsumers.length} queue consumers, found ${consumers.length}`,
);
for (const spec of expectedConsumers) {
  const found = consumers.find((c) => c.queue === spec.queue);
  assert(Boolean(found), `Missing queue consumer for ${spec.queue}`);
  if (found && spec.dlq) {
    assert(
      found.dead_letter_queue === spec.dlq,
      `Consumer ${spec.queue} must set dead_letter_queue="${spec.dlq}"`,
    );
  }
  if (found && typeof spec.max_batch_size === "number") {
    assert(
      found.max_batch_size === spec.max_batch_size,
      `Consumer ${spec.queue} must set max_batch_size=${spec.max_batch_size}`,
    );
  }
  if (found && typeof spec.max_retries === "number") {
    assert(
      found.max_retries === spec.max_retries,
      `Consumer ${spec.queue} must set max_retries=${spec.max_retries}, got ${found.max_retries}`,
    );
  }
}

// All 4 native rate limit bindings (B4) with unique namespace_ids
const expectedRateLimits = [
  ["AUTH_RATE_LIMIT", 10, 60],
  ["AUTH_STRICT_RATE_LIMIT", 5, 60],
  ["WRITE_RATE_LIMIT", 120, 60],
  ["PUBLIC_RATE_LIMIT", 60, 60],
];
const ratelimits = config.ratelimits ?? [];
assert(
  ratelimits.length === expectedRateLimits.length,
  `Expected ${expectedRateLimits.length} ratelimits, found ${ratelimits.length}`,
);
const seenNamespaces = new Set();
for (const [name, limit, period] of expectedRateLimits) {
  const rl = ratelimits.find((r) => r.name === name);
  assert(Boolean(rl), `Missing ratelimit binding ${name}`);
  assert(
    rl?.simple?.limit === limit && rl?.simple?.period === period,
    `Ratelimit ${name} must be ${limit}/${period}s`,
  );
  assert(
    typeof rl?.namespace_id === "string" && rl.namespace_id.length > 0,
    `Ratelimit ${name} must declare a non-empty namespace_id`,
  );
  if (typeof rl?.namespace_id === "string") {
    assert(
      !seenNamespaces.has(rl.namespace_id),
      `Duplicate ratelimit namespace_id "${rl.namespace_id}" on ${name}`,
    );
    seenNamespaces.add(rl.namespace_id);
  }
}

// Cron & vars & required secrets
assert(
  Array.isArray(config.triggers?.crons) && config.triggers.crons.includes("*/5 * * * *"),
  'triggers.crons must include "*/5 * * * *"',
);
assert(
  config.vars?.APP_URL === "https://rezolv.help",
  'vars.APP_URL must be "https://rezolv.help"',
);
assert(
  config.vars?.DEPLOYMENT_MODE === "single_tenant",
  'vars.DEPLOYMENT_MODE must default to "single_tenant"',
);
assert(
  typeof config.vars?.ALLOWED_INBOX_DOMAINS === "string" &&
    config.vars.ALLOWED_INBOX_DOMAINS.length > 0,
  "vars.ALLOWED_INBOX_DOMAINS must be non-empty",
);
assert(
  config.vars?.SEARCH_ENCRYPTION_MODE === "blind_tokens",
  'vars.SEARCH_ENCRYPTION_MODE must default to "blind_tokens"',
);
assert(
  config.vars?.EMAIL_EVENTS_QUEUE_NAME === "rezolv-email-events",
  'vars.EMAIL_EVENTS_QUEUE_NAME must be "rezolv-email-events"',
);
assert(config.vars?.DEV_MAIL_MODE === "disabled", 'vars.DEV_MAIL_MODE must be "disabled"');

const requiredSecrets = config.secrets?.required ?? [];
assert(
  requiredSecrets.includes("AUTH_SECRET") && requiredSecrets.includes("ENCRYPTION_KEYS"),
  "secrets.required must include AUTH_SECRET and ENCRYPTION_KEYS",
);

// Docs & .dev.vars parity checks
for (const [label, filePath] of [
  [".dev.vars.example", devVarsExamplePath],
  [".dev.vars.local.example", devVarsLocalExamplePath],
]) {
  assert(fs.existsSync(filePath), `Missing ${label}`);
  if (fs.existsSync(filePath)) {
    const content = fs.readFileSync(filePath, "utf8");
    for (const key of [
      "AUTH_SECRET=",
      "ENCRYPTION_KEYS=",
      "DEPLOYMENT_MODE=single_tenant",
      "SEARCH_ENCRYPTION_MODE=blind_tokens",
    ]) {
      assert(content.includes(key), `${label} must include ${key}`);
    }
  }
}

assert(fs.existsSync(deploymentDocPath), "Missing docs/deployment.md");
if (fs.existsSync(deploymentDocPath)) {
  const doc = fs.readFileSync(deploymentDocPath, "utf8");
  assert(
    doc.includes("--zone-id") && doc.includes("--domain") && doc.includes("message.delivered"),
    "docs/deployment.md must document verified wrangler queues subscription create flags (--zone-id, --domain, message.*)",
  );
}

if (errors.length > 0) {
  console.error("[cloudflare:check] FAIL:");
  for (const err of errors) {
    console.error(`  - ${err}`);
  }
  process.exit(1);
}

console.log(
  "[cloudflare:check] OK: wrangler.jsonc bindings, 6 producers, 8 consumers (with retries), 4 unique rate limits, Single Mode/FLE defaults, required secrets, and docs parity verified.",
);
