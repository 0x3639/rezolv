// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

const rootDir = path.resolve(import.meta.dirname, "..");
const migrationsDir = path.join(rootDir, "drizzle", "migrations");
const metaDir = path.join(migrationsDir, "meta");
const journalPath = path.join(metaDir, "_journal.json");

function snapshotDirectory(dirPath) {
  const entries = new Map();
  if (!fs.existsSync(dirPath)) return entries;

  const walk = (current) => {
    for (const dirent of fs.readdirSync(current, { withFileTypes: true })) {
      const fullPath = path.join(current, dirent.name);
      const relPath = path.relative(migrationsDir, fullPath);
      if (dirent.isDirectory()) {
        walk(fullPath);
      } else {
        const hash = crypto.createHash("sha256").update(fs.readFileSync(fullPath)).digest("hex");
        entries.set(relPath, hash);
      }
    }
  };
  walk(dirPath);
  return entries;
}

function diffSnapshots(before, after) {
  const diffs = [];
  for (const [file, hash] of after.entries()) {
    if (!before.has(file)) {
      diffs.push(`ADDED: ${file}`);
    } else if (before.get(file) !== hash) {
      diffs.push(`MODIFIED: ${file}`);
    }
  }
  for (const file of before.keys()) {
    if (!after.has(file)) {
      diffs.push(`REMOVED: ${file}`);
    }
  }
  return diffs;
}

function runDrizzleKit(args) {
  const bin = path.join(rootDir, "node_modules", ".bin", "drizzle-kit");
  return execFileSync(bin, args, {
    cwd: rootDir,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function fail(message) {
  console.error(`[db:check] FAIL: ${message}`);
  process.exit(1);
}

// 1. Validate migration journal & files
if (!fs.existsSync(journalPath)) {
  fail(`Missing Drizzle journal at ${journalPath}`);
}
const journal = JSON.parse(fs.readFileSync(journalPath, "utf8"));
if (!Array.isArray(journal.entries) || journal.entries.length < 2) {
  fail(
    `Expected at least 2 migration entries in _journal.json, found ${journal.entries?.length ?? 0}`,
  );
}

for (const entry of journal.entries) {
  const sqlFile = path.join(migrationsDir, `${entry.tag}.sql`);
  const idxPrefix = String(entry.idx).padStart(4, "0");
  const snapFile = path.join(metaDir, `${idxPrefix}_snapshot.json`);
  if (!fs.existsSync(sqlFile)) {
    fail(`Journal tag "${entry.tag}" references missing SQL file: ${sqlFile}`);
  }
  if (!fs.existsSync(snapFile)) {
    fail(`Journal idx ${entry.idx} references missing snapshot file: ${snapFile}`);
  }
}

// 2. Verify FTS5 virtual table migration contract
const ftsMigration = fs.readFileSync(path.join(migrationsDir, "0001_fts5.sql"), "utf8");
for (const expectedFragment of [
  "CREATE VIRTUAL TABLE `ticket_search_fts` USING fts5",
  "`organization_id` UNINDEXED",
  "`ticket_id` UNINDEXED",
  "`content`",
  "tokenize='unicode61 remove_diacritics 2'",
]) {
  if (!ftsMigration.includes(expectedFragment)) {
    fail(`0001_fts5.sql is missing required FTS5 fragment: ${expectedFragment}`);
  }
}

// 3. Run drizzle-kit check
try {
  runDrizzleKit(["check"]);
} catch (err) {
  fail(`drizzle-kit check failed:\n${err.stdout ?? ""}\n${err.stderr ?? err.message}`);
}

// 4. Run drizzle-kit generate TWICE and assert 0-diff no-op idempotency (M2)
const beforeSnap = snapshotDirectory(migrationsDir);
for (let pass = 1; pass <= 2; pass++) {
  let out;
  try {
    out = runDrizzleKit(["generate"]);
  } catch (err) {
    fail(
      `drizzle-kit generate (pass ${pass}) failed:\n${err.stdout ?? ""}\n${err.stderr ?? err.message}`,
    );
  }
  const afterSnap = snapshotDirectory(migrationsDir);
  const diffs = diffSnapshots(beforeSnap, afterSnap);
  if (diffs.length > 0) {
    fail(
      `drizzle-kit generate (pass ${pass}) produced unexpected drift:\n  ${diffs.join("\n  ")}\nOutput:\n${out}`,
    );
  }
}

// 5. Apply all migrations in-memory with node:sqlite (hard requirement — never silently skipped)
const db = new DatabaseSync(":memory:");
try {
  db.exec("PRAGMA foreign_keys = ON;");

  for (const entry of journal.entries) {
    const sqlText = fs.readFileSync(path.join(migrationsDir, `${entry.tag}.sql`), "utf8");
    const statements = sqlText
      .split("--> statement-breakpoint")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    for (const stmt of statements) {
      db.exec(stmt);
    }
  }

  const fkViolations = db.prepare("PRAGMA foreign_key_check;").all();
  if (fkViolations.length > 0) {
    fail(`PRAGMA foreign_key_check returned ${fkViolations.length} violation(s).`);
  }

  const tables = db
    .prepare(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'ticket_search_fts_%' ORDER BY name",
    )
    .all();

  if (tables.length !== 47) {
    fail(`Expected 47 tables (46 relational + 1 FTS5), found ${tables.length}.`);
  }

  // Assert live sqlite_master partial-index WHERE predicates exist verbatim
  const indexRows = db
    .prepare("SELECT name, sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL")
    .all();
  const indexSqlByName = new Map(indexRows.map((r) => [r.name, r.sql]));

  const requiredPartialIndexes = [
    ["org_invitations_cron_expires_idx", "WHERE accepted_at IS NULL"],
    ["inboxes_active_email_lower_uq", "WHERE disabled_at IS NULL"],
    ["customer_identities_primary_uq", "WHERE is_primary = 1"],
    ["tickets_org_resolved_idx", "WHERE resolved_at IS NOT NULL"],
    [
      "tickets_cron_sla_active_idx",
      "WHERE sla_state IN ('ok', 'due_soon') AND snoozed_until IS NULL AND next_sla_due_at IS NOT NULL AND status NOT IN ('resolved', 'closed')",
    ],
    [
      "tickets_cron_sla_notify_idx",
      "WHERE sla_state = 'breached' AND sla_breach_notified_at IS NULL",
    ],
    ["tickets_cron_snoozed_idx", "WHERE snoozed_until IS NOT NULL"],
    ["tickets_cron_retention_idx", "WHERE status IN ('resolved', 'closed')"],
    ["messages_org_provider_msg_uq", "WHERE provider_message_id IS NOT NULL"],
    ["messages_org_client_msg_uq", "WHERE client_message_id IS NOT NULL"],
    ["messages_org_rfc_msg_uq", "WHERE rfc_message_id IS NOT NULL"],
    ["messages_author_customer_idx", "WHERE author_customer_id IS NOT NULL"],
    ["attachments_message_idx", "WHERE message_id IS NOT NULL"],
    ["attachments_cron_orphan_idx", "WHERE message_id IS NULL"],
    ["attachment_upload_intents_cron_expired_idx", "WHERE consumed_at IS NULL"],
    ["inbound_mail_events_inbox_provider_uq", "WHERE provider_message_id IS NOT NULL"],
    ["inbound_mail_events_message_idx", "WHERE message_id IS NOT NULL"],
    [
      "mail_inbound_cron_due_idx",
      "WHERE status IN ('staged', 'failed') AND terminal_reason IS NULL",
    ],
    ["mail_inbound_cron_lease_idx", "WHERE status = 'processing'"],
    ["mail_inbound_cron_staging_cleanup_idx", "WHERE status IN ('completed', 'suppressed')"],
    ["outbound_mail_jobs_provider_msg_idx", "WHERE provider_message_id IS NOT NULL"],
    [
      "mail_outbox_cron_due_idx",
      "WHERE status IN ('pending', 'failed') AND terminal_reason IS NULL",
    ],
    ["mail_outbox_cron_lease_idx", "WHERE status = 'processing'"],
    ["sla_policies_org_priority_uq", "WHERE priority IS NOT NULL"],
    ["sla_policies_org_default_uq", "WHERE priority IS NULL"],
    ["csat_surveys_message_idx", "WHERE message_id IS NOT NULL"],
    ["whd_cron_retry_idx", "WHERE status = 'pending'"],
    ["whd_cron_lease_idx", "WHERE status = 'processing'"],
    ["whd_cron_cleanup_idx", "WHERE status IN ('delivered', 'abandoned')"],
    ["backups_cron_active_idx", "WHERE status IN ('running', 'failed')"],
    ["backups_cron_expiry_idx", "WHERE status = 'completed' AND expires_at IS NOT NULL"],
    ["maintenance_tasks_cron_due_idx", "WHERE status = 'pending'"],
  ];

  for (const [idxName, expectedWhere] of requiredPartialIndexes) {
    const ddl = indexSqlByName.get(idxName);
    if (!ddl) {
      fail(`Missing expected partial index "${idxName}" in sqlite_master.`);
    }
    if (!ddl.includes(expectedWhere)) {
      fail(
        `Partial index "${idxName}" predicate mismatch.\n  Expected fragment: ${expectedWhere}\n  Actual DDL:        ${ddl}`,
      );
    }
  }
} finally {
  db.close();
}

console.log(
  `[db:check] OK: ${journal.entries.length} migrations valid, drizzle-kit check passed, double drizzle-kit generate produced 0 drift, 46 relational tables + FTS5 + 32 live partial-index predicates verified.`,
);
