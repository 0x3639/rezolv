// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { spawnSync } from "node:child_process";
import fs from "node:fs";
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
const DEV_VARS_PATH = path.join(ROOT_DIR, ".dev.vars");
const DEV_VARS_LOCAL_EXAMPLE_PATH = path.join(ROOT_DIR, ".dev.vars.local.example");

const UTF8_ENCODER = new TextEncoder();
const HKDF_SALT = UTF8_ENCODER.encode("rezolv:hkdf-salt:v1");
const HKDF_INFO = {
  passwordPepper: "rezolv:password-pepper:v1",
  fleDataPrefix: "rezolv:fle-data:v1:",
  blindIndex: "rezolv:blind-index:v1",
  searchToken: "rezolv:search-token:v1",
};

const PBKDF2_ITERATIONS = 100_000;
const PASSWORD_SALT_BYTES = 16;
const PASSWORD_DK_BYTES = 32;
const FLE_IV_BYTES = 12;
const SEARCH_TOKEN_TRUNCATED_BYTES = 16;
const MAX_SEARCH_UNIQUE_WORDS = 250;
const MIN_SEARCH_WORD_LENGTH = 2;
const MAX_SEARCH_WORD_LENGTH = 64;

const UNICODE_WORD_REGEX = /[\p{L}\p{M}\p{N}]+/gu;
const PUBLIC_WORD_MARK = "\uE000";
const HAS_LETTER_OR_NUMBER_REGEX = /[\p{L}\p{N}]/u;
const HEX_ONLY_REGEX = /^[0-9a-fA-F]+$/;

const BASE64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE64URL_DECODE_TABLE = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE64URL_ALPHABET.length; i++) {
  BASE64URL_DECODE_TABLE[BASE64URL_ALPHABET.charCodeAt(i)] = i;
}

const BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

const SEED_ORG_ID = "org_rezolv_local_0001";
const SEED_OWNER_USER_ID = "usr_rezolv_admin_0001";
const SEED_OWNER_EMAIL = "admin@rezolv.help";
const SEED_OWNER_PASSWORD = "RezolvLocalDev!2026";
const SEED_INBOX_ID = "inb_rezolv_support_01";
const SEED_SLA_POLICY_ID = "slp_rezolv_default_01";

function encodeBase64Url(bytes) {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out +=
      BASE64URL_ALPHABET[(n >>> 18) & 63] +
      BASE64URL_ALPHABET[(n >>> 12) & 63] +
      BASE64URL_ALPHABET[(n >>> 6) & 63] +
      BASE64URL_ALPHABET[n & 63];
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = bytes[i] << 16;
    out += BASE64URL_ALPHABET[(n >>> 18) & 63] + BASE64URL_ALPHABET[(n >>> 12) & 63];
  } else if (rem === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out +=
      BASE64URL_ALPHABET[(n >>> 18) & 63] +
      BASE64URL_ALPHABET[(n >>> 12) & 63] +
      BASE64URL_ALPHABET[(n >>> 6) & 63];
  }
  return out;
}

function decodeBase64UrlChar(input, index) {
  const code = input.charCodeAt(index);
  if (code >= 128 || BASE64URL_DECODE_TABLE[code] < 0) {
    throw new RangeError("Invalid base64url character.");
  }
  return BASE64URL_DECODE_TABLE[code];
}

function decodeBase64Url(input) {
  const len = input.length;
  const rem = len % 4;
  if (rem === 1) {
    throw new RangeError("Invalid base64url length.");
  }
  if (len === 0) {
    return new Uint8Array(0);
  }
  const fullGroups = (len - rem) / 4;
  const out = new Uint8Array(fullGroups * 3 + (rem === 0 ? 0 : rem - 1));
  let inIdx = 0;
  let outIdx = 0;

  for (let g = 0; g < fullGroups; g++) {
    const c0 = decodeBase64UrlChar(input, inIdx++);
    const c1 = decodeBase64UrlChar(input, inIdx++);
    const c2 = decodeBase64UrlChar(input, inIdx++);
    const c3 = decodeBase64UrlChar(input, inIdx++);
    const n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[outIdx++] = (n >>> 16) & 0xff;
    out[outIdx++] = (n >>> 8) & 0xff;
    out[outIdx++] = n & 0xff;
  }
  if (rem === 2) {
    const c0 = decodeBase64UrlChar(input, inIdx++);
    const c1 = decodeBase64UrlChar(input, inIdx++);
    out[outIdx++] = (c0 << 2) | (c1 >>> 4);
  } else if (rem === 3) {
    const c0 = decodeBase64UrlChar(input, inIdx++);
    const c1 = decodeBase64UrlChar(input, inIdx++);
    const c2 = decodeBase64UrlChar(input, inIdx++);
    out[outIdx++] = (c0 << 2) | (c1 >>> 4);
    out[outIdx++] = ((c1 & 0x0f) << 4) | (c2 >>> 2);
  }
  return out;
}

function decodeHex(input) {
  if (input.length % 2 !== 0) {
    throw new RangeError("Invalid hex length.");
  }
  const out = new Uint8Array(input.length / 2);
  for (let i = 0; i < input.length; i += 2) {
    out[i / 2] = Number.parseInt(input.slice(i, i + 2), 16);
  }
  return out;
}

function encodeBase32(bytes) {
  if (bytes.length === 0) {
    return "";
  }
  let out = "";
  let bits = 0;
  let value = 0;
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32_ALPHABET[(value >>> bits) & 31];
    }
    value &= (1 << bits) - 1;
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

function parseDevVarsFile(filePath) {
  const vars = {};
  if (!fs.existsSync(filePath)) {
    return vars;
  }
  const lines = fs.readFileSync(filePath, "utf8").split(/\r?\n/);
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) {
      continue;
    }
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const key = trimmed.slice(0, eqIdx).trim();
    let value = trimmed.slice(eqIdx + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    vars[key] = value;
  }
  return vars;
}

function loadLocalSeedEnv() {
  const defaults = parseDevVarsFile(DEV_VARS_LOCAL_EXAMPLE_PATH);
  const localOverrides = parseDevVarsFile(DEV_VARS_PATH);
  return {
    AUTH_SECRET: process.env.AUTH_SECRET || localOverrides.AUTH_SECRET || defaults.AUTH_SECRET,
    ENCRYPTION_KEYS:
      process.env.ENCRYPTION_KEYS || localOverrides.ENCRYPTION_KEYS || defaults.ENCRYPTION_KEYS,
    SEARCH_ENCRYPTION_MODE:
      process.env.SEARCH_ENCRYPTION_MODE ||
      localOverrides.SEARCH_ENCRYPTION_MODE ||
      defaults.SEARCH_ENCRYPTION_MODE ||
      "blind_tokens",
  };
}

function runWranglerD1(extraArgs, extraEnv = process.env) {
  const localWranglerBin = path.join(ROOT_DIR, "node_modules", "wrangler", "bin", "wrangler.js");
  const useLocalBin = fs.existsSync(localWranglerBin);
  const cmd = useLocalBin ? process.execPath : process.platform === "win32" ? "npx.cmd" : "npx";
  const args = useLocalBin
    ? [localWranglerBin, "d1", "execute", "DB", "--local", ...extraArgs]
    : ["wrangler", "d1", "execute", "DB", "--local", ...extraArgs];

  return spawnSync(cmd, args, {
    cwd: ROOT_DIR,
    encoding: "utf8",
    env: { ...extraEnv, CI: "true" },
  });
}

function checkAlreadyBootstrapped(execEnv) {
  const res = runWranglerD1(
    ["--json", "--command", "SELECT id FROM system_state WHERE id = 1 LIMIT 1"],
    execEnv,
  );
  if (res.error) {
    throw new Error(`Failed to execute wrangler d1 execute: ${res.error.message}`);
  }
  if (res.status !== 0) {
    const stderr = (res.stderr || res.stdout || "").trim();
    if (stderr.includes("no such table: system_state")) {
      throw new Error(
        'Local D1 database has not been migrated yet. Run "npm run db:migrate:local" or "npm run db:reset:local" first.',
      );
    }
    throw new Error(`wrangler d1 execute check failed (status ${res.status}):\n${stderr}`);
  }

  const raw = res.stdout || "";
  const start = raw.indexOf("[");
  const end = raw.lastIndexOf("]");
  if (start < 0 || end < start) {
    throw new Error(`Unexpected JSON output from wrangler d1 execute:\n${raw}`);
  }
  const parsed = JSON.parse(raw.slice(start, end + 1));
  const rows = parsed?.[0]?.results ?? [];
  return rows.length > 0;
}

async function createSeedCrypto(seedEnv) {
  if (!seedEnv.AUTH_SECRET) {
    throw new Error(
      "AUTH_SECRET is missing (checked env, .dev.vars, and .dev.vars.local.example).",
    );
  }
  if (!seedEnv.ENCRYPTION_KEYS) {
    throw new Error(
      "ENCRYPTION_KEYS is missing (checked env, .dev.vars, and .dev.vars.local.example).",
    );
  }

  const authBytes = HEX_ONLY_REGEX.test(seedEnv.AUTH_SECRET)
    ? decodeHex(seedEnv.AUTH_SECRET)
    : decodeBase64Url(seedEnv.AUTH_SECRET);
  if (authBytes.byteLength < 32) {
    throw new Error("AUTH_SECRET must decode to at least 32 bytes.");
  }

  const keyringJson = JSON.parse(seedEnv.ENCRYPTION_KEYS);
  const activeKeyId = keyringJson.active;
  const activeKeyEncoded = keyringJson.keys?.[activeKeyId];
  if (typeof activeKeyId !== "string" || typeof activeKeyEncoded !== "string") {
    throw new Error("ENCRYPTION_KEYS must contain a valid active key.");
  }
  const encKeyBytes = decodeBase64Url(activeKeyEncoded);
  if (encKeyBytes.byteLength !== 32) {
    throw new Error("ENCRYPTION_KEYS active key must decode to exactly 32 bytes.");
  }

  const authHkdfKey = await crypto.subtle.importKey("raw", authBytes, "HKDF", false, ["deriveKey"]);
  const encHkdfKey = await crypto.subtle.importKey("raw", encKeyBytes, "HKDF", false, [
    "deriveKey",
  ]);

  const passwordPepperKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: HKDF_SALT,
      info: UTF8_ENCODER.encode(HKDF_INFO.passwordPepper),
    },
    authHkdfKey,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    false,
    ["sign"],
  );

  const fleDataKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: HKDF_SALT,
      info: UTF8_ENCODER.encode(`${HKDF_INFO.fleDataPrefix}${SEED_ORG_ID}`),
    },
    encHkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );

  const blindIndexKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: HKDF_SALT,
      info: UTF8_ENCODER.encode(HKDF_INFO.blindIndex),
    },
    encHkdfKey,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    false,
    ["sign"],
  );

  const searchTokenKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: HKDF_SALT,
      info: UTF8_ENCODER.encode(HKDF_INFO.searchToken),
    },
    encHkdfKey,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    false,
    ["sign"],
  );

  async function hashPassword(password) {
    const normalized = password.normalize("NFKC");
    const salt = new Uint8Array(PASSWORD_SALT_BYTES);
    crypto.getRandomValues(salt);
    const peppered = await crypto.subtle.sign(
      "HMAC",
      passwordPepperKey,
      UTF8_ENCODER.encode(normalized),
    );
    const pbkdf2Base = await crypto.subtle.importKey("raw", peppered, "PBKDF2", false, [
      "deriveBits",
    ]);
    const dk = new Uint8Array(
      await crypto.subtle.deriveBits(
        {
          name: "PBKDF2",
          hash: "SHA-256",
          salt,
          iterations: PBKDF2_ITERATIONS,
        },
        pbkdf2Base,
        PASSWORD_DK_BYTES * 8,
      ),
    );
    return `$pbkdf2-sha256$v=1$i=${PBKDF2_ITERATIONS}$${encodeBase64Url(salt)}$${encodeBase64Url(dk)}`;
  }

  async function encryptField(tableName, rowId, columnName, plaintext) {
    if (plaintext === null || plaintext === undefined) {
      return null;
    }
    const aad = UTF8_ENCODER.encode(
      JSON.stringify(["v1", activeKeyId, SEED_ORG_ID, tableName, rowId, columnName]),
    );
    const iv = new Uint8Array(FLE_IV_BYTES);
    crypto.getRandomValues(iv);
    const ctBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
      fleDataKey,
      UTF8_ENCODER.encode(plaintext),
    );
    return `enc:v1:${activeKeyId}:${encodeBase64Url(iv)}:${encodeBase64Url(new Uint8Array(ctBuf))}`;
  }

  async function computeBlindIndex(tableName, columnName, value) {
    const normalized = value.trim().normalize("NFKC").toLowerCase();
    const payload = UTF8_ENCODER.encode(
      JSON.stringify([SEED_ORG_ID, tableName, columnName, normalized]),
    );
    const mac = new Uint8Array(await crypto.subtle.sign("HMAC", blindIndexKey, payload));
    return encodeBase64Url(mac);
  }

  async function indexSearchContent(mode, texts) {
    if (mode === "metadata_only") {
      return "";
    }
    const seen = new Set();
    for (const text of texts) {
      if (typeof text !== "string" || text.length === 0) {
        continue;
      }
      const normalized = text.normalize("NFKC").toLowerCase();
      for (const match of normalized.matchAll(UNICODE_WORD_REGEX)) {
        const word = match[0];
        if (
          word.length >= MIN_SEARCH_WORD_LENGTH &&
          word.length <= MAX_SEARCH_WORD_LENGTH &&
          HAS_LETTER_OR_NUMBER_REGEX.test(word)
        ) {
          seen.add(PUBLIC_WORD_MARK + word); // No seeded message is an internal note.
          if (seen.size >= MAX_SEARCH_UNIQUE_WORDS) {
            break;
          }
        }
      }
      if (seen.size >= MAX_SEARCH_UNIQUE_WORDS) {
        break;
      }
    }
    const words = [...seen];
    if (words.length === 0) {
      return "";
    }
    if (mode === "plaintext_fts") {
      return words.join(" ");
    }
    const tokens = [];
    for (const word of words) {
      const payload = UTF8_ENCODER.encode(JSON.stringify([SEED_ORG_ID, word]));
      const mac = new Uint8Array(await crypto.subtle.sign("HMAC", searchTokenKey, payload));
      tokens.push(encodeBase32(mac.subarray(0, SEARCH_TOKEN_TRUNCATED_BYTES)));
    }
    return tokens.join(" ");
  }

  return {
    activeKeyId,
    hashPassword,
    encryptField,
    computeBlindIndex,
    indexSearchContent,
  };
}

function sqlVal(value) {
  if (value === null || value === undefined) {
    return "NULL";
  }
  if (typeof value === "number") {
    return String(value);
  }
  return `'${String(value).replaceAll("'", "''")}'`;
}

function buildInsert(table, columns, values) {
  return `INSERT INTO ${table} (${columns.join(", ")}) VALUES (${values.map(sqlVal).join(", ")});`;
}

async function generateSeedSql(seedEnv) {
  const seedCrypto = await createSeedCrypto(seedEnv);
  const searchMode =
    seedEnv.SEARCH_ENCRYPTION_MODE === "metadata_only" ||
    seedEnv.SEARCH_ENCRYPTION_MODE === "plaintext_fts"
      ? seedEnv.SEARCH_ENCRYPTION_MODE
      : "blind_tokens";

  const nowMs = Date.now();
  const hourMs = 3_600_000;
  const dayMs = 86_400_000;
  const statements = [];

  // 1. Organization & Single Mode bootstrap lock (system_state id = 1)
  statements.push(
    buildInsert(
      "organizations",
      ["id", "name", "slug", "support_email", "next_ticket_number", "created_at", "updated_at"],
      [SEED_ORG_ID, "Rezolv", "rezolv", "support@rezolv.help", 1004, nowMs - 2 * dayMs, nowMs],
    ),
  );

  statements.push(
    buildInsert(
      "system_state",
      ["id", "bootstrapped_at", "primary_org_id", "deployment_hosts", "updated_at"],
      [
        1,
        nowMs - 2 * dayMs,
        SEED_ORG_ID,
        JSON.stringify(["rezolv.help", "localhost", "127.0.0.1"]),
        nowMs,
      ],
    ),
  );

  // 2. Owner user & membership
  const passwordHash = await seedCrypto.hashPassword(SEED_OWNER_PASSWORD);
  statements.push(
    buildInsert(
      "users",
      [
        "id",
        "email",
        "name",
        "password_hash",
        "avatar_url",
        "disabled_at",
        "last_login_at",
        "created_at",
        "updated_at",
      ],
      [
        SEED_OWNER_USER_ID,
        SEED_OWNER_EMAIL,
        "Rezolv Admin",
        passwordHash,
        null,
        null,
        null,
        nowMs - 2 * dayMs,
        nowMs,
      ],
    ),
  );

  statements.push(
    buildInsert(
      "organization_memberships",
      ["organization_id", "user_id", "role", "disabled_at", "created_at"],
      [SEED_ORG_ID, SEED_OWNER_USER_ID, "owner", null, nowMs - 2 * dayMs],
    ),
  );

  // 3. Default inbox
  statements.push(
    buildInsert(
      "inboxes",
      [
        "id",
        "organization_id",
        "name",
        "email_address",
        "provider",
        "is_default",
        "disabled_at",
        "created_at",
        "updated_at",
      ],
      [
        SEED_INBOX_ID,
        SEED_ORG_ID,
        "Support",
        "support@rezolv.help",
        "cloudflare",
        1,
        null,
        nowMs - 2 * dayMs,
        nowMs,
      ],
    ),
  );

  // 4. Sample SLA policy (default org policy: priority IS NULL)
  statements.push(
    buildInsert(
      "sla_policies",
      [
        "id",
        "organization_id",
        "name",
        "priority",
        "first_response_minutes",
        "resolution_minutes",
        "enabled",
        "created_at",
        "updated_at",
      ],
      [
        SEED_SLA_POLICY_ID,
        SEED_ORG_ID,
        "Standard Support SLA",
        null,
        60,
        1440,
        1,
        nowMs - 2 * dayMs,
        nowMs,
      ],
    ),
  );

  // 5. Two FLE-encrypted customers + primary identities
  const seedCustomers = [
    {
      id: "cus_rezolv_seed_0001",
      identityId: "cid_rezolv_seed_0001",
      name: "Maya Lin",
      email: "maya.lin@acme.example",
      company: "Acme Cloud",
      phone: "+1-555-0101",
      notes: "Enterprise onboarding contact for Cloudflare Email Routing.",
      lastContactedAt: nowMs - 2 * hourMs,
    },
    {
      id: "cus_rezolv_seed_0002",
      identityId: "cid_rezolv_seed_0002",
      name: "Devon Patel",
      email: "devon.patel@northstar.example",
      company: "Northstar Labs",
      phone: "+1-555-0102",
      notes: "API reporting & MCP integration lead.",
      lastContactedAt: nowMs - 4 * hourMs,
    },
  ];

  for (const cust of seedCustomers) {
    const [encName, encEmail, encPhone, encNotes, emailBlindIdx, encIdentityAddr, identBlindIdx] =
      await Promise.all([
        seedCrypto.encryptField("customers", cust.id, "name", cust.name),
        seedCrypto.encryptField("customers", cust.id, "email", cust.email),
        seedCrypto.encryptField("customers", cust.id, "phone", cust.phone),
        seedCrypto.encryptField("customers", cust.id, "notes", cust.notes),
        seedCrypto.computeBlindIndex("customers", "email", cust.email),
        seedCrypto.encryptField("customer_identities", cust.identityId, "address", cust.email),
        seedCrypto.computeBlindIndex("customer_identities", "address", cust.email),
      ]);

    statements.push(
      buildInsert(
        "customers",
        [
          "id",
          "organization_id",
          "name",
          "email",
          "primary_email_blind_idx",
          "company",
          "phone",
          "notes",
          "normalized_search",
          "enc_key_version",
          "last_contacted_at",
          "created_at",
          "updated_at",
        ],
        [
          cust.id,
          SEED_ORG_ID,
          encName,
          encEmail,
          emailBlindIdx,
          cust.company,
          encPhone,
          encNotes,
          "",
          seedCrypto.activeKeyId,
          cust.lastContactedAt,
          nowMs - dayMs,
          nowMs,
        ],
      ),
    );

    statements.push(
      buildInsert(
        "customer_identities",
        [
          "id",
          "organization_id",
          "customer_id",
          "kind",
          "address",
          "address_blind_idx",
          "is_primary",
          "source",
          "enc_key_version",
          "created_at",
          "updated_at",
        ],
        [
          cust.identityId,
          SEED_ORG_ID,
          cust.id,
          "email",
          encIdentityAddr,
          identBlindIdx,
          1,
          "manual",
          seedCrypto.activeKeyId,
          nowMs - dayMs,
          nowMs,
        ],
      ),
    );
  }

  // 6. Three FLE-encrypted tickets with messages + blind-token FTS5 rows
  const seedTickets = [
    {
      id: "tkt_rezolv_seed_1001",
      number: 1001,
      customerId: "cus_rezolv_seed_0001",
      subject: "Unable to verify custom DKIM selector for outbound mail",
      status: "open",
      priority: "high",
      assignedUserId: SEED_OWNER_USER_ID,
      slaState: "ok",
      firstResponseDueAt: nowMs + 45 * 60_000,
      resolutionDueAt: nowMs + 22 * hourMs,
      firstResponseAt: null,
      nextSlaDueAt: nowMs + 45 * 60_000,
      nextSlaKind: "first_response",
      createdAt: nowMs - 3 * hourMs,
      updatedAt: nowMs - 2 * hourMs,
      messages: [
        {
          id: "msg_rezolv_seed_1001a",
          authorType: "customer",
          authorUserId: null,
          authorCustomerId: "cus_rezolv_seed_0001",
          kind: "message",
          bodyFormat: "plain",
          bodyText:
            "Hi Rezolv team, we enabled Cloudflare Email Sending on our domain, but the cf-bounce DKIM check still reports pending propagation. Can you confirm the expected DNS host?",
          bodyHtml: null,
          deliveryStatus: "received",
          createdAt: nowMs - 2 * hourMs,
        },
      ],
    },
    {
      id: "tkt_rezolv_seed_1002",
      number: 1002,
      customerId: "cus_rezolv_seed_0002",
      subject: "API key scope question for read-only reporting",
      status: "waiting_customer",
      priority: "normal",
      assignedUserId: SEED_OWNER_USER_ID,
      slaState: "ok",
      firstResponseDueAt: nowMs - 5 * hourMs,
      resolutionDueAt: nowMs + 18 * hourMs,
      firstResponseAt: nowMs - 4 * hourMs,
      nextSlaDueAt: nowMs + 18 * hourMs,
      nextSlaKind: "resolution",
      createdAt: nowMs - 6 * hourMs,
      updatedAt: nowMs - 4 * hourMs,
      messages: [
        {
          id: "msg_rezolv_seed_1002a",
          authorType: "customer",
          authorUserId: null,
          authorCustomerId: "cus_rezolv_seed_0002",
          kind: "message",
          bodyFormat: "plain",
          bodyText:
            "Which API key scopes should we grant for our nightly BI job that queries /api/v1/reports and read-only MCP endpoints?",
          bodyHtml: null,
          deliveryStatus: "received",
          createdAt: nowMs - 6 * hourMs,
        },
        {
          id: "msg_rezolv_seed_1002b",
          authorType: "agent",
          authorUserId: SEED_OWNER_USER_ID,
          authorCustomerId: null,
          kind: "message",
          bodyFormat: "html",
          bodyText:
            "Assign reports:read for /api/v1/reports and mcp:read for the read-only JSON-RPC MCP endpoint. Both scopes remain strictly read-only.",
          bodyHtml:
            "<p>Assign <code>reports:read</code> for <code>/api/v1/reports</code> and <code>mcp:read</code> for the read-only JSON-RPC MCP endpoint. Both scopes remain strictly read-only.</p>",
          deliveryStatus: "sent",
          createdAt: nowMs - 4 * hourMs,
        },
      ],
    },
    {
      id: "tkt_rezolv_seed_1003",
      number: 1003,
      customerId: "cus_rezolv_seed_0001",
      subject: "Attachment download returning 404 after R2 bucket rename",
      status: "open",
      priority: "urgent",
      assignedUserId: null,
      slaState: "due_soon",
      firstResponseDueAt: nowMs + 10 * 60_000,
      resolutionDueAt: nowMs + 12 * hourMs,
      firstResponseAt: null,
      nextSlaDueAt: nowMs + 10 * 60_000,
      nextSlaKind: "first_response",
      createdAt: nowMs - hourMs,
      updatedAt: nowMs - 30 * 60_000,
      messages: [
        {
          id: "msg_rezolv_seed_1003a",
          authorType: "customer",
          authorUserId: null,
          authorCustomerId: "cus_rezolv_seed_0001",
          kind: "message",
          bodyFormat: "plain",
          bodyText:
            "After updating our staging wrangler.jsonc ATTACHMENTS binding to a fresh bucket, older ticket attachments return 404. Do we need to copy existing R2 objects with SSE-C headers?",
          bodyHtml: null,
          deliveryStatus: "received",
          createdAt: nowMs - 30 * 60_000,
        },
      ],
    },
  ];

  for (const ticket of seedTickets) {
    const lastMessage = ticket.messages[ticket.messages.length - 1];
    const preview = lastMessage.bodyText.slice(0, 160);
    const lastCustomerMsg = [...ticket.messages].reverse().find((m) => m.authorType === "customer");
    const lastAgentMsg = [...ticket.messages].reverse().find((m) => m.authorType === "agent");

    const [encSubject, encPreview] = await Promise.all([
      seedCrypto.encryptField("tickets", ticket.id, "subject", ticket.subject),
      seedCrypto.encryptField("tickets", ticket.id, "last_message_preview", preview),
    ]);

    statements.push(
      buildInsert(
        "tickets",
        [
          "id",
          "organization_id",
          "number",
          "customer_id",
          "inbox_id",
          "subject",
          "status",
          "priority",
          "assigned_user_id",
          "assigned_team_id",
          "normalized_search",
          "last_message_preview",
          "enc_key_version",
          "message_count",
          "last_customer_reply_at",
          "last_agent_reply_at",
          "last_reply_at",
          "waiting_since",
          "resolved_at",
          "closed_at",
          "version",
          "sla_policy_id",
          "first_response_due_at",
          "resolution_due_at",
          "first_response_at",
          "next_sla_due_at",
          "next_sla_kind",
          "sla_state",
          "sla_breach_notified_at",
          "snoozed_until",
          "snooze_started_at",
          "snooze_reason",
          "snoozed_total_ms",
          "created_at",
          "updated_at",
        ],
        [
          ticket.id,
          SEED_ORG_ID,
          ticket.number,
          ticket.customerId,
          SEED_INBOX_ID,
          encSubject,
          ticket.status,
          ticket.priority,
          ticket.assignedUserId,
          null,
          "",
          encPreview,
          seedCrypto.activeKeyId,
          ticket.messages.length,
          lastCustomerMsg?.createdAt ?? null,
          lastAgentMsg?.createdAt ?? null,
          lastMessage.createdAt,
          ticket.status === "waiting_customer" ? lastMessage.createdAt : null,
          null,
          null,
          1,
          SEED_SLA_POLICY_ID,
          ticket.firstResponseDueAt,
          ticket.resolutionDueAt,
          ticket.firstResponseAt,
          ticket.nextSlaDueAt,
          ticket.nextSlaKind,
          ticket.slaState,
          null,
          null,
          null,
          null,
          0,
          ticket.createdAt,
          ticket.updatedAt,
        ],
      ),
    );

    for (const msg of ticket.messages) {
      const [encBodyText, encBodyHtml] = await Promise.all([
        seedCrypto.encryptField("messages", msg.id, "body_text", msg.bodyText),
        seedCrypto.encryptField("messages", msg.id, "body_html", msg.bodyHtml),
      ]);

      statements.push(
        buildInsert(
          "messages",
          [
            "id",
            "organization_id",
            "ticket_id",
            "author_type",
            "author_user_id",
            "author_customer_id",
            "kind",
            "body_format",
            "body_text",
            "body_html",
            "normalized_search",
            "enc_key_version",
            "provider_message_id",
            "client_message_id",
            "rfc_message_id",
            "delivery_status",
            "created_at",
          ],
          [
            msg.id,
            SEED_ORG_ID,
            ticket.id,
            msg.authorType,
            msg.authorUserId,
            msg.authorCustomerId,
            msg.kind,
            msg.bodyFormat,
            encBodyText,
            encBodyHtml,
            "",
            seedCrypto.activeKeyId,
            null,
            null,
            null,
            msg.deliveryStatus,
            msg.createdAt,
          ],
        ),
      );
    }

    // Blind-token FTS5 search row matching src/repos/search.ts
    const searchContent = await seedCrypto.indexSearchContent(searchMode, [
      ticket.subject,
      ...ticket.messages.map((m) => m.bodyText),
    ]);
    if (searchContent.length > 0) {
      statements.push(
        buildInsert(
          "ticket_search_rowid_map",
          ["organization_id", "ticket_id"],
          [SEED_ORG_ID, ticket.id],
        ),
      );
      statements.push(
        `INSERT INTO ticket_search_fts (rowid, organization_id, ticket_id, content) VALUES (last_insert_rowid(), ${sqlVal(SEED_ORG_ID)}, ${sqlVal(ticket.id)}, ${sqlVal(searchContent)});`,
      );
    }
  }

  // 7. Published KB article
  statements.push(
    buildInsert(
      "kb_articles",
      [
        "id",
        "organization_id",
        "title",
        "slug",
        "category",
        "body_format",
        "body",
        "status",
        "version",
        "published_at",
        "created_by_user_id",
        "created_at",
        "updated_at",
      ],
      [
        "kb_rezolv_seed_0001",
        SEED_ORG_ID,
        "Getting Started with Rezolv Email Routing",
        "getting-started-email-routing",
        "Setup",
        "html",
        "<p>Rezolv connects directly to <strong>Cloudflare Email Routing</strong> for inbound tickets and <strong>Cloudflare Email Sending</strong> for outbound replies.</p><ul><li>Enable Email Routing for your domain and point <code>support@rezolv.help</code> to the Rezolv Worker.</li><li>Run <code>npx wrangler email sending enable rezolv.help</code> to publish <code>cf-bounce</code> SPF, MX, and DKIM records.</li><li>Create a queue subscription on <code>rezolv-email-events</code> for real-time bounce and delivery telemetry.</li></ul>",
        "published",
        1,
        nowMs - dayMs,
        SEED_OWNER_USER_ID,
        nowMs - dayMs,
        nowMs - dayMs,
      ],
    ),
  );

  // 8. Saved reply
  statements.push(
    buildInsert(
      "saved_replies",
      [
        "id",
        "organization_id",
        "name",
        "content",
        "category",
        "created_by_user_id",
        "created_at",
        "updated_at",
      ],
      [
        "rpl_rezolv_seed_0001",
        SEED_ORG_ID,
        "DNS Verification Checklist",
        "Hi there,\n\nThanks for reaching out! Please confirm that your MX records and cf-bounce SPF/DKIM records have finished propagating, then click Re-check in Settings -> Mail Delivery.\n\nBest,\nRezolv Support",
        "Email Setup",
        SEED_OWNER_USER_ID,
        nowMs - dayMs,
        nowMs - dayMs,
      ],
    ),
  );

  return `${statements.join("\n")}\n`;
}

async function main() {
  const ca = withFallbackCaEnv(process.env);
  try {
    if (checkAlreadyBootstrapped(ca.env)) {
      console.log(
        "[db:seed:local] Database already bootstrapped (system_state.id = 1 exists); skipping seed.",
      );
      return;
    }

    const seedEnv = loadLocalSeedEnv();
    const sql = await generateSeedSql(seedEnv);
    const tempSqlPath = path.join(
      os.tmpdir(),
      `rezolv-seed-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}.sql`,
    );

    try {
      fs.writeFileSync(tempSqlPath, sql, { encoding: "utf8", mode: 0o600 });
      const res = runWranglerD1(["--file", tempSqlPath], ca.env);
      if (res.error) {
        throw new Error(`Failed to execute wrangler d1 seed file: ${res.error.message}`);
      }
      if (res.status !== 0) {
        const output = `${res.stdout ?? ""}\n${res.stderr ?? ""}`.trim();
        throw new Error(`wrangler d1 execute --file failed (status ${res.status}):\n${output}`);
      }
    } finally {
      fs.rmSync(tempSqlPath, { force: true });
    }

    console.log(
      `[db:seed:local] OK: Seeded local D1 (org=rezolv, owner=${SEED_OWNER_EMAIL}, inbox=support@rezolv.help, 1 SLA policy, 2 FLE customers, 3 FLE tickets + blind-token FTS5, 1 KB article, 1 saved reply).`,
    );
  } finally {
    ca.cleanup();
  }
}

main().catch((err) => {
  console.error(`[db:seed:local] FAIL: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
