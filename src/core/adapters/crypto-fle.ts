// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import * as z from "zod";
import { WEBHOOK_KINDS, type WebhookKind } from "../../shared/types";
import cryptoFleKernel from "../generated/crypto_fle.mjs";
import type {
  AadTuple as BendAadTuple,
  BlindKind as BendBlindKind,
  FleConfig as BendFleConfig,
  FlePolicyDecision as BendFlePolicyDecision,
  FleSink as BendFleSink,
  MsgVisibility as BendMsgVisibility,
  PayloadValue as BendPayloadValue,
  SearchMode as BendSearchMode,
} from "../generated/types.d.ts";
import {
  AdapterValidationError,
  IdCanonicalizer,
  MAX_ACTIVE_KEYS,
  nonEmptyStringSchema,
  parseStrict,
} from "./marshal";

export const FLE_BLIND_KINDS = ["email_exact_idx", "search_word_token"] as const;
export type FleBlindKind = (typeof FLE_BLIND_KINDS)[number];

export const FLE_MSG_VISIBILITIES = ["external_message", "internal_note"] as const;
export type FleMsgVisibility = (typeof FLE_MSG_VISIBILITIES)[number];

export const FLE_SEARCH_MODES = ["blind_tokens", "metadata_only", "plaintext_fts"] as const;
export type FleSearchMode = (typeof FLE_SEARCH_MODES)[number];

/**
 * Frozen canonical mandatory Field-Level Encryption (FLE) column inventory
 * aligned with Spec 01 §2.3 & Spec 02 §3.3.
 *
 * `isEncryptedCol` is ALWAYS derived from this inventory inside `checkFleWrite`
 * rather than trusting a caller-supplied boolean.
 */
export const FLE_ENCRYPTED_COLUMNS: Readonly<Record<string, readonly string[]>> = Object.freeze({
  customers: Object.freeze(["name", "email", "phone", "notes"] as const),
  customer_identities: Object.freeze(["address"] as const),
  tickets: Object.freeze(["subject", "last_message_preview", "snooze_reason"] as const),
  messages: Object.freeze(["body_text", "body_html"] as const),
  ticket_drafts: Object.freeze(["body"] as const),
  outbound_mail_jobs: Object.freeze(["envelope"] as const),
  csat_surveys: Object.freeze(["comment"] as const),
  webhook_endpoints: Object.freeze(["secret", "config"] as const),
  webhook_deliveries: Object.freeze(["payload"] as const),
});

/**
 * Conditional FLE columns (Spec 01 §2.3): `webhook_endpoints.url` stores
 * credentialed URLs for `slack` / `telegram` endpoints and defaults fail-closed
 * to encrypted unless `webhookKind === "generic"` is explicitly stated.
 */
export const FLE_CONDITIONAL_ENCRYPTED_COLUMNS: Readonly<Record<string, readonly string[]>> =
  Object.freeze({
    webhook_endpoints: Object.freeze(["url"] as const),
  });

const FLE_ENCRYPTED_COLUMN_LOOKUP: ReadonlyMap<string, ReadonlySet<string>> = new Map(
  Object.entries(FLE_ENCRYPTED_COLUMNS).map(([table, cols]) => [table, new Set(cols)]),
);

const FLE_CONDITIONAL_COLUMN_LOOKUP: ReadonlyMap<string, ReadonlySet<string>> = new Map(
  Object.entries(FLE_CONDITIONAL_ENCRYPTED_COLUMNS).map(([table, cols]) => [table, new Set(cols)]),
);

/**
 * Deterministically classifies whether `(tableName, columnName)` is a mandatory
 * FLE-encrypted D1 column per Spec 01 §2.3 & Spec 02 §3.3.
 * For conditional `webhook_endpoints.url`, fails closed (`true`) unless
 * `options.webhookKind === "generic"`.
 */
export function isFleEncryptedColumn(
  tableName: string,
  columnName: string,
  options?: { readonly webhookKind?: WebhookKind },
): boolean {
  const alwaysCols = FLE_ENCRYPTED_COLUMN_LOOKUP.get(tableName);
  if (alwaysCols !== undefined && alwaysCols.has(columnName)) {
    return true;
  }
  const conditionalCols = FLE_CONDITIONAL_COLUMN_LOOKUP.get(tableName);
  if (conditionalCols !== undefined && conditionalCols.has(columnName)) {
    return options?.webhookKind !== "generic";
  }
  return false;
}

export interface FleAadTuple {
  readonly version: string;
  readonly keyId: string;
  readonly organizationId: string;
  readonly tableName: string;
  readonly rowId: string;
  readonly columnName: string;
}

export type FlePayloadValue =
  | { readonly kind: "plaintext_sensitive"; readonly visibility: FleMsgVisibility }
  | { readonly kind: "ciphertext"; readonly keyId: string; readonly aad: FleAadTuple }
  | {
      readonly kind: "blind_token";
      readonly organizationId: string;
      readonly blindKind: FleBlindKind;
    }
  | { readonly kind: "public_metadata" };

/**
 * Mandatory FLE keyring configuration. FLE cannot be disabled at the adapter
 * boundary (`enabled: false` is disallowed at both compile-time and runtime).
 */
export interface FleConfig {
  readonly enabled?: true;
  readonly primaryKeyId: string;
  readonly activeKeys: readonly string[];
}

export type FleSink =
  | {
      readonly sink: "d1_row";
      readonly expectedVersion: string;
      readonly organizationId: string;
      readonly tableName: string;
      readonly rowId: string;
      readonly columnName: string;
      /** Used strictly for conditional `webhook_endpoints.url` (fail-closed if omitted). */
      readonly webhookKind?: WebhookKind;
    }
  | {
      readonly sink: "search_index";
      readonly organizationId: string;
      readonly mode: FleSearchMode;
    }
  | {
      readonly sink: "backup";
      readonly expectedVersion: string;
      readonly organizationId: string;
      readonly tableName: string;
      readonly rowId: string;
      readonly columnName: string;
    }
  | { readonly sink: "ai_prompt"; readonly aiConsent: boolean }
  | { readonly sink: "log" };

export type FlePolicyDecision = "permit" | "reject";

const blindKindSchema = z.enum(FLE_BLIND_KINDS);
const msgVisibilitySchema = z.enum(FLE_MSG_VISIBILITIES);
const searchModeSchema = z.enum(FLE_SEARCH_MODES);
const webhookKindSchema = z.enum(WEBHOOK_KINDS);

const aadTupleSchema: z.ZodType<FleAadTuple> = z
  .object({
    version: nonEmptyStringSchema,
    keyId: nonEmptyStringSchema,
    organizationId: nonEmptyStringSchema,
    tableName: nonEmptyStringSchema,
    rowId: nonEmptyStringSchema,
    columnName: nonEmptyStringSchema,
  })
  .strict();

const payloadValueSchema: z.ZodType<FlePayloadValue> = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("plaintext_sensitive"), visibility: msgVisibilitySchema }).strict(),
  z
    .object({
      kind: z.literal("ciphertext"),
      keyId: nonEmptyStringSchema,
      aad: aadTupleSchema,
    })
    .strict(),
  z
    .object({
      kind: z.literal("blind_token"),
      organizationId: nonEmptyStringSchema,
      blindKind: blindKindSchema,
    })
    .strict(),
  z.object({ kind: z.literal("public_metadata") }).strict(),
]);

const fleConfigSchema: z.ZodType<FleConfig> = z
  .object({
    enabled: z.literal(true).optional(),
    primaryKeyId: nonEmptyStringSchema,
    activeKeys: z.array(nonEmptyStringSchema).min(1).max(MAX_ACTIVE_KEYS),
  })
  .strict()
  .refine((cfg) => cfg.activeKeys.includes(cfg.primaryKeyId), {
    message: "primaryKeyId must be present in activeKeys.",
    path: ["primaryKeyId"],
  });

const fleSinkSchema: z.ZodType<FleSink> = z.discriminatedUnion("sink", [
  z
    .object({
      sink: z.literal("d1_row"),
      expectedVersion: nonEmptyStringSchema,
      organizationId: nonEmptyStringSchema,
      tableName: nonEmptyStringSchema,
      rowId: nonEmptyStringSchema,
      columnName: nonEmptyStringSchema,
      webhookKind: webhookKindSchema.optional(),
    })
    .strict(),
  z
    .object({
      sink: z.literal("search_index"),
      organizationId: nonEmptyStringSchema,
      mode: searchModeSchema,
    })
    .strict(),
  z
    .object({
      sink: z.literal("backup"),
      expectedVersion: nonEmptyStringSchema,
      organizationId: nonEmptyStringSchema,
      tableName: nonEmptyStringSchema,
      rowId: nonEmptyStringSchema,
      columnName: nonEmptyStringSchema,
    })
    .strict(),
  z.object({ sink: z.literal("ai_prompt"), aiConsent: z.boolean() }).strict(),
  z.object({ sink: z.literal("log") }).strict(),
]);

interface FleCanon {
  readonly versions: IdCanonicalizer;
  readonly keyIds: IdCanonicalizer;
  readonly orgIds: IdCanonicalizer;
  readonly tableNames: IdCanonicalizer;
  readonly rowIds: IdCanonicalizer;
  readonly colNames: IdCanonicalizer;
}

function createFleCanon(): FleCanon {
  return {
    versions: new IdCanonicalizer(),
    keyIds: new IdCanonicalizer(),
    orgIds: new IdCanonicalizer(),
    tableNames: new IdCanonicalizer(),
    rowIds: new IdCanonicalizer(),
    colNames: new IdCanonicalizer(),
  };
}

function toBendBlindKind(kind: FleBlindKind): BendBlindKind {
  return kind === "email_exact_idx" ? { $: "EmailExactIdx" } : { $: "SearchWordToken" };
}

function toBendVisibility(vis: FleMsgVisibility): BendMsgVisibility {
  return vis === "external_message" ? { $: "ExternalMessage" } : { $: "InternalNoteMsg" };
}

function toBendSearchMode(mode: FleSearchMode): BendSearchMode {
  switch (mode) {
    case "blind_tokens":
      return { $: "SearchBlindTokens" };
    case "metadata_only":
      return { $: "SearchMetadataOnly" };
    case "plaintext_fts":
      return { $: "SearchPlaintextFts" };
  }
}

function toBendAad(aad: FleAadTuple, c: FleCanon): BendAadTuple {
  return {
    $: "Aad",
    ver: c.versions.intern(aad.version),
    key_id: c.keyIds.intern(aad.keyId),
    org_id: c.orgIds.intern(aad.organizationId),
    table_id: c.tableNames.intern(aad.tableName),
    row_id: c.rowIds.intern(aad.rowId),
    col_id: c.colNames.intern(aad.columnName),
  };
}

function toBendConfig(cfg: FleConfig, c: FleCanon): BendFleConfig {
  return {
    $: "FleEnabled",
    primary_key_id: c.keyIds.intern(cfg.primaryKeyId),
    active_keys: c.keyIds.toBendList(cfg.activeKeys, MAX_ACTIVE_KEYS),
  };
}

function toBendPayload(val: FlePayloadValue, c: FleCanon): BendPayloadValue {
  switch (val.kind) {
    case "plaintext_sensitive":
      return { $: "PlaintextSensitive", msg_vis: toBendVisibility(val.visibility) };
    case "ciphertext":
      return {
        $: "Ciphertext",
        key_id: c.keyIds.intern(val.keyId),
        aad: toBendAad(val.aad, c),
      };
    case "blind_token":
      return {
        $: "BlindToken",
        org_id: c.orgIds.intern(val.organizationId),
        kind: toBendBlindKind(val.blindKind),
      };
    case "public_metadata":
      return { $: "PublicMetadata" };
  }
}

function toBendSink(sink: FleSink, c: FleCanon): BendFleSink {
  switch (sink.sink) {
    case "d1_row": {
      const isEncryptedCol = isFleEncryptedColumn(sink.tableName, sink.columnName, {
        webhookKind: sink.webhookKind,
      });
      return {
        $: "D1RowSink",
        is_encrypted_col: isEncryptedCol,
        expected_ver: c.versions.intern(sink.expectedVersion),
        org_id: c.orgIds.intern(sink.organizationId),
        table_id: c.tableNames.intern(sink.tableName),
        row_id: c.rowIds.intern(sink.rowId),
        col_id: c.colNames.intern(sink.columnName),
      };
    }
    case "search_index":
      return {
        $: "SearchIndexSink",
        org_id: c.orgIds.intern(sink.organizationId),
        mode: toBendSearchMode(sink.mode),
      };
    case "backup":
      return {
        $: "BackupSink",
        expected_ver: c.versions.intern(sink.expectedVersion),
        org_id: c.orgIds.intern(sink.organizationId),
        table_id: c.tableNames.intern(sink.tableName),
        row_id: c.rowIds.intern(sink.rowId),
        col_id: c.colNames.intern(sink.columnName),
      };
    case "ai_prompt":
      return { $: "AiPromptSink", ai_consent: sink.aiConsent };
    case "log":
      return { $: "LogSink" };
  }
}

function fromBendDecision(decision: BendFlePolicyDecision): FlePolicyDecision {
  return decision.$ === "Permit" ? "permit" : "reject";
}

export function checkFleWrite(
  config: FleConfig,
  value: FlePayloadValue,
  sink: FleSink,
): FlePolicyDecision {
  const validConfig = parseStrict(fleConfigSchema, config, "cryptoFle.config");
  const validValue = parseStrict(payloadValueSchema, value, "cryptoFle.value");
  const validSink = parseStrict(fleSinkSchema, sink, "cryptoFle.sink");

  if (validConfig.activeKeys.length === 0) {
    throw new AdapterValidationError("FLE activeKeys keyring must not be empty.");
  }

  const canon = createFleCanon();
  return fromBendDecision(
    cryptoFleKernel.check_write(
      toBendConfig(validConfig, canon),
      toBendPayload(validValue, canon),
      toBendSink(validSink, canon),
    ),
  );
}

export function canDecryptWithKeyring(config: FleConfig, keyId: string): FlePolicyDecision {
  const validConfig = parseStrict(fleConfigSchema, config, "cryptoFle.config");
  const validKeyId = parseStrict(nonEmptyStringSchema, keyId, "cryptoFle.keyId");

  const canon = createFleCanon();
  const bendCfg = toBendConfig(validConfig, canon);
  return fromBendDecision(cryptoFleKernel.can_decrypt(bendCfg, canon.keyIds.intern(validKeyId)));
}

export function aadEquals(a: FleAadTuple, b: FleAadTuple): boolean {
  const validA = parseStrict(aadTupleSchema, a, "cryptoFle.aadA");
  const validB = parseStrict(aadTupleSchema, b, "cryptoFle.aadB");

  const canon = createFleCanon();
  return cryptoFleKernel.aad_eq(toBendAad(validA, canon), toBendAad(validB, canon));
}

export function isKeyInRing(activeKeys: readonly string[], targetKeyId: string): boolean {
  const validKeys = parseStrict(
    z.array(nonEmptyStringSchema).max(MAX_ACTIVE_KEYS),
    activeKeys,
    "cryptoFle.activeKeys",
  );
  const validTarget = parseStrict(nonEmptyStringSchema, targetKeyId, "cryptoFle.targetKeyId");

  const keyIds = new IdCanonicalizer();
  const bendKeys = keyIds.toBendList(validKeys, MAX_ACTIVE_KEYS);
  return cryptoFleKernel.key_in_ring(bendKeys, keyIds.intern(validTarget));
}
