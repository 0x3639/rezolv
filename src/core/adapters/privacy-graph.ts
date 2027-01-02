// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import * as z from "zod";
import privacyGraphKernel from "../generated/privacy_graph.mjs";
import type {
  AttachmentRow as BendAttachmentRow,
  AutoRunRow as BendAutoRunRow,
  BendList,
  BendMaybe,
  CsatRow as BendCsatRow,
  CustomerRow as BendCustomerRow,
  IdentityRow as BendIdentityRow,
  MessageRow as BendMessageRow,
  OutboundJobRow as BendOutboundJobRow,
  TicketRow as BendTicketRow,
  WorkspaceDb as BendWorkspaceDb,
} from "../generated/types.d.ts";
import {
  AdapterValidationError,
  fromBendList,
  fromBendMaybe,
  IdCanonicalizer,
  MAX_D1_CHUNK_INPUT,
  MAX_D1_PARAMS,
  MAX_PRIVACY_ROWS,
  nonEmptyStringSchema,
  parseStrict,
  toBendList,
  toBendMaybe,
  u32Schema,
} from "./marshal";

export interface PrivacyCustomerRow {
  readonly id: string;
  readonly email: string;
  readonly internalNotes: string | null;
}

export interface PrivacyIdentityRow {
  readonly id: string;
  readonly customerId: string;
  readonly addressIdx: string;
  readonly isPrimary: boolean;
}

export interface PrivacyTicketRow {
  readonly id: string;
  readonly customerId: string;
}

export interface PrivacyMessageRow {
  readonly id: string;
  readonly ticketId: string;
  readonly isInternalNote: boolean;
  readonly body: string;
}

export interface PrivacyCsatRow {
  readonly id: string;
  readonly ticketId: string;
  readonly customerId: string;
  readonly score: number;
}

export interface PrivacyAutoRunRow {
  readonly id: string;
  readonly ticketId: string;
}

export interface PrivacyAttachmentRow {
  readonly id: string;
  readonly messageId: string;
  readonly ticketId: string;
  readonly r2ObjectKey: string;
}

export interface PrivacyOutboundJobRow {
  readonly id: string;
  readonly signedEnvelope: string | null;
}

export interface PrivacyWorkspaceDb {
  readonly customers: readonly PrivacyCustomerRow[];
  readonly identities: readonly PrivacyIdentityRow[];
  readonly tickets: readonly PrivacyTicketRow[];
  readonly messages: readonly PrivacyMessageRow[];
  readonly csatSurveys: readonly PrivacyCsatRow[];
  readonly automationRuns: readonly PrivacyAutoRunRow[];
  readonly attachments: readonly PrivacyAttachmentRow[];
  readonly outboundJobs: readonly PrivacyOutboundJobRow[];
}

export interface DsarCustomerProjection {
  readonly id: string;
  readonly email: string;
}

export interface DsarMessageProjection {
  readonly id: string;
  readonly ticketId: string;
  readonly body: string;
}

export interface DsarAttachmentProjection {
  readonly id: string;
  readonly messageId: string;
  readonly ticketId: string;
}

export interface CustomerMergePlan {
  readonly db: PrivacyWorkspaceDb;
  readonly remainingSourceRefs: number;
  readonly targetPrimaryIdentityCount: number;
}

export interface TicketErasurePlan {
  readonly db: PrivacyWorkspaceDb;
  readonly remainingTicketRefs: number;
}

/** The ids of each row type, and all opaque text, are numbered independently. */
type Domain =
  | "customer"
  | "identity"
  | "ticket"
  | "message"
  | "csat"
  | "autoRun"
  | "attachment"
  | "outboundJob"
  | "text";

class GraphCanon {
  private readonly domains = new Map<Domain, IdCanonicalizer>();

  of(domain: Domain): IdCanonicalizer {
    let canon = this.domains.get(domain);
    if (!canon) {
      canon = new IdCanonicalizer();
      this.domains.set(domain, canon);
    }
    return canon;
  }
}

type FieldKind = Domain | "nullableText" | "boolean" | "u32";

const FIELD_SCHEMAS: Partial<Record<FieldKind, z.ZodTypeAny>> = {
  text: z.string(),
  nullableText: z.string().nullable(),
  boolean: z.boolean(),
  u32: u32Schema,
};

interface RowCodec<Row, BendRow> {
  readonly schema: z.ZodType<Row>;
  readonly listSchema: z.ZodType<Row[]>;
  toBend(row: Row, canon: GraphCanon): BendRow;
  listToBend(rows: readonly Row[], canon: GraphCanon): BendList<BendRow>;
  listFromBend(list: BendList<BendRow>, canon: GraphCanon): Row[];
}

/** Derives validation and both conversions of a row type from its field list. */
function rowCodec<Row extends object, BendRow extends { readonly $: string }>(
  tag: BendRow["$"],
  fields: { readonly [K in keyof Row]-?: readonly [Exclude<keyof BendRow, "$">, FieldKind] },
): RowCodec<Row, BendRow> {
  const entries = Object.entries(fields) as [string, readonly [string, FieldKind]][];
  const schema = z
    .object(
      Object.fromEntries(
        entries.map(([name, [, kind]]) => [name, FIELD_SCHEMAS[kind] ?? nonEmptyStringSchema]),
      ),
    )
    .strict() as unknown as z.ZodType<Row>;

  const toBend = (row: Row, canon: GraphCanon): BendRow => {
    const out: Record<string, unknown> = { $: tag };
    for (const [name, [bendName, kind]] of entries) {
      const value = row[name as keyof Row] as unknown;
      if (kind === "boolean" || kind === "u32") {
        out[bendName] = value;
      } else if (kind === "nullableText") {
        out[bendName] = toBendMaybe(
          value === null ? null : canon.of("text").intern(value as string),
        );
      } else {
        out[bendName] = canon.of(kind).intern(value as string);
      }
    }
    return out as BendRow;
  };

  const fromBend = (bendRow: BendRow, canon: GraphCanon): Row => {
    const out: Record<string, unknown> = {};
    for (const [name, [bendName, kind]] of entries) {
      const value = (bendRow as Record<string, unknown>)[bendName];
      if (kind === "boolean" || kind === "u32") {
        out[name] = value;
      } else if (kind === "nullableText") {
        const id = fromBendMaybe(value as BendMaybe<number>);
        out[name] = id === null ? null : canon.of("text").requireResolve(id);
      } else {
        out[name] = canon.of(kind).requireResolve(value as number);
      }
    }
    return out as Row;
  };

  return {
    schema,
    listSchema: z.array(schema).max(MAX_PRIVACY_ROWS),
    toBend,
    listToBend: (rows, canon) =>
      toBendList(
        rows.map((row) => toBend(row, canon)),
        MAX_PRIVACY_ROWS,
      ),
    listFromBend: (list, canon) =>
      fromBendList(list, MAX_PRIVACY_ROWS).map((row) => fromBend(row, canon)),
  };
}

const customerCodec = rowCodec<PrivacyCustomerRow, BendCustomerRow>("Cust", {
  id: ["id", "customer"],
  email: ["email", "text"],
  internalNotes: ["internal_notes", "nullableText"],
});

const identityCodec = rowCodec<PrivacyIdentityRow, BendIdentityRow>("Ident", {
  id: ["id", "identity"],
  customerId: ["customer_id", "customer"],
  addressIdx: ["address_idx", "text"],
  isPrimary: ["is_primary", "boolean"],
});

const ticketCodec = rowCodec<PrivacyTicketRow, BendTicketRow>("Tkt", {
  id: ["id", "ticket"],
  customerId: ["customer_id", "customer"],
});

const messageCodec = rowCodec<PrivacyMessageRow, BendMessageRow>("Msg", {
  id: ["id", "message"],
  ticketId: ["ticket_id", "ticket"],
  isInternalNote: ["is_internal_note", "boolean"],
  body: ["body", "text"],
});

const csatCodec = rowCodec<PrivacyCsatRow, BendCsatRow>("Csat", {
  id: ["id", "csat"],
  ticketId: ["ticket_id", "ticket"],
  customerId: ["customer_id", "customer"],
  score: ["score", "u32"],
});

const autoRunCodec = rowCodec<PrivacyAutoRunRow, BendAutoRunRow>("AutoRun", {
  id: ["id", "autoRun"],
  ticketId: ["ticket_id", "ticket"],
});

const attachmentCodec = rowCodec<PrivacyAttachmentRow, BendAttachmentRow>("Attach", {
  id: ["id", "attachment"],
  messageId: ["message_id", "message"],
  ticketId: ["ticket_id", "ticket"],
  r2ObjectKey: ["r2_object_key", "text"],
});

const outboundJobCodec = rowCodec<PrivacyOutboundJobRow, BendOutboundJobRow>("OutJob", {
  id: ["id", "outboundJob"],
  signedEnvelope: ["signed_envelope", "nullableText"],
});

const workspaceDbSchema: z.ZodType<PrivacyWorkspaceDb> = z
  .object({
    customers: customerCodec.listSchema,
    identities: identityCodec.listSchema,
    tickets: ticketCodec.listSchema,
    messages: messageCodec.listSchema,
    csatSurveys: csatCodec.listSchema,
    automationRuns: autoRunCodec.listSchema,
    attachments: attachmentCodec.listSchema,
    outboundJobs: outboundJobCodec.listSchema,
  })
  .strict();

function toBendWorkspaceDb(db: PrivacyWorkspaceDb, canon: GraphCanon): BendWorkspaceDb {
  return {
    $: "Db",
    customers: customerCodec.listToBend(db.customers, canon),
    identities: identityCodec.listToBend(db.identities, canon),
    tickets: ticketCodec.listToBend(db.tickets, canon),
    messages: messageCodec.listToBend(db.messages, canon),
    csat_surveys: csatCodec.listToBend(db.csatSurveys, canon),
    automation_runs: autoRunCodec.listToBend(db.automationRuns, canon),
    attachments: attachmentCodec.listToBend(db.attachments, canon),
    outbound_jobs: outboundJobCodec.listToBend(db.outboundJobs, canon),
  };
}

function fromBendWorkspaceDb(db: BendWorkspaceDb, canon: GraphCanon): PrivacyWorkspaceDb {
  return {
    customers: customerCodec.listFromBend(db.customers, canon),
    identities: identityCodec.listFromBend(db.identities, canon),
    tickets: ticketCodec.listFromBend(db.tickets, canon),
    messages: messageCodec.listFromBend(db.messages, canon),
    csatSurveys: csatCodec.listFromBend(db.csat_surveys, canon),
    automationRuns: autoRunCodec.listFromBend(db.automation_runs, canon),
    attachments: attachmentCodec.listFromBend(db.attachments, canon),
    outboundJobs: outboundJobCodec.listFromBend(db.outbound_jobs, canon),
  };
}

/**
 * Plans a customer merge via `privacy_graph.mjs`, reparenting tickets, identities,
 * and `csat_surveys` before removing the source customer. Fails closed if
 * `sourceCustomerId === targetCustomerId` or either customer is absent from `db.customers`.
 */
export function planCustomerMerge(
  db: PrivacyWorkspaceDb,
  sourceCustomerId: string,
  targetCustomerId: string,
): CustomerMergePlan {
  const validDb = parseStrict(workspaceDbSchema, db, "privacyGraph.db");
  const validSrc = parseStrict(nonEmptyStringSchema, sourceCustomerId, "privacyGraph.sourceId");
  const validDst = parseStrict(nonEmptyStringSchema, targetCustomerId, "privacyGraph.targetId");

  if (validSrc === validDst) {
    throw new AdapterValidationError("Cannot merge a customer into itself.", {
      sourceCustomerId: validSrc,
      targetCustomerId: validDst,
    });
  }

  for (const [role, id] of [
    ["Source", validSrc],
    ["Target", validDst],
  ] as const) {
    if (!validDb.customers.some((row) => row.id === id)) {
      throw new AdapterValidationError(`${role} customer does not exist in db.customers.`, {
        [`${role.toLowerCase()}CustomerId`]: id,
      });
    }
  }

  const canon = new GraphCanon();
  const bendDb = toBendWorkspaceDb(validDb, canon);
  const srcId = canon.of("customer").intern(validSrc);
  const dstId = canon.of("customer").intern(validDst);

  const merged = privacyGraphKernel.merge_customers(bendDb, srcId, dstId);
  const remainingSourceRefs = privacyGraphKernel.count_customer_refs(merged, srcId);
  const targetPrimaryIdentityCount = privacyGraphKernel.count_primary_for(merged.identities, dstId);

  if (remainingSourceRefs !== 0) {
    throw new AdapterValidationError(
      "Customer merge left dangling references to source customer.",
      {
        remainingSourceRefs,
      },
    );
  }

  return {
    db: fromBendWorkspaceDb(merged, canon),
    remainingSourceRefs,
    targetPrimaryIdentityCount,
  };
}

export function planTicketErasure(db: PrivacyWorkspaceDb, ticketId: string): TicketErasurePlan {
  const validDb = parseStrict(workspaceDbSchema, db, "privacyGraph.db");
  const validTid = parseStrict(nonEmptyStringSchema, ticketId, "privacyGraph.ticketId");

  const canon = new GraphCanon();
  const bendDb = toBendWorkspaceDb(validDb, canon);
  const tid = canon.of("ticket").intern(validTid);

  const erased = privacyGraphKernel.erase_ticket(bendDb, tid);
  return {
    db: fromBendWorkspaceDb(erased, canon),
    remainingTicketRefs: privacyGraphKernel.count_ticket_refs(erased, tid),
  };
}

export function projectDsarCustomer(customer: PrivacyCustomerRow): DsarCustomerProjection {
  const valid = parseStrict(customerCodec.schema, customer, "privacyGraph.customer");
  const canon = new GraphCanon();
  const projected = privacyGraphKernel.project_dsar_customer(customerCodec.toBend(valid, canon));
  return {
    id: canon.of("customer").requireResolve(projected.id),
    email: canon.of("text").requireResolve(projected.email),
  };
}

export function filterDsarMessages(
  messages: readonly PrivacyMessageRow[],
): DsarMessageProjection[] {
  const valid = parseStrict(messageCodec.listSchema, messages, "privacyGraph.messages");
  const canon = new GraphCanon();
  const permitted = privacyGraphKernel.filter_dsar_messages(messageCodec.listToBend(valid, canon));
  return fromBendList(permitted, MAX_PRIVACY_ROWS).map((row) => ({
    id: canon.of("message").requireResolve(row.id),
    ticketId: canon.of("ticket").requireResolve(row.ticket_id),
    body: canon.of("text").requireResolve(row.body),
  }));
}

export function projectDsarAttachments(
  attachments: readonly PrivacyAttachmentRow[],
): DsarAttachmentProjection[] {
  const valid = parseStrict(attachmentCodec.listSchema, attachments, "privacyGraph.attachments");
  const canon = new GraphCanon();
  const projected = privacyGraphKernel.project_dsar_attachments(
    attachmentCodec.listToBend(valid, canon),
  );
  return fromBendList(projected, MAX_PRIVACY_ROWS).map((row) => ({
    id: canon.of("attachment").requireResolve(row.id),
    messageId: canon.of("message").requireResolve(row.message_id),
    ticketId: canon.of("ticket").requireResolve(row.ticket_id),
  }));
}

export function redactOutboundJobs(
  jobs: readonly PrivacyOutboundJobRow[],
): PrivacyOutboundJobRow[] {
  const valid = parseStrict(outboundJobCodec.listSchema, jobs, "privacyGraph.outboundJobs");
  const canon = new GraphCanon();
  const redacted = privacyGraphKernel.redact_outbound_jobs(
    outboundJobCodec.listToBend(valid, canon),
  );
  if (!privacyGraphKernel.all_jobs_redacted(redacted)) {
    throw new AdapterValidationError("Outbound job redaction invariant violated.");
  }
  return outboundJobCodec.listFromBend(redacted, canon);
}

const d1ParamCapSchema = z
  .number()
  .int()
  .min(1)
  .max(MAX_D1_PARAMS)
  .refine((n) => Number.isFinite(n));

/**
 * Splits a parameter array into lossless chunks of size `<= cap` (default & ceiling `MAX_D1_PARAMS = 50`,
 * well below D1/SQLite's 100 bind-parameter limit) via `privacy_graph.mjs`.
 */
export function chunkD1Params<T extends string | number>(
  params: readonly T[],
  cap: number = MAX_D1_PARAMS,
): T[][] {
  if (!Array.isArray(params)) {
    throw new AdapterValidationError("privacyGraph.params must be an array.");
  }
  if (params.length > MAX_D1_CHUNK_INPUT) {
    throw new AdapterValidationError(
      `Parameter count ${params.length} exceeds maximum bound ${MAX_D1_CHUNK_INPUT}.`,
      { length: params.length, maxLength: MAX_D1_CHUNK_INPUT },
    );
  }
  const validCap = parseStrict(d1ParamCapSchema, cap, "privacyGraph.cap");

  for (let i = 0; i < params.length; i++) {
    const item = params[i];
    if (typeof item !== "string" && (typeof item !== "number" || !Number.isFinite(item))) {
      throw new AdapterValidationError(
        `privacyGraph.params[${i}] must be a string or finite number.`,
      );
    }
  }

  if (params.length === 0) {
    return [];
  }

  // Keep per-call recursion depth <= 500 while preserving lossless chunking & <= validCap invariant.
  const sliceBatchSize = Math.max(validCap, Math.floor(500 / validCap) * validCap);
  const result: T[][] = [];

  for (let offset = 0; offset < params.length; offset += sliceBatchSize) {
    const end = Math.min(offset + sliceBatchSize, params.length);
    const indices: number[] = [];
    for (let i = offset; i < end; i++) {
      indices.push(i + 1);
    }
    const bendIndices = toBendList(indices, sliceBatchSize);
    const bendChunks =
      validCap === MAX_D1_PARAMS
        ? privacyGraphKernel.chunk_u32_d1(bendIndices)
        : privacyGraphKernel.chunk_u32(bendIndices, validCap);

    if (!privacyGraphKernel.all_chunks_le(validCap, bendChunks)) {
      throw new AdapterValidationError("D1 chunk bound invariant violated.");
    }

    const decodedChunks = fromBendList(bendChunks, sliceBatchSize).map((chunk) =>
      fromBendList(chunk, validCap).map((oneBasedIdx) => params[oneBasedIdx - 1] as T),
    );
    result.push(...decodedChunks);
  }

  return result;
}

/** Validated identities and customer id in the form the identity kernels take. */
function toBendIdentities(identities: readonly PrivacyIdentityRow[], customerId: string) {
  const valid = parseStrict(identityCodec.listSchema, identities, "privacyGraph.identities");
  const validCid = parseStrict(nonEmptyStringSchema, customerId, "privacyGraph.customerId");
  const canon = new GraphCanon();
  return {
    canon,
    bendIdents: identityCodec.listToBend(valid, canon),
    bendCid: canon.of("customer").intern(validCid),
  };
}

export function countPrimaryIdentities(
  identities: readonly PrivacyIdentityRow[],
  customerId: string,
): number {
  const { bendIdents, bendCid } = toBendIdentities(identities, customerId);
  return privacyGraphKernel.count_primary_for(bendIdents, bendCid);
}

/**
 * Atomically promotes `newPrimaryId` to primary for `customerId` via
 * `privacy_graph.mjs`. Fails closed if `newPrimaryId` does not belong to
 * `customerId` or if the post-rotation primary count for `customerId` is not 1.
 */
export function rotatePrimaryIdentity(
  identities: readonly PrivacyIdentityRow[],
  customerId: string,
  newPrimaryId: string,
): PrivacyIdentityRow[] {
  const { canon, bendIdents, bendCid } = toBendIdentities(identities, customerId);
  const validNewPrim = parseStrict(nonEmptyStringSchema, newPrimaryId, "privacyGraph.newPrimaryId");

  const matchCount = identities.filter(
    (row) => row.customerId === customerId && row.id === validNewPrim,
  ).length;
  if (matchCount !== 1) {
    throw new AdapterValidationError(
      "Target newPrimaryId must exist uniquely for the specified customerId.",
      { customerId, newPrimaryId: validNewPrim, matchCount },
    );
  }

  const rotated = privacyGraphKernel.rotate_primary_identity(
    bendIdents,
    bendCid,
    canon.of("identity").intern(validNewPrim),
  );
  const primaryCount = privacyGraphKernel.count_primary_for(rotated, bendCid);
  if (primaryCount !== 1) {
    throw new AdapterValidationError(
      "Primary identity rotation invariant violated: expected exactly 1 primary identity.",
      { customerId, primaryCount },
    );
  }
  return identityCodec.listFromBend(rotated, canon);
}

export function planSafeIdentityDelete(
  identities: readonly PrivacyIdentityRow[],
  customerId: string,
  targetIdentityId: string,
): PrivacyIdentityRow[] {
  const { canon, bendIdents, bendCid } = toBendIdentities(identities, customerId);
  const validTarget = parseStrict(
    nonEmptyStringSchema,
    targetIdentityId,
    "privacyGraph.targetIdentityId",
  );
  const remaining = privacyGraphKernel.delete_identity_safe(
    bendIdents,
    bendCid,
    canon.of("identity").intern(validTarget),
  );
  return identityCodec.listFromBend(remaining, canon);
}
