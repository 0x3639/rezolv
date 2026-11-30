// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import * as z from "zod";
import privacyGraphKernel from "../generated/privacy_graph.mjs";
import type {
  AttachmentRow as BendAttachmentRow,
  AutoRunRow as BendAutoRunRow,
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

const customerRowSchema: z.ZodType<PrivacyCustomerRow> = z
  .object({
    id: nonEmptyStringSchema,
    email: z.string(),
    internalNotes: z.string().nullable(),
  })
  .strict();

const identityRowSchema: z.ZodType<PrivacyIdentityRow> = z
  .object({
    id: nonEmptyStringSchema,
    customerId: nonEmptyStringSchema,
    addressIdx: z.string(),
    isPrimary: z.boolean(),
  })
  .strict();

const ticketRowSchema: z.ZodType<PrivacyTicketRow> = z
  .object({
    id: nonEmptyStringSchema,
    customerId: nonEmptyStringSchema,
  })
  .strict();

const messageRowSchema: z.ZodType<PrivacyMessageRow> = z
  .object({
    id: nonEmptyStringSchema,
    ticketId: nonEmptyStringSchema,
    isInternalNote: z.boolean(),
    body: z.string(),
  })
  .strict();

const csatRowSchema: z.ZodType<PrivacyCsatRow> = z
  .object({
    id: nonEmptyStringSchema,
    ticketId: nonEmptyStringSchema,
    customerId: nonEmptyStringSchema,
    score: u32Schema,
  })
  .strict();

const autoRunRowSchema: z.ZodType<PrivacyAutoRunRow> = z
  .object({
    id: nonEmptyStringSchema,
    ticketId: nonEmptyStringSchema,
  })
  .strict();

const attachmentRowSchema: z.ZodType<PrivacyAttachmentRow> = z
  .object({
    id: nonEmptyStringSchema,
    messageId: nonEmptyStringSchema,
    ticketId: nonEmptyStringSchema,
    r2ObjectKey: z.string(),
  })
  .strict();

const outboundJobRowSchema: z.ZodType<PrivacyOutboundJobRow> = z
  .object({
    id: nonEmptyStringSchema,
    signedEnvelope: z.string().nullable(),
  })
  .strict();

const workspaceDbSchema: z.ZodType<PrivacyWorkspaceDb> = z
  .object({
    customers: z.array(customerRowSchema).max(MAX_PRIVACY_ROWS),
    identities: z.array(identityRowSchema).max(MAX_PRIVACY_ROWS),
    tickets: z.array(ticketRowSchema).max(MAX_PRIVACY_ROWS),
    messages: z.array(messageRowSchema).max(MAX_PRIVACY_ROWS),
    csatSurveys: z.array(csatRowSchema).max(MAX_PRIVACY_ROWS),
    automationRuns: z.array(autoRunRowSchema).max(MAX_PRIVACY_ROWS),
    attachments: z.array(attachmentRowSchema).max(MAX_PRIVACY_ROWS),
    outboundJobs: z.array(outboundJobRowSchema).max(MAX_PRIVACY_ROWS),
  })
  .strict();

const d1ParamCapSchema = z
  .number()
  .int()
  .min(1)
  .max(MAX_D1_PARAMS)
  .refine((n) => Number.isFinite(n));

interface GraphCanon {
  readonly customerIds: IdCanonicalizer;
  readonly identityIds: IdCanonicalizer;
  readonly ticketIds: IdCanonicalizer;
  readonly messageIds: IdCanonicalizer;
  readonly csatIds: IdCanonicalizer;
  readonly autoRunIds: IdCanonicalizer;
  readonly attachmentIds: IdCanonicalizer;
  readonly outboundJobIds: IdCanonicalizer;
  readonly opaqueStrings: IdCanonicalizer;
}

function createGraphCanon(): GraphCanon {
  return {
    customerIds: new IdCanonicalizer(),
    identityIds: new IdCanonicalizer(),
    ticketIds: new IdCanonicalizer(),
    messageIds: new IdCanonicalizer(),
    csatIds: new IdCanonicalizer(),
    autoRunIds: new IdCanonicalizer(),
    attachmentIds: new IdCanonicalizer(),
    outboundJobIds: new IdCanonicalizer(),
    opaqueStrings: new IdCanonicalizer(),
  };
}

function toBendWorkspaceDb(db: PrivacyWorkspaceDb, c: GraphCanon): BendWorkspaceDb {
  return {
    $: "Db",
    customers: toBendList<BendCustomerRow>(
      db.customers.map((row) => ({
        $: "Cust",
        id: c.customerIds.intern(row.id),
        email: c.opaqueStrings.intern(row.email),
        internal_notes: toBendMaybe(
          row.internalNotes === null ? null : c.opaqueStrings.intern(row.internalNotes),
        ),
      })),
      MAX_PRIVACY_ROWS,
    ),
    identities: toBendList<BendIdentityRow>(
      db.identities.map((row) => ({
        $: "Ident",
        id: c.identityIds.intern(row.id),
        customer_id: c.customerIds.intern(row.customerId),
        address_idx: c.opaqueStrings.intern(row.addressIdx),
        is_primary: row.isPrimary,
      })),
      MAX_PRIVACY_ROWS,
    ),
    tickets: toBendList<BendTicketRow>(
      db.tickets.map((row) => ({
        $: "Tkt",
        id: c.ticketIds.intern(row.id),
        customer_id: c.customerIds.intern(row.customerId),
      })),
      MAX_PRIVACY_ROWS,
    ),
    messages: toBendList<BendMessageRow>(
      db.messages.map((row) => ({
        $: "Msg",
        id: c.messageIds.intern(row.id),
        ticket_id: c.ticketIds.intern(row.ticketId),
        is_internal_note: row.isInternalNote,
        body: c.opaqueStrings.intern(row.body),
      })),
      MAX_PRIVACY_ROWS,
    ),
    csat_surveys: toBendList<BendCsatRow>(
      db.csatSurveys.map((row) => ({
        $: "Csat",
        id: c.csatIds.intern(row.id),
        ticket_id: c.ticketIds.intern(row.ticketId),
        customer_id: c.customerIds.intern(row.customerId),
        score: row.score,
      })),
      MAX_PRIVACY_ROWS,
    ),
    automation_runs: toBendList<BendAutoRunRow>(
      db.automationRuns.map((row) => ({
        $: "AutoRun",
        id: c.autoRunIds.intern(row.id),
        ticket_id: c.ticketIds.intern(row.ticketId),
      })),
      MAX_PRIVACY_ROWS,
    ),
    attachments: toBendList<BendAttachmentRow>(
      db.attachments.map((row) => ({
        $: "Attach",
        id: c.attachmentIds.intern(row.id),
        message_id: c.messageIds.intern(row.messageId),
        ticket_id: c.ticketIds.intern(row.ticketId),
        r2_object_key: c.opaqueStrings.intern(row.r2ObjectKey),
      })),
      MAX_PRIVACY_ROWS,
    ),
    outbound_jobs: toBendList<BendOutboundJobRow>(
      db.outboundJobs.map((row) => ({
        $: "OutJob",
        id: c.outboundJobIds.intern(row.id),
        signed_envelope: toBendMaybe(
          row.signedEnvelope === null ? null : c.opaqueStrings.intern(row.signedEnvelope),
        ),
      })),
      MAX_PRIVACY_ROWS,
    ),
  };
}

function fromBendWorkspaceDb(db: BendWorkspaceDb, c: GraphCanon): PrivacyWorkspaceDb {
  return {
    customers: fromBendList(db.customers, MAX_PRIVACY_ROWS).map((row) => {
      const notes = fromBendMaybe(row.internal_notes);
      return {
        id: c.customerIds.requireResolve(row.id),
        email: c.opaqueStrings.requireResolve(row.email),
        internalNotes: notes === null ? null : c.opaqueStrings.requireResolve(notes),
      };
    }),
    identities: fromBendList(db.identities, MAX_PRIVACY_ROWS).map((row) => ({
      id: c.identityIds.requireResolve(row.id),
      customerId: c.customerIds.requireResolve(row.customer_id),
      addressIdx: c.opaqueStrings.requireResolve(row.address_idx),
      isPrimary: row.is_primary,
    })),
    tickets: fromBendList(db.tickets, MAX_PRIVACY_ROWS).map((row) => ({
      id: c.ticketIds.requireResolve(row.id),
      customerId: c.customerIds.requireResolve(row.customer_id),
    })),
    messages: fromBendList(db.messages, MAX_PRIVACY_ROWS).map((row) => ({
      id: c.messageIds.requireResolve(row.id),
      ticketId: c.ticketIds.requireResolve(row.ticket_id),
      isInternalNote: row.is_internal_note,
      body: c.opaqueStrings.requireResolve(row.body),
    })),
    csatSurveys: fromBendList(db.csat_surveys, MAX_PRIVACY_ROWS).map((row) => ({
      id: c.csatIds.requireResolve(row.id),
      ticketId: c.ticketIds.requireResolve(row.ticket_id),
      customerId: c.customerIds.requireResolve(row.customer_id),
      score: row.score,
    })),
    automationRuns: fromBendList(db.automation_runs, MAX_PRIVACY_ROWS).map((row) => ({
      id: c.autoRunIds.requireResolve(row.id),
      ticketId: c.ticketIds.requireResolve(row.ticket_id),
    })),
    attachments: fromBendList(db.attachments, MAX_PRIVACY_ROWS).map((row) => ({
      id: c.attachmentIds.requireResolve(row.id),
      messageId: c.messageIds.requireResolve(row.message_id),
      ticketId: c.ticketIds.requireResolve(row.ticket_id),
      r2ObjectKey: c.opaqueStrings.requireResolve(row.r2_object_key),
    })),
    outboundJobs: fromBendList(db.outbound_jobs, MAX_PRIVACY_ROWS).map((row) => {
      const env = fromBendMaybe(row.signed_envelope);
      return {
        id: c.outboundJobIds.requireResolve(row.id),
        signedEnvelope: env === null ? null : c.opaqueStrings.requireResolve(env),
      };
    }),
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

  const hasSource = validDb.customers.some((row) => row.id === validSrc);
  if (!hasSource) {
    throw new AdapterValidationError("Source customer does not exist in db.customers.", {
      sourceCustomerId: validSrc,
    });
  }

  const hasTarget = validDb.customers.some((row) => row.id === validDst);
  if (!hasTarget) {
    throw new AdapterValidationError("Target customer does not exist in db.customers.", {
      targetCustomerId: validDst,
    });
  }

  const canon = createGraphCanon();
  const bendDb = toBendWorkspaceDb(validDb, canon);
  const srcId = canon.customerIds.intern(validSrc);
  const dstId = canon.customerIds.intern(validDst);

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

  const canon = createGraphCanon();
  const bendDb = toBendWorkspaceDb(validDb, canon);
  const tid = canon.ticketIds.intern(validTid);

  const erased = privacyGraphKernel.erase_ticket(bendDb, tid);
  const remainingTicketRefs = privacyGraphKernel.count_ticket_refs(erased, tid);

  return {
    db: fromBendWorkspaceDb(erased, canon),
    remainingTicketRefs,
  };
}

export function projectDsarCustomer(customer: PrivacyCustomerRow): DsarCustomerProjection {
  const valid = parseStrict(customerRowSchema, customer, "privacyGraph.customer");
  const custIds = new IdCanonicalizer();
  const strings = new IdCanonicalizer();

  const projected = privacyGraphKernel.project_dsar_customer({
    $: "Cust",
    id: custIds.intern(valid.id),
    email: strings.intern(valid.email),
    internal_notes: toBendMaybe(
      valid.internalNotes === null ? null : strings.intern(valid.internalNotes),
    ),
  });

  return {
    id: custIds.requireResolve(projected.id),
    email: strings.requireResolve(projected.email),
  };
}

export function filterDsarMessages(
  messages: readonly PrivacyMessageRow[],
): DsarMessageProjection[] {
  const valid = parseStrict(
    z.array(messageRowSchema).max(MAX_PRIVACY_ROWS),
    messages,
    "privacyGraph.messages",
  );
  const msgIds = new IdCanonicalizer();
  const ticketIds = new IdCanonicalizer();
  const bodies = new IdCanonicalizer();

  const bendMsgs = toBendList<BendMessageRow>(
    valid.map((row) => ({
      $: "Msg",
      id: msgIds.intern(row.id),
      ticket_id: ticketIds.intern(row.ticketId),
      is_internal_note: row.isInternalNote,
      body: bodies.intern(row.body),
    })),
    MAX_PRIVACY_ROWS,
  );

  return fromBendList(privacyGraphKernel.filter_dsar_messages(bendMsgs), MAX_PRIVACY_ROWS).map(
    (row) => ({
      id: msgIds.requireResolve(row.id),
      ticketId: ticketIds.requireResolve(row.ticket_id),
      body: bodies.requireResolve(row.body),
    }),
  );
}

export function projectDsarAttachments(
  attachments: readonly PrivacyAttachmentRow[],
): DsarAttachmentProjection[] {
  const valid = parseStrict(
    z.array(attachmentRowSchema).max(MAX_PRIVACY_ROWS),
    attachments,
    "privacyGraph.attachments",
  );
  const attachIds = new IdCanonicalizer();
  const msgIds = new IdCanonicalizer();
  const ticketIds = new IdCanonicalizer();
  const keys = new IdCanonicalizer();

  const bendAtts = toBendList<BendAttachmentRow>(
    valid.map((row) => ({
      $: "Attach",
      id: attachIds.intern(row.id),
      message_id: msgIds.intern(row.messageId),
      ticket_id: ticketIds.intern(row.ticketId),
      r2_object_key: keys.intern(row.r2ObjectKey),
    })),
    MAX_PRIVACY_ROWS,
  );

  return fromBendList(privacyGraphKernel.project_dsar_attachments(bendAtts), MAX_PRIVACY_ROWS).map(
    (row) => ({
      id: attachIds.requireResolve(row.id),
      messageId: msgIds.requireResolve(row.message_id),
      ticketId: ticketIds.requireResolve(row.ticket_id),
    }),
  );
}

export function redactOutboundJobs(
  jobs: readonly PrivacyOutboundJobRow[],
): PrivacyOutboundJobRow[] {
  const valid = parseStrict(
    z.array(outboundJobRowSchema).max(MAX_PRIVACY_ROWS),
    jobs,
    "privacyGraph.outboundJobs",
  );
  const jobIds = new IdCanonicalizer();
  const envelopes = new IdCanonicalizer();

  const bendJobs = toBendList<BendOutboundJobRow>(
    valid.map((row) => ({
      $: "OutJob",
      id: jobIds.intern(row.id),
      signed_envelope: toBendMaybe(
        row.signedEnvelope === null ? null : envelopes.intern(row.signedEnvelope),
      ),
    })),
    MAX_PRIVACY_ROWS,
  );

  const redacted = privacyGraphKernel.redact_outbound_jobs(bendJobs);
  if (!privacyGraphKernel.all_jobs_redacted(redacted)) {
    throw new AdapterValidationError("Outbound job redaction invariant violated.");
  }

  return fromBendList(redacted, MAX_PRIVACY_ROWS).map((row) => {
    const env = fromBendMaybe(row.signed_envelope);
    return {
      id: jobIds.requireResolve(row.id),
      signedEnvelope: env === null ? null : envelopes.requireResolve(env),
    };
  });
}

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

export function countPrimaryIdentities(
  identities: readonly PrivacyIdentityRow[],
  customerId: string,
): number {
  const validIdents = parseStrict(
    z.array(identityRowSchema).max(MAX_PRIVACY_ROWS),
    identities,
    "privacyGraph.identities",
  );
  const validCid = parseStrict(nonEmptyStringSchema, customerId, "privacyGraph.customerId");

  const identIds = new IdCanonicalizer();
  const custIds = new IdCanonicalizer();
  const addrs = new IdCanonicalizer();

  const bendIdents = toBendList<BendIdentityRow>(
    validIdents.map((row) => ({
      $: "Ident",
      id: identIds.intern(row.id),
      customer_id: custIds.intern(row.customerId),
      address_idx: addrs.intern(row.addressIdx),
      is_primary: row.isPrimary,
    })),
    MAX_PRIVACY_ROWS,
  );

  return privacyGraphKernel.count_primary_for(bendIdents, custIds.intern(validCid));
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
  const validIdents = parseStrict(
    z.array(identityRowSchema).max(MAX_PRIVACY_ROWS),
    identities,
    "privacyGraph.identities",
  );
  const validCid = parseStrict(nonEmptyStringSchema, customerId, "privacyGraph.customerId");
  const validNewPrim = parseStrict(nonEmptyStringSchema, newPrimaryId, "privacyGraph.newPrimaryId");

  const matchingTargets = validIdents.filter(
    (row) => row.customerId === validCid && row.id === validNewPrim,
  );
  if (matchingTargets.length !== 1) {
    throw new AdapterValidationError(
      "Target newPrimaryId must exist uniquely for the specified customerId.",
      { customerId: validCid, newPrimaryId: validNewPrim, matchCount: matchingTargets.length },
    );
  }

  const identIds = new IdCanonicalizer();
  const custIds = new IdCanonicalizer();
  const addrs = new IdCanonicalizer();

  const bendIdents = toBendList<BendIdentityRow>(
    validIdents.map((row) => ({
      $: "Ident",
      id: identIds.intern(row.id),
      customer_id: custIds.intern(row.customerId),
      address_idx: addrs.intern(row.addressIdx),
      is_primary: row.isPrimary,
    })),
    MAX_PRIVACY_ROWS,
  );

  const bendCid = custIds.intern(validCid);
  const rotated = privacyGraphKernel.rotate_primary_identity(
    bendIdents,
    bendCid,
    identIds.intern(validNewPrim),
  );

  const primaryCount = privacyGraphKernel.count_primary_for(rotated, bendCid);
  if (primaryCount !== 1) {
    throw new AdapterValidationError(
      "Primary identity rotation invariant violated: expected exactly 1 primary identity.",
      { customerId: validCid, primaryCount },
    );
  }

  return fromBendList(rotated, MAX_PRIVACY_ROWS).map((row) => ({
    id: identIds.requireResolve(row.id),
    customerId: custIds.requireResolve(row.customer_id),
    addressIdx: addrs.requireResolve(row.address_idx),
    isPrimary: row.is_primary,
  }));
}

export function planSafeIdentityDelete(
  identities: readonly PrivacyIdentityRow[],
  customerId: string,
  targetIdentityId: string,
): PrivacyIdentityRow[] {
  const validIdents = parseStrict(
    z.array(identityRowSchema).max(MAX_PRIVACY_ROWS),
    identities,
    "privacyGraph.identities",
  );
  const validCid = parseStrict(nonEmptyStringSchema, customerId, "privacyGraph.customerId");
  const validTarget = parseStrict(
    nonEmptyStringSchema,
    targetIdentityId,
    "privacyGraph.targetIdentityId",
  );

  const identIds = new IdCanonicalizer();
  const custIds = new IdCanonicalizer();
  const addrs = new IdCanonicalizer();

  const bendIdents = toBendList<BendIdentityRow>(
    validIdents.map((row) => ({
      $: "Ident",
      id: identIds.intern(row.id),
      customer_id: custIds.intern(row.customerId),
      address_idx: addrs.intern(row.addressIdx),
      is_primary: row.isPrimary,
    })),
    MAX_PRIVACY_ROWS,
  );

  const remaining = privacyGraphKernel.delete_identity_safe(
    bendIdents,
    custIds.intern(validCid),
    identIds.intern(validTarget),
  );

  return fromBendList(remaining, MAX_PRIVACY_ROWS).map((row) => ({
    id: identIds.requireResolve(row.id),
    customerId: custIds.requireResolve(row.customer_id),
    addressIdx: addrs.requireResolve(row.address_idx),
    isPrimary: row.is_primary,
  }));
}
