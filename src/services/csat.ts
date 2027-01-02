// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import * as z from "zod";
import { claimSingleUseToken } from "../core";
import { encryptColumns, verifyCsatToken, type CsatTokenPayload, type Keyring } from "../crypto";
import type { RequestWaitUntil } from "../middleware";
import type { OutboundFetchOverrides } from "../security";
import {
  AppError,
  ConflictError,
  ERROR_CODES,
  NotFoundError,
  ValidationError,
} from "../shared/errors";
import type { CsatRating } from "../shared/types";
import { assignColumns, auditedWrite } from "./config-helpers";
import { emitWebhookEvent, type WebhookEnv } from "./primitives";

const CSAT_COMMENT_WINDOW_MS = 15 * 60_000; // 15 minutes
const CSAT_MAX_COMMENT_LENGTH = 2_000;

const submitCsatPayloadSchema = z
  .object({
    rating: z.literal([1, 3, 5]).optional(),
    comment: z
      .string()
      .max(CSAT_MAX_COMMENT_LENGTH)
      .nullish()
      .transform((comment) => comment?.trim() || null),
  })
  .strict();

export interface CsatPublicState {
  readonly valid: boolean;
  readonly expired: boolean;
  readonly alreadyRated: boolean;
  readonly hasComment: boolean;
  readonly selectedRating: CsatRating | null;
  readonly submittedRating: CsatRating | null;
  readonly ticketNumber: number | null;
  readonly organizationName: string | null;
  readonly canAddComment: boolean;
}

export interface SubmitCsatInput extends OutboundFetchOverrides {
  readonly token: string;
  readonly rawBody: unknown;
  readonly selfHosts: ReadonlySet<string>;
  readonly waitUntil?: RequestWaitUntil;
  readonly requestId?: string | null;
  readonly nowMs: number;
}

export interface SubmitCsatResult {
  readonly ok: true;
  readonly phase: "rating" | "comment";
  readonly surveyId: string;
  readonly rating: CsatRating;
  readonly hasComment: boolean;
  readonly respondedAt: number;
  readonly canAddComment: boolean;
  readonly ticketNumber: number;
  readonly organizationName: string;
}

interface CsatSurveyJoinRow {
  readonly id: string;
  readonly organization_id: string;
  readonly ticket_id: string;
  readonly rating: CsatRating | null;
  readonly comment: string | null;
  readonly expires_at: number;
  readonly responded_at: number | null;
  readonly consumed_at: number | null;
  readonly ticket_number: number;
  readonly organization_name: string;
}

const INVALID_CSAT_STATE: CsatPublicState = {
  valid: false,
  expired: false,
  alreadyRated: false,
  hasComment: false,
  selectedRating: null,
  submittedRating: null,
  ticketNumber: null,
  organizationName: null,
  canAddComment: false,
};

async function verifyTokenDistinguishingExpiry(
  keyring: Keyring,
  token: string,
  nowMs: number,
): Promise<{ readonly payload: CsatTokenPayload; readonly expired: boolean } | null> {
  const valid = await verifyCsatToken(keyring, token, Math.floor(nowMs / 1_000));
  if (valid !== null) {
    return { payload: valid, expired: false };
  }

  // Constant-time HMAC verification runs before the expiry comparison in `verifyCsatToken`,
  // so probing at `nowSec = 0` cleanly distinguishes an authentically signed expired token
  // from a forged or malformed token without leaking state on invalid tokens.
  const signedExpired = await verifyCsatToken(keyring, token, 0);
  return signedExpired && { payload: signedExpired, expired: true };
}

async function loadSurveyJoinRow(
  d1: D1Database,
  ticketId: string,
): Promise<CsatSurveyJoinRow | null> {
  return d1
    .prepare(
      `SELECT s.id, s.organization_id, s.ticket_id, s.rating, s.comment, s.expires_at,
              s.responded_at, s.consumed_at, t.number AS ticket_number, o.name AS organization_name
       FROM csat_surveys s
       INNER JOIN tickets t
         ON t.id = s.ticket_id AND t.organization_id = s.organization_id
       INNER JOIN organizations o
         ON o.id = s.organization_id
       WHERE s.ticket_id = ?`,
    )
    .bind(ticketId)
    .first<CsatSurveyJoinRow>();
}

/**
 * Link-scanner-safe public read for `GET /api/csat/:token`.
 * Performs ZERO database mutations and NEVER decrypts or returns customer PII or comment text.
 */
export async function getCsatSurveyState(
  d1: D1Database,
  keyring: Keyring,
  token: string,
  nowMs: number = Date.now(),
): Promise<CsatPublicState> {
  const verified = await verifyTokenDistinguishingExpiry(keyring, token, nowMs);
  const row = verified && (await loadSurveyJoinRow(d1, verified.payload.ticketId));
  if (!row) {
    return INVALID_CSAT_STATE;
  }

  const isExpired = verified.expired || row.expires_at <= nowMs;
  const alreadyRated = row.consumed_at !== null || row.responded_at !== null;
  const hasComment = row.comment !== null;
  const withinCommentWindow =
    row.responded_at !== null &&
    nowMs >= row.responded_at &&
    nowMs - row.responded_at <= CSAT_COMMENT_WINDOW_MS;
  const canAddComment = !isExpired && alreadyRated && !hasComment && withinCommentWindow;

  return {
    valid: !isExpired,
    expired: isExpired,
    alreadyRated,
    hasComment,
    selectedRating: verified.payload.rating,
    submittedRating: row.rating,
    ticketNumber: row.ticket_number,
    organizationName: row.organization_name,
    canAddComment,
  };
}

function expiredError(): AppError {
  return new AppError(
    ERROR_CODES.VALIDATION_ERROR,
    "This satisfaction survey link has expired.",
    410,
    { reason: "expired" },
  );
}

function alreadyRatedError(message: string, hasComment?: boolean): ConflictError {
  return new ConflictError(ERROR_CODES.CONFLICT, message, {
    reason: "already_rated",
    alreadyRated: true,
    ...(hasComment !== undefined && { hasComment }),
  });
}

/**
 * Two-phase atomic public CSAT submission (`POST /api/csat/:token`):
 * 1. First submission: atomically claims `WHERE id = ? AND consumed_at IS NULL`, FLE-encrypts
 *    optional `comment` bound to `(orgId, "csat_surveys", surveyId, "comment")`, records
 *    PII-scrubbed activity, and emits `csat.submitted` webhook via `waitUntil`.
 * 2. Follow-up write-once comment within 15 minutes of `responded_at` when `comment IS NULL`:
 *    atomically updates `WHERE id = ? AND consumed_at IS NOT NULL AND comment IS NULL AND responded_at >= ?`.
 *    Rejects duplicate ratings, comment overwrites, or post-15m comments with `409 already_rated`.
 */
export async function submitCsatSurvey(
  d1: D1Database,
  keyring: Keyring,
  env: WebhookEnv,
  input: SubmitCsatInput,
): Promise<SubmitCsatResult> {
  const { nowMs } = input;
  const body = submitCsatPayloadSchema.parse(input.rawBody);

  const verified = await verifyTokenDistinguishingExpiry(keyring, input.token, nowMs);
  if (verified === null) {
    throw new ValidationError("Invalid satisfaction survey link.", { reason: "invalid_token" });
  }
  if (verified.expired) {
    throw expiredError();
  }
  const survey = await loadSurveyJoinRow(d1, verified.payload.ticketId);
  if (!survey) {
    throw new NotFoundError("Satisfaction survey not found.");
  }
  if (survey.expires_at <= nowMs) {
    throw expiredError();
  }

  const { id: surveyId, ticket_id: ticketId, ticket_number: ticketNumber } = survey;
  const organizationId = survey.organization_id;
  const encryptComment = async () =>
    (
      await encryptColumns(
        keyring,
        { organizationId, tableName: "csat_surveys", rowId: surveyId },
        { comment: body.comment },
      )
    ).comment;

  /** Applies an update that `guard` allows only once; `false` when another request was first. */
  const writeSurvey = async (
    values: Parameters<typeof assignColumns>[0],
    guard: { readonly sql: string; readonly params: readonly number[] },
    eventType: string,
    metadata: Record<string, unknown>,
  ): Promise<boolean> => {
    const set = assignColumns({
      ...values,
      enc_key_version: keyring.activeKeyId,
      updated_at: nowMs,
    });
    const update = d1
      .prepare(
        `UPDATE csat_surveys SET ${set.sql}
         WHERE id = ? AND organization_id = ? AND ${guard.sql}
         RETURNING id`,
      )
      .bind(...set.params, surveyId, organizationId, ...guard.params);
    const actor = {
      organizationId,
      actorUserId: null,
      actorType: "customer",
      actorLabel: "Customer",
      requestId: input.requestId,
    } as const;
    const updated = await auditedWrite(d1, actor, update, {
      ticketId,
      eventType,
      entityType: "csat_survey",
      entityId: surveyId,
      metadata: { surveyId, ticketId, ticketNumber, ...metadata },
      createdAt: nowMs,
    });
    return updated.length === 1;
  };

  const result = {
    ok: true,
    surveyId,
    ticketNumber,
    organizationName: survey.organization_name,
  } as const;

  // Phase 1: Initial single-use rating (+ optional comment) submission
  if (survey.consumed_at === null) {
    const expiresAt = Math.min(
      verified.payload.expiresAtSec,
      Math.floor(survey.expires_at / 1_000),
    );
    const claim = claimSingleUseToken(
      { state: "unused", expiresAt: Math.max(0, expiresAt) },
      Math.max(0, Math.floor(nowMs / 1_000)),
    );
    if (!claim.accepted) {
      throw expiredError();
    }

    const rating = body.rating ?? verified.payload.rating;
    const hasComment = body.comment !== null;
    const claimed = await writeSurvey(
      { rating, comment: await encryptComment(), responded_at: nowMs, consumed_at: nowMs },
      { sql: "consumed_at IS NULL", params: [] },
      "csat.submitted",
      { rating, hasComment },
    );
    if (!claimed) {
      throw alreadyRatedError("This survey has already been rated.");
    }

    await emitWebhookEvent(d1, keyring, env, {
      organizationId,
      event: "csat.submitted",
      payload: { surveyId, ticketId, ticketNumber, rating, hasComment, respondedAt: nowMs },
      selfHosts: input.selfHosts,
      waitUntil: input.waitUntil,
      fetchFn: input.fetchFn,
      dohFetchFn: input.dohFetchFn,
      allowTestDomains: input.allowTestDomains,
      nowMs,
    });
    return {
      ...result,
      phase: "rating",
      rating,
      hasComment,
      respondedAt: nowMs,
      canAddComment: !hasComment,
    };
  }

  // Phase 2: Follow-up write-once comment within 15 minutes when `comment IS NULL`
  const hasComment = survey.comment !== null;
  if (body.comment === null) {
    throw alreadyRatedError("This survey has already been rated.", hasComment);
  }
  if (body.rating !== undefined && survey.rating !== null && body.rating !== survey.rating) {
    throw alreadyRatedError(
      "This survey has already been rated and the rating cannot be changed.",
      hasComment,
    );
  }
  if (hasComment) {
    throw alreadyRatedError("A comment has already been recorded for this survey.", true);
  }
  const commentWindowCutoff = nowMs - CSAT_COMMENT_WINDOW_MS;
  if (survey.responded_at === null || survey.responded_at < commentWindowCutoff) {
    throw alreadyRatedError("The 15-minute window to add a comment has closed.", false);
  }

  const commented = await writeSurvey(
    { comment: await encryptComment() },
    {
      sql: "consumed_at IS NOT NULL AND comment IS NULL AND responded_at >= ?",
      params: [commentWindowCutoff],
    },
    "csat.comment_added",
    { hasComment: true },
  );
  if (!commented) {
    throw alreadyRatedError("This survey has already been rated or its comment window has closed.");
  }
  return {
    ...result,
    phase: "comment",
    rating: survey.rating ?? verified.payload.rating,
    hasComment: true,
    respondedAt: survey.responded_at,
    canAddComment: false,
  };
}
