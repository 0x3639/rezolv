// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import * as z from "zod";
import { claimSingleUseToken } from "../core";
import { encryptField, verifyCsatToken, type CsatTokenPayload, type Keyring } from "../crypto";
import { getChangedRowCount } from "../db/d1-helpers";
import type { RequestWaitUntil } from "../middleware";
import {
  AppError,
  ConflictError,
  ERROR_CODES,
  NotFoundError,
  ValidationError,
} from "../shared/errors";
import { CSAT_RATINGS, type CsatRating } from "../shared/types";
import { emitWebhookEvent, recordActivity, type WebhookEnv } from "./primitives";

export const CSAT_COMMENT_WINDOW_MS = 15 * 60_000; // 15 minutes
export const CSAT_MAX_COMMENT_LENGTH = 2_000;
export const CSAT_MAX_BODY_BYTES = 16 * 1024; // 16 KiB

const VALID_RATING_SET = new Set<number>(CSAT_RATINGS);

export const submitCsatPayloadSchema = z
  .object({
    rating: z.union([z.literal(1), z.literal(3), z.literal(5)]).optional(),
    comment: z.string().max(CSAT_MAX_COMMENT_LENGTH).nullable().optional(),
  })
  .strict();

export type SubmitCsatPayload = z.infer<typeof submitCsatPayloadSchema>;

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

export interface SubmitCsatInput {
  readonly token: string;
  readonly rawBody: unknown;
  readonly selfHosts: ReadonlySet<string> | readonly string[];
  readonly waitUntil?: RequestWaitUntil;
  readonly requestId?: string | null;
  readonly nowMs?: number;
  readonly fetchFn?: typeof fetch;
  readonly dohFetchFn?: typeof fetch;
  readonly allowTestDomains?: boolean;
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
  readonly customer_id: string;
  readonly rating: number | null;
  readonly comment: string | null;
  readonly enc_key_version: string;
  readonly sent_at: number;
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

function parseSubmittedRating(raw: number | null): CsatRating | null {
  if (raw !== null && VALID_RATING_SET.has(raw)) {
    return raw as CsatRating;
  }
  return null;
}

async function verifyTokenDistinguishingExpiry(
  keyring: Keyring,
  token: string,
  nowMs: number,
): Promise<
  | { readonly status: "valid"; readonly payload: CsatTokenPayload }
  | { readonly status: "expired"; readonly payload: CsatTokenPayload }
  | { readonly status: "invalid" }
> {
  const nowSec = Math.floor(nowMs / 1_000);
  const validPayload = await verifyCsatToken(keyring, token, nowSec);
  if (validPayload !== null) {
    return { status: "valid", payload: validPayload };
  }

  // Constant-time HMAC verification runs before the expiry comparison in `verifyCsatToken`,
  // so probing at `nowSec = 0` cleanly distinguishes an authentically signed expired token
  // from a forged or malformed token without leaking state on invalid tokens.
  const signedExpiredPayload = await verifyCsatToken(keyring, token, 0);
  if (signedExpiredPayload !== null) {
    return { status: "expired", payload: signedExpiredPayload };
  }

  return { status: "invalid" };
}

async function loadSurveyJoinRow(
  d1: D1Database,
  ticketId: string,
): Promise<CsatSurveyJoinRow | null> {
  const row = await d1
    .prepare(
      `SELECT s.id,
              s.organization_id,
              s.ticket_id,
              s.customer_id,
              s.rating,
              s.comment,
              s.enc_key_version,
              s.sent_at,
              s.expires_at,
              s.responded_at,
              s.consumed_at,
              t.number AS ticket_number,
              o.name AS organization_name
       FROM csat_surveys s
       INNER JOIN tickets t
         ON t.id = s.ticket_id AND t.organization_id = s.organization_id
       INNER JOIN organizations o
         ON o.id = s.organization_id
       WHERE s.ticket_id = ?
       LIMIT 1`,
    )
    .bind(ticketId)
    .first<CsatSurveyJoinRow>();

  return row ?? null;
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
  if (verified.status === "invalid") {
    return { ...INVALID_CSAT_STATE };
  }

  const row = await loadSurveyJoinRow(d1, verified.payload.ticketId);
  if (!row) {
    return { ...INVALID_CSAT_STATE };
  }

  const isExpired = verified.status === "expired" || row.expires_at <= nowMs;
  const alreadyRated = row.consumed_at !== null || row.responded_at !== null;
  const hasComment = row.comment !== null;
  const submittedRating = parseSubmittedRating(row.rating);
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
    submittedRating,
    ticketNumber: row.ticket_number,
    organizationName: row.organization_name,
    canAddComment,
  };
}

function normalizeCommentInput(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") {
    return null;
  }
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : null;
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
  const nowMs = input.nowMs ?? Date.now();
  const body = submitCsatPayloadSchema.parse(input.rawBody);
  const normalizedComment = normalizeCommentInput(body.comment);

  const verified = await verifyTokenDistinguishingExpiry(keyring, input.token, nowMs);
  if (verified.status === "invalid") {
    throw new ValidationError("Invalid satisfaction survey link.", { reason: "invalid_token" });
  }
  if (verified.status === "expired") {
    throw new AppError(
      ERROR_CODES.VALIDATION_ERROR,
      "This satisfaction survey link has expired.",
      410,
      { reason: "expired" },
    );
  }

  const survey = await loadSurveyJoinRow(d1, verified.payload.ticketId);
  if (!survey) {
    throw new NotFoundError("Satisfaction survey not found.");
  }

  if (survey.expires_at <= nowMs) {
    throw new AppError(
      ERROR_CODES.VALIDATION_ERROR,
      "This satisfaction survey link has expired.",
      410,
      { reason: "expired" },
    );
  }

  // Phase 1: Initial single-use rating (+ optional comment) submission
  if (survey.consumed_at === null) {
    const nowSec = Math.floor(nowMs / 1_000);
    const effectiveExpiresAtSec = Math.min(
      verified.payload.expiresAtSec,
      Math.floor(survey.expires_at / 1_000),
    );
    const tokenClaimDecision = claimSingleUseToken(
      { state: "unused", expiresAt: Math.max(0, effectiveExpiresAtSec) },
      Math.max(0, nowSec),
    );
    if (!tokenClaimDecision.accepted) {
      throw new AppError(
        ERROR_CODES.VALIDATION_ERROR,
        "This satisfaction survey link has expired.",
        410,
        { reason: "expired" },
      );
    }

    const effectiveRating: CsatRating = body.rating ?? verified.payload.rating;
    const encryptedComment =
      normalizedComment !== null
        ? await encryptField(
            keyring,
            {
              organizationId: survey.organization_id,
              tableName: "csat_surveys",
              rowId: survey.id,
              columnName: "comment",
            },
            normalizedComment,
          )
        : null;

    const updateRes = await d1
      .prepare(
        `UPDATE csat_surveys
         SET rating = ?,
             comment = ?,
             enc_key_version = ?,
             responded_at = ?,
             consumed_at = ?,
             updated_at = ?
         WHERE id = ?
           AND organization_id = ?
           AND consumed_at IS NULL`,
      )
      .bind(
        effectiveRating,
        encryptedComment,
        keyring.activeKeyId,
        nowMs,
        nowMs,
        nowMs,
        survey.id,
        survey.organization_id,
      )
      .run();

    if (getChangedRowCount(updateRes) !== 1) {
      throw new ConflictError(ERROR_CODES.CONFLICT, "This survey has already been rated.", {
        reason: "already_rated",
        alreadyRated: true,
      });
    }

    await recordActivity(d1, {
      organizationId: survey.organization_id,
      ticketId: survey.ticket_id,
      actorUserId: null,
      actorType: "customer",
      actorLabel: "Customer",
      eventType: "csat.submitted",
      entityType: "csat_survey",
      entityId: survey.id,
      metadata: {
        surveyId: survey.id,
        ticketId: survey.ticket_id,
        ticketNumber: survey.ticket_number,
        rating: effectiveRating,
        hasComment: encryptedComment !== null,
      },
      requestId: input.requestId,
      createdAt: nowMs,
    });

    await emitWebhookEvent(d1, keyring, env, {
      organizationId: survey.organization_id,
      event: "csat.submitted",
      payload: {
        surveyId: survey.id,
        ticketId: survey.ticket_id,
        ticketNumber: survey.ticket_number,
        rating: effectiveRating,
        hasComment: encryptedComment !== null,
        respondedAt: nowMs,
      },
      selfHosts: input.selfHosts,
      waitUntil: input.waitUntil,
      fetchFn: input.fetchFn,
      dohFetchFn: input.dohFetchFn,
      allowTestDomains: input.allowTestDomains,
      nowMs,
    });

    return {
      ok: true,
      phase: "rating",
      surveyId: survey.id,
      rating: effectiveRating,
      hasComment: encryptedComment !== null,
      respondedAt: nowMs,
      canAddComment: encryptedComment === null,
      ticketNumber: survey.ticket_number,
      organizationName: survey.organization_name,
    };
  }

  // Phase 2: Follow-up write-once comment within 15 minutes when `comment IS NULL`
  const submittedRating = parseSubmittedRating(survey.rating);
  if (normalizedComment === null) {
    throw new ConflictError(ERROR_CODES.CONFLICT, "This survey has already been rated.", {
      reason: "already_rated",
      alreadyRated: true,
      hasComment: survey.comment !== null,
    });
  }

  if (body.rating !== undefined && submittedRating !== null && body.rating !== submittedRating) {
    throw new ConflictError(
      ERROR_CODES.CONFLICT,
      "This survey has already been rated and the rating cannot be changed.",
      {
        reason: "already_rated",
        alreadyRated: true,
        hasComment: survey.comment !== null,
      },
    );
  }

  if (survey.comment !== null) {
    throw new ConflictError(
      ERROR_CODES.CONFLICT,
      "A comment has already been recorded for this survey.",
      {
        reason: "already_rated",
        alreadyRated: true,
        hasComment: true,
      },
    );
  }

  const commentWindowCutoff = nowMs - CSAT_COMMENT_WINDOW_MS;
  if (survey.responded_at === null || survey.responded_at < commentWindowCutoff) {
    throw new ConflictError(
      ERROR_CODES.CONFLICT,
      "The 15-minute window to add a comment has closed.",
      {
        reason: "already_rated",
        alreadyRated: true,
        hasComment: false,
      },
    );
  }

  const encryptedComment = await encryptField(
    keyring,
    {
      organizationId: survey.organization_id,
      tableName: "csat_surveys",
      rowId: survey.id,
      columnName: "comment",
    },
    normalizedComment,
  );

  const commentRes = await d1
    .prepare(
      `UPDATE csat_surveys
       SET comment = ?,
           enc_key_version = ?,
           updated_at = ?
       WHERE id = ?
         AND organization_id = ?
         AND consumed_at IS NOT NULL
         AND comment IS NULL
         AND responded_at IS NOT NULL
         AND responded_at >= ?`,
    )
    .bind(
      encryptedComment,
      keyring.activeKeyId,
      nowMs,
      survey.id,
      survey.organization_id,
      commentWindowCutoff,
    )
    .run();

  if (getChangedRowCount(commentRes) !== 1) {
    throw new ConflictError(
      ERROR_CODES.CONFLICT,
      "This survey has already been rated or its comment window has closed.",
      {
        reason: "already_rated",
        alreadyRated: true,
      },
    );
  }

  await recordActivity(d1, {
    organizationId: survey.organization_id,
    ticketId: survey.ticket_id,
    actorUserId: null,
    actorType: "customer",
    actorLabel: "Customer",
    eventType: "csat.comment_added",
    entityType: "csat_survey",
    entityId: survey.id,
    metadata: {
      surveyId: survey.id,
      ticketId: survey.ticket_id,
      ticketNumber: survey.ticket_number,
      hasComment: true,
    },
    requestId: input.requestId,
    createdAt: nowMs,
  });

  return {
    ok: true,
    phase: "comment",
    surveyId: survey.id,
    rating: submittedRating ?? verified.payload.rating,
    hasComment: true,
    respondedAt: survey.responded_at,
    canAddComment: false,
    ticketNumber: survey.ticket_number,
    organizationName: survey.organization_name,
  };
}
