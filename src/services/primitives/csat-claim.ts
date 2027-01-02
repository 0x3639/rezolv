// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { CSAT_DEFAULT_TTL_SECONDS, signCsatToken, type Keyring } from "../../crypto";
import { getChangedRowCount } from "../../db/d1-helpers";
import { ConflictError, ERROR_CODES } from "../../shared/errors";
import { generateId, ID_PREFIXES } from "../../shared/ids";
import type { CsatRating } from "../../shared/types";
import { query, queryAll } from "./batch";

export const SATISFACTION_SETTING_KEY = "satisfaction";

/**
 * Sentinel `sent_at` value (`0`) for a deferred `csat_surveys` reservation before outbound
 * delivery succeeds (`csat_surveys.sent_at` is `INTEGER NOT NULL`).
 * Flipped to epoch ms by `markCsatSurveySent` once `transport.send()` succeeds, or deleted by
 * `rollbackUnsentCsatSurvey` on terminal pre-send failure.
 */
export const CSAT_UNSENT_SENTINEL = 0;

export interface ReserveCsatSurveyInput {
  readonly organizationId: string;
  readonly ticketId: string;
  readonly customerId: string;
  readonly messageId?: string | null;
  readonly appUrl: string;
  readonly nowMs?: number;
  readonly ttlSeconds?: number;
}

export interface CsatRatingUrls {
  readonly 1: string;
  readonly 3: string;
  readonly 5: string;
}

export interface ReserveCsatSurveyResult {
  readonly enabled: boolean;
  readonly surveyId: string | null;
  readonly createdNew: boolean;
  readonly alreadySent: boolean;
  readonly alreadyConsumed: boolean;
  readonly expiresAt: number | null;
  readonly tokens: Readonly<Record<CsatRating, string>> | null;
  readonly urls: CsatRatingUrls | null;
}

function normalizeBaseAppUrl(appUrl: string): string {
  const trimmed = appUrl.trim();
  let end = trimmed.length;
  while (end > 0 && trimmed.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return trimmed.slice(0, end);
}

async function mintRatingLinks(
  keyring: Keyring,
  ticketId: string,
  expiresAtMs: number,
  appUrl: string,
): Promise<Pick<ReserveCsatSurveyResult, "tokens" | "urls">> {
  const expiresAtSec = Math.floor(expiresAtMs / 1_000);
  const [low, middle, high] = await Promise.all([
    signCsatToken(keyring, { ticketId, rating: 1, expiresAtSec }),
    signCsatToken(keyring, { ticketId, rating: 3, expiresAtSec }),
    signCsatToken(keyring, { ticketId, rating: 5, expiresAtSec }),
  ]);
  const rateUrl = `${normalizeBaseAppUrl(appUrl)}/rate/`;
  return {
    tokens: { 1: low, 3: middle, 5: high },
    urls: { 1: rateUrl + low, 3: rateUrl + middle, 5: rateUrl + high },
  };
}

/** Whether the stored `satisfaction` setting turns CSAT surveys on. */
export function parseSatisfactionEnabled(value: string | undefined): boolean {
  if (value === undefined) {
    return false;
  }
  try {
    const parsed = JSON.parse(value) as { readonly enabled?: unknown } | null;
    return parsed?.enabled === true;
  } catch {
    return false;
  }
}

/**
 * Checks whether CSAT satisfaction surveys are enabled in `organization_settings` (`key = 'satisfaction'`).
 */
export async function isOrgSatisfactionEnabled(
  d1: D1Database,
  organizationId: string,
): Promise<boolean> {
  const row = await query(
    d1,
    "SELECT value FROM organization_settings WHERE organization_id = ? AND key = ? LIMIT 1",
    organizationId,
    SATISFACTION_SETTING_KEY,
  ).first<{ value: string }>();
  return parseSatisfactionEnabled(row?.value);
}

interface SurveyRow {
  readonly id: string;
  readonly sent_at: number;
  readonly expires_at: number;
  readonly responded_at: number | null;
  readonly consumed_at: number | null;
}

/**
 * Deferred CSAT reservation (Spec 01 §3.6 / M10):
 * - Checks `isOrgSatisfactionEnabled`.
 * - Idempotently inserts `csat_surveys` (`UNIQUE(ticket_id)`) with `sent_at = 0` (`CSAT_UNSENT_SENTINEL`)
 *   so rejected/failed outbound sends NEVER corrupt `surveysSent` metrics.
 * - A ticket resolved again after its unanswered survey expired gets that survey renewed: the links
 *   mailed now must work.
 * - Call `markCsatSurveySent(...)` ONLY AFTER `transport.send()` succeeds, or
 *   `rollbackUnsentCsatSurvey(...)` on terminal pre-send failure.
 */
export async function reserveCsatSurveyForSend(
  d1: D1Database,
  keyring: Keyring,
  input: ReserveCsatSurveyInput,
): Promise<ReserveCsatSurveyResult> {
  const { organizationId, ticketId, nowMs = Date.now() } = input;
  if (!(await isOrgSatisfactionEnabled(d1, organizationId))) {
    return {
      enabled: false,
      surveyId: null,
      createdNew: false,
      alreadySent: false,
      alreadyConsumed: false,
      expiresAt: null,
      tokens: null,
      urls: null,
    };
  }

  const candidateId = generateId(ID_PREFIXES.csatSurvey);
  const {
    surveys: [survey],
  } = await queryAll(d1, {
    claim: query(
      d1,
      `INSERT INTO csat_surveys (
         id, organization_id, ticket_id, customer_id, message_id,
         enc_key_version, sent_at, expires_at, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(ticket_id) DO UPDATE
       SET expires_at = excluded.expires_at, updated_at = excluded.updated_at
       WHERE csat_surveys.organization_id = excluded.organization_id
         AND csat_surveys.expires_at <= excluded.updated_at
         AND csat_surveys.responded_at IS NULL
         AND csat_surveys.consumed_at IS NULL`,
      candidateId,
      organizationId,
      ticketId,
      input.customerId,
      input.messageId ?? null,
      keyring.activeKeyId,
      CSAT_UNSENT_SENTINEL,
      nowMs + (input.ttlSeconds ?? CSAT_DEFAULT_TTL_SECONDS) * 1_000,
      nowMs,
      nowMs,
    ),
    surveys: query<SurveyRow>(
      d1,
      `SELECT id, sent_at, expires_at, responded_at, consumed_at
       FROM csat_surveys
       WHERE ticket_id = ? AND organization_id = ?
       LIMIT 1`,
      ticketId,
      organizationId,
    ),
  });
  if (!survey) {
    throw new ConflictError(
      ERROR_CODES.CONFLICT,
      "CSAT survey already exists for this ticket in another scope.",
    );
  }

  const alreadyConsumed = survey.consumed_at !== null || survey.responded_at !== null;
  const links = alreadyConsumed
    ? { tokens: null, urls: null }
    : await mintRatingLinks(keyring, ticketId, survey.expires_at, input.appUrl);
  return {
    enabled: true,
    surveyId: survey.id,
    createdNew: survey.id === candidateId,
    alreadySent: survey.sent_at > 0,
    alreadyConsumed,
    expiresAt: survey.expires_at,
    ...links,
  };
}

/**
 * Stamps `sent_at` on a reserved `csat_surveys` row ONLY after outbound email delivery succeeds.
 * Preserves any previously stamped positive `sent_at` timestamp.
 */
export async function markCsatSurveySent(
  d1: D1Database,
  organizationId: string,
  ticketId: string,
  sentAtMs: number = Date.now(),
): Promise<boolean> {
  const res = await d1
    .prepare(
      `UPDATE csat_surveys
       SET sent_at = CASE WHEN sent_at = 0 THEN ? ELSE sent_at END,
           updated_at = ?
       WHERE organization_id = ? AND ticket_id = ?`,
    )
    .bind(sentAtMs, sentAtMs, organizationId, ticketId)
    .run();
  return getChangedRowCount(res) > 0;
}

/**
 * Rolls back an unsent (`sent_at = 0`) CSAT survey reservation after a terminal pre-send failure.
 * Never deletes a survey that was already sent (`sent_at > 0`) or responded to.
 */
export async function rollbackUnsentCsatSurvey(
  d1: D1Database,
  organizationId: string,
  ticketId: string,
): Promise<boolean> {
  const res = await d1
    .prepare(
      `DELETE FROM csat_surveys
       WHERE organization_id = ?
         AND ticket_id = ?
         AND sent_at = 0
         AND responded_at IS NULL
         AND consumed_at IS NULL`,
    )
    .bind(organizationId, ticketId)
    .run();
  return getChangedRowCount(res) > 0;
}
