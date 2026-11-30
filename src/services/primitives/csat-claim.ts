// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { CSAT_DEFAULT_TTL_SECONDS, signCsatToken, type Keyring } from "../../crypto";
import { getChangedRowCount } from "../../db/d1-helpers";
import { ConflictError, ERROR_CODES } from "../../shared/errors";
import { generateId, ID_PREFIXES } from "../../shared/ids";
import type { CsatRating } from "../../shared/types";

export const SATISFACTION_SETTING_KEY = "satisfaction";

/**
 * Sentinel `sent_at` value (`0`) for a deferred `csat_surveys` reservation before outbound
 * delivery succeeds (`csat_surveys.sent_at` is `INTEGER NOT NULL`).
 * Flipped to epoch ms by `markCsatSurveySent` once `transport.send()` succeeds, or deleted by
 * `rollbackUnsentCsatSurvey` on terminal pre-send failure.
 */
export const CSAT_UNSENT_SENTINEL = 0;

export interface OrgSatisfactionSetting {
  readonly enabled: boolean;
  readonly promptText?: string;
}

export interface EnsureCsatSurveyInput {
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

export interface CsatSurveyClaimResult {
  readonly enabled: boolean;
  readonly surveyId: string | null;
  readonly created: boolean;
  readonly alreadyConsumed: boolean;
  readonly expiresAt: number | null;
  readonly tokens: Readonly<Record<CsatRating, string>> | null;
  readonly ratingUrls: CsatRatingUrls | null;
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
  readonly ratingUrls: CsatRatingUrls | null;
}

function normalizeBaseAppUrl(appUrl: string): string {
  const trimmed = appUrl.trim();
  let end = trimmed.length;
  while (end > 0 && trimmed.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return trimmed.slice(0, end);
}

async function mintCsatTokensAndUrls(
  keyring: Keyring,
  ticketId: string,
  expiresAtMs: number,
  appUrl: string,
): Promise<{
  readonly tokens: Readonly<Record<CsatRating, string>>;
  readonly urls: CsatRatingUrls;
}> {
  const expiresAtSec = Math.floor(expiresAtMs / 1_000);
  const [token1, token3, token5] = await Promise.all([
    signCsatToken(keyring, { ticketId, rating: 1, expiresAtSec }),
    signCsatToken(keyring, { ticketId, rating: 3, expiresAtSec }),
    signCsatToken(keyring, { ticketId, rating: 5, expiresAtSec }),
  ]);

  const baseUrl = normalizeBaseAppUrl(appUrl);
  const tokens: Readonly<Record<CsatRating, string>> = {
    1: token1,
    3: token3,
    5: token5,
  };
  const urls: CsatRatingUrls = {
    1: `${baseUrl}/rate/${token1}`,
    3: `${baseUrl}/rate/${token3}`,
    5: `${baseUrl}/rate/${token5}`,
  };

  return { tokens, urls };
}

/**
 * Checks whether CSAT satisfaction surveys are enabled in `organization_settings` (`key = 'satisfaction'`).
 */
export async function isOrgSatisfactionEnabled(
  d1: D1Database,
  organizationId: string,
): Promise<boolean> {
  const row = await d1
    .prepare(
      "SELECT value FROM organization_settings WHERE organization_id = ? AND key = ? LIMIT 1",
    )
    .bind(organizationId, SATISFACTION_SETTING_KEY)
    .first<{ value: string }>();

  if (!row) {
    return false;
  }

  try {
    const parsed = JSON.parse(row.value) as { readonly enabled?: unknown };
    return parsed !== null && typeof parsed === "object" && parsed.enabled === true;
  } catch {
    return false;
  }
}

/**
 * Deferred CSAT reservation (Spec 01 §3.6 / M10):
 * - Checks `isOrgSatisfactionEnabled`.
 * - Idempotently inserts `csat_surveys` (`UNIQUE(ticket_id)`) with `sent_at = 0` (`CSAT_UNSENT_SENTINEL`)
 *   so rejected/failed outbound sends NEVER corrupt `surveysSent` metrics.
 * - Call `markCsatSurveySent(...)` ONLY AFTER `transport.send()` succeeds, or
 *   `rollbackUnsentCsatSurvey(...)` on terminal pre-send failure.
 */
export async function reserveCsatSurveyForSend(
  d1: D1Database,
  keyring: Keyring,
  input: EnsureCsatSurveyInput,
): Promise<ReserveCsatSurveyResult> {
  const enabled = await isOrgSatisfactionEnabled(d1, input.organizationId);
  if (!enabled) {
    return {
      enabled: false,
      surveyId: null,
      createdNew: false,
      alreadySent: false,
      alreadyConsumed: false,
      expiresAt: null,
      tokens: null,
      urls: null,
      ratingUrls: null,
    };
  }

  const nowMs = input.nowMs ?? Date.now();
  const ttlSeconds = input.ttlSeconds ?? CSAT_DEFAULT_TTL_SECONDS;
  const candidateSurveyId = generateId(ID_PREFIXES.csatSurvey);
  const candidateExpiresAt = nowMs + ttlSeconds * 1_000;

  const inserted = await d1
    .prepare(
      `INSERT INTO csat_surveys (
         id, organization_id, ticket_id, customer_id, message_id,
         rating, comment, enc_key_version, sent_at, expires_at,
         responded_at, consumed_at, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, NULL, NULL, ?, ?)
       ON CONFLICT(ticket_id) DO NOTHING
       RETURNING id, sent_at, expires_at, responded_at, consumed_at`,
    )
    .bind(
      candidateSurveyId,
      input.organizationId,
      input.ticketId,
      input.customerId,
      input.messageId ?? null,
      keyring.activeKeyId,
      CSAT_UNSENT_SENTINEL,
      candidateExpiresAt,
      nowMs,
      nowMs,
    )
    .first<{
      id: string;
      sent_at: number;
      expires_at: number;
      responded_at: number | null;
      consumed_at: number | null;
    }>();

  let surveyId: string;
  let expiresAt: number;
  let alreadySent: boolean;
  let alreadyConsumed: boolean;
  let createdNew: boolean;

  if (inserted) {
    surveyId = inserted.id;
    expiresAt = inserted.expires_at;
    alreadySent = inserted.sent_at > 0;
    alreadyConsumed = inserted.consumed_at !== null || inserted.responded_at !== null;
    createdNew = true;
  } else {
    const existing = await d1
      .prepare(
        `SELECT id, sent_at, expires_at, responded_at, consumed_at
         FROM csat_surveys
         WHERE ticket_id = ? AND organization_id = ?
         LIMIT 1`,
      )
      .bind(input.ticketId, input.organizationId)
      .first<{
        id: string;
        sent_at: number;
        expires_at: number;
        responded_at: number | null;
        consumed_at: number | null;
      }>();

    if (!existing) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        "CSAT survey already exists for this ticket in another scope.",
      );
    }
    surveyId = existing.id;
    expiresAt = existing.expires_at;
    alreadySent = existing.sent_at > 0;
    alreadyConsumed = existing.consumed_at !== null || existing.responded_at !== null;
    createdNew = false;
  }

  if (alreadyConsumed) {
    return {
      enabled: true,
      surveyId,
      createdNew: false,
      alreadySent,
      alreadyConsumed: true,
      expiresAt,
      tokens: null,
      urls: null,
      ratingUrls: null,
    };
  }

  const { tokens, urls } = await mintCsatTokensAndUrls(
    keyring,
    input.ticketId,
    expiresAt,
    input.appUrl,
  );

  return {
    enabled: true,
    surveyId,
    createdNew,
    alreadySent,
    alreadyConsumed: false,
    expiresAt,
    tokens,
    urls,
    ratingUrls: urls,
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

/**
 * Checks `satisfaction` org setting, idempotently inserts or reads `csat_surveys` (`UNIQUE(ticket_id)`),
 * stamps `sent_at`, and returns signed 30-day rating tokens & URLs (`1`, `3`, `5`) via `signCsatToken`.
 */
export async function ensureCsatSurvey(
  d1: D1Database,
  keyring: Keyring,
  input: EnsureCsatSurveyInput,
): Promise<CsatSurveyClaimResult> {
  const enabled = await isOrgSatisfactionEnabled(d1, input.organizationId);
  if (!enabled) {
    return {
      enabled: false,
      surveyId: null,
      created: false,
      alreadyConsumed: false,
      expiresAt: null,
      tokens: null,
      ratingUrls: null,
    };
  }

  const nowMs = input.nowMs ?? Date.now();
  const ttlSeconds = input.ttlSeconds ?? CSAT_DEFAULT_TTL_SECONDS;
  const candidateSurveyId = generateId(ID_PREFIXES.csatSurvey);
  const candidateExpiresAt = nowMs + ttlSeconds * 1_000;

  const inserted = await d1
    .prepare(
      `INSERT INTO csat_surveys (
         id, organization_id, ticket_id, customer_id, message_id,
         rating, comment, enc_key_version, sent_at, expires_at,
         responded_at, consumed_at, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, NULL, NULL, ?, ?)
       ON CONFLICT(ticket_id) DO NOTHING
       RETURNING id, expires_at, consumed_at`,
    )
    .bind(
      candidateSurveyId,
      input.organizationId,
      input.ticketId,
      input.customerId,
      input.messageId ?? null,
      keyring.activeKeyId,
      nowMs,
      candidateExpiresAt,
      nowMs,
      nowMs,
    )
    .first<{ id: string; expires_at: number; consumed_at: number | null }>();

  let surveyId: string;
  let expiresAt: number;
  let consumedAt: number | null;
  let created: boolean;

  if (inserted) {
    surveyId = inserted.id;
    expiresAt = inserted.expires_at;
    consumedAt = inserted.consumed_at;
    created = true;
  } else {
    const existing = await d1
      .prepare(
        `SELECT id, expires_at, consumed_at
         FROM csat_surveys
         WHERE ticket_id = ? AND organization_id = ?
         LIMIT 1`,
      )
      .bind(input.ticketId, input.organizationId)
      .first<{ id: string; expires_at: number; consumed_at: number | null }>();

    if (!existing) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        "CSAT survey already exists for this ticket in another scope.",
      );
    }
    surveyId = existing.id;
    expiresAt = existing.expires_at;
    consumedAt = existing.consumed_at;
    created = false;
  }

  const { tokens, urls } = await mintCsatTokensAndUrls(
    keyring,
    input.ticketId,
    expiresAt,
    input.appUrl,
  );

  return {
    enabled: true,
    surveyId,
    created,
    alreadyConsumed: consumedAt !== null,
    expiresAt,
    tokens,
    ratingUrls: urls,
  };
}
