// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import * as z from "zod";
import { sanitizeHtml } from "../core";
import { assertSingleRowChanged, isUniqueConstraintError } from "../db/d1-helpers";
import {
  clampPaginationLimit,
  decodeKeysetCursor,
  encodeKeysetCursor,
  escapeSqlLike,
  resolveActorType,
} from "../repos";
import { ConflictError, ERROR_CODES, NotFoundError, ValidationError } from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import {
  BODY_FORMATS,
  KB_ARTICLE_STATUSES,
  type BodyFormat,
  type KbArticleStatus,
  type PaginatedResponse,
  type Principal,
} from "../shared/types";
import { buildActivityLogStatement, recordActivity } from "./primitives";

export const MAX_KB_SLUG_LENGTH = 120;
export const MAX_KB_BODY_LENGTH = 120_000;
export const DEFAULT_KB_LIST_LIMIT = 50;
export const MAX_KB_LIST_LIMIT = 100;

const KB_SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const VALID_BODY_FORMAT_SET = new Set<string>(BODY_FORMATS);
const VALID_KB_STATUS_SET = new Set<string>(KB_ARTICLE_STATUSES);

export interface KbActorContext {
  readonly principal: Principal;
  readonly actorLabel: string;
  readonly requestId?: string | null;
}

export interface KbArticleRecord {
  readonly id: string;
  readonly organizationId: string;
  readonly title: string;
  readonly slug: string;
  readonly category: string;
  readonly bodyFormat: BodyFormat;
  readonly body: string;
  readonly status: KbArticleStatus;
  readonly version: number;
  readonly publishedAt: number | null;
  readonly createdByUserId: string | null;
  readonly createdAt: number;
  readonly updatedAt: number;
}

export interface PublicHelpCenterArticle {
  readonly id: string;
  readonly title: string;
  readonly slug: string;
  readonly category: string;
  readonly bodyFormat: BodyFormat;
  readonly body: string;
  readonly publishedAt: number | null;
  readonly updatedAt: number;
}

export interface PublicHelpCenterOrganization {
  readonly name: string;
  readonly slug: string;
}

export interface PublicHelpCenterListResult extends PaginatedResponse<PublicHelpCenterArticle> {
  readonly organization: PublicHelpCenterOrganization;
  readonly categories: readonly string[];
}

export interface PublicHelpCenterDetailResult {
  readonly organization: PublicHelpCenterOrganization;
  readonly article: PublicHelpCenterArticle;
}

export interface ListKbArticlesOptions {
  readonly status?: string;
  readonly category?: string;
  readonly q?: string;
  readonly limit?: string | number;
  readonly cursor?: string;
}

export interface ListPublicHelpCenterOptions {
  readonly category?: string;
  readonly q?: string;
  readonly limit?: string | number;
  readonly cursor?: string;
}

export const createKbArticleSchema = z
  .object({
    title: z.string().trim().min(1).max(200),
    slug: z.string().trim().min(1).max(MAX_KB_SLUG_LENGTH).optional(),
    category: z.string().trim().min(1).max(100).optional(),
    bodyFormat: z.enum(BODY_FORMATS).optional(),
    body: z.string().min(1).max(MAX_KB_BODY_LENGTH),
    status: z.enum(KB_ARTICLE_STATUSES).optional(),
  })
  .strict();

export type CreateKbArticleInput = z.infer<typeof createKbArticleSchema>;

export const updateKbArticleSchema = z
  .object({
    title: z.string().trim().min(1).max(200).optional(),
    slug: z.string().trim().min(1).max(MAX_KB_SLUG_LENGTH).optional(),
    category: z.string().trim().min(1).max(100).optional(),
    bodyFormat: z.enum(BODY_FORMATS).optional(),
    body: z.string().min(1).max(MAX_KB_BODY_LENGTH).optional(),
    status: z.enum(KB_ARTICLE_STATUSES).optional(),
    version: z.number().int().min(1).optional(),
    expectedVersion: z.number().int().min(1).optional(),
  })
  .strict()
  .superRefine((data, ctx) => {
    if (data.version === undefined && data.expectedVersion === undefined) {
      ctx.addIssue({
        code: "custom",
        path: ["version"],
        message: "Optimistic concurrency version is required.",
      });
    }
    if (
      data.version !== undefined &&
      data.expectedVersion !== undefined &&
      data.version !== data.expectedVersion
    ) {
      ctx.addIssue({
        code: "custom",
        path: ["expectedVersion"],
        message: "version and expectedVersion must match when both are provided.",
      });
    }
    if (
      data.title === undefined &&
      data.slug === undefined &&
      data.category === undefined &&
      data.bodyFormat === undefined &&
      data.body === undefined &&
      data.status === undefined
    ) {
      ctx.addIssue({
        code: "custom",
        path: [],
        message: "At least one article field must be provided for update.",
      });
    }
  });

export type UpdateKbArticleInput = z.infer<typeof updateKbArticleSchema>;

interface KbArticleDbRow {
  readonly id: string;
  readonly organization_id: string;
  readonly title: string;
  readonly slug: string;
  readonly category: string;
  readonly body_format: string;
  readonly body: string;
  readonly status: string;
  readonly version: number;
  readonly published_at: number | null;
  readonly created_by_user_id: string | null;
  readonly created_at: number;
  readonly updated_at: number;
}

interface PublicKbArticleDbRow {
  readonly id: string;
  readonly title: string;
  readonly slug: string;
  readonly category: string;
  readonly body_format: string;
  readonly body: string;
  readonly published_at: number | null;
  readonly updated_at: number;
}

function normalizeBodyFormat(raw: string): BodyFormat {
  return VALID_BODY_FORMAT_SET.has(raw) ? (raw as BodyFormat) : "plain";
}

function normalizeKbStatus(raw: string): KbArticleStatus {
  return VALID_KB_STATUS_SET.has(raw) ? (raw as KbArticleStatus) : "draft";
}

function mapKbArticleRow(row: KbArticleDbRow): KbArticleRecord {
  return {
    id: row.id,
    organizationId: row.organization_id,
    title: row.title,
    slug: row.slug,
    category: row.category,
    bodyFormat: normalizeBodyFormat(row.body_format),
    body: row.body,
    status: normalizeKbStatus(row.status),
    version: row.version,
    publishedAt: row.published_at,
    createdByUserId: row.created_by_user_id,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function mapPublicKbArticleRow(row: PublicKbArticleDbRow): PublicHelpCenterArticle {
  return {
    id: row.id,
    title: row.title,
    slug: row.slug,
    category: row.category,
    bodyFormat: normalizeBodyFormat(row.body_format),
    body: row.body,
    publishedAt: row.published_at,
    updatedAt: row.updated_at,
  };
}

/**
 * Normalizes raw text into a canonical lowercase `[a-z0-9-]` Knowledge Base slug.
 */
export function slugifyKbSlug(raw: string): string {
  const cleaned = raw
    .normalize("NFKC")
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, MAX_KB_SLUG_LENGTH)
    .replace(/-+$/g, "");
  return cleaned;
}

function resolveSlug(explicitSlug: string | undefined, fallbackTitle?: string): string {
  if (explicitSlug !== undefined) {
    const normalized = slugifyKbSlug(explicitSlug);
    if (!KB_SLUG_RE.test(normalized)) {
      throw new ValidationError(
        "Slug must contain lowercase letters, numbers, or hyphens (`[a-z0-9-]`).",
      );
    }
    return normalized;
  }

  const fromTitle = fallbackTitle !== undefined ? slugifyKbSlug(fallbackTitle) : "";
  if (KB_SLUG_RE.test(fromTitle)) {
    return fromTitle;
  }

  const suffix = generateId(ID_PREFIXES.kbArticle)
    .slice(ID_PREFIXES.kbArticle.length, ID_PREFIXES.kbArticle.length + 10)
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "x");
  return `article-${suffix}`;
}

/**
 * Prepares an article body according to its explicit `bodyFormat`:
 * - `"html"`: sanitizes via O(n) allow-list `sanitizeHtml` from `src/core`.
 * - `"plain"`: preserved verbatim with zero HTML parsing or entity mangling.
 */
export function prepareKbBody(body: string, bodyFormat: BodyFormat): string {
  return bodyFormat === "html" ? sanitizeHtml(body) : body;
}

/**
 * Lists org Knowledge Base articles with optional `status`, `category`, and `q` search filtering
 * and bounded keyset pagination (`limit <= 100`).
 */
export async function listKbArticles(
  d1: D1Database,
  organizationId: string,
  options: ListKbArticlesOptions = {},
): Promise<PaginatedResponse<KbArticleRecord>> {
  const limit = clampPaginationLimit(options.limit, DEFAULT_KB_LIST_LIMIT, MAX_KB_LIST_LIMIT);
  const cursor = decodeKeysetCursor(options.cursor);

  const whereClauses: string[] = ["organization_id = ?"];
  const params: (string | number)[] = [organizationId];

  if (options.status !== undefined && options.status.trim().length > 0) {
    const status = options.status.trim();
    if (!VALID_KB_STATUS_SET.has(status)) {
      throw new ValidationError('status must be "draft" or "published".');
    }
    whereClauses.push("status = ?");
    params.push(status);
  }

  if (options.category !== undefined && options.category.trim().length > 0) {
    whereClauses.push("category = ?");
    params.push(options.category.trim());
  }

  if (options.q !== undefined && options.q.trim().length > 0) {
    const pattern = `%${escapeSqlLike(options.q.trim().slice(0, 200))}%`;
    whereClauses.push(
      `(title LIKE ? ESCAPE '\\' OR slug LIKE ? ESCAPE '\\' OR category LIKE ? ESCAPE '\\' OR body LIKE ? ESCAPE '\\')`,
    );
    params.push(pattern, pattern, pattern, pattern);
  }

  if (cursor) {
    whereClauses.push("(updated_at < ? OR (updated_at = ? AND id < ?))");
    params.push(cursor.sortKey, cursor.sortKey, cursor.id);
  }

  const res = await d1
    .prepare(
      `SELECT id, organization_id, title, slug, category, body_format, body, status,
              version, published_at, created_by_user_id, created_at, updated_at
       FROM kb_articles
       WHERE ${whereClauses.join(" AND ")}
       ORDER BY updated_at DESC, id DESC
       LIMIT ?`,
    )
    .bind(...params, limit + 1)
    .all<KbArticleDbRow>();

  const hasMore = res.results.length > limit;
  const slice = hasMore ? res.results.slice(0, limit) : res.results;
  const last = slice[slice.length - 1];

  return {
    items: slice.map(mapKbArticleRow),
    nextCursor:
      hasMore && last ? encodeKeysetCursor({ sortKey: last.updated_at, id: last.id }) : null,
    hasMore,
  };
}

/**
 * Fetches a single Knowledge Base article by ID within `organizationId` (`404` if missing).
 */
export async function getKbArticle(
  d1: D1Database,
  organizationId: string,
  articleId: string,
): Promise<KbArticleRecord> {
  const row = await d1
    .prepare(
      `SELECT id, organization_id, title, slug, category, body_format, body, status,
              version, published_at, created_by_user_id, created_at, updated_at
       FROM kb_articles
       WHERE organization_id = ? AND id = ?
       LIMIT 1`,
    )
    .bind(organizationId, articleId)
    .first<KbArticleDbRow>();

  if (!row) {
    throw new NotFoundError("Knowledge base article not found.");
  }

  return mapKbArticleRow(row);
}

/**
 * Creates a Knowledge Base article with auto-slugification, duplicate-slug `409 conflict`,
 * HTML sanitization when `bodyFormat === "html"` (plain stored verbatim), and `publishedAt` stamping.
 */
export async function createKbArticle(
  d1: D1Database,
  actor: KbActorContext,
  rawInput: unknown,
  nowMs: number = Date.now(),
): Promise<KbArticleRecord> {
  const input = createKbArticleSchema.parse(rawInput);
  const id = generateId(ID_PREFIXES.kbArticle);
  const slug = resolveSlug(input.slug, input.title);
  const category = input.category ?? "General";
  const bodyFormat: BodyFormat = input.bodyFormat ?? "plain";
  const body = prepareKbBody(input.body, bodyFormat);
  const status: KbArticleStatus = input.status ?? "draft";
  const publishedAt = status === "published" ? nowMs : null;

  const insertStmt = d1
    .prepare(
      `INSERT INTO kb_articles (
         id, organization_id, title, slug, category, body_format, body, status,
         version, published_at, created_by_user_id, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      actor.principal.organizationId,
      input.title,
      slug,
      category,
      bodyFormat,
      body,
      status,
      publishedAt,
      actor.principal.userId,
      nowMs,
      nowMs,
    );

  const activityStmt = buildActivityLogStatement(d1, {
    organizationId: actor.principal.organizationId,
    actorUserId: actor.principal.userId,
    actorType: resolveActorType(actor.principal),
    actorLabel: actor.actorLabel,
    eventType: "kb.article_created",
    entityType: "kb_article",
    entityId: id,
    metadata: {
      articleId: id,
      slug,
      status,
      bodyFormat,
    },
    requestId: actor.requestId,
    createdAt: nowMs,
  }).statement;

  try {
    await d1.batch([insertStmt, activityStmt]);
  } catch (err: unknown) {
    if (isUniqueConstraintError(err)) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        `A knowledge base article with slug "${slug}" already exists in this organization.`,
      );
    }
    throw err;
  }

  return {
    id,
    organizationId: actor.principal.organizationId,
    title: input.title,
    slug,
    category,
    bodyFormat,
    body,
    status,
    version: 1,
    publishedAt,
    createdByUserId: actor.principal.userId,
    createdAt: nowMs,
    updatedAt: nowMs,
  };
}

/**
 * Updates a Knowledge Base article with mandatory optimistic concurrency (`WHERE version = :expectedVersion`),
 * returning `409 kb_version_conflict` on version mismatch and `409 conflict` on duplicate slug.
 */
export async function updateKbArticle(
  d1: D1Database,
  actor: KbActorContext,
  articleId: string,
  rawInput: unknown,
  nowMs: number = Date.now(),
): Promise<KbArticleRecord> {
  const input = updateKbArticleSchema.parse(rawInput);
  const expectedVersion = (input.version ?? input.expectedVersion) as number;

  const existing = await d1
    .prepare(
      `SELECT id, organization_id, title, slug, category, body_format, body, status,
              version, published_at, created_by_user_id, created_at, updated_at
       FROM kb_articles
       WHERE organization_id = ? AND id = ?
       LIMIT 1`,
    )
    .bind(actor.principal.organizationId, articleId)
    .first<KbArticleDbRow>();

  if (!existing) {
    throw new NotFoundError("Knowledge base article not found.");
  }

  const nextTitle = input.title ?? existing.title;
  const nextSlug = input.slug !== undefined ? resolveSlug(input.slug) : existing.slug;
  const nextCategory = input.category ?? existing.category;
  const nextBodyFormat: BodyFormat = input.bodyFormat ?? normalizeBodyFormat(existing.body_format);
  const rawNextBody = input.body ?? existing.body;
  const nextBody = prepareKbBody(rawNextBody, nextBodyFormat);
  const nextStatus: KbArticleStatus = input.status ?? normalizeKbStatus(existing.status);
  const nextPublishedAt = nextStatus === "published" ? (existing.published_at ?? nowMs) : null;

  try {
    const updateRes = await d1
      .prepare(
        `UPDATE kb_articles
         SET title = ?,
             slug = ?,
             category = ?,
             body_format = ?,
             body = ?,
             status = ?,
             published_at = ?,
             version = version + 1,
             updated_at = ?
         WHERE id = ?
           AND organization_id = ?
           AND version = ?`,
      )
      .bind(
        nextTitle,
        nextSlug,
        nextCategory,
        nextBodyFormat,
        nextBody,
        nextStatus,
        nextPublishedAt,
        nowMs,
        articleId,
        actor.principal.organizationId,
        expectedVersion,
      )
      .run();

    assertSingleRowChanged(
      updateRes,
      () =>
        new ConflictError(
          ERROR_CODES.KB_VERSION_CONFLICT,
          "This article changed in another session. Reload the latest version and try again.",
          { expectedVersion, currentVersion: existing.version },
        ),
    );
  } catch (err: unknown) {
    if (isUniqueConstraintError(err)) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        `A knowledge base article with slug "${nextSlug}" already exists in this organization.`,
      );
    }
    throw err;
  }

  const nextVersion = expectedVersion + 1;

  await recordActivity(d1, {
    organizationId: actor.principal.organizationId,
    actorUserId: actor.principal.userId,
    actorType: resolveActorType(actor.principal),
    actorLabel: actor.actorLabel,
    eventType: "kb.article_updated",
    entityType: "kb_article",
    entityId: articleId,
    metadata: {
      articleId,
      slug: nextSlug,
      status: nextStatus,
      bodyFormat: nextBodyFormat,
      version: nextVersion,
    },
    requestId: actor.requestId,
    createdAt: nowMs,
  });

  return {
    id: existing.id,
    organizationId: existing.organization_id,
    title: nextTitle,
    slug: nextSlug,
    category: nextCategory,
    bodyFormat: nextBodyFormat,
    body: nextBody,
    status: nextStatus,
    version: nextVersion,
    publishedAt: nextPublishedAt,
    createdByUserId: existing.created_by_user_id,
    createdAt: existing.created_at,
    updatedAt: nowMs,
  };
}

/**
 * Deletes a Knowledge Base article within `organizationId` and records an activity log entry.
 */
export async function deleteKbArticle(
  d1: D1Database,
  actor: KbActorContext,
  articleId: string,
  nowMs: number = Date.now(),
): Promise<{ readonly ok: true; readonly deletedId: string }> {
  const deleted = await d1
    .prepare("DELETE FROM kb_articles WHERE organization_id = ? AND id = ? RETURNING id")
    .bind(actor.principal.organizationId, articleId)
    .first<{ id: string }>();

  if (!deleted) {
    throw new NotFoundError("Knowledge base article not found.");
  }

  await recordActivity(d1, {
    organizationId: actor.principal.organizationId,
    actorUserId: actor.principal.userId,
    actorType: resolveActorType(actor.principal),
    actorLabel: actor.actorLabel,
    eventType: "kb.article_deleted",
    entityType: "kb_article",
    entityId: articleId,
    metadata: { articleId },
    requestId: actor.requestId,
    createdAt: nowMs,
  });

  return { ok: true, deletedId: articleId };
}

async function resolvePublicWorkspaceBySlug(
  d1: D1Database,
  workspaceSlug: string,
): Promise<{ readonly id: string; readonly name: string; readonly slug: string }> {
  const normalized = workspaceSlug.trim().toLowerCase();
  if (normalized.length === 0 || normalized.length > 120) {
    throw new NotFoundError("Help center not found.");
  }

  const org = await d1
    .prepare("SELECT id, name, slug FROM organizations WHERE slug = ? LIMIT 1")
    .bind(normalized)
    .first<{ id: string; name: string; slug: string }>();

  if (!org) {
    throw new NotFoundError("Help center not found.");
  }

  return org;
}

/**
 * Public Help Center listing (`GET /api/help-center/:workspace`):
 * resolves organization by `slug` (`404` on unknown workspace) and returns ONLY
 * `status = 'published'` articles and categories, with bounded keyset pagination.
 */
export async function listPublicHelpCenterArticles(
  d1: D1Database,
  workspaceSlug: string,
  options: ListPublicHelpCenterOptions = {},
): Promise<PublicHelpCenterListResult> {
  const org = await resolvePublicWorkspaceBySlug(d1, workspaceSlug);
  const limit = clampPaginationLimit(options.limit, DEFAULT_KB_LIST_LIMIT, MAX_KB_LIST_LIMIT);
  const cursor = decodeKeysetCursor(options.cursor);

  const whereClauses: string[] = ["organization_id = ?", "status = 'published'"];
  const params: (string | number)[] = [org.id];

  if (options.category !== undefined && options.category.trim().length > 0) {
    whereClauses.push("category = ?");
    params.push(options.category.trim());
  }

  if (options.q !== undefined && options.q.trim().length > 0) {
    const pattern = `%${escapeSqlLike(options.q.trim().slice(0, 200))}%`;
    whereClauses.push(
      `(title LIKE ? ESCAPE '\\' OR category LIKE ? ESCAPE '\\' OR body LIKE ? ESCAPE '\\')`,
    );
    params.push(pattern, pattern, pattern);
  }

  if (cursor) {
    whereClauses.push("(updated_at < ? OR (updated_at = ? AND id < ?))");
    params.push(cursor.sortKey, cursor.sortKey, cursor.id);
  }

  const [articlesRes, categoriesRes] = await d1.batch([
    d1
      .prepare(
        `SELECT id, title, slug, category, body_format, body, published_at, updated_at
         FROM kb_articles
         WHERE ${whereClauses.join(" AND ")}
         ORDER BY updated_at DESC, id DESC
         LIMIT ?`,
      )
      .bind(...params, limit + 1),
    d1
      .prepare(
        `SELECT DISTINCT category
         FROM kb_articles
         WHERE organization_id = ? AND status = 'published'
         ORDER BY category ASC
         LIMIT 100`,
      )
      .bind(org.id),
  ]);

  const rawArticles = (articlesRes?.results ?? []) as unknown as PublicKbArticleDbRow[];
  const rawCategories = (categoriesRes?.results ?? []) as unknown as Array<{ category: string }>;

  const hasMore = rawArticles.length > limit;
  const slice = hasMore ? rawArticles.slice(0, limit) : rawArticles;
  const last = slice[slice.length - 1];

  return {
    organization: {
      name: org.name,
      slug: org.slug,
    },
    categories: rawCategories.map((c) => c.category),
    items: slice.map(mapPublicKbArticleRow),
    nextCursor:
      hasMore && last ? encodeKeysetCursor({ sortKey: last.updated_at, id: last.id }) : null,
    hasMore,
  };
}

/**
 * Public Help Center article detail (`GET /api/help-center/:workspace/:slug`):
 * returns ONLY `status = 'published'` articles with explicit `bodyFormat`.
 * Returns identical `404` for drafts and non-existent slugs so draft existence is never leaked.
 */
export async function getPublicHelpCenterArticle(
  d1: D1Database,
  workspaceSlug: string,
  articleSlug: string,
): Promise<PublicHelpCenterDetailResult> {
  const org = await resolvePublicWorkspaceBySlug(d1, workspaceSlug);
  const normalizedSlug = articleSlug.trim().toLowerCase();
  if (normalizedSlug.length === 0 || normalizedSlug.length > MAX_KB_SLUG_LENGTH) {
    throw new NotFoundError("Article not found.");
  }

  const row = await d1
    .prepare(
      `SELECT id, title, slug, category, body_format, body, published_at, updated_at
       FROM kb_articles
       WHERE organization_id = ? AND slug = ? AND status = 'published'
       LIMIT 1`,
    )
    .bind(org.id, normalizedSlug)
    .first<PublicKbArticleDbRow>();

  if (!row) {
    throw new NotFoundError("Article not found.");
  }

  return {
    organization: {
      name: org.name,
      slug: org.slug,
    },
    article: mapPublicKbArticleRow(row),
  };
}
