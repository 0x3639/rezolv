// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import * as z from "zod";
import { sanitizeHtml } from "../core";
import { isUniqueConstraintError } from "../db/d1-helpers";
import { camelRow, type DbRow } from "../db/rows";
import { clampPaginationLimit, decodeKeysetCursor } from "../repos";
import { ConflictError, ERROR_CODES, NotFoundError, ValidationError } from "../shared/errors";
import { generateId, ID_PREFIXES } from "../shared/ids";
import {
  BODY_FORMATS,
  KB_ARTICLE_STATUSES,
  type BodyFormat,
  type KbArticleStatus,
  type PaginatedResponse,
} from "../shared/types";
import {
  assignColumns,
  auditedWrite,
  insertColumns,
  toKeysetPage,
  type ServiceActor,
} from "./config-helpers";

const MAX_KB_SLUG_LENGTH = 120;
const MAX_KB_BODY_LENGTH = 120_000;
const DEFAULT_KB_LIST_LIMIT = 50;
const MAX_KB_LIST_LIMIT = 100;
/** Covers every letter of the Cyrillic or Greek alphabet while staying below D1's 100 parameters. */
const MAX_FOLDED_LETTERS = 33;

const KB_SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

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

export type PublicHelpCenterArticle = Omit<
  KbArticleRecord,
  "organizationId" | "status" | "version" | "createdByUserId" | "createdAt"
>;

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

export interface ListPublicHelpCenterOptions {
  readonly category?: string;
  readonly q?: string;
  readonly limit?: string | number;
  readonly cursor?: string;
}

export interface ListKbArticlesOptions extends ListPublicHelpCenterOptions {
  readonly status?: string;
}

const articleFields = z
  .object({
    title: z.string().trim().min(1).max(200),
    slug: z.string().trim().min(1).max(MAX_KB_SLUG_LENGTH).optional(),
    category: z.string().trim().min(1).max(100).optional(),
    bodyFormat: z.enum(BODY_FORMATS).optional(),
    body: z.string().min(1).max(MAX_KB_BODY_LENGTH),
    status: z.enum(KB_ARTICLE_STATUSES).optional(),
  })
  .strict();

const versionSchema = z.number().int().min(1).optional();

const updateKbArticleSchema = articleFields
  .partial()
  .extend({ version: versionSchema, expectedVersion: versionSchema })
  .transform(({ version, expectedVersion = version, ...fields }, ctx) => {
    if (expectedVersion === undefined) {
      ctx.addIssue({
        code: "custom",
        path: ["version"],
        message: "Optimistic concurrency version is required.",
      });
      return z.NEVER;
    }
    if (version !== undefined && version !== expectedVersion) {
      ctx.addIssue({
        code: "custom",
        path: ["expectedVersion"],
        message: "version and expectedVersion must match when both are provided.",
      });
    }
    if (Object.values(fields).every((value) => value === undefined)) {
      ctx.addIssue({
        code: "custom",
        path: [],
        message: "At least one article field must be provided for update.",
      });
    }
    return { expectedVersion, fields };
  });

const PUBLIC_COLUMNS = "id, title, slug, category, body_format, body, published_at, updated_at";
const ARTICLE_COLUMNS = `${PUBLIC_COLUMNS}, organization_id, status, version, created_by_user_id,
              created_at`;

/**
 * Normalizes raw text into a canonical lowercase `[a-z0-9-]` Knowledge Base slug.
 */
function slugifyKbSlug(raw: string): string {
  return raw
    .normalize("NFKC")
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, MAX_KB_SLUG_LENGTH)
    .replace(/-+$/g, "");
}

function resolveExplicitSlug(slug: string): string {
  const normalized = slugifyKbSlug(slug);
  if (!KB_SLUG_RE.test(normalized)) {
    throw new ValidationError(
      "Slug must contain lowercase letters, numbers, or hyphens (`[a-z0-9-]`).",
    );
  }
  return normalized;
}

function slugFromTitle(title: string): string {
  const fromTitle = slugifyKbSlug(title);
  if (fromTitle !== "") {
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
function prepareKbBody(body: string, bodyFormat: BodyFormat): string {
  return bodyFormat === "html" ? sanitizeHtml(body) : body;
}

/**
 * Case-insensitive "contains" filter over one or more NOT NULL columns.
 *
 * `LIKE` is not an option: D1 rejects patterns above 50 bytes, which is a normal search sentence.
 * SQLite's `lower()` only folds ASCII, so the other letters of the query are folded one by one.
 */
export function textSearchFilter(
  columns: readonly string[],
  query: string,
): { readonly sql: string; readonly params: readonly string[] } {
  // Letter by letter: a whole word would end in `ς`, which no stored capital `Σ` is folded to.
  const needle = [...query]
    .map((char) => char.toLowerCase())
    .join("")
    .replaceAll("ς", "σ");
  const folds = new Map<string, string>(needle.includes("σ") ? [["ς", "σ"]] : []);
  // The query's own letters as well: some fold to several characters, which lead back to no letter.
  for (const char of needle + query) {
    const [upper, lower] = [char.toUpperCase(), char.toLowerCase()];
    if (char > "\x7f" && upper !== lower && !folds.has(upper) && folds.size < MAX_FOLDED_LETTERS) {
      folds.set(upper, lower);
    }
  }

  // The separator keeps a query from matching across two columns.
  const haystack = [...folds].reduce(
    (sql) => `replace(${sql}, ?, ?)`,
    `lower(${columns.join(" || char(31) || ")})`,
  );
  return { sql: `instr(${haystack}, ?) > 0`, params: [...[...folds].flat(), needle] };
}

/** Filters, order and page size shared by the staff and the public article list. */
function articlePage(
  options: ListPublicHelpCenterOptions,
  searchColumns: readonly string[],
): { readonly sql: string; readonly params: (string | number)[]; readonly limit: number } {
  const limit = clampPaginationLimit(options.limit, DEFAULT_KB_LIST_LIMIT, MAX_KB_LIST_LIMIT);
  const cursor = decodeKeysetCursor(options.cursor);
  const category = options.category?.trim();
  const q = options.q?.trim().slice(0, 200);

  let sql = "";
  const params: (string | number)[] = [];
  if (category) {
    sql += " AND category = ?";
    params.push(category);
  }
  if (q) {
    const filter = textSearchFilter(searchColumns, q);
    sql += ` AND ${filter.sql}`;
    params.push(...filter.params);
  }
  if (cursor) {
    sql += " AND (updated_at < ? OR (updated_at = ? AND id < ?))";
    params.push(cursor.sortKey, cursor.sortKey, cursor.id);
  }
  sql += " ORDER BY updated_at DESC, id DESC LIMIT ?";
  params.push(limit + 1);
  return { sql, params, limit };
}

const articleCursor = (row: { readonly updated_at: number; readonly id: string }) => ({
  sortKey: row.updated_at,
  id: row.id,
});

/**
 * Lists org Knowledge Base articles with optional `status`, `category`, and `q` search filtering
 * and bounded keyset pagination (`limit <= 100`).
 */
export async function listKbArticles(
  d1: D1Database,
  organizationId: string,
  options: ListKbArticlesOptions = {},
): Promise<PaginatedResponse<KbArticleRecord>> {
  const status = options.status?.trim() || null;
  if (status !== null && !KB_ARTICLE_STATUSES.some((known) => known === status)) {
    throw new ValidationError('status must be "draft" or "published".');
  }
  const page = articlePage(options, ["title", "slug", "category", "body"]);
  const statusFilter = status === null ? "" : " AND status = ?";
  const res = await d1
    .prepare(
      `SELECT ${ARTICLE_COLUMNS} FROM kb_articles
       WHERE organization_id = ?${statusFilter}${page.sql}`,
    )
    .bind(organizationId, ...(status === null ? [] : [status]), ...page.params)
    .all<DbRow<KbArticleRecord>>();
  return toKeysetPage(res.results, page.limit, articleCursor, camelRow);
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
    .prepare(`SELECT ${ARTICLE_COLUMNS} FROM kb_articles WHERE organization_id = ? AND id = ?`)
    .bind(organizationId, articleId)
    .first<DbRow<KbArticleRecord>>();
  if (!row) {
    throw new NotFoundError("Knowledge base article not found.");
  }
  return camelRow(row);
}

/** Runs an audited article write, translating a duplicate slug into `409 conflict`. */
async function writeArticle(
  d1: D1Database,
  actor: ServiceActor,
  eventType: string,
  article: Pick<KbArticleRecord, "id" | "slug" | "updatedAt">,
  metadata: Record<string, unknown>,
  write: D1PreparedStatement,
): Promise<KbArticleRecord | undefined> {
  try {
    const [row] = await auditedWrite<DbRow<KbArticleRecord>>(d1, actor, write, {
      eventType,
      entityType: "kb_article",
      entityId: article.id,
      metadata: { articleId: article.id, slug: article.slug, ...metadata },
      createdAt: article.updatedAt,
    });
    return row && camelRow(row);
  } catch (err: unknown) {
    if (isUniqueConstraintError(err)) {
      throw new ConflictError(
        ERROR_CODES.CONFLICT,
        `A knowledge base article with slug "${article.slug}" already exists in this organization.`,
      );
    }
    throw err;
  }
}

/**
 * Creates a Knowledge Base article with auto-slugification, duplicate-slug `409 conflict`,
 * HTML sanitization when `bodyFormat === "html"` (plain stored verbatim), and `publishedAt` stamping.
 */
export async function createKbArticle(
  d1: D1Database,
  actor: ServiceActor,
  rawInput: unknown,
  nowMs: number = Date.now(),
): Promise<KbArticleRecord> {
  const {
    title,
    category = "General",
    bodyFormat = "plain",
    status = "draft",
    ...input
  } = articleFields.parse(rawInput);
  const id = generateId(ID_PREFIXES.kbArticle);
  const slug = input.slug === undefined ? slugFromTitle(title) : resolveExplicitSlug(input.slug);
  const row = insertColumns({
    id,
    organization_id: actor.principal.organizationId,
    title,
    slug,
    category,
    body_format: bodyFormat,
    body: prepareKbBody(input.body, bodyFormat),
    status,
    version: 1,
    published_at: status === "published" ? nowMs : null,
    created_by_user_id: actor.principal.userId,
    created_at: nowMs,
    updated_at: nowMs,
  });
  const created = await writeArticle(
    d1,
    actor,
    "kb.article_created",
    { id, slug, updatedAt: nowMs },
    { status, bodyFormat },
    d1
      .prepare(`INSERT INTO kb_articles ${row.sql} RETURNING ${ARTICLE_COLUMNS}`)
      .bind(...row.params),
  );
  return created!;
}

/**
 * Updates a Knowledge Base article with mandatory optimistic concurrency (`WHERE version = :expectedVersion`),
 * returning `409 kb_version_conflict` on version mismatch and `409 conflict` on duplicate slug.
 */
export async function updateKbArticle(
  d1: D1Database,
  actor: ServiceActor,
  articleId: string,
  rawInput: unknown,
  nowMs: number = Date.now(),
): Promise<KbArticleRecord> {
  const { expectedVersion, fields } = updateKbArticleSchema.parse(rawInput);
  const { organizationId } = actor.principal;
  const existing = await getKbArticle(d1, organizationId, articleId);

  // The version guard below makes every value kept from `existing` current.
  const slug = fields.slug === undefined ? existing.slug : resolveExplicitSlug(fields.slug);
  const status = fields.status ?? existing.status;
  const bodyFormat = fields.bodyFormat ?? existing.bodyFormat;
  const set = assignColumns({
    title: fields.title,
    slug,
    category: fields.category,
    body_format: bodyFormat,
    body: prepareKbBody(fields.body ?? existing.body, bodyFormat),
    status,
    published_at: status === "published" ? (existing.publishedAt ?? nowMs) : null,
    version: expectedVersion + 1,
    updated_at: nowMs,
  });
  const updated = await writeArticle(
    d1,
    actor,
    "kb.article_updated",
    { id: articleId, slug, updatedAt: nowMs },
    { status, bodyFormat, version: expectedVersion + 1 },
    d1
      .prepare(
        `UPDATE kb_articles SET ${set.sql}
         WHERE organization_id = ? AND id = ? AND version = ?
         RETURNING ${ARTICLE_COLUMNS}`,
      )
      .bind(...set.params, organizationId, articleId, expectedVersion),
  );
  if (!updated) {
    throw new ConflictError(
      ERROR_CODES.KB_VERSION_CONFLICT,
      "This article changed in another session. Reload the latest version and try again.",
      { expectedVersion, currentVersion: existing.version },
    );
  }
  return updated;
}

/**
 * Deletes a Knowledge Base article within `organizationId` and records an activity log entry.
 */
export async function deleteKbArticle(
  d1: D1Database,
  actor: ServiceActor,
  articleId: string,
  nowMs: number = Date.now(),
): Promise<{ readonly ok: true; readonly deletedId: string }> {
  const [deleted] = await auditedWrite(
    d1,
    actor,
    d1
      .prepare("DELETE FROM kb_articles WHERE organization_id = ? AND id = ? RETURNING id")
      .bind(actor.principal.organizationId, articleId),
    {
      eventType: "kb.article_deleted",
      entityType: "kb_article",
      entityId: articleId,
      metadata: { articleId },
      createdAt: nowMs,
    },
  );
  if (!deleted) {
    throw new NotFoundError("Knowledge base article not found.");
  }
  return { ok: true, deletedId: articleId };
}

/**
 * Runs public queries, each starting `... WHERE organization_id = <workspace> AND status =
 * 'published'`, in one trip with the workspace lookup.
 */
async function queryPublished(
  d1: D1Database,
  workspaceSlug: string,
  queries: readonly { select: string; filter: string; params: readonly (string | number)[] }[],
): Promise<{ organization: PublicHelpCenterOrganization; results: unknown[][] }> {
  const slug = workspaceSlug.trim().toLowerCase();
  const [orgRes, ...results] = await d1.batch([
    d1.prepare("SELECT name, slug FROM organizations WHERE slug = ?").bind(slug),
    ...queries.map(({ select, filter, params }) =>
      d1
        .prepare(
          `SELECT ${select} FROM kb_articles
           WHERE organization_id = (SELECT id FROM organizations WHERE slug = ?)
             AND status = 'published'${filter}`,
        )
        .bind(slug, ...params),
    ),
  ]);
  const organization = orgRes?.results[0] as PublicHelpCenterOrganization | undefined;
  if (!organization) {
    throw new NotFoundError("Help center not found.");
  }
  return { organization, results: results.map((res) => res.results) };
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
  const page = articlePage(options, ["title", "category", "body"]);
  const { organization, results } = await queryPublished(d1, workspaceSlug, [
    { select: PUBLIC_COLUMNS, filter: page.sql, params: page.params },
    { select: "DISTINCT category", filter: " ORDER BY category ASC LIMIT 100", params: [] },
  ]);
  const [articles, categories] = results as [
    DbRow<PublicHelpCenterArticle>[],
    { category: string }[],
  ];
  return {
    organization,
    categories: categories.map((row) => row.category),
    ...toKeysetPage(articles, page.limit, articleCursor, camelRow),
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
  const { organization, results } = await queryPublished(d1, workspaceSlug, [
    {
      select: PUBLIC_COLUMNS,
      filter: " AND slug = ?",
      params: [articleSlug.trim().toLowerCase()],
    },
  ]);
  const [row] = results[0] as DbRow<PublicHelpCenterArticle>[];
  if (!row) {
    throw new NotFoundError("Article not found.");
  }
  return { organization, article: camelRow(row) };
}
