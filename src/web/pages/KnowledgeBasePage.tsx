// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  BookOpen,
  Check,
  Copy,
  ExternalLink,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Trash2,
} from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent, type ReactElement } from "react";
import { Link } from "react-router";
import {
  Badge,
  Button,
  ConfirmAlertDialog,
  EmptyState,
  ErrorState,
  SkeletonLines,
} from "../components/ui";
import { api, ApiError, encodePathSegment, formatRelativeTime } from "../lib";
import { useAuth, useToast } from "../providers";
import type { BodyFormat, KbArticleRecord, KbArticleStatus, PaginatedResponse } from "../types/api";

type KbEditorMode =
  | { readonly mode: "closed" }
  | { readonly mode: "create" }
  | { readonly mode: "edit"; readonly article: KbArticleRecord };

interface KbArticleEditorProps {
  readonly initialArticle: KbArticleRecord | null;
  readonly busy: boolean;
  readonly conflictMessage: string | null;
  readonly reloadingLatest: boolean;
  readonly onReloadLatest: () => void;
  readonly onCancel: () => void;
  readonly onSubmit: (payload: {
    readonly title: string;
    readonly slug?: string;
    readonly category: string;
    readonly bodyFormat: BodyFormat;
    readonly body: string;
    readonly status: KbArticleStatus;
  }) => void;
}

function KbArticleEditor({
  initialArticle,
  busy,
  conflictMessage,
  reloadingLatest,
  onReloadLatest,
  onCancel,
  onSubmit,
}: KbArticleEditorProps): ReactElement {
  const [title, setTitle] = useState(initialArticle?.title ?? "");
  const [slug, setSlug] = useState(initialArticle?.slug ?? "");
  const [category, setCategory] = useState(initialArticle?.category ?? "General");
  const [status, setStatus] = useState<KbArticleStatus>(initialArticle?.status ?? "draft");
  const [bodyFormat, setBodyFormat] = useState<BodyFormat>(initialArticle?.bodyFormat ?? "plain");
  const [body, setBody] = useState(initialArticle?.body ?? "");
  const [validationError, setValidationError] = useState<string | null>(null);

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setValidationError(null);
    if (!title.trim()) {
      setValidationError("Article title is required.");
      return;
    }
    if (!body.trim()) {
      setValidationError("Article body is required.");
      return;
    }
    onSubmit({
      title: title.trim(),
      ...(slug.trim().length > 0 ? { slug: slug.trim() } : {}),
      category: category.trim() || "General",
      bodyFormat,
      body,
      status,
    });
  };

  return (
    <form
      onSubmit={handleSubmit}
      className="card"
      style={{ display: "flex", flexDirection: "column", gap: "14px" }}
      aria-label={initialArticle ? `Edit article ${initialArticle.title}` : "Create KB article"}
    >
      <div className="card-header" style={{ marginBottom: 0 }}>
        <h2 className="card-title">
          {initialArticle ? `Edit article (v${initialArticle.version})` : "New article"}
        </h2>
        <Badge tone={bodyFormat === "html" ? "blue" : "neutral"}>
          {bodyFormat === "html" ? "HTML format" : "Plain text"}
        </Badge>
      </div>

      {conflictMessage ? (
        <div className="banner banner--amber" role="alert">
          <div style={{ display: "flex", alignItems: "flex-start", gap: "8px" }}>
            <AlertTriangle
              size={18}
              aria-hidden="true"
              style={{ flexShrink: 0, marginTop: "2px" }}
            />
            <div>
              <strong>Version conflict detected.</strong>
              <div>{conflictMessage}</div>
            </div>
          </div>
          <Button variant="secondary" size="sm" loading={reloadingLatest} onClick={onReloadLatest}>
            <RefreshCw size={14} aria-hidden="true" />
            Reload latest
          </Button>
        </div>
      ) : null}

      {validationError ? (
        <div className="banner banner--red" role="alert">
          {validationError}
        </div>
      ) : null}

      <div className="form-grid">
        <div className="field">
          <label className="field-label" htmlFor="kb-title-input">
            Title
          </label>
          <input
            id="kb-title-input"
            className="input"
            placeholder="Getting started with Rezolv"
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            required
          />
        </div>
        <div className="field">
          <label className="field-label" htmlFor="kb-slug-input">
            Slug
          </label>
          <input
            id="kb-slug-input"
            className="input"
            placeholder="auto-generated-from-title"
            value={slug}
            onChange={(e) => setSlug(e.target.value)}
          />
        </div>
      </div>

      <div className="form-grid">
        <div className="field">
          <label className="field-label" htmlFor="kb-category-input">
            Category
          </label>
          <input
            id="kb-category-input"
            className="input"
            placeholder="General"
            value={category}
            onChange={(e) => setCategory(e.target.value)}
          />
        </div>
        <div className="field">
          <label className="field-label" htmlFor="kb-status-select">
            Status
          </label>
          <select
            id="kb-status-select"
            className="select"
            value={status}
            onChange={(e) => setStatus(e.target.value as KbArticleStatus)}
          >
            <option value="draft">Draft</option>
            <option value="published">Published</option>
          </select>
        </div>
        <div className="field">
          <span className="field-label" id="kb-body-format-label">
            Body format
          </span>
          <div
            role="group"
            aria-labelledby="kb-body-format-label"
            style={{ display: "flex", gap: "8px" }}
          >
            <Button
              variant={bodyFormat === "plain" ? "primary" : "ghost"}
              size="sm"
              aria-pressed={bodyFormat === "plain"}
              onClick={() => setBodyFormat("plain")}
            >
              Plain text
            </Button>
            <Button
              variant={bodyFormat === "html" ? "primary" : "ghost"}
              size="sm"
              aria-pressed={bodyFormat === "html"}
              onClick={() => setBodyFormat("html")}
            >
              HTML
            </Button>
          </div>
        </div>
      </div>

      <div className="field">
        <label className="field-label" htmlFor="kb-body-textarea">
          Article body
        </label>
        <textarea
          id="kb-body-textarea"
          className="textarea"
          style={{ minHeight: "180px" }}
          placeholder={
            bodyFormat === "plain"
              ? "Write plain text paragraphs separated by blank lines. Characters like < and > render verbatim."
              : "<p>Write allowlisted HTML (p, strong, em, ul, ol, li, code, pre, blockquote, a).</p>"
          }
          value={body}
          onChange={(e) => setBody(e.target.value)}
          required
        />
        <span className="field-hint">
          {bodyFormat === "plain"
            ? "Plain text renders verbatim without HTML parsing."
            : "HTML is strictly sanitized on write and render."}
        </span>
      </div>

      <div className="form-actions">
        <Button variant="ghost" size="sm" disabled={busy} onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" variant="primary" size="sm" loading={busy}>
          {initialArticle ? "Save article" : "Create article"}
        </Button>
      </div>
    </form>
  );
}

export function KnowledgeBasePage(): ReactElement {
  const { session } = useAuth();
  const orgId = session?.organization.id ?? "workspace";
  const orgSlug = session?.organization.slug ?? "workspace";
  const isAdminOrOwner = session?.role === "admin" || session?.role === "owner";
  const queryClient = useQueryClient();
  const toast = useToast();

  const [searchInput, setSearchInput] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [categoryFilter, setCategoryFilter] = useState<string>("");
  const [editorMode, setEditorMode] = useState<KbEditorMode>({ mode: "closed" });
  const [conflictMessage, setConflictMessage] = useState<string | null>(null);
  const [reloadingLatest, setReloadingLatest] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<KbArticleRecord | null>(null);
  const [copiedUrl, setCopiedUrl] = useState(false);

  const publicHelpUrl = `https://rezolv.help/help/${encodePathSegment(orgSlug)}`;
  const localHelpPath = `/help/${encodePathSegment(orgSlug)}`;

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedQuery(searchInput.trim());
    }, 250);
    return () => {
      window.clearTimeout(timer);
    };
  }, [searchInput]);

  const articlesQuery = useQuery({
    queryKey: [
      "kb-articles",
      orgId,
      { q: debouncedQuery, status: statusFilter, category: categoryFilter },
    ],
    queryFn: ({ signal }) => {
      const params = new URLSearchParams();
      if (debouncedQuery) params.set("q", debouncedQuery);
      if (statusFilter) params.set("status", statusFilter);
      if (categoryFilter) params.set("category", categoryFilter);
      const qs = params.toString();
      return api<PaginatedResponse<KbArticleRecord>>(`/api/knowledge-base${qs ? `?${qs}` : ""}`, {
        signal,
      });
    },
  });

  const articles = useMemo(() => articlesQuery.data?.items ?? [], [articlesQuery.data]);
  const categories = useMemo(() => {
    const set = new Set<string>();
    for (const article of articles) {
      if (article.category.trim().length > 0) {
        set.add(article.category);
      }
    }
    if (categoryFilter) {
      set.add(categoryFilter);
    }
    return [...set].sort((a, b) => a.localeCompare(b));
  }, [articles, categoryFilter]);

  const createMutation = useMutation({
    mutationFn: (payload: {
      readonly title: string;
      readonly slug?: string;
      readonly category: string;
      readonly bodyFormat: BodyFormat;
      readonly body: string;
      readonly status: KbArticleStatus;
    }) =>
      api<{ article: KbArticleRecord }>("/api/knowledge-base", {
        method: "POST",
        body: payload,
      }),
    onSuccess: async () => {
      setEditorMode({ mode: "closed" });
      setConflictMessage(null);
      toast.success("Knowledge Base article created.");
      await queryClient.invalidateQueries({ queryKey: ["kb-articles"] });
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : "Failed to create article.");
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({
      id,
      patch,
    }: {
      readonly id: string;
      readonly patch: {
        readonly title?: string;
        readonly slug?: string;
        readonly category?: string;
        readonly bodyFormat?: BodyFormat;
        readonly body?: string;
        readonly status?: KbArticleStatus;
        readonly version: number;
      };
    }) =>
      api<{ article: KbArticleRecord }>(`/api/knowledge-base/${encodePathSegment(id)}`, {
        method: "PATCH",
        body: patch,
      }),
    onSuccess: async (_res, vars) => {
      setConflictMessage(null);
      if (editorMode.mode === "edit" && editorMode.article.id === vars.id) {
        setEditorMode({ mode: "closed" });
      }
      toast.success("Article updated.");
      await queryClient.invalidateQueries({ queryKey: ["kb-articles"] });
    },
    onError: (err: unknown) => {
      if (err instanceof ApiError && err.status === 409 && err.code === "kb_version_conflict") {
        setConflictMessage(
          err.message ||
            "This article changed in another session. Reload the latest version before saving.",
        );
        return;
      }
      toast.error(err instanceof Error ? err.message : "Failed to update article.");
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) =>
      api(`/api/knowledge-base/${encodePathSegment(id)}`, { method: "DELETE" }),
    onSuccess: async (_res, deletedId) => {
      setDeleteTarget(null);
      if (editorMode.mode === "edit" && editorMode.article.id === deletedId) {
        setEditorMode({ mode: "closed" });
        setConflictMessage(null);
      }
      toast.success("Article deleted.");
      await queryClient.invalidateQueries({ queryKey: ["kb-articles"] });
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : "Failed to delete article.");
    },
  });

  const handleCopyHelpUrl = async () => {
    try {
      await navigator.clipboard.writeText(publicHelpUrl);
      setCopiedUrl(true);
      toast.success("Help Center URL copied.");
      window.setTimeout(() => setCopiedUrl(false), 2000);
    } catch {
      toast.error("Could not copy URL to clipboard.");
    }
  };

  const handleReloadLatest = async () => {
    if (editorMode.mode !== "edit" || reloadingLatest) {
      return;
    }
    setReloadingLatest(true);
    try {
      const res = await api<{ article: KbArticleRecord }>(
        `/api/knowledge-base/${encodePathSegment(editorMode.article.id)}`,
      );
      setEditorMode({ mode: "edit", article: res.article });
      setConflictMessage(null);
      toast.info(`Loaded latest version (v${res.article.version}).`);
      await queryClient.invalidateQueries({ queryKey: ["kb-articles"] });
    } catch (err: unknown) {
      toast.error(err instanceof Error ? err.message : "Failed to reload latest article.");
    } finally {
      setReloadingLatest(false);
    }
  };

  return (
    <div className="standard-page">
      <header className="page-header">
        <div className="page-header-copy">
          <h1 className="page-title">Knowledge Base</h1>
          <p className="page-subtitle">
            Author and publish self-service articles to your public Help Center.
          </p>
        </div>
        {isAdminOrOwner ? (
          <div className="page-header-actions">
            <Button
              variant="primary"
              size="sm"
              onClick={() => {
                setConflictMessage(null);
                setEditorMode({ mode: "create" });
              }}
            >
              <Plus size={15} aria-hidden="true" />
              New article
            </Button>
          </div>
        ) : null}
      </header>

      {/* Public Help Center URL card */}
      <div
        className="card card--surface"
        style={{ display: "flex", flexDirection: "column", gap: "8px" }}
      >
        <div style={{ fontSize: "var(--text-ui)", fontWeight: 700 }}>Public Help Center URL</div>
        <div className="code-snippet-row">
          <pre className="code-snippet">{publicHelpUrl}</pre>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              void handleCopyHelpUrl();
            }}
          >
            {copiedUrl ? (
              <Check size={14} aria-hidden="true" />
            ) : (
              <Copy size={14} aria-hidden="true" />
            )}
            {copiedUrl ? "Copied" : "Copy URL"}
          </Button>
          <Button asChild variant="ghost" size="sm">
            <Link to={localHelpPath}>
              <ExternalLink size={14} aria-hidden="true" />
              Open
            </Link>
          </Button>
        </div>
      </div>

      {/* Unified keyed editor */}
      {editorMode.mode !== "closed" && isAdminOrOwner ? (
        <KbArticleEditor
          key={
            editorMode.mode === "create"
              ? "create"
              : `${editorMode.article.id}:${editorMode.article.version}`
          }
          initialArticle={editorMode.mode === "edit" ? editorMode.article : null}
          busy={createMutation.isPending || updateMutation.isPending}
          conflictMessage={conflictMessage}
          reloadingLatest={reloadingLatest}
          onReloadLatest={() => {
            void handleReloadLatest();
          }}
          onCancel={() => {
            setEditorMode({ mode: "closed" });
            setConflictMessage(null);
          }}
          onSubmit={(payload) => {
            if (editorMode.mode === "create") {
              createMutation.mutate(payload);
            } else {
              updateMutation.mutate({
                id: editorMode.article.id,
                patch: { ...payload, version: editorMode.article.version },
              });
            }
          }}
        />
      ) : null}

      {/* Filter toolbar */}
      <div className="form-grid" style={{ alignItems: "end" }}>
        <div className="field">
          <label className="field-label" htmlFor="kb-search-input">
            Search articles
          </label>
          <div style={{ position: "relative" }}>
            <Search
              size={15}
              aria-hidden="true"
              style={{
                position: "absolute",
                left: "12px",
                top: "50%",
                transform: "translateY(-50%)",
                color: "var(--fg-muted)",
                pointerEvents: "none",
              }}
            />
            <input
              id="kb-search-input"
              type="search"
              className="input"
              style={{ paddingLeft: "36px" }}
              placeholder="Search title, slug, or content…"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
            />
          </div>
        </div>
        <div className="field">
          <label className="field-label" htmlFor="kb-filter-status">
            Status
          </label>
          <select
            id="kb-filter-status"
            className="select"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="">All statuses</option>
            <option value="published">Published</option>
            <option value="draft">Draft</option>
          </select>
        </div>
        <div className="field">
          <label className="field-label" htmlFor="kb-filter-category">
            Category
          </label>
          <select
            id="kb-filter-category"
            className="select"
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
          >
            <option value="">All categories</option>
            {categories.map((cat) => (
              <option key={cat} value={cat}>
                {cat}
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Article list */}
      {articlesQuery.isPending ? (
        <div className="card" aria-busy="true" aria-label="Loading articles">
          <SkeletonLines lines={6} />
        </div>
      ) : articlesQuery.isError ? (
        <ErrorState
          title="Could not load Knowledge Base articles"
          error={articlesQuery.error}
          onRetry={() => {
            void articlesQuery.refetch();
          }}
        />
      ) : articles.length === 0 ? (
        <EmptyState
          icon={<BookOpen size={24} />}
          title="No articles found"
          description="Create your first Knowledge Base article or adjust the search filters."
        />
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
          {articles.map((article) => (
            <article
              key={article.id}
              className="card"
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "12px",
                flexWrap: "wrap",
              }}
            >
              <div style={{ minWidth: 0, display: "flex", flexDirection: "column", gap: "6px" }}>
                <div
                  style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}
                >
                  <h2 style={{ fontSize: "var(--text-row-title)", fontWeight: 700 }}>
                    {article.title}
                  </h2>
                  <Badge tone={article.status === "published" ? "green" : "neutral"}>
                    {article.status === "published" ? "Published" : "Draft"}
                  </Badge>
                  <Badge tone="blue">{article.category}</Badge>
                  <Badge tone="neutral">{article.bodyFormat === "html" ? "HTML" : "Plain"}</Badge>
                </div>
                <div style={{ fontSize: "var(--text-meta)", color: "var(--fg-muted)" }}>
                  <code>/{article.slug}</code> · v{article.version} · Updated{" "}
                  {formatRelativeTime(article.updatedAt)}
                </div>
              </div>

              {isAdminOrOwner ? (
                <div
                  style={{ display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" }}
                >
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={updateMutation.isPending}
                    onClick={() =>
                      updateMutation.mutate({
                        id: article.id,
                        patch: {
                          status: article.status === "published" ? "draft" : "published",
                          version: article.version,
                        },
                      })
                    }
                  >
                    {article.status === "published" ? "Unpublish" : "Publish"}
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      setConflictMessage(null);
                      setEditorMode({ mode: "edit", article });
                    }}
                  >
                    <Pencil size={13} aria-hidden="true" />
                    Edit
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    aria-label={`Delete ${article.title}`}
                    onClick={() => setDeleteTarget(article)}
                  >
                    <Trash2 size={13} aria-hidden="true" />
                  </Button>
                </div>
              ) : null}
            </article>
          ))}
        </div>
      )}

      <ConfirmAlertDialog
        open={deleteTarget !== null}
        onOpenChange={(nextOpen) => {
          if (!nextOpen) {
            setDeleteTarget(null);
          }
        }}
        title="Delete article?"
        description={
          deleteTarget
            ? `Permanently delete "${deleteTarget.title}"? Published links to /${deleteTarget.slug} will return 404.`
            : ""
        }
        confirmLabel="Delete article"
        variant="danger"
        busy={deleteMutation.isPending}
        onConfirm={async () => {
          if (!deleteTarget) {
            return;
          }
          await deleteMutation.mutateAsync(deleteTarget.id);
        }}
      />
    </div>
  );
}

export default KnowledgeBasePage;
