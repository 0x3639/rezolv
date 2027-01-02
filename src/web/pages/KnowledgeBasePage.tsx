// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  BookOpen,
  ExternalLink,
  Pencil,
  Plus,
  RefreshCw,
  Trash2,
} from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import { Link } from "react-router";
import {
  Badge,
  Button,
  ConfirmTargetDialog,
  CopyButton,
  EmptyState,
  Field,
  FormError,
  LoadMore,
  Page,
  QueryView,
  SearchInput,
  SelectField,
  TextAreaField,
  TextField,
} from "../components/ui";
import { useAppMutation } from "../hooks/useAppMutation";
import { useDebouncedValue } from "../hooks/useDebouncedValue";
import { usePagedList } from "../hooks/usePagedList";
import { useWorkspace } from "../hooks/useWorkspace";
import { ApiError, api, encodePathSegment, formatRelativeTime } from "../lib";
import { useToast } from "../providers/ToastProvider";
import type { BodyFormat, KbArticleRecord, KbArticleStatus } from "../types/api";

interface ArticleForm {
  readonly title: string;
  readonly slug: string;
  readonly category: string;
  readonly bodyFormat: BodyFormat;
  readonly body: string;
  readonly status: KbArticleStatus;
}

interface ArticleResponse {
  readonly article: KbArticleRecord;
}

const EMPTY_ARTICLE: ArticleForm = {
  title: "",
  slug: "",
  category: "General",
  bodyFormat: "plain",
  body: "",
  status: "draft",
};

const STATUS_LABELS: Readonly<Record<KbArticleStatus, string>> = {
  draft: "Draft",
  published: "Published",
};

const ARTICLES_PATH = "/api/knowledge-base";
const articlePath = (id: string): string => `${ARTICLES_PATH}/${encodePathSegment(id)}`;
const ARTICLE_KEYS = [["kb-articles"]] as const;

const isVersionConflict = (error: unknown): boolean =>
  error instanceof ApiError && error.code === "kb_version_conflict";

interface ArticleEditorProps {
  /** The version being edited; `null` creates a new article. */
  readonly article: KbArticleRecord | null;
  readonly onReloaded: (latest: KbArticleRecord) => void;
  readonly onClose: () => void;
}

function ArticleEditor({ article, onReloaded, onClose }: ArticleEditorProps): ReactElement {
  const toast = useToast();
  const [edits, setEdits] = useState<Partial<ArticleForm>>({});
  const [conflictMessage, setConflictMessage] = useState<string | null>(null);
  const form = { ...(article ?? EMPTY_ARTICLE), ...edits };

  const save = useAppMutation({
    mutationFn: () => {
      const slug = form.slug.trim();
      const body = {
        title: form.title.trim(),
        ...(slug ? { slug } : {}),
        category: form.category.trim() || "General",
        bodyFormat: form.bodyFormat,
        body: form.body,
        status: form.status,
      };
      return article
        ? api<ArticleResponse>(articlePath(article.id), {
            method: "PATCH",
            body: { ...body, version: article.version },
          })
        : api<ArticleResponse>(ARTICLES_PATH, { method: "POST", body });
    },
    onSuccess: onClose,
    onError: (error) => {
      if (!isVersionConflict(error)) {
        return false;
      }
      setConflictMessage((error as ApiError).message);
      return true;
    },
    invalidate: ARTICLE_KEYS,
    success: article ? "Article updated." : "Knowledge Base article created.",
    errorFallback: article ? "Failed to update article." : "Failed to create article.",
  });

  const reload = useAppMutation({
    mutationFn: (id: string) => api<ArticleResponse>(articlePath(id)),
    onSuccess: ({ article: latest }) => {
      toast.info(`Loaded latest version (v${latest.version}).`);
      onReloaded(latest);
    },
    invalidate: ARTICLE_KEYS,
    errorFallback: "Failed to reload latest article.",
  });

  const change = (fields: Partial<ArticleForm>) => setEdits((prev) => ({ ...prev, ...fields }));

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!form.title.trim()) {
      save.setFormError("Article title is required.");
    } else if (!form.body.trim()) {
      save.setFormError("Article body is required.");
    } else {
      save.mutate();
    }
  };

  const formatButton = (bodyFormat: BodyFormat, label: string) => (
    <Button
      variant={form.bodyFormat === bodyFormat ? "primary" : "ghost"}
      size="sm"
      aria-pressed={form.bodyFormat === bodyFormat}
      onClick={() => change({ bodyFormat })}
    >
      {label}
    </Button>
  );

  return (
    <form
      onSubmit={handleSubmit}
      className="card stack"
      style={{ gap: "14px" }}
      aria-label={article ? `Edit article ${article.title}` : "Create KB article"}
    >
      <div className="card-header" style={{ marginBottom: 0 }}>
        <h2 className="card-title">
          {article ? `Edit article (v${article.version})` : "New article"}
        </h2>
        <Badge tone={form.bodyFormat === "html" ? "blue" : "neutral"}>
          {form.bodyFormat === "html" ? "HTML format" : "Plain text"}
        </Badge>
      </div>

      {article && conflictMessage ? (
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
          <Button
            variant="secondary"
            size="sm"
            loading={reload.isPending}
            onClick={() => reload.mutate(article.id)}
          >
            <RefreshCw size={14} aria-hidden="true" />
            Reload latest
          </Button>
        </div>
      ) : null}

      <FormError message={save.formError} />

      <div className="form-grid">
        <TextField
          id="kb-title-input"
          label="Title"
          placeholder="Getting started with Rezolv"
          value={form.title}
          onChange={(title) => change({ title })}
          required
        />
        <TextField
          id="kb-slug-input"
          label="Slug"
          placeholder="auto-generated-from-title"
          value={form.slug}
          onChange={(slug) => change({ slug })}
        />
      </div>

      <div className="form-grid">
        <TextField
          id="kb-category-input"
          label="Category"
          placeholder="General"
          value={form.category}
          onChange={(category) => change({ category })}
        />
        <SelectField
          id="kb-status-select"
          label="Status"
          value={form.status}
          onChange={(status) => change({ status })}
          options={[
            { value: "draft", label: STATUS_LABELS.draft },
            { value: "published", label: STATUS_LABELS.published },
          ]}
        />
        <div className="field">
          <span className="field-label" id="kb-body-format-label">
            Body format
          </span>
          <div
            role="group"
            aria-labelledby="kb-body-format-label"
            style={{ display: "flex", gap: "8px" }}
          >
            {formatButton("plain", "Plain text")}
            {formatButton("html", "HTML")}
          </div>
        </div>
      </div>

      <TextAreaField
        id="kb-body-textarea"
        label="Article body"
        style={{ minHeight: "180px" }}
        placeholder={
          form.bodyFormat === "plain"
            ? "Write plain text paragraphs separated by blank lines. Characters like < and > render verbatim."
            : "<p>Write allowlisted HTML (p, strong, em, ul, ol, li, code, pre, blockquote, a).</p>"
        }
        hint={
          form.bodyFormat === "plain"
            ? "Plain text renders verbatim without HTML parsing."
            : "HTML is strictly sanitized on write and render."
        }
        value={form.body}
        onChange={(body) => change({ body })}
        required
      />

      <div className="form-actions">
        <Button variant="ghost" size="sm" disabled={save.isPending} onClick={onClose}>
          Cancel
        </Button>
        <Button type="submit" variant="primary" size="sm" loading={save.isPending}>
          {article ? "Save article" : "Create article"}
        </Button>
      </div>
    </form>
  );
}

interface EditorState {
  readonly article: KbArticleRecord | null;
  /** Changes when the form has to start over, dropping unsaved edits. */
  readonly session: number;
}

export function KnowledgeBasePage(): ReactElement {
  const { session, orgId, isAdmin } = useWorkspace();
  const queryClient = useQueryClient();
  const orgSlug = encodePathSegment(session?.organization.slug ?? "workspace");

  const [searchInput, setSearchInput] = useState("");
  const q = useDebouncedValue(searchInput.trim());
  const [status, setStatus] = useState<KbArticleStatus | "">("");
  const [category, setCategory] = useState("");
  const [editor, setEditor] = useState<EditorState | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<KbArticleRecord | null>(null);

  const openEditor = (article: KbArticleRecord | null) =>
    setEditor((prev) => ({ article, session: (prev?.session ?? 0) + 1 }));

  const list = usePagedList<KbArticleRecord>({
    queryKey: ["kb-articles", orgId],
    path: ARTICLES_PATH,
    params: { q, status, category },
  });
  const categories = [
    ...new Set([...(list.data ?? []).map((article) => article.category), category]),
  ]
    .filter((name) => name.trim())
    .sort((a, b) => a.localeCompare(b));

  const publish = useAppMutation({
    mutationFn: (article: KbArticleRecord) =>
      api<ArticleResponse>(articlePath(article.id), {
        method: "PATCH",
        body: {
          status: article.status === "published" ? "draft" : "published",
          version: article.version,
        },
      }),
    onSuccess: ({ article }, previous) =>
      // An editor open on the version that was just published moves on to the new one and keeps
      // its unsaved edits. On an older version it must still run into the conflict when saving.
      setEditor((open) =>
        open?.article?.id === article.id && open.article.version === previous.version
          ? { ...open, article }
          : open,
      ),
    onError: (error) => {
      if (isVersionConflict(error)) {
        void queryClient.invalidateQueries({ queryKey: ["kb-articles"] });
      }
    },
    invalidate: ARTICLE_KEYS,
    success: "Article updated.",
    errorFallback: "Failed to update article.",
  });

  const remove = useAppMutation({
    mutationFn: ({ id }: KbArticleRecord) => api(articlePath(id), { method: "DELETE" }),
    onSuccess: (_result, { id }) => {
      setDeleteTarget(null);
      setEditor((open) => (open?.article?.id === id ? null : open));
    },
    invalidate: ARTICLE_KEYS,
    success: "Article deleted.",
    errorFallback: "Failed to delete article.",
  });

  const publicHelpUrl = `https://rezolv.help/help/${orgSlug}`;

  return (
    <Page
      title="Knowledge Base"
      subtitle="Author and publish self-service articles to your public Help Center."
      actions={
        isAdmin ? (
          <Button variant="primary" size="sm" onClick={() => openEditor(null)}>
            <Plus size={15} aria-hidden="true" />
            New article
          </Button>
        ) : null
      }
    >
      <div className="card card--surface stack" style={{ gap: "8px" }}>
        <div className="strong" style={{ fontSize: "var(--text-ui)" }}>
          Public Help Center URL
        </div>
        <div className="code-snippet-row">
          <pre className="code-snippet">{publicHelpUrl}</pre>
          <CopyButton
            text={publicHelpUrl}
            label="Copy URL"
            variant="secondary"
            successToast="Help Center URL copied."
            errorToast="Could not copy URL to clipboard."
          />
          <Button asChild variant="ghost" size="sm">
            <Link to={`/help/${orgSlug}`}>
              <ExternalLink size={14} aria-hidden="true" />
              Open
            </Link>
          </Button>
        </div>
      </div>

      {editor && isAdmin ? (
        <ArticleEditor
          key={editor.session}
          article={editor.article}
          onReloaded={openEditor}
          onClose={() => setEditor(null)}
        />
      ) : null}

      <div className="form-grid" style={{ alignItems: "end" }}>
        <Field id="kb-search-input" label="Search articles">
          <SearchInput
            id="kb-search-input"
            placeholder="Search title, slug, or content…"
            value={searchInput}
            onChange={setSearchInput}
          />
        </Field>
        <SelectField
          id="kb-filter-status"
          label="Status"
          value={status}
          onChange={setStatus}
          options={[
            { value: "", label: "All statuses" },
            { value: "published", label: STATUS_LABELS.published },
            { value: "draft", label: STATUS_LABELS.draft },
          ]}
        />
        <SelectField
          id="kb-filter-category"
          label="Category"
          value={category}
          onChange={setCategory}
          options={[
            { value: "", label: "All categories" },
            ...categories.map((name) => ({ value: name, label: name })),
          ]}
        />
      </div>

      <QueryView
        query={list}
        errorTitle="Could not load Knowledge Base articles"
        loadingLabel="Loading articles"
      >
        {(articles) =>
          articles.length === 0 ? (
            <EmptyState
              icon={<BookOpen size={24} />}
              title="No articles found"
              description="Create your first Knowledge Base article or adjust the search filters."
            />
          ) : (
            <div className="stack" style={{ gap: "8px" }}>
              {articles.map((article) => (
                <article key={article.id} className="card row row--between">
                  <div className="stack" style={{ gap: "6px", minWidth: 0 }}>
                    <div className="row">
                      <h2 className="strong" style={{ fontSize: "var(--text-row-title)" }}>
                        {article.title}
                      </h2>
                      <Badge tone={article.status === "published" ? "green" : "neutral"}>
                        {STATUS_LABELS[article.status]}
                      </Badge>
                      <Badge tone="blue">{article.category}</Badge>
                      <Badge>{article.bodyFormat === "html" ? "HTML" : "Plain"}</Badge>
                    </div>
                    <div className="meta">
                      <code>/{article.slug}</code> · v{article.version} · Updated{" "}
                      {formatRelativeTime(article.updatedAt)}
                    </div>
                  </div>

                  {isAdmin ? (
                    <div className="row" style={{ gap: "6px" }}>
                      <Button
                        variant="ghost"
                        size="sm"
                        disabled={publish.isPending}
                        onClick={() => publish.mutate(article)}
                      >
                        {article.status === "published" ? "Unpublish" : "Publish"}
                      </Button>
                      <Button variant="ghost" size="sm" onClick={() => openEditor(article)}>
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
              <LoadMore list={list} label="Load more articles" />
            </div>
          )
        }
      </QueryView>

      <ConfirmTargetDialog
        target={deleteTarget}
        onClose={() => setDeleteTarget(null)}
        title="Delete article?"
        description={({ title, slug }) =>
          `Permanently delete "${title}"? Published links to /${slug} will return 404.`
        }
        confirmLabel="Delete article"
        busy={remove.isPending}
        onConfirm={remove.mutate}
      />
    </Page>
  );
}
