// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, BookOpen } from "lucide-react";
import { useState, type ReactElement } from "react";
import { Link, useParams } from "react-router";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { EmptyState } from "../../components/ui/EmptyState";
import { ErrorState } from "../../components/ui/ErrorState";
import { SearchInput } from "../../components/ui/Field";
import { LoadMore, QueryView } from "../../components/ui/QueryView";
import { ThemeToggle } from "../../components/ui/ThemeToggle";
import { useDebouncedValue } from "../../hooks/useDebouncedValue";
import { usePagedList } from "../../hooks/usePagedList";
import { api, ApiError, encodePathSegment } from "../../lib/api";
import { formatDateTime } from "../../lib/format";
import { splitParagraphs } from "../../lib/plainText";
import type {
  PublicHelpCenterArticle,
  PublicHelpCenterDetailResponse,
  PublicHelpCenterListResponse,
} from "../../types/api";

const isNotFound = (error: unknown): boolean => error instanceof ApiError && error.status === 404;

function HelpThemeToggle(): ReactElement {
  return (
    <ThemeToggle
      withText
      className="btn btn--ghost btn--sm"
      style={{
        backgroundColor: "var(--bg-canvas)",
        color: "var(--fg-primary)",
        borderColor: "var(--border-control)",
      }}
    />
  );
}

interface HelpCenterArticleViewProps {
  readonly workspace: string;
  readonly articleSlug: string;
}

function HelpCenterArticleView({
  workspace,
  articleSlug,
}: HelpCenterArticleViewProps): ReactElement {
  const backPath = `/help/${encodePathSegment(workspace)}`;

  const query = useQuery({
    queryKey: ["help-center-article", workspace, articleSlug],
    queryFn: async ({ signal }) => {
      const { organization, article } = await api<PublicHelpCenterDetailResponse>(
        `/api/help-center/${encodePathSegment(workspace)}/${encodePathSegment(articleSlug)}`,
        { signal },
      );
      // Visitors download the sanitizer only for articles that need it.
      const html =
        article.bodyFormat === "html"
          ? (await import("../../lib/sanitizeHtml")).sanitizeHtml(article.body)
          : null;
      return { organization, article, html };
    },
  });

  return (
    <div className="help-container">
      <div className="row row--between">
        <Link
          to={backPath}
          className="strong"
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: "6px",
            fontSize: "var(--text-ui)",
          }}
        >
          <ArrowLeft size={15} aria-hidden="true" />
          Back to Help Center
        </Link>
        <HelpThemeToggle />
      </div>

      {isNotFound(query.error) ? (
        <ErrorState
          title="Article not found"
          description="This Help Center article may have been moved or unpublished."
          action={
            <Button asChild variant="primary" size="sm">
              <Link to={backPath}>Back to Help Center</Link>
            </Button>
          }
        />
      ) : (
        <QueryView
          query={query}
          errorTitle="Could not load article"
          loadingLabel="Loading article"
          skeletonLines={7}
        >
          {({ organization, article, html }) => (
            <article className="card stack" style={{ gap: "18px" }}>
              <header className="stack" style={{ gap: "8px" }}>
                <div className="row">
                  <Badge tone="blue">{article.category}</Badge>
                  <span className="meta">
                    {organization.name} · Updated {formatDateTime(article.updatedAt)}
                  </span>
                </div>
                <h1 className="page-title">{article.title}</h1>
              </header>

              {html !== null ? (
                <div className="kb-prose" dangerouslySetInnerHTML={{ __html: html }} />
              ) : (
                <div className="kb-prose kb-prose--plain">
                  {splitParagraphs(article.body).map((paragraph, index) => (
                    <p key={index}>{paragraph}</p>
                  ))}
                </div>
              )}
            </article>
          )}
        </QueryView>
      )}
    </div>
  );
}

function HelpCenterIndexView({ workspace }: { readonly workspace: string }): ReactElement {
  const [searchInput, setSearchInput] = useState("");
  const q = useDebouncedValue(searchInput.trim());
  const [selectedCategory, setSelectedCategory] = useState("");
  const encodedWorkspace = encodePathSegment(workspace);

  const list = usePagedList<PublicHelpCenterArticle, PublicHelpCenterListResponse>({
    queryKey: ["help-center-list", workspace],
    path: `/api/help-center/${encodedWorkspace}`,
    params: { q, category: selectedCategory },
  });

  if (isNotFound(list.error)) {
    return (
      <div className="help-container">
        <div style={{ display: "flex", justifyContent: "flex-end" }}>
          <HelpThemeToggle />
        </div>
        <ErrorState
          title="Help Center not found"
          description="We could not find a public Help Center for this workspace."
          action={
            <Button asChild variant="primary" size="sm">
              <Link to="/">Back to home</Link>
            </Button>
          }
        />
      </div>
    );
  }

  const categories = list.firstPage?.categories ?? [];

  return (
    <div className="help-container">
      <header className="help-hero">
        <div className="row row--between row--top">
          <div>
            <h1 className="page-title" style={{ color: "var(--rail-fg)" }}>
              {list.firstPage ? `${list.firstPage.organization.name} Help Center` : "Help Center"}
            </h1>
            <p
              style={{
                marginTop: "4px",
                color: "var(--rail-fg-muted)",
                fontSize: "var(--text-ui)",
              }}
            >
              Search guides and troubleshooting answers.
            </p>
          </div>
          <HelpThemeToggle />
        </div>

        <div style={{ marginTop: "8px" }}>
          <label className="sr-only" htmlFor="help-center-search">
            Search Help Center articles
          </label>
          <SearchInput
            id="help-center-search"
            placeholder="Search help articles…"
            value={searchInput}
            onChange={setSearchInput}
          />
        </div>
      </header>

      {categories.length > 0 ? (
        <nav aria-label="Help categories" className="row">
          {["", ...categories].map((category) => (
            <Button
              key={category}
              variant={selectedCategory === category ? "primary" : "ghost"}
              size="sm"
              aria-pressed={selectedCategory === category}
              onClick={() => setSelectedCategory(category)}
            >
              {category || "All"}
            </Button>
          ))}
        </nav>
      ) : null}

      <QueryView
        query={list}
        errorTitle="Could not load Help Center"
        loadingLabel="Loading Help Center"
      >
        {(articles) =>
          articles.length === 0 ? (
            <EmptyState
              icon={<BookOpen size={24} />}
              title="No published articles"
              description={
                q ? `No articles matched "${q}".` : "Check back soon for guides and answers."
              }
            />
          ) : (
            <>
              <ul className="plain-list stack" style={{ gap: "10px" }}>
                {articles.map((article) => (
                  <li key={article.id}>
                    <Link
                      to={`/help/${encodedWorkspace}/${encodePathSegment(article.slug)}`}
                      className="card stack"
                      style={{ gap: "6px", color: "var(--fg-primary)", textDecoration: "none" }}
                    >
                      <div className="row">
                        <span
                          className="strong"
                          style={{ fontSize: "var(--text-row-title)", color: "var(--link-fg)" }}
                        >
                          {article.title}
                        </span>
                        <Badge>{article.category}</Badge>
                      </div>
                      <span className="meta">Updated {formatDateTime(article.updatedAt)}</span>
                    </Link>
                  </li>
                ))}
              </ul>
              <LoadMore list={list} label="Load more articles" />
            </>
          )
        }
      </QueryView>
    </div>
  );
}

export function HelpCenterPage(): ReactElement {
  const { workspace = "", articleSlug } = useParams<{
    workspace: string;
    articleSlug?: string;
  }>();

  return (
    <main className="help-layout">
      {articleSlug ? (
        <HelpCenterArticleView
          key={`${workspace}/${articleSlug}`}
          workspace={workspace}
          articleSlug={articleSlug}
        />
      ) : (
        <HelpCenterIndexView key={workspace} workspace={workspace} />
      )}
    </main>
  );
}
