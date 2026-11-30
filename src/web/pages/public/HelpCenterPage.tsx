// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, BookOpen, Moon, Search, Sun } from "lucide-react";
import { useEffect, useState, type ReactElement } from "react";
import { Link, useParams } from "react-router";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { EmptyState } from "../../components/ui/EmptyState";
import { ErrorState } from "../../components/ui/ErrorState";
import { SkeletonLines } from "../../components/ui/Skeleton";
import { api, ApiError, encodePathSegment } from "../../lib/api";
import { formatDateTime } from "../../lib/format";
import { prepareBodyForRender } from "../../lib/sanitizeHtml";
import { useTheme } from "../../providers/ThemeProvider";
import type { PublicHelpCenterDetailResponse, PublicHelpCenterListResponse } from "../../types/api";

function ThemeToggleButton(): ReactElement {
  const { theme, toggleTheme } = useTheme();
  const nextLabel = theme === "dark" ? "Switch to light theme" : "Switch to dark theme";
  return (
    <Button
      variant="ghost"
      size="sm"
      aria-label={nextLabel}
      onClick={toggleTheme}
      style={{
        backgroundColor: "var(--bg-canvas)",
        color: "var(--fg-primary)",
        borderColor: "var(--border-control)",
      }}
    >
      {theme === "dark" ? (
        <Sun size={15} aria-hidden="true" />
      ) : (
        <Moon size={15} aria-hidden="true" />
      )}
      <span>{theme === "dark" ? "Light" : "Dark"}</span>
    </Button>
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
  const encodedWorkspace = encodePathSegment(workspace);
  const encodedSlug = encodePathSegment(articleSlug);
  const backPath = `/help/${encodedWorkspace}`;

  const articleQuery = useQuery({
    queryKey: ["help-center-article", workspace, articleSlug],
    queryFn: ({ signal }) =>
      api<PublicHelpCenterDetailResponse>(`/api/help-center/${encodedWorkspace}/${encodedSlug}`, {
        signal,
        skipUnauthEvent: true,
      }),
  });

  return (
    <div className="help-container">
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "12px",
          flexWrap: "wrap",
        }}
      >
        <Link
          to={backPath}
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: "6px",
            fontWeight: 700,
            fontSize: "var(--text-ui)",
          }}
        >
          <ArrowLeft size={15} aria-hidden="true" />
          Back to Help Center
        </Link>
        <ThemeToggleButton />
      </div>

      {articleQuery.isPending ? (
        <div className="card" aria-busy="true" aria-label="Loading article">
          <SkeletonLines lines={7} />
        </div>
      ) : articleQuery.isError ? (
        articleQuery.error instanceof ApiError && articleQuery.error.status === 404 ? (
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
          <ErrorState
            title="Could not load article"
            error={articleQuery.error}
            onRetry={() => {
              void articleQuery.refetch();
            }}
            action={
              <Button asChild variant="secondary" size="sm">
                <Link to={backPath}>Back to Help Center</Link>
              </Button>
            }
          />
        )
      ) : (
        <article className="card" style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
          <header style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
            <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
              <Badge tone="blue">{articleQuery.data.article.category}</Badge>
              <span style={{ fontSize: "var(--text-meta)", color: "var(--fg-muted)" }}>
                {articleQuery.data.organization.name} · Updated{" "}
                {formatDateTime(articleQuery.data.article.updatedAt)}
              </span>
            </div>
            <h1 className="page-title">{articleQuery.data.article.title}</h1>
          </header>

          {(() => {
            const prepared = prepareBodyForRender(
              articleQuery.data.article.body,
              articleQuery.data.article.bodyFormat,
            );
            if (prepared.mode === "plain") {
              return (
                <div className="kb-prose kb-prose--plain">
                  {prepared.paragraphs.map((paragraph, index) => (
                    <p key={index}>{paragraph}</p>
                  ))}
                </div>
              );
            }
            return <div className="kb-prose" dangerouslySetInnerHTML={{ __html: prepared.html }} />;
          })()}
        </article>
      )}
    </div>
  );
}

interface HelpCenterIndexViewProps {
  readonly workspace: string;
}

function HelpCenterIndexView({ workspace }: HelpCenterIndexViewProps): ReactElement {
  const [searchInput, setSearchInput] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [selectedCategory, setSelectedCategory] = useState("");

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedQuery(searchInput.trim());
    }, 250);
    return () => {
      window.clearTimeout(timer);
    };
  }, [searchInput]);

  const encodedWorkspace = encodePathSegment(workspace);

  const listQuery = useQuery({
    queryKey: ["help-center-list", workspace, debouncedQuery, selectedCategory],
    queryFn: ({ signal }) => {
      const params = new URLSearchParams();
      if (debouncedQuery) params.set("q", debouncedQuery);
      if (selectedCategory) params.set("category", selectedCategory);
      const qs = params.toString();
      return api<PublicHelpCenterListResponse>(
        `/api/help-center/${encodedWorkspace}${qs ? `?${qs}` : ""}`,
        { signal, skipUnauthEvent: true },
      );
    },
  });

  if (listQuery.isError && listQuery.error instanceof ApiError && listQuery.error.status === 404) {
    return (
      <div className="help-container">
        <div style={{ display: "flex", justifyContent: "flex-end" }}>
          <ThemeToggleButton />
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

  const orgName = listQuery.data?.organization.name ?? "Help Center";
  const categories = listQuery.data?.categories ?? [];
  const articles = listQuery.data?.items ?? [];

  return (
    <div className="help-container">
      <header className="help-hero">
        <div
          style={{
            display: "flex",
            alignItems: "flex-start",
            justifyContent: "space-between",
            gap: "12px",
            flexWrap: "wrap",
          }}
        >
          <div>
            <h1 className="page-title" style={{ color: "var(--rail-fg)" }}>
              {orgName} Help Center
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
          <ThemeToggleButton />
        </div>

        <div style={{ position: "relative", marginTop: "8px" }}>
          <label className="sr-only" htmlFor="help-center-search">
            Search Help Center articles
          </label>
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
            id="help-center-search"
            type="search"
            className="input"
            style={{ paddingLeft: "36px" }}
            placeholder="Search help articles…"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
          />
        </div>
      </header>

      {categories.length > 0 ? (
        <nav aria-label="Help categories" style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          <Button
            variant={selectedCategory === "" ? "primary" : "ghost"}
            size="sm"
            aria-pressed={selectedCategory === ""}
            onClick={() => setSelectedCategory("")}
          >
            All
          </Button>
          {categories.map((cat) => (
            <Button
              key={cat}
              variant={selectedCategory === cat ? "primary" : "ghost"}
              size="sm"
              aria-pressed={selectedCategory === cat}
              onClick={() => setSelectedCategory(cat)}
            >
              {cat}
            </Button>
          ))}
        </nav>
      ) : null}

      {listQuery.isPending ? (
        <div className="card" aria-busy="true" aria-label="Loading Help Center">
          <SkeletonLines lines={6} />
        </div>
      ) : listQuery.isError ? (
        <ErrorState
          title="Could not load Help Center"
          error={listQuery.error}
          onRetry={() => {
            void listQuery.refetch();
          }}
        />
      ) : articles.length === 0 ? (
        <EmptyState
          icon={<BookOpen size={24} />}
          title="No published articles"
          description={
            debouncedQuery
              ? `No articles matched "${debouncedQuery}".`
              : "Check back soon for guides and answers."
          }
        />
      ) : (
        <ul
          style={{
            listStyle: "none",
            margin: 0,
            padding: 0,
            display: "flex",
            flexDirection: "column",
            gap: "10px",
          }}
        >
          {articles.map((article) => (
            <li key={article.id}>
              <Link
                to={`/help/${encodedWorkspace}/${encodePathSegment(article.slug)}`}
                className="card"
                style={{
                  display: "flex",
                  flexDirection: "column",
                  gap: "6px",
                  color: "var(--fg-primary)",
                  textDecoration: "none",
                }}
              >
                <div
                  style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}
                >
                  <span
                    style={{
                      fontSize: "var(--text-row-title)",
                      fontWeight: 700,
                      color: "var(--link-fg)",
                    }}
                  >
                    {article.title}
                  </span>
                  <Badge tone="neutral">{article.category}</Badge>
                </div>
                <span style={{ fontSize: "var(--text-meta)", color: "var(--fg-muted)" }}>
                  Updated {formatDateTime(article.updatedAt)}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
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

export default HelpCenterPage;
