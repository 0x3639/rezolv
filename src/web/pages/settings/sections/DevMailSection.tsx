// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { Mail, RefreshCw } from "lucide-react";
import { useState, type ReactElement } from "react";
import { Badge, Button, EmptyState, ErrorState, SkeletonLines } from "../../../components/ui";
import { api, ApiError, formatDateTime, queryKeys, sanitizeHtml } from "../../../lib";
import type { DevMailCaptureItem } from "../../../types/api";
import { SettingsSectionShell } from "./sectionMeta";

type CaptureTab = "text" | "html" | "headers";

function CapturedMailCard({ item }: { readonly item: DevMailCaptureItem }): ReactElement {
  const [tab, setTab] = useState<CaptureTab>("text");

  return (
    <article className="card" data-testid={`dev-mail-item-${item.id}`}>
      <div className="card-header" style={{ marginBottom: "8px" }}>
        <div style={{ display: "flex", flexDirection: "column", gap: "2px", minWidth: 0 }}>
          <h3 className="card-title">{item.subject || "(No subject)"}</h3>
          <span className="field-hint" style={{ fontFamily: "var(--font-mono)" }}>
            From: {item.from} → To: {item.to}
          </span>
        </div>
        <span className="field-hint">{formatDateTime(item.createdAt)}</span>
      </div>

      <div style={{ display: "flex", gap: "6px", marginBottom: "10px", flexWrap: "wrap" }}>
        <Button
          variant={tab === "text" ? "secondary" : "ghost"}
          size="sm"
          aria-pressed={tab === "text"}
          onClick={() => setTab("text")}
        >
          Plain Text
        </Button>
        {item.html ? (
          <Button
            variant={tab === "html" ? "secondary" : "ghost"}
            size="sm"
            aria-pressed={tab === "html"}
            onClick={() => setTab("html")}
          >
            HTML Preview
          </Button>
        ) : null}
        <Button
          variant={tab === "headers" ? "secondary" : "ghost"}
          size="sm"
          aria-pressed={tab === "headers"}
          onClick={() => setTab("headers")}
        >
          Headers
        </Button>
      </div>

      {tab === "text" ? (
        <pre
          className="code-snippet"
          style={{ width: "100%", flex: "none", whiteSpace: "pre-wrap" }}
        >
          {item.text}
        </pre>
      ) : tab === "html" && item.html ? (
        <div
          className="card card--surface thread-body"
          dangerouslySetInnerHTML={{ __html: sanitizeHtml(item.html) }}
        />
      ) : (
        <pre className="code-snippet" style={{ width: "100%", flex: "none" }}>
          <code>{JSON.stringify(item.headers, null, 2)}</code>
        </pre>
      )}
    </article>
  );
}

export function DevMailSection(): ReactElement {
  const query = useQuery({
    queryKey: queryKeys.devMail(),
    queryFn: ({ signal }) =>
      api<{ items: readonly DevMailCaptureItem[] }>("/api/operations/dev-mail", { signal }),
  });

  const refreshButton = (
    <div style={{ marginTop: "8px" }}>
      <Button
        variant="ghost"
        size="sm"
        loading={query.isFetching && !query.isPending}
        onClick={() => {
          void query.refetch();
        }}
      >
        <RefreshCw size={14} aria-hidden="true" />
        Refresh
      </Button>
    </div>
  );

  if (query.isPending) {
    return (
      <SettingsSectionShell
        id="dev-mail"
        title="Dev Mail"
        description="Inspect locally captured outbound emails when running with DEV_MAIL_MODE=capture or MAIL_PROVIDER=capture."
      >
        <SkeletonLines lines={4} />
      </SettingsSectionShell>
    );
  }

  if (query.isError) {
    if (query.error instanceof ApiError && query.error.status === 404) {
      return (
        <SettingsSectionShell
          id="dev-mail"
          title="Dev Mail"
          description="Inspect locally captured outbound emails when running with DEV_MAIL_MODE=capture or MAIL_PROVIDER=capture."
          introExtra={refreshButton}
        >
          <EmptyState
            icon={<Mail size={24} />}
            title="Capture mode inactive"
            description="Dev mail capture is disabled because a live mail transport is active. Set MAIL_PROVIDER=capture or DEV_MAIL_MODE=capture in local development to inspect captured emails here."
          />
        </SettingsSectionShell>
      );
    }

    return (
      <SettingsSectionShell
        id="dev-mail"
        title="Dev Mail"
        description="Inspect locally captured outbound emails when running with DEV_MAIL_MODE=capture or MAIL_PROVIDER=capture."
      >
        <ErrorState
          title="Could not load captured emails"
          error={query.error}
          onRetry={() => {
            void query.refetch();
          }}
        />
      </SettingsSectionShell>
    );
  }

  const items = query.data.items;

  return (
    <SettingsSectionShell
      id="dev-mail"
      title="Dev Mail"
      description="Inspect locally captured outbound emails when running with DEV_MAIL_MODE=capture or MAIL_PROVIDER=capture."
      introExtra={refreshButton}
    >
      <div className="card-header" style={{ marginBottom: 0 }}>
        <h3 className="card-title">Captured Outbound Messages</h3>
        <Badge tone="blue">{items.length}</Badge>
      </div>

      {items.length === 0 ? (
        <EmptyState
          icon={<Mail size={24} />}
          title="No captured emails yet"
          description="Reply to a ticket or trigger a system email while in capture mode to inspect it here."
        />
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
          {items.map((item) => (
            <CapturedMailCard key={item.id} item={item} />
          ))}
        </div>
      )}
    </SettingsSectionShell>
  );
}
