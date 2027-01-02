// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { Mail } from "lucide-react";
import { useState, type ReactElement } from "react";
import { Badge, Button, EmptyState, RefreshButton } from "../../../components/ui";
import { api, ApiError, formatDateTime } from "../../../lib";
import { sanitizeHtml } from "../../../lib/sanitizeHtml";
import type { DevMailCaptureItem } from "../../../types/api";
import { SettingsQuerySection, SettingsSectionShell } from "./sectionMeta";

const DESCRIPTION =
  "Inspect locally captured outbound emails when running with DEV_MAIL_MODE=capture or MAIL_PROVIDER=capture.";

const TABS = [
  { id: "text", label: "Plain Text" },
  { id: "html", label: "HTML Preview" },
  { id: "headers", label: "Headers" },
] as const;

function CapturedMailCard({ item }: { readonly item: DevMailCaptureItem }): ReactElement {
  const [tab, setTab] = useState<(typeof TABS)[number]["id"]>("text");

  return (
    <article className="card" data-testid={`dev-mail-item-${item.id}`}>
      <div className="card-header" style={{ marginBottom: "8px" }}>
        <div className="stack" style={{ gap: "2px", minWidth: 0 }}>
          <h3 className="card-title">{item.subject || "(No subject)"}</h3>
          <span className="field-hint font-mono">
            From: {item.from} → To: {item.to}
          </span>
        </div>
        <span className="field-hint">{formatDateTime(item.createdAt)}</span>
      </div>

      <div className="row" style={{ gap: "6px", marginBottom: "10px" }}>
        {TABS.filter(({ id }) => id !== "html" || item.html).map(({ id, label }) => (
          <Button
            key={id}
            variant={tab === id ? "secondary" : "ghost"}
            size="sm"
            aria-pressed={tab === id}
            onClick={() => setTab(id)}
          >
            {label}
          </Button>
        ))}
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
    queryKey: ["dev-mail"],
    queryFn: ({ signal }) =>
      api<{ items: readonly DevMailCaptureItem[] }>("/api/operations/dev-mail", { signal }),
  });

  // The endpoint does not exist while a live mail transport is active.
  if (query.error instanceof ApiError && query.error.status === 404) {
    return (
      <SettingsSectionShell
        id="dev-mail"
        description={DESCRIPTION}
        introExtra={
          <div style={{ marginTop: "8px" }}>
            <RefreshButton query={query} />
          </div>
        }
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
    <SettingsQuerySection
      id="dev-mail"
      description={DESCRIPTION}
      query={query}
      errorTitle="Could not load captured emails"
      skeletonLines={4}
      refreshLabel="Refresh"
    >
      {({ items }) => (
        <>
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
            <div className="stack">
              {items.map((item) => (
                <CapturedMailCard key={item.id} item={item} />
              ))}
            </div>
          )}
        </>
      )}
    </SettingsQuerySection>
  );
}
