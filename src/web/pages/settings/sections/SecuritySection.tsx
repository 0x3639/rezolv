// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Lock, RefreshCw, ShieldCheck } from "lucide-react";
import { useState, type ReactElement } from "react";
import { Badge, Button, ErrorState, SkeletonLines } from "../../../components/ui";
import { api, queryKeys } from "../../../lib";
import type {
  DeploymentMode,
  OrganizationEncryptionResponse,
  SearchEncryptionMode,
} from "../../../types/api";
import { SettingsSectionShell } from "./sectionMeta";

const DEPLOYMENT_MODE_LABELS: Readonly<Record<DeploymentMode, string>> = {
  single_tenant: "Single Mode (single_tenant)",
  invite_only: "Invite Only (invite_only)",
  multi_tenant: "Multi-Tenant (multi_tenant)",
};

const SEARCH_MODE_META: Readonly<
  Record<
    SearchEncryptionMode,
    { readonly pillClass: string; readonly label: string; readonly detail: string }
  >
> = {
  blind_tokens: {
    pillClass: "search-mode-pill search-mode-pill--encrypted",
    label: "Encrypted exact-word search (blind_tokens)",
    detail:
      "Ticket subjects and bodies are indexed via keyed HMAC-SHA256 blind tokens; zero plaintext in FTS5.",
  },
  metadata_only: {
    pillClass: "search-mode-pill search-mode-pill--strict",
    label: "Strict metadata search (metadata_only)",
    detail:
      "Maximum privacy mode: search matches ticket numbers and exact customer email blind indexes only.",
  },
  plaintext_fts: {
    pillClass: "search-mode-pill search-mode-pill--plaintext",
    label: "Plaintext FTS (plaintext_fts)",
    detail:
      "Opt-in full-text search mode indexing decrypted ticket subjects and bodies in SQLite FTS5.",
  },
};

function computeRotationPercent(
  pendingTotal: number,
  peakPending: number,
  byTable: readonly { readonly table: string; readonly pending: number }[],
): number {
  if (pendingTotal <= 0) {
    return 100;
  }
  if (peakPending > pendingTotal) {
    return Math.min(
      99,
      Math.max(1, Math.round(((peakPending - pendingTotal) / peakPending) * 100)),
    );
  }
  if (byTable.length > 0) {
    const completedTables = byTable.filter((t) => t.pending === 0).length;
    return Math.min(99, Math.round((completedTables / byTable.length) * 100));
  }
  return 0;
}

export function SecuritySection(): ReactElement {
  const [peakPending, setPeakPending] = useState(0);

  const query = useQuery({
    queryKey: queryKeys.encryptionStatus(),
    queryFn: ({ signal }) =>
      api<OrganizationEncryptionResponse>("/api/organization/encryption", { signal }),
    refetchInterval: (q) => ((q.state.data?.rotation.pendingTotal ?? 0) > 0 ? 5_000 : false),
  });

  const currentPending = query.data?.rotation.pendingTotal ?? 0;
  if (currentPending > peakPending) {
    setPeakPending(currentPending);
  }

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
        id="security"
        title="Security & Encryption"
        description="Application-layer AES-256-GCM Field-Level Encryption (FLE), key rotation progress, search indexing privacy, and Single Mode boundaries."
      >
        <SkeletonLines lines={5} />
      </SettingsSectionShell>
    );
  }

  if (query.isError) {
    return (
      <SettingsSectionShell
        id="security"
        title="Security & Encryption"
        description="Application-layer AES-256-GCM Field-Level Encryption (FLE), key rotation progress, search indexing privacy, and Single Mode boundaries."
      >
        <ErrorState
          title="Could not load encryption status"
          error={query.error}
          onRetry={() => {
            void query.refetch();
          }}
        />
      </SettingsSectionShell>
    );
  }

  const data = query.data;
  const searchMeta = SEARCH_MODE_META[data.searchEncryptionMode];
  const rotationPending = data.rotation.pendingTotal;
  const rotationPercent = computeRotationPercent(
    rotationPending,
    peakPending,
    data.rotation.byTable,
  );
  const pendingTables = data.rotation.byTable.filter((row) => row.pending > 0);

  return (
    <SettingsSectionShell
      id="security"
      title="Security & Encryption"
      description="Application-layer AES-256-GCM Field-Level Encryption (FLE), key rotation progress, search indexing privacy, and Single Mode boundaries."
      introExtra={refreshButton}
    >
      {/* FLE Status & Keyring */}
      <div className="card">
        <div className="card-header">
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <ShieldCheck size={18} aria-hidden="true" />
            <h3 className="card-title">Field-Level Encryption (FLE)</h3>
          </div>
          <Badge tone="green">Active — AES-256-GCM</Badge>
        </div>

        <dl
          style={{
            display: "grid",
            gridTemplateColumns: "minmax(140px, auto) minmax(0, 1fr)",
            gap: "10px 16px",
            margin: 0,
            fontSize: "var(--text-ui)",
          }}
        >
          <dt style={{ color: "var(--fg-secondary)", fontWeight: "var(--weight-bold)" }}>
            Active key ID
          </dt>
          <dd style={{ margin: 0 }}>
            <Badge tone="blue" style={{ fontFamily: "var(--font-mono)" }}>
              {data.activeKeyId}
            </Badge>
          </dd>

          <dt style={{ color: "var(--fg-secondary)", fontWeight: "var(--weight-bold)" }}>
            Configured keys
          </dt>
          <dd style={{ margin: 0, display: "flex", flexWrap: "wrap", gap: "6px" }}>
            {data.keyIds.map((keyId) => (
              <Badge
                key={keyId}
                tone={keyId === data.activeKeyId ? "green" : "neutral"}
                style={{ fontFamily: "var(--font-mono)" }}
              >
                {keyId}
              </Badge>
            ))}
          </dd>

          <dt style={{ color: "var(--fg-secondary)", fontWeight: "var(--weight-bold)" }}>
            Retired keys
          </dt>
          <dd style={{ margin: 0, display: "flex", flexWrap: "wrap", gap: "6px" }}>
            {data.retiredKeyIds.length > 0 ? (
              data.retiredKeyIds.map((keyId) => (
                <Badge key={keyId} tone="amber" style={{ fontFamily: "var(--font-mono)" }}>
                  {keyId}
                </Badge>
              ))
            ) : (
              <span style={{ color: "var(--fg-secondary)" }}>None</span>
            )}
          </dd>

          <dt style={{ color: "var(--fg-secondary)", fontWeight: "var(--weight-bold)" }}>
            R2 attachment SSE-C
          </dt>
          <dd style={{ margin: 0 }}>
            <Badge tone={data.r2SsecEnabled ? "green" : "neutral"}>
              {data.r2SsecEnabled ? "Enabled" : "Disabled"}
            </Badge>
          </dd>
        </dl>

        {rotationPending > 0 ? (
          <div
            className="fle-rotation-progress"
            style={{
              marginTop: "16px",
              paddingTop: "14px",
              borderTop: "1px solid var(--border-subtle)",
            }}
            data-testid="fle-rotation-progress"
          >
            <div className="fle-rotation-meta">
              <span>
                Background key rotation to{" "}
                <strong style={{ fontFamily: "var(--font-mono)", color: "var(--fg-primary)" }}>
                  {data.activeKeyId}
                </strong>{" "}
                in progress ({rotationPending} {rotationPending === 1 ? "row" : "rows"} remaining)
              </span>
              <span>{rotationPercent}%</span>
            </div>
            <div
              className="fle-rotation-track"
              role="progressbar"
              aria-label="Field-Level Encryption key rotation progress"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={rotationPercent}
            >
              <div className="fle-rotation-fill" style={{ width: `${rotationPercent}%` }} />
            </div>
            <div className="fle-rotation-meta">
              <span>Polling automatically every 5 seconds while rows are re-encrypting.</span>
            </div>
            {pendingTables.length > 0 ? (
              <div style={{ display: "flex", flexWrap: "wrap", gap: "6px", marginTop: "4px" }}>
                {pendingTables.map((entry) => (
                  <Badge
                    key={entry.table}
                    tone="neutral"
                    style={{ fontFamily: "var(--font-mono)" }}
                  >
                    {entry.table}: {entry.pending}
                  </Badge>
                ))}
              </div>
            ) : null}
          </div>
        ) : (
          <p className="field-hint" style={{ marginTop: "12px" }}>
            All encrypted records are up to date on key{" "}
            <code style={{ fontFamily: "var(--font-mono)" }}>{data.activeKeyId}</code>.
          </p>
        )}
      </div>

      {/* Search Encryption Mode */}
      <div className="card">
        <div className="card-header">
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <Lock size={16} aria-hidden="true" />
            <h3 className="card-title">Search Encryption Mode</h3>
          </div>
          <span className={searchMeta.pillClass}>{searchMeta.label}</span>
        </div>
        <p style={{ fontSize: "var(--text-ui)", color: "var(--fg-secondary)", lineHeight: 1.5 }}>
          {searchMeta.detail}
        </p>

        {data.searchEncryptionMode === "plaintext_fts" ? (
          <div className="banner banner--amber" role="alert" style={{ marginTop: "12px" }}>
            <div style={{ display: "flex", alignItems: "flex-start", gap: "8px" }}>
              <AlertTriangle
                size={16}
                aria-hidden="true"
                style={{ flexShrink: 0, marginTop: "2px" }}
              />
              <span>
                <strong>Plaintext FTS5 enabled:</strong> Ticket subjects and message bodies are
                indexed in plaintext inside D1 FTS5 tables. Switch{" "}
                <code style={{ fontFamily: "var(--font-mono)" }}>SEARCH_ENCRYPTION_MODE</code> to{" "}
                <code style={{ fontFamily: "var(--font-mono)" }}>blind_tokens</code> or{" "}
                <code style={{ fontFamily: "var(--font-mono)" }}>metadata_only</code> to eliminate
                plaintext search indexes.
              </span>
            </div>
          </div>
        ) : null}
      </div>

      {/* Deployment Mode & Allowed Domains */}
      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Deployment Mode &amp; Allowed Inbox Domains</h3>
          <Badge tone={data.deploymentMode === "single_tenant" ? "green" : "blue"}>
            {DEPLOYMENT_MODE_LABELS[data.deploymentMode]}
          </Badge>
        </div>
        <p style={{ fontSize: "var(--text-ui)", color: "var(--fg-secondary)", lineHeight: 1.5 }}>
          {data.deploymentMode === "single_tenant"
            ? "Single Mode locks public signup automatically after first-owner bootstrap. New teammates join only via administrator invitations."
            : data.deploymentMode === "invite_only"
              ? "Invite-only mode disables public self-registration and requires explicit invitations."
              : "Multi-tenant mode allows multiple organizations on this deployment."}
        </p>
        <div style={{ marginTop: "12px" }}>
          <span className="field-label" style={{ display: "block", marginBottom: "6px" }}>
            Allowed Inbox Domains (ALLOWED_INBOX_DOMAINS)
          </span>
          {data.allowedInboxDomains.length > 0 ? (
            <div style={{ display: "flex", flexWrap: "wrap", gap: "6px" }}>
              {data.allowedInboxDomains.map((domain) => (
                <Badge key={domain} tone="neutral" style={{ fontFamily: "var(--font-mono)" }}>
                  {domain}
                </Badge>
              ))}
            </div>
          ) : (
            <div className="banner banner--amber">
              <span>
                No inbox domains configured. Set{" "}
                <code style={{ fontFamily: "var(--font-mono)" }}>ALLOWED_INBOX_DOMAINS</code> in
                your Worker configuration.
              </span>
            </div>
          )}
        </div>
      </div>
    </SettingsSectionShell>
  );
}
