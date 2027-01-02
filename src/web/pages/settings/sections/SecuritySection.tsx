// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Lock, ShieldCheck } from "lucide-react";
import { useState, type ReactElement } from "react";
import { Badge, BadgeList } from "../../../components/ui";
import { api } from "../../../lib";
import type {
  DeploymentMode,
  OrganizationEncryptionResponse,
  SearchEncryptionMode,
} from "../../../types/api";
import { FactList, SettingsQuerySection } from "./sectionMeta";

const DEPLOYMENT_MODE_META: Readonly<
  Record<DeploymentMode, { readonly label: string; readonly detail: string }>
> = {
  single_tenant: {
    label: "Single Mode (single_tenant)",
    detail:
      "Single Mode locks public signup automatically after first-owner bootstrap. New teammates join only via administrator invitations.",
  },
  invite_only: {
    label: "Invite Only (invite_only)",
    detail: "Invite-only mode disables public self-registration and requires explicit invitations.",
  },
  multi_tenant: {
    label: "Multi-Tenant (multi_tenant)",
    detail: "Multi-tenant mode allows multiple organizations on this deployment.",
  },
};

const SEARCH_MODE_META: Readonly<
  Record<
    SearchEncryptionMode,
    { readonly pill: string; readonly label: string; readonly detail: string }
  >
> = {
  blind_tokens: {
    pill: "encrypted",
    label: "Encrypted exact-word search (blind_tokens)",
    detail:
      "Ticket subjects and bodies are indexed via keyed HMAC-SHA256 blind tokens; zero plaintext in FTS5.",
  },
  metadata_only: {
    pill: "strict",
    label: "Strict metadata search (metadata_only)",
    detail:
      "Maximum privacy mode: search matches ticket numbers and exact customer email blind indexes only.",
  },
  plaintext_fts: {
    pill: "plaintext",
    label: "Plaintext FTS (plaintext_fts)",
    detail:
      "Opt-in full-text search mode indexing decrypted ticket subjects and bodies in SQLite FTS5.",
  },
};

/**
 * The API reports only what is still pending, so progress is measured against the highest
 * pending count seen since the page opened, or by finished tables until that count drops.
 */
function computeRotationPercent(
  { pendingTotal, byTable }: OrganizationEncryptionResponse["rotation"],
  peakPending: number,
): number {
  if (peakPending > pendingTotal) {
    const done = (peakPending - pendingTotal) / peakPending;
    return Math.min(99, Math.max(1, Math.round(done * 100)));
  }
  const finishedTables = byTable.filter((t) => t.pending === 0).length;
  return Math.min(99, Math.round((finishedTables / Math.max(1, byTable.length)) * 100));
}

function RotationProgress({
  data,
  peakPending,
}: {
  readonly data: OrganizationEncryptionResponse;
  readonly peakPending: number;
}): ReactElement {
  const pending = data.rotation.pendingTotal;
  const percent = computeRotationPercent(data.rotation, peakPending);
  const pendingTables = data.rotation.byTable.filter((row) => row.pending > 0);

  return (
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
          <strong className="font-mono" style={{ color: "var(--fg-primary)" }}>
            {data.activeKeyId}
          </strong>{" "}
          in progress ({pending} {pending === 1 ? "row" : "rows"} remaining)
        </span>
        <span>{percent}%</span>
      </div>
      <div
        className="fle-rotation-track"
        role="progressbar"
        aria-label="Field-Level Encryption key rotation progress"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={percent}
      >
        <div className="fle-rotation-fill" style={{ width: `${percent}%` }} />
      </div>
      <div className="fle-rotation-meta">
        <span>Polling automatically every 5 seconds while rows are re-encrypting.</span>
      </div>
      <BadgeList values={pendingTables.map((entry) => `${entry.table}: ${entry.pending}`)} />
    </div>
  );
}

function SecurityDetails({
  data,
  peakPending,
}: {
  readonly data: OrganizationEncryptionResponse;
  readonly peakPending: number;
}): ReactElement {
  const searchMeta = SEARCH_MODE_META[data.searchEncryptionMode];
  const deploymentMeta = DEPLOYMENT_MODE_META[data.deploymentMode];

  return (
    <>
      <div className="card">
        <div className="card-header">
          <div className="row">
            <ShieldCheck size={18} aria-hidden="true" />
            <h3 className="card-title">Field-Level Encryption (FLE)</h3>
          </div>
          <Badge tone="green">Active — AES-256-GCM</Badge>
        </div>

        <FactList
          items={[
            [
              "Active key ID",
              <Badge tone="blue" className="font-mono">
                {data.activeKeyId}
              </Badge>,
            ],
            [
              "Configured keys",
              <BadgeList
                values={data.keyIds}
                tone={(keyId) => (keyId === data.activeKeyId ? "green" : "neutral")}
              />,
            ],
            [
              "Retired keys",
              data.retiredKeyIds.length > 0 ? (
                <BadgeList values={data.retiredKeyIds} tone="amber" />
              ) : (
                <span className="body-copy">None</span>
              ),
            ],
            [
              "R2 attachment SSE-C",
              <Badge tone={data.r2SsecEnabled ? "green" : "neutral"}>
                {data.r2SsecEnabled ? "Enabled" : "Disabled"}
              </Badge>,
            ],
          ]}
        />

        {data.rotation.pendingTotal > 0 ? (
          <RotationProgress data={data} peakPending={peakPending} />
        ) : (
          <p className="field-hint" style={{ marginTop: "12px" }}>
            All encrypted records are up to date on key <code>{data.activeKeyId}</code>.
          </p>
        )}
      </div>

      <div className="card">
        <div className="card-header">
          <div className="row">
            <Lock size={16} aria-hidden="true" />
            <h3 className="card-title">Search Encryption Mode</h3>
          </div>
          <span className={`search-mode-pill search-mode-pill--${searchMeta.pill}`}>
            {searchMeta.label}
          </span>
        </div>
        <p className="body-copy" style={{ lineHeight: 1.5 }}>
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
                <code>SEARCH_ENCRYPTION_MODE</code> to <code>blind_tokens</code> or{" "}
                <code>metadata_only</code> to eliminate plaintext search indexes.
              </span>
            </div>
          </div>
        ) : null}
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Deployment Mode &amp; Allowed Inbox Domains</h3>
          <Badge tone={data.deploymentMode === "single_tenant" ? "green" : "blue"}>
            {deploymentMeta.label}
          </Badge>
        </div>
        <p className="body-copy" style={{ lineHeight: 1.5 }}>
          {deploymentMeta.detail}
        </p>
        <div style={{ marginTop: "12px" }}>
          <span className="field-label" style={{ display: "block", marginBottom: "6px" }}>
            Allowed Inbox Domains (ALLOWED_INBOX_DOMAINS)
          </span>
          {data.allowedInboxDomains.length > 0 ? (
            <BadgeList values={data.allowedInboxDomains} />
          ) : (
            <div className="banner banner--amber">
              <span>
                No inbox domains configured. Set <code>ALLOWED_INBOX_DOMAINS</code> in your Worker
                configuration.
              </span>
            </div>
          )}
        </div>
      </div>
    </>
  );
}

export function SecuritySection(): ReactElement {
  const [peakPending, setPeakPending] = useState(0);

  const query = useQuery({
    queryKey: ["encryption-status"],
    queryFn: ({ signal }) =>
      api<OrganizationEncryptionResponse>("/api/organization/encryption", { signal }),
    refetchInterval: (q) => ((q.state.data?.rotation.pendingTotal ?? 0) > 0 ? 5_000 : false),
  });

  const currentPending = query.data?.rotation.pendingTotal ?? 0;
  if (currentPending > peakPending) {
    setPeakPending(currentPending);
  }

  return (
    <SettingsQuerySection
      id="security"
      description="Application-layer AES-256-GCM Field-Level Encryption (FLE), key rotation progress, search indexing privacy, and Single Mode boundaries."
      query={query}
      errorTitle="Could not load encryption status"
      refreshLabel="Refresh"
    >
      {(data) => <SecurityDetails data={data} peakPending={peakPending} />}
    </SettingsQuerySection>
  );
}
