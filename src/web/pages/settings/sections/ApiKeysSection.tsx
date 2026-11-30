// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, Plus, Trash2 } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import {
  Badge,
  Button,
  ConfirmAlertDialog,
  EmptyState,
  ErrorState,
  SkeletonLines,
} from "../../../components/ui";
import {
  api,
  encodePathSegment,
  formatDateTime,
  parseLocalEndOfDay,
  queryKeys,
} from "../../../lib";
import { useToast } from "../../../providers/ToastProvider";
import { API_SCOPES } from "../../../../shared/types";
import type {
  ApiKeysListResponse,
  ApiKeySummary,
  ApiScope,
  CreateApiKeyResponse,
  InboxesListResponse,
} from "../../../types/api";
import { SecretRevealModal } from "../SecretRevealModal";
import { getErrorMessage, SettingsSectionShell } from "./sectionMeta";

export function ApiKeysSection(): ReactElement {
  const toast = useToast();
  const queryClient = useQueryClient();

  const [name, setName] = useState("");
  const [selectedScopes, setSelectedScopes] = useState<ApiScope[]>(["tickets:read"]);
  const [restrictInboxes, setRestrictInboxes] = useState(false);
  const [selectedInboxIds, setSelectedInboxIds] = useState<string[]>([]);
  const [expiryDate, setExpiryDate] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [revealedKey, setRevealedKey] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<ApiKeySummary | null>(null);

  const keysQuery = useQuery({
    queryKey: queryKeys.apiKeys(),
    queryFn: ({ signal }) => api<ApiKeysListResponse>("/api/organization/api-keys", { signal }),
  });

  const inboxesQuery = useQuery({
    queryKey: queryKeys.inboxes(),
    queryFn: ({ signal }) => api<InboxesListResponse>("/api/organization/inboxes", { signal }),
  });

  const createMutation = useMutation({
    mutationFn: (payload: {
      name: string;
      scopes: readonly ApiScope[];
      inboxIds?: readonly string[] | null;
      expiresAt?: number | null;
    }) =>
      api<CreateApiKeyResponse>("/api/organization/api-keys", {
        method: "POST",
        body: payload,
      }),
    onSuccess: async (res) => {
      setName("");
      setExpiryDate("");
      setRestrictInboxes(false);
      setSelectedInboxIds([]);
      setFormError(null);
      setRevealedKey(res.key);
      await queryClient.invalidateQueries({ queryKey: queryKeys.apiKeys() });
      toast.success("API key created.");
    },
    onError: (err) => {
      const msg = getErrorMessage(err, "Failed to create API key.");
      setFormError(msg);
      toast.error(msg);
    },
  });

  const revokeMutation = useMutation({
    mutationFn: (id: string) =>
      api<{ ok: true }>(`/api/organization/api-keys/${encodePathSegment(id)}`, {
        method: "DELETE",
      }),
    onSuccess: async () => {
      setRevokeTarget(null);
      await queryClient.invalidateQueries({ queryKey: queryKeys.apiKeys() });
      toast.success("API key revoked.");
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "Failed to revoke API key."));
    },
  });

  const toggleScope = (scope: ApiScope): void => {
    setSelectedScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope],
    );
  };

  const toggleInbox = (inboxId: string): void => {
    setSelectedInboxIds((prev) =>
      prev.includes(inboxId) ? prev.filter((id) => id !== inboxId) : [...prev, inboxId],
    );
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (createMutation.isPending) {
      return;
    }
    const trimmedName = name.trim();
    if (!trimmedName) {
      setFormError("API key name is required.");
      return;
    }
    if (selectedScopes.length === 0) {
      setFormError("Select at least one API scope.");
      return;
    }
    if (restrictInboxes && selectedInboxIds.length === 0) {
      setFormError("Select at least one inbox when restricting inbox access.");
      return;
    }

    let expiresAt: number | null = null;
    if (expiryDate.trim().length > 0) {
      const parsed = parseLocalEndOfDay(expiryDate);
      if (parsed === null) {
        setFormError("Enter a valid expiration date (YYYY-MM-DD).");
        return;
      }
      if (parsed <= Date.now()) {
        setFormError("Expiration date must be today or in the future.");
        return;
      }
      expiresAt = parsed;
    }

    setFormError(null);
    createMutation.mutate({
      name: trimmedName,
      scopes: selectedScopes,
      inboxIds: restrictInboxes ? selectedInboxIds : null,
      ...(expiresAt !== null ? { expiresAt } : {}),
    });
  };

  if (keysQuery.isPending) {
    return (
      <SettingsSectionShell
        id="api-keys"
        title="API Keys"
        description="Mint scoped bearer tokens (rzv_live_…) for REST automation and MCP clients with optional inbox restrictions and local end-of-day expiry."
      >
        <SkeletonLines lines={5} />
      </SettingsSectionShell>
    );
  }

  if (keysQuery.isError) {
    return (
      <SettingsSectionShell
        id="api-keys"
        title="API Keys"
        description="Mint scoped bearer tokens (rzv_live_…) for REST automation and MCP clients with optional inbox restrictions and local end-of-day expiry."
      >
        <ErrorState
          title="Could not load API keys"
          error={keysQuery.error}
          onRetry={() => {
            void keysQuery.refetch();
          }}
        />
      </SettingsSectionShell>
    );
  }

  const keys = keysQuery.data.items;
  const activeInboxes = inboxesQuery.data?.items ?? [];

  return (
    <SettingsSectionShell
      id="api-keys"
      title="API Keys"
      description="Mint scoped bearer tokens (rzv_live_…) for REST automation and MCP clients with optional inbox restrictions and local end-of-day expiry."
    >
      <form className="card" onSubmit={handleSubmit} noValidate>
        <h3 className="card-title" style={{ marginBottom: "12px" }}>
          Create API key
        </h3>

        {formError ? (
          <div className="banner banner--red" role="alert" style={{ marginBottom: "12px" }}>
            <span>{formError}</span>
          </div>
        ) : null}

        <div style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
          <div className="form-grid">
            <div className="field">
              <label className="field-label" htmlFor="apikey-name">
                Key name
              </label>
              <input
                id="apikey-name"
                className="input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="CI triage bot"
                disabled={createMutation.isPending}
                required
              />
            </div>

            <div className="field">
              <label className="field-label" htmlFor="apikey-expiry">
                Expiration date (optional, local end of day)
              </label>
              <input
                id="apikey-expiry"
                type="date"
                className="input"
                value={expiryDate}
                onChange={(e) => setExpiryDate(e.target.value)}
                disabled={createMutation.isPending}
              />
              <span className="field-hint">
                Expires at 23:59:59 local time on the selected date.
              </span>
            </div>
          </div>

          <fieldset
            style={{
              border: "1px solid var(--border-subtle)",
              borderRadius: "var(--radius-sm)",
              padding: "12px",
              margin: 0,
            }}
          >
            <legend className="field-label" style={{ padding: "0 6px" }}>
              Scopes
            </legend>
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))",
                gap: "8px",
              }}
            >
              {API_SCOPES.map((scope) => (
                <label
                  key={scope}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "6px",
                    fontSize: "var(--text-ui)",
                    fontFamily: "var(--font-mono)",
                    cursor: "pointer",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={selectedScopes.includes(scope)}
                    onChange={() => toggleScope(scope)}
                    disabled={createMutation.isPending}
                  />
                  <span>{scope}</span>
                </label>
              ))}
            </div>
          </fieldset>

          {activeInboxes.length > 0 ? (
            <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
              <label
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                  fontSize: "var(--text-ui)",
                  cursor: "pointer",
                }}
              >
                <input
                  type="checkbox"
                  checked={restrictInboxes}
                  onChange={(e) => setRestrictInboxes(e.target.checked)}
                  disabled={createMutation.isPending}
                />
                <span>Restrict access to specific support inboxes</span>
              </label>

              {restrictInboxes ? (
                <div
                  style={{
                    display: "flex",
                    flexWrap: "wrap",
                    gap: "10px",
                    paddingLeft: "22px",
                  }}
                >
                  {activeInboxes.map((inbox) => (
                    <label
                      key={inbox.id}
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: "6px",
                        fontSize: "var(--text-ui)",
                        cursor: "pointer",
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={selectedInboxIds.includes(inbox.id)}
                        onChange={() => toggleInbox(inbox.id)}
                        disabled={createMutation.isPending}
                      />
                      <span>
                        {inbox.name} ({inbox.emailAddress})
                      </span>
                    </label>
                  ))}
                </div>
              ) : null}
            </div>
          ) : null}

          <div className="form-actions">
            <Button type="submit" variant="primary" size="sm" loading={createMutation.isPending}>
              <Plus size={14} aria-hidden="true" />
              Create API key
            </Button>
          </div>
        </div>
      </form>

      {keys.length === 0 ? (
        <EmptyState
          icon={<KeyRound size={24} />}
          title="No API keys yet"
          description="Create a scoped API key to integrate external workflows or connect an MCP client."
        />
      ) : (
        <div className="table-scroll">
          <table className="data-table" aria-label="Workspace API keys">
            <thead>
              <tr>
                <th scope="col">Name &amp; Prefix</th>
                <th scope="col">Scopes</th>
                <th scope="col">Inbox Scope</th>
                <th scope="col">Status</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {keys.map((item) => {
                const isRevoked = item.revokedAt !== null;
                const isExpired =
                  !isRevoked &&
                  item.expiresAt !== null &&
                  keysQuery.dataUpdatedAt > 0 &&
                  item.expiresAt <= keysQuery.dataUpdatedAt;
                return (
                  <tr key={item.id}>
                    <td>
                      <div style={{ fontWeight: "var(--weight-bold)" }}>{item.name}</div>
                      <code
                        style={{
                          fontFamily: "var(--font-mono)",
                          fontSize: "var(--text-mono)",
                          color: "var(--fg-secondary)",
                        }}
                      >
                        {item.prefix}…
                      </code>
                    </td>
                    <td>
                      <div style={{ display: "flex", flexWrap: "wrap", gap: "4px" }}>
                        {item.scopes.map((scope) => (
                          <Badge
                            key={scope}
                            tone="neutral"
                            style={{ fontFamily: "var(--font-mono)" }}
                          >
                            {scope}
                          </Badge>
                        ))}
                      </div>
                    </td>
                    <td>
                      {item.inboxIds === null
                        ? "All inboxes"
                        : `${item.inboxIds.length} inbox${item.inboxIds.length === 1 ? "" : "es"}`}
                    </td>
                    <td>
                      {isRevoked ? (
                        <Badge tone="red">Revoked</Badge>
                      ) : isExpired ? (
                        <Badge tone="amber">Expired</Badge>
                      ) : (
                        <Badge tone="green">Active</Badge>
                      )}
                      {item.expiresAt !== null ? (
                        <div className="field-hint">Exp: {formatDateTime(item.expiresAt)}</div>
                      ) : null}
                    </td>
                    <td>
                      {!isRevoked ? (
                        <Button variant="danger" size="sm" onClick={() => setRevokeTarget(item)}>
                          <Trash2 size={14} aria-hidden="true" />
                          Revoke
                        </Button>
                      ) : (
                        <span className="field-hint">—</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <SecretRevealModal
        open={revealedKey !== null}
        title="Copy your new API key"
        description="Store this rzv_live_… bearer token now. It cannot be retrieved again after closing."
        secretLabel="API Key"
        secretValue={revealedKey ?? ""}
        onClose={() => setRevealedKey(null)}
      />

      <ConfirmAlertDialog
        open={revokeTarget !== null}
        onOpenChange={(open) => {
          if (!open) setRevokeTarget(null);
        }}
        title="Revoke API key?"
        description={
          revokeTarget
            ? `Revoke "${revokeTarget.name}" (${revokeTarget.prefix}…)? Any integrations or MCP clients using this key will immediately stop authenticating.`
            : ""
        }
        confirmLabel="Revoke key"
        busy={revokeMutation.isPending}
        onConfirm={() => {
          if (revokeTarget) {
            revokeMutation.mutate(revokeTarget.id);
          }
        }}
      />
    </SettingsSectionShell>
  );
}
