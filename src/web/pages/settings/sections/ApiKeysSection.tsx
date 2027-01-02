// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { KeyRound, Plus, Trash2 } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import { API_SCOPES } from "../../../../shared/types";
import {
  Badge,
  BadgeList,
  Button,
  CheckboxField,
  CheckboxGroup,
  ConfirmTargetDialog,
  EmptyState,
  FormError,
  TextField,
} from "../../../components/ui";
import { useAppMutation } from "../../../hooks/useAppMutation";
import { useActiveInboxes } from "../../../hooks/useWorkspaceData";
import { useWorkspace } from "../../../hooks/useWorkspace";
import {
  api,
  encodePathSegment,
  fetchAllPages,
  formatDateTime,
  parseLocalEndOfDay,
} from "../../../lib";
import { toggleItem } from "../../../lib/collections";
import type { ApiKeySummary, ApiScope, CreateApiKeyResponse, OkResponse } from "../../../types/api";
import { SecretRevealModal } from "../SecretRevealModal";
import { SettingsQuerySection } from "./sectionMeta";

function CreateApiKeyForm({
  onCreated,
}: {
  readonly onCreated: (key: string) => void;
}): ReactElement {
  const { orgId } = useWorkspace();
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<ApiScope[]>(["tickets:read"]);
  const [restrictInboxes, setRestrictInboxes] = useState(false);
  const [inboxIds, setInboxIds] = useState<string[]>([]);
  const [expiryDate, setExpiryDate] = useState("");

  const inboxes = useActiveInboxes(orgId).data ?? [];

  const create = useAppMutation({
    mutationFn: (body: {
      name: string;
      scopes: readonly ApiScope[];
      inboxIds: readonly string[] | null;
      expiresAt?: number;
    }) => api<CreateApiKeyResponse>("/api/organization/api-keys", { method: "POST", body }),
    onSuccess: ({ key }) => {
      setName("");
      setExpiryDate("");
      setRestrictInboxes(false);
      setInboxIds([]);
      onCreated(key);
    },
    invalidate: [["api-keys"]],
    success: "API key created.",
    errorFallback: "Failed to create API key.",
  });
  const { isPending: busy, setFormError } = create;

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (busy) {
      return;
    }
    const trimmedName = name.trim();
    if (!trimmedName) {
      setFormError("API key name is required.");
      return;
    }
    if (scopes.length === 0) {
      setFormError("Select at least one API scope.");
      return;
    }
    if (restrictInboxes && inboxIds.length === 0) {
      setFormError("Select at least one inbox when restricting inbox access.");
      return;
    }

    let expiresAt: number | undefined;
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

    create.mutate({
      name: trimmedName,
      scopes,
      inboxIds: restrictInboxes ? inboxIds : null,
      expiresAt,
    });
  };

  return (
    <form className="card" onSubmit={handleSubmit} noValidate>
      <h3 className="card-title" style={{ marginBottom: "12px" }}>
        Create API key
      </h3>
      <FormError message={create.formError} style={{ marginBottom: "12px" }} />

      <div className="stack" style={{ gap: "14px" }}>
        <div className="form-grid">
          <TextField
            id="apikey-name"
            label="Key name"
            value={name}
            onChange={setName}
            placeholder="CI triage bot"
            disabled={busy}
            required
          />
          <TextField
            id="apikey-expiry"
            label="Expiration date (optional, local end of day)"
            type="date"
            value={expiryDate}
            onChange={setExpiryDate}
            disabled={busy}
            hint="Expires at 23:59:59 local time on the selected date."
          />
        </div>

        <CheckboxGroup
          legend="Scopes"
          values={API_SCOPES}
          selected={scopes}
          onChange={setScopes}
          disabled={busy}
          minColumnWidth={150}
        />

        {inboxes.length > 0 ? (
          <div className="stack" style={{ gap: "8px" }}>
            <CheckboxField checked={restrictInboxes} onChange={setRestrictInboxes} disabled={busy}>
              Restrict access to specific support inboxes
            </CheckboxField>

            {restrictInboxes ? (
              <div className="row" style={{ gap: "10px", paddingLeft: "22px" }}>
                {inboxes.map((inbox) => (
                  <CheckboxField
                    key={inbox.id}
                    checked={inboxIds.includes(inbox.id)}
                    onChange={() => setInboxIds((prev) => toggleItem(prev, inbox.id))}
                    disabled={busy}
                  >
                    {inbox.name} ({inbox.emailAddress})
                  </CheckboxField>
                ))}
              </div>
            ) : null}
          </div>
        ) : null}

        <div className="form-actions">
          <Button type="submit" variant="primary" size="sm" loading={busy}>
            <Plus size={14} aria-hidden="true" />
            Create API key
          </Button>
        </div>
      </div>
    </form>
  );
}

function ApiKeyStatus({
  item,
  now,
}: {
  readonly item: ApiKeySummary;
  readonly now: number;
}): ReactElement {
  return (
    <>
      {item.revokedAt !== null ? (
        <Badge tone="red">Revoked</Badge>
      ) : item.expiresAt !== null && item.expiresAt <= now ? (
        <Badge tone="amber">Expired</Badge>
      ) : (
        <Badge tone="green">Active</Badge>
      )}
      {item.expiresAt !== null ? (
        <div className="field-hint">Exp: {formatDateTime(item.expiresAt)}</div>
      ) : null}
    </>
  );
}

export function ApiKeysSection(): ReactElement {
  const [revealedKey, setRevealedKey] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<ApiKeySummary | null>(null);

  const query = useQuery({
    queryKey: ["api-keys"],
    queryFn: ({ signal }) => fetchAllPages<ApiKeySummary>("/api/organization/api-keys", signal),
  });

  const revoke = useAppMutation({
    mutationFn: ({ id }: ApiKeySummary) =>
      api<OkResponse>(`/api/organization/api-keys/${encodePathSegment(id)}`, { method: "DELETE" }),
    onSuccess: () => setRevokeTarget(null),
    invalidate: [["api-keys"]],
    success: "API key revoked.",
    errorFallback: "Failed to revoke API key.",
  });

  return (
    <SettingsQuerySection
      id="api-keys"
      description="Mint scoped bearer tokens (rzv_live_…) for REST automation and MCP clients with optional inbox restrictions and local end-of-day expiry."
      query={query}
      errorTitle="Could not load API keys"
    >
      {(keys) => (
        <>
          <CreateApiKeyForm onCreated={setRevealedKey} />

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
                  {keys.map((item) => (
                    <tr key={item.id}>
                      <td>
                        <div className="strong">{item.name}</div>
                        <code
                          style={{ fontSize: "var(--text-mono)", color: "var(--fg-secondary)" }}
                        >
                          {item.prefix}…
                        </code>
                      </td>
                      <td>
                        <BadgeList values={item.scopes} gap="4px" />
                      </td>
                      <td>
                        {item.inboxIds === null
                          ? "All inboxes"
                          : `${item.inboxIds.length} inbox${item.inboxIds.length === 1 ? "" : "es"}`}
                      </td>
                      <td>
                        <ApiKeyStatus item={item} now={query.dataUpdatedAt} />
                      </td>
                      <td>
                        {item.revokedAt === null ? (
                          <Button variant="danger" size="sm" onClick={() => setRevokeTarget(item)}>
                            <Trash2 size={14} aria-hidden="true" />
                            Revoke
                          </Button>
                        ) : (
                          <span className="field-hint">—</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <SecretRevealModal
            secret={revealedKey}
            title="Copy your new API key"
            description="Store this rzv_live_… bearer token now. It cannot be retrieved again after closing."
            secretLabel="API Key"
            onClose={() => setRevealedKey(null)}
          />

          <ConfirmTargetDialog
            target={revokeTarget}
            onClose={() => setRevokeTarget(null)}
            title="Revoke API key?"
            description={(key) =>
              `Revoke "${key.name}" (${key.prefix}…)? Any integrations or MCP clients using this key will immediately stop authenticating.`
            }
            confirmLabel="Revoke key"
            busy={revoke.isPending}
            onConfirm={revoke.mutate}
          />
        </>
      )}
    </SettingsQuerySection>
  );
}
