// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Mail, Plus, Trash2 } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import {
  Badge,
  Button,
  ConfirmAlertDialog,
  EmptyState,
  ErrorState,
  SkeletonLines,
} from "../../../components/ui";
import { api, encodePathSegment, queryKeys } from "../../../lib";
import { useAuth } from "../../../providers/AuthProvider";
import { useToast } from "../../../providers/ToastProvider";
import { MAIL_PROVIDERS } from "../../../../shared/types";
import type {
  InboxesListResponse,
  InboxMutationResponse,
  MailProviderId,
  OrganizationInbox,
} from "../../../types/api";
import { getErrorMessage, isAdminRole, SettingsSectionShell } from "./sectionMeta";

const PROVIDER_LABELS: Readonly<Record<MailProviderId, string>> = {
  cloudflare: "Cloudflare Email Service",
  "http-resend": "Resend (HTTP)",
  "http-postmark": "Postmark (HTTP)",
  "http-custom": "Custom HTTP Bridge",
  capture: "Local Capture",
};

interface EditInboxRowProps {
  readonly inbox: OrganizationInbox;
  readonly busy: boolean;
  readonly onSave: (patch: {
    name: string;
    emailAddress: string;
    provider: MailProviderId;
  }) => void;
  readonly onCancel: () => void;
}

function EditInboxRow({ inbox, busy, onSave, onCancel }: EditInboxRowProps): ReactElement {
  const [name, setName] = useState(inbox.name);
  const [emailAddress, setEmailAddress] = useState(inbox.emailAddress);
  const [provider, setProvider] = useState<MailProviderId>(inbox.provider);

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    onSave({ name: name.trim(), emailAddress: emailAddress.trim(), provider });
  };

  return (
    <form className="card card--surface" onSubmit={handleSubmit}>
      <div className="form-grid">
        <div className="field">
          <label className="field-label" htmlFor={`edit-inbox-name-${inbox.id}`}>
            Inbox name
          </label>
          <input
            id={`edit-inbox-name-${inbox.id}`}
            className="input input--sm"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
          />
        </div>
        <div className="field">
          <label className="field-label" htmlFor={`edit-inbox-email-${inbox.id}`}>
            Email address
          </label>
          <input
            id={`edit-inbox-email-${inbox.id}`}
            type="email"
            className="input input--sm"
            value={emailAddress}
            onChange={(e) => setEmailAddress(e.target.value)}
            required
          />
        </div>
        <div className="field">
          <label className="field-label" htmlFor={`edit-inbox-provider-${inbox.id}`}>
            Provider
          </label>
          <select
            id={`edit-inbox-provider-${inbox.id}`}
            className="select select--sm"
            value={provider}
            onChange={(e) => setProvider(e.target.value as MailProviderId)}
          >
            {MAIL_PROVIDERS.map((p) => (
              <option key={p} value={p}>
                {PROVIDER_LABELS[p]}
              </option>
            ))}
          </select>
        </div>
      </div>
      <div className="form-actions" style={{ marginTop: "12px" }}>
        <Button variant="ghost" size="sm" onClick={onCancel} disabled={busy}>
          Cancel
        </Button>
        <Button type="submit" variant="primary" size="sm" loading={busy}>
          Save inbox
        </Button>
      </div>
    </form>
  );
}

export function InboxesSection(): ReactElement {
  const { session } = useAuth();
  const orgId = session?.organization.id ?? "current";
  const canEdit = isAdminRole(session?.role);
  const toast = useToast();
  const queryClient = useQueryClient();

  const [name, setName] = useState("");
  const [emailAddress, setEmailAddress] = useState("");
  const [provider, setProvider] = useState<MailProviderId>("cloudflare");
  const [isDefault, setIsDefault] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [disableTarget, setDisableTarget] = useState<OrganizationInbox | null>(null);

  const query = useQuery({
    queryKey: queryKeys.inboxes(),
    queryFn: ({ signal }) =>
      api<InboxesListResponse>("/api/organization/inboxes?includeDisabled=true", { signal }),
  });

  const invalidateRelated = async (): Promise<void> => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: queryKeys.inboxes() }),
      queryClient.invalidateQueries({ queryKey: queryKeys.organizationSettings() }),
      queryClient.invalidateQueries({ queryKey: ["organization-settings", orgId] }),
      queryClient.invalidateQueries({ queryKey: queryKeys.readiness(orgId) }),
    ]);
  };

  const createMutation = useMutation({
    mutationFn: (payload: {
      name: string;
      emailAddress: string;
      provider: MailProviderId;
      isDefault: boolean;
    }) =>
      api<InboxMutationResponse>("/api/organization/inboxes", {
        method: "POST",
        body: payload,
      }),
    onSuccess: async () => {
      setName("");
      setEmailAddress("");
      setIsDefault(false);
      setFormError(null);
      await invalidateRelated();
      toast.success("Support inbox added.");
    },
    onError: (err) => {
      const message = getErrorMessage(err, "Could not add inbox.");
      setFormError(message);
      toast.error(message);
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({
      id,
      patch,
    }: {
      id: string;
      patch: {
        name?: string;
        emailAddress?: string;
        provider?: MailProviderId;
        isDefault?: boolean;
        disabled?: boolean;
      };
    }) =>
      api<InboxMutationResponse>(`/api/organization/inboxes/${encodePathSegment(id)}`, {
        method: "PATCH",
        body: patch,
      }),
    onSuccess: async () => {
      setEditingId(null);
      await invalidateRelated();
      toast.success("Inbox updated.");
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "Could not update inbox."));
    },
  });

  const disableMutation = useMutation({
    mutationFn: (id: string) =>
      api<{ ok: true }>(`/api/organization/inboxes/${encodePathSegment(id)}`, {
        method: "DELETE",
      }),
    onSuccess: async () => {
      setDisableTarget(null);
      await invalidateRelated();
      toast.success("Inbox disabled.");
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "Could not disable inbox."));
    },
  });

  const handleCreate = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (!canEdit || createMutation.isPending) {
      return;
    }
    const trimmedName = name.trim();
    const trimmedEmail = emailAddress.trim();
    if (!trimmedName || !trimmedEmail.includes("@")) {
      setFormError("Provide both an inbox name and a valid email address.");
      return;
    }
    setFormError(null);
    createMutation.mutate({
      name: trimmedName,
      emailAddress: trimmedEmail,
      provider,
      isDefault,
    });
  };

  if (query.isPending) {
    return (
      <SettingsSectionShell
        id="inboxes"
        title="Inboxes"
        description="Configure inbound and outbound support addresses allowed for this workspace."
      >
        <SkeletonLines lines={4} />
      </SettingsSectionShell>
    );
  }

  if (query.isError) {
    return (
      <SettingsSectionShell
        id="inboxes"
        title="Inboxes"
        description="Configure inbound and outbound support addresses allowed for this workspace."
      >
        <ErrorState
          title="Could not load support inboxes"
          error={query.error}
          onRetry={() => {
            void query.refetch();
          }}
        />
      </SettingsSectionShell>
    );
  }

  const inboxes = query.data.items;

  return (
    <SettingsSectionShell
      id="inboxes"
      title="Inboxes"
      description="Configure inbound and outbound support addresses allowed for this workspace."
    >
      {canEdit ? (
        <form className="card" onSubmit={handleCreate} noValidate>
          <h3 className="card-title" style={{ marginBottom: "12px" }}>
            Add support inbox
          </h3>
          {formError ? (
            <div className="banner banner--red" role="alert" style={{ marginBottom: "12px" }}>
              <span>{formError}</span>
            </div>
          ) : null}
          <div className="form-grid">
            <div className="field">
              <label className="field-label" htmlFor="new-inbox-name">
                Name
              </label>
              <input
                id="new-inbox-name"
                className="input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Support"
                disabled={createMutation.isPending}
                required
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="new-inbox-email">
                Email address
              </label>
              <input
                id="new-inbox-email"
                type="email"
                className="input"
                value={emailAddress}
                onChange={(e) => setEmailAddress(e.target.value)}
                placeholder="support@rezolv.help"
                disabled={createMutation.isPending}
                required
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="new-inbox-provider">
                Provider
              </label>
              <select
                id="new-inbox-provider"
                className="select"
                value={provider}
                onChange={(e) => setProvider(e.target.value as MailProviderId)}
                disabled={createMutation.isPending}
              >
                {MAIL_PROVIDERS.map((p) => (
                  <option key={p} value={p}>
                    {PROVIDER_LABELS[p]}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: "12px",
              flexWrap: "wrap",
              marginTop: "12px",
            }}
          >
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
                checked={isDefault}
                onChange={(e) => setIsDefault(e.target.checked)}
                disabled={createMutation.isPending}
              />
              <span>Set as default inbox</span>
            </label>
            <Button type="submit" variant="primary" size="sm" loading={createMutation.isPending}>
              <Plus size={14} aria-hidden="true" />
              Add inbox
            </Button>
          </div>
        </form>
      ) : null}

      {inboxes.length === 0 ? (
        <EmptyState
          icon={<Mail size={24} />}
          title="No support inboxes configured"
          description="Add a support address (such as support@rezolv.help) to receive and reply to customer emails."
        />
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
          {inboxes.map((inbox) =>
            editingId === inbox.id ? (
              <EditInboxRow
                key={inbox.id}
                inbox={inbox}
                busy={updateMutation.isPending}
                onCancel={() => setEditingId(null)}
                onSave={(patch) => updateMutation.mutate({ id: inbox.id, patch })}
              />
            ) : (
              <div key={inbox.id} className="card">
                <div
                  style={{
                    display: "flex",
                    alignItems: "flex-start",
                    justifyContent: "space-between",
                    gap: "12px",
                    flexWrap: "wrap",
                  }}
                >
                  <div
                    style={{ display: "flex", flexDirection: "column", gap: "4px", minWidth: 0 }}
                  >
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: "8px",
                        flexWrap: "wrap",
                      }}
                    >
                      <span style={{ fontWeight: "var(--weight-bold)" }}>{inbox.name}</span>
                      {inbox.isDefault ? <Badge tone="green">Default</Badge> : null}
                      {inbox.disabledAt !== null ? <Badge tone="neutral">Disabled</Badge> : null}
                      <Badge tone="blue">{PROVIDER_LABELS[inbox.provider]}</Badge>
                    </div>
                    <span
                      style={{
                        fontFamily: "var(--font-mono)",
                        fontSize: "var(--text-mono)",
                        color: "var(--fg-secondary)",
                      }}
                    >
                      {inbox.emailAddress}
                    </span>
                  </div>

                  {canEdit ? (
                    <div className="form-actions">
                      {!inbox.isDefault && inbox.disabledAt === null ? (
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={updateMutation.isPending}
                          onClick={() =>
                            updateMutation.mutate({ id: inbox.id, patch: { isDefault: true } })
                          }
                        >
                          Make default
                        </Button>
                      ) : null}
                      <Button
                        variant="ghost"
                        size="sm"
                        disabled={updateMutation.isPending}
                        onClick={() => setEditingId(inbox.id)}
                      >
                        Edit
                      </Button>
                      {inbox.disabledAt !== null ? (
                        <Button
                          variant="secondary"
                          size="sm"
                          disabled={updateMutation.isPending}
                          onClick={() =>
                            updateMutation.mutate({ id: inbox.id, patch: { disabled: false } })
                          }
                        >
                          Re-enable
                        </Button>
                      ) : (
                        <Button
                          variant="danger"
                          size="sm"
                          disabled={disableMutation.isPending}
                          onClick={() => setDisableTarget(inbox)}
                        >
                          <Trash2 size={14} aria-hidden="true" />
                          Disable
                        </Button>
                      )}
                    </div>
                  ) : null}
                </div>
              </div>
            ),
          )}
        </div>
      )}

      <ConfirmAlertDialog
        open={disableTarget !== null}
        onOpenChange={(open) => {
          if (!open) setDisableTarget(null);
        }}
        title="Disable support inbox?"
        description={
          disableTarget
            ? `Disable ${disableTarget.emailAddress}? Existing tickets remain accessible, and another active inbox will become default if needed.`
            : ""
        }
        confirmLabel="Disable inbox"
        busy={disableMutation.isPending}
        onConfirm={() => {
          if (disableTarget) {
            disableMutation.mutate(disableTarget.id);
          }
        }}
      />
    </SettingsSectionShell>
  );
}
