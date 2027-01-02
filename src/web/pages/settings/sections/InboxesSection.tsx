// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Mail, Plus, Trash2 } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import { MAIL_PROVIDERS } from "../../../../shared/types";
import {
  Badge,
  Button,
  CheckboxField,
  ConfirmTargetDialog,
  EmptyState,
  FormError,
  SelectField,
  TextField,
} from "../../../components/ui";
import { useAppMutation } from "../../../hooks/useAppMutation";
import {
  organizationSettingsKey,
  readinessKey,
  useAllInboxes,
} from "../../../hooks/useWorkspaceData";
import { useWorkspace } from "../../../hooks/useWorkspace";
import { api, encodePathSegment } from "../../../lib";
import type {
  InboxMutationResponse,
  MailProviderId,
  OkResponse,
  OrganizationInbox,
} from "../../../types/api";
import { SettingsQuerySection } from "./sectionMeta";

const PROVIDER_LABELS: Readonly<Record<MailProviderId, string>> = {
  cloudflare: "Cloudflare Email Service",
  "http-resend": "Resend (HTTP)",
  "http-postmark": "Postmark (HTTP)",
  "http-custom": "Custom HTTP Bridge",
  capture: "Local Capture",
};
const PROVIDER_OPTIONS = MAIL_PROVIDERS.map((value) => ({ value, label: PROVIDER_LABELS[value] }));

interface InboxDetails {
  readonly name: string;
  readonly emailAddress: string;
  readonly provider: MailProviderId;
}

interface InboxPatch extends Partial<InboxDetails> {
  readonly isDefault?: boolean;
  readonly disabled?: boolean;
}

const inboxPath = (id: string): string => `/api/organization/inboxes/${encodePathSegment(id)}`;

/** Inbox lists plus the settings and readiness reports that are derived from them. */
const inboxQueryKeys = (orgId: string | undefined) => [
  ["inboxes"],
  organizationSettingsKey(orgId),
  readinessKey(orgId),
];

function CreateInboxForm({ orgId }: { readonly orgId: string | undefined }): ReactElement {
  const [name, setName] = useState("");
  const [emailAddress, setEmailAddress] = useState("");
  const [provider, setProvider] = useState<MailProviderId>("cloudflare");
  const [isDefault, setIsDefault] = useState(false);

  const create = useAppMutation({
    mutationFn: (body: InboxDetails & { readonly isDefault: boolean }) =>
      api<InboxMutationResponse>("/api/organization/inboxes", { method: "POST", body }),
    onSuccess: () => {
      setName("");
      setEmailAddress("");
      setIsDefault(false);
    },
    invalidate: inboxQueryKeys(orgId),
    success: "Support inbox added.",
    errorFallback: "Could not add inbox.",
  });
  const busy = create.isPending;

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (busy) {
      return;
    }
    const details = { name: name.trim(), emailAddress: emailAddress.trim(), provider, isDefault };
    if (!details.name || !details.emailAddress.includes("@")) {
      create.setFormError("Provide both an inbox name and a valid email address.");
      return;
    }
    create.mutate(details);
  };

  return (
    <form className="card" onSubmit={handleSubmit} noValidate>
      <h3 className="card-title" style={{ marginBottom: "12px" }}>
        Add support inbox
      </h3>
      <FormError message={create.formError} style={{ marginBottom: "12px" }} />
      <div className="form-grid">
        <TextField
          id="new-inbox-name"
          label="Name"
          value={name}
          onChange={setName}
          placeholder="Support"
          disabled={busy}
          required
        />
        <TextField
          id="new-inbox-email"
          label="Email address"
          type="email"
          value={emailAddress}
          onChange={setEmailAddress}
          placeholder="support@rezolv.help"
          disabled={busy}
          required
        />
        <SelectField
          id="new-inbox-provider"
          label="Provider"
          value={provider}
          onChange={setProvider}
          options={PROVIDER_OPTIONS}
          disabled={busy}
        />
      </div>

      <div className="row row--between" style={{ marginTop: "12px" }}>
        <CheckboxField checked={isDefault} onChange={setIsDefault} disabled={busy}>
          Set as default inbox
        </CheckboxField>
        <Button type="submit" variant="primary" size="sm" loading={busy}>
          <Plus size={14} aria-hidden="true" />
          Add inbox
        </Button>
      </div>
    </form>
  );
}

function EditInboxForm({
  inbox,
  busy,
  onSave,
  onCancel,
}: {
  readonly inbox: OrganizationInbox;
  readonly busy: boolean;
  readonly onSave: (patch: InboxDetails) => void;
  readonly onCancel: () => void;
}): ReactElement {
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
        <TextField
          id={`edit-inbox-name-${inbox.id}`}
          label="Inbox name"
          compact
          value={name}
          onChange={setName}
          required
        />
        <TextField
          id={`edit-inbox-email-${inbox.id}`}
          label="Email address"
          type="email"
          compact
          value={emailAddress}
          onChange={setEmailAddress}
          required
        />
        <SelectField
          id={`edit-inbox-provider-${inbox.id}`}
          label="Provider"
          compact
          value={provider}
          onChange={setProvider}
          options={PROVIDER_OPTIONS}
        />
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
  const { isAdmin: canEdit, orgId } = useWorkspace();

  const [editingId, setEditingId] = useState<string | null>(null);
  const [disableTarget, setDisableTarget] = useState<OrganizationInbox | null>(null);

  const query = useAllInboxes(orgId);

  const update = useAppMutation({
    mutationFn: ({ id, patch }: { readonly id: string; readonly patch: InboxPatch }) =>
      api<InboxMutationResponse>(inboxPath(id), { method: "PATCH", body: patch }),
    invalidate: inboxQueryKeys(orgId),
    success: "Inbox updated.",
    errorFallback: "Could not update inbox.",
  });

  const disable = useAppMutation({
    mutationFn: ({ id }: OrganizationInbox) => api<OkResponse>(inboxPath(id), { method: "DELETE" }),
    onSuccess: () => setDisableTarget(null),
    invalidate: inboxQueryKeys(orgId),
    success: "Inbox disabled.",
    errorFallback: "Could not disable inbox.",
  });

  return (
    <SettingsQuerySection
      id="inboxes"
      description="Configure inbound and outbound support addresses allowed for this workspace."
      query={query}
      errorTitle="Could not load support inboxes"
      skeletonLines={4}
    >
      {(inboxes) => (
        <>
          {canEdit ? <CreateInboxForm orgId={orgId} /> : null}

          {inboxes.length === 0 ? (
            <EmptyState
              icon={<Mail size={24} />}
              title="No support inboxes configured"
              description="Add a support address (such as support@rezolv.help) to receive and reply to customer emails."
            />
          ) : (
            <div className="stack" style={{ gap: "10px" }}>
              {inboxes.map((inbox) =>
                editingId === inbox.id ? (
                  <EditInboxForm
                    key={inbox.id}
                    inbox={inbox}
                    busy={update.isPending}
                    onCancel={() => setEditingId(null)}
                    onSave={(patch) =>
                      // Only the editor's own save closes it, not an action on another row.
                      update.mutate(
                        { id: inbox.id, patch },
                        { onSuccess: () => setEditingId(null) },
                      )
                    }
                  />
                ) : (
                  <div key={inbox.id} className="card">
                    <div className="row row--between row--top">
                      <div className="stack" style={{ gap: "4px", minWidth: 0 }}>
                        <div className="row">
                          <span className="strong">{inbox.name}</span>
                          {inbox.isDefault ? <Badge tone="green">Default</Badge> : null}
                          {inbox.disabledAt !== null ? <Badge>Disabled</Badge> : null}
                          <Badge tone="blue">{PROVIDER_LABELS[inbox.provider]}</Badge>
                        </div>
                        <span className="mono" style={{ color: "var(--fg-secondary)" }}>
                          {inbox.emailAddress}
                        </span>
                      </div>

                      {canEdit ? (
                        <div className="form-actions">
                          {!inbox.isDefault && inbox.disabledAt === null ? (
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={update.isPending}
                              onClick={() =>
                                update.mutate({ id: inbox.id, patch: { isDefault: true } })
                              }
                            >
                              Make default
                            </Button>
                          ) : null}
                          <Button
                            variant="ghost"
                            size="sm"
                            disabled={update.isPending}
                            onClick={() => setEditingId(inbox.id)}
                          >
                            Edit
                          </Button>
                          {inbox.disabledAt !== null ? (
                            <Button
                              variant="secondary"
                              size="sm"
                              disabled={update.isPending}
                              onClick={() =>
                                update.mutate({ id: inbox.id, patch: { disabled: false } })
                              }
                            >
                              Re-enable
                            </Button>
                          ) : (
                            <Button
                              variant="danger"
                              size="sm"
                              disabled={disable.isPending}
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

          <ConfirmTargetDialog
            target={disableTarget}
            onClose={() => setDisableTarget(null)}
            title="Disable support inbox?"
            description={({ emailAddress }) =>
              `Disable ${emailAddress}? Existing tickets remain accessible, and another active inbox will become default if needed.`
            }
            confirmLabel="Disable inbox"
            busy={disable.isPending}
            onConfirm={disable.mutate}
          />
        </>
      )}
    </SettingsQuerySection>
  );
}
