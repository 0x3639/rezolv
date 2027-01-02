// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactElement } from "react";
import { Button, FormError, TextField } from "../../../components/ui";
import { useAppMutation } from "../../../hooks/useAppMutation";
import { organizationSettingsKey, useOrganizationSettings } from "../../../hooks/useWorkspaceData";
import { useWorkspace } from "../../../hooks/useWorkspace";
import { api } from "../../../lib";
import { useAuth } from "../../../providers/AuthProvider";
import type { OrganizationSettingsResponse } from "../../../types/api";
import { SettingsQuerySection } from "./sectionMeta";

function parseNullableDays(raw: string): number | null | "invalid" {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }
  const num = Number(trimmed);
  return Number.isInteger(num) && num >= 1 && num <= 3_650 ? num : "invalid";
}

interface WorkspacePatch {
  readonly name: string;
  readonly supportEmail: string;
  readonly retention: {
    readonly resolvedTicketRetentionDays: number | null;
    readonly closedTicketRetentionDays: number | null;
  };
}

function WorkspaceForm({
  data,
  canEdit,
}: {
  readonly data: OrganizationSettingsResponse;
  readonly canEdit: boolean;
}): ReactElement {
  const auth = useAuth();
  const queryClient = useQueryClient();
  const { retention } = data.settings;

  const [name, setName] = useState(data.organization.name);
  const [supportEmail, setSupportEmail] = useState(data.organization.supportEmail);
  const [resolvedDays, setResolvedDays] = useState(
    String(retention.resolvedTicketRetentionDays ?? ""),
  );
  const [closedDays, setClosedDays] = useState(String(retention.closedTicketRetentionDays ?? ""));

  const save = useAppMutation({
    mutationFn: (body: WorkspacePatch) =>
      api<OrganizationSettingsResponse>("/api/organization/settings", { method: "PATCH", body }),
    onSuccess: async (updated, variables) => {
      queryClient.setQueryData(organizationSettingsKey(updated.organization.id), updated);
      if (variables.name !== data.organization.name) {
        await auth.refresh();
      }
    },
    invalidate: [["organization-settings"]],
    success: "Workspace settings updated.",
    errorFallback: "Failed to update workspace settings.",
  });
  const locked = !canEdit || save.isPending;

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (locked) {
      return;
    }
    const trimmedName = name.trim();
    const trimmedEmail = supportEmail.trim();
    const resolvedTicketRetentionDays = parseNullableDays(resolvedDays);
    const closedTicketRetentionDays = parseNullableDays(closedDays);
    if (trimmedName.length === 0) {
      save.setFormError("Workspace name is required.");
    } else if (trimmedEmail.length < 3 || !trimmedEmail.includes("@")) {
      save.setFormError("Enter a valid support email address.");
    } else if (resolvedTicketRetentionDays === "invalid") {
      save.setFormError("Resolved ticket retention must be an integer between 1 and 3650 days.");
    } else if (closedTicketRetentionDays === "invalid") {
      save.setFormError("Closed ticket retention must be an integer between 1 and 3650 days.");
    } else {
      save.mutate({
        name: trimmedName,
        supportEmail: trimmedEmail,
        retention: { resolvedTicketRetentionDays, closedTicketRetentionDays },
      });
    }
  };

  return (
    <form className="card stack" style={{ gap: "16px" }} onSubmit={handleSubmit} noValidate>
      <FormError message={save.formError} />

      {!canEdit ? (
        <div className="banner banner--neutral">
          <span>Only workspace administrators or owners can modify workspace settings.</span>
        </div>
      ) : null}

      <TextField
        id="ws-name"
        label="Workspace name"
        value={name}
        onChange={setName}
        disabled={locked}
        maxLength={120}
        required
        hint={
          <>
            Slug: <code>{data.organization.slug}</code>
          </>
        }
      />
      <TextField
        id="ws-support-email"
        label="Support email"
        type="email"
        value={supportEmail}
        onChange={setSupportEmail}
        disabled={locked}
        placeholder="support@rezolv.help"
        maxLength={254}
        required
      />

      <div className="form-grid">
        <TextField
          id="ws-resolved-retention"
          label="Resolved ticket retention (days)"
          type="number"
          min={1}
          max={3650}
          value={resolvedDays}
          onChange={setResolvedDays}
          disabled={locked}
          placeholder="Never auto-delete"
          hint="Leave blank to keep resolved tickets indefinitely."
        />
        <TextField
          id="ws-closed-retention"
          label="Closed ticket retention (days)"
          type="number"
          min={1}
          max={3650}
          value={closedDays}
          onChange={setClosedDays}
          disabled={locked}
          placeholder="Never auto-delete"
          hint="Leave blank to keep closed tickets indefinitely."
        />
      </div>

      <div className="form-actions">
        <Button type="submit" variant="primary" disabled={!canEdit} loading={save.isPending}>
          Save workspace settings
        </Button>
      </div>
    </form>
  );
}

export function WorkspaceSection(): ReactElement {
  const { isAdmin, orgId } = useWorkspace();
  const query = useOrganizationSettings(orgId);

  return (
    <SettingsQuerySection
      id="workspace"
      description="Manage workspace identity, primary support email address, and automated ticket retention windows."
      query={query}
      errorTitle="Could not load workspace settings"
      skeletonLines={4}
    >
      {(data) => (
        <WorkspaceForm
          key={`${data.organization.id}:${data.organization.updatedAt}`}
          data={data}
          canEdit={isAdmin}
        />
      )}
    </SettingsQuerySection>
  );
}
