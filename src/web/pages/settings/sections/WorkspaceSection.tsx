// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactElement } from "react";
import { Button, ErrorState, SkeletonLines } from "../../../components/ui";
import { api, queryKeys } from "../../../lib";
import { useAuth } from "../../../providers/AuthProvider";
import { useToast } from "../../../providers/ToastProvider";
import type { OrganizationSettingsResponse } from "../../../types/api";
import { getErrorMessage, isAdminRole, SettingsSectionShell } from "./sectionMeta";

function parseNullableDays(raw: string): number | null | "invalid" {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }
  const num = Number(trimmed);
  if (!Number.isInteger(num) || num < 1 || num > 3_650) {
    return "invalid";
  }
  return num;
}

interface WorkspaceFormProps {
  readonly data: OrganizationSettingsResponse;
  readonly canEdit: boolean;
}

function WorkspaceForm({ data, canEdit }: WorkspaceFormProps): ReactElement {
  const auth = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();

  const [name, setName] = useState(data.organization.name);
  const [supportEmail, setSupportEmail] = useState(data.organization.supportEmail);
  const [resolvedDays, setResolvedDays] = useState(
    data.settings.retention.resolvedTicketRetentionDays !== null
      ? String(data.settings.retention.resolvedTicketRetentionDays)
      : "",
  );
  const [closedDays, setClosedDays] = useState(
    data.settings.retention.closedTicketRetentionDays !== null
      ? String(data.settings.retention.closedTicketRetentionDays)
      : "",
  );
  const [formError, setFormError] = useState<string | null>(null);

  const saveMutation = useMutation({
    mutationFn: async (payload: {
      name: string;
      supportEmail: string;
      retention: {
        resolvedTicketRetentionDays: number | null;
        closedTicketRetentionDays: number | null;
      };
    }) =>
      api<OrganizationSettingsResponse>("/api/organization/settings", {
        method: "PATCH",
        body: payload,
      }),
    onSuccess: async (updated, variables) => {
      setFormError(null);
      queryClient.setQueryData(queryKeys.organizationSettings(), updated);
      await queryClient.invalidateQueries({ queryKey: queryKeys.organizationSettings() });
      if (variables.name !== data.organization.name) {
        await auth.refresh();
      }
      toast.success("Workspace settings updated.");
    },
    onError: (err) => {
      const message = getErrorMessage(err, "Failed to update workspace settings.");
      setFormError(message);
      toast.error(message);
    },
  });

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (!canEdit || saveMutation.isPending) {
      return;
    }

    const trimmedName = name.trim();
    const trimmedEmail = supportEmail.trim();
    if (trimmedName.length === 0) {
      setFormError("Workspace name is required.");
      return;
    }
    if (trimmedEmail.length < 3 || !trimmedEmail.includes("@")) {
      setFormError("Enter a valid support email address.");
      return;
    }

    const parsedResolved = parseNullableDays(resolvedDays);
    if (parsedResolved === "invalid") {
      setFormError("Resolved ticket retention must be an integer between 1 and 3650 days.");
      return;
    }
    const parsedClosed = parseNullableDays(closedDays);
    if (parsedClosed === "invalid") {
      setFormError("Closed ticket retention must be an integer between 1 and 3650 days.");
      return;
    }

    setFormError(null);
    saveMutation.mutate({
      name: trimmedName,
      supportEmail: trimmedEmail,
      retention: {
        resolvedTicketRetentionDays: parsedResolved,
        closedTicketRetentionDays: parsedClosed,
      },
    });
  };

  return (
    <form className="card" onSubmit={handleSubmit} noValidate>
      <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
        {formError ? (
          <div className="banner banner--red" role="alert">
            <span>{formError}</span>
          </div>
        ) : null}

        {!canEdit ? (
          <div className="banner banner--neutral">
            <span>Only workspace administrators or owners can modify workspace settings.</span>
          </div>
        ) : null}

        <div className="field">
          <label className="field-label" htmlFor="ws-name">
            Workspace name
          </label>
          <input
            id="ws-name"
            className="input"
            value={name}
            onChange={(e) => setName(e.target.value)}
            disabled={!canEdit || saveMutation.isPending}
            maxLength={120}
            required
          />
          <span className="field-hint">
            Slug: <code style={{ fontFamily: "var(--font-mono)" }}>{data.organization.slug}</code>
          </span>
        </div>

        <div className="field">
          <label className="field-label" htmlFor="ws-support-email">
            Support email
          </label>
          <input
            id="ws-support-email"
            type="email"
            className="input"
            value={supportEmail}
            onChange={(e) => setSupportEmail(e.target.value)}
            disabled={!canEdit || saveMutation.isPending}
            placeholder="support@rezolv.help"
            maxLength={254}
            required
          />
        </div>

        <div className="form-grid">
          <div className="field">
            <label className="field-label" htmlFor="ws-resolved-retention">
              Resolved ticket retention (days)
            </label>
            <input
              id="ws-resolved-retention"
              type="number"
              min={1}
              max={3650}
              className="input"
              value={resolvedDays}
              onChange={(e) => setResolvedDays(e.target.value)}
              disabled={!canEdit || saveMutation.isPending}
              placeholder="Never auto-delete"
            />
            <span className="field-hint">Leave blank to keep resolved tickets indefinitely.</span>
          </div>

          <div className="field">
            <label className="field-label" htmlFor="ws-closed-retention">
              Closed ticket retention (days)
            </label>
            <input
              id="ws-closed-retention"
              type="number"
              min={1}
              max={3650}
              className="input"
              value={closedDays}
              onChange={(e) => setClosedDays(e.target.value)}
              disabled={!canEdit || saveMutation.isPending}
              placeholder="Never auto-delete"
            />
            <span className="field-hint">Leave blank to keep closed tickets indefinitely.</span>
          </div>
        </div>

        <div className="form-actions">
          <Button
            type="submit"
            variant="primary"
            disabled={!canEdit}
            loading={saveMutation.isPending}
          >
            Save workspace settings
          </Button>
        </div>
      </div>
    </form>
  );
}

export function WorkspaceSection(): ReactElement {
  const { session } = useAuth();
  const canEdit = isAdminRole(session?.role);

  const query = useQuery({
    queryKey: queryKeys.organizationSettings(),
    queryFn: ({ signal }) =>
      api<OrganizationSettingsResponse>("/api/organization/settings", { signal }),
  });

  if (query.isPending) {
    return (
      <SettingsSectionShell
        id="workspace"
        title="Workspace"
        description="Manage workspace identity, primary support email address, and automated ticket retention windows."
      >
        <SkeletonLines lines={4} />
      </SettingsSectionShell>
    );
  }

  if (query.isError) {
    return (
      <SettingsSectionShell
        id="workspace"
        title="Workspace"
        description="Manage workspace identity, primary support email address, and automated ticket retention windows."
      >
        <ErrorState
          title="Could not load workspace settings"
          error={query.error}
          onRetry={() => {
            void query.refetch();
          }}
        />
      </SettingsSectionShell>
    );
  }

  return (
    <SettingsSectionShell
      id="workspace"
      title="Workspace"
      description="Manage workspace identity, primary support email address, and automated ticket retention windows."
    >
      <WorkspaceForm
        key={`${query.data.organization.id}:${query.data.organization.updatedAt}`}
        data={query.data}
        canEdit={canEdit}
      />
    </SettingsSectionShell>
  );
}
