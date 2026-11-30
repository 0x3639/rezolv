// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactElement } from "react";
import { Badge, Button, ErrorState, SkeletonLines } from "../../../components/ui";
import { api, queryKeys } from "../../../lib";
import { useAuth } from "../../../providers/AuthProvider";
import { useToast } from "../../../providers/ToastProvider";
import type { SatisfactionSettingsResponse } from "../../../types/api";
import { getErrorMessage, isAdminRole, SettingsSectionShell } from "./sectionMeta";

function SatisfactionForm({
  data,
  canEdit,
}: {
  readonly data: SatisfactionSettingsResponse;
  readonly canEdit: boolean;
}): ReactElement {
  const toast = useToast();
  const queryClient = useQueryClient();

  const [enabled, setEnabled] = useState(data.enabled);
  const [question, setQuestion] = useState(data.question ?? "");
  const [delayMinutes, setDelayMinutes] = useState(
    data.delayMinutes != null ? String(data.delayMinutes) : "0",
  );
  const [formError, setFormError] = useState<string | null>(null);

  const mutation = useMutation({
    mutationFn: (payload: {
      enabled: boolean;
      question?: string | null;
      delayMinutes?: number | null;
    }) =>
      api<SatisfactionSettingsResponse>("/api/satisfaction/settings", {
        method: "PATCH",
        body: payload,
      }),
    onSuccess: async (updated) => {
      setFormError(null);
      queryClient.setQueryData(queryKeys.satisfactionSettings(), updated);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.satisfactionSettings() }),
        queryClient.invalidateQueries({ queryKey: queryKeys.organizationSettings() }),
      ]);
      toast.success("Satisfaction survey settings saved.");
    },
    onError: (err) => {
      const msg = getErrorMessage(err, "Failed to update satisfaction settings.");
      setFormError(msg);
      toast.error(msg);
    },
  });

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (!canEdit || mutation.isPending) {
      return;
    }
    const trimmedDelay = delayMinutes.trim();
    const parsedDelay = trimmedDelay.length > 0 ? Number(trimmedDelay) : 0;
    if (!Number.isInteger(parsedDelay) || parsedDelay < 0 || parsedDelay > 10_080) {
      setFormError("Delay minutes must be an integer between 0 and 10080 (7 days).");
      return;
    }
    setFormError(null);
    mutation.mutate({
      enabled,
      question: question.trim().length > 0 ? question.trim() : null,
      delayMinutes: parsedDelay,
    });
  };

  return (
    <form className="card" onSubmit={handleSubmit} noValidate>
      <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
        <div className="card-header" style={{ marginBottom: 0 }}>
          <h3 className="card-title">Customer Satisfaction (CSAT)</h3>
          <Badge tone={enabled ? "green" : "neutral"}>{enabled ? "Enabled" : "Disabled"}</Badge>
        </div>

        {formError ? (
          <div className="banner banner--red" role="alert">
            <span>{formError}</span>
          </div>
        ) : null}

        <label
          style={{
            display: "flex",
            alignItems: "flex-start",
            gap: "8px",
            fontSize: "var(--text-ui)",
            cursor: "pointer",
          }}
        >
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
            disabled={!canEdit || mutation.isPending}
            style={{ marginTop: "3px" }}
          />
          <span>
            Include one-click CSAT survey rating links (link-scanner safe, 3-point scale) on
            resolved ticket replies.
          </span>
        </label>

        <div className="field">
          <label className="field-label" htmlFor="csat-question">
            Survey prompt (optional)
          </label>
          <input
            id="csat-question"
            className="input"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            disabled={!canEdit || mutation.isPending}
            placeholder="How satisfied were you with the support you received?"
            maxLength={500}
          />
        </div>

        <div className="field">
          <label className="field-label" htmlFor="csat-delay">
            Survey delay (minutes)
          </label>
          <input
            id="csat-delay"
            type="number"
            min={0}
            max={10080}
            className="input"
            value={delayMinutes}
            onChange={(e) => setDelayMinutes(e.target.value)}
            disabled={!canEdit || mutation.isPending}
          />
          <span className="field-hint">
            Set 0 to include the survey link immediately on resolution.
          </span>
        </div>

        <div className="form-actions">
          <Button type="submit" variant="primary" disabled={!canEdit} loading={mutation.isPending}>
            Save satisfaction settings
          </Button>
        </div>
      </div>
    </form>
  );
}

export function SatisfactionSection(): ReactElement {
  const { session } = useAuth();
  const canEdit = isAdminRole(session?.role);

  const query = useQuery({
    queryKey: queryKeys.satisfactionSettings(),
    queryFn: ({ signal }) =>
      api<SatisfactionSettingsResponse>("/api/satisfaction/settings", { signal }),
  });

  if (query.isPending) {
    return (
      <SettingsSectionShell
        id="satisfaction"
        title="Satisfaction"
        description="Control customer satisfaction (CSAT) survey invitations sent when tickets are resolved."
      >
        <SkeletonLines lines={4} />
      </SettingsSectionShell>
    );
  }

  if (query.isError) {
    return (
      <SettingsSectionShell
        id="satisfaction"
        title="Satisfaction"
        description="Control customer satisfaction (CSAT) survey invitations sent when tickets are resolved."
      >
        <ErrorState
          title="Could not load satisfaction settings"
          error={query.error}
          onRetry={() => {
            void query.refetch();
          }}
        />
      </SettingsSectionShell>
    );
  }

  const key = `${query.data.enabled}:${query.data.delayMinutes ?? ""}:${query.data.question ?? ""}`;
  return (
    <SettingsSectionShell
      id="satisfaction"
      title="Satisfaction"
      description="Control customer satisfaction (CSAT) survey invitations sent when tickets are resolved."
    >
      <SatisfactionForm key={key} data={query.data} canEdit={canEdit} />
    </SettingsSectionShell>
  );
}
