// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactElement } from "react";
import { Badge, Button, CheckboxField, FormError, TextField } from "../../../components/ui";
import { useAppMutation } from "../../../hooks/useAppMutation";
import { useWorkspace } from "../../../hooks/useWorkspace";
import { api } from "../../../lib";
import type { SatisfactionSettingsResponse } from "../../../types/api";
import { SettingsQuerySection } from "./sectionMeta";

const QUERY_KEY = ["satisfaction-settings"] as const;

function SatisfactionForm({
  data,
  canEdit,
}: {
  readonly data: SatisfactionSettingsResponse;
  readonly canEdit: boolean;
}): ReactElement {
  const queryClient = useQueryClient();
  const [enabled, setEnabled] = useState(data.enabled);
  const [question, setQuestion] = useState(data.question ?? "");
  const [delayMinutes, setDelayMinutes] = useState(String(data.delayMinutes ?? 0));

  const save = useAppMutation({
    mutationFn: (body: { enabled: boolean; question: string | null; delayMinutes: number }) =>
      api<SatisfactionSettingsResponse>("/api/satisfaction/settings", { method: "PATCH", body }),
    onSuccess: (updated) => {
      queryClient.setQueryData(QUERY_KEY, updated);
    },
    invalidate: [QUERY_KEY, ["organization-settings"]],
    success: "Satisfaction survey settings saved.",
    errorFallback: "Failed to update satisfaction settings.",
  });
  const locked = !canEdit || save.isPending;

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (locked) {
      return;
    }
    const parsedDelay = Number(delayMinutes.trim());
    if (!Number.isInteger(parsedDelay) || parsedDelay < 0 || parsedDelay > 10_080) {
      save.setFormError("Delay minutes must be an integer between 0 and 10080 (7 days).");
      return;
    }
    save.mutate({ enabled, question: question.trim() || null, delayMinutes: parsedDelay });
  };

  return (
    <form className="card stack" style={{ gap: "16px" }} onSubmit={handleSubmit} noValidate>
      <div className="card-header" style={{ marginBottom: 0 }}>
        <h3 className="card-title">Customer Satisfaction (CSAT)</h3>
        <Badge tone={enabled ? "green" : "neutral"}>{enabled ? "Enabled" : "Disabled"}</Badge>
      </div>

      <FormError message={save.formError} />

      <CheckboxField multiline checked={enabled} onChange={setEnabled} disabled={locked}>
        Include one-click CSAT survey rating links (link-scanner safe, 3-point scale) on resolved
        ticket replies.
      </CheckboxField>

      <TextField
        id="csat-question"
        label="Survey prompt (optional)"
        value={question}
        onChange={setQuestion}
        disabled={locked}
        placeholder="How satisfied were you with the support you received?"
        maxLength={500}
      />
      <TextField
        id="csat-delay"
        label="Survey delay (minutes)"
        type="number"
        min={0}
        max={10080}
        value={delayMinutes}
        onChange={setDelayMinutes}
        disabled={locked}
        hint="Set 0 to include the survey link immediately on resolution."
      />

      <div className="form-actions">
        <Button type="submit" variant="primary" disabled={!canEdit} loading={save.isPending}>
          Save satisfaction settings
        </Button>
      </div>
    </form>
  );
}

export function SatisfactionSection(): ReactElement {
  const { isAdmin } = useWorkspace();
  const query = useQuery({
    queryKey: QUERY_KEY,
    queryFn: ({ signal }) =>
      api<SatisfactionSettingsResponse>("/api/satisfaction/settings", { signal }),
  });

  return (
    <SettingsQuerySection
      id="satisfaction"
      description="Control customer satisfaction (CSAT) survey invitations sent when tickets are resolved."
      query={query}
      errorTitle="Could not load satisfaction settings"
      skeletonLines={4}
    >
      {(data) => (
        <SatisfactionForm
          key={`${data.enabled}:${data.delayMinutes ?? ""}:${data.question ?? ""}`}
          data={data}
          canEdit={isAdmin}
        />
      )}
    </SettingsQuerySection>
  );
}
