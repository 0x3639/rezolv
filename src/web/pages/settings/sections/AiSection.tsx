// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Sparkles } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import { Badge, Button, CheckboxField, FormError, TextField } from "../../../components/ui";
import { useAppMutation } from "../../../hooks/useAppMutation";
import { organizationSettingsKey, useOrganizationSettings } from "../../../hooks/useWorkspaceData";
import { useWorkspace } from "../../../hooks/useWorkspace";
import { api, formatDateTime } from "../../../lib";
import type { OrganizationSettingsResponse } from "../../../types/api";
import { SettingsQuerySection } from "./sectionMeta";

function AiForm({
  data,
  canEdit,
}: {
  readonly data: OrganizationSettingsResponse;
  readonly canEdit: boolean;
}): ReactElement {
  const queryClient = useQueryClient();
  const initialAi = data.settings.ai;

  const [consentChecked, setConsentChecked] = useState(
    initialAi.aiEnabled && initialAi.aiEgressConsent,
  );
  const [aiEnabled, setAiEnabled] = useState(initialAi.aiEnabled);
  const [model, setModel] = useState(initialAi.model ?? "");

  const save = useAppMutation({
    mutationFn: (ai: { aiEnabled: boolean; aiEgressConsent: boolean; model?: string | null }) =>
      api<OrganizationSettingsResponse>("/api/organization/settings", {
        method: "PATCH",
        body: { ai },
      }),
    onSuccess: (updated) => {
      queryClient.setQueryData(organizationSettingsKey(updated.organization.id), updated);
    },
    invalidate: [["organization-settings"]],
    success: (updated) =>
      updated.settings.ai.aiEnabled
        ? "AI Assistance enabled."
        : "AI Assistance disabled and egress consent cleared.",
    errorFallback: "Failed to update AI Assistance settings.",
  });
  const locked = !canEdit || save.isPending;

  const handleConsentChange = (checked: boolean): void => {
    setConsentChecked(checked);
    if (!checked) {
      setAiEnabled(false);
    }
    save.setFormError(null);
  };

  const handleAiEnabledChange = (checked: boolean): void => {
    if (checked && !consentChecked) {
      save.setFormError(
        "Explicit decrypted-egress consent is required before enabling AI Assistance.",
      );
      return;
    }
    setAiEnabled(checked);
    save.setFormError(null);
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (locked) {
      return;
    }
    if (aiEnabled && !consentChecked) {
      save.setFormError(
        "You must acknowledge decrypted thread egress before enabling AI Assistance.",
      );
      return;
    }
    // `null` clears a stored override; leaving the field out would keep the old model.
    const nextModel = model.trim() || null;
    save.mutate({
      aiEnabled,
      aiEgressConsent: aiEnabled,
      ...(nextModel === (initialAi.model ?? null) ? {} : { model: nextModel }),
    });
  };

  return (
    <form className="card stack" style={{ gap: "16px" }} onSubmit={handleSubmit} noValidate>
      <div className="card-header" style={{ marginBottom: 0 }}>
        <div className="row">
          <Sparkles size={16} aria-hidden="true" />
          <h3 className="card-title">Workspace AI Assistance</h3>
        </div>
        <Badge tone={aiEnabled ? "green" : "neutral"}>
          {aiEnabled ? "Enabled" : "Off by default"}
        </Badge>
      </div>

      {/* Explicit FLE Decrypted Egress Consent Callout (Spec 06 §6.3) */}
      <div className="ai-consent-callout" data-testid="ai-consent-callout">
        <div className="ai-consent-callout-title row" style={{ gap: "6px" }}>
          <AlertTriangle size={16} aria-hidden="true" />
          <span>Decrypted Customer Thread Egress Notice</span>
        </div>
        <p>
          AI Assistance is <strong>disabled by default</strong> to protect Field-Level Encryption
          (FLE) confidentiality. Enabling AI sends <strong>decrypted customer thread text</strong>{" "}
          outside encrypted D1 storage to the configured LLM provider (Cloudflare Workers AI or
          OpenAI-compatible endpoint).
        </p>
        <p>
          <strong>Internal notes protection:</strong> <code>internal_note</code> messages are
          strictly SQL-blocked (<code>kind = &apos;message&apos;</code>) from all AI draft,
          summarize, and translation queries and are never sent to external models.
        </p>
      </div>

      <FormError message={save.formError} />

      <CheckboxField
        multiline
        checked={consentChecked}
        onChange={handleConsentChange}
        disabled={locked}
        style={{ cursor: canEdit ? "pointer" : "not-allowed" }}
      >
        I acknowledge and consent to sending decrypted customer thread text (excluding internal
        notes) to the configured AI provider.
      </CheckboxField>

      <CheckboxField
        multiline
        checked={aiEnabled}
        onChange={handleAiEnabledChange}
        disabled={locked || (!aiEnabled && !consentChecked)}
        style={{ cursor: canEdit && (consentChecked || aiEnabled) ? "pointer" : "not-allowed" }}
      >
        <strong>Enable AI Assistance</strong> (Draft Reply, Summarize Thread, Translate)
      </CheckboxField>

      <TextField
        id="ai-model-override"
        label="Model override (optional)"
        value={model}
        onChange={setModel}
        disabled={locked}
        placeholder="@cf/meta/llama-3.1-8b-instruct"
        maxLength={120}
        hint={
          initialAi.aiEgressConsentAt
            ? `Egress consent recorded: ${formatDateTime(initialAi.aiEgressConsentAt)}`
            : undefined
        }
      />

      <div className="form-actions">
        <Button
          type="submit"
          variant="primary"
          disabled={!canEdit || (aiEnabled && !consentChecked)}
          loading={save.isPending}
        >
          Save AI settings
        </Button>
      </div>
    </form>
  );
}

export function AiSection(): ReactElement {
  const { isAdmin, orgId } = useWorkspace();
  const query = useOrganizationSettings(orgId);

  return (
    <SettingsQuerySection
      id="ai"
      description="Opt-in agent drafting, summarization, and translation with explicit Field-Level Encryption egress consent."
      query={query}
      errorTitle="Could not load AI settings"
      skeletonLines={4}
    >
      {(data) => {
        const { aiEnabled, aiEgressConsent, model } = data.settings.ai;
        return (
          <AiForm
            key={`${aiEnabled}:${aiEgressConsent}:${model ?? ""}`}
            data={data}
            canEdit={isAdmin}
          />
        );
      }}
    </SettingsQuerySection>
  );
}
