// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Sparkles } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import { Badge, Button, ErrorState, SkeletonLines } from "../../../components/ui";
import { api, formatDateTime, queryKeys } from "../../../lib";
import { useAuth } from "../../../providers/AuthProvider";
import { useToast } from "../../../providers/ToastProvider";
import type { OrganizationSettingsResponse } from "../../../types/api";
import { getErrorMessage, isAdminRole, SettingsSectionShell } from "./sectionMeta";

function AiForm({
  data,
  canEdit,
}: {
  readonly data: OrganizationSettingsResponse;
  readonly canEdit: boolean;
}): ReactElement {
  const toast = useToast();
  const queryClient = useQueryClient();
  const initialAi = data.settings.ai;

  const [consentChecked, setConsentChecked] = useState(
    initialAi.aiEnabled && initialAi.aiEgressConsent,
  );
  const [aiEnabled, setAiEnabled] = useState(initialAi.aiEnabled);
  const [model, setModel] = useState(initialAi.model ?? "");
  const [formError, setFormError] = useState<string | null>(null);

  const mutation = useMutation({
    mutationFn: (payload: { aiEnabled: boolean; aiEgressConsent: boolean; model?: string }) =>
      api<OrganizationSettingsResponse>("/api/organization/settings", {
        method: "PATCH",
        body: { ai: payload },
      }),
    onSuccess: async (updated) => {
      setFormError(null);
      queryClient.setQueryData(queryKeys.organizationSettings(), updated);
      await queryClient.invalidateQueries({ queryKey: queryKeys.organizationSettings() });
      toast.success(
        updated.settings.ai.aiEnabled
          ? "AI Assistance enabled."
          : "AI Assistance disabled and egress consent cleared.",
      );
    },
    onError: (err) => {
      const msg = getErrorMessage(err, "Failed to update AI Assistance settings.");
      setFormError(msg);
      toast.error(msg);
    },
  });

  const handleConsentChange = (checked: boolean): void => {
    setConsentChecked(checked);
    if (!checked && aiEnabled) {
      setAiEnabled(false);
    }
    setFormError(null);
  };

  const handleAiEnabledChange = (checked: boolean): void => {
    if (checked && !consentChecked) {
      setFormError("Explicit decrypted-egress consent is required before enabling AI Assistance.");
      return;
    }
    setAiEnabled(checked);
    setFormError(null);
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (!canEdit || mutation.isPending) {
      return;
    }
    if (aiEnabled && !consentChecked) {
      setFormError("You must acknowledge decrypted thread egress before enabling AI Assistance.");
      return;
    }
    setFormError(null);
    const trimmedModel = model.trim();
    mutation.mutate({
      aiEnabled,
      aiEgressConsent: aiEnabled ? true : false,
      ...(trimmedModel.length > 0 ? { model: trimmedModel } : {}),
    });
  };

  return (
    <form className="card" onSubmit={handleSubmit} noValidate>
      <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
        <div className="card-header" style={{ marginBottom: 0 }}>
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <Sparkles size={16} aria-hidden="true" />
            <h3 className="card-title">Workspace AI Assistance</h3>
          </div>
          <Badge tone={aiEnabled ? "green" : "neutral"}>
            {aiEnabled ? "Enabled" : "Off by default"}
          </Badge>
        </div>

        {/* Explicit FLE Decrypted Egress Consent Callout (Spec 06 §6.3) */}
        <div className="ai-consent-callout" data-testid="ai-consent-callout">
          <div
            className="ai-consent-callout-title"
            style={{ display: "flex", alignItems: "center", gap: "6px" }}
          >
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
            <strong>Internal notes protection:</strong>{" "}
            <code style={{ fontFamily: "var(--font-mono)" }}>internal_note</code> messages are
            strictly SQL-blocked (
            <code style={{ fontFamily: "var(--font-mono)" }}>kind = &apos;message&apos;</code>) from
            all AI draft, summarize, and translation queries and are never sent to external models.
          </p>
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
            cursor: canEdit ? "pointer" : "not-allowed",
          }}
        >
          <input
            type="checkbox"
            checked={consentChecked}
            onChange={(e) => handleConsentChange(e.target.checked)}
            disabled={!canEdit || mutation.isPending}
            style={{ marginTop: "3px" }}
          />
          <span>
            I acknowledge and consent to sending decrypted customer thread text (excluding internal
            notes) to the configured AI provider.
          </span>
        </label>

        <label
          style={{
            display: "flex",
            alignItems: "flex-start",
            gap: "8px",
            fontSize: "var(--text-ui)",
            cursor: canEdit && (consentChecked || aiEnabled) ? "pointer" : "not-allowed",
          }}
        >
          <input
            type="checkbox"
            checked={aiEnabled}
            onChange={(e) => handleAiEnabledChange(e.target.checked)}
            disabled={!canEdit || mutation.isPending || (!aiEnabled && !consentChecked)}
            style={{ marginTop: "3px" }}
          />
          <span>
            <strong>Enable AI Assistance</strong> (Draft Reply, Summarize Thread, Translate)
          </span>
        </label>

        <div className="field">
          <label className="field-label" htmlFor="ai-model-override">
            Model override (optional)
          </label>
          <input
            id="ai-model-override"
            className="input"
            value={model}
            onChange={(e) => setModel(e.target.value)}
            disabled={!canEdit || mutation.isPending}
            placeholder="@cf/meta/llama-3.1-8b-instruct"
            maxLength={120}
          />
          {initialAi.aiEgressConsentAt ? (
            <span className="field-hint">
              Egress consent recorded: {formatDateTime(initialAi.aiEgressConsentAt)}
            </span>
          ) : null}
        </div>

        <div className="form-actions">
          <Button
            type="submit"
            variant="primary"
            disabled={!canEdit || (aiEnabled && !consentChecked)}
            loading={mutation.isPending}
          >
            Save AI settings
          </Button>
        </div>
      </div>
    </form>
  );
}

export function AiSection(): ReactElement {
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
        id="ai"
        title="AI Assistance"
        description="Opt-in agent drafting, summarization, and translation with explicit Field-Level Encryption egress consent."
      >
        <SkeletonLines lines={4} />
      </SettingsSectionShell>
    );
  }

  if (query.isError) {
    return (
      <SettingsSectionShell
        id="ai"
        title="AI Assistance"
        description="Opt-in agent drafting, summarization, and translation with explicit Field-Level Encryption egress consent."
      >
        <ErrorState
          title="Could not load AI settings"
          error={query.error}
          onRetry={() => {
            void query.refetch();
          }}
        />
      </SettingsSectionShell>
    );
  }

  const ai = query.data.settings.ai;
  return (
    <SettingsSectionShell
      id="ai"
      title="AI Assistance"
      description="Opt-in agent drafting, summarization, and translation with explicit Field-Level Encryption egress consent."
    >
      <AiForm
        key={`${ai.aiEnabled}:${ai.aiEgressConsent}:${ai.model ?? ""}`}
        data={query.data}
        canEdit={canEdit}
      />
    </SettingsSectionShell>
  );
}
