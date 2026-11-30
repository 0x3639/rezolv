// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Eye, EyeOff, Plus, Send, Trash2 } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import {
  Badge,
  Button,
  ConfirmAlertDialog,
  EmptyState,
  ErrorState,
  SkeletonLines,
  type BadgeTone,
} from "../../../components/ui";
import { api, encodePathSegment, formatDateTime, queryKeys } from "../../../lib";
import { useToast } from "../../../providers/ToastProvider";
import { WEBHOOK_KINDS } from "../../../../shared/types";
import {
  WEBHOOK_EVENTS,
  type CreateWebhookResponse,
  type PaginatedResponse,
  type UpdateWebhookResponse,
  type WebhookDeliveryStatus,
  type WebhookDeliverySummary,
  type WebhookEndpointSummary,
  type WebhookEventName,
  type WebhookKind,
} from "../../../types/api";
import { SecretRevealModal } from "../SecretRevealModal";
import { getErrorMessage, SettingsSectionShell } from "./sectionMeta";

const KIND_LABELS: Readonly<Record<WebhookKind, string>> = {
  generic: "Generic HTTPS (HMAC)",
  slack: "Slack Incoming Webhook",
  telegram: "Telegram Bot",
};

const DELIVERY_TONE: Readonly<Record<WebhookDeliveryStatus, BadgeTone>> = {
  delivered: "green",
  pending: "blue",
  processing: "amber",
  abandoned: "red",
};

function WebhookDeliveriesPanel({ endpointId }: { readonly endpointId: string }): ReactElement {
  const query = useQuery({
    queryKey: queryKeys.webhookDeliveries(endpointId),
    queryFn: ({ signal }) =>
      api<PaginatedResponse<WebhookDeliverySummary>>(
        `/api/organization/webhooks/${encodePathSegment(endpointId)}/deliveries`,
        { signal },
      ),
  });

  if (query.isPending) {
    return (
      <div style={{ paddingTop: "10px" }}>
        <SkeletonLines lines={3} />
      </div>
    );
  }

  if (query.isError) {
    return (
      <div style={{ paddingTop: "10px" }}>
        <ErrorState
          title="Could not load deliveries"
          error={query.error}
          onRetry={() => {
            void query.refetch();
          }}
        />
      </div>
    );
  }

  if (query.data.items.length === 0) {
    return (
      <p className="field-hint" style={{ paddingTop: "10px" }}>
        No delivery attempts recorded yet. Click Test to send a sample event.
      </p>
    );
  }

  return (
    <div className="table-scroll" style={{ marginTop: "10px" }}>
      <table className="data-table" aria-label="Webhook delivery attempts">
        <thead>
          <tr>
            <th scope="col">Event</th>
            <th scope="col">Status</th>
            <th scope="col">HTTP</th>
            <th scope="col">Attempts</th>
            <th scope="col">Updated</th>
          </tr>
        </thead>
        <tbody>
          {query.data.items.map((delivery) => (
            <tr key={delivery.id}>
              <td style={{ fontFamily: "var(--font-mono)" }}>{delivery.event}</td>
              <td>
                <Badge tone={DELIVERY_TONE[delivery.status]}>{delivery.status}</Badge>
                {delivery.lastError ? (
                  <div className="field-hint" style={{ color: "var(--badge-red-ink)" }}>
                    {delivery.lastError}
                  </div>
                ) : null}
              </td>
              <td style={{ fontFamily: "var(--font-mono)" }}>{delivery.responseCode ?? "—"}</td>
              <td>{delivery.attempts}</td>
              <td>{formatDateTime(delivery.updatedAt)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function WebhooksSection(): ReactElement {
  const toast = useToast();
  const queryClient = useQueryClient();

  const [kind, setKind] = useState<WebhookKind>("generic");
  const [url, setUrl] = useState("");
  const [botToken, setBotToken] = useState("");
  const [showBotToken, setShowBotToken] = useState(false);
  const [chatId, setChatId] = useState("");
  const [events, setEvents] = useState<WebhookEventName[]>(["ticket.created", "message.received"]);
  const [formError, setFormError] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [revealedSecret, setRevealedSecret] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<WebhookEndpointSummary | null>(null);

  const query = useQuery({
    queryKey: queryKeys.webhooks(),
    queryFn: ({ signal }) =>
      api<{ items: readonly WebhookEndpointSummary[] }>("/api/organization/webhooks", { signal }),
  });

  const createMutation = useMutation({
    mutationFn: (payload: Record<string, unknown>) =>
      api<CreateWebhookResponse>("/api/organization/webhooks", {
        method: "POST",
        body: payload,
      }),
    onSuccess: async (res) => {
      setUrl("");
      setBotToken("");
      setChatId("");
      setFormError(null);
      if (res.secret) {
        setRevealedSecret(res.secret);
      }
      await queryClient.invalidateQueries({ queryKey: queryKeys.webhooks() });
      toast.success("Webhook endpoint created.");
    },
    onError: (err) => {
      const msg = getErrorMessage(err, "Failed to create webhook endpoint.");
      setFormError(msg);
      toast.error(msg);
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, patch }: { id: string; patch: Record<string, unknown> }) =>
      api<UpdateWebhookResponse>(`/api/organization/webhooks/${encodePathSegment(id)}`, {
        method: "PATCH",
        body: patch,
      }),
    onSuccess: async (res) => {
      if (res.secret) {
        setRevealedSecret(res.secret);
      }
      await queryClient.invalidateQueries({ queryKey: queryKeys.webhooks() });
      toast.success("Webhook updated.");
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "Failed to update webhook."));
    },
  });

  const testMutation = useMutation({
    mutationFn: (id: string) =>
      api<{ delivery: WebhookDeliverySummary }>(
        `/api/organization/webhooks/${encodePathSegment(id)}/test`,
        { method: "POST" },
      ),
    onSuccess: async (res, id) => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: queryKeys.webhooks() }),
        queryClient.invalidateQueries({ queryKey: queryKeys.webhookDeliveries(id) }),
      ]);
      setExpandedId(id);
      if (res.delivery.status === "delivered") {
        toast.success(`Test webhook delivered (HTTP ${res.delivery.responseCode ?? 200}).`);
      } else {
        toast.info(`Test delivery status: ${res.delivery.status}.`);
      }
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "Webhook test failed."));
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) =>
      api<{ ok: true }>(`/api/organization/webhooks/${encodePathSegment(id)}`, {
        method: "DELETE",
      }),
    onSuccess: async () => {
      setDeleteTarget(null);
      await queryClient.invalidateQueries({ queryKey: queryKeys.webhooks() });
      toast.success("Webhook deleted.");
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "Failed to delete webhook."));
    },
  });

  const toggleEvent = (eventName: WebhookEventName): void => {
    setEvents((prev) =>
      prev.includes(eventName) ? prev.filter((e) => e !== eventName) : [...prev, eventName],
    );
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (createMutation.isPending) {
      return;
    }
    if (events.length === 0) {
      setFormError("Select at least one webhook event.");
      return;
    }

    if (kind === "telegram") {
      if (botToken.trim().length < 10 || chatId.trim().length === 0) {
        setFormError("Telegram webhooks require both a bot token and chat ID.");
        return;
      }
      setFormError(null);
      createMutation.mutate({
        kind,
        config: { botToken: botToken.trim(), chatId: chatId.trim() },
        events,
      });
      return;
    }

    if (!url.trim().startsWith("https://")) {
      setFormError("Webhook URL must begin with https://.");
      return;
    }
    setFormError(null);
    createMutation.mutate({
      kind,
      url: url.trim(),
      events,
    });
  };

  if (query.isPending) {
    return (
      <SettingsSectionShell
        id="webhooks"
        title="Webhooks"
        description="Subscribe generic HTTPS, Slack, or Telegram endpoints to workspace ticket and message events."
      >
        <SkeletonLines lines={5} />
      </SettingsSectionShell>
    );
  }

  if (query.isError) {
    return (
      <SettingsSectionShell
        id="webhooks"
        title="Webhooks"
        description="Subscribe generic HTTPS, Slack, or Telegram endpoints to workspace ticket and message events."
      >
        <ErrorState
          title="Could not load webhook endpoints"
          error={query.error}
          onRetry={() => {
            void query.refetch();
          }}
        />
      </SettingsSectionShell>
    );
  }

  const endpoints = query.data.items;

  return (
    <SettingsSectionShell
      id="webhooks"
      title="Webhooks"
      description="Subscribe generic HTTPS, Slack, or Telegram endpoints to workspace ticket and message events."
    >
      {/* Signature verification docs */}
      <div className="card card--surface">
        <h3 className="card-title" style={{ marginBottom: "6px" }}>
          Signature Verification (
          <code style={{ fontFamily: "var(--font-mono)" }}>X-Rezolv-Signature</code>)
        </h3>
        <p style={{ fontSize: "var(--text-ui)", color: "var(--fg-secondary)", lineHeight: 1.5 }}>
          Generic HTTPS deliveries are signed with HMAC-SHA256 in the{" "}
          <code style={{ fontFamily: "var(--font-mono)" }}>X-Rezolv-Signature</code> header (
          <code style={{ fontFamily: "var(--font-mono)" }}>t=&lt;unix&gt;,v1=&lt;hex&gt;</code>)
          computed over{" "}
          <code style={{ fontFamily: "var(--font-mono)" }}>{`\${timestamp}.\${rawBody}`}</code>{" "}
          using your endpoint signing secret.
        </p>
      </div>

      {/* Create Webhook Form */}
      <form className="card" onSubmit={handleSubmit} noValidate>
        <h3 className="card-title" style={{ marginBottom: "12px" }}>
          Add webhook endpoint
        </h3>
        {formError ? (
          <div className="banner banner--red" role="alert" style={{ marginBottom: "12px" }}>
            <span>{formError}</span>
          </div>
        ) : null}

        <div style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
          <div className="form-grid">
            <div className="field">
              <label className="field-label" htmlFor="webhook-kind">
                Kind
              </label>
              <select
                id="webhook-kind"
                className="select"
                value={kind}
                onChange={(e) => setKind(e.target.value as WebhookKind)}
                disabled={createMutation.isPending}
              >
                {WEBHOOK_KINDS.map((k) => (
                  <option key={k} value={k}>
                    {KIND_LABELS[k]}
                  </option>
                ))}
              </select>
            </div>

            {kind === "telegram" ? (
              <>
                <div className="field">
                  <label className="field-label" htmlFor="webhook-tg-token">
                    Telegram Bot Token
                  </label>
                  <div className="input-group">
                    <input
                      id="webhook-tg-token"
                      type={showBotToken ? "text" : "password"}
                      className="input"
                      value={botToken}
                      onChange={(e) => setBotToken(e.target.value)}
                      placeholder="123456:ABC-DEF..."
                      autoComplete="off"
                      disabled={createMutation.isPending}
                      required
                    />
                    <Button
                      variant="ghost"
                      size="icon"
                      aria-label={showBotToken ? "Hide bot token" : "Show bot token"}
                      aria-pressed={showBotToken}
                      onClick={() => setShowBotToken((prev) => !prev)}
                    >
                      {showBotToken ? (
                        <EyeOff size={16} aria-hidden="true" />
                      ) : (
                        <Eye size={16} aria-hidden="true" />
                      )}
                    </Button>
                  </div>
                </div>
                <div className="field">
                  <label className="field-label" htmlFor="webhook-tg-chat">
                    Telegram Chat ID
                  </label>
                  <input
                    id="webhook-tg-chat"
                    className="input"
                    value={chatId}
                    onChange={(e) => setChatId(e.target.value)}
                    placeholder="-1001234567890"
                    disabled={createMutation.isPending}
                    required
                  />
                </div>
              </>
            ) : (
              <div className="field">
                <label className="field-label" htmlFor="webhook-url">
                  Endpoint URL
                </label>
                <input
                  id="webhook-url"
                  type="url"
                  className="input"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder={
                    kind === "slack"
                      ? "https://hooks.slack.com/services/..."
                      : "https://hooks.example.com/rezolv"
                  }
                  disabled={createMutation.isPending}
                  required
                />
              </div>
            )}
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
              Events
            </legend>
            <div
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(175px, 1fr))",
                gap: "8px",
              }}
            >
              {WEBHOOK_EVENTS.map((ev) => (
                <label
                  key={ev}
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
                    checked={events.includes(ev)}
                    onChange={() => toggleEvent(ev)}
                    disabled={createMutation.isPending}
                  />
                  <span>{ev}</span>
                </label>
              ))}
            </div>
          </fieldset>

          <div className="form-actions">
            <Button type="submit" variant="primary" size="sm" loading={createMutation.isPending}>
              <Plus size={14} aria-hidden="true" />
              Create webhook
            </Button>
          </div>
        </div>
      </form>

      {/* Existing Webhooks */}
      {endpoints.length === 0 ? (
        <EmptyState
          title="No webhooks configured"
          description="Add a webhook endpoint to stream ticket lifecycle events to your external services."
        />
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
          {endpoints.map((ep) => {
            const isExpanded = expandedId === ep.id;
            return (
              <div key={ep.id} className="card">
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
                    style={{ display: "flex", flexDirection: "column", gap: "6px", minWidth: 0 }}
                  >
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: "8px",
                        flexWrap: "wrap",
                      }}
                    >
                      <Badge tone="blue">{ep.kind}</Badge>
                      <Badge tone={ep.enabled ? "green" : "neutral"}>
                        {ep.enabled ? "Enabled" : "Disabled"}
                      </Badge>
                      {ep.failureCount > 0 ? (
                        <Badge tone="amber">{ep.failureCount} failures</Badge>
                      ) : null}
                    </div>
                    <code
                      style={{
                        fontFamily: "var(--font-mono)",
                        fontSize: "var(--text-mono)",
                        wordBreak: "break-all",
                      }}
                    >
                      {ep.kind === "telegram" && ep.configPreview?.chatId
                        ? `Telegram chat ${ep.configPreview.chatId}`
                        : ep.maskedUrl}
                    </code>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: "4px" }}>
                      {ep.events.map((ev) => (
                        <Badge key={ev} tone="neutral" style={{ fontFamily: "var(--font-mono)" }}>
                          {ev}
                        </Badge>
                      ))}
                    </div>
                    {ep.lastError ? (
                      <span className="field-error">Last error: {ep.lastError}</span>
                    ) : null}
                  </div>

                  <div className="form-actions">
                    <Button
                      variant="ghost"
                      size="sm"
                      loading={testMutation.isPending && testMutation.variables === ep.id}
                      onClick={() => testMutation.mutate(ep.id)}
                    >
                      <Send size={14} aria-hidden="true" />
                      Test
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      aria-expanded={isExpanded}
                      onClick={() => setExpandedId(isExpanded ? null : ep.id)}
                    >
                      {isExpanded ? (
                        <ChevronDown size={14} aria-hidden="true" />
                      ) : (
                        <ChevronRight size={14} aria-hidden="true" />
                      )}
                      Deliveries
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={updateMutation.isPending}
                      onClick={() =>
                        updateMutation.mutate({ id: ep.id, patch: { enabled: !ep.enabled } })
                      }
                    >
                      {ep.enabled ? "Disable" : "Enable"}
                    </Button>
                    {ep.kind === "generic" ? (
                      <Button
                        variant="ghost"
                        size="sm"
                        disabled={updateMutation.isPending}
                        onClick={() =>
                          updateMutation.mutate({ id: ep.id, patch: { rotateSecret: true } })
                        }
                      >
                        Rotate secret
                      </Button>
                    ) : null}
                    <Button variant="danger" size="sm" onClick={() => setDeleteTarget(ep)}>
                      <Trash2 size={14} aria-hidden="true" />
                      Delete
                    </Button>
                  </div>
                </div>

                {isExpanded ? <WebhookDeliveriesPanel endpointId={ep.id} /> : null}
              </div>
            );
          })}
        </div>
      )}

      <SecretRevealModal
        open={revealedSecret !== null}
        title="Copy your webhook signing secret"
        description="Use this secret to verify the X-Rezolv-Signature HMAC header. It will only be displayed once."
        secretLabel="Signing Secret"
        secretValue={revealedSecret ?? ""}
        onClose={() => setRevealedSecret(null)}
      />

      <ConfirmAlertDialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title="Delete webhook endpoint?"
        description={
          deleteTarget
            ? `Delete webhook ${deleteTarget.maskedUrl}? Pending deliveries for this endpoint will stop.`
            : ""
        }
        confirmLabel="Delete webhook"
        busy={deleteMutation.isPending}
        onConfirm={() => {
          if (deleteTarget) {
            deleteMutation.mutate(deleteTarget.id);
          }
        }}
      />
    </SettingsSectionShell>
  );
}
