// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Plus, Send, Trash2 } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import { WEBHOOK_KINDS } from "../../../../shared/types";
import {
  Badge,
  BadgeList,
  Button,
  CheckboxGroup,
  ConfirmTargetDialog,
  EmptyState,
  FormError,
  QueryView,
  SecretField,
  SelectField,
  TextField,
  type BadgeTone,
} from "../../../components/ui";
import { useAppMutation } from "../../../hooks/useAppMutation";
import { api, encodePathSegment, formatDateTime } from "../../../lib";
import { useToast } from "../../../providers/ToastProvider";
import {
  WEBHOOK_EVENTS,
  type CreateWebhookResponse,
  type OkResponse,
  type PaginatedResponse,
  type UpdateWebhookResponse,
  type WebhookDeliveryStatus,
  type WebhookDeliverySummary,
  type WebhookEndpointSummary,
  type WebhookEventName,
  type WebhookKind,
} from "../../../types/api";
import { SecretRevealModal } from "../SecretRevealModal";
import { SettingsQuerySection } from "./sectionMeta";

const KIND_LABELS: Readonly<Record<WebhookKind, string>> = {
  generic: "Generic HTTPS (HMAC)",
  slack: "Slack Incoming Webhook",
  telegram: "Telegram Bot",
};
const KIND_OPTIONS = WEBHOOK_KINDS.map((value) => ({ value, label: KIND_LABELS[value] }));

const DELIVERY_TONE: Readonly<Record<WebhookDeliveryStatus, BadgeTone>> = {
  delivered: "green",
  pending: "blue",
  processing: "amber",
  abandoned: "red",
};

const webhookPath = (id: string): string => `/api/organization/webhooks/${encodePathSegment(id)}`;

function WebhookDeliveriesPanel({ endpointId }: { readonly endpointId: string }): ReactElement {
  const query = useQuery({
    queryKey: ["webhook-deliveries", endpointId],
    queryFn: ({ signal }) =>
      api<PaginatedResponse<WebhookDeliverySummary>>(`${webhookPath(endpointId)}/deliveries`, {
        signal,
      }),
  });

  return (
    <div style={{ paddingTop: "10px" }}>
      <QueryView query={query} errorTitle="Could not load deliveries" skeletonLines={3}>
        {({ items }) =>
          items.length === 0 ? (
            <p className="field-hint">
              No delivery attempts recorded yet. Click Test to send a sample event.
            </p>
          ) : (
            <div className="table-scroll">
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
                  {items.map((delivery) => (
                    <tr key={delivery.id}>
                      <td className="font-mono">{delivery.event}</td>
                      <td>
                        <Badge tone={DELIVERY_TONE[delivery.status]}>{delivery.status}</Badge>
                        {delivery.lastError ? (
                          <div className="field-hint" style={{ color: "var(--badge-red-ink)" }}>
                            {delivery.lastError}
                          </div>
                        ) : null}
                      </td>
                      <td className="font-mono">{delivery.responseCode ?? "—"}</td>
                      <td>{delivery.attempts}</td>
                      <td>{formatDateTime(delivery.updatedAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        }
      </QueryView>
    </div>
  );
}

function CreateWebhookForm({
  onSecret,
}: {
  readonly onSecret: (secret: string) => void;
}): ReactElement {
  const [kind, setKind] = useState<WebhookKind>("generic");
  const [url, setUrl] = useState("");
  const [botToken, setBotToken] = useState("");
  const [chatId, setChatId] = useState("");
  const [events, setEvents] = useState<WebhookEventName[]>(["ticket.created", "message.received"]);

  const create = useAppMutation({
    mutationFn: (body: Record<string, unknown>) =>
      api<CreateWebhookResponse>("/api/organization/webhooks", { method: "POST", body }),
    onSuccess: ({ secret }) => {
      setUrl("");
      setBotToken("");
      setChatId("");
      if (secret) {
        onSecret(secret);
      }
    },
    invalidate: [["webhooks"]],
    success: "Webhook endpoint created.",
    errorFallback: "Failed to create webhook endpoint.",
  });
  const { isPending: busy, setFormError } = create;

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (busy) {
      return;
    }
    if (events.length === 0) {
      setFormError("Select at least one webhook event.");
    } else if (kind === "telegram") {
      if (botToken.trim().length < 10 || chatId.trim().length === 0) {
        setFormError("Telegram webhooks require both a bot token and chat ID.");
        return;
      }
      const config = { botToken: botToken.trim(), chatId: chatId.trim() };
      create.mutate({ kind, config, events });
    } else if (!url.trim().startsWith("https://")) {
      setFormError("Webhook URL must begin with https://.");
    } else {
      create.mutate({ kind, url: url.trim(), events });
    }
  };

  return (
    <form className="card" onSubmit={handleSubmit} noValidate>
      <h3 className="card-title" style={{ marginBottom: "12px" }}>
        Add webhook endpoint
      </h3>
      <FormError message={create.formError} style={{ marginBottom: "12px" }} />

      <div className="stack" style={{ gap: "14px" }}>
        <div className="form-grid">
          <SelectField
            id="webhook-kind"
            label="Kind"
            value={kind}
            onChange={setKind}
            options={KIND_OPTIONS}
            disabled={busy}
          />
          {kind === "telegram" ? (
            <>
              <SecretField
                id="webhook-tg-token"
                label="Telegram Bot Token"
                secretName="bot token"
                value={botToken}
                onChange={setBotToken}
                placeholder="123456:ABC-DEF..."
                autoComplete="off"
                disabled={busy}
                required
              />
              <TextField
                id="webhook-tg-chat"
                label="Telegram Chat ID"
                value={chatId}
                onChange={setChatId}
                placeholder="-1001234567890"
                disabled={busy}
                required
              />
            </>
          ) : (
            <TextField
              id="webhook-url"
              label="Endpoint URL"
              type="url"
              value={url}
              onChange={setUrl}
              placeholder={
                kind === "slack"
                  ? "https://hooks.slack.com/services/..."
                  : "https://hooks.example.com/rezolv"
              }
              disabled={busy}
              required
            />
          )}
        </div>

        <CheckboxGroup
          legend="Events"
          values={WEBHOOK_EVENTS}
          selected={events}
          onChange={setEvents}
          disabled={busy}
          minColumnWidth={175}
        />

        <div className="form-actions">
          <Button type="submit" variant="primary" size="sm" loading={busy}>
            <Plus size={14} aria-hidden="true" />
            Create webhook
          </Button>
        </div>
      </div>
    </form>
  );
}

export function WebhooksSection(): ReactElement {
  const toast = useToast();
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [revealedSecret, setRevealedSecret] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<WebhookEndpointSummary | null>(null);

  const query = useQuery({
    queryKey: ["webhooks"],
    queryFn: ({ signal }) =>
      api<{ items: readonly WebhookEndpointSummary[] }>("/api/organization/webhooks", { signal }),
  });

  const update = useAppMutation({
    mutationFn: ({ id, patch }: { id: string; patch: Record<string, unknown> }) =>
      api<UpdateWebhookResponse>(webhookPath(id), { method: "PATCH", body: patch }),
    onSuccess: ({ secret }) => {
      if (secret) {
        setRevealedSecret(secret);
      }
    },
    invalidate: [["webhooks"]],
    success: "Webhook updated.",
    errorFallback: "Failed to update webhook.",
  });

  const test = useAppMutation({
    mutationFn: (id: string) =>
      api<{ delivery: WebhookDeliverySummary }>(`${webhookPath(id)}/test`, { method: "POST" }),
    onSuccess: ({ delivery }, id) => {
      setExpandedId(id);
      if (delivery.status === "delivered") {
        toast.success(`Test webhook delivered (HTTP ${delivery.responseCode ?? 200}).`);
      } else {
        toast.info(`Test delivery status: ${delivery.status}.`);
      }
    },
    invalidate: [["webhooks"], ["webhook-deliveries"]],
    errorFallback: "Webhook test failed.",
  });

  const remove = useAppMutation({
    mutationFn: ({ id }: WebhookEndpointSummary) =>
      api<OkResponse>(webhookPath(id), { method: "DELETE" }),
    onSuccess: () => setDeleteTarget(null),
    invalidate: [["webhooks"]],
    success: "Webhook deleted.",
    errorFallback: "Failed to delete webhook.",
  });

  return (
    <SettingsQuerySection
      id="webhooks"
      description="Subscribe generic HTTPS, Slack, or Telegram endpoints to workspace ticket and message events."
      query={query}
      errorTitle="Could not load webhook endpoints"
    >
      {({ items: endpoints }) => (
        <>
          <div className="card card--surface">
            <h3 className="card-title" style={{ marginBottom: "6px" }}>
              Signature Verification (<code>X-Rezolv-Signature</code>)
            </h3>
            <p className="body-copy" style={{ lineHeight: 1.5 }}>
              Generic HTTPS deliveries are signed with HMAC-SHA256 in the{" "}
              <code>X-Rezolv-Signature</code> header (<code>t=&lt;unix&gt;,v1=&lt;hex&gt;</code>)
              computed over <code>{`\${timestamp}.\${rawBody}`}</code> using your endpoint signing
              secret.
            </p>
          </div>

          <CreateWebhookForm onSecret={setRevealedSecret} />

          {endpoints.length === 0 ? (
            <EmptyState
              title="No webhooks configured"
              description="Add a webhook endpoint to stream ticket lifecycle events to your external services."
            />
          ) : (
            <div className="stack" style={{ gap: "10px" }}>
              {endpoints.map((endpoint) => {
                const { id } = endpoint;
                const isExpanded = expandedId === id;
                const Chevron = isExpanded ? ChevronDown : ChevronRight;
                return (
                  <div key={id} className="card">
                    <div className="row row--between row--top">
                      <div className="stack" style={{ gap: "6px", minWidth: 0 }}>
                        <div className="row">
                          <Badge tone="blue">{endpoint.kind}</Badge>
                          <Badge tone={endpoint.enabled ? "green" : "neutral"}>
                            {endpoint.enabled ? "Enabled" : "Disabled"}
                          </Badge>
                          {endpoint.failureCount > 0 ? (
                            <Badge tone="amber">{endpoint.failureCount} failures</Badge>
                          ) : null}
                        </div>
                        <code style={{ fontSize: "var(--text-mono)", wordBreak: "break-all" }}>
                          {endpoint.kind === "telegram" && endpoint.configPreview?.chatId
                            ? `Telegram chat ${endpoint.configPreview.chatId}`
                            : endpoint.maskedUrl}
                        </code>
                        <BadgeList values={endpoint.events} gap="4px" />
                        {endpoint.lastError ? (
                          <span className="field-error">Last error: {endpoint.lastError}</span>
                        ) : null}
                      </div>

                      <div className="form-actions">
                        <Button
                          variant="ghost"
                          size="sm"
                          loading={test.isPending && test.variables === id}
                          onClick={() => test.mutate(id)}
                        >
                          <Send size={14} aria-hidden="true" />
                          Test
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          aria-expanded={isExpanded}
                          onClick={() => setExpandedId(isExpanded ? null : id)}
                        >
                          <Chevron size={14} aria-hidden="true" />
                          Deliveries
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={update.isPending}
                          onClick={() =>
                            update.mutate({ id, patch: { enabled: !endpoint.enabled } })
                          }
                        >
                          {endpoint.enabled ? "Disable" : "Enable"}
                        </Button>
                        {endpoint.kind === "generic" ? (
                          <Button
                            variant="ghost"
                            size="sm"
                            disabled={update.isPending}
                            onClick={() => update.mutate({ id, patch: { rotateSecret: true } })}
                          >
                            Rotate secret
                          </Button>
                        ) : null}
                        <Button
                          variant="danger"
                          size="sm"
                          onClick={() => setDeleteTarget(endpoint)}
                        >
                          <Trash2 size={14} aria-hidden="true" />
                          Delete
                        </Button>
                      </div>
                    </div>

                    {isExpanded ? <WebhookDeliveriesPanel endpointId={id} /> : null}
                  </div>
                );
              })}
            </div>
          )}

          <SecretRevealModal
            secret={revealedSecret}
            title="Copy your webhook signing secret"
            description="Use this secret to verify the X-Rezolv-Signature HMAC header. It will only be displayed once."
            secretLabel="Signing Secret"
            onClose={() => setRevealedSecret(null)}
          />

          <ConfirmTargetDialog
            target={deleteTarget}
            onClose={() => setDeleteTarget(null)}
            title="Delete webhook endpoint?"
            description={(endpoint) =>
              `Delete webhook ${endpoint.maskedUrl}? Pending deliveries for this endpoint will stop.`
            }
            confirmLabel="Delete webhook"
            busy={remove.isPending}
            onConfirm={remove.mutate}
          />
        </>
      )}
    </SettingsQuerySection>
  );
}
