// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Languages, Paperclip } from "lucide-react";
import { useEffect, useRef, useState, type ReactElement } from "react";
import { Avatar, Badge, Button } from "../../components/ui";
import { api, encodePathSegment } from "../../lib/api";
import { cn } from "../../lib/cn";
import { formatBytes, formatDateTime } from "../../lib/format";
import { prepareBodyForRender } from "../../lib/sanitizeHtml";
import { useToast } from "../../providers/ToastProvider";
import type {
  AiProviderKind,
  AssistantResult,
  CustomerRecord,
  MessageRecord,
  OrganizationMember,
  TicketAttachmentSummary,
} from "../../types/api";

export interface ThreadMessageProps {
  readonly message: MessageRecord;
  readonly customer: CustomerRecord;
  readonly attachments: readonly TicketAttachmentSummary[];
  readonly membersById: ReadonlyMap<string, OrganizationMember>;
  readonly aiEnabled?: boolean;
}

interface TranslationState {
  readonly translatedText: string;
  readonly provider: AiProviderKind;
  readonly showOriginal: boolean;
}

function formatProviderLabel(provider: AiProviderKind): string {
  return provider === "workers_ai" ? "Cloudflare Workers AI" : "OpenAI-compatible";
}

function resolveAuthorInfo(
  message: MessageRecord,
  customer: CustomerRecord,
  membersById: ReadonlyMap<string, OrganizationMember>,
): {
  readonly name: string;
  readonly subtitle: string;
  readonly avatarVariant: "customer" | "agent" | "neutral";
} {
  if (message.authorType === "customer") {
    return {
      name: customer.name || customer.email,
      subtitle: customer.email,
      avatarVariant: "customer",
    };
  }
  if (message.authorType === "agent") {
    const member = message.authorUserId ? membersById.get(message.authorUserId) : undefined;
    return {
      name: member?.name ?? "Support Agent",
      subtitle: member?.email ?? "Agent",
      avatarVariant: "agent",
    };
  }
  return {
    name: "System",
    subtitle: "Automated event",
    avatarVariant: "neutral",
  };
}

function renderDeliveryBadge(message: MessageRecord): ReactElement | null {
  if (message.authorType !== "agent" || message.kind !== "message") {
    return null;
  }
  switch (message.deliveryStatus) {
    case "queued":
      return <Badge tone="neutral">Queued</Badge>;
    case "sent":
      return <Badge tone="green">Sent</Badge>;
    case "failed":
      return (
        <Badge
          tone="red"
          title="Outbound email delivery failed — inspect Mail Recovery in Settings."
        >
          Failed
        </Badge>
      );
    case "received":
    default:
      return null;
  }
}

/**
 * Renders a single ticket thread entry with strict explicit `bodyFormat` isolation (Spec 03 §4.1):
 * - NEVER sniffs `<` characters.
 * - `bodyFormat === "plain"` renders strictly as React `<p>` text nodes (zero HTML parsing).
 * - `bodyFormat === "html"` renders ONLY through DOMPurify (`prepareBodyForRender` / `sanitizeHtml`)
 *   inside `.thread-body`.
 */
export function ThreadMessage({
  message,
  customer,
  attachments,
  membersById,
  aiEnabled = false,
}: ThreadMessageProps): ReactElement {
  const toast = useToast();
  const [translating, setTranslating] = useState(false);
  const [translation, setTranslation] = useState<TranslationState | null>(null);
  const translateAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      translateAbortRef.current?.abort();
    };
  }, [message.id, message.ticketId]);

  if (message.authorType === "system") {
    return (
      <div className="thread-msg thread-msg--system">
        <span>{message.bodyText}</span>{" "}
        <span className="thread-msg-meta">· {formatDateTime(message.createdAt)}</span>
      </div>
    );
  }

  const isInternalNote = message.kind === "internal_note";
  const author = resolveAuthorInfo(message, customer, membersById);

  // Explicit `bodyFormat` dispatch: never inspect `<`!
  const rawBody =
    message.bodyFormat === "html" ? (message.bodyHtml ?? message.bodyText) : message.bodyText;
  const prepared = prepareBodyForRender(rawBody, message.bodyFormat);

  const handleTranslate = async () => {
    if (translating) {
      return;
    }
    translateAbortRef.current?.abort();
    const controller = new AbortController();
    translateAbortRef.current = controller;
    setTranslating(true);
    try {
      const targetLanguage =
        typeof navigator !== "undefined" && navigator.language ? navigator.language : "en";
      const res = await api<AssistantResult<string>>("/api/assistant/translate", {
        method: "POST",
        signal: controller.signal,
        body: {
          ticketId: message.ticketId,
          messageId: message.id,
          targetLanguage,
        },
      });
      if (controller.signal.aborted) {
        return;
      }
      setTranslation({
        translatedText: res.result,
        provider: res.provider,
        showOriginal: false,
      });
    } catch (err: unknown) {
      if (controller.signal.aborted) {
        return;
      }
      toast.error(err instanceof Error ? err.message : "Translation failed.");
    } finally {
      if (!controller.signal.aborted) {
        setTranslating(false);
      }
    }
  };

  const showTranslated = translation !== null && !translation.showOriginal;

  return (
    <article
      className={cn("thread-msg", isInternalNote && "thread-msg--note")}
      aria-label={`${isInternalNote ? "Internal note" : "Message"} from ${author.name}`}
    >
      <header className="thread-msg-header">
        <Avatar name={author.name} variant={author.avatarVariant} size="md" />
        <div style={{ minWidth: 0 }}>
          <div style={{ display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" }}>
            <span className="thread-msg-author">{author.name}</span>
            {isInternalNote ? <Badge tone="amber">Internal note</Badge> : null}
            {renderDeliveryBadge(message)}
          </div>
          <div className="thread-msg-meta">{author.subtitle}</div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
          {aiEnabled && message.kind === "message" ? (
            translation ? (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setTranslation((prev) =>
                    prev ? { ...prev, showOriginal: !prev.showOriginal } : null,
                  );
                }}
              >
                {translation.showOriginal ? "Hide original" : "Show original"}
              </Button>
            ) : (
              <Button
                variant="ghost"
                size="sm"
                loading={translating}
                onClick={() => {
                  void handleTranslate();
                }}
              >
                <Languages size={13} aria-hidden="true" />
                Translate
              </Button>
            )
          ) : null}
          <time className="thread-msg-meta" dateTime={new Date(message.createdAt).toISOString()}>
            {formatDateTime(message.createdAt)}
          </time>
        </div>
      </header>

      <div className="thread-msg-content">
        {showTranslated && translation ? (
          <div>
            <div style={{ marginBottom: "6px" }}>
              <Badge tone="blue">Translated via {formatProviderLabel(translation.provider)}</Badge>
            </div>
            <p style={{ whiteSpace: "pre-wrap", margin: 0 }}>{translation.translatedText}</p>
          </div>
        ) : prepared.mode === "html" ? (
          <div className="thread-body" dangerouslySetInnerHTML={{ __html: prepared.html }} />
        ) : (
          <div className="thread-plain">
            {prepared.paragraphs.length === 0 ? (
              <p style={{ whiteSpace: "pre-wrap", margin: 0 }}>{prepared.text}</p>
            ) : (
              prepared.paragraphs.map((paragraph, index) => (
                <p
                  key={index}
                  style={{
                    whiteSpace: "pre-wrap",
                    margin: index === prepared.paragraphs.length - 1 ? 0 : "0 0 10px 0",
                  }}
                >
                  {paragraph}
                </p>
              ))
            )}
          </div>
        )}

        {attachments.length > 0 ? (
          <div style={{ display: "flex", flexWrap: "wrap", gap: "6px" }}>
            {attachments.map((att) => (
              <a
                key={att.id}
                className="attachment-chip"
                href={`/api/attachments/${encodePathSegment(att.id)}`}
                download={att.filename}
              >
                <Paperclip size={12} aria-hidden="true" />
                <span
                  style={{
                    overflow: "hidden",
                    textOverflow: "ellipsis",
                    whiteSpace: "nowrap",
                  }}
                >
                  {att.filename}
                </span>
                <span className="thread-msg-meta">{formatBytes(att.size)}</span>
              </a>
            ))}
          </div>
        ) : null}
      </div>
    </article>
  );
}
