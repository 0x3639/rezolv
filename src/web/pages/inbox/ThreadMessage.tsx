// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Languages, Paperclip } from "lucide-react";
import { memo, useEffect, useMemo, useRef, useState, type ReactElement } from "react";
import { Avatar, type AvatarVariant } from "../../components/ui/Avatar";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { api, encodePathSegment, getErrorMessage } from "../../lib/api";
import { userLanguage } from "../../lib/browser";
import { cn } from "../../lib/cn";
import { formatBytes, formatDateTime } from "../../lib/format";
import { AI_PROVIDER_LABELS } from "../../lib/labels";
import { splitParagraphs } from "../../lib/plainText";
import { sanitizeHtml } from "../../lib/sanitizeHtml";
import { useToast } from "../../providers/ToastProvider";
import type {
  AssistantResult,
  CustomerRecord,
  MessageRecord,
  OrganizationMember,
  TicketAttachmentSummary,
} from "../../types/api";

interface ThreadMessageProps {
  readonly message: MessageRecord;
  readonly customer: CustomerRecord;
  readonly attachments?: readonly TicketAttachmentSummary[];
  readonly membersById: ReadonlyMap<string, OrganizationMember>;
  readonly aiEnabled?: boolean;
}

interface AuthorInfo {
  readonly name: string;
  readonly subtitle: string;
  readonly avatarVariant: AvatarVariant;
}

function resolveAuthorInfo(
  message: MessageRecord,
  customer: CustomerRecord,
  membersById: ReadonlyMap<string, OrganizationMember>,
): AuthorInfo {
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
  return { name: "System", subtitle: "Automated event", avatarVariant: "neutral" };
}

function DeliveryBadge({ message }: { readonly message: MessageRecord }): ReactElement | null {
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
    default:
      return null;
  }
}

/**
 * One entry of a ticket thread (Spec 03 §4.1). `bodyFormat` alone decides how the body is shown:
 * plain text becomes React text nodes even when it contains `<`, and HTML is only ever rendered
 * after DOMPurify. Memoized because sanitizing a long thread on every keystroke-level re-render
 * of the panel is slow.
 */
export const ThreadMessage = memo(function ThreadMessage({
  message,
  customer,
  attachments = [],
  membersById,
  aiEnabled = false,
}: ThreadMessageProps): ReactElement {
  const toast = useToast();
  const [translating, setTranslating] = useState(false);
  const [translation, setTranslation] = useState<AssistantResult<string> | null>(null);
  const [showsOriginal, setShowsOriginal] = useState(false);
  const requestRef = useRef<AbortController>(null);

  useEffect(() => () => requestRef.current?.abort(), []);

  const { bodyFormat, bodyText, bodyHtml } = message;
  const html = useMemo(
    () => (bodyFormat === "html" ? sanitizeHtml(bodyHtml ?? bodyText) : null),
    [bodyFormat, bodyHtml, bodyText],
  );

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

  const handleTranslate = async () => {
    const controller = new AbortController();
    requestRef.current = controller;
    setTranslating(true);
    try {
      const result = await api<AssistantResult<string>>("/api/assistant/translate", {
        method: "POST",
        signal: controller.signal,
        body: {
          ticketId: message.ticketId,
          messageId: message.id,
          targetLanguage: userLanguage(),
        },
      });
      setTranslation(result);
    } catch (error: unknown) {
      if (!controller.signal.aborted) {
        toast.error(getErrorMessage(error, "Translation failed."));
      }
    }
    setTranslating(false);
  };

  return (
    <article
      className={cn("thread-msg", isInternalNote && "thread-msg--note")}
      aria-label={`${isInternalNote ? "Internal note" : "Message"} from ${author.name}`}
    >
      <header className="thread-msg-header">
        <Avatar name={author.name} variant={author.avatarVariant} size="md" />
        <div style={{ minWidth: 0 }}>
          <div className="row" style={{ gap: "6px" }}>
            <span className="thread-msg-author">{author.name}</span>
            {isInternalNote ? <Badge tone="amber">Internal note</Badge> : null}
            <DeliveryBadge message={message} />
          </div>
          <div className="thread-msg-meta">{author.subtitle}</div>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
          {!aiEnabled || isInternalNote ? null : translation ? (
            <Button variant="ghost" size="sm" onClick={() => setShowsOriginal((prev) => !prev)}>
              {showsOriginal ? "Hide original" : "Show original"}
            </Button>
          ) : (
            <Button
              variant="ghost"
              size="sm"
              loading={translating}
              onClick={() => void handleTranslate()}
            >
              <Languages size={13} aria-hidden="true" />
              Translate
            </Button>
          )}
          <time className="thread-msg-meta" dateTime={new Date(message.createdAt).toISOString()}>
            {formatDateTime(message.createdAt)}
          </time>
        </div>
      </header>

      <div className="thread-msg-content">
        {translation && !showsOriginal ? (
          <div>
            <div style={{ marginBottom: "6px" }}>
              <Badge tone="blue">Translated via {AI_PROVIDER_LABELS[translation.provider]}</Badge>
            </div>
            <p style={{ whiteSpace: "pre-wrap", margin: 0 }}>{translation.result}</p>
          </div>
        ) : html !== null ? (
          <div className="thread-body" dangerouslySetInnerHTML={{ __html: html }} />
        ) : (
          <div className="thread-plain stack" style={{ gap: "10px", whiteSpace: "pre-wrap" }}>
            {splitParagraphs(bodyText).map((paragraph, index) => (
              <p key={index}>{paragraph}</p>
            ))}
          </div>
        )}

        {attachments.length > 0 ? (
          <div className="row" style={{ gap: "6px" }}>
            {attachments.map((att) => (
              <a
                key={att.id}
                className="attachment-chip"
                href={`/api/attachments/${encodePathSegment(att.id)}`}
                download={att.filename}
              >
                <Paperclip size={12} aria-hidden="true" />
                <span className="truncate">{att.filename}</span>
                <span className="thread-msg-meta">{formatBytes(att.size)}</span>
              </a>
            ))}
          </div>
        ) : null}
      </div>
    </article>
  );
});
