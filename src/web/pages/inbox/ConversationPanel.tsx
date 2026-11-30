// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { ArrowLeft, CheckCircle2, Inbox as InboxIcon, RotateCcw, Trash2, User } from "lucide-react";
import { useEffect, useMemo, useState, type ReactElement, type RefObject } from "react";
import { Link } from "react-router";
import {
  Button,
  ConfirmAlertDialog,
  EmptyState,
  ErrorState,
  SkeletonLines,
} from "../../components/ui";
import { useConversation } from "../../hooks/useConversation";
import { api, encodePathSegment } from "../../lib/api";
import type {
  MessageRecord,
  OrganizationMember,
  Role,
  TicketAttachmentSummary,
  TicketDetailResponse,
} from "../../types/api";
import { Composer, type ComposerHandle } from "./Composer";
import { buildInboxPath, type InboxFilters } from "./constants";
import { ContextBar } from "./ContextBar";
import { SnoozeBanner, SnoozePopover } from "./SnoozePopover";
import { ThreadMessage } from "./ThreadMessage";

const INITIAL_VISIBLE_MESSAGES = 50;
const LOAD_OLDER_STEP = 50;

export interface ConversationPanelProps {
  readonly orgId: string | undefined;
  readonly ticketId: string | null;
  readonly currentRole: Role | undefined;
  readonly filters: InboxFilters;
  readonly members: readonly OrganizationMember[];
  readonly membersById: ReadonlyMap<string, OrganizationMember>;
  readonly aiEnabled: boolean;
  readonly snoozeOpen: boolean;
  readonly onSnoozeOpenChange: (open: boolean) => void;
  readonly composerRef: RefObject<ComposerHandle | null>;
  readonly onOpenCustomerInspector: (customerId: string) => void;
  readonly onTicketDeleted: (deletedTicketId: string) => void;
  readonly onOpenCreateDialog?: () => void;
}

export function ConversationPanel({
  orgId,
  ticketId,
  currentRole,
  filters,
  members,
  membersById,
  aiEnabled,
  snoozeOpen,
  onSnoozeOpenChange,
  composerRef,
  onOpenCustomerInspector,
  onTicketDeleted,
  onOpenCreateDialog,
}: ConversationPanelProps): ReactElement {
  const isAdminOrOwner = currentRole === "admin" || currentRole === "owner";

  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false);

  // Per-ticket message window & optional server-fetched older messages
  const [olderState, setOlderState] = useState<{
    readonly ticketId: string | null;
    readonly visibleCount: number;
    readonly extraMessages: readonly MessageRecord[];
    readonly loading: boolean;
    readonly error: string | null;
  }>({
    ticketId,
    visibleCount: INITIAL_VISIBLE_MESSAGES,
    extraMessages: [],
    loading: false,
    error: null,
  });

  if (olderState.ticketId !== ticketId) {
    setOlderState({
      ticketId,
      visibleCount: INITIAL_VISIBLE_MESSAGES,
      extraMessages: [],
      loading: false,
      error: null,
    });
  }

  const conversation = useConversation({
    orgId,
    ticketId,
    onDeleted: (deletedId) => {
      setDeleteDialogOpen(false);
      onTicketDeleted(deletedId);
    },
  });

  const { markRead } = conversation;
  const loadedTicketId = conversation.data?.ticket.id ?? null;

  useEffect(() => {
    if (loadedTicketId) {
      void markRead();
    }
  }, [loadedTicketId, markRead]);

  const backTo = buildInboxPath(null, filters);
  const detail = conversation.data;

  // Combine optional extra older messages with loaded detail messages, deduplicated by id
  const allMessages = useMemo<readonly MessageRecord[]>(() => {
    if (!detail) {
      return [];
    }
    if (olderState.extraMessages.length === 0) {
      return detail.messages;
    }
    const seen = new Set<string>();
    const combined: MessageRecord[] = [];
    for (const msg of [...olderState.extraMessages, ...detail.messages]) {
      if (seen.has(msg.id)) {
        continue;
      }
      seen.add(msg.id);
      combined.push(msg);
    }
    return combined;
  }, [detail, olderState.extraMessages]);

  const visibleMessages = useMemo<readonly MessageRecord[]>(() => {
    if (allMessages.length <= olderState.visibleCount) {
      return allMessages;
    }
    return allMessages.slice(allMessages.length - olderState.visibleCount);
  }, [allMessages, olderState.visibleCount]);

  const attachmentsByMessageId = useMemo(() => {
    const map = new Map<string, TicketAttachmentSummary[]>();
    for (const att of detail?.attachments ?? []) {
      if (!att.messageId) {
        continue;
      }
      const list = map.get(att.messageId) ?? [];
      list.push(att);
      map.set(att.messageId, list);
    }
    return map;
  }, [detail?.attachments]);

  const hasHiddenLocalMessages = allMessages.length > visibleMessages.length;
  const hasServerOlderMessages =
    detail !== undefined && detail.ticket.messageCount > allMessages.length;
  const canLoadOlder = hasHiddenLocalMessages || hasServerOlderMessages;

  const handleLoadOlderMessages = async () => {
    if (!detail || !ticketId) {
      return;
    }
    if (hasHiddenLocalMessages) {
      setOlderState((prev) => ({
        ...prev,
        visibleCount: prev.visibleCount + LOAD_OLDER_STEP,
        error: null,
      }));
      return;
    }
    const oldest = allMessages[0];
    if (!oldest) {
      return;
    }
    setOlderState((prev) => ({ ...prev, loading: true, error: null }));
    try {
      const res = await api<TicketDetailResponse>(
        `/api/tickets/${encodePathSegment(ticketId)}?before=${encodePathSegment(oldest.id)}`,
        { method: "GET" },
      );
      setOlderState((prev) => ({
        ...prev,
        extraMessages: [...res.messages, ...prev.extraMessages],
        visibleCount: prev.visibleCount + res.messages.length,
        loading: false,
        error: null,
      }));
    } catch (err: unknown) {
      setOlderState((prev) => ({
        ...prev,
        loading: false,
        error: err instanceof Error ? err.message : "Could not load older messages.",
      }));
    }
  };

  return (
    <section
      className="conversation-panel"
      data-open={ticketId ? "true" : "false"}
      aria-label="Conversation"
    >
      {!ticketId ? (
        <div style={{ padding: "24px", margin: "auto" }}>
          <EmptyState
            icon={<InboxIcon size={24} />}
            title="Select a conversation"
            description="Choose a ticket from the list or press J to triage the first conversation."
            action={
              onOpenCreateDialog ? (
                <Button variant="primary" size="sm" onClick={onOpenCreateDialog}>
                  New ticket
                </Button>
              ) : undefined
            }
          />
        </div>
      ) : conversation.isLoading ? (
        <>
          <header className="conversation-header">
            <div className="conversation-heading">
              <Button asChild variant="ghost" size="icon" className="mobile-back">
                <Link to={backTo} aria-label="Back to ticket list">
                  <ArrowLeft size={16} aria-hidden="true" />
                </Link>
              </Button>
              <span className="conversation-subject">Loading conversation…</span>
            </div>
          </header>
          <div style={{ padding: "20px" }}>
            <SkeletonLines lines={6} height={24} />
          </div>
        </>
      ) : conversation.isError || !detail ? (
        <>
          <header className="conversation-header">
            <div className="conversation-heading">
              <Button asChild variant="ghost" size="icon" className="mobile-back">
                <Link to={backTo} aria-label="Back to ticket list">
                  <ArrowLeft size={16} aria-hidden="true" />
                </Link>
              </Button>
              <span className="conversation-subject">Conversation unavailable</span>
            </div>
          </header>
          <div style={{ padding: "20px" }}>
            <ErrorState
              title="Could not load conversation"
              error={conversation.error}
              onRetry={() => {
                void conversation.refetch();
              }}
              action={
                <Button asChild variant="ghost" size="sm">
                  <Link to={backTo}>Back to list</Link>
                </Button>
              }
            />
          </div>
        </>
      ) : (
        <>
          <header className="conversation-header">
            <div className="conversation-heading">
              <Button asChild variant="ghost" size="icon" className="mobile-back">
                <Link to={backTo} aria-label="Back to ticket list">
                  <ArrowLeft size={16} aria-hidden="true" />
                </Link>
              </Button>
              <span className="ticket-number">#{detail.ticket.number}</span>
              <h2 className="conversation-subject" title={detail.ticket.subject}>
                {detail.ticket.subject}
              </h2>
            </div>

            <div className="conversation-actions">
              <Button
                variant={detail.ticket.status === "resolved" ? "ghost" : "secondary"}
                size="sm"
                aria-label={
                  detail.ticket.status === "resolved" ? "Reopen ticket" : "Resolve ticket"
                }
                onClick={() => {
                  const nextStatus = detail.ticket.status === "resolved" ? "open" : "resolved";
                  void conversation.updateTicket({ status: nextStatus }).catch(() => undefined);
                }}
              >
                {detail.ticket.status === "resolved" ? (
                  <>
                    <RotateCcw size={14} aria-hidden="true" />
                    <span>Reopen</span>
                  </>
                ) : (
                  <>
                    <CheckCircle2 size={14} aria-hidden="true" />
                    <span>Resolve</span>
                  </>
                )}
              </Button>

              <SnoozePopover
                orgId={orgId}
                open={snoozeOpen}
                onOpenChange={onSnoozeOpenChange}
                isSnoozing={conversation.isSnoozing}
                onSnooze={conversation.snoozeTicket}
              />

              <Button
                variant="ghost"
                size="icon"
                aria-label="Customer details"
                onClick={() => onOpenCustomerInspector(detail.customer.id)}
              >
                <User size={15} aria-hidden="true" />
              </Button>

              {isAdminOrOwner ? (
                <Button
                  variant="ghost"
                  size="icon"
                  aria-label="Delete ticket"
                  onClick={() => setDeleteDialogOpen(true)}
                >
                  <Trash2 size={15} aria-hidden="true" />
                </Button>
              ) : null}
            </div>
          </header>

          <ContextBar
            orgId={orgId}
            ticket={detail.ticket}
            tags={detail.tags}
            members={members}
            onUpdateTicket={conversation.updateTicket}
            onAddTag={conversation.addTag}
            onRemoveTag={conversation.removeTag}
          />

          <SnoozeBanner
            ticket={detail.ticket}
            isUnsnoozing={conversation.isUnsnoozing}
            onUnsnooze={conversation.unsnoozeTicket}
          />

          <div className="thread" aria-label="Message thread">
            {canLoadOlder ? (
              <div style={{ textAlign: "center", marginBottom: "12px" }}>
                {olderState.error ? (
                  <ErrorState
                    title="Could not load older messages"
                    description={olderState.error}
                    onRetry={() => {
                      void handleLoadOlderMessages();
                    }}
                    retryLabel="Retry older messages"
                  />
                ) : (
                  <Button
                    variant="ghost"
                    size="sm"
                    loading={olderState.loading}
                    onClick={() => {
                      void handleLoadOlderMessages();
                    }}
                  >
                    Load older messages
                  </Button>
                )}
              </div>
            ) : null}

            {visibleMessages.length === 0 ? (
              <EmptyState
                title="No messages yet"
                description="Send a reply or add an internal note below."
              />
            ) : (
              visibleMessages.map((msg) => (
                <ThreadMessage
                  key={msg.id}
                  message={msg}
                  customer={detail.customer}
                  attachments={attachmentsByMessageId.get(msg.id) ?? []}
                  membersById={membersById}
                  aiEnabled={aiEnabled}
                />
              ))
            )}
          </div>

          <Composer
            ref={composerRef}
            orgId={orgId}
            ticketId={detail.ticket.id}
            customerName={detail.customer.name || detail.customer.email}
            aiEnabled={aiEnabled}
            isSending={conversation.isSendingMessage}
            onSendMessage={conversation.sendMessage}
          />

          {isAdminOrOwner ? (
            <ConfirmAlertDialog
              open={deleteDialogOpen}
              onOpenChange={setDeleteDialogOpen}
              title={`Delete ticket #${detail.ticket.number}?`}
              description="This permanently erases the ticket, all messages, and its attachments under GDPR erasure. This action cannot be undone."
              confirmLabel="Delete permanently"
              variant="danger"
              busy={conversation.isDeleting}
              onConfirm={async () => {
                try {
                  await conversation.deleteTicket();
                } catch {
                  // Error toast is emitted by useConversation.
                }
              }}
            />
          ) : null}
        </>
      )}
    </section>
  );
}
