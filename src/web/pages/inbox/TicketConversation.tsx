// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation } from "@tanstack/react-query";
import { CheckCircle2, RotateCcw, Trash2, User } from "lucide-react";
import { useEffect, useMemo, useState, type ReactElement } from "react";
import { Link } from "react-router";
import { ConfirmAlertDialog } from "../../components/ui/AlertDialog";
import { Button } from "../../components/ui/Button";
import { EmptyState } from "../../components/ui/EmptyState";
import { ErrorState } from "../../components/ui/ErrorState";
import { useConversation, type TicketPatch } from "../../hooks/useConversation";
import { api, encodePathSegment } from "../../lib/api";
import { mergeById } from "../../lib/collections";
import type { MessageRecord, TicketAttachmentSummary, TicketDetailResponse } from "../../types/api";
import { Composer } from "./Composer";
import { buildInboxPath } from "./constants";
import { ContextBar } from "./ContextBar";
import {
  ConversationHeader,
  ConversationLoading,
  type TicketConversationProps,
} from "./ConversationPanel";
import { SnoozeBanner, SnoozePopover } from "./SnoozePopover";
import { ThreadMessage } from "./ThreadMessage";

const MESSAGE_WINDOW = 50;

function groupByMessage(
  attachments: readonly TicketAttachmentSummary[],
): ReadonlyMap<string | null, readonly TicketAttachmentSummary[]> {
  const groups = new Map<string | null, TicketAttachmentSummary[]>();
  for (const attachment of attachments) {
    const group = groups.get(attachment.messageId);
    if (group) {
      group.push(attachment);
    } else {
      groups.set(attachment.messageId, [attachment]);
    }
  }
  return groups;
}

/** Thread, properties and composer of one ticket. Rendered with the ticket id as its key. */
export function TicketConversation({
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
}: TicketConversationProps): ReactElement {
  const isAdminOrOwner = currentRole === "admin" || currentRole === "owner";
  const [deleteDialogOpen, setDeleteDialogOpen] = useState(false);
  const [visibleCount, setVisibleCount] = useState(MESSAGE_WINDOW);
  const [olderPages, setOlderPages] = useState<readonly TicketDetailResponse[]>([]);

  const conversation = useConversation({ orgId, ticketId, onDeleted: onTicketDeleted });
  const { data: detail, markRead } = conversation;
  const isLoaded = detail !== undefined;

  useEffect(() => {
    if (isLoaded) {
      void markRead();
    }
  }, [isLoaded, markRead]);

  const messages = useMemo<readonly MessageRecord[]>(
    () => mergeById([...olderPages.map((page) => page.messages), detail?.messages ?? []]),
    [detail?.messages, olderPages],
  );
  const attachmentsByMessage = useMemo(
    () =>
      groupByMessage(
        mergeById([...olderPages.map((page) => page.attachments), detail?.attachments ?? []]),
      ),
    [detail?.attachments, olderPages],
  );

  const olderRequest = useMutation({
    mutationFn: (beforeMessageId: string) =>
      api<TicketDetailResponse>(
        `/api/tickets/${encodePathSegment(ticketId)}?before=${encodeURIComponent(beforeMessageId)}`,
      ),
    onSuccess: (page) => {
      // The server returns the newest messages only, so once new ones arrive `detail` starts
      // later. Keeping today's copy avoids a gap between it and the older pages.
      setOlderPages((prev) => [page, ...(prev.length === 0 && detail ? [detail] : prev)]);
      setVisibleCount((prev) => prev + page.messages.length);
    },
  });

  if (conversation.isLoading) {
    return <ConversationLoading filters={filters} />;
  }
  if (!detail) {
    return (
      <>
        <ConversationHeader filters={filters}>
          <span className="conversation-subject">Conversation unavailable</span>
        </ConversationHeader>
        <div style={{ padding: "20px" }}>
          <ErrorState
            title="Could not load conversation"
            error={conversation.error}
            onRetry={() => void conversation.refetch()}
            action={
              <Button asChild variant="ghost" size="sm">
                <Link to={buildInboxPath(null, filters)}>Back to list</Link>
              </Button>
            }
          />
        </div>
      </>
    );
  }

  const { ticket, customer } = detail;
  const isResolved = ticket.status === "resolved";
  const ResolveIcon = isResolved ? RotateCcw : CheckCircle2;
  const oldestMessage = messages[0];
  const hasHiddenMessages = messages.length > visibleCount;

  const updateTicket = (patch: TicketPatch) => {
    // useConversation reports the error.
    conversation.updateTicket(patch).catch(() => undefined);
  };

  const loadOlderMessages = () => {
    if (hasHiddenMessages) {
      setVisibleCount((prev) => prev + MESSAGE_WINDOW);
    } else if (oldestMessage) {
      olderRequest.mutate(oldestMessage.id);
    }
  };

  return (
    <>
      <ConversationHeader
        filters={filters}
        actions={
          <div className="conversation-actions">
            <Button
              variant={isResolved ? "ghost" : "secondary"}
              size="sm"
              aria-label={isResolved ? "Reopen ticket" : "Resolve ticket"}
              onClick={() => updateTicket({ status: isResolved ? "open" : "resolved" })}
            >
              <ResolveIcon size={14} aria-hidden="true" />
              <span>{isResolved ? "Reopen" : "Resolve"}</span>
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
              onClick={() => onOpenCustomerInspector(customer.id)}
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
        }
      >
        <span className="ticket-number">#{ticket.number}</span>
        <h2 className="conversation-subject" title={ticket.subject}>
          {ticket.subject}
        </h2>
      </ConversationHeader>

      <ContextBar
        orgId={orgId}
        ticket={ticket}
        tags={detail.tags}
        members={members}
        onUpdateTicket={updateTicket}
        onAddTag={conversation.addTag}
        onRemoveTag={conversation.removeTag}
      />

      <SnoozeBanner
        ticket={ticket}
        isUnsnoozing={conversation.isUnsnoozing}
        onUnsnooze={conversation.unsnoozeTicket}
      />

      <div className="thread" aria-label="Message thread">
        {hasHiddenMessages || ticket.messageCount > messages.length ? (
          <div style={{ textAlign: "center", marginBottom: "12px" }}>
            {olderRequest.isError ? (
              <ErrorState
                title="Could not load older messages"
                error={olderRequest.error}
                onRetry={loadOlderMessages}
                retryLabel="Retry older messages"
              />
            ) : (
              <Button
                variant="ghost"
                size="sm"
                loading={olderRequest.isPending}
                onClick={loadOlderMessages}
              >
                Load older messages
              </Button>
            )}
          </div>
        ) : null}

        {messages.length === 0 ? (
          <EmptyState
            title="No messages yet"
            description="Send a reply or add an internal note below."
          />
        ) : (
          messages
            .slice(-visibleCount)
            .map((message) => (
              <ThreadMessage
                key={message.id}
                message={message}
                customer={customer}
                attachments={attachmentsByMessage.get(message.id)}
                membersById={membersById}
                aiEnabled={aiEnabled}
              />
            ))
        )}
      </div>

      <Composer
        ref={composerRef}
        orgId={orgId}
        ticketId={ticketId}
        customerName={customer.name || customer.email}
        aiEnabled={aiEnabled}
        isSending={conversation.isSendingMessage}
        onSendMessage={conversation.sendMessage}
      />

      {isAdminOrOwner ? (
        <ConfirmAlertDialog
          open={deleteDialogOpen}
          onOpenChange={setDeleteDialogOpen}
          title={`Delete ticket #${ticket.number}?`}
          description="This permanently erases the ticket, all messages, and its attachments under GDPR erasure. This action cannot be undone."
          confirmLabel="Delete permanently"
          busy={conversation.isDeleting}
          onConfirm={() => void conversation.deleteTicket().catch(() => undefined)}
        />
      ) : null}
    </>
  );
}
