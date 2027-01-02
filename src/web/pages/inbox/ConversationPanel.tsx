// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { ArrowLeft, Inbox as InboxIcon } from "lucide-react";
import { Suspense, type ReactElement, type ReactNode, type RefObject } from "react";
import { Link } from "react-router";
import { Button } from "../../components/ui/Button";
import { EmptyState } from "../../components/ui/EmptyState";
import { SkeletonLines } from "../../components/ui/Skeleton";
import { useIdlePreload } from "../../hooks/useIdlePreload";
import { lazyNamed } from "../../lib/lazyNamed";
import type { OrganizationMember, Role } from "../../types/api";
import type { ComposerHandle } from "./Composer";
import { buildInboxPath, type InboxFilters } from "./constants";

// The thread brings the HTML sanitizer and the composer; the ticket list needs neither.
const loadTicketConversation = () => import("./TicketConversation");
const TicketConversation = lazyNamed(loadTicketConversation, "TicketConversation");

export interface TicketConversationProps {
  readonly orgId: string | undefined;
  readonly ticketId: string;
  readonly currentRole: Role | undefined;
  readonly filters: InboxFilters;
  readonly members: readonly OrganizationMember[];
  readonly membersById: ReadonlyMap<string, OrganizationMember>;
  readonly aiEnabled: boolean;
  readonly snoozeOpen: boolean;
  readonly onSnoozeOpenChange: (open: boolean) => void;
  readonly composerRef: RefObject<ComposerHandle | null>;
  readonly onOpenCustomerInspector: (customerId: string) => void;
  readonly onTicketDeleted: () => void;
}

interface ConversationPanelProps extends Omit<TicketConversationProps, "ticketId"> {
  readonly ticketId: string | null;
  readonly onOpenCreateDialog?: () => void;
}

/** Right-hand inbox pane; slides over the list on small screens. */
export function ConversationPanel({
  ticketId,
  onOpenCreateDialog,
  ...props
}: ConversationPanelProps): ReactElement {
  useIdlePreload(loadTicketConversation);

  return (
    <section
      className="conversation-panel"
      data-open={ticketId ? "true" : "false"}
      aria-label="Conversation"
    >
      {ticketId ? (
        <Suspense fallback={<ConversationLoading filters={props.filters} />}>
          {/* Keyed: messages, dialogs and requests of one ticket never carry over to the next. */}
          <TicketConversation key={ticketId} ticketId={ticketId} {...props} />
        </Suspense>
      ) : (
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
      )}
    </section>
  );
}

export function ConversationHeader({
  filters,
  children,
  actions,
}: {
  readonly filters: InboxFilters;
  readonly children: ReactNode;
  readonly actions?: ReactNode;
}): ReactElement {
  return (
    <header className="conversation-header">
      <div className="conversation-heading">
        <Button asChild variant="ghost" size="icon" className="mobile-back">
          <Link to={buildInboxPath(null, filters)} aria-label="Back to ticket list">
            <ArrowLeft size={16} aria-hidden="true" />
          </Link>
        </Button>
        {children}
      </div>
      {actions}
    </header>
  );
}

export function ConversationLoading({ filters }: { readonly filters: InboxFilters }): ReactElement {
  return (
    <>
      <ConversationHeader filters={filters}>
        <span className="conversation-subject">Loading conversation…</span>
      </ConversationHeader>
      <div style={{ padding: "20px" }}>
        <SkeletonLines lines={6} height={24} />
      </div>
    </>
  );
}
