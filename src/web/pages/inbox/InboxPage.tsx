// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Suspense, useCallback, useMemo, useRef, useState, type ReactElement } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router";
import { useInboxShortcuts } from "../../hooks/useInboxShortcuts";
import { useMembers, useOrganizationSettings } from "../../hooks/useWorkspaceData";
import { encodePathSegment } from "../../lib/api";
import { lazyNamed } from "../../lib/lazyNamed";
import { useAuth } from "../../providers/AuthProvider";
import type { ComposerHandle } from "./Composer";
import { buildInboxPath, parseInboxFilters, type InboxFilters } from "./constants";
import { ConversationPanel } from "./ConversationPanel";
import { QueueSidebar, useTicketCounts } from "./QueueSidebar";
import { TicketLedger } from "./TicketLedger";

const CreateTicketDialog = lazyNamed(() => import("./CreateTicketDialog"), "CreateTicketDialog");
const CustomerInspectorSheet = lazyNamed(
  () => import("./CustomerInspectorSheet"),
  "CustomerInspectorSheet",
);

const NO_MEMBERS = [] as const;

export function InboxPage(): ReactElement {
  const { session } = useAuth();
  const navigate = useNavigate();
  const ticketId = useParams<{ ticketId?: string }>().ticketId || null;
  const [searchParams, setSearchParams] = useSearchParams();

  const orgId = session?.organization.id;
  const filters = useMemo(
    () => parseInboxFilters((name) => searchParams.get(name)),
    [searchParams],
  );

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const composerRef = useRef<ComposerHandle | null>(null);

  const [visibleTicketIds, setVisibleTicketIds] = useState<readonly string[]>([]);
  // Holds the ticket it was opened for, so that moving to another ticket closes it.
  const [snoozeTicketId, setSnoozeTicketId] = useState<string | null>(null);
  const snoozeOpen = ticketId !== null && snoozeTicketId === ticketId;
  const [inspectorCustomerId, setInspectorCustomerId] = useState<string | null>(null);

  // The command palette links to `/inbox?compose=new` from any page.
  const createDialogOpen = searchParams.get("compose") === "new";
  // Stays mounted from then on, so that closing it by accident does not lose what was typed.
  const [createDialogMounted, setCreateDialogMounted] = useState(createDialogOpen);
  if (createDialogOpen && !createDialogMounted) {
    setCreateDialogMounted(true);
  }
  const setCreateDialogOpen = (open: boolean) =>
    setSearchParams(
      (params) => {
        if (open) {
          params.set("compose", "new");
        } else {
          params.delete("compose");
        }
        return params;
      },
      { replace: true },
    );

  const counts = useTicketCounts(orgId);
  const members = useMembers(orgId).data ?? NO_MEMBERS;
  const membersById = useMemo(
    () => new Map(members.map((member) => [member.userId, member])),
    [members],
  );
  const aiEnabled = Boolean(useOrganizationSettings(orgId).data?.settings.ai.aiEnabled);

  const applyFilters = useCallback(
    (next: InboxFilters) => void navigate(buildInboxPath(ticketId, next)),
    [navigate, ticketId],
  );
  const closeTicket = () => void navigate(buildInboxPath(null, filters));

  useInboxShortcuts({
    ticketIds: visibleTicketIds,
    selectedTicketId: ticketId,
    onSelectTicket: (nextTicketId) => void navigate(buildInboxPath(nextTicketId, filters)),
    onFocusSearch: () => searchInputRef.current?.focus(),
    onReply: () => composerRef.current?.focusReply(),
    onInternalNote: () => composerRef.current?.focusInternalNote(),
    onSnooze: () => setSnoozeTicketId(snoozeOpen ? null : ticketId),
    onEscape: () => {
      if (snoozeOpen) {
        setSnoozeTicketId(null);
      } else if (ticketId) {
        closeTicket();
      }
    },
    onSend: () => composerRef.current?.submit(),
  });

  return (
    <div className="inbox-layout">
      <QueueSidebar
        orgId={orgId}
        currentUserId={session?.user.id}
        currentRole={session?.role}
        filters={filters}
        selectedTicketId={ticketId}
        counts={counts}
        onApplyFilters={applyFilters}
      />

      <TicketLedger
        orgId={orgId}
        searchEncryptionMode={session?.searchEncryptionMode ?? "blind_tokens"}
        filters={filters}
        selectedTicketId={ticketId}
        counts={counts}
        membersById={membersById}
        searchInputRef={searchInputRef}
        onChangeFilters={applyFilters}
        onOpenCreateDialog={() => setCreateDialogOpen(true)}
        onVisibleTicketIdsChange={setVisibleTicketIds}
      />

      <ConversationPanel
        orgId={orgId}
        ticketId={ticketId}
        currentRole={session?.role}
        filters={filters}
        members={members}
        membersById={membersById}
        aiEnabled={aiEnabled}
        snoozeOpen={snoozeOpen}
        onSnoozeOpenChange={(open) => setSnoozeTicketId(open ? ticketId : null)}
        composerRef={composerRef}
        onOpenCustomerInspector={setInspectorCustomerId}
        onTicketDeleted={() => void navigate(buildInboxPath(null, filters), { replace: true })}
        onOpenCreateDialog={() => setCreateDialogOpen(true)}
      />

      <Suspense fallback={null}>
        {createDialogMounted ? (
          <CreateTicketDialog
            orgId={orgId}
            open={createDialogOpen}
            onOpenChange={setCreateDialogOpen}
            onCreated={(ticket) => void navigate(`/inbox/${encodePathSegment(ticket.id)}`)}
          />
        ) : null}
        {inspectorCustomerId ? (
          <CustomerInspectorSheet
            orgId={orgId}
            customerId={inspectorCustomerId}
            filters={filters}
            onClose={() => setInspectorCustomerId(null)}
          />
        ) : null}
      </Suspense>
    </div>
  );
}
