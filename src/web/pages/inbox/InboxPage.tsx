// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { useCallback, useMemo, useRef, useState, type ReactElement } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router";
import { useInboxShortcuts } from "../../hooks/useInboxShortcuts";
import { api } from "../../lib/api";
import { useAuth } from "../../providers/AuthProvider";
import type {
  CustomerRecord,
  MembersListResponse,
  OrganizationMember,
  OrganizationSettingsResponse,
  PaginatedResponse,
  TicketRecord,
} from "../../types/api";
import type { ComposerHandle } from "./Composer";
import { buildInboxPath, normalizePriority, normalizeQueue, type InboxFilters } from "./constants";
import { ConversationPanel } from "./ConversationPanel";
import { CreateTicketDialog } from "./CreateTicketDialog";
import { CustomerInspectorSheet } from "./CustomerInspectorSheet";
import { QueueSidebar, useTicketCounts } from "./QueueSidebar";
import { TicketLedger } from "./TicketLedger";

export function InboxPage(): ReactElement {
  const { session } = useAuth();
  const navigate = useNavigate();
  const { ticketId: rawTicketId } = useParams<{ ticketId?: string }>();
  const [searchParams] = useSearchParams();

  const orgId = session?.organization.id;
  const ticketId = rawTicketId && rawTicketId.length > 0 ? rawTicketId : null;

  const filters = useMemo<InboxFilters>(
    () => ({
      queue: normalizeQueue(searchParams.get("queue")),
      priority: normalizePriority(searchParams.get("priority")),
      q: searchParams.get("q") ?? "",
    }),
    [searchParams],
  );

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const composerRef = useRef<ComposerHandle | null>(null);

  const [visibleTicketIds, setVisibleTicketIds] = useState<readonly string[]>([]);
  const [snoozeOpen, setSnoozeOpen] = useState(false);
  const [createDialogOpen, setCreateDialogOpen] = useState(false);
  const [inspectorCustomerId, setInspectorCustomerId] = useState<string | null>(null);

  const countsQuery = useTicketCounts(orgId);

  const membersQuery = useQuery<MembersListResponse>({
    queryKey: ["members", orgId],
    enabled: Boolean(orgId),
    queryFn: ({ signal }) =>
      api<MembersListResponse>("/api/organization/members", {
        method: "GET",
        signal,
      }),
  });

  const customersQuery = useQuery<PaginatedResponse<CustomerRecord>>({
    queryKey: ["customers", orgId],
    enabled: Boolean(orgId),
    queryFn: ({ signal }) =>
      api<PaginatedResponse<CustomerRecord>>("/api/customers?limit=100", {
        method: "GET",
        signal,
      }),
  });

  const orgSettingsQuery = useQuery<OrganizationSettingsResponse>({
    queryKey: ["organization-settings", orgId],
    enabled: Boolean(orgId),
    queryFn: ({ signal }) =>
      api<OrganizationSettingsResponse>("/api/organization/settings", {
        method: "GET",
        signal,
      }),
  });

  const members = useMemo<readonly OrganizationMember[]>(
    () => membersQuery.data?.items ?? [],
    [membersQuery.data?.items],
  );

  const membersById = useMemo(() => {
    const map = new Map<string, OrganizationMember>();
    for (const member of members) {
      map.set(member.userId, member);
    }
    return map;
  }, [members]);

  const customersById = useMemo(() => {
    const map = new Map<string, CustomerRecord>();
    for (const customer of customersQuery.data?.items ?? []) {
      map.set(customer.id, customer);
    }
    return map;
  }, [customersQuery.data?.items]);

  const aiEnabled = Boolean(orgSettingsQuery.data?.settings.ai.aiEnabled);
  const searchEncryptionMode = session?.searchEncryptionMode ?? "blind_tokens";

  const handleApplyFilters = useCallback(
    (next: InboxFilters) => {
      setSnoozeOpen(false);
      void navigate(buildInboxPath(ticketId, next));
    },
    [navigate, ticketId],
  );

  const handleSelectTicket = useCallback(
    (nextTicketId: string) => {
      setSnoozeOpen(false);
      void navigate(buildInboxPath(nextTicketId, filters));
    },
    [filters, navigate],
  );

  const handleTicketCreated = useCallback(
    (created: TicketRecord) => {
      void navigate(buildInboxPath(created.id, { queue: "open", priority: "", q: "" }));
    },
    [navigate],
  );

  const handleTicketDeleted = useCallback(
    (_deletedId: string) => {
      setSnoozeOpen(false);
      setInspectorCustomerId(null);
      void navigate(buildInboxPath(null, filters), { replace: true });
    },
    [filters, navigate],
  );

  useInboxShortcuts({
    enabled: true,
    ticketIds: visibleTicketIds,
    selectedTicketId: ticketId,
    onSelectTicket: handleSelectTicket,
    onFocusSearch: () => {
      searchInputRef.current?.focus();
    },
    onReply: () => {
      composerRef.current?.focusReply();
    },
    onInternalNote: () => {
      composerRef.current?.focusInternalNote();
    },
    onSnooze: () => {
      setSnoozeOpen((open) => !open);
    },
    onEscape: () => {
      if (snoozeOpen) {
        setSnoozeOpen(false);
        return;
      }
      if (ticketId) {
        void navigate(buildInboxPath(null, filters));
      }
    },
    onSend: () => {
      composerRef.current?.submit();
    },
  });

  return (
    <div className="inbox-layout">
      <QueueSidebar
        orgId={orgId}
        currentUserId={session?.user.id}
        currentRole={session?.role}
        filters={filters}
        counts={countsQuery.data?.counts}
        onApplyFilters={handleApplyFilters}
      />

      <TicketLedger
        orgId={orgId}
        searchEncryptionMode={searchEncryptionMode}
        filters={filters}
        selectedTicketId={ticketId}
        counts={countsQuery.data?.counts}
        membersById={membersById}
        customersById={customersById}
        searchInputRef={searchInputRef}
        onChangeFilters={handleApplyFilters}
        onSelectTicket={handleSelectTicket}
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
        onSnoozeOpenChange={setSnoozeOpen}
        composerRef={composerRef}
        onOpenCustomerInspector={(customerId) => setInspectorCustomerId(customerId)}
        onTicketDeleted={handleTicketDeleted}
        onOpenCreateDialog={() => setCreateDialogOpen(true)}
      />

      <CreateTicketDialog
        orgId={orgId}
        open={createDialogOpen}
        onOpenChange={setCreateDialogOpen}
        onCreated={handleTicketCreated}
      />

      <CustomerInspectorSheet
        orgId={orgId}
        customerId={inspectorCustomerId}
        open={inspectorCustomerId !== null}
        filters={filters}
        onOpenChange={(open) => {
          if (!open) {
            setInspectorCustomerId(null);
          }
        }}
      />
    </div>
  );
}

export default InboxPage;
