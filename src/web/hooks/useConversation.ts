// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import {
  useIsMutating,
  useQuery,
  useQueryClient,
  type InfiniteData,
  type QueryKey,
} from "@tanstack/react-query";
import { useCallback } from "react";
import { api, ApiError, encodePathSegment } from "../lib/api";
import { useToast } from "../providers/ToastProvider";
import type {
  AddMessageResponse,
  BodyFormat,
  CustomerTagSummary,
  EraseTicketResponse,
  MessageKind,
  PaginatedResponse,
  SearchTicketsResponse,
  TicketDetailResponse,
  TicketListItem,
  TicketPriority,
  TicketRecord,
  TicketStatus,
  UpdateTicketResponse,
  WakeTicketResponse,
} from "../types/api";
import { useAppMutation } from "./useAppMutation";

export interface TicketPatch {
  readonly status?: TicketStatus;
  readonly priority?: TicketPriority;
  readonly assignedUserId?: string | null;
  readonly assignedTeamId?: string | null;
}

export interface SnoozeTicketInput {
  readonly until: number;
  readonly reason?: string;
}

export type AddTagInput = { readonly tagId: string } | { readonly name: string };

export interface SendMessageInput {
  readonly bodyText: string;
  readonly bodyHtml: string | null;
  readonly bodyFormat: BodyFormat;
  readonly kind: MessageKind;
  readonly attachmentIds?: readonly string[];
  /** Same id for every retry of one message, so the server stores and emails it only once. */
  readonly clientMessageId: string;
}

interface UseConversationOptions {
  readonly orgId: string | undefined;
  readonly ticketId: string;
  readonly onDeleted?: (deletedTicketId: string) => void;
}

export const conversationQueryKey = (orgId: string | undefined, ticketId: string): QueryKey => [
  "conversation",
  orgId,
  ticketId,
];

/** Everything that shows ticket rows or counts. */
const TICKET_LIST_KEYS = [["tickets"], ["ticket-counts"], ["dashboard"]];

function isVersionConflict(error: unknown): boolean {
  return error instanceof ApiError && error.code === "ticket_version_conflict";
}

type TicketListData = InfiniteData<PaginatedResponse<TicketListItem>> | SearchTicketsResponse;

function withoutTicket(
  data: TicketListData | undefined,
  ticketId: string,
): TicketListData | undefined {
  const prune = <T extends { readonly items: readonly TicketListItem[] }>(page: T): T => ({
    ...page,
    items: page.items.filter((item) => item.id !== ticketId),
  });
  if (!data) {
    return data;
  }
  return "pages" in data ? { ...data, pages: data.pages.map(prune) } : prune(data);
}

/**
 * One ticket's thread and the actions on it (Spec 03 §3.5). Edits carry the ticket version they
 * were based on, so that two agents never silently overwrite each other: on a conflict the thread
 * is reloaded and the agent told.
 */
export function useConversation({ orgId, ticketId, onDeleted }: UseConversationOptions) {
  const queryClient = useQueryClient();
  const toast = useToast();

  const queryKey = conversationQueryKey(orgId, ticketId);
  const ticketPath = `/api/tickets/${encodePathSegment(ticketId)}`;
  // Edits of one ticket run one after another, each with the version the previous one returned;
  // sent together they would conflict with each other.
  const scope = { id: `ticket:${ticketId}` };
  const sendKey = ["send-message", ticketId];

  const query = useQuery({
    queryKey,
    enabled: Boolean(orgId),
    queryFn: ({ signal }) => api<TicketDetailResponse>(ticketPath, { signal }),
  });

  const refreshLists = () => {
    for (const listKey of TICKET_LIST_KEYS) {
      void queryClient.invalidateQueries({ queryKey: listKey });
    }
  };

  const updateCache = async (change: (detail: TicketDetailResponse) => TicketDetailResponse) => {
    // A read that began before this write would put the old data back, so start it over.
    const isReading = queryClient.isFetching({ queryKey }) > 0;
    await queryClient.cancelQueries({ queryKey });
    queryClient.setQueryData<TicketDetailResponse>(queryKey, (prev) => prev && change(prev));
    if (isReading) {
      void queryClient.invalidateQueries({ queryKey });
    }
  };

  /** Tags have no version: when two changes cross, only a fresh read shows what was kept. */
  const refreshTags = () => {
    void queryClient.invalidateQueries({ queryKey });
    void queryClient.invalidateQueries({ queryKey: ["tickets"] });
  };

  const versionedWrite = async <T extends { readonly ticket: TicketRecord }>(
    send: (version: number | undefined) => Promise<T>,
    merge: (detail: TicketDetailResponse, result: T) => TicketDetailResponse = (detail) => detail,
  ): Promise<T> => {
    try {
      const result = await send(
        queryClient.getQueryData<TicketDetailResponse>(queryKey)?.ticket.version,
      );
      await updateCache((detail) => ({ ...merge(detail, result), ticket: result.ticket }));
      refreshLists();
      return result;
    } catch (error: unknown) {
      if (isVersionConflict(error)) {
        toast.error("Updated by a teammate — showing latest changes.");
        refreshLists();
        await queryClient.invalidateQueries({ queryKey, refetchType: "all" });
      }
      throw error;
    }
  };

  const update = useAppMutation({
    scope,
    mutationFn: async (patch: TicketPatch) => {
      const { ticket } = await versionedWrite((version) =>
        api<UpdateTicketResponse>(ticketPath, { method: "PATCH", body: { ...patch, version } }),
      );
      return ticket;
    },
    errorFallback: "Failed to update ticket.",
    onError: isVersionConflict,
  });

  const snooze = useAppMutation({
    scope,
    mutationFn: (input: SnoozeTicketInput) =>
      versionedWrite((version) =>
        api<UpdateTicketResponse>(`${ticketPath}/snooze`, {
          method: "POST",
          body: { ...input, version },
        }),
      ),
    success: "Ticket snoozed.",
    errorFallback: "Failed to snooze ticket.",
    onError: isVersionConflict,
  });

  const unsnooze = useAppMutation({
    scope,
    mutationFn: () =>
      versionedWrite((version) =>
        api<WakeTicketResponse>(
          `${ticketPath}/snooze${version === undefined ? "" : `?version=${version}`}`,
          { method: "DELETE" },
        ),
      ),
    success: "Ticket unsnoozed.",
    errorFallback: "Failed to unsnooze ticket.",
    onError: isVersionConflict,
  });

  const send = useAppMutation({
    scope,
    mutationKey: sendKey,
    mutationFn: (input: SendMessageInput) =>
      versionedWrite(
        (version) =>
          api<AddMessageResponse>(`${ticketPath}/messages`, {
            method: "POST",
            body: { ...input, version },
          }),
        (detail, { message }) => ({
          ...detail,
          messages: [...detail.messages.filter((m) => m.id !== message.id), message],
        }),
      ),
    // The response has no attachment records; the reloaded thread does.
    onSuccess: () => void queryClient.invalidateQueries({ queryKey }),
    errorFallback: "Failed to send message.",
    onError: isVersionConflict,
  });

  const addTag = useAppMutation({
    mutationFn: (input: AddTagInput) =>
      api<{ readonly tag: CustomerTagSummary }>(`${ticketPath}/tags`, {
        method: "POST",
        body: input,
      }),
    errorFallback: "Failed to add tag.",
    onSuccess: async ({ tag }) => {
      await updateCache((detail) => ({
        ...detail,
        tags: [...detail.tags.filter((t) => t.id !== tag.id), tag],
      }));
      refreshTags();
      void queryClient.invalidateQueries({ queryKey: ["tags"] });
    },
  });

  const removeTag = useAppMutation({
    mutationFn: (tagId: string) =>
      api(`${ticketPath}/tags/${encodePathSegment(tagId)}`, { method: "DELETE" }),
    errorFallback: "Failed to remove tag.",
    onSuccess: async (_result, tagId) => {
      await updateCache((detail) => ({
        ...detail,
        tags: detail.tags.filter((t) => t.id !== tagId),
      }));
      refreshTags();
    },
  });

  const deletion = useAppMutation({
    mutationFn: () =>
      api<EraseTicketResponse>(`/api/privacy/tickets/${encodePathSegment(ticketId)}`, {
        method: "DELETE",
      }),
    success: "Ticket permanently deleted.",
    errorFallback: "Failed to delete ticket.",
    onSuccess: () => {
      // Dropped from every cache before `onDeleted` navigates away, or the list would bring the
      // erased ticket back on screen until it is refetched (Spec 03 §3.5).
      queryClient.removeQueries({ queryKey });
      queryClient.setQueriesData<TicketListData>({ queryKey: ["tickets"] }, (data) =>
        withoutTicket(data, ticketId),
      );
      refreshLists();
      onDeleted?.(ticketId);
    },
  });

  const markRead = useCallback(async (): Promise<void> => {
    try {
      await api(`/api/operations/tickets/${encodePathSegment(ticketId)}/read`, { method: "POST" });
    } catch {
      // Best effort: it must not get in the way of reading the thread.
    }
  }, [ticketId]);

  return {
    data: query.data,
    isLoading: query.isLoading,
    error: query.error,
    refetch: query.refetch,
    updateTicket: update.mutateAsync,
    snoozeTicket: snooze.mutateAsync,
    isSnoozing: snooze.isPending,
    unsnoozeTicket: unsnooze.mutate,
    isUnsnoozing: unsnooze.isPending,
    addTag: addTag.mutateAsync,
    removeTag: removeTag.mutate,
    sendMessage: send.mutateAsync,
    // Counted across mounts: still true after leaving the ticket and coming back mid-send.
    isSendingMessage: useIsMutating({ mutationKey: sendKey }) > 0,
    deleteTicket: deletion.mutateAsync,
    isDeleting: deletion.isPending,
    markRead,
  };
}
