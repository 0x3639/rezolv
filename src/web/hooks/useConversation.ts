// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient, type InfiniteData } from "@tanstack/react-query";
import { useCallback, useRef } from "react";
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
  TicketPriority,
  TicketRecord,
  TicketStatus,
  UpdateTicketResponse,
  WakeTicketResponse,
} from "../types/api";

export interface TicketPatchPayload {
  readonly subject?: string;
  readonly status?: TicketStatus;
  readonly priority?: TicketPriority;
  readonly inboxId?: string | null;
  readonly assignedUserId?: string | null;
  readonly assignedTeamId?: string | null;
}

export interface SnoozeTicketInput {
  readonly until: number;
  readonly reason?: string | null;
}

export interface AddTagInput {
  readonly tagId?: string;
  readonly name?: string;
  readonly color?: string;
}

export interface SendMessageInput {
  readonly bodyText: string;
  readonly bodyHtml?: string | null;
  readonly bodyFormat: BodyFormat;
  readonly kind: MessageKind;
  readonly attachmentIds?: readonly string[];
  readonly status?: TicketStatus;
  readonly clientMessageId?: string;
  readonly sendEmail?: boolean;
}

export interface UseConversationOptions {
  readonly orgId: string | undefined;
  readonly ticketId: string | null;
  readonly onDeleted?: (deletedTicketId: string) => void;
}

export function conversationQueryKey(
  orgId: string | undefined,
  ticketId: string | null,
): readonly [string, string | undefined, string | null] {
  return ["conversation", orgId, ticketId] as const;
}

function createClientMessageId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `msg_${Date.now()}_${Math.random().toString(36).slice(2, 12)}`;
}

function getErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message;
  }
  return fallback;
}

function pruneTicketFromCacheData(data: unknown, ticketId: string): unknown {
  if (data === null || typeof data !== "object") {
    return data;
  }

  // InfiniteQuery cache shape: { pages: PaginatedResponse<TicketRecord>[], pageParams: unknown[] }
  if (
    "pages" in data &&
    Array.isArray((data as InfiniteData<PaginatedResponse<TicketRecord>>).pages)
  ) {
    const infinite = data as InfiniteData<PaginatedResponse<TicketRecord>>;
    return {
      ...infinite,
      pages: infinite.pages.map((page) => ({
        ...page,
        items: page.items.filter((item) => item.id !== ticketId),
      })),
    };
  }

  // Search or flat list cache shape: { items: TicketRecord[], total?: number, mode?: ... }
  if ("items" in data && Array.isArray((data as SearchTicketsResponse).items)) {
    const list = data as { items: readonly TicketRecord[]; total?: number };
    const filtered = list.items.filter((item) => item.id !== ticketId);
    if (filtered.length === list.items.length) {
      return data;
    }
    return {
      ...list,
      items: filtered,
      ...(typeof list.total === "number" ? { total: Math.max(0, list.total - 1) } : {}),
    };
  }

  return data;
}

export interface UseConversationResult {
  readonly data: TicketDetailResponse | undefined;
  readonly isLoading: boolean;
  readonly isFetching: boolean;
  readonly isError: boolean;
  readonly error: unknown;
  readonly refetch: () => Promise<unknown>;
  readonly updateTicket: (patch: TicketPatchPayload) => Promise<TicketRecord>;
  readonly isUpdating: boolean;
  readonly snoozeTicket: (input: SnoozeTicketInput) => Promise<TicketRecord>;
  readonly isSnoozing: boolean;
  readonly unsnoozeTicket: () => Promise<WakeTicketResponse>;
  readonly isUnsnoozing: boolean;
  readonly addTag: (input: AddTagInput) => Promise<CustomerTagSummary>;
  readonly removeTag: (tagId: string) => Promise<void>;
  readonly sendMessage: (input: SendMessageInput) => Promise<AddMessageResponse>;
  readonly isSendingMessage: boolean;
  readonly deleteTicket: () => Promise<EraseTicketResponse>;
  readonly isDeleting: boolean;
  readonly markRead: () => Promise<void>;
}

/**
 * Conversation data & concurrency-safe mutation hook (Spec 03 §3.5):
 * - Fetches `["conversation", orgId, ticketId]` via `GET /api/tickets/:id`.
 * - Serializes per-ticket versioned mutations (`PATCH`, `snooze`, `unsnooze`) so rapid edits
 *   chain cleanly (`v1 -> v2 -> v3`) without self-409 conflicts.
 * - On genuine teammate `409 ticket_version_conflict`, invalidates & reloads the conversation
 *   and displays an error toast.
 * - On `deleteTicket`, calls `DELETE /api/privacy/tickets/:id`, removes the conversation query
 *   cache AND prunes `["tickets"]` caches BEFORE invoking `onDeleted` (navigation to `/inbox`).
 */
export function useConversation({
  orgId,
  ticketId,
  onDeleted,
}: UseConversationOptions): UseConversationResult {
  const queryClient = useQueryClient();
  const toast = useToast();

  // Per-ticket sequential mutation chain & synchronously-updated version tracker
  const mutationQueuesRef = useRef<Map<string, Promise<unknown>>>(new Map());
  const latestVersionsRef = useRef<Map<string, number>>(new Map());

  const queryKey = conversationQueryKey(orgId, ticketId);

  const query = useQuery<TicketDetailResponse>({
    queryKey,
    enabled: Boolean(orgId && ticketId),
    queryFn: async ({ signal }) => {
      if (!ticketId) {
        throw new Error("Ticket ID is required.");
      }
      const detail = await api<TicketDetailResponse>(
        `/api/tickets/${encodePathSegment(ticketId)}`,
        {
          method: "GET",
          signal,
        },
      );
      const versionKey = `${orgId ?? ""}:${ticketId}`;
      latestVersionsRef.current.set(versionKey, detail.ticket.version);
      return detail;
    },
  });

  const enqueueTicketMutation = useCallback(
    <T>(
      targetTicketId: string,
      fn: (currentVersion: number | undefined) => Promise<T>,
    ): Promise<T> => {
      const queueKey = `${orgId ?? ""}:${targetTicketId}`;
      const prev = mutationQueuesRef.current.get(queueKey) ?? Promise.resolve();

      const run = prev
        .catch(() => undefined)
        .then(async () => {
          const cached = queryClient.getQueryData<TicketDetailResponse>(
            conversationQueryKey(orgId, targetTicketId),
          );
          const tracked = latestVersionsRef.current.get(queueKey);
          const cachedVersion = cached?.ticket.version;
          const resolvedVersion =
            tracked !== undefined && cachedVersion !== undefined
              ? Math.max(tracked, cachedVersion)
              : (tracked ?? cachedVersion);

          return fn(resolvedVersion);
        });

      const tail = run
        .catch(() => undefined)
        .finally(() => {
          if (mutationQueuesRef.current.get(queueKey) === tail) {
            mutationQueuesRef.current.delete(queueKey);
          }
        });
      mutationQueuesRef.current.set(queueKey, tail);
      return run;
    },
    [orgId, queryClient],
  );

  const applyUpdatedTicketToCache = useCallback(
    (targetTicketId: string, updatedTicket: TicketRecord) => {
      const queueKey = `${orgId ?? ""}:${targetTicketId}`;
      latestVersionsRef.current.set(queueKey, updatedTicket.version);
      queryClient.setQueryData<TicketDetailResponse>(
        conversationQueryKey(orgId, targetTicketId),
        (prev) => (prev ? { ...prev, ticket: updatedTicket } : prev),
      );
    },
    [orgId, queryClient],
  );

  const handleVersionConflict = useCallback(
    async (targetTicketId: string) => {
      const queueKey = `${orgId ?? ""}:${targetTicketId}`;
      latestVersionsRef.current.delete(queueKey);
      toast.error("Updated by a teammate — showing latest changes.");
      await Promise.all([
        queryClient.invalidateQueries({
          queryKey: conversationQueryKey(orgId, targetTicketId),
          refetchType: "all",
        }),
        queryClient.invalidateQueries({ queryKey: ["tickets"] }),
        queryClient.invalidateQueries({ queryKey: ["ticket-counts"] }),
      ]);
    },
    [orgId, queryClient, toast],
  );

  const updateMutation = useMutation<TicketRecord, unknown, TicketPatchPayload>({
    mutationFn: async (patch) => {
      if (!ticketId) {
        throw new Error("No ticket selected.");
      }
      const targetId = ticketId;
      return enqueueTicketMutation(targetId, async (version) => {
        try {
          const res = await api<UpdateTicketResponse>(
            `/api/tickets/${encodePathSegment(targetId)}`,
            {
              method: "PATCH",
              body: {
                ...patch,
                ...(version !== undefined ? { version } : {}),
              },
            },
          );
          applyUpdatedTicketToCache(targetId, res.ticket);
          return res.ticket;
        } catch (err: unknown) {
          if (
            err instanceof ApiError &&
            err.status === 409 &&
            err.code === "ticket_version_conflict"
          ) {
            await handleVersionConflict(targetId);
          } else {
            toast.error(getErrorMessage(err, "Failed to update ticket."));
          }
          throw err;
        }
      });
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["tickets"] });
      void queryClient.invalidateQueries({ queryKey: ["ticket-counts"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
    },
  });

  const snoozeMutation = useMutation<TicketRecord, unknown, SnoozeTicketInput>({
    mutationFn: async (input) => {
      if (!ticketId) {
        throw new Error("No ticket selected.");
      }
      const targetId = ticketId;
      return enqueueTicketMutation(targetId, async (version) => {
        try {
          const res = await api<UpdateTicketResponse>(
            `/api/tickets/${encodePathSegment(targetId)}/snooze`,
            {
              method: "POST",
              body: {
                until: input.until,
                ...(input.reason !== undefined ? { reason: input.reason } : {}),
                ...(version !== undefined ? { version } : {}),
              },
            },
          );
          applyUpdatedTicketToCache(targetId, res.ticket);
          return res.ticket;
        } catch (err: unknown) {
          if (
            err instanceof ApiError &&
            err.status === 409 &&
            err.code === "ticket_version_conflict"
          ) {
            await handleVersionConflict(targetId);
          } else {
            toast.error(getErrorMessage(err, "Failed to snooze ticket."));
          }
          throw err;
        }
      });
    },
    onSuccess: () => {
      toast.success("Ticket snoozed.");
      void queryClient.invalidateQueries({ queryKey: ["tickets"] });
      void queryClient.invalidateQueries({ queryKey: ["ticket-counts"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
    },
  });

  const unsnoozeMutation = useMutation<WakeTicketResponse, unknown, void>({
    mutationFn: async () => {
      if (!ticketId) {
        throw new Error("No ticket selected.");
      }
      const targetId = ticketId;
      return enqueueTicketMutation(targetId, async (version) => {
        try {
          const suffix = version !== undefined ? `?version=${version}` : "";
          const res = await api<WakeTicketResponse>(
            `/api/tickets/${encodePathSegment(targetId)}/snooze${suffix}`,
            {
              method: "DELETE",
            },
          );
          applyUpdatedTicketToCache(targetId, res.ticket);
          return res;
        } catch (err: unknown) {
          if (
            err instanceof ApiError &&
            err.status === 409 &&
            err.code === "ticket_version_conflict"
          ) {
            await handleVersionConflict(targetId);
          } else {
            toast.error(getErrorMessage(err, "Failed to unsnooze ticket."));
          }
          throw err;
        }
      });
    },
    onSuccess: () => {
      toast.success("Ticket unsnoozed.");
      void queryClient.invalidateQueries({ queryKey: ["tickets"] });
      void queryClient.invalidateQueries({ queryKey: ["ticket-counts"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
    },
  });

  const addTagMutation = useMutation<CustomerTagSummary, unknown, AddTagInput>({
    mutationFn: async (input) => {
      if (!ticketId) {
        throw new Error("No ticket selected.");
      }
      const targetId = ticketId;
      const res = await api<{ readonly ticketId: string; readonly tag: CustomerTagSummary }>(
        `/api/tickets/${encodePathSegment(targetId)}/tags`,
        {
          method: "POST",
          body: input,
        },
      );
      queryClient.setQueryData<TicketDetailResponse>(
        conversationQueryKey(orgId, targetId),
        (prev) => {
          if (!prev) {
            return prev;
          }
          if (prev.tags.some((t) => t.id === res.tag.id)) {
            return prev;
          }
          return {
            ...prev,
            tags: [...prev.tags, res.tag],
          };
        },
      );
      return res.tag;
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["conversation", orgId, ticketId] });
      void queryClient.invalidateQueries({ queryKey: ["tickets"] });
      void queryClient.invalidateQueries({ queryKey: ["tags"] });
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "Failed to add tag."));
    },
  });

  const removeTagMutation = useMutation<void, unknown, string>({
    mutationFn: async (tagId) => {
      if (!ticketId) {
        throw new Error("No ticket selected.");
      }
      const targetId = ticketId;
      await api(`/api/tickets/${encodePathSegment(targetId)}/tags/${encodePathSegment(tagId)}`, {
        method: "DELETE",
      });
      queryClient.setQueryData<TicketDetailResponse>(
        conversationQueryKey(orgId, targetId),
        (prev) =>
          prev
            ? {
                ...prev,
                tags: prev.tags.filter((t) => t.id !== tagId),
              }
            : prev,
      );
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["conversation", orgId, ticketId] });
      void queryClient.invalidateQueries({ queryKey: ["tickets"] });
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "Failed to remove tag."));
    },
  });

  const sendMessageMutation = useMutation<AddMessageResponse, unknown, SendMessageInput>({
    mutationFn: async (input) => {
      if (!ticketId) {
        throw new Error("No ticket selected.");
      }
      const targetId = ticketId;
      return enqueueTicketMutation(targetId, async (version) => {
        try {
          const res = await api<AddMessageResponse>(
            `/api/tickets/${encodePathSegment(targetId)}/messages`,
            {
              method: "POST",
              body: {
                bodyText: input.bodyText,
                bodyHtml: input.bodyFormat === "html" ? (input.bodyHtml ?? null) : null,
                bodyFormat: input.bodyFormat,
                kind: input.kind,
                clientMessageId: input.clientMessageId ?? createClientMessageId(),
                ...(input.attachmentIds && input.attachmentIds.length > 0
                  ? { attachmentIds: [...input.attachmentIds] }
                  : {}),
                ...(input.status ? { status: input.status } : {}),
                ...(input.sendEmail !== undefined ? { sendEmail: input.sendEmail } : {}),
                ...(version !== undefined ? { version } : {}),
              },
            },
          );

          const queueKey = `${orgId ?? ""}:${targetId}`;
          latestVersionsRef.current.set(queueKey, res.ticket.version);

          queryClient.setQueryData<TicketDetailResponse>(
            conversationQueryKey(orgId, targetId),
            (prev) => {
              if (!prev) {
                return prev;
              }
              const exists = prev.messages.some((m) => m.id === res.message.id);
              return {
                ...prev,
                ticket: res.ticket,
                messages: exists ? prev.messages : [...prev.messages, res.message],
              };
            },
          );
          return res;
        } catch (err: unknown) {
          if (
            err instanceof ApiError &&
            err.status === 409 &&
            err.code === "ticket_version_conflict"
          ) {
            await handleVersionConflict(targetId);
          } else {
            toast.error(getErrorMessage(err, "Failed to send message."));
          }
          throw err;
        }
      });
    },
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ["conversation", orgId, ticketId] });
      void queryClient.invalidateQueries({ queryKey: ["tickets"] });
      void queryClient.invalidateQueries({ queryKey: ["ticket-counts"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
    },
  });

  const deleteMutation = useMutation<EraseTicketResponse, unknown, void>({
    mutationFn: async () => {
      if (!ticketId) {
        throw new Error("No ticket selected.");
      }
      const targetId = ticketId;
      const res = await api<EraseTicketResponse>(
        `/api/privacy/tickets/${encodePathSegment(targetId)}`,
        {
          method: "DELETE",
        },
      );

      // CRITICAL (Spec 03 §3.5): Remove conversation cache AND prune `["tickets"]` caches
      // BEFORE calling onDeleted/navigating so desktop auto-selection never resurrects the ticket!
      const queueKey = `${orgId ?? ""}:${targetId}`;
      latestVersionsRef.current.delete(queueKey);
      queryClient.removeQueries({ queryKey: conversationQueryKey(orgId, targetId) });
      queryClient.removeQueries({ queryKey: ["conversation", targetId] });
      queryClient.setQueriesData({ queryKey: ["tickets"] }, (oldData) =>
        pruneTicketFromCacheData(oldData, targetId),
      );

      void queryClient.invalidateQueries({ queryKey: ["tickets"] });
      void queryClient.invalidateQueries({ queryKey: ["ticket-counts"] });
      void queryClient.invalidateQueries({ queryKey: ["dashboard"] });

      toast.success("Ticket permanently deleted.");
      onDeleted?.(targetId);
      return res;
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "Failed to delete ticket."));
    },
  });

  const markRead = useCallback(async (): Promise<void> => {
    if (!ticketId) {
      return;
    }
    try {
      await api(`/api/operations/tickets/${encodePathSegment(ticketId)}/read`, {
        method: "POST",
      });
    } catch {
      // Marking read is best-effort and should not block reading the thread.
    }
  }, [ticketId]);

  return {
    data: query.data,
    isLoading: query.isLoading,
    isFetching: query.isFetching,
    isError: query.isError,
    error: query.error,
    refetch: query.refetch,
    updateTicket: updateMutation.mutateAsync,
    isUpdating: updateMutation.isPending,
    snoozeTicket: snoozeMutation.mutateAsync,
    isSnoozing: snoozeMutation.isPending,
    unsnoozeTicket: unsnoozeMutation.mutateAsync,
    isUnsnoozing: unsnoozeMutation.isPending,
    addTag: addTagMutation.mutateAsync,
    removeTag: removeTagMutation.mutateAsync,
    sendMessage: sendMessageMutation.mutateAsync,
    isSendingMessage: sendMessageMutation.isPending,
    deleteTicket: deleteMutation.mutateAsync,
    isDeleting: deleteMutation.isPending,
    markRead,
  };
}
