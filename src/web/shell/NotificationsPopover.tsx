// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell, Check, CheckCheck } from "lucide-react";
import { useRef, useState, type KeyboardEvent, type ReactElement } from "react";
import { Link } from "react-router";
import {
  Badge,
  Button,
  ErrorState,
  Popover,
  PopoverContent,
  PopoverTrigger,
  SkeletonLines,
} from "../components/ui";
import { api, encodePathSegment, formatRelativeTime, queryKeys } from "../lib";
import { useAuth, useToast } from "../providers";
import type { NotificationsListResponse, OkResponse } from "../types/api";

interface OptimisticNotificationsContext {
  readonly previous?: NotificationsListResponse;
}

export function NotificationsPopover(): ReactElement {
  const { session } = useAuth();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const listRef = useRef<HTMLUListElement>(null);

  const orgId = session?.organization.id ?? "";

  const notificationsQuery = useQuery({
    queryKey: queryKeys.notifications(orgId),
    queryFn: ({ signal }) =>
      api<NotificationsListResponse>("/api/operations/notifications?limit=30", { signal }),
    enabled: Boolean(orgId),
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
  });

  const markReadMutation = useMutation<OkResponse, Error, string, OptimisticNotificationsContext>({
    mutationFn: (notificationId: string) =>
      api<OkResponse>(`/api/operations/notifications/${encodePathSegment(notificationId)}/read`, {
        method: "POST",
      }),
    onMutate: async (notificationId) => {
      if (!orgId) {
        return {};
      }
      const key = queryKeys.notifications(orgId);
      await queryClient.cancelQueries({ queryKey: key });
      const previous = queryClient.getQueryData<NotificationsListResponse>(key);
      if (previous) {
        const now = Date.now();
        let decremented = 0;
        const nextItems = previous.items.map((item) => {
          if (item.id === notificationId && item.readAt === null) {
            decremented = 1;
            return { ...item, readAt: now };
          }
          return item;
        });
        queryClient.setQueryData<NotificationsListResponse>(key, {
          ...previous,
          items: nextItems,
          unreadCount: Math.max(0, previous.unreadCount - decremented),
        });
      }
      return { previous };
    },
    onError: (_err, _notificationId, context) => {
      if (orgId && context?.previous) {
        queryClient.setQueryData(queryKeys.notifications(orgId), context.previous);
      }
      toast.error("Could not mark notification as read.");
    },
    onSettled: () => {
      if (orgId) {
        void queryClient.invalidateQueries({ queryKey: queryKeys.notifications(orgId) });
      }
    },
  });

  const markAllReadMutation = useMutation<
    OkResponse & { readonly updatedCount?: number },
    Error,
    void,
    OptimisticNotificationsContext
  >({
    mutationFn: () =>
      api<OkResponse & { readonly updatedCount?: number }>(
        "/api/operations/notifications/read-all",
        {
          method: "POST",
        },
      ),
    onMutate: async () => {
      if (!orgId) {
        return {};
      }
      const key = queryKeys.notifications(orgId);
      await queryClient.cancelQueries({ queryKey: key });
      const previous = queryClient.getQueryData<NotificationsListResponse>(key);
      if (previous) {
        const now = Date.now();
        queryClient.setQueryData<NotificationsListResponse>(key, {
          ...previous,
          unreadCount: 0,
          items: previous.items.map((item) =>
            item.readAt === null ? { ...item, readAt: now } : item,
          ),
        });
      }
      return { previous };
    },
    onError: (_err, _vars, context) => {
      if (orgId && context?.previous) {
        queryClient.setQueryData(queryKeys.notifications(orgId), context.previous);
      }
      toast.error("Could not mark all notifications as read.");
    },
    onSettled: () => {
      if (orgId) {
        void queryClient.invalidateQueries({ queryKey: queryKeys.notifications(orgId) });
      }
    },
  });

  const unreadCount = notificationsQuery.data?.unreadCount ?? 0;
  const items = notificationsQuery.data?.items ?? [];

  const handleLinkKeyDown = (event: KeyboardEvent<HTMLAnchorElement>): void => {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") {
      return;
    }
    const listEl = listRef.current;
    if (!listEl) {
      return;
    }
    const links = Array.from(listEl.querySelectorAll<HTMLElement>("[data-notification-link]"));
    if (links.length === 0) {
      return;
    }
    const activeIdx = links.indexOf(event.currentTarget);
    event.preventDefault();
    const nextIdx =
      event.key === "ArrowDown"
        ? activeIdx < 0
          ? 0
          : (activeIdx + 1) % links.length
        : activeIdx <= 0
          ? links.length - 1
          : activeIdx - 1;
    links[nextIdx]?.focus();
  };

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button
          type="button"
          className="rail-dock-btn"
          aria-label={unreadCount > 0 ? `Notifications (${unreadCount} unread)` : "Notifications"}
        >
          <Bell size={16} aria-hidden="true" />
          {unreadCount > 0 ? (
            <span
              data-testid="notifications-unread-badge"
              aria-hidden="true"
              style={{
                position: "absolute",
                top: "1px",
                right: "1px",
                minWidth: "16px",
                height: "16px",
                padding: "0 4px",
                borderRadius: "9999px",
                backgroundColor: "var(--danger-bg)",
                color: "var(--danger-fg)",
                fontSize: "0.6875rem",
                fontWeight: 700,
                lineHeight: "16px",
                textAlign: "center",
                fontVariantNumeric: "tabular-nums",
              }}
            >
              {unreadCount > 99 ? "99+" : unreadCount}
            </span>
          ) : null}
        </button>
      </PopoverTrigger>
      <PopoverContent align="start" side="top" style={{ width: "340px", padding: "12px" }}>
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "8px",
            paddingBottom: "8px",
            borderBottom: "1px solid var(--border-subtle)",
            marginBottom: "8px",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
            <span style={{ fontSize: "var(--text-ui)", fontWeight: 700 }}>Notifications</span>
            <Badge
              tone={unreadCount > 0 ? "blue" : "neutral"}
              style={{ fontVariantNumeric: "tabular-nums" }}
            >
              {unreadCount}
            </Badge>
          </div>
          <Button
            variant="ghost"
            size="sm"
            disabled={unreadCount === 0 || markAllReadMutation.isPending}
            onClick={() => markAllReadMutation.mutate()}
          >
            <CheckCheck size={14} aria-hidden="true" />
            Mark all read
          </Button>
        </div>

        {notificationsQuery.isLoading ? (
          <SkeletonLines lines={3} />
        ) : notificationsQuery.isError ? (
          <ErrorState
            title="Could not load notifications"
            error={notificationsQuery.error}
            onRetry={() => void notificationsQuery.refetch()}
          />
        ) : items.length === 0 ? (
          <p
            style={{
              margin: "12px 0",
              textAlign: "center",
              fontSize: "var(--text-ui)",
              color: "var(--fg-secondary)",
            }}
          >
            You are all caught up.
          </p>
        ) : (
          <ul
            ref={listRef}
            style={{
              listStyle: "none",
              margin: 0,
              padding: 0,
              maxHeight: "320px",
              overflowY: "auto",
              display: "flex",
              flexDirection: "column",
              gap: "4px",
            }}
          >
            {items.map((item) => {
              const isUnread = item.readAt === null;
              return (
                <li
                  key={item.id}
                  style={{
                    display: "flex",
                    alignItems: "flex-start",
                    gap: "6px",
                    padding: "6px 8px",
                    borderRadius: "var(--radius-sm)",
                    backgroundColor: isUnread ? "var(--badge-blue-bg)" : "transparent",
                  }}
                >
                  <Link
                    to={`/inbox/${encodePathSegment(item.ticketId)}`}
                    data-notification-link="true"
                    onKeyDown={handleLinkKeyDown}
                    onClick={() => {
                      if (isUnread) {
                        markReadMutation.mutate(item.id);
                      }
                      setOpen(false);
                    }}
                    style={{
                      flex: 1,
                      minWidth: 0,
                      display: "flex",
                      flexDirection: "column",
                      gap: "2px",
                      color: "var(--fg-primary)",
                      textDecoration: "none",
                      fontSize: "var(--text-ui)",
                    }}
                  >
                    <span style={{ fontWeight: isUnread ? 700 : 400 }}>
                      {isUnread ? <span className="sr-only">Unread: </span> : null}
                      {item.title}
                    </span>
                    <span
                      style={{
                        fontSize: "var(--text-meta)",
                        color: "var(--fg-muted)",
                        fontVariantNumeric: "tabular-nums",
                      }}
                    >
                      {formatRelativeTime(item.createdAt)}
                    </span>
                  </Link>
                  {isUnread ? (
                    <button
                      type="button"
                      className="btn btn--ghost btn--icon"
                      aria-label={`Mark "${item.title}" as read`}
                      disabled={markReadMutation.isPending}
                      onClick={() => markReadMutation.mutate(item.id)}
                    >
                      <Check size={14} aria-hidden="true" />
                    </button>
                  ) : null}
                </li>
              );
            })}
          </ul>
        )}
      </PopoverContent>
    </Popover>
  );
}
