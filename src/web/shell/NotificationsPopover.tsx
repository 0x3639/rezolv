// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bell, Check, CheckCheck } from "lucide-react";
import { useRef, useState, type KeyboardEvent, type ReactElement } from "react";
import { Link } from "react-router";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { QueryError } from "../components/ui/ErrorState";
import { Popover, PopoverContent, PopoverTrigger } from "../components/ui/Popover";
import { SkeletonLines } from "../components/ui/Skeleton";
import { api, encodePathSegment } from "../lib/api";
import { formatRelativeTime } from "../lib/format";
import { useAuth } from "../providers/AuthProvider";
import { useToast } from "../providers/ToastProvider";
import type { NotificationsListResponse } from "../types/api";

/**
 * Marks one notification read, or all of them when no id is given, updating the unread badge
 * before the server answers and restoring it if the request fails.
 */
function useMarkRead(orgId: string | undefined) {
  const queryClient = useQueryClient();
  const toast = useToast();
  const queryKey = ["notifications", orgId];

  return useMutation({
    mutationFn: (id: string | null) =>
      api(`/api/operations/notifications/${id ? `${encodePathSegment(id)}/read` : "read-all"}`, {
        method: "POST",
      }),
    onMutate: async (id) => {
      await queryClient.cancelQueries({ queryKey });
      const previous = queryClient.getQueryData<NotificationsListResponse>(queryKey);
      if (previous) {
        const now = Date.now();
        const marks = (item: NotificationsListResponse["items"][number]) =>
          item.readAt === null && (id === null || item.id === id);
        queryClient.setQueryData<NotificationsListResponse>(queryKey, {
          ...previous,
          items: previous.items.map((item) => (marks(item) ? { ...item, readAt: now } : item)),
          // The server counts beyond the 30 listed here, so "all" sets 0 instead of subtracting.
          unreadCount:
            id === null
              ? 0
              : Math.max(0, previous.unreadCount - previous.items.filter(marks).length),
        });
      }
      return { previous };
    },
    onError: (_error, id, context) => {
      queryClient.setQueryData(queryKey, context?.previous);
      toast.error(
        id === null
          ? "Could not mark all notifications as read."
          : "Could not mark notification as read.",
      );
    },
    onSettled: () => void queryClient.invalidateQueries({ queryKey }),
  });
}

export function NotificationsPopover(): ReactElement {
  const { session } = useAuth();
  const orgId = session?.organization.id;
  const [open, setOpen] = useState(false);
  const listRef = useRef<HTMLUListElement>(null);
  const markRead = useMarkRead(orgId);

  const notificationsQuery = useQuery({
    queryKey: ["notifications", orgId],
    queryFn: ({ signal }) =>
      api<NotificationsListResponse>("/api/operations/notifications?limit=30", { signal }),
    enabled: Boolean(orgId),
    refetchInterval: 30_000,
  });

  const unreadCount = notificationsQuery.data?.unreadCount ?? 0;
  const items = notificationsQuery.data?.items ?? [];

  const handleLinkKeyDown = (event: KeyboardEvent<HTMLAnchorElement>): void => {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") {
      return;
    }
    event.preventDefault();
    const links = Array.from(
      listRef.current?.querySelectorAll<HTMLElement>("[data-notification-link]") ?? [],
    );
    const step = event.key === "ArrowDown" ? 1 : -1;
    links.at((links.indexOf(event.currentTarget) + step) % links.length)?.focus();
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
            disabled={unreadCount === 0 || markRead.isPending}
            onClick={() => markRead.mutate(null)}
          >
            <CheckCheck size={14} aria-hidden="true" />
            Mark all read
          </Button>
        </div>

        {notificationsQuery.isLoading ? (
          <SkeletonLines lines={3} />
        ) : notificationsQuery.isError ? (
          <QueryError title="Could not load notifications" query={notificationsQuery} />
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
                        markRead.mutate(item.id);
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
                      disabled={markRead.isPending}
                      onClick={() => markRead.mutate(item.id)}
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
