// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import {
  BarChart3,
  BookOpen,
  Inbox,
  LayoutDashboard,
  Lock,
  LogOut,
  Moon,
  Plus,
  Search,
  Settings,
  ShieldCheck,
  Sun,
  UserCog,
  Users,
  Zap,
} from "lucide-react";
import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useState,
  type KeyboardEvent,
  type ReactElement,
  type ReactNode,
} from "react";
import { useNavigate } from "react-router";
import { Modal, StatusDot } from "../components/ui";
import { api, cn, encodePathSegment } from "../lib";
import { useAuth, useTheme } from "../providers";
import type { SearchEncryptionMode, SearchTicketsResponse } from "../types/api";

export interface CommandPaletteProps {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
}

interface PaletteItem {
  readonly id: string;
  readonly group: "Tickets" | "Navigate" | "Actions";
  readonly label: string;
  readonly subtitle?: string;
  readonly shortcut?: string;
  readonly icon: ReactNode;
  readonly keywords: string;
  readonly onSelect: () => void;
}

const SEARCH_MODE_META: Readonly<
  Record<
    SearchEncryptionMode,
    { readonly pillClass: string; readonly label: string; readonly hint: string }
  >
> = {
  blind_tokens: {
    pillClass: "search-mode-pill--encrypted",
    label: "Encrypted word search",
    hint: "Encrypted exact-word search · ticket # or email",
  },
  metadata_only: {
    pillClass: "search-mode-pill--strict",
    label: "Strict metadata search",
    hint: "Strict encryption · search by ticket # or exact email",
  },
  plaintext_fts: {
    pillClass: "search-mode-pill--plaintext",
    label: "Plaintext FTS",
    hint: "Full-text search (plaintext index)",
  },
};

export function CommandPalette({ open, onOpenChange }: CommandPaletteProps): ReactElement {
  const { session, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();

  const [query, setQuery] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);

  const inputId = useId();
  const listboxId = useId();
  const orgId = session?.organization.id ?? "";

  useEffect(() => {
    const trimmed = query.trim();
    const timer = setTimeout(() => {
      setDebouncedQuery(trimmed);
    }, 200);
    return () => {
      clearTimeout(timer);
    };
  }, [query]);

  const searchQuery = useQuery({
    queryKey: ["command-search", orgId, debouncedQuery],
    queryFn: ({ signal }) =>
      api<SearchTicketsResponse>(`/api/search?q=${encodeURIComponent(debouncedQuery)}&limit=10`, {
        signal,
      }),
    enabled: open && debouncedQuery.length > 0 && Boolean(orgId),
    staleTime: 10_000,
  });

  const handleOpenChange = useCallback(
    (nextOpen: boolean): void => {
      if (!nextOpen) {
        setQuery("");
        setDebouncedQuery("");
        setActiveIndex(0);
      }
      onOpenChange(nextOpen);
    },
    [onOpenChange],
  );

  const staticItems = useMemo<readonly PaletteItem[]>(() => {
    const go = (path: string) => () => {
      handleOpenChange(false);
      navigate(path);
    };

    const items: PaletteItem[] = [
      {
        id: "nav-inbox",
        group: "Navigate",
        label: "Inbox",
        subtitle: "Shared support queue",
        shortcut: "G I",
        icon: <Inbox size={15} aria-hidden="true" />,
        keywords: "inbox tickets queue triage",
        onSelect: go("/inbox"),
      },
      {
        id: "nav-dashboard",
        group: "Navigate",
        label: "Dashboard",
        subtitle: "Workspace KPIs and activity",
        shortcut: "G D",
        icon: <LayoutDashboard size={15} aria-hidden="true" />,
        keywords: "dashboard overview kpi metrics",
        onSelect: go("/dashboard"),
      },
      {
        id: "nav-customers",
        group: "Navigate",
        label: "Customers",
        subtitle: "Customer directory and identities",
        shortcut: "G C",
        icon: <Users size={15} aria-hidden="true" />,
        keywords: "customers contacts directory people",
        onSelect: go("/customers"),
      },
      {
        id: "nav-automations",
        group: "Navigate",
        label: "Automations",
        subtitle: "Ticket routing rules",
        shortcut: "G A",
        icon: <Zap size={15} aria-hidden="true" />,
        keywords: "automations rules workflows routing",
        onSelect: go("/automations"),
      },
      {
        id: "nav-kb",
        group: "Navigate",
        label: "Knowledge Base",
        subtitle: "Help Center articles",
        shortcut: "G K",
        icon: <BookOpen size={15} aria-hidden="true" />,
        keywords: "knowledge base kb docs help center articles",
        onSelect: go("/knowledge-base"),
      },
      {
        id: "nav-reports",
        group: "Navigate",
        label: "Reports",
        subtitle: "Volume, SLA, and CSAT",
        shortcut: "G R",
        icon: <BarChart3 size={15} aria-hidden="true" />,
        keywords: "reports analytics sla csat export csv",
        onSelect: go("/reports"),
      },
      {
        id: "nav-team",
        group: "Navigate",
        label: "Team",
        subtitle: "Members, roles, and invitations",
        shortcut: "G T",
        icon: <UserCog size={15} aria-hidden="true" />,
        keywords: "team members agents admins invites",
        onSelect: go("/team"),
      },
      {
        id: "nav-settings",
        group: "Navigate",
        label: "Settings",
        subtitle: "Workspace, encryption, and mail",
        shortcut: "G S",
        icon: <Settings size={15} aria-hidden="true" />,
        keywords: "settings configuration encryption fle mail webhooks api keys",
        onSelect: go("/settings"),
      },
      {
        id: "action-new-ticket",
        group: "Actions",
        label: "New Ticket",
        subtitle: "Create a support conversation",
        icon: <Plus size={15} aria-hidden="true" />,
        keywords: "new create ticket compose",
        onSelect: go("/inbox?compose=new"),
      },
      {
        id: "action-theme",
        group: "Actions",
        label: theme === "dark" ? "Switch to Light Theme" : "Switch to Dark Theme",
        subtitle: `Current: ${theme}`,
        icon:
          theme === "dark" ? (
            <Sun size={15} aria-hidden="true" />
          ) : (
            <Moon size={15} aria-hidden="true" />
          ),
        keywords: "theme dark light appearance mode",
        onSelect: () => {
          toggleTheme();
          handleOpenChange(false);
        },
      },
      {
        id: "action-logout",
        group: "Actions",
        label: "Sign Out",
        subtitle: session?.user.email ?? "",
        icon: <LogOut size={15} aria-hidden="true" />,
        keywords: "sign out log out logout exit",
        onSelect: () => {
          handleOpenChange(false);
          void logout().then(() => {
            navigate("/login", { replace: true });
          });
        },
      },
    ];

    return items;
  }, [handleOpenChange, logout, navigate, session?.user.email, theme, toggleTheme]);

  const items = useMemo<readonly PaletteItem[]>(() => {
    const needle = query.trim().toLowerCase();
    const filteredStatic =
      needle.length === 0
        ? staticItems
        : staticItems.filter(
            (item) =>
              item.label.toLowerCase().includes(needle) ||
              item.keywords.includes(needle) ||
              (item.subtitle?.toLowerCase().includes(needle) ?? false),
          );

    if (debouncedQuery.length === 0) {
      return filteredStatic;
    }

    const ticketItems: PaletteItem[] = (searchQuery.data?.items ?? []).map((ticket) => ({
      id: `ticket-${ticket.id}`,
      group: "Tickets",
      label: `#${ticket.number} ${ticket.subject}`,
      subtitle: `${ticket.status.replace("_", " ")} · ${ticket.priority}`,
      icon: <StatusDot status={ticket.status} compact />,
      keywords: `${ticket.number} ${ticket.subject}`,
      onSelect: () => {
        handleOpenChange(false);
        navigate(`/inbox/${encodePathSegment(ticket.id)}`);
      },
    }));

    return [...ticketItems, ...filteredStatic];
  }, [debouncedQuery, handleOpenChange, navigate, query, searchQuery.data?.items, staticItems]);

  const safeActiveIndex = items.length === 0 ? -1 : Math.min(activeIndex, items.length - 1);
  const activeItem = safeActiveIndex >= 0 ? items[safeActiveIndex] : undefined;

  const searchMode: SearchEncryptionMode =
    searchQuery.data?.mode ?? session?.searchEncryptionMode ?? "blind_tokens";
  const modeMeta = SEARCH_MODE_META[searchMode];

  const handleInputKeyDown = (event: KeyboardEvent<HTMLInputElement>): void => {
    if (items.length === 0) {
      return;
    }
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActiveIndex((prev) => (prev + 1) % items.length);
      return;
    }
    if (event.key === "ArrowUp") {
      event.preventDefault();
      setActiveIndex((prev) => (prev - 1 + items.length) % items.length);
      return;
    }
    if (event.key === "Home") {
      event.preventDefault();
      setActiveIndex(0);
      return;
    }
    if (event.key === "End") {
      event.preventDefault();
      setActiveIndex(items.length - 1);
      return;
    }
    if (event.key === "Enter" && activeItem) {
      event.preventDefault();
      activeItem.onSelect();
    }
  };

  return (
    <Modal
      open={open}
      onOpenChange={handleOpenChange}
      title="Command Palette"
      description="Jump to a workspace view, run an action, or search tickets."
      contentClassName="command-dialog"
      footer={
        <div
          className="command-footer"
          style={{ width: "100%", borderTop: 0, padding: 0, backgroundColor: "transparent" }}
        >
          <span>
            {session ? `${session.user.name} · ${session.user.email}` : "Rezolv workspace"}
          </span>
          <span>↑↓ Navigate · ↵ Open · Esc Close</span>
        </div>
      }
    >
      <div
        className="command-header"
        style={{
          marginInline: "calc(var(--space-5) * -1)",
          marginTop: "calc(var(--space-4) * -1)",
        }}
      >
        <Search size={16} aria-hidden="true" style={{ color: "var(--fg-muted)", flexShrink: 0 }} />
        <label htmlFor={inputId} className="sr-only">
          Search commands and tickets
        </label>
        <input
          id={inputId}
          type="text"
          role="combobox"
          data-autofocus="true"
          className="command-input"
          placeholder="Jump to a view or search tickets…"
          value={query}
          aria-expanded={true}
          aria-autocomplete="list"
          aria-controls={listboxId}
          aria-activedescendant={activeItem ? `command-option-${activeItem.id}` : undefined}
          onChange={(event) => {
            setQuery(event.target.value);
            setActiveIndex(0);
          }}
          onKeyDown={handleInputKeyDown}
        />
      </div>

      <div className="command-mode-strip" style={{ marginInline: "calc(var(--space-5) * -1)" }}>
        <span className={cn("search-mode-pill", modeMeta.pillClass)}>
          {searchMode === "metadata_only" ? (
            <ShieldCheck size={12} aria-hidden="true" />
          ) : (
            <Lock size={12} aria-hidden="true" />
          )}
          {modeMeta.label}
        </span>
        <span>{modeMeta.hint}</span>
      </div>

      <div
        id={listboxId}
        role="listbox"
        aria-label="Commands and search results"
        className="command-list"
        style={{ marginInline: "calc(var(--space-5) * -1)", paddingInline: "var(--space-3)" }}
      >
        {debouncedQuery.length > 0 && searchQuery.isFetching ? (
          <div
            style={{
              padding: "8px 12px",
              fontSize: "var(--text-meta)",
              color: "var(--fg-muted)",
            }}
          >
            Searching tickets…
          </div>
        ) : null}

        {items.length === 0 ? (
          <div
            style={{
              padding: "16px 12px",
              textAlign: "center",
              fontSize: "var(--text-ui)",
              color: "var(--fg-secondary)",
            }}
          >
            No matching commands or tickets found.
          </div>
        ) : (
          items.map((item, idx) => {
            const isSelected = idx === safeActiveIndex;
            return (
              <div
                key={item.id}
                id={`command-option-${item.id}`}
                role="option"
                tabIndex={-1}
                aria-selected={isSelected}
                data-highlighted={isSelected ? "" : undefined}
                className="command-item"
                onMouseEnter={() => setActiveIndex(idx)}
                onClick={item.onSelect}
                onKeyDown={(event) => {
                  if (event.key === "Enter" || event.key === " ") {
                    event.preventDefault();
                    item.onSelect();
                  }
                }}
              >
                <span style={{ display: "flex", alignItems: "center", gap: "10px", minWidth: 0 }}>
                  {item.icon}
                  <span
                    style={{
                      display: "flex",
                      flexDirection: "column",
                      minWidth: 0,
                    }}
                  >
                    <span
                      style={{
                        fontWeight: 700,
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {item.label}
                    </span>
                    {item.subtitle ? (
                      <span
                        style={{
                          fontSize: "var(--text-meta)",
                          color: "var(--fg-muted)",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {item.subtitle}
                      </span>
                    ) : null}
                  </span>
                </span>
                {item.shortcut ? (
                  <kbd aria-hidden="true">{item.shortcut}</kbd>
                ) : (
                  <span style={{ fontSize: "var(--text-meta)", color: "var(--fg-muted)" }}>
                    {item.group}
                  </span>
                )}
              </div>
            );
          })
        )}
      </div>
    </Modal>
  );
}
