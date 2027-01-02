// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { Lock, LogOut, Moon, Plus, Search, ShieldCheck, Sun } from "lucide-react";
import { useId, useState, type KeyboardEvent, type ReactElement, type ReactNode } from "react";
import { useNavigate } from "react-router";
import { StatusDot } from "../components/ui/Badge";
import { Modal } from "../components/ui/Dialog";
import { useDebouncedValue } from "../hooks/useDebouncedValue";
import { api, encodePathSegment } from "../lib/api";
import { cn } from "../lib/cn";
import { SEARCH_MODE_META } from "../lib/labels";
import { useAuth } from "../providers/AuthProvider";
import { useTheme } from "../providers/ThemeProvider";
import type { SearchTicketsResponse } from "../types/api";
import { NAV_ITEMS } from "./navigation";

interface CommandPaletteProps {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
}

interface PaletteItem {
  readonly id: string;
  readonly label: string;
  readonly subtitle: string;
  /** Right-hand hint: the `G` chord of a page, otherwise the kind of entry. */
  readonly hint: ReactNode;
  readonly icon: ReactNode;
  readonly keywords: string;
  readonly onSelect: () => void;
}

const SEARCH_DEBOUNCE_MS = 200;

export function CommandPalette({ open, onOpenChange }: CommandPaletteProps): ReactElement {
  const { session, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();

  const [query, setQuery] = useState("");
  // Tracked by id: ticket results arrive above the commands and would shift an index.
  const [activeId, setActiveId] = useState<string | null>(null);

  const inputId = useId();
  const listboxId = useId();
  const orgId = session?.organization.id;

  const needle = query.trim();
  const debouncedNeedle = useDebouncedValue(needle, SEARCH_DEBOUNCE_MS);
  const searchesTickets = open && needle.length > 0 && debouncedNeedle.length > 0;
  const searchQuery = useQuery({
    queryKey: ["command-search", orgId, debouncedNeedle],
    queryFn: ({ signal }) =>
      api<SearchTicketsResponse>(`/api/search?q=${encodeURIComponent(debouncedNeedle)}&limit=10`, {
        signal,
      }),
    enabled: searchesTickets && Boolean(orgId),
    staleTime: 10_000,
  });

  const changeQuery = (next: string): void => {
    setQuery(next);
    setActiveId(null);
  };

  const handleOpenChange = (nextOpen: boolean): void => {
    if (!nextOpen) {
      changeQuery("");
    }
    onOpenChange(nextOpen);
  };

  const go = (path: string) => () => {
    handleOpenChange(false);
    void navigate(path);
  };

  const ThemeIcon = theme === "dark" ? Sun : Moon;
  const actionHint = <PaletteHint>Actions</PaletteHint>;
  const commands: readonly PaletteItem[] = [
    ...NAV_ITEMS.map(({ to, label, subtitle, keywords, chordKey, Icon }) => ({
      id: `nav-${to.slice(1)}`,
      label,
      subtitle,
      keywords,
      hint: <kbd aria-hidden="true">{`G ${chordKey.toUpperCase()}`}</kbd>,
      icon: <Icon size={15} aria-hidden="true" />,
      onSelect: go(to),
    })),
    {
      id: "action-new-ticket",
      label: "New Ticket",
      subtitle: "Create a support conversation",
      keywords: "new create ticket compose",
      hint: actionHint,
      icon: <Plus size={15} aria-hidden="true" />,
      onSelect: go("/inbox?compose=new"),
    },
    {
      id: "action-theme",
      label: theme === "dark" ? "Switch to Light Theme" : "Switch to Dark Theme",
      subtitle: `Current: ${theme}`,
      keywords: "theme dark light appearance mode",
      hint: actionHint,
      icon: <ThemeIcon size={15} aria-hidden="true" />,
      onSelect: () => {
        toggleTheme();
        handleOpenChange(false);
      },
    },
    {
      id: "action-logout",
      label: "Sign Out",
      subtitle: session?.user.email ?? "",
      keywords: "sign out log out logout exit",
      hint: actionHint,
      icon: <LogOut size={15} aria-hidden="true" />,
      onSelect: () => {
        handleOpenChange(false);
        void logout().then(() => navigate("/login", { replace: true }));
      },
    },
  ];

  const lowerNeedle = needle.toLowerCase();
  const matchingCommands = commands.filter((item) =>
    `${item.label}\n${item.subtitle}\n${item.keywords}`.toLowerCase().includes(lowerNeedle),
  );
  const ticketItems: readonly PaletteItem[] = (
    searchesTickets ? (searchQuery.data?.items ?? []) : []
  ).map((ticket) => ({
    id: `ticket-${ticket.id}`,
    label: `#${ticket.number} ${ticket.subject}`,
    subtitle: `${ticket.status.replace("_", " ")} · ${ticket.priority}`,
    keywords: "",
    hint: <PaletteHint>Tickets</PaletteHint>,
    icon: <StatusDot status={ticket.status} compact />,
    onSelect: go(`/inbox/${encodePathSegment(ticket.id)}`),
  }));
  const items = [...ticketItems, ...matchingCommands];

  // Until the user moves the highlight it stays on the best command, so that results arriving
  // just before Enter cannot change what Enter opens.
  const activeItem =
    items.find((item) => item.id === activeId) ?? matchingCommands[0] ?? ticketItems[0];

  const searchMode = searchQuery.data?.mode ?? session?.searchEncryptionMode ?? "blind_tokens";
  const modeMeta = SEARCH_MODE_META[searchMode];
  const ModeIcon = searchMode === "metadata_only" ? ShieldCheck : Lock;

  const handleInputKeyDown = (event: KeyboardEvent<HTMLInputElement>): void => {
    if (!activeItem) {
      return;
    }
    const activeIndex = items.indexOf(activeItem);
    const targetIndex = {
      ArrowDown: (activeIndex + 1) % items.length,
      ArrowUp: activeIndex - 1,
      Home: 0,
      End: -1,
    }[event.key];
    if (targetIndex !== undefined) {
      event.preventDefault();
      setActiveId(items.at(targetIndex)?.id ?? null);
    } else if (event.key === "Enter") {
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
          onChange={(event) => changeQuery(event.target.value)}
          onKeyDown={handleInputKeyDown}
        />
      </div>

      <div className="command-mode-strip" style={{ marginInline: "calc(var(--space-5) * -1)" }}>
        <span className={cn("search-mode-pill", `search-mode-pill--${modeMeta.variant}`)}>
          <ModeIcon size={12} aria-hidden="true" />
          {modeMeta.longLabel}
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
        {searchesTickets && searchQuery.isFetching ? (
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
          items.map((item) => {
            const isSelected = item === activeItem;
            return (
              <div
                key={item.id}
                id={`command-option-${item.id}`}
                role="option"
                tabIndex={-1}
                aria-selected={isSelected}
                data-highlighted={isSelected ? "" : undefined}
                className="command-item"
                // Not onMouseEnter: that also fires when the list moves under a resting pointer.
                onMouseMove={() => setActiveId(item.id)}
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
                  <span style={{ display: "flex", flexDirection: "column", minWidth: 0 }}>
                    <span className="truncate strong">{item.label}</span>
                    {item.subtitle ? <span className="truncate meta">{item.subtitle}</span> : null}
                  </span>
                </span>
                {item.hint}
              </div>
            );
          })
        )}
      </div>
    </Modal>
  );
}

function PaletteHint({ children }: { readonly children: string }): ReactElement {
  return <span className="meta">{children}</span>;
}
