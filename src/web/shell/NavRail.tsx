// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import {
  BarChart3,
  BookOpen,
  Check,
  ChevronDown,
  Inbox,
  LayoutDashboard,
  LogOut,
  Moon,
  Search,
  Settings,
  Sun,
  UserCog,
  Users,
  X,
  Zap,
} from "lucide-react";
import { useState, type ReactElement, type ReactNode } from "react";
import { Link, useLocation, useNavigate } from "react-router";
import {
  Avatar,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "../components/ui";
import { useAuth, useTheme, useToast } from "../providers";
import { NotificationsPopover } from "./NotificationsPopover";

export interface NavRailProps {
  readonly id?: string;
  readonly mobileOpen: boolean;
  readonly onCloseMobile: () => void;
  readonly onOpenCommandPalette: () => void;
}

interface NavItem {
  readonly label: string;
  readonly to: string;
  readonly icon: ReactNode;
  readonly matchPrefix?: boolean;
}

interface NavGroup {
  readonly id: string;
  readonly label: string;
  readonly items: readonly NavItem[];
}

const NAV_GROUPS: readonly NavGroup[] = [
  {
    id: "rail-group-workspace",
    label: "Workspace",
    items: [
      {
        label: "Inbox",
        to: "/inbox",
        icon: <Inbox size={16} aria-hidden="true" />,
        matchPrefix: true,
      },
      {
        label: "Dashboard",
        to: "/dashboard",
        icon: <LayoutDashboard size={16} aria-hidden="true" />,
      },
      { label: "Customers", to: "/customers", icon: <Users size={16} aria-hidden="true" /> },
    ],
  },
  {
    id: "rail-group-operations",
    label: "Operations",
    items: [
      { label: "Automations", to: "/automations", icon: <Zap size={16} aria-hidden="true" /> },
      {
        label: "Knowledge Base",
        to: "/knowledge-base",
        icon: <BookOpen size={16} aria-hidden="true" />,
      },
      { label: "Reports", to: "/reports", icon: <BarChart3 size={16} aria-hidden="true" /> },
    ],
  },
  {
    id: "rail-group-admin",
    label: "Administration",
    items: [
      { label: "Team", to: "/team", icon: <UserCog size={16} aria-hidden="true" /> },
      { label: "Settings", to: "/settings", icon: <Settings size={16} aria-hidden="true" /> },
    ],
  },
];

function isPathActive(pathname: string, item: NavItem): boolean {
  if (item.matchPrefix) {
    return pathname === item.to || pathname.startsWith(`${item.to}/`);
  }
  return pathname === item.to;
}

export function NavRail({
  id = "app-nav-rail",
  mobileOpen,
  onCloseMobile,
  onOpenCommandPalette,
}: NavRailProps): ReactElement {
  const { session, logout, switchWorkspace } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const toast = useToast();
  const location = useLocation();
  const navigate = useNavigate();
  const [switchingOrgId, setSwitchingOrgId] = useState<string | null>(null);

  const orgName = session?.organization.name ?? "Rezolv";
  const orgId = session?.organization.id ?? "";
  const memberships = session?.memberships ?? [];
  const hasWorkspaceSwitcher = memberships.length > 1;
  const userName = session?.user.name ?? "Operator";
  const userEmail = session?.user.email ?? "";

  const handleSwitchWorkspace = async (targetOrgId: string): Promise<void> => {
    if (targetOrgId === orgId || switchingOrgId !== null) {
      return;
    }
    setSwitchingOrgId(targetOrgId);
    try {
      await switchWorkspace(targetOrgId);
      onCloseMobile();
      navigate("/inbox", { replace: true });
    } catch (err: unknown) {
      toast.error(err instanceof Error ? err.message : "Could not switch workspace.");
    } finally {
      setSwitchingOrgId(null);
    }
  };

  const handleSignOut = async (): Promise<void> => {
    onCloseMobile();
    await logout();
    navigate("/login", { replace: true });
  };

  return (
    <aside
      id={id}
      className="rail"
      data-mobile-open={mobileOpen ? "true" : undefined}
      aria-label="Workspace navigation"
    >
      <div className="rail-header">
        {hasWorkspaceSwitcher ? (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button
                type="button"
                className="rail-workspace"
                aria-label={`Switch workspace (${orgName})`}
                disabled={switchingOrgId !== null}
              >
                <Avatar name={orgName} variant="team" size="sm" />
                <span className="rail-workspace-name">{orgName}</span>
                <ChevronDown size={15} aria-hidden="true" style={{ flexShrink: 0 }} />
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start">
              <DropdownMenuLabel>Workspaces</DropdownMenuLabel>
              {memberships.map((membership) => {
                const isCurrent = membership.organizationId === orgId;
                return (
                  <DropdownMenuItem
                    key={membership.organizationId}
                    disabled={switchingOrgId !== null}
                    onSelect={() => {
                      void handleSwitchWorkspace(membership.organizationId);
                    }}
                  >
                    <span>{membership.organizationName}</span>
                    {isCurrent ? <Check size={14} aria-hidden="true" /> : null}
                  </DropdownMenuItem>
                );
              })}
            </DropdownMenuContent>
          </DropdownMenu>
        ) : (
          <div className="rail-workspace" data-testid="single-mode-workspace-badge">
            <Avatar name={orgName} variant="team" size="sm" />
            <span className="rail-workspace-name">{orgName}</span>
          </div>
        )}

        <button
          type="button"
          className="rail-close"
          aria-label="Close navigation menu"
          onClick={onCloseMobile}
        >
          <X size={18} aria-hidden="true" />
        </button>
      </div>

      <div className="rail-jump-wrap">
        <button
          type="button"
          className="rail-jump"
          onClick={() => {
            onCloseMobile();
            onOpenCommandPalette();
          }}
        >
          <span style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}>
            <Search size={14} aria-hidden="true" />
            <span>Jump to…</span>
          </span>
          <kbd aria-hidden="true">⌘K</kbd>
        </button>
      </div>

      <nav className="rail-nav" aria-label="Primary">
        {NAV_GROUPS.map((group) => (
          <div key={group.id} className="rail-section">
            <div id={group.id} className="rail-section-label">
              {group.label}
            </div>
            <ul
              aria-labelledby={group.id}
              style={{
                listStyle: "none",
                margin: 0,
                padding: 0,
                display: "flex",
                flexDirection: "column",
                gap: "2px",
              }}
            >
              {group.items.map((item) => {
                const active = isPathActive(location.pathname, item);
                return (
                  <li key={item.to}>
                    <Link
                      to={item.to}
                      className="rail-link"
                      aria-current={active ? "page" : undefined}
                      onClick={onCloseMobile}
                    >
                      {item.icon}
                      <span>{item.label}</span>
                    </Link>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </nav>

      <div className="rail-dock">
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <button
              type="button"
              className="rail-workspace"
              style={{
                fontSize: "var(--text-ui)",
                fontWeight: 700,
                padding: "4px 6px",
                width: "auto",
                flex: 1,
              }}
              aria-label={`Account menu for ${userName}`}
            >
              <Avatar name={userName} variant="account" size="sm" />
              <span className="rail-workspace-name">{userName}</span>
            </button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="start" side="top">
            <DropdownMenuLabel>
              <div style={{ textTransform: "none", letterSpacing: 0 }}>
                <div style={{ color: "var(--fg-primary)" }}>{userName}</div>
                {userEmail ? (
                  <div style={{ fontWeight: 400, color: "var(--fg-muted)" }}>{userEmail}</div>
                ) : null}
              </div>
            </DropdownMenuLabel>
            <DropdownMenuSeparator />
            <DropdownMenuItem
              onSelect={() => {
                onCloseMobile();
                navigate("/settings#account");
              }}
            >
              <span style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}>
                <Settings size={14} aria-hidden="true" />
                Account settings
              </span>
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem
              danger
              onSelect={() => {
                void handleSignOut();
              }}
            >
              <span style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}>
                <LogOut size={14} aria-hidden="true" />
                Sign out
              </span>
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>

        <div className="rail-dock-actions">
          <NotificationsPopover />
          <button
            type="button"
            className="rail-dock-btn"
            aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            onClick={toggleTheme}
          >
            {theme === "dark" ? (
              <Sun size={16} aria-hidden="true" />
            ) : (
              <Moon size={16} aria-hidden="true" />
            )}
          </button>
        </div>
      </div>
    </aside>
  );
}
