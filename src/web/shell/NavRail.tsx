// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Check, ChevronDown, LogOut, Search, Settings, X } from "lucide-react";
import { useState, type ReactElement } from "react";
import { Link, useLocation, useNavigate } from "react-router";
import { Avatar } from "../components/ui/Avatar";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "../components/ui/DropdownMenu";
import { ThemeToggle } from "../components/ui/ThemeToggle";
import { getErrorMessage } from "../lib/api";
import { useAuth } from "../providers/AuthProvider";
import { useToast } from "../providers/ToastProvider";
import { ariaCurrentPage, NAV_GROUPS } from "./navigation";
import { NotificationsPopover } from "./NotificationsPopover";

interface NavRailProps {
  readonly mobileOpen: boolean;
  readonly onCloseMobile: () => void;
  readonly onOpenCommandPalette: () => void;
}

export function NavRail({
  mobileOpen,
  onCloseMobile,
  onOpenCommandPalette,
}: NavRailProps): ReactElement {
  const { session, logout, switchWorkspace } = useAuth();
  const toast = useToast();
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const [switchingOrgId, setSwitchingOrgId] = useState<string | null>(null);

  const orgName = session?.organization.name ?? "Rezolv";
  const orgId = session?.organization.id ?? "";
  const memberships = session?.memberships ?? [];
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
      toast.error(getErrorMessage(err, "Could not switch workspace."));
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
      id="app-nav-rail"
      className="rail"
      data-mobile-open={mobileOpen ? "true" : undefined}
      aria-label="Workspace navigation"
    >
      <div className="rail-header">
        {memberships.length > 1 ? (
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
              {memberships.map(({ organizationId, organizationName }) => (
                <DropdownMenuItem
                  key={organizationId}
                  disabled={switchingOrgId !== null}
                  onSelect={() => void handleSwitchWorkspace(organizationId)}
                >
                  <span>{organizationName}</span>
                  {organizationId === orgId ? <Check size={14} aria-hidden="true" /> : null}
                </DropdownMenuItem>
              ))}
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
              {group.items.map(({ to, label, Icon }) => (
                <li key={to}>
                  <Link
                    to={to}
                    className="rail-link"
                    aria-current={ariaCurrentPage(pathname, to)}
                    onClick={onCloseMobile}
                  >
                    <Icon size={16} aria-hidden="true" />
                    <span>{label}</span>
                  </Link>
                </li>
              ))}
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
                navigate("/settings/account");
              }}
            >
              <span style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}>
                <Settings size={14} aria-hidden="true" />
                Account settings
              </span>
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem danger onSelect={() => void handleSignOut()}>
              <span style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}>
                <LogOut size={14} aria-hidden="true" />
                Sign out
              </span>
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>

        <div className="rail-dock-actions">
          <NotificationsPopover />
          <ThemeToggle className="rail-dock-btn" />
        </div>
      </div>
    </aside>
  );
}
