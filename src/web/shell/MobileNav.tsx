// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Inbox, LayoutDashboard, Menu, Settings, Users } from "lucide-react";
import type { ReactElement } from "react";
import { Link, useLocation } from "react-router";

export interface MobileNavProps {
  readonly mobileMenuOpen: boolean;
  readonly onOpenMenu: () => void;
}

export function MobileNav({ mobileMenuOpen, onOpenMenu }: MobileNavProps): ReactElement {
  const { pathname } = useLocation();
  const isInbox = pathname === "/inbox" || pathname.startsWith("/inbox/");

  return (
    <nav className="mobile-navigation" aria-label="Mobile navigation">
      <Link to="/inbox" className="mobile-nav-item" aria-current={isInbox ? "page" : undefined}>
        <Inbox size={18} aria-hidden="true" />
        <span>Inbox</span>
      </Link>
      <Link
        to="/dashboard"
        className="mobile-nav-item"
        aria-current={pathname === "/dashboard" ? "page" : undefined}
      >
        <LayoutDashboard size={18} aria-hidden="true" />
        <span>Dashboard</span>
      </Link>
      <Link
        to="/customers"
        className="mobile-nav-item"
        aria-current={pathname === "/customers" ? "page" : undefined}
      >
        <Users size={18} aria-hidden="true" />
        <span>Customers</span>
      </Link>
      <Link
        to="/settings"
        className="mobile-nav-item"
        aria-current={pathname === "/settings" ? "page" : undefined}
      >
        <Settings size={18} aria-hidden="true" />
        <span>Settings</span>
      </Link>
      <button
        type="button"
        className="mobile-nav-item"
        aria-expanded={mobileMenuOpen}
        aria-controls="app-nav-rail"
        onClick={onOpenMenu}
      >
        <Menu size={18} aria-hidden="true" />
        <span>Menu</span>
      </button>
    </nav>
  );
}
