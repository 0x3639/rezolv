// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Menu } from "lucide-react";
import type { ReactElement } from "react";
import { Link, useLocation } from "react-router";
import { ariaCurrentPage, NAV_ITEMS } from "./navigation";

const MOBILE_PATHS = new Set(["/inbox", "/dashboard", "/customers", "/settings"]);
const MOBILE_ITEMS = NAV_ITEMS.filter((item) => MOBILE_PATHS.has(item.to));

interface MobileNavProps {
  readonly mobileMenuOpen: boolean;
  readonly onOpenMenu: () => void;
}

export function MobileNav({ mobileMenuOpen, onOpenMenu }: MobileNavProps): ReactElement {
  const { pathname } = useLocation();

  return (
    <nav className="mobile-navigation" aria-label="Mobile navigation">
      {MOBILE_ITEMS.map(({ to, label, Icon }) => (
        <Link
          key={to}
          to={to}
          className="mobile-nav-item"
          aria-current={ariaCurrentPage(pathname, to)}
        >
          <Icon size={18} aria-hidden="true" />
          <span>{label}</span>
        </Link>
      ))}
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
