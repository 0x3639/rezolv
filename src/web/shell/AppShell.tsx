// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useEffect, useState, type ReactElement } from "react";
import { Outlet, useLocation, useNavigate } from "react-router";
import { useChords } from "../hooks/useChords";
import { cn } from "../lib";
import { CommandPalette } from "./CommandPalette";
import { MobileNav } from "./MobileNav";
import { NavRail } from "./NavRail";
import { SetupBanner } from "./SetupBanner";

export function AppShell(): ReactElement {
  const location = useLocation();
  const navigate = useNavigate();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);

  const isInboxRoute = location.pathname === "/inbox" || location.pathname.startsWith("/inbox/");

  useChords({
    enabled: !mobileMenuOpen,
    onNavigate: (path) => {
      navigate(path);
    },
    onOpenCommandPalette: () => {
      setCommandPaletteOpen(true);
    },
  });

  useEffect(() => {
    if (!mobileMenuOpen || typeof window === "undefined") {
      return;
    }
    const handleKeyDown = (event: KeyboardEvent): void => {
      if (event.key === "Escape") {
        setMobileMenuOpen(false);
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [mobileMenuOpen]);

  return (
    <div className="app-shell">
      {mobileMenuOpen ? (
        <button
          type="button"
          className="overlay-backdrop overlay-backdrop--sheet"
          aria-label="Dismiss navigation overlay"
          onClick={() => setMobileMenuOpen(false)}
        />
      ) : null}

      <NavRail
        id="app-nav-rail"
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        onOpenCommandPalette={() => setCommandPaletteOpen(true)}
      />

      <main
        className={cn("rail-page workspace", isInboxRoute && "workspace--locked")}
        inert={mobileMenuOpen || undefined}
      >
        <div className="workspace-banner-slot">
          <SetupBanner />
        </div>
        <div className="workspace-outlet">
          <Outlet />
        </div>
      </main>

      <MobileNav mobileMenuOpen={mobileMenuOpen} onOpenMenu={() => setMobileMenuOpen(true)} />

      <CommandPalette open={commandPaletteOpen} onOpenChange={setCommandPaletteOpen} />
    </div>
  );
}
