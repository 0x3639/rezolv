// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Suspense, useEffect, useState, type ReactElement } from "react";
import { Outlet, useLocation, useNavigate } from "react-router";
import { useChords } from "../hooks/useChords";
import { useIdlePreload } from "../hooks/useIdlePreload";
import { cn } from "../lib/cn";
import { lazyNamed } from "../lib/lazyNamed";
import { MobileNav } from "./MobileNav";
import { NavRail } from "./NavRail";
import { ariaCurrentPage } from "./navigation";
import { SetupBanner } from "./SetupBanner";

const loadCommandPalette = () => import("./CommandPalette");
const CommandPalette = lazyNamed(loadCommandPalette, "CommandPalette");

export function AppShell(): ReactElement {
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  // null until first opened: the palette is neither loaded nor mounted before that.
  const [paletteOpen, setPaletteOpen] = useState<boolean | null>(null);

  useIdlePreload(loadCommandPalette);

  useChords({
    enabled: !mobileMenuOpen,
    onNavigate: (path) => void navigate(path),
    onOpenCommandPalette: () => setPaletteOpen(true),
  });

  useEffect(() => {
    if (!mobileMenuOpen) {
      return;
    }
    const handleKeyDown = (event: KeyboardEvent): void => {
      if (event.key === "Escape") {
        setMobileMenuOpen(false);
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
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
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        onOpenCommandPalette={() => setPaletteOpen(true)}
      />

      <main
        className={cn(
          "rail-page workspace",
          ariaCurrentPage(pathname, "/inbox") && "workspace--locked",
        )}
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

      {paletteOpen !== null ? (
        <Suspense fallback={null}>
          <CommandPalette open={paletteOpen} onOpenChange={setPaletteOpen} />
        </Suspense>
      ) : null}
    </div>
  );
}
