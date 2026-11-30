// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useEffect, useRef, useState } from "react";

export const SHELL_CHORD_ROUTES: Readonly<Record<string, string>> = {
  i: "/inbox",
  d: "/dashboard",
  c: "/customers",
  k: "/knowledge-base",
  r: "/reports",
  a: "/automations",
  t: "/team",
  s: "/settings",
};

export const DEFAULT_CHORD_WINDOW_MS = 1_000;

/**
 * WeakSet tracking KeyboardEvents already consumed by a shell chord or global palette shortcut
 * so downstream Inbox single-key listeners (`j`/`k`/`r`/`p`/`z`) never double-fire on the same
 * event without retaining a strong reference to DOM events (Spec 03 §2.3).
 */
export const consumedKeyboardEvents = new WeakSet<KeyboardEvent>();

export function markKeyboardEventConsumed(event: KeyboardEvent): void {
  consumedKeyboardEvents.add(event);
}

export function isKeyboardEventConsumed(event: KeyboardEvent): boolean {
  return consumedKeyboardEvents.has(event);
}

/**
 * Returns `true` when focus sits inside any editable form field or contenteditable surface.
 */
export function isEditableTarget(target: EventTarget | null): boolean {
  if (typeof HTMLElement === "undefined" || !(target instanceof HTMLElement)) {
    return false;
  }
  return (
    target.isContentEditable ||
    Boolean(target.closest("input, textarea, select, [contenteditable]"))
  );
}

/**
 * Returns `true` while any modal dialog or alertdialog is mounted in the DOM.
 */
export function isModalDialogOpen(): boolean {
  if (typeof document === "undefined") {
    return false;
  }
  return Boolean(document.querySelector('[role="dialog"], [role="alertdialog"]'));
}

export interface UseChordsOptions {
  readonly enabled?: boolean;
  readonly onNavigate: (path: string) => void;
  readonly onOpenCommandPalette?: () => void;
  readonly chordWindowMs?: number;
  readonly routes?: Readonly<Record<string, string>>;
}

export interface UseChordsResult {
  readonly chordPending: boolean;
}

export function useChords({
  enabled = true,
  onNavigate,
  onOpenCommandPalette,
  chordWindowMs = DEFAULT_CHORD_WINDOW_MS,
  routes = SHELL_CHORD_ROUTES,
}: UseChordsOptions): UseChordsResult {
  const [chordPending, setChordPending] = useState(false);
  const pendingRef = useRef(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const onNavigateRef = useRef(onNavigate);
  const onOpenPaletteRef = useRef(onOpenCommandPalette);
  const routesRef = useRef(routes);

  useEffect(() => {
    onNavigateRef.current = onNavigate;
    onOpenPaletteRef.current = onOpenCommandPalette;
    routesRef.current = routes;
  }, [onNavigate, onOpenCommandPalette, routes]);

  useEffect(() => {
    if (!enabled || typeof window === "undefined") {
      return;
    }

    const resetChord = () => {
      if (timerRef.current !== null) {
        clearTimeout(timerRef.current);
        timerRef.current = null;
      }
      pendingRef.current = false;
      setChordPending(false);
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || isKeyboardEventConsumed(event)) {
        return;
      }

      const key = event.key.toLowerCase();

      // Global Cmd+K / Ctrl+K opens Command Palette even from editable fields (unless a modal is open)
      if ((event.metaKey || event.ctrlKey) && !event.altKey && !event.shiftKey && key === "k") {
        if (!onOpenPaletteRef.current) {
          return;
        }
        if (isModalDialogOpen()) {
          return;
        }
        event.preventDefault();
        markKeyboardEventConsumed(event);
        resetChord();
        onOpenPaletteRef.current();
        return;
      }

      // Suppress single-key chords when modifiers are pressed, target is editable, or a modal is open
      if (
        event.metaKey ||
        event.ctrlKey ||
        event.altKey ||
        isEditableTarget(event.target) ||
        isModalDialogOpen()
      ) {
        if (pendingRef.current) {
          resetChord();
        }
        return;
      }

      if (pendingRef.current) {
        const destination = routesRef.current[key];
        resetChord();
        if (destination) {
          event.preventDefault();
          markKeyboardEventConsumed(event);
          onNavigateRef.current(destination);
        }
        return;
      }

      if (key === "g" && !event.shiftKey) {
        markKeyboardEventConsumed(event);
        pendingRef.current = true;
        setChordPending(true);
        timerRef.current = setTimeout(() => {
          pendingRef.current = false;
          timerRef.current = null;
          setChordPending(false);
        }, chordWindowMs);
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
      resetChord();
    };
  }, [chordWindowMs, enabled]);

  return { chordPending };
}
