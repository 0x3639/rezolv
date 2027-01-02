// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useEffect, useEffectEvent } from "react";
import { NAV_ITEMS } from "../shell/navigation";

const CHORD_ROUTES = new Map(NAV_ITEMS.map((item) => [item.chordKey, item.to]));
const CHORD_WINDOW_MS = 1_000;

/**
 * KeyboardEvents already handled by one shortcut listener, so that no other listener acts on the
 * same key press: `G R` opens Reports instead of the reply composer (Spec 03 §2.3).
 */
const consumedKeyboardEvents = new WeakSet<KeyboardEvent>();

export function markKeyboardEventConsumed(event: KeyboardEvent): void {
  consumedKeyboardEvents.add(event);
}

export function isKeyboardEventConsumed(event: KeyboardEvent): boolean {
  return consumedKeyboardEvents.has(event);
}

/** `true` when focus sits inside a form field or contenteditable surface. */
export function isEditableTarget(target: EventTarget | null): boolean {
  return (
    target instanceof HTMLElement &&
    (target.isContentEditable ||
      target.closest("input, textarea, select, [contenteditable]") !== null)
  );
}

export function isModalDialogOpen(): boolean {
  return document.querySelector('[role="dialog"], [role="alertdialog"]') !== null;
}

/** `true` when a key press is typing, a browser shortcut, or belongs to an open dialog. */
export function isSingleKeySuppressed(event: KeyboardEvent): boolean {
  return (
    event.metaKey ||
    event.ctrlKey ||
    event.altKey ||
    isEditableTarget(event.target) ||
    isModalDialogOpen()
  );
}

interface UseChordsOptions {
  readonly enabled?: boolean;
  readonly onNavigate: (path: string) => void;
  readonly onOpenCommandPalette: () => void;
}

/** Shell shortcuts: `G` then a page key within a second, and Cmd/Ctrl+K for the palette. */
export function useChords({
  enabled = true,
  onNavigate,
  onOpenCommandPalette,
}: UseChordsOptions): void {
  const navigate = useEffectEvent(onNavigate);
  const openCommandPalette = useEffectEvent(onOpenCommandPalette);

  useEffect(() => {
    if (!enabled) {
      return;
    }
    let chordStartedAt: number | null = null;

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || isKeyboardEventConsumed(event)) {
        return;
      }
      const key = event.key.toLowerCase();

      // Cmd/Ctrl+K works from inside form fields too, but not on top of another dialog.
      if ((event.metaKey || event.ctrlKey) && !event.altKey && !event.shiftKey && key === "k") {
        if (!isModalDialogOpen()) {
          event.preventDefault();
          markKeyboardEventConsumed(event);
          chordStartedAt = null;
          openCommandPalette();
        }
        return;
      }

      const isChordPending =
        chordStartedAt !== null && Date.now() - chordStartedAt < CHORD_WINDOW_MS;
      chordStartedAt = null;
      if (isSingleKeySuppressed(event)) {
        return;
      }
      if (isChordPending) {
        const destination = CHORD_ROUTES.get(key);
        if (destination) {
          event.preventDefault();
          markKeyboardEventConsumed(event);
          navigate(destination);
        }
      } else if (key === "g" && !event.shiftKey) {
        markKeyboardEventConsumed(event);
        chordStartedAt = Date.now();
      }
    };

    // Capture phase: page listeners mount before the shell's and would otherwise handle the
    // second key of a chord first.
    window.addEventListener("keydown", handleKeyDown, true);
    return () => window.removeEventListener("keydown", handleKeyDown, true);
  }, [enabled]);
}
