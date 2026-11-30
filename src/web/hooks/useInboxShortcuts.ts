// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useEffect, useRef } from "react";
import {
  isEditableTarget,
  isKeyboardEventConsumed,
  isModalDialogOpen,
  markKeyboardEventConsumed,
} from "./useChords";

export interface UseInboxShortcutsOptions {
  readonly enabled?: boolean;
  readonly ticketIds: readonly string[];
  readonly selectedTicketId: string | null;
  readonly onSelectTicket: (ticketId: string) => void;
  readonly onFocusSearch?: () => void;
  readonly onReply?: () => void;
  readonly onInternalNote?: () => void;
  readonly onSnooze?: () => void;
  readonly onEscape?: () => void;
  readonly onSend?: () => void;
}

/**
 * Shared Inbox keyboard triage shortcuts (Spec 03 §2.3):
 * - `/` focus ticket search input
 * - `j` / `k` move down / up in ticket ledger (`j` selects index 0 when none selected!)
 * - `r` switch composer to Reply & focus
 * - `p` switch composer to Internal Note & focus
 * - `z` open Snooze popover for active ticket
 * - `Escape` close active panel/popover or return to mobile list
 * - `Cmd/Ctrl + Enter` submit active composer message
 *
 * Strictly honors `isEditableTarget`, `isModalDialogOpen`, and `isKeyboardEventConsumed` (`WeakSet`).
 */
export function useInboxShortcuts({
  enabled = true,
  ticketIds,
  selectedTicketId,
  onSelectTicket,
  onFocusSearch,
  onReply,
  onInternalNote,
  onSnooze,
  onEscape,
  onSend,
}: UseInboxShortcutsOptions): void {
  const latestRef = useRef({
    ticketIds,
    selectedTicketId,
    onSelectTicket,
    onFocusSearch,
    onReply,
    onInternalNote,
    onSnooze,
    onEscape,
    onSend,
  });

  useEffect(() => {
    latestRef.current = {
      ticketIds,
      selectedTicketId,
      onSelectTicket,
      onFocusSearch,
      onReply,
      onInternalNote,
      onSnooze,
      onEscape,
      onSend,
    };
  }, [
    ticketIds,
    selectedTicketId,
    onSelectTicket,
    onFocusSearch,
    onReply,
    onInternalNote,
    onSnooze,
    onEscape,
    onSend,
  ]);

  useEffect(() => {
    if (!enabled || typeof window === "undefined") {
      return;
    }

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || isKeyboardEventConsumed(event)) {
        return;
      }

      const current = latestRef.current;

      // Cmd/Ctrl + Enter sends the active composer reply even when focus is inside the editor,
      // unless a modal dialog is open above the workspace.
      if ((event.metaKey || event.ctrlKey) && !event.altKey && event.key === "Enter") {
        if (isModalDialogOpen() || !current.selectedTicketId || !current.onSend) {
          return;
        }
        event.preventDefault();
        markKeyboardEventConsumed(event);
        current.onSend();
        return;
      }

      if (event.key === "Escape") {
        if (isModalDialogOpen()) {
          return;
        }
        if (current.onEscape) {
          markKeyboardEventConsumed(event);
          current.onEscape();
        }
        return;
      }

      // Suppress all single-key triage shortcuts when modifiers are held, focus is editable,
      // or any modal/alertdialog is mounted.
      if (
        event.metaKey ||
        event.ctrlKey ||
        event.altKey ||
        isEditableTarget(event.target) ||
        isModalDialogOpen()
      ) {
        return;
      }

      if (event.key === "/") {
        if (!current.onFocusSearch) {
          return;
        }
        event.preventDefault();
        markKeyboardEventConsumed(event);
        current.onFocusSearch();
        return;
      }

      const lower = event.key.toLowerCase();

      if (lower === "j") {
        if (current.ticketIds.length === 0) {
          return;
        }
        event.preventDefault();
        markKeyboardEventConsumed(event);
        const currentIndex = current.selectedTicketId
          ? current.ticketIds.indexOf(current.selectedTicketId)
          : -1;
        // When no ticket is selected (index === -1), `j` selects index 0 (first ticket)
        const nextIndex =
          currentIndex === -1 ? 0 : Math.min(currentIndex + 1, current.ticketIds.length - 1);
        const target = current.ticketIds[nextIndex];
        if (target) {
          current.onSelectTicket(target);
        }
        return;
      }

      if (lower === "k") {
        if (current.ticketIds.length === 0) {
          return;
        }
        event.preventDefault();
        markKeyboardEventConsumed(event);
        const currentIndex = current.selectedTicketId
          ? current.ticketIds.indexOf(current.selectedTicketId)
          : -1;
        const nextIndex = currentIndex <= 0 ? 0 : currentIndex - 1;
        const target = current.ticketIds[nextIndex];
        if (target) {
          current.onSelectTicket(target);
        }
        return;
      }

      if (lower === "r") {
        if (!current.selectedTicketId || !current.onReply) {
          return;
        }
        event.preventDefault();
        markKeyboardEventConsumed(event);
        current.onReply();
        return;
      }

      if (lower === "p") {
        if (!current.selectedTicketId || !current.onInternalNote) {
          return;
        }
        event.preventDefault();
        markKeyboardEventConsumed(event);
        current.onInternalNote();
        return;
      }

      if (lower === "z") {
        if (!current.selectedTicketId || !current.onSnooze) {
          return;
        }
        event.preventDefault();
        markKeyboardEventConsumed(event);
        current.onSnooze();
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
    };
  }, [enabled]);
}
