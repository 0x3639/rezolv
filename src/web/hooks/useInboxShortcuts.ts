// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useEffect, useEffectEvent } from "react";
import {
  isEditableTarget,
  isKeyboardEventConsumed,
  isModalDialogOpen,
  isSingleKeySuppressed,
  markKeyboardEventConsumed,
} from "./useChords";

interface UseInboxShortcutsOptions {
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

/** Typing in a field that is not part of the reply composer, e.g. ticket search. */
function isEditingOutsideComposer(target: EventTarget | null): boolean {
  return isEditableTarget(target) && (target as HTMLElement).closest(".composer") === null;
}

/**
 * Shared Inbox keyboard triage shortcuts (Spec 03 §2.3):
 * - `/` focus ticket search input
 * - `j` / `k` move down / up in the ticket ledger, starting at the first ticket
 * - `r` switch composer to Reply & focus
 * - `p` switch composer to Internal Note & focus
 * - `z` open Snooze popover for active ticket
 * - `Escape` close active panel/popover or return to mobile list
 * - `Cmd/Ctrl + Enter` submit active composer message
 *
 * None of them act behind an open dialog, and only the last two act while typing.
 */
export function useInboxShortcuts({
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
  const moveSelection = (offset: 1 | -1) => {
    const index = selectedTicketId ? ticketIds.indexOf(selectedTicketId) : -1;
    const nextIndex =
      index === -1 ? 0 : Math.max(0, Math.min(index + offset, ticketIds.length - 1));
    const target = ticketIds[nextIndex];
    return target ? () => onSelectTicket(target) : undefined;
  };

  const resolveAction = useEffectEvent((event: KeyboardEvent): (() => void) | undefined => {
    if ((event.metaKey || event.ctrlKey) && !event.altKey && event.key === "Enter") {
      return selectedTicketId && !isModalDialogOpen() && !isEditingOutsideComposer(event.target)
        ? onSend
        : undefined;
    }
    if (event.key === "Escape") {
      return isModalDialogOpen() ? undefined : onEscape;
    }
    if (isSingleKeySuppressed(event)) {
      return undefined;
    }
    switch (event.key.toLowerCase()) {
      case "/":
        return onFocusSearch;
      case "j":
        return moveSelection(1);
      case "k":
        return moveSelection(-1);
      case "r":
        return selectedTicketId ? onReply : undefined;
      case "p":
        return selectedTicketId ? onInternalNote : undefined;
      case "z":
        return selectedTicketId ? onSnooze : undefined;
      default:
        return undefined;
    }
  });

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || isKeyboardEventConsumed(event)) {
        return;
      }
      const action = resolveAction(event);
      if (!action) {
        return;
      }
      // Escape keeps its native behaviour, such as clearing a search field.
      if (event.key !== "Escape") {
        event.preventDefault();
      }
      markKeyboardEventConsumed(event);
      action();
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, []);
}
