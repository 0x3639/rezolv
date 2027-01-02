// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMemo, useSyncExternalStore } from "react";
import { api, ApiError, encodePathSegment } from "../lib/api";
import { onPurgeClientState } from "../lib/queryClient";
import type { BodyFormat, MessageKind, TicketDraftResponse } from "../types/api";

const SAVE_DELAY_MS = 700;

interface DraftState {
  readonly body: string;
  readonly bodyFormat: BodyFormat;
  readonly kind: MessageKind;
  readonly status: "hydrating" | "idle" | "saving" | "saved" | "error";
  readonly savedAt: number | null;
}

const EMPTY_DRAFT = { body: "", bodyFormat: "html", savedAt: null } as const;

/** Drafts on screen, with requests still running or with text the server lacks, by ticket id. */
const openDrafts = new Map<string, TicketDraft>();

/**
 * The composer text of one ticket and its copy on the server (Spec 03 §3.4). It lives outside
 * React because saving outlasts the composer: switching tickets saves the old text at once, and
 * coming back before that finished must find the same text, not the server's older copy.
 */
class TicketDraft {
  static for(ticketId: string): TicketDraft {
    return openDrafts.get(ticketId) ?? new TicketDraft(ticketId);
  }

  private readonly ticketId: string;
  private readonly path: string;
  private readonly listeners = new Set<() => void>();
  private state: DraftState = { ...EMPTY_DRAFT, kind: "message", status: "hydrating" };
  private revision = 0;
  /** Counts the changes made here; the server has all of them while both numbers are equal. */
  private editCount = 0;
  private savedEditCount = 0;
  private saveTimer: ReturnType<typeof setTimeout> | undefined;
  private hydration: AbortController | undefined;
  /** Aborted for good once the agent has signed out or switched workspace. */
  private readonly lifetime = new AbortController();
  /** Requests run one at a time, so that a read never overtakes the write before it. */
  private queue = Promise.resolve();
  private queueLength = 0;

  private constructor(ticketId: string) {
    this.ticketId = ticketId;
    this.path = `/api/operations/tickets/${encodePathSegment(ticketId)}/draft`;
  }

  readonly getState = (): DraftState => this.state;

  readonly subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    openDrafts.set(this.ticketId, this);
    if (this.state.status === "hydrating") {
      this.hydrate();
    }
    return () => {
      this.listeners.delete(listener);
      this.hydration?.abort();
      void this.save();
    };
  };

  readonly setBody = (body: string, bodyFormat: BodyFormat = this.state.bodyFormat): void =>
    this.edit({ body, bodyFormat });

  readonly setKind = (kind: MessageKind): void => {
    if (this.state.body.trim().length > 0) {
      this.edit({ kind });
    } else {
      this.update({ kind });
    }
  };

  readonly save = (): Promise<void> => {
    clearTimeout(this.saveTimer);
    return this.enqueue(async () => {
      const { editCount } = this;
      if (editCount === this.savedEditCount) {
        return;
      }
      this.update({ status: "saving" });
      let result: Partial<DraftState>;
      try {
        const draft = await this.put();
        this.revision = draft?.revision ?? 0;
        this.savedEditCount = Math.max(this.savedEditCount, editCount);
        result = { status: "saved", savedAt: draft?.updatedAt ?? null };
      } catch {
        result = { status: "error" };
      }
      // Text typed or sent in the meantime has a status of its own.
      if (editCount === this.editCount) {
        this.update(result);
      }
    });
  };

  /**
   * Empties the composer after `sentBody` was sent, but keeps anything that took its place while it
   * was on its way. Reply or note mode stays as the agent left it.
   */
  clear(sentBody: string): Promise<void> {
    const isSent = () => this.state.status !== "hydrating" && this.state.body === sentBody;
    const empty = () => {
      clearTimeout(this.saveTimer);
      this.editCount += 1;
      this.savedEditCount = this.editCount;
      this.update({ ...EMPTY_DRAFT, status: "idle" });
    };
    const isEmptied = isSent();
    if (isEmptied) {
      empty();
    }
    return this.enqueue(async () => {
      if (!isEmptied) {
        if (isSent()) {
          empty();
        } else if (this.state.status !== "hydrating") {
          return;
        }
        // Still hydrating: the agent has left the ticket, and the server holds what was sent.
      }
      try {
        await api(this.path, { method: "DELETE", signal: this.lifetime.signal });
        this.revision = 0;
      } catch {
        // Non-fatal: draft may already be absent on the server.
      }
    });
  }

  /** Forgets everything at once; nothing is read or saved for this agent any more. */
  destroy(): void {
    this.lifetime.abort();
    this.hydration?.abort();
    clearTimeout(this.saveTimer);
    openDrafts.delete(this.ticketId);
    this.update({ ...EMPTY_DRAFT, status: "idle" });
  }

  private hydrate(): void {
    const controller = new AbortController();
    this.hydration = controller;
    void this.enqueue(async () => {
      let loaded: Partial<DraftState> = { status: "idle" };
      try {
        const { draft } = await api<TicketDraftResponse>(this.path, { signal: controller.signal });
        this.revision = draft?.revision ?? 0;
        if (draft) {
          const { body, bodyFormat, updatedAt } = draft;
          // Whichever side says internal note wins, so that a note never turns into a reply.
          const kind = this.state.kind === "internal_note" ? this.state.kind : draft.kind;
          loaded = { body, bodyFormat, kind, status: "saved", savedAt: updatedAt };
        }
      } catch {
        // The composer stays usable; the next save settles the revision.
      }
      // Anything typed in the meantime wins over the stored draft.
      if (!controller.signal.aborted && this.state.status === "hydrating") {
        this.update(loaded);
      }
    });
  }

  private async put(): Promise<TicketDraftResponse["draft"]> {
    const { body, bodyFormat, kind } = this.state;
    const { signal } = this.lifetime;
    const send = (revision: number) =>
      api<TicketDraftResponse>(this.path, {
        method: "PUT",
        signal,
        body: { kind, bodyFormat, body, revision },
      });
    try {
      return (await send(this.revision)).draft;
    } catch (error: unknown) {
      if (!(error instanceof ApiError && error.code === "draft_revision_conflict")) {
        throw error;
      }
      // Saved from another tab: the text typed last wins.
      const latest = await api<TicketDraftResponse>(this.path, { signal });
      return (await send(latest.draft?.revision ?? 0)).draft;
    }
  }

  private edit(change: Partial<DraftState>): void {
    this.editCount += 1;
    this.update({ ...change, status: "idle" });
    clearTimeout(this.saveTimer);
    this.saveTimer = setTimeout(() => void this.save(), SAVE_DELAY_MS);
  }

  private update(change: Partial<DraftState>): void {
    this.state = { ...this.state, ...change };
    this.listeners.forEach((listener) => listener());
  }

  /** `operation` must not reject. */
  private enqueue(operation: () => Promise<void>): Promise<void> {
    const { signal } = this.lifetime;
    if (signal.aborted) {
      return Promise.resolve();
    }
    openDrafts.set(this.ticketId, this);
    this.queueLength += 1;
    this.queue = this.queue
      .then(() => (signal.aborted ? undefined : operation()))
      .finally(() => {
        this.queueLength -= 1;
        const isSaved = this.editCount === this.savedEditCount;
        if (this.listeners.size === 0 && this.queueLength === 0 && isSaved) {
          openDrafts.delete(this.ticketId);
        }
      });
    return this.queue;
  }
}

let purgeCount = 0;
onPurgeClientState(() => {
  purgeCount += 1;
  openDrafts.forEach((draft) => draft.destroy());
});

interface UseDraftResult extends DraftState {
  readonly setBody: (body: string, bodyFormat?: BodyFormat) => void;
  readonly setKind: (kind: MessageKind) => void;
  readonly retry: () => Promise<void>;
  readonly clear: (sentBody: string) => Promise<void>;
}

export function useDraft({ ticketId }: { readonly ticketId: string }): UseDraftResult {
  const draft = useMemo(() => TicketDraft.for(ticketId), [ticketId]);
  const state = useSyncExternalStore(draft.subscribe, draft.getState);
  const purgesSoFar = purgeCount;
  return {
    ...state,
    setBody: draft.setBody,
    setKind: draft.setKind,
    retry: draft.save,
    // Looked up again because the agent may have left this ticket and reopened it meanwhile. After a
    // sign-out the draft on the server may be somebody else's.
    clear: async (sentBody) => {
      if (purgesSoFar === purgeCount) {
        await TicketDraft.for(ticketId).clear(sentBody);
      }
    },
  };
}
