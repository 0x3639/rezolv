// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMemo, useSyncExternalStore } from "react";
import { api, ApiError, encodePathSegment } from "../lib/api";
import type { BodyFormat, MessageKind, TicketDraftResponse } from "../types/api";

const SAVE_DELAY_MS = 700;

interface DraftState {
  readonly body: string;
  readonly bodyFormat: BodyFormat;
  readonly kind: MessageKind;
  readonly status: "hydrating" | "idle" | "saving" | "saved" | "error";
  readonly savedAt: number | null;
}

/** Drafts on screen or with requests still running, by ticket id. */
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
  private state: DraftState = {
    body: "",
    bodyFormat: "html",
    kind: "message",
    status: "hydrating",
    savedAt: null,
  };
  private revision = 0;
  private hasUnsavedEdit = false;
  private saveTimer: ReturnType<typeof setTimeout> | undefined;
  private hydration: AbortController | undefined;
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
      if (this.hasUnsavedEdit) {
        void this.save();
      }
      this.closeWhenDone();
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
      if (!this.hasUnsavedEdit) {
        return;
      }
      this.hasUnsavedEdit = false;
      this.update({ status: "saving" });
      try {
        const draft = await this.put();
        this.revision = draft?.revision ?? 0;
        const savedAt = draft?.updatedAt ?? null;
        this.update(this.hasUnsavedEdit ? { savedAt } : { status: "saved", savedAt });
      } catch {
        this.hasUnsavedEdit = true;
        this.update({ status: "error" });
      }
    });
  };

  /** Empties the composer after a send. Reply or note mode stays as the agent left it. */
  clear(): Promise<void> {
    clearTimeout(this.saveTimer);
    this.hasUnsavedEdit = false;
    this.update({ body: "", bodyFormat: "html", status: "idle", savedAt: null });
    return this.enqueue(async () => {
      try {
        await api(this.path, { method: "DELETE" });
        this.revision = 0;
      } catch {
        // Non-fatal: draft may already be absent on the server.
      }
    });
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
          const { body, bodyFormat, kind, updatedAt } = draft;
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
    const send = (revision: number) =>
      api<TicketDraftResponse>(this.path, {
        method: "PUT",
        body: { kind, bodyFormat, body, revision },
      });
    try {
      return (await send(this.revision)).draft;
    } catch (error: unknown) {
      if (!(error instanceof ApiError && error.code === "draft_revision_conflict")) {
        throw error;
      }
      // Saved from another tab: the text typed last wins.
      const latest = await api<TicketDraftResponse>(this.path);
      return (await send(latest.draft?.revision ?? 0)).draft;
    }
  }

  private edit(change: Partial<DraftState>): void {
    this.hasUnsavedEdit = true;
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
    openDrafts.set(this.ticketId, this);
    this.queueLength += 1;
    this.queue = this.queue.then(operation).finally(() => {
      this.queueLength -= 1;
      this.closeWhenDone();
    });
    return this.queue;
  }

  private closeWhenDone(): void {
    if (this.listeners.size === 0 && this.queueLength === 0) {
      openDrafts.delete(this.ticketId);
    }
  }
}

interface UseDraftResult extends DraftState {
  readonly setBody: (body: string, bodyFormat?: BodyFormat) => void;
  readonly setKind: (kind: MessageKind) => void;
  readonly retry: () => Promise<void>;
  readonly clear: () => Promise<void>;
}

export function useDraft({ ticketId }: { readonly ticketId: string }): UseDraftResult {
  const draft = useMemo(() => TicketDraft.for(ticketId), [ticketId]);
  const state = useSyncExternalStore(draft.subscribe, draft.getState);
  return {
    ...state,
    setBody: draft.setBody,
    setKind: draft.setKind,
    retry: draft.save,
    // Looked up again because the agent may have left this ticket and reopened it meanwhile.
    clear: () => TicketDraft.for(ticketId).clear(),
  };
}
