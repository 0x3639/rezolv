// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError, encodePathSegment } from "../lib/api";
import type { BodyFormat, MessageKind, TicketDraftRecord, TicketDraftResponse } from "../types/api";

export type DraftStatus = "idle" | "hydrating" | "saving" | "saved" | "error";

export interface UseDraftOptions {
  readonly ticketId: string | null;
  readonly debounceMs?: number;
}

export interface UseDraftResult {
  readonly body: string;
  readonly bodyFormat: BodyFormat;
  readonly kind: MessageKind;
  readonly status: DraftStatus;
  readonly savedAt: number | null;
  readonly error: string | null;
  readonly revision: number;
  readonly isHydrating: boolean;
  readonly setBody: (nextBody: string, nextFormat?: BodyFormat) => void;
  readonly setKind: (nextKind: MessageKind) => void;
  readonly flush: () => Promise<void>;
  readonly retry: () => Promise<void>;
  readonly clear: (targetTicketId: string) => Promise<void>;
}

interface DraftLocalState {
  readonly ticketId: string | null;
  readonly body: string;
  readonly bodyFormat: BodyFormat;
  readonly kind: MessageKind;
  readonly status: DraftStatus;
  readonly savedAt: number | null;
  readonly error: string | null;
  readonly revision: number;
  readonly hydrated: boolean;
  readonly dirty: boolean;
}

interface PendingDraftPayload {
  readonly ticketId: string;
  readonly body: string;
  readonly bodyFormat: BodyFormat;
  readonly kind: MessageKind;
}

const DEFAULT_DEBOUNCE_MS = 700;

function createInitialDraftState(ticketId: string | null): DraftLocalState {
  return {
    ticketId,
    body: "",
    bodyFormat: "html",
    kind: "message",
    status: ticketId ? "hydrating" : "idle",
    savedAt: null,
    error: null,
    revision: 0,
    hydrated: !ticketId,
    dirty: false,
  };
}

function getErrorMessage(err: unknown): string {
  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message;
  }
  return "Draft could not be saved.";
}

/**
 * Race-free per-ticket draft engine (Spec 03 §3.4):
 * 1. Synchronous reset on `ticketId` change (zero cross-ticket text flash).
 * 2. Immediate flush of armed 700ms debounce timer when switching tickets.
 * 3. Reactive hydration state so edits made while `GET /draft` is in flight still auto-save.
 * 4. Per-ticket serialized `PUT`/`DELETE` queue with automatic `409 draft_revision_conflict` sync + retry.
 * 5. `ticketId`-guarded `clear(targetTicketId)` so clearing an old ticket never wipes a newly selected ticket.
 */
export function useDraft({
  ticketId,
  debounceMs = DEFAULT_DEBOUNCE_MS,
}: UseDraftOptions): UseDraftResult {
  const [state, setState] = useState<DraftLocalState>(() => createInitialDraftState(ticketId));

  // Synchronous state reset during render when ticketId changes (React 19 supported pattern;
  // zero ref access during render and zero set-state-in-effect warnings).
  if (state.ticketId !== ticketId) {
    setState(createInitialDraftState(ticketId));
  }

  const activeTicketIdRef = useRef<string | null>(ticketId);
  const stateRef = useRef<DraftLocalState>(state);
  const queuesRef = useRef<Map<string, Promise<void>>>(new Map());
  const revisionsRef = useRef<Map<string, number>>(new Map());
  const debounceTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pendingPayloadRef = useRef<PendingDraftPayload | null>(null);
  const mountedRef = useRef<boolean>(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    stateRef.current = state;
  }, [state]);

  const enqueueForTicket = useCallback(
    (targetTicketId: string, operation: () => Promise<void>): Promise<void> => {
      const prev = queuesRef.current.get(targetTicketId) ?? Promise.resolve();
      const next = prev
        .catch(() => undefined)
        .then(operation)
        .finally(() => {
          if (queuesRef.current.get(targetTicketId) === next) {
            queuesRef.current.delete(targetTicketId);
          }
        });
      queuesRef.current.set(targetTicketId, next);
      return next;
    },
    [],
  );

  const persistDraftNow = useCallback(
    (payload: PendingDraftPayload): Promise<void> => {
      const { ticketId: targetId, body, bodyFormat, kind } = payload;

      return enqueueForTicket(targetId, async () => {
        if (mountedRef.current && activeTicketIdRef.current === targetId) {
          setState((prev) =>
            prev.ticketId === targetId ? { ...prev, status: "saving", error: null } : prev,
          );
        }

        const encodedId = encodePathSegment(targetId);

        const putWithRevision = async (rev: number): Promise<TicketDraftRecord> => {
          const response = await api<TicketDraftResponse>(
            `/api/operations/tickets/${encodedId}/draft`,
            {
              method: "PUT",
              body: {
                kind,
                bodyFormat,
                body,
                revision: rev,
              },
            },
          );
          if (!response.draft) {
            throw new Error("Server returned an empty draft response.");
          }
          return response.draft;
        };

        try {
          const knownRev = revisionsRef.current.get(targetId) ?? 0;
          let savedDraft: TicketDraftRecord;
          try {
            savedDraft = await putWithRevision(knownRev);
          } catch (err: unknown) {
            if (
              err instanceof ApiError &&
              err.status === 409 &&
              err.code === "draft_revision_conflict"
            ) {
              const latestRes = await api<TicketDraftResponse>(
                `/api/operations/tickets/${encodedId}/draft`,
                { method: "GET" },
              );
              const syncedRev = latestRes.draft?.revision ?? 0;
              revisionsRef.current.set(targetId, syncedRev);
              savedDraft = await putWithRevision(syncedRev);
            } else {
              throw err;
            }
          }

          revisionsRef.current.set(targetId, savedDraft.revision);

          if (mountedRef.current && activeTicketIdRef.current === targetId) {
            setState((prev) => {
              if (prev.ticketId !== targetId) {
                return prev;
              }
              const stillMatches =
                prev.body === body && prev.bodyFormat === bodyFormat && prev.kind === kind;
              return {
                ...prev,
                status: stillMatches ? "saved" : prev.status,
                savedAt: savedDraft.updatedAt,
                revision: savedDraft.revision,
                error: null,
                dirty: stillMatches ? false : prev.dirty,
              };
            });
          }
        } catch (err: unknown) {
          if (mountedRef.current && activeTicketIdRef.current === targetId) {
            setState((prev) =>
              prev.ticketId === targetId
                ? {
                    ...prev,
                    status: "error",
                    error: getErrorMessage(err),
                  }
                : prev,
            );
          }
        }
      });
    },
    [enqueueForTicket],
  );

  const flushPendingTimer = useCallback((): Promise<void> => {
    if (debounceTimerRef.current !== null) {
      clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = null;
    }
    const pending = pendingPayloadRef.current;
    pendingPayloadRef.current = null;
    if (!pending) {
      return Promise.resolve();
    }
    return persistDraftNow(pending);
  }, [persistDraftNow]);

  const scheduleDebouncedSave = useCallback(
    (payload: PendingDraftPayload) => {
      pendingPayloadRef.current = payload;
      if (debounceTimerRef.current !== null) {
        clearTimeout(debounceTimerRef.current);
        debounceTimerRef.current = null;
      }
      debounceTimerRef.current = setTimeout(() => {
        debounceTimerRef.current = null;
        const currentPending = pendingPayloadRef.current;
        pendingPayloadRef.current = null;
        if (currentPending) {
          void persistDraftNow(currentPending);
        }
      }, debounceMs);
    },
    [debounceMs, persistDraftNow],
  );

  // Hydrate server draft whenever ticketId changes, and flush any armed debounce on switch/unmount.
  useEffect(() => {
    activeTicketIdRef.current = ticketId;

    if (!ticketId) {
      return () => {
        void flushPendingTimer();
      };
    }

    const controller = new AbortController();
    const targetId = ticketId;

    void api<TicketDraftResponse>(`/api/operations/tickets/${encodePathSegment(targetId)}/draft`, {
      method: "GET",
      signal: controller.signal,
    })
      .then((res) => {
        if (controller.signal.aborted || activeTicketIdRef.current !== targetId) {
          return;
        }
        const serverDraft = res.draft;
        const serverRev = serverDraft?.revision ?? 0;
        revisionsRef.current.set(targetId, serverRev);

        const current = stateRef.current;
        const userEditedDuringHydration = current.ticketId === targetId && current.dirty;

        if (userEditedDuringHydration) {
          setState((prev) =>
            prev.ticketId === targetId
              ? {
                  ...prev,
                  hydrated: true,
                  revision: serverRev,
                  status: prev.status === "hydrating" ? "idle" : prev.status,
                }
              : prev,
          );
          if (!pendingPayloadRef.current) {
            scheduleDebouncedSave({
              ticketId: targetId,
              body: current.body,
              bodyFormat: current.bodyFormat,
              kind: current.kind,
            });
          }
          return;
        }

        if (serverDraft) {
          setState((prev) =>
            prev.ticketId === targetId && !prev.dirty
              ? {
                  ...prev,
                  body: serverDraft.body,
                  bodyFormat: serverDraft.bodyFormat,
                  kind: serverDraft.kind,
                  revision: serverDraft.revision,
                  savedAt: serverDraft.updatedAt,
                  status: "saved",
                  error: null,
                  hydrated: true,
                }
              : prev,
          );
        } else {
          setState((prev) =>
            prev.ticketId === targetId && !prev.dirty
              ? {
                  ...prev,
                  revision: 0,
                  status: "idle",
                  error: null,
                  hydrated: true,
                }
              : prev,
          );
        }
      })
      .catch(() => {
        if (controller.signal.aborted || activeTicketIdRef.current !== targetId) {
          return;
        }
        // On failed GET /draft, keep local draft usable and mark hydrated so future edits save.
        setState((prev) =>
          prev.ticketId === targetId
            ? {
                ...prev,
                hydrated: true,
                status: prev.status === "hydrating" ? "idle" : prev.status,
              }
            : prev,
        );
      });

    return () => {
      controller.abort();
      // Immediately flush any pending 700ms edit for this ticket before switching away.
      if (pendingPayloadRef.current?.ticketId === targetId) {
        void flushPendingTimer();
      }
    };
  }, [flushPendingTimer, scheduleDebouncedSave, ticketId]);

  const setBody = useCallback(
    (nextBody: string, nextFormat?: BodyFormat) => {
      const currentTicketId = activeTicketIdRef.current;
      if (!currentTicketId) {
        return;
      }
      const prev = stateRef.current;
      const resolvedFormat = nextFormat ?? prev.bodyFormat;
      const resolvedKind = prev.ticketId === currentTicketId ? prev.kind : "message";

      const nextState: DraftLocalState = {
        ticketId: currentTicketId,
        body: nextBody,
        bodyFormat: resolvedFormat,
        kind: resolvedKind,
        status: prev.status === "hydrating" ? "hydrating" : "idle",
        savedAt: prev.ticketId === currentTicketId ? prev.savedAt : null,
        error: null,
        revision: prev.ticketId === currentTicketId ? prev.revision : 0,
        hydrated: prev.ticketId === currentTicketId ? prev.hydrated : false,
        dirty: true,
      };
      stateRef.current = nextState;
      setState(nextState);

      scheduleDebouncedSave({
        ticketId: currentTicketId,
        body: nextBody,
        bodyFormat: resolvedFormat,
        kind: resolvedKind,
      });
    },
    [scheduleDebouncedSave],
  );

  const setKind = useCallback(
    (nextKind: MessageKind) => {
      const currentTicketId = activeTicketIdRef.current;
      if (!currentTicketId) {
        return;
      }
      const prev = stateRef.current;
      const currentBody = prev.ticketId === currentTicketId ? prev.body : "";
      const currentFormat = prev.ticketId === currentTicketId ? prev.bodyFormat : "html";

      const hasContent = currentBody.trim().length > 0;
      const nextState: DraftLocalState = {
        ticketId: currentTicketId,
        body: currentBody,
        bodyFormat: currentFormat,
        kind: nextKind,
        status: prev.ticketId === currentTicketId ? prev.status : "idle",
        savedAt: prev.ticketId === currentTicketId ? prev.savedAt : null,
        error: null,
        revision: prev.ticketId === currentTicketId ? prev.revision : 0,
        hydrated: prev.ticketId === currentTicketId ? prev.hydrated : false,
        dirty: hasContent ? true : prev.dirty,
      };
      stateRef.current = nextState;
      setState(nextState);

      if (hasContent) {
        scheduleDebouncedSave({
          ticketId: currentTicketId,
          body: currentBody,
          bodyFormat: currentFormat,
          kind: nextKind,
        });
      }
    },
    [scheduleDebouncedSave],
  );

  const retry = useCallback(async (): Promise<void> => {
    const currentTicketId = activeTicketIdRef.current;
    if (!currentTicketId) {
      return;
    }
    const current = stateRef.current;
    if (current.ticketId !== currentTicketId) {
      return;
    }
    if (debounceTimerRef.current !== null) {
      clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = null;
    }
    pendingPayloadRef.current = null;
    await persistDraftNow({
      ticketId: currentTicketId,
      body: current.body,
      bodyFormat: current.bodyFormat,
      kind: current.kind,
    });
  }, [persistDraftNow]);

  const clear = useCallback(
    async (targetTicketId: string): Promise<void> => {
      if (!targetTicketId) {
        return;
      }
      if (pendingPayloadRef.current?.ticketId === targetTicketId) {
        if (debounceTimerRef.current !== null) {
          clearTimeout(debounceTimerRef.current);
          debounceTimerRef.current = null;
        }
        pendingPayloadRef.current = null;
      }

      // Guard local UI state: only reset if the caller is clearing the currently active ticket!
      if (mountedRef.current && activeTicketIdRef.current === targetTicketId) {
        const clearedState: DraftLocalState = {
          ticketId: targetTicketId,
          body: "",
          bodyFormat: "html",
          kind: "message",
          status: "idle",
          savedAt: null,
          error: null,
          revision: 0,
          hydrated: true,
          dirty: false,
        };
        stateRef.current = clearedState;
        setState(clearedState);
      }

      await enqueueForTicket(targetTicketId, async () => {
        try {
          await api(`/api/operations/tickets/${encodePathSegment(targetTicketId)}/draft`, {
            method: "DELETE",
          });
          revisionsRef.current.set(targetTicketId, 0);
        } catch {
          // Non-fatal: draft may already be absent on the server.
        }
      });
    },
    [enqueueForTicket],
  );

  return {
    body: state.body,
    bodyFormat: state.bodyFormat,
    kind: state.kind,
    status: state.status,
    savedAt: state.savedAt,
    error: state.error,
    revision: state.revision,
    isHydrating: state.status === "hydrating",
    setBody,
    setKind,
    flush: flushPendingTimer,
    retry,
    clear,
  };
}
