// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { X } from "lucide-react";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactElement,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";

export type ToastTone = "info" | "success" | "error";

export interface ToastOptions {
  readonly message: string;
  readonly tone?: ToastTone;
  /** Auto-dismiss duration in ms. Pass `0` to disable auto-dismiss. */
  readonly durationMs?: number;
}

export interface ToastItem {
  readonly id: string;
  readonly message: string;
  readonly tone: ToastTone;
  readonly durationMs: number;
}

export interface ToastContextValue {
  readonly toasts: readonly ToastItem[];
  readonly toast: (options: ToastOptions) => string;
  readonly info: (message: string, durationMs?: number) => string;
  readonly success: (message: string, durationMs?: number) => string;
  readonly error: (message: string, durationMs?: number) => string;
  readonly dismiss: (id: string) => void;
  readonly clearAll: () => void;
}

export const MAX_VISIBLE_TOASTS = 4;
const DEFAULT_INFO_DURATION_MS = 5_000;
const DEFAULT_ERROR_DURATION_MS = 7_000;

const ToastContext = createContext<ToastContextValue | null>(null);

interface ToastRowProps {
  readonly item: ToastItem;
  readonly onDismiss: (id: string) => void;
}

function ToastRow({ item, onDismiss }: ToastRowProps): ReactElement {
  const remainingRef = useRef<number>(item.durationMs);
  const startedAtRef = useRef<number | null>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pausedRef = useRef<boolean>(false);

  const clearTimer = useCallback(() => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  const scheduleTimer = useCallback(() => {
    if (item.durationMs <= 0 || pausedRef.current) {
      return;
    }
    clearTimer();
    const wait = Math.max(0, remainingRef.current);
    startedAtRef.current = Date.now();
    timerRef.current = setTimeout(() => {
      onDismiss(item.id);
    }, wait);
  }, [clearTimer, item.durationMs, item.id, onDismiss]);

  const pauseTimer = useCallback(() => {
    if (pausedRef.current || item.durationMs <= 0) {
      return;
    }
    pausedRef.current = true;
    if (startedAtRef.current !== null) {
      const elapsed = Date.now() - startedAtRef.current;
      remainingRef.current = Math.max(0, remainingRef.current - elapsed);
      startedAtRef.current = null;
    }
    clearTimer();
  }, [clearTimer, item.durationMs]);

  const resumeTimer = useCallback(() => {
    if (!pausedRef.current || item.durationMs <= 0) {
      return;
    }
    pausedRef.current = false;
    scheduleTimer();
  }, [item.durationMs, scheduleTimer]);

  useEffect(() => {
    scheduleTimer();
    return clearTimer;
  }, [clearTimer, scheduleTimer]);

  return (
    <div
      className={`toast toast-${item.tone}`}
      data-toast-id={item.id}
      onMouseEnter={pauseTimer}
      onMouseLeave={resumeTimer}
      onFocus={pauseTimer}
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget as Node | null)) {
          resumeTimer();
        }
      }}
    >
      <span className="toast-message">{item.message}</span>
      <button
        type="button"
        className="toast-dismiss"
        aria-label="Dismiss notification"
        onClick={() => onDismiss(item.id)}
      >
        <X size={14} aria-hidden="true" />
      </button>
    </div>
  );
}

export interface ToastProviderProps {
  readonly children: ReactNode;
}

export function ToastProvider({ children }: ToastProviderProps): ReactElement {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const nextIdRef = useRef(0);

  const dismiss = useCallback((id: string) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const clearAll = useCallback(() => {
    setToasts([]);
  }, []);

  const toast = useCallback((options: ToastOptions): string => {
    const id = `toast-${++nextIdRef.current}`;
    const tone: ToastTone = options.tone ?? "info";
    const durationMs =
      options.durationMs !== undefined
        ? options.durationMs
        : tone === "error"
          ? DEFAULT_ERROR_DURATION_MS
          : DEFAULT_INFO_DURATION_MS;

    const nextItem: ToastItem = {
      id,
      message: options.message,
      tone,
      durationMs,
    };

    setToasts((prev) => {
      const updated = [...prev, nextItem];
      return updated.length > MAX_VISIBLE_TOASTS
        ? updated.slice(updated.length - MAX_VISIBLE_TOASTS)
        : updated;
    });
    return id;
  }, []);

  const info = useCallback(
    (message: string, durationMs?: number) => toast({ message, tone: "info", durationMs }),
    [toast],
  );

  const success = useCallback(
    (message: string, durationMs?: number) => toast({ message, tone: "success", durationMs }),
    [toast],
  );

  const error = useCallback(
    (message: string, durationMs?: number) => toast({ message, tone: "error", durationMs }),
    [toast],
  );

  const value = useMemo<ToastContextValue>(
    () => ({ toasts, toast, info, success, error, dismiss, clearAll }),
    [toasts, toast, info, success, error, dismiss, clearAll],
  );

  const politeToasts = toasts.filter((t) => t.tone !== "error");
  const assertiveToasts = toasts.filter((t) => t.tone === "error");

  const viewport = (
    <div className="toast-viewport" data-testid="toast-viewport">
      <div className="toast-region" role="status" aria-live="polite" aria-atomic="false">
        {politeToasts.map((item) => (
          <ToastRow key={item.id} item={item} onDismiss={dismiss} />
        ))}
      </div>
      <div className="toast-region" role="alert" aria-live="assertive" aria-atomic="false">
        {assertiveToasts.map((item) => (
          <ToastRow key={item.id} item={item} onDismiss={dismiss} />
        ))}
      </div>
    </div>
  );

  return (
    <ToastContext.Provider value={value}>
      {children}
      {typeof document !== "undefined" ? createPortal(viewport, document.body) : null}
    </ToastContext.Provider>
  );
}

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    throw new Error("useToast must be used within a ToastProvider.");
  }
  return ctx;
}
