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

type ToastTone = "info" | "success" | "error";

interface ToastItem {
  readonly id: number;
  readonly message: string;
  readonly tone: ToastTone;
  readonly durationMs: number;
}

interface ToastApi {
  readonly info: (message: string, durationMs?: number) => void;
  readonly success: (message: string, durationMs?: number) => void;
  readonly error: (message: string, durationMs?: number) => void;
}

const MAX_VISIBLE_TOASTS = 4;
const DEFAULT_DURATION_MS = 5_000;
const DEFAULT_ERROR_DURATION_MS = 7_000;

const ToastContext = createContext<ToastApi | null>(null);

interface ToastRowProps {
  readonly item: ToastItem;
  readonly onDismiss: (id: number) => void;
}

function ToastRow({ item, onDismiss }: ToastRowProps): ReactElement {
  const [paused, setPaused] = useState(false);
  const remainingMsRef = useRef(item.durationMs);

  useEffect(() => {
    if (paused) {
      return;
    }
    const startedAt = Date.now();
    const timer = setTimeout(() => onDismiss(item.id), remainingMsRef.current);
    return () => {
      clearTimeout(timer);
      remainingMsRef.current -= Date.now() - startedAt;
    };
  }, [item.id, onDismiss, paused]);

  return (
    <div
      className={`toast toast-${item.tone}`}
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
      onFocus={() => setPaused(true)}
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget)) {
          setPaused(false);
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

export function ToastProvider({ children }: { readonly children: ReactNode }): ReactElement {
  const [toasts, setToasts] = useState<readonly ToastItem[]>([]);
  const nextIdRef = useRef(0);

  const dismiss = useCallback((id: number) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  // Consumers get the functions only, so a toast appearing does not re-render every page using it.
  const toastApi = useMemo<ToastApi>(() => {
    const show = (tone: ToastTone, message: string, durationMs: number): void => {
      const item = { id: ++nextIdRef.current, tone, message, durationMs };
      setToasts((prev) => [...prev, item].slice(-MAX_VISIBLE_TOASTS));
    };
    return {
      info: (message, durationMs = DEFAULT_DURATION_MS) => show("info", message, durationMs),
      success: (message, durationMs = DEFAULT_DURATION_MS) => show("success", message, durationMs),
      error: (message, durationMs = DEFAULT_ERROR_DURATION_MS) =>
        show("error", message, durationMs),
    };
  }, []);

  const renderToasts = (isError: boolean): ReactElement[] =>
    toasts
      .filter((item) => (item.tone === "error") === isError)
      .map((item) => <ToastRow key={item.id} item={item} onDismiss={dismiss} />);

  return (
    <ToastContext.Provider value={toastApi}>
      {children}
      {createPortal(
        <div className="toast-viewport" data-testid="toast-viewport">
          <div className="toast-region" role="status" aria-live="polite" aria-atomic="false">
            {renderToasts(false)}
          </div>
          <div className="toast-region" role="alert" aria-live="assertive" aria-atomic="false">
            {renderToasts(true)}
          </div>
        </div>,
        document.body,
      )}
    </ToastContext.Provider>
  );
}

export function useToast(): ToastApi {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    throw new Error("useToast must be used within a ToastProvider.");
  }
  return ctx;
}
