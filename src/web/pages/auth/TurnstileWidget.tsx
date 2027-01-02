// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useEffect, useRef, type ReactElement } from "react";
import { useTheme } from "../../providers/ThemeProvider";

const TURNSTILE_SCRIPT_SRC =
  "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";

interface TurnstileRenderOptions {
  readonly sitekey: string;
  readonly action?: string;
  readonly theme?: "light" | "dark" | "auto";
  readonly callback: (token: string) => void;
  readonly "expired-callback"?: () => void;
  readonly "timeout-callback"?: () => void;
  readonly "error-callback"?: () => void;
}

interface TurnstileApi {
  render(container: HTMLElement, options: TurnstileRenderOptions): string;
  reset(widgetId?: string): void;
  remove(widgetId?: string): void;
}

declare global {
  interface Window {
    turnstile?: TurnstileApi;
  }
}

let turnstileScriptPromise: Promise<TurnstileApi> | null = null;

function loadTurnstileApi(): Promise<TurnstileApi> {
  if (typeof window === "undefined" || typeof document === "undefined") {
    return Promise.reject(new Error("Turnstile requires a browser environment."));
  }
  if (window.turnstile) {
    return Promise.resolve(window.turnstile);
  }
  if (turnstileScriptPromise) {
    return turnstileScriptPromise;
  }

  turnstileScriptPromise = new Promise<TurnstileApi>((resolve, reject) => {
    const existing = document.querySelector<HTMLScriptElement>(
      `script[src="${TURNSTILE_SCRIPT_SRC}"]`,
    );
    const handleLoad = (): void => {
      if (window.turnstile) {
        resolve(window.turnstile);
      } else {
        turnstileScriptPromise = null;
        reject(new Error("Turnstile failed to initialize."));
      }
    };
    const handleError = (): void => {
      turnstileScriptPromise = null;
      reject(new Error("Could not load Cloudflare Turnstile verification script."));
    };

    if (existing) {
      existing.addEventListener("load", handleLoad, { once: true });
      existing.addEventListener("error", handleError, { once: true });
      return;
    }

    const script = document.createElement("script");
    script.src = TURNSTILE_SCRIPT_SRC;
    script.async = true;
    script.defer = true;
    script.addEventListener("load", handleLoad, { once: true });
    script.addEventListener("error", handleError, { once: true });
    document.head.appendChild(script);
  });

  return turnstileScriptPromise;
}

interface TurnstileWidgetProps {
  readonly siteKey: string | null | undefined;
  readonly action?: string;
  readonly resetSignal?: number;
  readonly onToken: (token: string | null) => void;
  readonly onError?: (message: string) => void;
}

export function TurnstileWidget({
  siteKey,
  action,
  resetSignal = 0,
  onToken,
  onError,
}: TurnstileWidgetProps): ReactElement | null {
  const { theme } = useTheme();
  const containerRef = useRef<HTMLDivElement>(null);
  const widgetIdRef = useRef<string | null>(null);
  const onTokenRef = useRef(onToken);
  const onErrorRef = useRef(onError);
  const trimmedKey = siteKey?.trim() ?? "";

  useEffect(() => {
    onTokenRef.current = onToken;
    onErrorRef.current = onError;
  }, [onToken, onError]);

  useEffect(() => {
    if (trimmedKey.length === 0) {
      return;
    }
    let cancelled = false;

    void loadTurnstileApi()
      .then((apiInstance) => {
        if (cancelled || !containerRef.current) {
          return;
        }
        widgetIdRef.current = apiInstance.render(containerRef.current, {
          sitekey: trimmedKey,
          action,
          theme,
          callback: (token: string) => {
            onTokenRef.current(token);
          },
          "expired-callback": () => {
            onTokenRef.current(null);
          },
          "timeout-callback": () => {
            onTokenRef.current(null);
          },
          "error-callback": () => {
            onTokenRef.current(null);
            onErrorRef.current?.("Verification challenge failed. Please try again.");
          },
        });
      })
      .catch((err: unknown) => {
        if (!cancelled) {
          onTokenRef.current(null);
          onErrorRef.current?.(
            err instanceof Error ? err.message : "Unable to load human verification.",
          );
        }
      });

    return () => {
      cancelled = true;
      const widgetId = widgetIdRef.current;
      widgetIdRef.current = null;
      if (widgetId && typeof window !== "undefined" && window.turnstile) {
        try {
          window.turnstile.remove(widgetId);
        } catch {
          // Ignore teardown errors if DOM node was already detached.
        }
      }
    };
  }, [action, theme, trimmedKey]);

  useEffect(() => {
    if (resetSignal <= 0 || !widgetIdRef.current) {
      return;
    }
    if (typeof window !== "undefined" && window.turnstile) {
      try {
        window.turnstile.reset(widgetIdRef.current);
      } catch {
        // Ignore reset failures if widget was torn down.
      }
    }
    onTokenRef.current(null);
  }, [resetSignal]);

  if (trimmedKey.length === 0) {
    return null;
  }

  return <div ref={containerRef} data-testid="turnstile-widget" />;
}
