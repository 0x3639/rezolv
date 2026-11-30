// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQueryClient } from "@tanstack/react-query";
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
import { api, ApiError, UNAUTHENTICATED_EVENT } from "../lib/api";
import { purgeAllClientState } from "../lib/queryClient";
import type { AuthSession, OkResponse, SwitchWorkspaceResponse } from "../types/api";

export type AuthStatus = "loading" | "authenticated" | "unauthenticated";

export interface AuthContextValue {
  readonly status: AuthStatus;
  readonly session: AuthSession | null;
  readonly error: ApiError | null;
  readonly refresh: () => Promise<AuthSession | null>;
  /**
   * Defense-in-depth atomic state purge + fresh session fetch after Login, Signup,
   * or Invitation Acceptance (Spec 03 §3.1).
   */
  readonly completeAuthTransition: () => Promise<AuthSession | null>;
  readonly logout: () => Promise<void>;
  readonly switchWorkspace: (organizationId: string) => Promise<AuthSession | null>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export interface AuthProviderProps {
  readonly children: ReactNode;
  /** Optional pre-hydrated session for deterministic unit tests (skips initial probe if provided). */
  readonly initialSession?: AuthSession | null;
}

export function AuthProvider({ children, initialSession }: AuthProviderProps): ReactElement {
  const queryClient = useQueryClient();
  const hasInitialSession = initialSession !== undefined;

  const [session, setSession] = useState<AuthSession | null>(
    hasInitialSession ? initialSession : null,
  );
  const [status, setStatus] = useState<AuthStatus>(() => {
    if (!hasInitialSession) {
      return "loading";
    }
    return initialSession ? "authenticated" : "unauthenticated";
  });
  const [error, setError] = useState<ApiError | null>(null);

  const probeIdRef = useRef(0);

  const refresh = useCallback(async (): Promise<AuthSession | null> => {
    const currentProbe = ++probeIdRef.current;
    try {
      const next = await api<AuthSession>("/api/auth/me", {
        method: "GET",
        skipUnauthEvent: true,
      });
      if (probeIdRef.current !== currentProbe) {
        return next;
      }
      setSession(next);
      setStatus("authenticated");
      setError(null);
      return next;
    } catch (err: unknown) {
      if (probeIdRef.current !== currentProbe) {
        return null;
      }
      if (err instanceof ApiError && err.status === 401) {
        setSession(null);
        setStatus("unauthenticated");
        setError(null);
        return null;
      }
      setSession(null);
      setStatus("unauthenticated");
      setError(
        err instanceof ApiError
          ? err
          : new ApiError({
              status: 0,
              code: "network_error",
              message: err instanceof Error ? err.message : "Failed to verify session.",
            }),
      );
      return null;
    }
  }, []);

  const completeAuthTransition = useCallback(async (): Promise<AuthSession | null> => {
    await purgeAllClientState(queryClient);
    return refresh();
  }, [queryClient, refresh]);

  const logout = useCallback(async (): Promise<void> => {
    probeIdRef.current += 1;
    try {
      await api<OkResponse>("/api/auth/logout", {
        method: "POST",
        skipUnauthEvent: true,
      });
    } catch {
      // Even if the session was already revoked or offline, purge all client state unconditionally.
    } finally {
      await purgeAllClientState(queryClient);
      setSession(null);
      setStatus("unauthenticated");
      setError(null);
    }
  }, [queryClient]);

  const switchWorkspace = useCallback(
    async (organizationId: string): Promise<AuthSession | null> => {
      await api<SwitchWorkspaceResponse>("/api/auth/switch-workspace", {
        method: "POST",
        body: { organizationId },
      });
      await purgeAllClientState(queryClient);
      return refresh();
    },
    [queryClient, refresh],
  );

  // Initial session probe on mount (skipped when `initialSession` is explicitly supplied in tests)
  useEffect(() => {
    if (hasInitialSession) {
      return;
    }
    const controller = new AbortController();
    const currentProbe = ++probeIdRef.current;

    void api<AuthSession>("/api/auth/me", {
      method: "GET",
      signal: controller.signal,
      skipUnauthEvent: true,
    })
      .then((next) => {
        if (controller.signal.aborted || probeIdRef.current !== currentProbe) {
          return;
        }
        setSession(next);
        setStatus("authenticated");
        setError(null);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted || probeIdRef.current !== currentProbe) {
          return;
        }
        setSession(null);
        setStatus("unauthenticated");
        if (err instanceof ApiError && err.status === 401) {
          setError(null);
        } else {
          setError(
            err instanceof ApiError
              ? err
              : new ApiError({
                  status: 0,
                  code: "network_error",
                  message: err instanceof Error ? err.message : "Failed to verify session.",
                }),
          );
        }
      });

    return () => {
      controller.abort();
    };
  }, [hasInitialSession]);

  // Global 401 `unauthenticated` listener: atomic cache purge & redirect via RequireAuth
  useEffect(() => {
    if (typeof window === "undefined") {
      return;
    }
    const handleUnauthenticated = () => {
      probeIdRef.current += 1;
      void purgeAllClientState(queryClient).finally(() => {
        setSession(null);
        setStatus("unauthenticated");
        setError(null);
      });
    };
    window.addEventListener(UNAUTHENTICATED_EVENT, handleUnauthenticated);
    return () => {
      window.removeEventListener(UNAUTHENTICATED_EVENT, handleUnauthenticated);
    };
  }, [queryClient]);

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      session,
      error,
      refresh,
      completeAuthTransition,
      logout,
      switchWorkspace,
    }),
    [status, session, error, refresh, completeAuthTransition, logout, switchWorkspace],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used within an AuthProvider.");
  }
  return ctx;
}
