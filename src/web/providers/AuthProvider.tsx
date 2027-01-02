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

/** `error` means the session could not be checked, which says nothing about being signed out. */
type AuthStatus = "loading" | "authenticated" | "unauthenticated" | "error";

interface AuthContextValue {
  readonly status: AuthStatus;
  readonly session: AuthSession | null;
  /** What went wrong while `status` is `error`; `refresh` tries again. */
  readonly error: unknown;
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

interface AuthProviderProps {
  readonly children: ReactNode;
  /** Optional pre-hydrated session for deterministic unit tests (skips initial probe if provided). */
  readonly initialSession?: AuthSession | null;
}

export function AuthProvider({ children, initialSession }: AuthProviderProps): ReactElement {
  const queryClient = useQueryClient();
  const hasInitialSession = initialSession !== undefined;

  const [session, setSession] = useState<AuthSession | null>(initialSession ?? null);
  const [status, setStatus] = useState<AuthStatus>(
    !hasInitialSession ? "loading" : initialSession ? "authenticated" : "unauthenticated",
  );
  const [error, setError] = useState<unknown>(null);

  // Only the latest probe may write state; signing out invalidates probes in flight.
  const probeIdRef = useRef(0);

  const refresh = useCallback(async (): Promise<AuthSession | null> => {
    const probeId = ++probeIdRef.current;
    const settle = (nextStatus: AuthStatus, nextSession: AuthSession | null, cause?: unknown) => {
      if (probeIdRef.current === probeId) {
        setSession(nextSession);
        setStatus(nextStatus);
        setError(cause ?? null);
      }
      return nextSession;
    };
    try {
      return settle(
        "authenticated",
        await api<AuthSession>("/api/auth/me", { skipUnauthEvent: true }),
      );
    } catch (err: unknown) {
      return err instanceof ApiError && err.status === 401
        ? settle("unauthenticated", null)
        : settle("error", null, err);
    }
  }, []);

  const clearSession = useCallback(async (): Promise<void> => {
    probeIdRef.current += 1;
    await purgeAllClientState(queryClient);
    setSession(null);
    setStatus("unauthenticated");
    setError(null);
  }, [queryClient]);

  const completeAuthTransition = useCallback(async (): Promise<AuthSession | null> => {
    await purgeAllClientState(queryClient);
    return refresh();
  }, [queryClient, refresh]);

  const logout = useCallback(async (): Promise<void> => {
    probeIdRef.current += 1;
    try {
      await api<OkResponse>("/api/auth/logout", { method: "POST", skipUnauthEvent: true });
    } catch {
      // Even if the session was already revoked or offline, purge all client state unconditionally.
    }
    await clearSession();
  }, [clearSession]);

  const switchWorkspace = useCallback(
    async (organizationId: string): Promise<AuthSession | null> => {
      await api<SwitchWorkspaceResponse>("/api/auth/switch-workspace", {
        method: "POST",
        body: { organizationId },
      });
      return completeAuthTransition();
    },
    [completeAuthTransition],
  );

  // Initial session probe on mount (skipped when `initialSession` is explicitly supplied in tests)
  useEffect(() => {
    if (!hasInitialSession) {
      void refresh();
    }
  }, [hasInitialSession, refresh]);

  // Global 401 `unauthenticated` listener: atomic cache purge & redirect via RequireAuth
  useEffect(() => {
    const handleUnauthenticated = (): void => void clearSession();
    window.addEventListener(UNAUTHENTICATED_EVENT, handleUnauthenticated);
    return () => window.removeEventListener(UNAUTHENTICATED_EVENT, handleUnauthenticated);
  }, [clearSession]);

  const value = useMemo<AuthContextValue>(
    () => ({ status, session, error, refresh, completeAuthTransition, logout, switchWorkspace }),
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
