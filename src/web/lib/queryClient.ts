// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { QueryClient } from "@tanstack/react-query";
import { ApiError } from "./api";
import { PENDING_INVITE_TOKEN_KEY, safeSessionStorage } from "./safeStorage";

function shouldRetryQuery(failureCount: number, error: unknown): boolean {
  if (
    error instanceof ApiError &&
    error.status >= 400 &&
    error.status < 500 &&
    error.status !== 408 &&
    error.status !== 429
  ) {
    return false;
  }
  return failureCount < 2;
}

export function createAppQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 30_000,
        gcTime: 5 * 60_000,
        refetchOnWindowFocus: true,
        refetchIntervalInBackground: false,
        retry: shouldRetryQuery,
      },
      mutations: {
        retry: false,
      },
    },
  });
}

const purgeListeners: (() => void)[] = [];

/** For state kept outside React and TanStack Query that belongs to the signed-in user. */
export function onPurgeClientState(listener: () => void): void {
  purgeListeners.push(listener);
}

/**
 * Atomically cancels in-flight queries, clears everything cached for the signed-in user, and removes
 * transient auth tokens from `sessionStorage` on every auth/workspace transition (Spec 03 §3.1).
 */
export async function purgeAllClientState(queryClient: QueryClient): Promise<void> {
  await queryClient.cancelQueries();
  queryClient.clear();
  purgeListeners.forEach((listener) => listener());
  safeSessionStorage.removeItem(PENDING_INVITE_TOKEN_KEY);
}
