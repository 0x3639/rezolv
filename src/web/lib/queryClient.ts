// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { QueryClient } from "@tanstack/react-query";
import { ApiError } from "./api";
import { PENDING_INVITE_TOKEN_KEY, safeSessionStorage } from "./safeStorage";

export function shouldRetryQuery(failureCount: number, error: unknown): boolean {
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

export const appQueryClient: QueryClient = createAppQueryClient();

/**
 * Atomically cancels in-flight queries, clears all cached TanStack Query data, and removes
 * transient auth tokens from `sessionStorage` on every auth/workspace transition (Spec 03 §3.1).
 */
export async function purgeAllClientState(queryClient: QueryClient): Promise<void> {
  await queryClient.cancelQueries();
  queryClient.clear();
  safeSessionStorage.removeItem(PENDING_INVITE_TOKEN_KEY);
}

/**
 * Canonical TanStack Query key registry aligned with Spec 03 §3.5.
 */
export const queryKeys = {
  authConfig: () => ["auth-config"] as const,
  ready: () => ["ready"] as const,
  dashboard: (orgId?: string) =>
    orgId ? (["dashboard", orgId] as const) : (["dashboard"] as const),
  notifications: (orgId: string) => ["notifications", orgId] as const,
  readiness: (orgId: string) => ["readiness", orgId] as const,
  tickets: (filters?: Readonly<Record<string, unknown>>) =>
    filters ? (["tickets", filters] as const) : (["tickets"] as const),
  ticketCounts: () => ["ticket-counts"] as const,
  conversation: (ticketId: string) => ["conversation", ticketId] as const,
  customersList: (query: string) => ["customers-list", query] as const,
  customers: () => ["customers"] as const,
  customer: (customerId: string) => ["customer", customerId] as const,
  members: () => ["members"] as const,
  invitations: () => ["invitations"] as const,
  inboxes: () => ["inboxes"] as const,
  teams: () => ["teams"] as const,
  tags: () => ["tags"] as const,
  savedViews: () => ["saved-views"] as const,
  savedReplies: () => ["saved-replies"] as const,
  organizationSettings: () => ["organization-settings"] as const,
  encryptionStatus: () => ["encryption-status"] as const,
  slaSettings: () => ["sla-settings"] as const,
  satisfactionSettings: () => ["satisfaction-settings"] as const,
  apiKeys: () => ["api-keys"] as const,
  webhooks: () => ["webhooks"] as const,
  webhookDeliveries: (endpointId: string) => ["webhook-deliveries", endpointId] as const,
  backups: () => ["backups"] as const,
  backupSchedule: () => ["backup-schedule"] as const,
  automations: () => ["automations"] as const,
  automationRuns: () => ["automation-runs"] as const,
  kbArticles: (filters?: Readonly<Record<string, unknown>>) =>
    filters ? (["kb-articles", filters] as const) : (["kb-articles"] as const),
  reports: (days: number) => ["reports", days] as const,
  mailRecovery: () => ["mail-recovery"] as const,
  devMail: () => ["dev-mail"] as const,
} as const;
