// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import { api, encodePathSegment, fetchAllPages } from "../lib/api";
import type {
  CustomerDetailResponse,
  CustomerTagSummary,
  DeploymentReadinessReport,
  OrganizationInbox,
  OrganizationInvitation,
  OrganizationMember,
  OrganizationSettingsResponse,
  SavedReplyRecord,
  SavedViewRecord,
  SlaOverviewResponse,
  TeamRecord,
} from "../types/api";

type OrgId = string | undefined;

/**
 * Complete workspace lists that several pages share, cached once per organization. Mutations
 * refresh them by the first key segment (`["members"]`, `["inboxes"]`, …).
 */
function useWorkspaceList<T>(
  key: readonly string[],
  orgId: OrgId,
  path: string,
  enabled = true,
): UseQueryResult<T[]> {
  const [name, ...variant] = key;
  return useQuery({
    queryKey: [name, orgId, ...variant],
    enabled: enabled && Boolean(orgId),
    queryFn: ({ signal }) => fetchAllPages<T>(path, signal),
  });
}

export const useMembers = (orgId: OrgId): UseQueryResult<OrganizationMember[]> =>
  useWorkspaceList(["members"], orgId, "/api/organization/members");

export const useInvitations = (
  orgId: OrgId,
  enabled: boolean,
): UseQueryResult<OrganizationInvitation[]> =>
  useWorkspaceList(["invitations"], orgId, "/api/organization/invitations", enabled);

export const useTeams = (orgId: OrgId, enabled = true): UseQueryResult<TeamRecord[]> =>
  useWorkspaceList(["teams"], orgId, "/api/operations/teams", enabled);

export const useTags = (orgId: OrgId, enabled = true): UseQueryResult<CustomerTagSummary[]> =>
  useWorkspaceList(["tags"], orgId, "/api/tags", enabled);

export const useSavedViews = (orgId: OrgId): UseQueryResult<SavedViewRecord[]> =>
  useWorkspaceList(["saved-views"], orgId, "/api/operations/views");

export const useSavedReplies = (
  orgId: OrgId,
  enabled: boolean,
): UseQueryResult<SavedReplyRecord[]> =>
  useWorkspaceList(["saved-replies"], orgId, "/api/saved-replies", enabled);

/** Inboxes that can receive and send mail. */
export const useActiveInboxes = (
  orgId: OrgId,
  enabled = true,
): UseQueryResult<OrganizationInbox[]> =>
  useWorkspaceList(["inboxes"], orgId, "/api/organization/inboxes", enabled);

/** Every inbox, including disabled ones, for the management screen. */
export const useAllInboxes = (orgId: OrgId): UseQueryResult<OrganizationInbox[]> =>
  useWorkspaceList(["inboxes", "all"], orgId, "/api/organization/inboxes?includeDisabled=true");

export const organizationSettingsKey = (orgId: OrgId) => ["organization-settings", orgId] as const;

export const useOrganizationSettings = (
  orgId: OrgId,
): UseQueryResult<OrganizationSettingsResponse> =>
  useQuery({
    queryKey: organizationSettingsKey(orgId),
    enabled: Boolean(orgId),
    queryFn: ({ signal }) =>
      api<OrganizationSettingsResponse>("/api/organization/settings", { signal }),
  });

export const readinessKey = (orgId: OrgId) => ["readiness", orgId] as const;

/** Deployment checks; the endpoint answers 403 to agents. */
export const useReadiness = (
  orgId: OrgId,
  enabled = true,
): UseQueryResult<DeploymentReadinessReport> =>
  useQuery({
    queryKey: readinessKey(orgId),
    enabled: enabled && Boolean(orgId),
    queryFn: ({ signal }) =>
      api<DeploymentReadinessReport>("/api/operations/readiness", { signal }),
  });

/** Business hours and SLA policies. */
export const useSlaSettings = (orgId: OrgId, enabled = true): UseQueryResult<SlaOverviewResponse> =>
  useQuery({
    queryKey: ["sla-settings", orgId],
    enabled: enabled && Boolean(orgId),
    queryFn: ({ signal }) => api<SlaOverviewResponse>("/api/sla", { signal }),
  });

/** One customer with identities, tags and recent tickets. */
export const useCustomer = (
  orgId: OrgId,
  customerId: string,
): UseQueryResult<CustomerDetailResponse> =>
  useQuery({
    queryKey: ["customer", orgId, customerId],
    enabled: Boolean(orgId),
    queryFn: ({ signal }) =>
      api<CustomerDetailResponse>(`/api/customers/${encodePathSegment(customerId)}`, { signal }),
  });
