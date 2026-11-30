// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, X } from "lucide-react";
import { useEffect, useState, type ReactElement } from "react";
import { Link } from "react-router";
import { Button } from "../components/ui";
import { api, queryKeys, safeLocalStorage, SETUP_BANNER_DISMISSED_KEY } from "../lib";
import { useAuth } from "../providers";
import type { DeploymentReadinessReport } from "../types/api";

function buildBlockingSignature(
  organizationId: string,
  failedCheckIds: readonly string[],
): string | null {
  if (failedCheckIds.length === 0) {
    return null;
  }
  return `${organizationId}:${[...failedCheckIds].sort().join(",")}`;
}

export function SetupBanner(): ReactElement | null {
  const { session } = useAuth();
  const orgId = session?.organization.id ?? "";
  const canInspectReadiness = session?.role === "owner" || session?.role === "admin";

  const [dismissedSignature, setDismissedSignature] = useState<string | null>(() =>
    safeLocalStorage.getItem(SETUP_BANNER_DISMISSED_KEY),
  );

  const readinessQuery = useQuery({
    queryKey: queryKeys.readiness(orgId),
    queryFn: ({ signal }) =>
      api<DeploymentReadinessReport>("/api/operations/readiness", { signal }),
    enabled: Boolean(orgId && canInspectReadiness),
    staleTime: 60_000,
  });

  const failedChecks = (readinessQuery.data?.checks ?? []).filter(
    (check) => check.status === "failed",
  );
  const blockingSignature = buildBlockingSignature(
    orgId,
    failedChecks.map((check) => check.id),
  );

  // Clear stored dismissal once all blocking checks pass or when a new blocking set appears.
  useEffect(() => {
    if (!readinessQuery.isSuccess) {
      return;
    }
    const stored = safeLocalStorage.getItem(SETUP_BANNER_DISMISSED_KEY);
    if (blockingSignature === null) {
      if (stored !== null) {
        safeLocalStorage.removeItem(SETUP_BANNER_DISMISSED_KEY);
      }
      return;
    }
    if (stored !== null && stored !== blockingSignature) {
      safeLocalStorage.removeItem(SETUP_BANNER_DISMISSED_KEY);
    }
  }, [blockingSignature, readinessQuery.isSuccess]);

  if (!canInspectReadiness || blockingSignature === null) {
    return null;
  }

  const storedSignature = safeLocalStorage.getItem(SETUP_BANNER_DISMISSED_KEY);
  const isDismissed =
    dismissedSignature === blockingSignature && storedSignature === blockingSignature;
  if (isDismissed) {
    return null;
  }

  const firstFailure = failedChecks[0];
  const summary =
    failedChecks.length === 1 && firstFailure
      ? `1 blocking setup check failed: ${firstFailure.title}.`
      : `${failedChecks.length} blocking setup checks require attention.`;

  const handleDismiss = (): void => {
    safeLocalStorage.setItem(SETUP_BANNER_DISMISSED_KEY, blockingSignature);
    setDismissedSignature(blockingSignature);
  };

  return (
    <div className="setup-banner" role="region" aria-label="Deployment readiness warning">
      <div style={{ display: "flex", alignItems: "center", gap: "8px", minWidth: 0 }}>
        <AlertTriangle size={16} aria-hidden="true" style={{ flexShrink: 0 }} />
        <span>{summary}</span>
      </div>
      <div style={{ display: "flex", alignItems: "center", gap: "8px", flexShrink: 0 }}>
        <Button asChild variant="secondary" size="sm">
          <Link to="/setup">Review setup</Link>
        </Button>
        <button
          type="button"
          className="btn btn--ghost btn--icon"
          aria-label="Dismiss setup banner"
          onClick={handleDismiss}
        >
          <X size={14} aria-hidden="true" />
        </button>
      </div>
    </div>
  );
}
