// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { AlertTriangle, X } from "lucide-react";
import { useEffect, useState, type ReactElement } from "react";
import { Link } from "react-router";
import { Button } from "../components/ui/Button";
import { useReadiness } from "../hooks/useWorkspaceData";
import { safeLocalStorage, SETUP_BANNER_DISMISSED_KEY } from "../lib/safeStorage";
import { useAuth } from "../providers/AuthProvider";

export function SetupBanner(): ReactElement | null {
  const { session } = useAuth();
  const orgId = session?.organization.id;
  const canInspectReadiness = session?.role === "owner" || session?.role === "admin";
  const readiness = useReadiness(orgId, canInspectReadiness);

  const [dismissedSignature, setDismissedSignature] = useState(() =>
    safeLocalStorage.getItem(SETUP_BANNER_DISMISSED_KEY),
  );

  const failedChecks = (readiness.data?.checks ?? []).filter((check) => check.status === "failed");
  const failedIds = failedChecks.map((check) => check.id).sort();
  // Identifies this set of failures, so that a dismissal does not hide a different one.
  const signature = failedIds.length > 0 ? `${orgId}:${failedIds.join(",")}` : null;

  useEffect(() => {
    if (readiness.isSuccess && safeLocalStorage.getItem(SETUP_BANNER_DISMISSED_KEY) !== signature) {
      safeLocalStorage.removeItem(SETUP_BANNER_DISMISSED_KEY);
    }
  }, [readiness.isSuccess, signature]);

  if (!canInspectReadiness || signature === null) {
    return null;
  }
  if (
    dismissedSignature === signature &&
    safeLocalStorage.getItem(SETUP_BANNER_DISMISSED_KEY) === signature
  ) {
    return null;
  }

  const handleDismiss = (): void => {
    safeLocalStorage.setItem(SETUP_BANNER_DISMISSED_KEY, signature);
    setDismissedSignature(signature);
  };

  return (
    <div className="setup-banner" role="region" aria-label="Deployment readiness warning">
      <div className="row" style={{ flexWrap: "nowrap", minWidth: 0 }}>
        <AlertTriangle size={16} aria-hidden="true" style={{ flexShrink: 0 }} />
        <span>
          {failedChecks.length === 1
            ? `1 blocking setup check failed: ${failedChecks[0]?.title}.`
            : `${failedChecks.length} blocking setup checks require attention.`}
        </span>
      </div>
      <div className="row" style={{ flexWrap: "nowrap", flexShrink: 0 }}>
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
