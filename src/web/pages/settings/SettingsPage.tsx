// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Suspense, type ComponentType, type ReactElement } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { SkeletonLines } from "../../components/ui/Skeleton";
import { useWorkspace } from "../../hooks/useWorkspace";
import { lazyNamed } from "../../lib/lazyNamed";
import {
  isSettingsSectionId,
  SETTINGS_SECTIONS,
  type SettingsSectionId,
} from "./sections/sectionMeta";

/** Each section is its own chunk: opening one must not download the other fourteen. */
const SECTION_COMPONENTS: Readonly<Record<SettingsSectionId, ComponentType>> = {
  readiness: lazyNamed(() => import("./sections/ReadinessSection"), "ReadinessSection"),
  security: lazyNamed(() => import("./sections/SecuritySection"), "SecuritySection"),
  workspace: lazyNamed(() => import("./sections/WorkspaceSection"), "WorkspaceSection"),
  inboxes: lazyNamed(() => import("./sections/InboxesSection"), "InboxesSection"),
  "mail-delivery": lazyNamed(() => import("./sections/MailDeliverySection"), "MailDeliverySection"),
  "mail-recovery": lazyNamed(() => import("./sections/MailRecoverySection"), "MailRecoverySection"),
  sla: lazyNamed(() => import("./sections/SlaSection"), "SlaSection"),
  satisfaction: lazyNamed(() => import("./sections/SatisfactionSection"), "SatisfactionSection"),
  "api-keys": lazyNamed(() => import("./sections/ApiKeysSection"), "ApiKeysSection"),
  mcp: lazyNamed(() => import("./sections/McpSection"), "McpSection"),
  webhooks: lazyNamed(() => import("./sections/WebhooksSection"), "WebhooksSection"),
  backups: lazyNamed(() => import("./sections/BackupsSection"), "BackupsSection"),
  ai: lazyNamed(() => import("./sections/AiSection"), "AiSection"),
  account: lazyNamed(() => import("./sections/AccountSection"), "AccountSection"),
  "dev-mail": lazyNamed(() => import("./sections/DevMailSection"), "DevMailSection"),
};

export function SettingsPage(): ReactElement {
  const { isAdmin } = useWorkspace();
  const params = useParams<{ section?: string }>();
  const [searchParams] = useSearchParams();

  const requested = params.section ?? searchParams.get("section") ?? undefined;
  // Readiness, the first section, is closed to agents.
  const landing = isAdmin ? "readiness" : "account";
  const activeSection = isSettingsSectionId(requested) ? requested : landing;
  const ActiveSection = SECTION_COMPONENTS[activeSection];

  return (
    <div className="standard-page">
      <header className="page-header">
        <div className="page-header-copy">
          <h1 className="page-title">Settings</h1>
          <p className="page-subtitle">
            Manage deployment readiness, Field-Level Encryption, mail delivery, SLAs, integrations,
            and account preferences.
          </p>
        </div>
      </header>

      <div className="settings-layout">
        <nav className="settings-nav" aria-label="Settings sections">
          {SETTINGS_SECTIONS.map((item) => (
            <Link
              key={item.id}
              to={`/settings/${item.id}`}
              className="settings-nav-link"
              aria-current={activeSection === item.id ? "page" : undefined}
            >
              {item.label}
            </Link>
          ))}
        </nav>

        <Suspense fallback={<SkeletonLines lines={5} />}>
          <ActiveSection />
        </Suspense>
      </div>
    </div>
  );
}
