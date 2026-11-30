// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import type { ReactElement } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { AccountSection } from "./sections/AccountSection";
import { AiSection } from "./sections/AiSection";
import { ApiKeysSection } from "./sections/ApiKeysSection";
import { BackupsSection } from "./sections/BackupsSection";
import { DevMailSection } from "./sections/DevMailSection";
import { InboxesSection } from "./sections/InboxesSection";
import { MailDeliverySection } from "./sections/MailDeliverySection";
import { MailRecoverySection } from "./sections/MailRecoverySection";
import { McpSection } from "./sections/McpSection";
import { ReadinessSection } from "./sections/ReadinessSection";
import { SatisfactionSection } from "./sections/SatisfactionSection";
import {
  isSettingsSectionId,
  SETTINGS_SECTIONS,
  type SettingsSectionId,
} from "./sections/sectionMeta";
import { SecuritySection } from "./sections/SecuritySection";
import { SlaSection } from "./sections/SlaSection";
import { WebhooksSection } from "./sections/WebhooksSection";
import { WorkspaceSection } from "./sections/WorkspaceSection";

export interface SettingsPageProps {
  readonly defaultSection?: SettingsSectionId;
}

function renderActiveSection(section: SettingsSectionId): ReactElement {
  switch (section) {
    case "readiness":
      return <ReadinessSection />;
    case "security":
      return <SecuritySection />;
    case "workspace":
      return <WorkspaceSection />;
    case "inboxes":
      return <InboxesSection />;
    case "mail-delivery":
      return <MailDeliverySection />;
    case "mail-recovery":
      return <MailRecoverySection />;
    case "sla":
      return <SlaSection />;
    case "satisfaction":
      return <SatisfactionSection />;
    case "api-keys":
      return <ApiKeysSection />;
    case "mcp":
      return <McpSection />;
    case "webhooks":
      return <WebhooksSection />;
    case "backups":
      return <BackupsSection />;
    case "ai":
      return <AiSection />;
    case "account":
      return <AccountSection />;
    case "dev-mail":
      return <DevMailSection />;
  }
}

export function SettingsPage({ defaultSection = "readiness" }: SettingsPageProps): ReactElement {
  const params = useParams<{ section?: string }>();
  const [searchParams] = useSearchParams();

  const rawSection = params.section ?? searchParams.get("section") ?? undefined;
  const activeSection: SettingsSectionId = isSettingsSectionId(rawSection)
    ? rawSection
    : defaultSection;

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

        {renderActiveSection(activeSection)}
      </div>
    </div>
  );
}

export default SettingsPage;
