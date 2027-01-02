// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Fragment, type ReactElement, type ReactNode } from "react";
import { QueryView, RefreshButton, type RefreshableQuery } from "../../../components/ui/QueryView";

export const SETTINGS_SECTIONS = [
  { id: "readiness", label: "Readiness" },
  { id: "security", label: "Security & Encryption" },
  { id: "workspace", label: "Workspace" },
  { id: "inboxes", label: "Inboxes" },
  { id: "mail-delivery", label: "Mail Delivery" },
  { id: "mail-recovery", label: "Mail Recovery" },
  { id: "sla", label: "SLA" },
  { id: "satisfaction", label: "Satisfaction" },
  { id: "api-keys", label: "API Keys" },
  { id: "mcp", label: "MCP" },
  { id: "webhooks", label: "Webhooks" },
  { id: "backups", label: "Backups" },
  { id: "ai", label: "AI Assistance" },
  { id: "account", label: "Account" },
  { id: "dev-mail", label: "Dev Mail" },
] as const;

export type SettingsSectionId = (typeof SETTINGS_SECTIONS)[number]["id"];

const SECTION_TITLES = new Map<string, string>(SETTINGS_SECTIONS.map((s) => [s.id, s.label]));

export function isSettingsSectionId(value: string | undefined): value is SettingsSectionId {
  return value !== undefined && SECTION_TITLES.has(value);
}

interface SettingsSectionShellProps {
  readonly id: SettingsSectionId;
  readonly description: string;
  readonly introExtra?: ReactNode;
  readonly children: ReactNode;
}

export function SettingsSectionShell({
  id,
  description,
  introExtra,
  children,
}: SettingsSectionShellProps): ReactElement {
  const headingId = `settings-heading-${id}`;
  return (
    <section
      className="settings-section"
      aria-labelledby={headingId}
      data-testid={`settings-section-${id}`}
    >
      <div className="settings-section-intro">
        <h2 id={headingId} className="settings-section-title">
          {SECTION_TITLES.get(id)}
        </h2>
        <p className="settings-section-desc">{description}</p>
        {introExtra}
      </div>
      <div className="settings-section-body">{children}</div>
    </section>
  );
}

interface SettingsQuerySectionProps<T> extends Omit<
  SettingsSectionShellProps,
  "children" | "introExtra"
> {
  readonly query: RefreshableQuery<T>;
  readonly errorTitle: string;
  readonly skeletonLines?: number;
  /** Shows a manual refresh button with this label once the data has loaded. */
  readonly refreshLabel?: string;
  /** Extra controls next to the refresh button. */
  readonly actions?: ReactNode;
  readonly children: (data: T) => ReactNode;
}

/** Section backed by a query: heading, loading skeleton and retryable error (Spec 03 §2.4). */
export function SettingsQuerySection<T>({
  query,
  errorTitle,
  skeletonLines = 5,
  refreshLabel,
  actions,
  children,
  ...shell
}: SettingsQuerySectionProps<T>): ReactElement {
  return (
    <SettingsSectionShell
      {...shell}
      introExtra={
        query.data !== undefined && refreshLabel ? (
          <div className="row" style={{ marginTop: "8px" }}>
            <RefreshButton query={query} label={refreshLabel} />
            {actions}
          </div>
        ) : null
      }
    >
      <QueryView query={query} errorTitle={errorTitle} skeletonLines={skeletonLines}>
        {children}
      </QueryView>
    </SettingsSectionShell>
  );
}

/** Two-column term/value grid for provider and key facts. */
export function FactList({
  items,
}: {
  readonly items: readonly (readonly [term: string, value: ReactNode])[];
}): ReactElement {
  return (
    <dl
      style={{
        display: "grid",
        gridTemplateColumns: "minmax(160px, auto) minmax(0, 1fr)",
        gap: "8px 16px",
        margin: 0,
        fontSize: "var(--text-ui)",
      }}
    >
      {items.map(([term, value]) => (
        <Fragment key={term}>
          <dt className="body-copy strong">{term}</dt>
          <dd style={{ margin: 0 }}>{value}</dd>
        </Fragment>
      ))}
    </dl>
  );
}
