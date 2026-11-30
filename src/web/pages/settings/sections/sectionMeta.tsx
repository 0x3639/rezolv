// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import type { ReactElement, ReactNode } from "react";
import type { Role } from "../../../types/api";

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

const SECTION_ID_SET = new Set<string>(SETTINGS_SECTIONS.map((s) => s.id));

export function isSettingsSectionId(value: string | undefined): value is SettingsSectionId {
  return value !== undefined && SECTION_ID_SET.has(value);
}

export function isAdminRole(role: Role | undefined): boolean {
  return role === "owner" || role === "admin";
}

export function getErrorMessage(
  error: unknown,
  fallback = "An unexpected error occurred.",
): string {
  if (error instanceof Error && error.message.trim().length > 0) {
    return error.message;
  }
  if (typeof error === "string" && error.trim().length > 0) {
    return error;
  }
  return fallback;
}

export async function copyText(text: string): Promise<boolean> {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      return false;
    }
  }
  return false;
}

/**
 * Safely wraps a string in POSIX single quotes so interpolated API keys or URLs
 * cannot trigger shell expansion when copied into a terminal.
 */
export function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

export interface SettingsSectionShellProps {
  readonly id: SettingsSectionId;
  readonly title: string;
  readonly description: string;
  readonly introExtra?: ReactNode;
  readonly children: ReactNode;
}

export function SettingsSectionShell({
  id,
  title,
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
          {title}
        </h2>
        <p className="settings-section-desc">{description}</p>
        {introExtra}
      </div>
      <div className="settings-section-body">{children}</div>
    </section>
  );
}
