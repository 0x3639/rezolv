// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import {
  BarChart3,
  BookOpen,
  Inbox,
  LayoutDashboard,
  Settings,
  UserCog,
  Users,
  Zap,
  type LucideIcon,
} from "lucide-react";

interface NavItem {
  readonly label: string;
  readonly to: string;
  readonly Icon: LucideIcon;
  /** Pressed after `G` to open the page. */
  readonly chordKey: string;
  /** Shown and searched in the command palette. */
  readonly subtitle: string;
  readonly keywords: string;
}

interface NavGroup {
  readonly id: string;
  readonly label: string;
  readonly items: readonly NavItem[];
}

/** Every workspace page: the navigation rail, command palette and `G` chords all read this list. */
export const NAV_GROUPS: readonly NavGroup[] = [
  {
    id: "rail-group-workspace",
    label: "Workspace",
    items: [
      {
        label: "Inbox",
        to: "/inbox",
        Icon: Inbox,
        chordKey: "i",
        subtitle: "Shared support queue",
        keywords: "inbox tickets queue triage",
      },
      {
        label: "Dashboard",
        to: "/dashboard",
        Icon: LayoutDashboard,
        chordKey: "d",
        subtitle: "Workspace KPIs and activity",
        keywords: "dashboard overview kpi metrics",
      },
      {
        label: "Customers",
        to: "/customers",
        Icon: Users,
        chordKey: "c",
        subtitle: "Customer directory and identities",
        keywords: "customers contacts directory people",
      },
    ],
  },
  {
    id: "rail-group-operations",
    label: "Operations",
    items: [
      {
        label: "Automations",
        to: "/automations",
        Icon: Zap,
        chordKey: "a",
        subtitle: "Ticket routing rules",
        keywords: "automations rules workflows routing",
      },
      {
        label: "Knowledge Base",
        to: "/knowledge-base",
        Icon: BookOpen,
        chordKey: "k",
        subtitle: "Help Center articles",
        keywords: "knowledge base kb docs help center articles",
      },
      {
        label: "Reports",
        to: "/reports",
        Icon: BarChart3,
        chordKey: "r",
        subtitle: "Volume, SLA, and CSAT",
        keywords: "reports analytics sla csat export csv",
      },
    ],
  },
  {
    id: "rail-group-admin",
    label: "Administration",
    items: [
      {
        label: "Team",
        to: "/team",
        Icon: UserCog,
        chordKey: "t",
        subtitle: "Members, roles, and invitations",
        keywords: "team members agents admins invites",
      },
      {
        label: "Settings",
        to: "/settings",
        Icon: Settings,
        chordKey: "s",
        subtitle: "Workspace, encryption, and mail",
        keywords: "settings configuration encryption fle mail webhooks api keys",
      },
    ],
  },
];

export const NAV_ITEMS: readonly NavItem[] = NAV_GROUPS.flatMap((group) => group.items);

/** Value for `aria-current` on a link to `to`; sub-pages keep their section marked. */
export function ariaCurrentPage(pathname: string, to: string): "page" | undefined {
  return pathname === to || pathname.startsWith(`${to}/`) ? "page" : undefined;
}
