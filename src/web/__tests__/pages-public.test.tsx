// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactElement, ReactNode } from "react";
import { MemoryRouter, Route, Routes } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { axe } from "vitest-axe";
import { createAppQueryClient } from "../lib/queryClient";
import { AutomationsPage } from "../pages/AutomationsPage";
import { CustomersPage } from "../pages/CustomersPage";
import { DashboardPage } from "../pages/DashboardPage";
import { KnowledgeBasePage } from "../pages/KnowledgeBasePage";
import { HelpCenterPage } from "../pages/public/HelpCenterPage";
import { RatePage } from "../pages/public/RatePage";
import { ReportsPage } from "../pages/ReportsPage";
import { TeamPage } from "../pages/TeamPage";
import { AuthProvider } from "../providers/AuthProvider";
import { ThemeProvider } from "../providers/ThemeProvider";
import { ToastProvider } from "../providers/ToastProvider";
import type {
  AuthSession,
  AutomationRuleRecord,
  AutomationRunRecord,
  CsatPublicStateResponse,
  CustomerDetailResponse,
  CustomerRecord,
  DashboardResponse,
  KbArticleRecord,
  OrganizationMember,
  PublicHelpCenterDetailResponse,
  PublicHelpCenterListResponse,
  ReportSummaryResponse,
  Role,
} from "../types/api";

function makeSession(role: Role = "owner"): AuthSession {
  return {
    user: {
      id: "usr_self",
      email: "owner@rezolv.help",
      name: "Alice Owner",
      avatarUrl: null,
    },
    organization: {
      id: "org_acme",
      name: "Acme Support",
      slug: "acme-support",
      supportEmail: "support@rezolv.help",
    },
    role,
    memberships: [
      {
        organizationId: "org_acme",
        organizationName: "Acme Support",
        organizationSlug: "acme-support",
        role,
      },
    ],
    deploymentMode: "single_tenant",
    searchEncryptionMode: "blind_tokens",
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function renderWorkspacePage(
  element: ReactElement,
  options: { readonly role?: Role; readonly initialEntry?: string } = {},
) {
  const queryClient = createAppQueryClient();
  queryClient.setDefaultOptions({
    queries: { retry: false },
    mutations: { retry: false },
  });
  return render(
    <ThemeProvider initialTheme="light">
      <QueryClientProvider client={queryClient}>
        <AuthProvider initialSession={makeSession(options.role ?? "owner")}>
          <ToastProvider>
            <MemoryRouter initialEntries={[options.initialEntry ?? "/"]}>
              <main>{element}</main>
            </MemoryRouter>
          </ToastProvider>
        </AuthProvider>
      </QueryClientProvider>
    </ThemeProvider>,
  );
}

function renderPublicRoute(children: ReactNode, initialEntries: string[]) {
  const queryClient = createAppQueryClient();
  queryClient.setDefaultOptions({
    queries: { retry: false },
    mutations: { retry: false },
  });
  return render(
    <ThemeProvider initialTheme="light">
      <QueryClientProvider client={queryClient}>
        <MemoryRouter initialEntries={initialEntries}>{children}</MemoryRouter>
      </QueryClientProvider>
    </ThemeProvider>,
  );
}

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
  vi.restoreAllMocks();
});

// ---------------------------------------------------------------------------
// 1. DashboardPage
// ---------------------------------------------------------------------------

describe("DashboardPage", () => {
  it("renders 5 KPI filter links, zero-inbox banner, recent tickets/activity actor badges, and passes axe", async () => {
    const now = Date.now();
    const dashboardData: DashboardResponse = {
      kpis: {
        all: 25,
        open: 7,
        overdue: 2,
        due_soon: 1,
        pending: 3,
        unassigned: 4,
        mine: 5,
        waiting: 2,
        snoozed: 1,
        resolved: 11,
        closed: 2,
        unreadNotifications: 3,
      },
      recentTickets: [
        {
          id: "tkt_101",
          number: 101,
          customerId: "cus_1",
          inboxId: null,
          subject: "Billing invoice missing",
          status: "open",
          priority: "urgent",
          assignedUserId: "usr_self",
          lastMessagePreview: "Can you resend?",
          slaState: "breached",
          version: 1,
          createdAt: now - 3_600_000,
          updatedAt: now - 120_000,
        },
      ],
      recentActivity: [
        {
          id: "act_1",
          ticketId: "tkt_101",
          actorUserId: null,
          actorType: "automation",
          actorLabel: "Urgent Escalation",
          eventType: "automation.applied",
          entityType: "ticket",
          entityId: "tkt_101",
          metadata: {},
          createdAt: now - 60_000,
        },
        {
          id: "act_2",
          ticketId: null,
          actorUserId: null,
          actorType: "api_key",
          actorLabel: "CI Integration",
          eventType: "ticket.created",
          entityType: "ticket",
          entityId: "tkt_101",
          metadata: {},
          createdAt: now - 180_000,
        },
      ],
    };

    globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/api/operations/dashboard")) {
        return jsonResponse(dashboardData);
      }
      if (url.includes("/api/organization/settings")) {
        return jsonResponse({
          organization: {
            id: "org_acme",
            name: "Acme Support",
            slug: "acme-support",
            supportEmail: "support@rezolv.help",
            createdAt: now,
            updatedAt: now,
          },
          settings: {
            satisfaction: { enabled: false },
            ai: {
              aiEnabled: false,
              aiEgressConsent: false,
              aiEgressConsentAt: null,
              aiEgressConsentByUserId: null,
            },
            retention: {
              resolvedTicketRetentionDays: null,
              closedTicketRetentionDays: null,
              auditLogRetentionDays: null,
            },
            general: {},
          },
        });
      }
      if (url.includes("/api/organization/inboxes")) {
        return jsonResponse({ items: [] });
      }
      return jsonResponse({ error: { code: "not_found", message: "Not found" } }, 404);
    });

    const { container } = renderWorkspacePage(<DashboardPage />);

    expect(await screen.findByText("Billing invoice missing")).toBeInTheDocument();
    expect(screen.getByText(/No active support inbox configured/i)).toBeInTheDocument();

    // Verify all 5 KPI links match exact queue filters
    const openLink = screen.getByRole("link", { name: /Open 7/i });
    expect(openLink).toHaveAttribute("href", "/inbox?queue=open");
    expect(screen.getByRole("link", { name: /Overdue 2/i })).toHaveAttribute(
      "href",
      "/inbox?queue=overdue",
    );
    expect(screen.getByRole("link", { name: /Unassigned 4/i })).toHaveAttribute(
      "href",
      "/inbox?queue=unassigned",
    );
    expect(screen.getByRole("link", { name: /Mine 5/i })).toHaveAttribute(
      "href",
      "/inbox?queue=mine",
    );
    expect(screen.getByRole("link", { name: /Resolved 11/i })).toHaveAttribute(
      "href",
      "/inbox?queue=resolved",
    );

    // Recent ticket link & actor badges
    expect(screen.getByRole("link", { name: /Billing invoice missing/i })).toHaveAttribute(
      "href",
      "/inbox/tkt_101",
    );
    expect(screen.getByText("Automation")).toBeInTheDocument();
    expect(screen.getByText("API Key")).toBeInTheDocument();

    const results = await axe(container);
    expect(results.violations).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// 2. CustomersPage & CustomerDetailSheet
// ---------------------------------------------------------------------------

describe("CustomersPage & CustomerDetailSheet", () => {
  const now = Date.now();
  const custA: CustomerRecord = {
    id: "cus_a",
    organizationId: "org_acme",
    name: "Alice Customer",
    email: "alice@customer.test",
    company: "Alpha Co",
    phone: "+1-555-0100",
    notes: "VIP billing notes",
    encKeyVersion: "k1",
    lastContactedAt: now - 300_000,
    createdAt: now - 86_400_000,
    updatedAt: now - 300_000,
  };
  const custB: CustomerRecord = {
    id: "cus_b",
    organizationId: "org_acme",
    name: "Bob Customer",
    email: "bob@customer.test",
    company: "Beta Co",
    phone: null,
    notes: "Beta notes",
    encKeyVersion: "k1",
    lastContactedAt: null,
    createdAt: now - 86_400_000,
    updatedAt: now - 600_000,
  };

  function makeDetail(c: CustomerRecord): CustomerDetailResponse {
    return {
      customer: c,
      identities: [
        {
          id: `idn_${c.id}`,
          organizationId: "org_acme",
          customerId: c.id,
          kind: "email",
          address: c.email,
          isPrimary: true,
          source: "manual",
          encKeyVersion: "k1",
          createdAt: now,
          updatedAt: now,
        },
      ],
      tags: [],
      tickets: [
        {
          id: `tkt_${c.id}`,
          number: c.id === "cus_a" ? 41 : 42,
          inboxId: null,
          subject: `Ticket for ${c.name}`,
          status: "open",
          priority: "normal",
          assignedUserId: null,
          assignedTeamId: null,
          lastMessagePreview: null,
          messageCount: 1,
          version: 1,
          createdAt: now,
          updatedAt: now,
        },
      ],
    };
  }

  it("opens keyed CustomerDetailSheet, handles 409 identity_in_use merge & GDPR erasure ConfirmAlertDialogs, and passes axe", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = (init?.method ?? "GET").toUpperCase();

      if (url === "/api/customers" && method === "GET") {
        return jsonResponse({ items: [custA, custB], nextCursor: null, hasMore: false });
      }
      if (url === "/api/customers/cus_a" && method === "GET") {
        return jsonResponse(makeDetail(custA));
      }
      if (url === "/api/customers/cus_b" && method === "GET") {
        return jsonResponse(makeDetail(custB));
      }
      if (url === "/api/customers/cus_a/identities" && method === "POST") {
        return jsonResponse(
          {
            error: {
              code: "identity_in_use",
              message: "This identity is already associated with another customer.",
              details: { ownerCustomerId: "cus_b" },
            },
          },
          409,
        );
      }
      if (url === "/api/customers/cus_a/merge" && method === "POST") {
        return jsonResponse({
          customer: custA,
          movedTickets: 1,
          movedIdentities: 1,
          movedCsatSurveys: 0,
        });
      }
      if (url === "/api/privacy/customers/cus_a" && method === "DELETE") {
        return jsonResponse({
          status: "completed",
          deleted: true,
          customerId: "cus_a",
          erasedTickets: 1,
          deletedAttachments: 0,
        });
      }
      return jsonResponse({ error: { code: "not_found", message: "Not found" } }, 404);
    });
    globalThis.fetch = fetchMock;

    const { container } = renderWorkspacePage(<CustomersPage />, { role: "owner" });

    expect(await screen.findByText("Alice Customer")).toBeInTheDocument();
    const initialAxe = await axe(container);
    expect(initialAxe.violations).toHaveLength(0);

    // Open Customer A sheet
    await user.click(screen.getByRole("button", { name: "Alice Customer" }));
    expect(await screen.findByLabelText("Team notes")).toHaveValue("VIP billing notes");
    // Owner sees internal GDPR export toggle
    expect(screen.getByLabelText(/Include internal notes & audit metadata/i)).toBeInTheDocument();

    // Trigger 409 identity_in_use conflict -> merge prompt -> ConfirmAlertDialog
    await user.type(screen.getByPlaceholderText(/Add alternate email/i), "bob@customer.test");
    await user.click(screen.getByRole("button", { name: /^Add$/i }));

    expect(await screen.findByText(/already belongs to another customer/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Merge into Alice Customer/i }));

    const mergeDialog = await screen.findByRole("alertdialog");
    expect(within(mergeDialog).getByText("Merge customers?")).toBeInTheDocument();
    await user.click(within(mergeDialog).getByRole("button", { name: "Confirm merge" }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/customers/cus_a/merge",
        expect.objectContaining({
          method: "POST",
          body: JSON.stringify({ sourceCustomerId: "cus_b" }),
        }),
      );
    });

    // Trigger GDPR Erasure ConfirmAlertDialog
    await user.click(screen.getByRole("button", { name: /Erase customer/i }));
    const eraseDialog = await screen.findByRole("alertdialog");
    expect(within(eraseDialog).getByText("Erase customer permanently?")).toBeInTheDocument();
    await user.click(within(eraseDialog).getByRole("button", { name: "Erase permanently" }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith(
        "/api/privacy/customers/cus_a",
        expect.objectContaining({ method: "DELETE" }),
      );
    });
  });

  it("hides ?audience=internal GDPR toggle for non-owner admins", async () => {
    const user = userEvent.setup();
    globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "/api/customers") {
        return jsonResponse({ items: [custA], nextCursor: null, hasMore: false });
      }
      if (url === "/api/customers/cus_a") {
        return jsonResponse(makeDetail(custA));
      }
      return jsonResponse({ error: { code: "not_found", message: "Not found" } }, 404);
    });

    renderWorkspacePage(<CustomersPage />, { role: "admin" });
    await user.click(await screen.findByRole("button", { name: "Alice Customer" }));
    await screen.findByLabelText("Team notes");

    expect(screen.getByRole("button", { name: /Export GDPR JSON/i })).toBeInTheDocument();
    expect(screen.queryByLabelText(/Include internal notes/i)).not.toBeInTheDocument();
  });

  it("resets keyed CustomerDetailSheet state cleanly when switching customers", async () => {
    const user = userEvent.setup();
    globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "/api/customers") {
        return jsonResponse({ items: [custA, custB], nextCursor: null, hasMore: false });
      }
      if (url === "/api/customers/cus_a") {
        return jsonResponse(makeDetail(custA));
      }
      if (url === "/api/customers/cus_b") {
        return jsonResponse(makeDetail(custB));
      }
      return jsonResponse({ error: { code: "not_found", message: "Not found" } }, 404);
    });

    renderWorkspacePage(<CustomersPage />, { role: "owner" });
    await user.click(await screen.findByRole("button", { name: "Alice Customer" }));
    const notesA = await screen.findByLabelText("Team notes");
    expect(notesA).toHaveValue("VIP billing notes");
    await user.type(notesA, " unsaved draft");

    // Close and open Customer B -> keyed sheet remounts with Customer B's clean state
    await user.click(screen.getByRole("button", { name: "Close panel" }));
    await user.click(screen.getByRole("button", { name: "Bob Customer" }));
    expect(await screen.findByLabelText("Team notes")).toHaveValue("Beta notes");
    expect(screen.getByLabelText("Full name")).toHaveValue("Bob Customer");
  });
});

// ---------------------------------------------------------------------------
// 3. AutomationsPage
// ---------------------------------------------------------------------------

describe("AutomationsPage", () => {
  it("preserves enabled: false on keyed edit form and submits multi-condition/action payload", async () => {
    const user = userEvent.setup();
    const now = Date.now();
    const pausedRule: AutomationRuleRecord = {
      id: "aut_1",
      organizationId: "org_acme",
      name: "Paused VIP Route",
      enabled: false,
      position: 0,
      conditions: [
        { type: "subject_contains", operator: "contains", value: "outage" },
        { type: "priority", operator: "equals", value: "urgent" },
      ],
      actions: [
        { type: "assign_user", value: "usr_agent_1" },
        { type: "set_status", value: "open" },
      ],
      createdByUserId: "usr_self",
      createdAt: now,
      updatedAt: now,
    };

    const runs: AutomationRunRecord[] = [
      {
        id: "run_1",
        organizationId: "org_acme",
        ruleId: "aut_1",
        ruleName: "Paused VIP Route",
        ticketId: "tkt_7",
        ticketNumber: 7,
        eventKey: "ticket.created",
        applied: [{ actionType: "assign_user", value: "usr_agent_1" }],
        createdAt: now - 60_000,
      },
    ];

    let capturedPatchBody: unknown = null;
    globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const path = url.split("?")[0];
      const method = (init?.method ?? "GET").toUpperCase();
      if (url === "/api/automations" && method === "GET") {
        return jsonResponse({ items: [pausedRule] });
      }
      if (path === "/api/automations/runs") {
        return jsonResponse({ items: runs, nextCursor: null, hasMore: false });
      }
      if (path === "/api/organization/members") {
        return jsonResponse({
          items: [
            {
              userId: "usr_agent_1",
              email: "sam@rezolv.help",
              name: "Sam Agent",
              avatarUrl: null,
              role: "agent",
              disabled: false,
              disabledAt: null,
              lastLoginAt: null,
              createdAt: now,
            },
          ],
        });
      }
      if (path === "/api/tags") {
        return jsonResponse({
          items: [
            {
              id: "tag_1",
              organizationId: "org_acme",
              name: "vip",
              color: "#1264a3",
              createdAt: now,
            },
          ],
        });
      }
      if (path === "/api/organization/inboxes") {
        return jsonResponse({ items: [] });
      }
      if (path === "/api/operations/teams") {
        return jsonResponse({ items: [] });
      }
      if (url === "/api/automations/aut_1" && method === "PATCH") {
        capturedPatchBody = JSON.parse(String(init?.body ?? "{}"));
        return jsonResponse({ rule: { ...pausedRule, ...(capturedPatchBody as object) } });
      }
      return jsonResponse({ error: { code: "not_found", message: "Not found" } }, 404);
    });

    renderWorkspacePage(<AutomationsPage />);

    expect(await screen.findByRole("heading", { name: "Paused VIP Route" })).toBeInTheDocument();
    expect(screen.getByText("Paused")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "#7" })).toHaveAttribute("href", "/inbox/tkt_7");

    // Edit paused rule and verify enabled checkbox remains unchecked and multi-step fields hydrate
    await user.click(screen.getByRole("button", { name: /^Edit$/i }));
    const enabledCheckbox = screen.getByRole("checkbox", { name: "Enabled" });
    expect(enabledCheckbox).not.toBeChecked();
    expect(screen.getByLabelText("Condition 1 value")).toHaveValue("outage");
    expect(screen.getByLabelText("Condition 2 value")).toHaveValue("urgent");
    expect(screen.getByLabelText("Action 1 value")).toHaveValue("usr_agent_1");
    expect(screen.getByLabelText("Action 2 value")).toHaveValue("open");

    await user.clear(screen.getByLabelText("Rule name"));
    await user.type(screen.getByLabelText("Rule name"), "Paused VIP Route v2");
    await user.click(screen.getByRole("button", { name: "Save changes" }));

    await waitFor(() => {
      expect(capturedPatchBody).toMatchObject({
        name: "Paused VIP Route v2",
        enabled: false,
        conditions: pausedRule.conditions,
        actions: pausedRule.actions,
      });
    });
  });
});

// ---------------------------------------------------------------------------
// 4. KnowledgeBasePage (409 kb_version_conflict reload banner)
// ---------------------------------------------------------------------------

describe("KnowledgeBasePage", () => {
  it("displays 409 kb_version_conflict banner without discarding edits and reloads latest version on click", async () => {
    const user = userEvent.setup();
    const now = Date.now();
    const articleV1: KbArticleRecord = {
      id: "kba_1",
      organizationId: "org_acme",
      title: "Resetting MFA",
      slug: "resetting-mfa",
      category: "Security",
      bodyFormat: "plain",
      body: "Original v1 steps.",
      status: "published",
      version: 1,
      publishedAt: now,
      createdByUserId: "usr_self",
      createdAt: now,
      updatedAt: now,
    };
    const articleV2: KbArticleRecord = {
      ...articleV1,
      version: 2,
      body: "Updated v2 steps from teammate.",
    };

    let currentArticle = articleV1;
    globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = (init?.method ?? "GET").toUpperCase();
      if (
        url.startsWith("/api/knowledge-base") &&
        url === "/api/knowledge-base" &&
        method === "GET"
      ) {
        return jsonResponse({ items: [currentArticle], nextCursor: null, hasMore: false });
      }
      if (url === "/api/knowledge-base/kba_1" && method === "PATCH") {
        currentArticle = articleV2;
        return jsonResponse(
          {
            error: {
              code: "kb_version_conflict",
              message: "This article changed in another session. Reload the latest version.",
            },
          },
          409,
        );
      }
      if (url === "/api/knowledge-base/kba_1" && method === "GET") {
        return jsonResponse({ article: articleV2 });
      }
      return jsonResponse({ error: { code: "not_found", message: "Not found" } }, 404);
    });

    renderWorkspacePage(<KnowledgeBasePage />);

    expect(screen.getByText("https://rezolv.help/help/acme-support")).toBeInTheDocument();
    expect(await screen.findByText("Resetting MFA")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /^Edit$/i }));
    const bodyTextarea = screen.getByLabelText("Article body");
    await user.clear(bodyTextarea);
    await user.type(bodyTextarea, "My local unsaved edits.");
    await user.click(screen.getByRole("button", { name: "Save article" }));

    // 409 conflict banner shown while preserving unsaved edits
    expect(await screen.findByText(/Version conflict detected/i)).toBeInTheDocument();
    expect(screen.getByLabelText("Article body")).toHaveValue("My local unsaved edits.");

    // Reload latest replaces form cleanly via new key (kba_1:2)
    await user.click(screen.getByRole("button", { name: /Reload latest/i }));
    await waitFor(() => {
      expect(screen.getByLabelText("Article body")).toHaveValue("Updated v2 steps from teammate.");
    });
    expect(screen.getByText("Edit article (v2)")).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// 5. ReportsPage (working Retry + CSV window matching)
// ---------------------------------------------------------------------------

describe("ReportsPage", () => {
  it("retries failed report fetches via query.refetch() and updates CSV export window link", async () => {
    const user = userEvent.setup();
    let attempts = 0;
    const summaryData: ReportSummaryResponse = {
      window: { days: 30, startAt: Date.now() - 30 * 86_400_000, endAt: Date.now() },
      kpis: {
        created: 42,
        resolved: 38,
        open: 9,
        overdue: 1,
        dueSoon: 2,
        avgFirstResponseMinutes: 25,
        avgResolutionMinutes: 135,
        csatAverage: 4.8,
        csatCount: 15,
        surveysSent: 20,
      },
      daily: [
        { date: "2026-11-29", created: 10, resolved: 8 },
        { date: "2026-11-30", created: 5, resolved: 6 },
      ],
      byStatus: { open: 5, pending: 2, waiting_customer: 2, resolved: 30, closed: 8 },
      byPriority: { urgent: 3, high: 9, normal: 25, low: 5 },
      sampled: { responseTruncated: false, resolutionTruncated: false, limit: 5000 },
    };

    globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.startsWith("/api/reports/summary")) {
        attempts += 1;
        if (attempts === 1) {
          return jsonResponse({ error: { code: "server_error", message: "D1 busy" } }, 500);
        }
        return jsonResponse(summaryData);
      }
      return jsonResponse({ error: { code: "not_found", message: "Not found" } }, 404);
    });

    renderWorkspacePage(<ReportsPage />);

    // First attempt fails -> Retry button works
    expect(await screen.findByText("Could not load reports")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Try again" }));

    expect(await screen.findByText("4.8 / 5")).toBeInTheDocument();
    expect(screen.getByText("25m")).toBeInTheDocument();
    expect(screen.getByText("2h 15m")).toBeInTheDocument();
    expect(screen.getByText(/15 responses/i)).toBeInTheDocument();

    const csvLink = screen.getByRole("link", { name: /Export CSV/i });
    expect(csvLink).toHaveAttribute("href", "/api/reports/export?days=30");

    // Switching reporting window updates CSV href
    await user.selectOptions(screen.getByLabelText("Reporting window"), "7");
    await waitFor(() => {
      expect(screen.getByRole("link", { name: /Export CSV/i })).toHaveAttribute(
        "href",
        "/api/reports/export?days=7",
      );
    });
  });
});

// ---------------------------------------------------------------------------
// 6. TeamPage (hierarchy + copyable invite URL)
// ---------------------------------------------------------------------------

describe("TeamPage", () => {
  it("enforces owner > admin > agent management hierarchy and displays copyable invite link", async () => {
    const user = userEvent.setup();
    const now = Date.now();
    const members: OrganizationMember[] = [
      {
        userId: "usr_owner",
        email: "boss@rezolv.help",
        name: "Boss Owner",
        avatarUrl: null,
        role: "owner",
        disabled: false,
        disabledAt: null,
        lastLoginAt: now,
        createdAt: now,
      },
      {
        userId: "usr_self",
        email: "owner@rezolv.help",
        name: "Alice Admin",
        avatarUrl: null,
        role: "admin",
        disabled: false,
        disabledAt: null,
        lastLoginAt: now,
        createdAt: now,
      },
      {
        userId: "usr_agent",
        email: "sam@rezolv.help",
        name: "Sam Agent",
        avatarUrl: null,
        role: "agent",
        disabled: false,
        disabledAt: null,
        lastLoginAt: now,
        createdAt: now,
      },
    ];

    globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const path = url.split("?")[0];
      const method = (init?.method ?? "GET").toUpperCase();
      if (path === "/api/organization/members") {
        return jsonResponse({ items: members });
      }
      if (path === "/api/organization/invitations" && method === "GET") {
        return jsonResponse({ items: [] });
      }
      if (path === "/api/organization/invitations" && method === "POST") {
        return jsonResponse(
          {
            invitation: {
              id: "inv_1",
              email: "newbie@rezolv.help",
              role: "agent",
              invitedByUserId: "usr_self",
              expiresAt: now + 86_400_000,
              acceptedAt: null,
              createdAt: now,
            },
            inviteUrl: "https://rezolv.help/accept-invite?token=tok_abc123",
          },
          201,
        );
      }
      return jsonResponse({ error: { code: "not_found", message: "Not found" } }, 404);
    });

    renderWorkspacePage(<TeamPage />, { role: "admin" });

    expect(await screen.findByText("Sam Agent")).toBeInTheDocument();

    // Admin can only disable Agent (1 Disable button total: not for Boss Owner or self)
    expect(screen.getAllByRole("button", { name: /^Disable$/i })).toHaveLength(1);

    // Send invite & verify generated URL + Copy invite link button
    await user.type(screen.getByLabelText("Email address"), "newbie@rezolv.help");
    await user.click(screen.getByRole("button", { name: /Send invite/i }));

    expect(
      await screen.findByText("https://rezolv.help/accept-invite?token=tok_abc123"),
    ).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Copy invite link/i })).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// 7. Public HelpCenterPage (plain <script> literal, 404 recovery, axe)
// ---------------------------------------------------------------------------

describe("HelpCenterPage", () => {
  it("renders bodyFormat: 'plain' <script> literally without sniffing HTML, handles 404 recovery, and passes axe", async () => {
    const user = userEvent.setup();
    const now = Date.now();
    const listResponse: PublicHelpCenterListResponse = {
      organization: { name: "Acme Support", slug: "acme-support" },
      categories: ["Security"],
      items: [
        {
          id: "kba_plain",
          title: "Plain Text Guide",
          slug: "plain-guide",
          category: "Security",
          bodyFormat: "plain",
          body: "Latency < 30s.\n\n<script>alert('xss')</script>",
          publishedAt: now,
          updatedAt: now,
        },
      ],
      nextCursor: null,
      hasMore: false,
    };
    const plainArticleResponse: PublicHelpCenterDetailResponse = {
      organization: { name: "Acme Support", slug: "acme-support" },
      article: listResponse.items[0]!,
    };

    globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "/api/help-center/acme-support/missing-article") {
        return jsonResponse({ error: { code: "not_found", message: "Not found" } }, 404);
      }
      if (url === "/api/help-center/acme-support/plain-guide") {
        return jsonResponse(plainArticleResponse);
      }
      if (url.startsWith("/api/help-center/acme-support")) {
        return jsonResponse(listResponse);
      }
      return jsonResponse({ error: { code: "not_found", message: "Not found" } }, 404);
    });

    // Start on a 404 article route to verify clean 404 recovery -> Back to Help Center -> plain article
    const { container } = renderPublicRoute(
      <Routes>
        <Route path="/help/:workspace" element={<HelpCenterPage />} />
        <Route path="/help/:workspace/:articleSlug" element={<HelpCenterPage />} />
      </Routes>,
      ["/help/acme-support/missing-article"],
    );

    expect(await screen.findByText("Article not found")).toBeInTheDocument();
    const backLinks = screen.getAllByRole("link", { name: "Back to Help Center" });
    expect(backLinks[0]).toHaveAttribute("href", "/help/acme-support");

    // Navigate back to Help Center list -> error clears cleanly
    await user.click(backLinks[0]!);
    expect(await screen.findByText("Acme Support Help Center")).toBeInTheDocument();

    const listAxe = await axe(container);
    expect(listAxe.violations).toHaveLength(0);

    // Open plain article -> literal <script> rendered inside <p>, zero <script> tags in DOM
    await user.click(screen.getByRole("link", { name: /Plain Text Guide/i }));
    expect(await screen.findByText("<script>alert('xss')</script>")).toBeInTheDocument();
    expect(screen.getByText("Latency < 30s.")).toBeInTheDocument();
    expect(container.querySelector("script")).toBeNull();

    const articleAxe = await axe(container);
    expect(articleAxe.violations).toHaveLength(0);
  });

  it("renders bodyFormat: 'html' through sanitizeHtml (strips scripts, enforces safe anchors) and encodes route params", async () => {
    const now = Date.now();
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      jsonResponse({
        organization: { name: "Acme Support", slug: "acme support" },
        article: {
          id: "kba_html",
          title: "HTML Guide",
          slug: "html guide",
          category: "Docs",
          bodyFormat: "html",
          body: '<p>Read <strong>carefully</strong></p><script>alert(1)</script><a href="https://rezolv.help">Portal</a><a href="javascript:alert(2)">Bad</a>',
          publishedAt: now,
          updatedAt: now,
        },
      }),
    );
    globalThis.fetch = fetchMock;

    const { container } = renderPublicRoute(
      <Routes>
        <Route path="/help/:workspace/:articleSlug" element={<HelpCenterPage />} />
      </Routes>,
      ["/help/acme%20support/html%20guide"],
    );

    expect(await screen.findByText("HTML Guide")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/help-center/acme%20support/html%20guide",
      expect.anything(),
    );
    expect(container.querySelector("script")).toBeNull();
    const safeLink = screen.getByRole("link", { name: "Portal" });
    expect(safeLink).toHaveAttribute("href", "https://rezolv.help");
    expect(safeLink).toHaveAttribute("rel", "noopener noreferrer");
    expect(safeLink).toHaveAttribute("target", "_blank");
    expect(screen.queryByRole("link", { name: "Bad" })).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// 8. Public RatePage (deferred claim, write-once comment, hasComment, axe)
// ---------------------------------------------------------------------------

describe("RatePage", () => {
  it("never mutates on GET (link-scanner safe), submits explicitly on click, supports write-once follow-up comment, and passes axe", async () => {
    const user = userEvent.setup();
    const initialCsatState: CsatPublicStateResponse = {
      valid: true,
      expired: false,
      alreadyRated: false,
      hasComment: false,
      selectedRating: 5,
      submittedRating: null,
      ticketNumber: 88,
      organizationName: "Acme Support",
      canAddComment: false,
    };

    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = (init?.method ?? "GET").toUpperCase();
      if (url === "/api/csat/tok_survey" && method === "GET") {
        return jsonResponse(initialCsatState);
      }
      if (url === "/api/csat/tok_survey" && method === "POST") {
        const body = JSON.parse(String(init?.body ?? "{}")) as {
          rating?: number;
          comment?: string;
        };
        if (body.rating !== undefined) {
          return jsonResponse({
            ok: true,
            phase: "rating",
            surveyId: "csat_1",
            rating: body.rating,
            hasComment: false,
            respondedAt: Date.now(),
            canAddComment: true,
            ticketNumber: 88,
            organizationName: "Acme Support",
          });
        }
        return jsonResponse({
          ok: true,
          phase: "comment",
          surveyId: "csat_1",
          rating: 5,
          hasComment: true,
          respondedAt: Date.now(),
          canAddComment: false,
          ticketNumber: 88,
          organizationName: "Acme Support",
        });
      }
      return jsonResponse({ error: { code: "not_found", message: "Not found" } }, 404);
    });
    globalThis.fetch = fetchMock;

    const { container } = renderPublicRoute(
      <Routes>
        <Route path="/rate/:token" element={<RatePage />} />
      </Routes>,
      ["/rate/tok_survey"],
    );

    expect(await screen.findByText("How was your support experience?")).toBeInTheDocument();
    // Deferred claim invariant: ZERO POST requests after initial GET mount
    expect(
      fetchMock.mock.calls.filter(([, init]) => (init?.method ?? "GET").toUpperCase() === "POST"),
    ).toHaveLength(0);

    const axeBeforeSubmit = await axe(container);
    expect(axeBeforeSubmit.violations).toHaveLength(0);

    // Explicit click submits rating (without comment) -> transitions to write-once comment form
    await user.click(screen.getByRole("button", { name: "Submit rating" }));
    expect(await screen.findByText(/Rated: Great/i)).toBeInTheDocument();
    const followUpInput = screen.getByLabelText(/Add an optional note/i);
    fireEvent.change(followUpInput, { target: { value: "Super fast response!" } });
    await user.click(screen.getByRole("button", { name: "Save comment" }));

    // After write-once comment, shows recorded confirmation and hides textarea
    expect(await screen.findByText("Thanks — your note has been recorded.")).toBeInTheDocument();
    expect(screen.queryByRole("textbox")).not.toBeInTheDocument();

    const axeAfterSubmit = await axe(container);
    expect(axeAfterSubmit.violations).toHaveLength(0);
  });

  it("honors alreadyRated + hasComment=true without rendering comment box and handles invalid rating safely", async () => {
    const stateWithComment = {
      valid: true,
      expired: false,
      alreadyRated: true,
      hasComment: true,
      selectedRating: null,
      submittedRating: 99,
      ticketNumber: 90,
      organizationName: "Acme Support",
      canAddComment: false,
    };

    globalThis.fetch = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse(stateWithComment));

    renderPublicRoute(
      <Routes>
        <Route path="/rate/:token" element={<RatePage />} />
      </Routes>,
      ["/rate/tok_done"],
    );

    expect(await screen.findByText("Thanks — your note has been recorded.")).toBeInTheDocument();
    expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
    expect(screen.queryByText(/undefined/i)).not.toBeInTheDocument();
    expect(screen.getByText("Rating recorded")).toBeInTheDocument();
  });
});
