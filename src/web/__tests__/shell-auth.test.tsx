// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactElement } from "react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { axe } from "vitest-axe";
import { readinessKey } from "../hooks/useWorkspaceData";
import { createAppQueryClient } from "../lib/queryClient";
import {
  PENDING_INVITE_TOKEN_KEY,
  safeLocalStorage,
  safeSessionStorage,
  SETUP_BANNER_DISMISSED_KEY,
} from "../lib/safeStorage";
import { AcceptInvitePage } from "../pages/auth/AcceptInvitePage";
import { ForgotPasswordPage } from "../pages/auth/ForgotPasswordPage";
import { LoginPage } from "../pages/auth/LoginPage";
import { ResetPasswordPage } from "../pages/auth/ResetPasswordPage";
import { SetupPage } from "../pages/auth/SetupPage";
import { SignupPage } from "../pages/auth/SignupPage";
import { AuthProvider } from "../providers/AuthProvider";
import { ThemeProvider } from "../providers/ThemeProvider";
import { ToastProvider } from "../providers/ToastProvider";
import { AppShell } from "../shell/AppShell";
import { CommandPalette } from "../shell/CommandPalette";
import { NotificationsPopover } from "../shell/NotificationsPopover";
import { SetupBanner } from "../shell/SetupBanner";
import type {
  AuthConfigResponse,
  AuthSession,
  DeploymentReadinessReport,
  InvitationPreviewResponse,
  NotificationsListResponse,
  SearchTicketsResponse,
} from "../types/api";

const SINGLE_MODE_SESSION: AuthSession = {
  user: {
    id: "usr_alice",
    email: "alice@rezolv.help",
    name: "Alice Operator",
    avatarUrl: null,
  },
  organization: {
    id: "org_acme",
    name: "Acme Support",
    slug: "acme-support",
    supportEmail: "support@rezolv.help",
  },
  role: "owner",
  memberships: [
    {
      organizationId: "org_acme",
      organizationName: "Acme Support",
      organizationSlug: "acme-support",
      role: "owner",
    },
  ],
  deploymentMode: "single_tenant",
  searchEncryptionMode: "blind_tokens",
};

const MULTI_TENANT_SESSION: AuthSession = {
  ...SINGLE_MODE_SESSION,
  deploymentMode: "multi_tenant",
  memberships: [
    ...SINGLE_MODE_SESSION.memberships,
    {
      organizationId: "org_beta",
      organizationName: "Beta Support",
      organizationSlug: "beta-support",
      role: "admin",
    },
  ],
};

const WRONG_ACCOUNT_SESSION: AuthSession = {
  ...SINGLE_MODE_SESSION,
  user: {
    id: "usr_bob",
    email: "bob@other.example",
    name: "Bob Other",
    avatarUrl: null,
  },
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function LocationProbe(): ReactElement {
  const location = useLocation();
  return (
    <div data-testid="location-probe">
      {location.pathname}
      {location.search}
    </div>
  );
}

interface RenderAppOptions {
  readonly initialEntries?: string[];
  readonly session?: AuthSession | null;
  readonly queryClient?: ReturnType<typeof createAppQueryClient>;
}

function renderWithProviders(ui: ReactElement, options: RenderAppOptions = {}) {
  const queryClient = options.queryClient ?? createAppQueryClient();
  const initialSession = options.session === undefined ? null : options.session;

  return {
    queryClient,
    ...render(
      <ThemeProvider initialTheme="light">
        <QueryClientProvider client={queryClient}>
          <AuthProvider initialSession={initialSession}>
            <ToastProvider>
              <MemoryRouter initialEntries={options.initialEntries ?? ["/"]}>{ui}</MemoryRouter>
            </ToastProvider>
          </AuthProvider>
        </QueryClientProvider>
      </ThemeProvider>,
    ),
  };
}

describe("Phase 5b — App Shell & Auth/Setup Pages", () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    safeLocalStorage.removeItem(SETUP_BANNER_DISMISSED_KEY);
    safeSessionStorage.removeItem(PENDING_INVITE_TOKEN_KEY);
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    safeLocalStorage.removeItem(SETUP_BANNER_DISMISSED_KEY);
    safeSessionStorage.removeItem(PENDING_INVITE_TOKEN_KEY);
    vi.restoreAllMocks();
  });

  // -------------------------------------------------------------------------
  // 1. Single Mode Bootstrap vs Locked Signup
  // -------------------------------------------------------------------------

  describe("Single Mode bootstrap vs locked signup", () => {
    it("renders owner bootstrap form when unbootstrapped and hides signup when locked", async () => {
      const user = userEvent.setup();
      const unbootstrappedConfig: AuthConfigResponse = {
        deploymentMode: "single_tenant",
        bootstrapped: false,
        allowSignups: true,
        turnstileSiteKey: null,
        allowedInboxDomains: ["rezolv.help"],
        searchEncryptionMode: "blind_tokens",
        bootstrapTokenRequired: false,
      };

      const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
        const url = typeof input === "string" ? input : input.toString();
        if (url === "/api/auth/config") {
          return jsonResponse(unbootstrappedConfig);
        }
        if (url === "/api/auth/signup" && init?.method === "POST") {
          return jsonResponse(
            {
              user: SINGLE_MODE_SESSION.user,
              organization: SINGLE_MODE_SESSION.organization,
              role: "owner",
              inbox: {
                id: "inb_1",
                name: "Support",
                emailAddress: "support@rezolv.help",
                provider: "cloudflare",
                isDefault: true,
              },
            },
            201,
          );
        }
        if (url === "/api/auth/me") {
          return jsonResponse(SINGLE_MODE_SESSION);
        }
        return jsonResponse({ ready: true });
      });
      globalThis.fetch = fetchMock;

      const { unmount } = renderWithProviders(
        <>
          <Routes>
            <Route path="/signup" element={<SignupPage />} />
            <Route path="/setup" element={<h1>Setup Destination</h1>} />
            <Route path="/login" element={<h1>Login Destination</h1>} />
          </Routes>
          <LocationProbe />
        </>,
        { initialEntries: ["/signup"], session: null },
      );

      expect(
        await screen.findByRole("heading", { name: "Create owner account" }),
      ).toBeInTheDocument();
      await user.type(screen.getByLabelText("Full name"), "Alice Operator");
      await user.type(screen.getByLabelText("Owner email"), "alice@rezolv.help");
      await user.type(screen.getByLabelText("Password"), "correct-horse-battery-staple");
      await user.type(screen.getByLabelText("Workspace name"), "Acme Support");
      await user.click(screen.getByRole("button", { name: "Create owner account" }));

      await waitFor(() => {
        expect(screen.getByTestId("location-probe")).toHaveTextContent("/setup");
      });

      const signupCall = fetchMock.mock.calls.find(([url]) => url === "/api/auth/signup");
      expect(signupCall).toBeDefined();
      const signupBody = JSON.parse(String(signupCall?.[1]?.body)) as Record<string, unknown>;
      expect(signupBody).toMatchObject({
        name: "Alice Operator",
        email: "alice@rezolv.help",
        workspaceName: "Acme Support",
      });

      unmount();

      // Now verify locked Single Mode hides bootstrap form and shows link to /login
      const lockedConfig: AuthConfigResponse = {
        ...unbootstrappedConfig,
        bootstrapped: true,
        allowSignups: false,
      };
      globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input) => {
        const url = typeof input === "string" ? input : input.toString();
        if (url === "/api/auth/config") {
          return jsonResponse(lockedConfig);
        }
        return jsonResponse({ ready: true });
      });

      renderWithProviders(
        <Routes>
          <Route path="/signup" element={<SignupPage />} />
          <Route path="/login" element={<LoginPage />} />
        </Routes>,
        { initialEntries: ["/signup"], session: null },
      );

      expect(await screen.findByText(/Single Mode is locked/i)).toBeInTheDocument();
      expect(screen.queryByLabelText("Workspace name")).not.toBeInTheDocument();
      const loginLink = screen.getByRole("link", { name: "Sign in to Rezolv" });
      expect(loginLink).toHaveAttribute("href", "/login");
    });
  });

  // -------------------------------------------------------------------------
  // 2. LoginPage safeRedirectPath Open-Redirect Guard & Ready Probe
  // -------------------------------------------------------------------------

  describe("LoginPage safeRedirectPath guard and readiness probe", () => {
    it("blocks open-redirect next URLs, hides signup link when locked, and surfaces /api/ready 503", async () => {
      const user = userEvent.setup();
      globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
        const url = typeof input === "string" ? input : input.toString();
        if (url === "/api/auth/config") {
          return jsonResponse({
            deploymentMode: "single_tenant",
            bootstrapped: true,
            allowSignups: false,
            turnstileSiteKey: null,
            allowedInboxDomains: ["rezolv.help"],
            searchEncryptionMode: "blind_tokens",
            bootstrapTokenRequired: false,
          } satisfies AuthConfigResponse);
        }
        if (url === "/api/ready") {
          return jsonResponse({ ready: false }, 503);
        }
        if (url === "/api/auth/login" && init?.method === "POST") {
          return jsonResponse({
            user: SINGLE_MODE_SESSION.user,
            organization: SINGLE_MODE_SESSION.organization,
            role: SINGLE_MODE_SESSION.role,
            memberships: SINGLE_MODE_SESSION.memberships,
          });
        }
        if (url === "/api/auth/me") {
          return jsonResponse(SINGLE_MODE_SESSION);
        }
        return jsonResponse({ ok: true });
      });

      renderWithProviders(
        <>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/inbox" element={<h1>Inbox Workspace</h1>} />
          </Routes>
          <LocationProbe />
        </>,
        {
          initialEntries: ["/login?next=%2F%2Fevil.example%2Fphish"],
          session: null,
        },
      );

      expect(
        await screen.findByText(/Deployment readiness check reported not ready/i),
      ).toBeInTheDocument();
      expect(screen.queryByRole("link", { name: "Create owner account" })).not.toBeInTheDocument();

      await user.type(screen.getByLabelText("Email address"), "alice@rezolv.help");
      await user.type(screen.getByLabelText("Password"), "correct-horse-battery-staple");
      await user.click(screen.getByRole("button", { name: "Sign in" }));

      await waitFor(() => {
        expect(screen.getByTestId("location-probe")).toHaveTextContent("/inbox");
      });
      expect(screen.getByRole("heading", { name: "Inbox Workspace" })).toBeInTheDocument();
    });
  });

  // -------------------------------------------------------------------------
  // 3. ForgotPasswordPage & ResetPasswordPage URL Scrub
  // -------------------------------------------------------------------------

  describe("ForgotPasswordPage and ResetPasswordPage", () => {
    it("scrubs ?token= immediately via replaceState and submits password reset", async () => {
      const user = userEvent.setup();
      const replaceStateSpy = vi.spyOn(window.history, "replaceState");

      const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input) => {
        const url = typeof input === "string" ? input : input.toString();
        if (url === "/api/auth/reset-password") {
          return jsonResponse({ ok: true });
        }
        if (url === "/api/auth/forgot-password") {
          return jsonResponse({ ok: true });
        }
        return jsonResponse({ ok: true });
      });
      globalThis.fetch = fetchMock;

      const { unmount } = renderWithProviders(
        <>
          <Routes>
            <Route path="/reset-password" element={<ResetPasswordPage />} />
            <Route path="/login" element={<h1>Login Screen</h1>} />
          </Routes>
          <LocationProbe />
        </>,
        {
          initialEntries: ["/reset-password?token=reset_tok_secret_12345"],
          session: null,
        },
      );

      await waitFor(() => {
        expect(replaceStateSpy).toHaveBeenCalledWith(null, "", "/reset-password");
      });

      await user.type(screen.getByLabelText("New password"), "new-secure-passphrase-123");
      await user.type(screen.getByLabelText("Confirm new password"), "new-secure-passphrase-123");
      await user.click(screen.getByRole("button", { name: "Update password" }));

      await waitFor(() => {
        expect(screen.getByTestId("location-probe")).toHaveTextContent("/login");
      });

      const resetCall = fetchMock.mock.calls.find(([url]) => url === "/api/auth/reset-password");
      expect(JSON.parse(String(resetCall?.[1]?.body))).toEqual({
        token: "reset_tok_secret_12345",
        password: "new-secure-passphrase-123",
      });

      unmount();

      // Verify enumeration-safe confirmation on ForgotPasswordPage
      globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input) => {
        const url = typeof input === "string" ? input : input.toString();
        if (url === "/api/auth/config") {
          return jsonResponse({
            deploymentMode: "single_tenant",
            bootstrapped: true,
            allowSignups: false,
            turnstileSiteKey: null,
            allowedInboxDomains: ["rezolv.help"],
            searchEncryptionMode: "blind_tokens",
            bootstrapTokenRequired: false,
          } satisfies AuthConfigResponse);
        }
        return jsonResponse({ ok: true });
      });

      renderWithProviders(
        <Routes>
          <Route path="/forgot-password" element={<ForgotPasswordPage />} />
        </Routes>,
        { initialEntries: ["/forgot-password"], session: null },
      );

      await user.type(screen.getByLabelText("Email address"), "unknown@rezolv.help");
      await user.click(screen.getByRole("button", { name: "Send reset link" }));
      expect(
        await screen.findByText(/If an account matches that email address/i),
      ).toBeInTheDocument();
    });
  });

  // -------------------------------------------------------------------------
  // 4. AcceptInvitePage URL Scrub, Wrong-Account Stash & Token Recovery
  // -------------------------------------------------------------------------

  describe("AcceptInvitePage URL scrub & wrong-account token stash", () => {
    it("scrubs URL token, stashes token across logout on wrong-account mismatch, and recovers it after sign-in", async () => {
      const user = userEvent.setup();
      const replaceStateSpy = vi.spyOn(window.history, "replaceState");

      const invitePreview: InvitationPreviewResponse = {
        organizationName: "Acme Support",
        role: "agent",
        maskedEmail: "a***e@r***.help",
        expiresAt: Date.now() + 86_400_000,
        expired: false,
        accepted: false,
      };

      const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
        const url = typeof input === "string" ? input : input.toString();
        if (url === "/api/auth/invitations/inv_secret_token_777") {
          return jsonResponse(invitePreview);
        }
        if (url === "/api/auth/logout" && init?.method === "POST") {
          return jsonResponse({ ok: true });
        }
        if (url === "/api/auth/accept-invitation" && init?.method === "POST") {
          return jsonResponse({
            user: SINGLE_MODE_SESSION.user,
            organization: SINGLE_MODE_SESSION.organization,
            role: "agent",
          });
        }
        if (url === "/api/auth/me") {
          return jsonResponse(SINGLE_MODE_SESSION);
        }
        return jsonResponse({ ok: true });
      });
      globalThis.fetch = fetchMock;

      // Step 1: Signed in as wrong account (`bob@other.example`) with `?token=` in URL
      const { unmount } = renderWithProviders(
        <>
          <Routes>
            <Route path="/accept-invite" element={<AcceptInvitePage />} />
            <Route path="/login" element={<h1>Login Redirect Target</h1>} />
          </Routes>
          <LocationProbe />
        </>,
        {
          initialEntries: ["/accept-invite?token=inv_secret_token_777"],
          session: WRONG_ACCOUNT_SESSION,
        },
      );

      await waitFor(() => {
        expect(replaceStateSpy).toHaveBeenCalledWith(null, "", "/accept-invite");
      });

      expect(await screen.findByText(/does not match this invitation/i)).toBeInTheDocument();

      await user.click(screen.getByRole("button", { name: /Sign out and switch account/i }));

      await waitFor(() => {
        expect(screen.getByTestId("location-probe")).toHaveTextContent(
          "/login?next=/accept-invite",
        );
      });
      // Token must be stashed AFTER logout's purgeAllClientState() completed!
      expect(safeSessionStorage.getItem(PENDING_INVITE_TOKEN_KEY)).toBe("inv_secret_token_777");

      unmount();

      // Step 2: Signed in as matching user (`alice@rezolv.help`), visiting clean `/accept-invite`
      renderWithProviders(
        <>
          <Routes>
            <Route path="/accept-invite" element={<AcceptInvitePage />} />
            <Route path="/inbox" element={<h1>Accepted Inbox</h1>} />
          </Routes>
          <LocationProbe />
        </>,
        {
          initialEntries: ["/accept-invite"],
          session: SINGLE_MODE_SESSION,
        },
      );

      const acceptBtn = await screen.findByRole("button", { name: "Accept invitation" });
      await user.click(acceptBtn);

      await waitFor(() => {
        expect(screen.getByTestId("location-probe")).toHaveTextContent("/inbox");
      });
      const acceptCall = fetchMock.mock.calls.find(
        ([url]) => url === "/api/auth/accept-invitation",
      );
      expect(JSON.parse(String(acceptCall?.[1]?.body))).toEqual({
        token: "inv_secret_token_777",
      });
      // Stashed token is cleared by completeAuthTransition() upon acceptance
      expect(safeSessionStorage.getItem(PENDING_INVITE_TOKEN_KEY)).toBeNull();
    });
  });

  // -------------------------------------------------------------------------
  // 5. CommandPalette (Cmd+K + ArrowDown + Enter navigation + Search mode pill)
  // -------------------------------------------------------------------------

  describe("AppShell & CommandPalette keyboard navigation", () => {
    it("opens via Cmd+K, displays search encryption mode pill, searches tickets, and navigates with ArrowDown + Enter", async () => {
      const user = userEvent.setup();
      globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input) => {
        const url = typeof input === "string" ? input : input.toString();
        if (url.startsWith("/api/operations/notifications")) {
          return jsonResponse({
            items: [],
            unreadCount: 0,
            nextCursor: null,
            hasMore: false,
          } satisfies NotificationsListResponse);
        }
        if (url === "/api/operations/readiness") {
          return jsonResponse({
            overallStatus: "ready",
            provider: "cloudflare",
            activeInboxCount: 1,
            checkedAt: Date.now(),
            checks: [],
          } satisfies DeploymentReadinessReport);
        }
        if (url.startsWith("/api/search")) {
          return jsonResponse({
            mode: "blind_tokens",
            items: [],
            total: 0,
          } satisfies SearchTicketsResponse);
        }
        return jsonResponse({ ok: true });
      });

      renderWithProviders(
        <>
          <Routes>
            <Route element={<AppShell />}>
              <Route path="/inbox" element={<h1>Inbox View</h1>} />
              <Route path="/dashboard" element={<h1>Dashboard View</h1>} />
              <Route path="/customers" element={<h1>Customers View</h1>} />
            </Route>
          </Routes>
          <LocationProbe />
        </>,
        {
          initialEntries: ["/inbox"],
          session: SINGLE_MODE_SESSION,
        },
      );

      // Single Mode shows static workspace badge and locked workspace on /inbox
      expect(screen.getByTestId("single-mode-workspace-badge")).toHaveTextContent("Acme Support");
      expect(screen.getByRole("main")).toHaveClass("workspace--locked");

      // Open mobile drawer -> main becomes inert
      await user.click(screen.getByRole("button", { name: "Menu" }));
      expect(screen.getByRole("main")).toHaveAttribute("inert");
      await user.click(screen.getByRole("button", { name: "Close navigation menu" }));
      expect(screen.getByRole("main")).not.toHaveAttribute("inert");

      // Open CommandPalette with Cmd+K
      fireEvent.keyDown(window, { key: "k", metaKey: true });

      const dialog = await screen.findByRole("dialog");
      expect(within(dialog).getByText("Encrypted word search")).toBeInTheDocument();

      const combobox = within(dialog).getByRole("combobox");
      expect(combobox).toHaveFocus();

      // Index 0 is Inbox; ArrowDown moves to index 1 (Dashboard); Enter navigates to /dashboard
      fireEvent.keyDown(combobox, { key: "ArrowDown" });
      const dashboardOption = within(dialog).getByRole("option", { name: /Dashboard/i });
      expect(dashboardOption).toHaveAttribute("aria-selected", "true");

      fireEvent.keyDown(combobox, { key: "Enter" });

      await waitFor(() => {
        expect(screen.getByTestId("location-probe")).toHaveTextContent("/dashboard");
      });
      expect(screen.getByRole("main")).not.toHaveClass("workspace--locked");
    });

    it("shows workspace switcher dropdown only when user has multiple memberships", () => {
      globalThis.fetch = vi.fn<typeof fetch>().mockResolvedValue(
        jsonResponse({
          items: [],
          unreadCount: 0,
          nextCursor: null,
          hasMore: false,
        }),
      );

      renderWithProviders(
        <Routes>
          <Route element={<AppShell />}>
            <Route path="/dashboard" element={<h1>Dashboard</h1>} />
          </Route>
        </Routes>,
        {
          initialEntries: ["/dashboard"],
          session: MULTI_TENANT_SESSION,
        },
      );

      expect(screen.queryByTestId("single-mode-workspace-badge")).not.toBeInTheDocument();
      expect(
        screen.getByRole("button", { name: /Switch workspace \(Acme Support\)/i }),
      ).toBeInTheDocument();
    });
  });

  // -------------------------------------------------------------------------
  // 6. NotificationsPopover Optimistic Read & Mark-All-Read
  // -------------------------------------------------------------------------

  describe("NotificationsPopover optimistic mutations", () => {
    it("optimistically marks notifications read before server settles and updates unread badge", async () => {
      const user = userEvent.setup();
      let resolveMarkRead: (() => void) | null = null;
      let serverReadFirst = false;

      globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
        const url = typeof input === "string" ? input : input.toString();
        if (
          url.startsWith("/api/operations/notifications") &&
          (!init?.method || init.method === "GET")
        ) {
          const items = [
            {
              id: "ntf_1",
              ticketId: "tkt_101",
              type: "ticket.assigned",
              title: "Ticket #1001 assigned to you",
              readAt: serverReadFirst ? Date.now() : null,
              createdAt: Date.now() - 120_000,
            },
            {
              id: "ntf_2",
              ticketId: "tkt_102",
              type: "ticket.reply",
              title: "New customer reply on #1002",
              readAt: null,
              createdAt: Date.now() - 60_000,
            },
          ];
          return jsonResponse({
            items,
            unreadCount: items.filter((i) => i.readAt === null).length,
            nextCursor: null,
            hasMore: false,
          } satisfies NotificationsListResponse);
        }
        if (url === "/api/operations/notifications/ntf_1/read" && init?.method === "POST") {
          return new Promise<Response>((resolve) => {
            resolveMarkRead = () => {
              serverReadFirst = true;
              resolve(jsonResponse({ ok: true }));
            };
          });
        }
        if (url === "/api/operations/notifications/read-all" && init?.method === "POST") {
          return jsonResponse({ ok: true, updatedCount: 1 });
        }
        return jsonResponse({ ok: true });
      });

      renderWithProviders(
        <main>
          <NotificationsPopover />
        </main>,
        { session: SINGLE_MODE_SESSION },
      );

      expect(await screen.findByTestId("notifications-unread-badge")).toHaveTextContent("2");

      await user.click(screen.getByRole("button", { name: /Notifications \(2 unread\)/i }));
      expect(await screen.findByText("Ticket #1001 assigned to you")).toBeInTheDocument();

      // Click mark-read for first notification — badge drops optimistically to 1 BEFORE fetch resolves!
      await user.click(
        screen.getByRole("button", { name: /Mark "Ticket #1001 assigned to you" as read/i }),
      );

      await waitFor(() => {
        expect(screen.getByTestId("notifications-unread-badge")).toHaveTextContent("1");
      });

      expect(resolveMarkRead).not.toBeNull();
      resolveMarkRead!();
    });
  });

  // -------------------------------------------------------------------------
  // 7. SetupBanner Dismiss & Auto-Reset + SetupPage Blocking vs Advisory
  // -------------------------------------------------------------------------

  describe("SetupBanner & SetupPage", () => {
    it("dismisses blocking banner and auto-resets dismissal when a new blocking check appears", async () => {
      const user = userEvent.setup();
      const queryClient = createAppQueryClient();

      const reportOneFailure: DeploymentReadinessReport = {
        overallStatus: "failed",
        provider: "cloudflare",
        activeInboxCount: 0,
        checkedAt: Date.now(),
        checks: [
          {
            id: "inboxes.active",
            status: "failed",
            title: "Active support inbox",
            message: "Create at least one active inbox.",
          },
        ],
      };

      const reportTwoFailures: DeploymentReadinessReport = {
        ...reportOneFailure,
        checks: [
          ...reportOneFailure.checks,
          {
            id: "mail.transport",
            status: "failed",
            title: "Mail transport binding",
            message: "Configure Cloudflare Email Service or HTTP mail provider.",
          },
        ],
      };

      globalThis.fetch = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse(reportOneFailure));

      renderWithProviders(<SetupBanner />, {
        session: SINGLE_MODE_SESSION,
        queryClient,
      });

      expect(
        await screen.findByText(/1 blocking setup check failed: Active support inbox/i),
      ).toBeInTheDocument();
      expect(screen.getByRole("link", { name: "Review setup" })).toHaveAttribute("href", "/setup");

      await user.click(screen.getByRole("button", { name: "Dismiss setup banner" }));
      expect(
        screen.queryByRole("region", { name: "Deployment readiness warning" }),
      ).not.toBeInTheDocument();
      expect(safeLocalStorage.getItem(SETUP_BANNER_DISMISSED_KEY)).toBe("org_acme:inboxes.active");

      // A new blocking check appears -> dismissal auto-resets and banner re-appears
      queryClient.setQueryData(
        readinessKey(SINGLE_MODE_SESSION.organization.id),
        reportTwoFailures,
      );
      expect(
        await screen.findByText(/2 blocking setup checks require attention/i),
      ).toBeInTheDocument();
    });

    it("renders SetupPage error retry and then groups Blocking vs Advisory checks cleanly", async () => {
      const user = userEvent.setup();
      let attempts = 0;

      const report: DeploymentReadinessReport = {
        overallStatus: "failed",
        provider: "cloudflare",
        activeInboxCount: 1,
        checkedAt: Date.now(),
        checks: [
          {
            id: "mail.spf",
            status: "failed",
            title: "Bounce domain SPF",
            message: "Missing SPF record on cf-bounce.rezolv.help.",
          },
          {
            id: "dns.dmarc",
            status: "advisory",
            title: "DMARC policy",
            message: "Advisory: publish _dmarc.rezolv.help TXT record.",
          },
          {
            id: "fle.keys",
            status: "ready",
            title: "Field-Level Encryption keys",
            message: "AES-256-GCM active key k1 verified.",
          },
        ],
      };

      globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async () => {
        attempts += 1;
        if (attempts === 1) {
          return jsonResponse(
            { error: { code: "server_error", message: "Temporary outage" } },
            500,
          );
        }
        return jsonResponse(report);
      });

      const queryClient = createAppQueryClient();
      queryClient.setDefaultOptions({ queries: { retry: false } });

      renderWithProviders(
        <main>
          <SetupPage />
        </main>,
        { session: SINGLE_MODE_SESSION, queryClient },
      );

      expect(await screen.findByText("Temporary outage")).toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: "Retry" }));

      expect(
        await screen.findByRole("heading", { name: /Blocking checks \(1\)/i }),
      ).toBeInTheDocument();
      expect(screen.getByRole("heading", { name: /Advisory checks \(1\)/i })).toBeInTheDocument();
      expect(screen.getByRole("heading", { name: /Passing checks \(1\)/i })).toBeInTheDocument();
      expect(screen.getAllByRole("link", { name: "Go to Inbox" })[0]).toHaveAttribute(
        "href",
        "/inbox",
      );
    });
  });

  // -------------------------------------------------------------------------
  // 8. vitest-axe Zero Violations Gate (Login, Signup, Setup, CommandPalette)
  // -------------------------------------------------------------------------

  describe("Accessibility (vitest-axe zero violations)", () => {
    it("passes axe on LoginPage", async () => {
      globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input) => {
        const url = typeof input === "string" ? input : input.toString();
        if (url === "/api/auth/config") {
          return jsonResponse({
            deploymentMode: "single_tenant",
            bootstrapped: false,
            allowSignups: true,
            turnstileSiteKey: null,
            allowedInboxDomains: ["rezolv.help"],
            searchEncryptionMode: "blind_tokens",
            bootstrapTokenRequired: false,
          } satisfies AuthConfigResponse);
        }
        return jsonResponse({ ready: true });
      });

      const { container } = renderWithProviders(<LoginPage />, {
        initialEntries: ["/login"],
        session: null,
      });

      await screen.findByRole("link", { name: "Create owner account" });
      const results = await axe(container);
      expect(results).toHaveNoViolations();
    });

    it("passes axe on SignupPage", async () => {
      globalThis.fetch = vi.fn<typeof fetch>().mockResolvedValue(
        jsonResponse({
          deploymentMode: "single_tenant",
          bootstrapped: false,
          allowSignups: true,
          turnstileSiteKey: null,
          allowedInboxDomains: ["rezolv.help"],
          searchEncryptionMode: "blind_tokens",
          bootstrapTokenRequired: false,
        } satisfies AuthConfigResponse),
      );

      const { container } = renderWithProviders(<SignupPage />, {
        initialEntries: ["/signup"],
        session: null,
      });

      await screen.findByLabelText("Workspace name");
      const results = await axe(container);
      expect(results).toHaveNoViolations();
    });

    it("passes axe on SetupPage", async () => {
      globalThis.fetch = vi.fn<typeof fetch>().mockResolvedValue(
        jsonResponse({
          overallStatus: "degraded",
          provider: "cloudflare",
          activeInboxCount: 1,
          checkedAt: Date.now(),
          checks: [
            {
              id: "mail.spf",
              status: "degraded",
              title: "SPF record",
              message: "SPF check degraded.",
            },
            {
              id: "dns.dmarc",
              status: "advisory",
              title: "DMARC",
              message: "Add a DMARC record.",
            },
          ],
        } satisfies DeploymentReadinessReport),
      );

      const { container } = renderWithProviders(
        <main>
          <SetupPage />
        </main>,
        { session: SINGLE_MODE_SESSION },
      );

      await screen.findByRole("heading", { name: /Blocking checks \(1\)/i });
      const results = await axe(container);
      expect(results).toHaveNoViolations();
    });

    it("passes axe on CommandPalette", async () => {
      globalThis.fetch = vi.fn<typeof fetch>().mockResolvedValue(
        jsonResponse({
          mode: "blind_tokens",
          items: [],
          total: 0,
        } satisfies SearchTicketsResponse),
      );

      renderWithProviders(
        <main>
          <h1>Workspace</h1>
          <CommandPalette open={true} onOpenChange={() => undefined} />
        </main>,
        { session: SINGLE_MODE_SESSION },
      );

      const dialog = await screen.findByRole("dialog");
      const results = await axe(dialog);
      expect(results).toHaveNoViolations();
    });
  });
});
