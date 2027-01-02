// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { axe } from "vitest-axe";
import { parseLocalEndOfDay } from "../lib/format";
import { SettingsPage } from "../pages/settings/SettingsPage";
import { SETTINGS_SECTIONS } from "../pages/settings/sections/sectionMeta";
import { AuthProvider } from "../providers/AuthProvider";
import { ThemeProvider } from "../providers/ThemeProvider";
import { ToastProvider } from "../providers/ToastProvider";
import type {
  AuthSession,
  BackupScheduleSetting,
  BackupSummary,
  DeploymentReadinessReport,
  DevMailCaptureItem,
  MailRecoveryResponse,
  OrganizationEncryptionResponse,
  OrganizationInbox,
  OrganizationSettingsResponse,
  SatisfactionSettingsResponse,
  SlaOverviewResponse,
  WebhookEndpointSummary,
} from "../types/api";

const MOCK_SESSION: AuthSession = {
  user: {
    id: "usr_owner",
    email: "owner@rezolv.help",
    name: "Owner Admin",
    avatarUrl: null,
  },
  organization: {
    id: "org_1",
    name: "Rezolv Helpdesk",
    slug: "rezolv-helpdesk",
    supportEmail: "support@rezolv.help",
  },
  role: "owner",
  memberships: [
    {
      organizationId: "org_1",
      organizationName: "Rezolv Helpdesk",
      organizationSlug: "rezolv-helpdesk",
      role: "owner",
    },
  ],
  deploymentMode: "single_tenant",
  searchEncryptionMode: "blind_tokens",
};

const MOCK_ORG_SETTINGS: OrganizationSettingsResponse = {
  organization: {
    id: "org_1",
    name: "Rezolv Helpdesk",
    slug: "rezolv-helpdesk",
    supportEmail: "support@rezolv.help",
    createdAt: 1_700_000_000_000,
    updatedAt: 1_700_000_000_000,
  },
  settings: {
    satisfaction: { enabled: true, promptText: "How did we do?" },
    ai: {
      aiEnabled: false,
      aiEgressConsent: false,
      aiEgressConsentAt: null,
      aiEgressConsentByUserId: null,
    },
    retention: {
      resolvedTicketRetentionDays: 90,
      closedTicketRetentionDays: 365,
      auditLogRetentionDays: null,
    },
    general: {},
  },
};

const MOCK_CF_READINESS: DeploymentReadinessReport = {
  overallStatus: "ready",
  provider: "cloudflare",
  activeInboxCount: 1,
  checkedAt: 1_700_000_000_000,
  checks: [
    {
      id: "config.encryption_keys",
      status: "ready",
      title: "Field-Level Encryption keyring",
      message: 'Active FLE key "k2" is valid (2 key(s) configured).',
    },
    {
      id: "mail.transport",
      status: "ready",
      title: "Outbound mail transport",
      message: 'Active mail transport is "cloudflare".',
      details: {
        provider: "cloudflare",
        maxRawAttachmentBytes: 20 * 1024 * 1024,
      },
    },
    {
      id: "mail.system_mail_from",
      status: "ready",
      title: "System mail sender (SYSTEM_MAIL_FROM)",
      message: 'SYSTEM_MAIL_FROM uses verified-domain candidate "rezolv.help".',
    },
    {
      id: "dns.cloudflare.spf.rezolv.help",
      status: "ready",
      title: "Cloudflare Sending SPF (cf-bounce.rezolv.help)",
      message: "cf-bounce.rezolv.help TXT includes _spf.mx.cloudflare.net.",
    },
    {
      id: "dns.cloudflare.dkim.rezolv.help",
      status: "ready",
      title: "Cloudflare Sending DKIM (cf-bounce._domainkey.rezolv.help)",
      message: "cf-bounce._domainkey.rezolv.help DKIM TXT record is present.",
    },
    {
      id: "mail.cloudflare_event_subscription",
      status: "advisory",
      title: "Cloudflare Email Sending event subscriptions",
      message: 'Ensure a queue subscription exists on "rezolv-email-events".',
      details: {
        queueName: "rezolv-email-events",
        domains: ["rezolv.help"],
        commands: [
          "wrangler queues subscription create rezolv-email-events --source email.sending --zone-id <CLOUDFLARE_ZONE_ID> --domain rezolv.help --events message.delivered,message.bounced,message.failed,message.rejected,message.complained,message.deferred",
        ],
      },
    },
  ],
};

const MOCK_RESEND_READINESS: DeploymentReadinessReport = {
  overallStatus: "ready",
  provider: "http-resend",
  activeInboxCount: 1,
  checkedAt: 1_700_000_000_000,
  checks: [
    {
      id: "mail.transport",
      status: "ready",
      title: "Outbound mail transport",
      message: 'Active mail transport is "http-resend".',
      details: {
        provider: "http-resend",
        maxRawAttachmentBytes: 10 * 1024 * 1024,
      },
    },
    {
      id: "dns.resend.spf.rezolv.help",
      status: "ready",
      title: "Resend SPF (send.rezolv.help)",
      message: "send.rezolv.help TXT includes amazonses.com.",
    },
    {
      id: "dns.resend.dkim.rezolv.help",
      status: "ready",
      title: "Resend DKIM (resend._domainkey.rezolv.help)",
      message: "resend._domainkey.rezolv.help DKIM TXT record is present.",
    },
  ],
};

const MOCK_INBOX: OrganizationInbox = {
  id: "inb_1",
  organizationId: "org_1",
  name: "Support",
  emailAddress: "support@rezolv.help",
  provider: "cloudflare",
  isDefault: true,
  disabledAt: null,
  createdAt: 1_700_000_000_000,
  updatedAt: 1_700_000_000_000,
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function createTestQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        retry: false,
        gcTime: 0,
      },
      mutations: {
        retry: false,
      },
    },
  });
}

function renderSettings(
  initialPath = "/settings/readiness",
  options?: { readonly queryClient?: QueryClient; readonly session?: AuthSession },
) {
  const queryClient = options?.queryClient ?? createTestQueryClient();
  const result = render(
    <ThemeProvider initialTheme="light">
      <QueryClientProvider client={queryClient}>
        <AuthProvider initialSession={options?.session ?? MOCK_SESSION}>
          <ToastProvider>
            <MemoryRouter initialEntries={[initialPath]}>
              <Routes>
                <Route
                  path="/settings"
                  element={
                    <main>
                      <SettingsPage />
                    </main>
                  }
                />
                <Route
                  path="/settings/:section"
                  element={
                    <main>
                      <SettingsPage />
                    </main>
                  }
                />
                <Route path="/inbox/:ticketId" element={<div data-testid="inbox-ticket-page" />} />
                <Route path="/inbox" element={<div data-testid="inbox-page" />} />
              </Routes>
            </MemoryRouter>
          </ToastProvider>
        </AuthProvider>
      </QueryClientProvider>
    </ThemeProvider>,
  );
  return { ...result, queryClient };
}

/** Under fake timers: lets the lazy section render, then its first request finish. */
async function flushFirstLoad(): Promise<void> {
  for (const ms of [0, 50]) {
    await act(async () => {
      await vi.advanceTimersByTimeAsync(ms);
    });
  }
}

describe("SettingsPage & all 15 sections", () => {
  const originalFetch = globalThis.fetch;

  // The sections are lazy chunks. Loading them up front lets the fake-timer tests open one.
  beforeAll(async () => {
    await Promise.all([
      import("../pages/settings/sections/SecuritySection"),
      import("../pages/settings/sections/BackupsSection"),
    ]);
  });

  beforeEach(() => {
    document.cookie = "rezolv_csrf=test_csrf_token; Path=/";
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("renders all 15 settings nav links and switches sections cleanly", async () => {
    globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/api/operations/readiness")) {
        return jsonResponse(MOCK_CF_READINESS);
      }
      return jsonResponse({});
    });

    renderSettings("/settings");

    const nav = screen.getByRole("navigation", { name: "Settings sections" });
    const links = within(nav).getAllByRole("link");
    expect(links).toHaveLength(15);
    for (const section of SETTINGS_SECTIONS) {
      expect(within(nav).getByRole("link", { name: section.label })).toHaveAttribute(
        "href",
        `/settings/${section.id}`,
      );
    }

    await waitFor(() => {
      expect(screen.getByText("All checks ready")).toBeInTheDocument();
    });
    expect(within(nav).getByRole("link", { name: "Readiness" })).toHaveAttribute(
      "aria-current",
      "page",
    );
  });

  it("displays FLE rotation progressbar, polls every 5s while pendingTotal > 0, and stops at 0", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: false });

    const snapshots: OrganizationEncryptionResponse[] = [
      {
        activeKeyId: "k2",
        keyIds: ["k1", "k2"],
        retiredKeyIds: ["k1"],
        searchEncryptionMode: "blind_tokens",
        r2SsecEnabled: true,
        deploymentMode: "single_tenant",
        allowedInboxDomains: ["rezolv.help"],
        rotation: {
          pendingTotal: 50,
          byTable: [
            { table: "tickets", pending: 30 },
            { table: "messages", pending: 20 },
            { table: "customers", pending: 0 },
          ],
        },
      },
      {
        activeKeyId: "k2",
        keyIds: ["k1", "k2"],
        retiredKeyIds: ["k1"],
        searchEncryptionMode: "blind_tokens",
        r2SsecEnabled: true,
        deploymentMode: "single_tenant",
        allowedInboxDomains: ["rezolv.help"],
        rotation: {
          pendingTotal: 20,
          byTable: [
            { table: "tickets", pending: 20 },
            { table: "messages", pending: 0 },
            { table: "customers", pending: 0 },
          ],
        },
      },
      {
        activeKeyId: "k2",
        keyIds: ["k2"],
        retiredKeyIds: [],
        searchEncryptionMode: "blind_tokens",
        r2SsecEnabled: true,
        deploymentMode: "single_tenant",
        allowedInboxDomains: ["rezolv.help"],
        rotation: {
          pendingTotal: 0,
          byTable: [
            { table: "tickets", pending: 0 },
            { table: "messages", pending: 0 },
            { table: "customers", pending: 0 },
          ],
        },
      },
    ];

    let callCount = 0;
    globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async () => {
      const data = snapshots[Math.min(callCount, snapshots.length - 1)]!;
      callCount += 1;
      return jsonResponse(data);
    });

    renderSettings("/settings/security");

    await flushFirstLoad();

    const progressbar = screen.getByRole("progressbar", {
      name: "Field-Level Encryption key rotation progress",
    });
    expect(progressbar).toHaveAttribute("aria-valuemin", "0");
    expect(progressbar).toHaveAttribute("aria-valuemax", "100");
    expect(screen.getByText(/50 rows remaining/i)).toBeInTheDocument();
    expect(callCount).toBe(1);

    // Advance 5s -> second poll drops pendingTotal 50 -> 20 (60%)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000);
    });
    expect(callCount).toBe(2);
    expect(screen.getByText(/20 rows remaining/i)).toBeInTheDocument();
    expect(
      screen.getByRole("progressbar", { name: "Field-Level Encryption key rotation progress" }),
    ).toHaveAttribute("aria-valuenow", "60");

    // Advance 5s -> third poll reaches 0 and stops polling
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000);
    });
    expect(callCount).toBe(3);
    expect(screen.queryByRole("progressbar")).not.toBeInTheDocument();
    expect(screen.getByText(/All encrypted records are up to date/i)).toBeInTheDocument();

    // Advance another 10s -> zero additional polls
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_000);
    });
    expect(callCount).toBe(3);
  });

  it("shows amber warning banner in Security section when SEARCH_ENCRYPTION_MODE is plaintext_fts", async () => {
    const plaintextData: OrganizationEncryptionResponse = {
      activeKeyId: "k1",
      keyIds: ["k1"],
      retiredKeyIds: [],
      searchEncryptionMode: "plaintext_fts",
      r2SsecEnabled: false,
      deploymentMode: "single_tenant",
      allowedInboxDomains: ["rezolv.help"],
      rotation: { pendingTotal: 0, byTable: [] },
    };

    globalThis.fetch = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse(plaintextData));

    renderSettings("/settings/security");

    const section = await screen.findByTestId("settings-section-security");
    const alert = await within(section).findByRole("alert");
    expect(alert).toHaveClass("banner--amber");
    expect(alert).toHaveTextContent(/Plaintext FTS5 enabled/i);
    expect(screen.getByText(/Single Mode \(single_tenant\)/i)).toBeInTheDocument();
    expect(screen.getByText("rezolv.help")).toBeInTheDocument();
  });

  it("enforces AI decrypted-egress consent gate and clarifies SQL-blocked internal notes", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (_url, init) => {
      if ((init?.method ?? "GET").toUpperCase() === "PATCH") {
        return jsonResponse({
          ...MOCK_ORG_SETTINGS,
          settings: {
            ...MOCK_ORG_SETTINGS.settings,
            ai: {
              aiEnabled: true,
              aiEgressConsent: true,
              aiEgressConsentAt: 1_700_000_000_000,
              aiEgressConsentByUserId: "usr_owner",
            },
          },
        });
      }
      return jsonResponse(MOCK_ORG_SETTINGS);
    });
    globalThis.fetch = fetchMock;

    renderSettings("/settings/ai");

    const callout = await screen.findByTestId("ai-consent-callout");
    expect(callout).toHaveClass("ai-consent-callout");
    expect(callout).toHaveTextContent(/decrypted customer thread text/i);
    expect(callout).toHaveTextContent(/internal_note/i);
    expect(callout).toHaveTextContent(/SQL-blocked/i);

    const consentCheckbox = screen.getByRole("checkbox", {
      name: /acknowledge and consent to sending decrypted customer thread text/i,
    });
    const enableCheckbox = screen.getByRole("checkbox", {
      name: /Enable AI Assistance/i,
    });

    // Enable checkbox is disabled until explicit consent is checked
    expect(consentCheckbox).not.toBeChecked();
    expect(enableCheckbox).toBeDisabled();

    await user.click(consentCheckbox);
    expect(enableCheckbox).toBeEnabled();

    await user.click(enableCheckbox);
    await user.click(screen.getByRole("button", { name: "Save AI settings" }));

    await waitFor(() => {
      const patchCall = fetchMock.mock.calls.find(
        ([, init]) => (init?.method ?? "GET").toUpperCase() === "PATCH",
      );
      expect(patchCall).toBeDefined();
      const parsedBody = JSON.parse(String(patchCall?.[1]?.body)) as {
        ai: { aiEnabled: boolean; aiEgressConsent: boolean };
      };
      expect(parsedBody.ai).toEqual({ aiEnabled: true, aiEgressConsent: true });
    });
  });

  it("adapts Mail Delivery cleanly between Cloudflare Email Sending and Resend without bogus rows", async () => {
    globalThis.fetch = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse(MOCK_CF_READINESS));

    const { unmount } = renderSettings("/settings/mail-delivery");

    await waitFor(() => {
      expect(screen.getByText(/Cloudflare Email Sending \(send_email\)/i)).toBeInTheDocument();
    });
    expect(screen.getAllByText(/cf-bounce\.rezolv\.help/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/no-reply@rezolv\.help/i)).toBeInTheDocument();
    expect(
      screen.getByText(/wrangler queues subscription create rezolv-email-events/i),
    ).toBeInTheDocument();
    expect(screen.queryByText(/Resend/i)).not.toBeInTheDocument();

    unmount();

    // Now test Resend provider
    globalThis.fetch = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse(MOCK_RESEND_READINESS));
    renderSettings("/settings/mail-delivery");

    await waitFor(() => {
      expect(screen.getByText(/Resend HTTP Transport \(http-resend\)/i)).toBeInTheDocument();
    });
    expect(screen.getAllByText(/send\.rezolv\.help/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/resend\._domainkey\.rezolv\.help/i).length).toBeGreaterThan(0);
    expect(screen.queryByText(/cf-bounce\./i)).not.toBeInTheDocument();
    expect(screen.queryByText(/rezolv-email-events/i)).not.toBeInTheDocument();
  });

  it("mints API key with local EOD expiry and displays non-dismissible SecretRevealModal", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.includes("/api/organization/api-keys") && method === "POST") {
        return jsonResponse(
          {
            apiKey: {
              id: "key_1",
              name: "MCP Bot",
              prefix: "rzv_live_abc1",
              scopes: ["tickets:read", "mcp:read"],
              inboxIds: ["inb_1"],
              createdByUserId: "usr_owner",
              lastUsedAt: null,
              expiresAt: parseLocalEndOfDay("2030-12-31"),
              revokedAt: null,
              createdAt: 1_700_000_000_000,
              updatedAt: 1_700_000_000_000,
            },
            key: "rzv_live_abc123456789secret",
          },
          201,
        );
      }
      if (url.includes("/api/organization/api-keys")) {
        return jsonResponse({ items: [] });
      }
      if (url.includes("/api/organization/inboxes")) {
        return jsonResponse({ items: [MOCK_INBOX] });
      }
      return jsonResponse({});
    });
    globalThis.fetch = fetchMock;

    renderSettings("/settings/api-keys");

    await screen.findByLabelText("Key name");
    await user.type(screen.getByLabelText("Key name"), "MCP Bot");
    fireEvent.change(screen.getByLabelText(/Expiration date/i), {
      target: { value: "2030-12-31" },
    });
    await user.click(screen.getByRole("checkbox", { name: "mcp:read" }));
    await user.click(
      screen.getByRole("checkbox", { name: /Restrict access to specific support inboxes/i }),
    );
    await user.click(screen.getByRole("checkbox", { name: /Support \(support@rezolv\.help\)/i }));

    await user.click(screen.getByRole("button", { name: "Create API key" }));

    const dialog = await screen.findByRole("dialog", { name: "Copy your new API key" });
    expect(within(dialog).getByTestId("secret-reveal-value")).toHaveTextContent(
      "rzv_live_abc123456789secret",
    );

    // Verify local EOD expiry timestamp was sent
    const postCall = fetchMock.mock.calls.find(
      ([url, init]) =>
        String(url).includes("/api/organization/api-keys") &&
        (init?.method ?? "GET").toUpperCase() === "POST",
    );
    const sentPayload = JSON.parse(String(postCall?.[1]?.body)) as {
      expiresAt: number;
      inboxIds: string[];
    };
    expect(sentPayload.expiresAt).toBe(parseLocalEndOfDay("2030-12-31"));
    expect(sentPayload.inboxIds).toEqual(["inb_1"]);

    // Non-dismissible: Escape must NOT close modal, and Done is disabled until confirmed
    await user.keyboard("{Escape}");
    expect(screen.getByRole("dialog", { name: "Copy your new API key" })).toBeInTheDocument();

    const doneButton = within(dialog).getByRole("button", { name: "Done" });
    expect(doneButton).toBeDisabled();

    await user.click(
      within(dialog).getByRole("checkbox", {
        name: /I have copied and stored this secret securely/i,
      }),
    );
    expect(doneButton).toBeEnabled();
    await user.click(doneButton);

    await waitFor(() => {
      expect(
        screen.queryByRole("dialog", { name: "Copy your new API key" }),
      ).not.toBeInTheDocument();
    });
  });

  it("creates webhook, reveals signing secret in non-dismissible modal, and loads deliveries", async () => {
    const user = userEvent.setup();
    const webhook: WebhookEndpointSummary = {
      id: "whk_1",
      organizationId: "org_1",
      kind: "generic",
      url: "https://hooks.example.com/rezolv",
      maskedUrl: "https://hooks.example.com/rezolv",
      hasSecret: true,
      configPreview: null,
      events: ["ticket.created"],
      enabled: true,
      failureCount: 0,
      disabledAt: null,
      lastSuccessAt: null,
      lastError: null,
      createdAt: 1_700_000_000_000,
      updatedAt: 1_700_000_000_000,
    };
    let created = false;

    globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/api/organization/webhooks") && method === "POST") {
        created = true;
        return jsonResponse({ webhook, secret: "whsec_generated_once_999" }, 201);
      }
      if (url.includes("/deliveries")) {
        return jsonResponse({
          items: [
            {
              id: "del_1",
              endpointId: "whk_1",
              event: "ticket.created",
              status: "delivered",
              attempts: 1,
              responseCode: 200,
              lastError: null,
              nextAttemptAt: 0,
              createdAt: 1_700_000_000_000,
              updatedAt: 1_700_000_000_000,
            },
          ],
          nextCursor: null,
          hasMore: false,
        });
      }
      if (url.includes("/api/organization/webhooks")) {
        return jsonResponse({ items: created ? [webhook] : [] });
      }
      return jsonResponse({});
    });

    renderSettings("/settings/webhooks");

    expect((await screen.findAllByText(/X-Rezolv-Signature/i)).length).toBeGreaterThan(0);
    await user.type(screen.getByLabelText("Endpoint URL"), "https://hooks.example.com/rezolv");
    await user.click(screen.getByRole("button", { name: "Create webhook" }));

    const dialog = await screen.findByRole("dialog", {
      name: "Copy your webhook signing secret",
    });
    expect(within(dialog).getByTestId("secret-reveal-value")).toHaveTextContent(
      "whsec_generated_once_999",
    );

    await user.keyboard("{Escape}");
    expect(screen.getByRole("dialog")).toBeInTheDocument();

    await user.click(within(dialog).getByRole("checkbox"));
    await user.click(within(dialog).getByRole("button", { name: "Done" }));

    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });

    // Expand deliveries panel
    await user.click(await screen.findByRole("button", { name: "Deliveries" }));
    expect(await screen.findByText("delivered")).toBeInTheDocument();
  });

  it("polls Backups every 5s while any backup is running and stops once completed", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: false });

    const runningBackup: BackupSummary = {
      id: "bkp_1",
      organizationId: "org_1",
      status: "running",
      objectPrefix: "backups/org_1/bkp_1",
      sizeBytes: 0,
      rowCounts: {},
      encKeyVersion: "k2",
      wrappingMode: "org_key",
      requestedByUserId: "usr_owner",
      startedAt: 1_700_000_000_000,
      completedAt: null,
      expiresAt: 1_700_600_000_000,
      error: null,
      createdAt: 1_700_000_000_000,
      updatedAt: 1_700_000_000_000,
    };

    const completedBackup: BackupSummary = {
      ...runningBackup,
      status: "completed",
      sizeBytes: 4096,
      rowCounts: { tickets: 12, customers: 5 },
      completedAt: 1_700_000_005_000,
    };

    const schedule: BackupScheduleSetting = {
      enabled: true,
      dayOfWeek: 0,
      hourUtc: 3,
      lastScheduledAt: null,
    };

    let listCalls = 0;
    globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/backups/schedule")) {
        return jsonResponse({ schedule });
      }
      listCalls += 1;
      const backup = listCalls === 1 ? runningBackup : completedBackup;
      return jsonResponse({ items: [backup], nextCursor: null, hasMore: false });
    });

    renderSettings("/settings/backups");

    await flushFirstLoad();

    expect(listCalls).toBe(1);
    expect(screen.getByText(/Backup in progress/i)).toBeInTheDocument();

    // Advance 5s -> transitions to completed & reveals per-table download buttons
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5_000);
    });
    expect(listCalls).toBe(2);
    expect(screen.getByRole("button", { name: /tickets \(12\)/i })).toBeInTheDocument();
    expect(screen.queryByText(/Backup in progress/i)).not.toBeInTheDocument();

    // Advance 10s -> no further polling once completed
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10_000);
    });
    expect(listCalls).toBe(2);
  });

  it("handles Workspace rename (auth.refresh), Inboxes invalidation, Mail Recovery ack_duplicate_risk, MCP, Account, and Dev Mail 404", async () => {
    const user = userEvent.setup();

    // 1. Workspace rename refreshes /api/auth/me
    const wsFetch = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/api/organization/settings") && init?.method === "PATCH") {
        return jsonResponse({
          ...MOCK_ORG_SETTINGS,
          organization: { ...MOCK_ORG_SETTINGS.organization, name: "Renamed Desk" },
        });
      }
      if (url.includes("/api/auth/me")) {
        return jsonResponse({
          ...MOCK_SESSION,
          organization: { ...MOCK_SESSION.organization, name: "Renamed Desk" },
        });
      }
      return jsonResponse(MOCK_ORG_SETTINGS);
    });
    globalThis.fetch = wsFetch;

    const wsRender = renderSettings("/settings/workspace");
    const nameInput = await screen.findByLabelText("Workspace name");
    await user.clear(nameInput);
    await user.type(nameInput, "Renamed Desk");
    await user.click(screen.getByRole("button", { name: "Save workspace settings" }));

    await waitFor(() => {
      expect(wsFetch.mock.calls.some(([url]) => String(url).includes("/api/auth/me"))).toBe(true);
    });
    wsRender.unmount();

    // 2. Inboxes mutation invalidates both ["organization-settings", orgId] and ["readiness", orgId]
    const qc = createTestQueryClient();
    const invalidateSpy = vi.spyOn(qc, "invalidateQueries");
    globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (_url, init) => {
      if ((init?.method ?? "GET").toUpperCase() === "POST") {
        return jsonResponse({ inbox: MOCK_INBOX }, 201);
      }
      return jsonResponse({ items: [] });
    });

    const inboxRender = renderSettings("/settings/inboxes", { queryClient: qc });
    await screen.findByLabelText("Name");
    await user.type(screen.getByLabelText("Name"), "Support");
    await user.type(screen.getByLabelText("Email address"), "support@rezolv.help");
    await user.click(screen.getByRole("button", { name: "Add inbox" }));

    await waitFor(() => {
      expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ["organization-settings", "org_1"] });
      expect(invalidateSpy).toHaveBeenCalledWith({ queryKey: ["readiness", "org_1"] });
    });
    inboxRender.unmount();

    // 3. Mail Recovery requires ack_duplicate_risk for delivery_uncertain and uses React Router <Link>
    const recoveryPayload: MailRecoveryResponse & {
      outboundJobs: Array<MailRecoveryResponse["outboundJobs"][number] & { ticketId?: string }>;
    } = {
      outboundJobs: [
        {
          id: "job_uncertain",
          messageId: "msg_1",
          ticketId: "tkt_42",
          status: "failed",
          attempts: 3,
          nextAttemptAt: 0,
          providerMessageId: null,
          lastError: "send_timeout",
          terminalReason: "delivery_uncertain",
          generation: 1,
          sendAttemptedAt: 1_700_000_000_000,
          requiresDuplicateRiskAck: true,
          createdAt: 1_700_000_000_000,
          updatedAt: 1_700_000_000_000,
        },
      ],
      inboundEvents: [],
      dlqRecords: [],
    };

    const recoveryFetch = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/retry") && init?.method === "POST") {
        return jsonResponse({ id: "job_uncertain", status: "pending", generation: 2 });
      }
      return jsonResponse(recoveryPayload);
    });
    globalThis.fetch = recoveryFetch;

    const recoveryRender = renderSettings("/settings/mail-recovery");
    const retryBtn = await screen.findByRole("button", { name: "Retry outbound delivery" });
    expect(retryBtn).toBeDisabled();
    expect(screen.getByRole("link", { name: "Ticket tkt_42" })).toHaveAttribute(
      "href",
      "/inbox/tkt_42",
    );

    await user.click(screen.getByRole("checkbox", { name: /ack_duplicate_risk/i }));
    expect(retryBtn).toBeEnabled();
    await user.click(retryBtn);

    await waitFor(() => {
      const retryCall = recoveryFetch.mock.calls.find(([url]) => String(url).includes("/retry"));
      expect(retryCall).toBeDefined();
      expect(JSON.parse(String(retryCall?.[1]?.body))).toEqual({
        ack_duplicate_risk: true,
        generation: 1,
      });
    });
    recoveryRender.unmount();

    // 4. MCP section: endpoint, password-masked preview toggle, single-quoted CLI snippet
    const mcpRender = renderSettings("/settings/mcp");
    expect(await screen.findByText("https://rezolv.help/api/mcp")).toBeInTheDocument();
    const keyInput = screen.getByLabelText(/API key preview/i);
    expect(keyInput).toHaveAttribute("type", "password");
    await user.type(keyInput, "rzv_live_test'key");
    expect(screen.getByTestId("mcp-cli-snippet")).toHaveTextContent(
      "'Authorization: Bearer rzv_live_test'\\''key'",
    );
    await user.click(screen.getByRole("button", { name: "Show API key" }));
    expect(keyInput).toHaveAttribute("type", "text");
    mcpRender.unmount();

    // 5. Dev Mail 404 shows friendly "Capture mode inactive" state
    globalThis.fetch = vi.fn<typeof fetch>().mockResolvedValue(
      jsonResponse(
        {
          error: {
            code: "not_found",
            message: "Dev mail capture endpoint is only available in capture mode.",
          },
        },
        404,
      ),
    );
    const devMail404 = renderSettings("/settings/dev-mail");
    expect(await screen.findByText("Capture mode inactive")).toBeInTheDocument();
    devMail404.unmount();

    // 6. Dev Mail active renders captured emails
    const capturedItem: DevMailCaptureItem = {
      id: "cap_1",
      organizationId: "org_1",
      to: "customer@example.com",
      from: "support@rezolv.help",
      subject: "Re: Login issue",
      text: "Hello from Rezolv support!",
      html: "<p>Hello <strong>HTML</strong></p>",
      headers: { "In-Reply-To": "<abc@example.com>" },
      createdAt: 1_700_000_000_000,
    };
    globalThis.fetch = vi
      .fn<typeof fetch>()
      .mockResolvedValue(jsonResponse({ items: [capturedItem] }));
    const devMailActive = renderSettings("/settings/dev-mail");
    expect(await screen.findByText("Re: Login issue")).toBeInTheDocument();
    expect(screen.getByText("Hello from Rezolv support!")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "HTML Preview" }));
    expect(screen.getByText("HTML")).toBeInTheDocument();
    devMailActive.unmount();

    // 7. Account theme switch + change password
    globalThis.fetch = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse({ ok: true }));
    const acctRender = renderSettings("/settings/account");
    await user.click(await screen.findByRole("button", { name: "Dark" }));
    expect(document.documentElement.dataset.theme).toBe("dark");
    await user.type(screen.getByLabelText("Current password"), "old-password-123");
    await user.type(screen.getByLabelText("New password"), "new-strong-password-456");
    await user.type(screen.getByLabelText("Confirm new password"), "new-strong-password-456");
    await user.click(screen.getByRole("button", { name: "Update password" }));
    await waitFor(() => {
      expect(screen.getByText(/Password updated/i)).toBeInTheDocument();
    });
    acctRender.unmount();
  });

  it("enforces Zero Silent Errors with heading, ErrorState, and working Retry across fetched sections", async () => {
    const user = userEvent.setup();
    const sectionsToVerify: Array<{
      readonly section: string;
      readonly heading: string;
      readonly okPayload: unknown;
    }> = [
      { section: "readiness", heading: "Readiness", okPayload: MOCK_CF_READINESS },
      {
        section: "security",
        heading: "Security & Encryption",
        okPayload: {
          activeKeyId: "k1",
          keyIds: ["k1"],
          retiredKeyIds: [],
          searchEncryptionMode: "blind_tokens",
          r2SsecEnabled: true,
          deploymentMode: "single_tenant",
          allowedInboxDomains: ["rezolv.help"],
          rotation: { pendingTotal: 0, byTable: [] },
        } satisfies OrganizationEncryptionResponse,
      },
      { section: "workspace", heading: "Workspace", okPayload: MOCK_ORG_SETTINGS },
      { section: "inboxes", heading: "Inboxes", okPayload: { items: [MOCK_INBOX] } },
      { section: "mail-delivery", heading: "Mail Delivery", okPayload: MOCK_CF_READINESS },
      {
        section: "mail-recovery",
        heading: "Mail Recovery",
        okPayload: {
          outboundJobs: [],
          inboundEvents: [],
          dlqRecords: [],
        } satisfies MailRecoveryResponse,
      },
      {
        section: "sla",
        heading: "SLA",
        okPayload: { businessHours: null, policies: [] } satisfies SlaOverviewResponse,
      },
      {
        section: "satisfaction",
        heading: "Satisfaction",
        okPayload: { enabled: false } satisfies SatisfactionSettingsResponse,
      },
      { section: "api-keys", heading: "API Keys", okPayload: { items: [] } },
      { section: "webhooks", heading: "Webhooks", okPayload: { items: [] } },
      {
        section: "backups",
        heading: "Backups",
        okPayload: { items: [], nextCursor: null, hasMore: false },
      },
      { section: "ai", heading: "AI Assistance", okPayload: MOCK_ORG_SETTINGS },
      { section: "dev-mail", heading: "Dev Mail", okPayload: { items: [] } },
    ];

    for (const entry of sectionsToVerify) {
      let shouldFail = true;
      globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input) => {
        const url = typeof input === "string" ? input : input.toString();
        if (url.includes("/backups/schedule")) {
          return jsonResponse({
            schedule: { enabled: false, dayOfWeek: 0, hourUtc: 3, lastScheduledAt: null },
          });
        }
        if (shouldFail) {
          return jsonResponse(
            { error: { code: "server_error", message: `Simulated outage on ${entry.section}` } },
            500,
          );
        }
        return jsonResponse(entry.okPayload);
      });

      const view = renderSettings(`/settings/${entry.section}`);

      // Heading ALWAYS renders even on error
      expect(
        await screen.findByRole("heading", { level: 2, name: entry.heading }),
      ).toBeInTheDocument();
      const sectionEl = screen.getByTestId(`settings-section-${entry.section}`);
      const alert = await within(sectionEl).findByRole("alert");
      expect(alert).toHaveTextContent(`Simulated outage on ${entry.section}`);

      // Clicking Try again recovers cleanly
      shouldFail = false;
      await user.click(within(sectionEl).getByRole("button", { name: "Try again" }));
      await waitFor(() => {
        expect(screen.queryByText(`Simulated outage on ${entry.section}`)).not.toBeInTheDocument();
      });

      view.unmount();
    }
  });

  it("passes vitest-axe accessibility checks with zero violations across key settings views", async () => {
    globalThis.fetch = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/operations/readiness")) return jsonResponse(MOCK_CF_READINESS);
      if (url.includes("/organization/encryption")) {
        return jsonResponse({
          activeKeyId: "k2",
          keyIds: ["k1", "k2"],
          retiredKeyIds: ["k1"],
          searchEncryptionMode: "plaintext_fts",
          r2SsecEnabled: true,
          deploymentMode: "single_tenant",
          allowedInboxDomains: ["rezolv.help"],
          rotation: {
            pendingTotal: 15,
            byTable: [{ table: "tickets", pending: 15 }],
          },
        } satisfies OrganizationEncryptionResponse);
      }
      if (url.includes("/organization/settings")) return jsonResponse(MOCK_ORG_SETTINGS);
      if (url.includes("/sla")) {
        return jsonResponse({ businessHours: null, policies: [] } satisfies SlaOverviewResponse);
      }
      if (url.includes("/organization/api-keys")) return jsonResponse({ items: [] });
      if (url.includes("/organization/inboxes")) return jsonResponse({ items: [MOCK_INBOX] });
      return jsonResponse({});
    });

    for (const path of [
      "/settings/readiness",
      "/settings/security",
      "/settings/ai",
      "/settings/mail-delivery",
      "/settings/sla",
      "/settings/api-keys",
      "/settings/mcp",
      "/settings/account",
    ]) {
      const view = renderSettings(path);
      await waitFor(() => {
        expect(view.container.querySelector(".skeleton")).toBeNull();
      });
      const results = await axe(view.container);
      expect(results).toHaveNoViolations();
      view.unmount();
    }
  });
});
