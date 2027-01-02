// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { QueryClientProvider } from "@tanstack/react-query";
import {
  act,
  fireEvent,
  render,
  renderHook,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState, type ReactElement } from "react";
import { MemoryRouter, Link } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { axe } from "vitest-axe";
import {
  Avatar,
  Badge,
  Button,
  ConfirmAlertDialog,
  EmptyState,
  ErrorState,
  Modal,
  Sheet,
  Skeleton,
  StatusDot,
} from "../components/ui";
import { RootErrorBoundary } from "../components/ui/RootErrorBoundary";
import { isEditableTarget, isKeyboardEventConsumed, useChords } from "../hooks/useChords";
import {
  api,
  ApiError,
  encodePathSegment,
  readCsrfCookie,
  UNAUTHENTICATED_EVENT,
} from "../lib/api";
import {
  computeSnoozePresets,
  formatBytes,
  formatSlaCountdown,
  MAX_ATTACHMENT_BYTES,
  parseLocalEndOfDay,
  validateAttachmentFile,
} from "../lib/format";
import { createAppQueryClient } from "../lib/queryClient";
import { isSafeRedirectPath, safeRedirectPath } from "../lib/safeRedirect";
import {
  PENDING_INVITE_TOKEN_KEY,
  safeLocalStorage,
  safeSessionStorage,
  THEME_STORAGE_KEY,
} from "../lib/safeStorage";
import { splitParagraphs } from "../lib/plainText";
import { sanitizeHtml } from "../lib/sanitizeHtml";
import { AuthProvider, useAuth } from "../providers/AuthProvider";
import { THEME_COLORS, ThemeProvider, useTheme } from "../providers/ThemeProvider";
import { ToastProvider, useToast } from "../providers/ToastProvider";
import { AppRoutes } from "../router";
import type { AuthSession, BusinessHoursSchedule } from "../types/api";

vi.mock("../pages/ReportsPage", () => ({
  ReportsPage: () => {
    throw new Error("Chart exploded");
  },
}));

const MOCK_SESSION_A: AuthSession = {
  user: {
    id: "usr_a",
    email: "alice@rezolv.help",
    name: "Alice Operator",
    avatarUrl: null,
  },
  organization: {
    id: "org_a",
    name: "Acme Support",
    slug: "acme-support",
    supportEmail: "support@rezolv.help",
  },
  role: "owner",
  memberships: [
    {
      organizationId: "org_a",
      organizationName: "Acme Support",
      organizationSlug: "acme-support",
      role: "owner",
    },
    {
      organizationId: "org_b",
      organizationName: "Beta Support",
      organizationSlug: "beta-support",
      role: "admin",
    },
  ],
  deploymentMode: "multi_tenant",
  searchEncryptionMode: "blind_tokens",
};

const MOCK_SESSION_B: AuthSession = {
  ...MOCK_SESSION_A,
  organization: {
    id: "org_b",
    name: "Beta Support",
    slug: "beta-support",
    supportEmail: "beta@rezolv.help",
  },
  role: "admin",
};

// ---------------------------------------------------------------------------
// 1. safeRedirectPath
// ---------------------------------------------------------------------------

describe("safeRedirectPath", () => {
  it("accepts clean same-origin relative paths", () => {
    expect(safeRedirectPath("/inbox")).toBe("/inbox");
    expect(safeRedirectPath("/inbox/tkt_123?queue=open#msg-1")).toBe(
      "/inbox/tkt_123?queue=open#msg-1",
    );
    expect(safeRedirectPath("/settings")).toBe("/settings");
    expect(isSafeRedirectPath("/help/acme/getting-started")).toBe(true);
  });

  it("rejects open redirect, protocol-relative, backslash, scheme, and control-char bypasses", () => {
    const unsafeInputs: unknown[] = [
      "",
      null,
      undefined,
      42,
      "//evil.example/inbox",
      "/\\evil.example",
      "https://evil.example/inbox",
      "http://rezolv.help/inbox",
      "javascript:alert(1)",
      "/inbox\r\nSet-Cookie: a=b",
      "/inbox\x00evil",
      "/inbox\x7fevil",
      "/%2fevil.example",
      "/%5cevil.example",
      "/inbox%0d%0afoo",
      "/inbox\u2028foo",
      "inbox/no-leading-slash",
    ];
    for (const candidate of unsafeInputs) {
      expect(safeRedirectPath(candidate)).toBe("/inbox");
      expect(isSafeRedirectPath(candidate)).toBe(false);
    }
  });

  it("uses custom safe fallback and protects against unsafe fallback", () => {
    expect(safeRedirectPath("//evil.test", "/dashboard")).toBe("/dashboard");
    expect(safeRedirectPath("//evil.test", "//also-bad.test")).toBe("/inbox");
  });
});

// ---------------------------------------------------------------------------
// 2. sanitizeHtml & explicit bodyFormat rendering boundary
// ---------------------------------------------------------------------------

describe("sanitizeHtml and splitParagraphs", () => {
  it("preserves exact allowlisted HTML tags and enforces safe link attributes", () => {
    const dirty =
      "<p>Hello <strong>team</strong> <em>italic</em> <u>under</u> <code>x=1</code></p>" +
      '<ul><li><a href="https://rezolv.help/docs" target="_self" rel="opener" onclick="alert(1)">Docs</a></li>' +
      '<li><a href="mailto:support@rezolv.help">Email</a></li></ul>' +
      "<blockquote><pre>block</pre></blockquote>";

    const clean = sanitizeHtml(dirty);
    expect(clean).toContain("<p>Hello <strong>team</strong>");
    expect(clean).toContain("<code>x=1</code>");
    expect(clean).toContain("<blockquote><pre>block</pre></blockquote>");
    expect(clean).toContain('href="https://rezolv.help/docs"');
    expect(clean).toContain('target="_blank"');
    expect(clean).toContain('rel="noopener noreferrer"');
    expect(clean).toContain('href="mailto:support@rezolv.help"');
    expect(clean).not.toContain("onclick");
  });

  it("strips disallowed tags, event handlers, and javascript:/data: hrefs", () => {
    const dirty =
      '<script>alert("xss")</script>' +
      '<img src="x" onerror="alert(1)" />' +
      '<iframe src="https://evil.test"></iframe>' +
      '<p style="color:red" data-evil="1"><a href="javascript:alert(1)">Click</a>' +
      '<a href="data:text/html,<script>1</script>">Data</a></p>';

    const clean = sanitizeHtml(dirty);
    expect(clean).not.toContain("<script");
    expect(clean).not.toContain("<img");
    expect(clean).not.toContain("<iframe");
    expect(clean).not.toContain("onerror");
    expect(clean).not.toContain("style=");
    expect(clean).not.toContain("data-evil");
    expect(clean).not.toContain("javascript:");
    expect(clean).not.toContain("data:text/html");
  });

  it("renders bodyFormat: 'plain' verbatim with zero HTML sniffing or entity corruption", () => {
    const raw = "Response time is < 30s on <your-domain>.\n\n<script>alert(1)</script>";
    expect(splitParagraphs(raw)).toEqual([
      "Response time is < 30s on <your-domain>.",
      "<script>alert(1)</script>",
    ]);
  });
});

// ---------------------------------------------------------------------------
// 3. Hardened API client (`api()`)
// ---------------------------------------------------------------------------

describe("api client", () => {
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    document.cookie = "__Host-rezolv_csrf=; Max-Age=0; Path=/";
    document.cookie = "rezolv_csrf=; Max-Age=0; Path=/";
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it("normalizes lowercase HTTP methods, attaches x-csrf-token only on mutations, and forwards AbortSignal", async () => {
    document.cookie = "rezolv_csrf=csrf-token-123; Path=/";
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(
      async () =>
        new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    );
    globalThis.fetch = fetchMock;

    const controller = new AbortController();
    await api("/api/tickets", {
      method: "post",
      body: { subject: "Test" },
      signal: controller.signal,
    });
    const postInit = fetchMock.mock.calls[0]?.[1];
    expect(postInit?.method).toBe("POST");
    expect(postInit?.signal).toBe(controller.signal);
    expect(new Headers(postInit?.headers).get("x-csrf-token")).toBe("csrf-token-123");

    await api("/api/tickets", { method: "get" });
    const getInit = fetchMock.mock.calls[1]?.[1];
    expect(getInit?.method).toBe("GET");
    expect(new Headers(getInit?.headers).get("x-csrf-token")).toBeNull();
  });

  it("handles malformed percent-encoded CSRF cookies safely without throwing", () => {
    expect(readCsrfCookie("rezolv_csrf=%E0%A4%A")).toBe("%E0%A4%A");
    expect(readCsrfCookie("__Host-rezolv_csrf=host_tok; rezolv_csrf=dev_tok")).toBe("host_tok");
  });

  it("handles 204 No Content and non-JSON 502 Bad Gateway responses gracefully", async () => {
    globalThis.fetch = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(
        new Response("<html><body>502 Bad Gateway</body></html>", {
          status: 502,
          headers: { "content-type": "text/html" },
        }),
      );

    const noContent = await api<void>("/api/operations/tickets/t1/draft", { method: "DELETE" });
    expect(noContent).toBeUndefined();

    await expect(api("/api/tickets")).rejects.toMatchObject({
      name: "ApiError",
      status: 502,
      code: "server_error",
    });
  });

  it("dispatches app:unauthenticated ONLY on 401 code === 'unauthenticated' when !skipUnauthEvent", async () => {
    const listener = vi.fn();
    window.addEventListener(UNAUTHENTICATED_EVENT, listener);

    globalThis.fetch = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            error: {
              code: "invalid_credentials",
              message: "Wrong current password",
              requestId: "r1",
            },
          }),
          { status: 401, headers: { "content-type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            error: { code: "unauthenticated", message: "Session expired", requestId: "r2" },
          }),
          { status: 401, headers: { "content-type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            error: { code: "unauthenticated", message: "Session expired", requestId: "r3" },
          }),
          { status: 401, headers: { "content-type": "application/json" } },
        ),
      );

    // 1. 401 invalid_credentials -> must NOT dispatch
    await expect(api("/api/auth/change-password", { method: "POST" })).rejects.toBeInstanceOf(
      ApiError,
    );
    expect(listener).toHaveBeenCalledTimes(0);

    // 2. 401 unauthenticated with skipUnauthEvent -> must NOT dispatch
    await expect(api("/api/auth/me", { skipUnauthEvent: true })).rejects.toBeInstanceOf(ApiError);
    expect(listener).toHaveBeenCalledTimes(0);

    // 3. 401 unauthenticated normal call -> MUST dispatch
    await expect(api("/api/tickets")).rejects.toBeInstanceOf(ApiError);
    expect(listener).toHaveBeenCalledTimes(1);

    window.removeEventListener(UNAUTHENTICATED_EVENT, listener);
  });

  it("encodes path segments safely", () => {
    expect(encodePathSegment("acme/corp & co")).toBe("acme%2Fcorp%20%26%20co");
  });
});

// ---------------------------------------------------------------------------
// 4. format.ts (Snooze Fri/Sat/Sun dedup, attachment preflight, local EOD, SLA)
// ---------------------------------------------------------------------------

describe("format utilities", () => {
  const monFriSchedule: BusinessHoursSchedule = {
    enabled: true,
    timeZone: "UTC",
    days: [
      { dayOfWeek: 0, enabled: false, startMinute: 540, endMinute: 1020 },
      { dayOfWeek: 1, enabled: true, startMinute: 540, endMinute: 1020 },
      { dayOfWeek: 2, enabled: true, startMinute: 540, endMinute: 1020 },
      { dayOfWeek: 3, enabled: true, startMinute: 540, endMinute: 1020 },
      { dayOfWeek: 4, enabled: true, startMinute: 540, endMinute: 1020 },
      { dayOfWeek: 5, enabled: true, startMinute: 540, endMinute: 1020 },
      { dayOfWeek: 6, enabled: false, startMinute: 540, endMinute: 1020 },
    ],
  };

  it("deduplicates Snooze presets on Friday, Saturday, and Sunday when next business day is Monday 09:00", () => {
    // 2026-11-27 is Friday, 2026-11-28 is Saturday, 2026-11-29 is Sunday; Monday is 2026-11-30 09:00 UTC
    const monday9amUtc = Date.UTC(2026, 10, 30, 9, 0, 0, 0);
    const weekendSamples = [
      Date.UTC(2026, 10, 27, 15, 0, 0, 0), // Fri 15:00
      Date.UTC(2026, 10, 28, 11, 0, 0, 0), // Sat 11:00
      Date.UTC(2026, 10, 29, 18, 0, 0, 0), // Sun 18:00
    ];

    for (const nowMs of weekendSamples) {
      const presets = computeSnoozePresets(nowMs, monFriSchedule);
      const timestamps = presets.map((p) => p.untilMs);
      // Zero duplicate timestamps
      expect(new Set(timestamps).size).toBe(timestamps.length);
      // Monday 09:00 appears exactly once
      expect(timestamps.filter((ts) => ts === monday9amUtc)).toHaveLength(1);
    }

    // On Tuesday, Tomorrow (Wed 09:00) and Monday (next Mon 09:00) remain distinct (3 presets)
    const tuesdayPresets = computeSnoozePresets(
      Date.UTC(2026, 10, 24, 10, 0, 0, 0),
      monFriSchedule,
    );
    expect(tuesdayPresets).toHaveLength(3);
  });

  it("computes presets in the workspace time zone across a DST change and skips holidays", () => {
    // Friday 11:00 in New York; clocks there go back an hour on Sunday 2026-11-01.
    const friday = Date.UTC(2026, 9, 30, 15, 0);
    const newYork = { ...monFriSchedule, timeZone: "America/New_York" };
    expect(computeSnoozePresets(friday, newYork).at(-1)).toMatchObject({
      label: "Next business day (Mon)",
      description: "Mon 09:00",
      untilMs: Date.UTC(2026, 10, 2, 14, 0),
    });
    expect(
      computeSnoozePresets(friday, { ...newYork, holidays: ["2026-11-02"] }).at(-1),
    ).toMatchObject({ description: "Tue 09:00", untilMs: Date.UTC(2026, 10, 3, 14, 0) });
  });

  it("validates attachment preflight (size === 0, > 15 MiB, dangerous MIME/ext)", () => {
    expect(validateAttachmentFile({ name: "empty.txt", size: 0, type: "text/plain" })).toEqual({
      ok: false,
      error: "Empty files cannot be attached.",
    });
    expect(
      validateAttachmentFile({
        name: "huge.pdf",
        size: MAX_ATTACHMENT_BYTES + 1,
        type: "application/pdf",
      }).ok,
    ).toBe(false);
    expect(validateAttachmentFile({ name: "xss.svg", size: 200, type: "image/svg+xml" }).ok).toBe(
      false,
    );
    expect(validateAttachmentFile({ name: ".svg", size: 200, type: "" }).ok).toBe(false);
    expect(validateAttachmentFile({ name: "README", size: 200, type: "" }).ok).toBe(true);
    expect(
      validateAttachmentFile({ name: "payload.html", size: 200, type: "application/octet-stream" })
        .ok,
    ).toBe(false);
    expect(
      validateAttachmentFile({ name: "invoice.pdf", size: 2048, type: "application/pdf" }),
    ).toEqual({ ok: true });
  });

  it("parses YYYY-MM-DD into local end-of-day (23:59:59.999) and rejects invalid calendar dates", () => {
    const ts = parseLocalEndOfDay("2026-11-30");
    expect(ts).not.toBeNull();
    const d = new Date(ts!);
    expect(d.getFullYear()).toBe(2026);
    expect(d.getMonth()).toBe(10);
    expect(d.getDate()).toBe(30);
    expect(d.getHours()).toBe(23);
    expect(d.getMinutes()).toBe(59);
    expect(d.getSeconds()).toBe(59);
    expect(d.getMilliseconds()).toBe(999);

    expect(parseLocalEndOfDay("2026-02-31")).toBeNull();
    expect(parseLocalEndOfDay("not-a-date")).toBeNull();
  });

  it("formats bytes and SLA countdowns accurately", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(1536)).toBe("1.5 KB");

    const now = 1_700_000_000_000;
    expect(formatSlaCountdown(now + 2 * 3_600_000, "ok", now)?.label).toBe("Due in 2h");
    expect(formatSlaCountdown(now - 14 * 60_000, "breached", now)?.label).toBe("Overdue by 14m");
    expect(
      formatSlaCountdown(now + 3_600_000, "ok", now, { snoozedUntil: now + 60_000 }),
    ).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// 5. useChords (WeakSet isolation, editable target, open dialog, Cmd+K)
// ---------------------------------------------------------------------------

describe("useChords", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("navigates on g + key within 1s window, marks KeyboardEvent consumed in WeakSet, and expires after 1s", () => {
    vi.useFakeTimers();
    const onNavigate = vi.fn();
    const onOpenPalette = vi.fn();

    renderHook(() =>
      useChords({
        onNavigate,
        onOpenCommandPalette: onOpenPalette,
      }),
    );

    const gEvent = new KeyboardEvent("keydown", { key: "g", bubbles: true, cancelable: true });
    window.dispatchEvent(gEvent);
    expect(isKeyboardEventConsumed(gEvent)).toBe(true);

    const kEvent = new KeyboardEvent("keydown", { key: "k", bubbles: true, cancelable: true });
    window.dispatchEvent(kEvent);
    expect(isKeyboardEventConsumed(kEvent)).toBe(true);
    expect(onNavigate).toHaveBeenCalledWith("/knowledge-base");

    // Chord expires after 1000ms
    window.dispatchEvent(new KeyboardEvent("keydown", { key: "g", bubbles: true }));
    act(() => {
      vi.advanceTimersByTime(1_050);
    });
    window.dispatchEvent(new KeyboardEvent("keydown", { key: "s", bubbles: true }));
    expect(onNavigate).toHaveBeenCalledTimes(1);

    // Cmd+K triggers command palette
    const paletteEvent = new KeyboardEvent("keydown", {
      key: "k",
      metaKey: true,
      bubbles: true,
      cancelable: true,
    });
    window.dispatchEvent(paletteEvent);
    expect(onOpenPalette).toHaveBeenCalledTimes(1);
    expect(isKeyboardEventConsumed(paletteEvent)).toBe(true);
  });

  it("suppresses chords inside editable elements and when a dialog is open", () => {
    const onNavigate = vi.fn();
    render(
      <div>
        <input aria-label="Search" />
        <div contentEditable suppressContentEditableWarning>
          <span data-testid="nested-editable">Editable text</span>
        </div>
      </div>,
    );

    renderHook(() => useChords({ onNavigate, onOpenCommandPalette: vi.fn() }));

    const input = screen.getByLabelText("Search");
    expect(isEditableTarget(input)).toBe(true);
    expect(isEditableTarget(screen.getByTestId("nested-editable"))).toBe(true);

    fireEvent.keyDown(input, { key: "g" });
    fireEvent.keyDown(input, { key: "i" });
    expect(onNavigate).not.toHaveBeenCalled();

    // Open modal dialog suppresses chords even when focus is on a button
    const dialog = document.createElement("div");
    dialog.setAttribute("role", "dialog");
    const btn = document.createElement("button");
    dialog.appendChild(btn);
    document.body.appendChild(dialog);

    fireEvent.keyDown(btn, { key: "g" });
    fireEvent.keyDown(btn, { key: "d" });
    expect(onNavigate).not.toHaveBeenCalled();

    dialog.remove();
  });
});

// ---------------------------------------------------------------------------
// 6. ToastProvider (portalled to body, dual ARIA live regions, max 4, pause)
// ---------------------------------------------------------------------------

describe("ToastProvider", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  function ToastHarness(): ReactElement {
    const toast = useToast();
    return (
      <div>
        <button type="button" onClick={() => toast.info("Info message", 3000)}>
          Add Info
        </button>
        <button type="button" onClick={() => toast.success("Saved!", 3000)}>
          Add Success
        </button>
        <button type="button" onClick={() => toast.error("Failed!", 3000)}>
          Add Error
        </button>
      </div>
    );
  }

  it("portals to document.body, separates polite/assertive live regions, caps at 4, and pauses on hover", () => {
    vi.useFakeTimers();

    const { container } = render(
      <ToastProvider>
        <ToastHarness />
      </ToastProvider>,
    );

    const viewport = screen.getByTestId("toast-viewport");
    // Portalled outside render container, directly inside document.body
    expect(viewport.parentElement).toBe(document.body);
    expect(container.contains(viewport)).toBe(false);

    const politeRegion = within(viewport).getByRole("status");
    const assertiveRegion = within(viewport).getByRole("alert");
    expect(politeRegion).toHaveAttribute("aria-live", "polite");
    expect(assertiveRegion).toHaveAttribute("aria-live", "assertive");

    fireEvent.click(screen.getByText("Add Info"));
    fireEvent.click(screen.getByText("Add Error"));

    expect(within(politeRegion).getByText("Info message")).toBeInTheDocument();
    expect(within(assertiveRegion).getByText("Failed!")).toBeInTheDocument();

    // Pause on hover prevents auto-dismiss
    const infoToastEl = within(politeRegion).getByText("Info message").closest(".toast")!;
    fireEvent.mouseEnter(infoToastEl);
    act(() => {
      vi.advanceTimersByTime(5_000);
    });
    expect(within(politeRegion).getByText("Info message")).toBeInTheDocument();

    // Max 4 visible cap
    fireEvent.click(screen.getByText("Add Success"));
    fireEvent.click(screen.getByText("Add Success"));
    fireEvent.click(screen.getByText("Add Success"));
    fireEvent.click(screen.getByText("Add Success"));
    expect(viewport.querySelectorAll(".toast")).toHaveLength(4);
  });
});

// ---------------------------------------------------------------------------
// 7. ThemeProvider
// ---------------------------------------------------------------------------

describe("ThemeProvider", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    document.documentElement.dataset.theme = "light";
    safeLocalStorage.removeItem(THEME_STORAGE_KEY);
  });

  function ThemeHarness(): ReactElement {
    const { theme, toggleTheme } = useTheme();
    return (
      <button type="button" onClick={toggleTheme}>
        Theme: {theme}
      </button>
    );
  }

  it("toggles light/dark, updates dataset.theme and meta theme-color, and handles storage failures", () => {
    let meta = document.querySelector('meta[name="theme-color"]');
    if (!meta) {
      meta = document.createElement("meta");
      meta.setAttribute("name", "theme-color");
      document.head.appendChild(meta);
    }

    document.documentElement.dataset.theme = "light";
    render(
      <ThemeProvider>
        <ThemeHarness />
      </ThemeProvider>,
    );

    expect(screen.getByRole("button")).toHaveTextContent("Theme: light");
    expect(meta.getAttribute("content")).toBe(THEME_COLORS.light);

    // Simulate hardened browser rejecting localStorage.setItem
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("Denied", "SecurityError");
    });

    fireEvent.click(screen.getByRole("button"));
    expect(screen.getByRole("button")).toHaveTextContent("Theme: dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(meta.getAttribute("content")).toBe(THEME_COLORS.dark);
  });
});

// ---------------------------------------------------------------------------
// 8. AuthProvider atomic cache purge across transitions
// ---------------------------------------------------------------------------

describe("AuthProvider", () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
    safeSessionStorage.removeItem(PENDING_INVITE_TOKEN_KEY);
    vi.restoreAllMocks();
  });

  function AuthHarness(): ReactElement {
    const { status, session, logout, switchWorkspace, completeAuthTransition } = useAuth();
    return (
      <div>
        <span data-testid="auth-status">{status}</span>
        <span data-testid="org-id">{session?.organization.id ?? "none"}</span>
        <button type="button" onClick={() => void logout()}>
          Logout
        </button>
        <button type="button" onClick={() => void switchWorkspace("org_b")}>
          Switch B
        </button>
        <button type="button" onClick={() => void completeAuthTransition()}>
          Complete Transition
        </button>
      </div>
    );
  }

  it("atomically purges TanStack Query cache and pending invite tokens on 401, logout, and workspace switch", async () => {
    const queryClient = createAppQueryClient();
    queryClient.setQueryData(["tickets"], [{ id: "tkt_org_a" }]);
    safeSessionStorage.setItem(PENDING_INVITE_TOKEN_KEY, "secret_invite_tok");

    globalThis.fetch = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ organization: MOCK_SESSION_B.organization, role: "admin" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify(MOCK_SESSION_B), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      );

    render(
      <QueryClientProvider client={queryClient}>
        <AuthProvider initialSession={MOCK_SESSION_A}>
          <AuthHarness />
        </AuthProvider>
      </QueryClientProvider>,
    );

    expect(screen.getByTestId("org-id")).toHaveTextContent("org_a");
    expect(queryClient.getQueryData(["tickets"])).toEqual([{ id: "tkt_org_a" }]);

    // 1. Workspace switch purges Org A cache + pending token and loads Org B
    fireEvent.click(screen.getByText("Switch B"));
    await waitFor(() => {
      expect(screen.getByTestId("org-id")).toHaveTextContent("org_b");
    });
    expect(queryClient.getQueryData(["tickets"])).toBeUndefined();
    expect(safeSessionStorage.getItem(PENDING_INVITE_TOKEN_KEY)).toBeNull();

    // 2. Global 401 `app:unauthenticated` purges cache and signs user out
    queryClient.setQueryData(["tickets"], [{ id: "tkt_org_b" }]);
    act(() => {
      window.dispatchEvent(new CustomEvent(UNAUTHENTICATED_EVENT));
    });
    await waitFor(() => {
      expect(screen.getByTestId("auth-status")).toHaveTextContent("unauthenticated");
    });
    expect(queryClient.getQueryData(["tickets"])).toBeUndefined();

    // 3. Explicit logout purges cache cleanly
    queryClient.setQueryData(["tickets"], [{ id: "stale" }]);
    fireEvent.click(screen.getByText("Logout"));
    await waitFor(() => {
      expect(queryClient.getQueryData(["tickets"])).toBeUndefined();
    });
  });

  it("keeps a crashed page inside the workspace until the visitor goes elsewhere", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    globalThis.fetch = vi
      .fn<typeof fetch>()
      .mockImplementation(async () => new Response(JSON.stringify({ items: [] })));
    render(
      <ThemeProvider>
        <QueryClientProvider client={createAppQueryClient()}>
          <AuthProvider initialSession={MOCK_SESSION_A}>
            <ToastProvider>
              <MemoryRouter initialEntries={["/reports"]}>
                <AppRoutes />
              </MemoryRouter>
            </ToastProvider>
          </AuthProvider>
        </QueryClientProvider>
      </ThemeProvider>,
    );
    expect(await screen.findByText("Chart exploded")).toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Primary" });
    fireEvent.click(within(nav).getByRole("link", { name: "Team" }));
    expect(await screen.findByRole("heading", { level: 1, name: /Team/ })).toBeInTheDocument();
    expect(screen.queryByText("Chart exploded")).not.toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// 9. UI Primitives + vitest-axe Accessibility Gate
// ---------------------------------------------------------------------------

describe("UI primitives accessibility (vitest-axe)", () => {
  it("passes axe checks on core primitives and focuses first form field in Modal", async () => {
    const user = userEvent.setup();

    function ModalDemo(): ReactElement {
      const [open, setOpen] = useState(false);
      const [criticalOpen, setCriticalOpen] = useState(false);
      const [confirmOpen, setConfirmOpen] = useState(false);
      const [sheetOpen, setSheetOpen] = useState(false);
      return (
        <MemoryRouter>
          <main>
            <h1>Rezolv Primitives</h1>
            <Button variant="primary" onClick={() => setOpen(true)}>
              Open Form Modal
            </Button>
            <Button variant="secondary" onClick={() => setCriticalOpen(true)}>
              Open Secret Modal
            </Button>
            <Button variant="danger" onClick={() => setConfirmOpen(true)}>
              Open Confirm
            </Button>
            <Button variant="ghost" onClick={() => setSheetOpen(true)}>
              Open Sheet
            </Button>
            <Button asChild variant="secondary">
              <Link to="/inbox">Go to Inbox</Link>
            </Button>
            <Badge tone="green">Sent</Badge>
            <Badge tone="amber">Internal Note</Badge>
            <StatusDot status="open" />
            <Avatar name="Alice Operator" variant="agent" />
            <Skeleton height={16} />
            <EmptyState title="No tickets" description="You are all caught up." />
            <ErrorState
              title="Could not load"
              description="Network error."
              onRetry={() => undefined}
            />

            <Modal
              open={open}
              onOpenChange={setOpen}
              title="Create ticket"
              description="Enter ticket details below."
            >
              <div className="field">
                <label className="field-label" htmlFor="subject-input">
                  Subject
                </label>
                <input id="subject-input" className="input" />
              </div>
            </Modal>

            <Modal
              open={criticalOpen}
              onOpenChange={setCriticalOpen}
              title="Copy API key"
              description="This key will only be shown once."
              nonDismissible
              footer={
                <Button variant="primary" onClick={() => setCriticalOpen(false)}>
                  I have copied the key
                </Button>
              }
            >
              <p className="mono">rzv_live_example_123456</p>
            </Modal>

            <ConfirmAlertDialog
              open={confirmOpen}
              onOpenChange={setConfirmOpen}
              title="Delete ticket"
              description="This action cannot be undone."
              confirmLabel="Delete"
              onConfirm={() => setConfirmOpen(false)}
            />

            <Sheet open={sheetOpen} onOpenChange={setSheetOpen} title="Customer profile">
              <p>Customer metadata</p>
            </Sheet>
          </main>
        </MemoryRouter>
      );
    }

    const { container } = render(
      <RootErrorBoundary>
        <ThemeProvider initialTheme="light">
          <ToastProvider>
            <ModalDemo />
          </ToastProvider>
        </ThemeProvider>
      </RootErrorBoundary>,
    );

    // Base primitives pass axe with zero violations
    const baseResults = await axe(container);
    expect(baseResults).toHaveNoViolations();

    // Open form Modal -> first form input receives focus (NOT the Close X button)
    await user.click(screen.getByText("Open Form Modal"));
    const subjectInput = screen.getByLabelText("Subject");
    await waitFor(() => {
      expect(subjectInput).toHaveFocus();
    });
    expect(await axe(document.body)).toHaveNoViolations();

    // Escape closes standard Modal
    await user.keyboard("{Escape}");
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });

    // Non-dismissible Modal blocks Escape until explicit confirmation
    await user.click(screen.getByText("Open Secret Modal"));
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    await user.keyboard("{Escape}");
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    await user.click(screen.getByText("I have copied the key"));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    });

    // AlertDialog renders cleanly with zero axe violations
    await user.click(screen.getByText("Open Confirm"));
    expect(screen.getByRole("alertdialog")).toBeInTheDocument();
    expect(await axe(document.body)).toHaveNoViolations();
  });
});
