// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

// Bug audit: every test asserts the CORRECT behaviour, so it fails until the bug is fixed.

import { QueryClientProvider, useMutation, type QueryClient } from "@tanstack/react-query";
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
import { createRef, useEffect, useState, type ReactElement, type ReactNode } from "react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { useConversation } from "../hooks/useConversation";
import { useDraft } from "../hooks/useDraft";
import { useInboxShortcuts } from "../hooks/useInboxShortcuts";
import { api, UNAUTHENTICATED_EVENT } from "../lib/api";
import { createAppQueryClient, purgeAllClientState } from "../lib/queryClient";
import { AutomationsPage } from "../pages/AutomationsPage";
import { CustomerDetailSheet } from "../pages/CustomerDetailSheet";
import { Composer } from "../pages/inbox/Composer";
import type { InboxFilters } from "../pages/inbox/constants";
import { ContextBar } from "../pages/inbox/ContextBar";
import { ConversationPanel } from "../pages/inbox/ConversationPanel";
import { CreateTicketDialog } from "../pages/inbox/CreateTicketDialog";
import { InboxPage } from "../pages/inbox/InboxPage";
import { SnoozePopover } from "../pages/inbox/SnoozePopover";
import { TicketLedger } from "../pages/inbox/TicketLedger";
import { KnowledgeBasePage } from "../pages/KnowledgeBasePage";
import { HelpCenterPage } from "../pages/public/HelpCenterPage";
import { AiSection } from "../pages/settings/sections/AiSection";
import { ApiKeysSection } from "../pages/settings/sections/ApiKeysSection";
import { BackupsSection } from "../pages/settings/sections/BackupsSection";
import { InboxesSection } from "../pages/settings/sections/InboxesSection";
import { SlaSection } from "../pages/settings/sections/SlaSection";
import { WebhooksSection } from "../pages/settings/sections/WebhooksSection";
import { SettingsPage } from "../pages/settings/SettingsPage";
import { TeamPage } from "../pages/TeamPage";
import { AuthProvider, useAuth } from "../providers/AuthProvider";
import { ThemeProvider } from "../providers/ThemeProvider";
import { ToastProvider } from "../providers/ToastProvider";
import { AppShell } from "../shell/AppShell";
import { AppRoutes } from "../router";
import { CommandPalette } from "../shell/CommandPalette";
import type { AuthSession, OrganizationMember } from "../types/api";

const ORG_ID = "org_test";

const SESSION: AuthSession = {
  user: { id: "usr_alice", email: "alice@rezolv.help", name: "Alice Operator", avatarUrl: null },
  organization: {
    id: ORG_ID,
    name: "Acme Support",
    slug: "acme",
    supportEmail: "support@rezolv.help",
  },
  role: "owner",
  memberships: [
    {
      organizationId: ORG_ID,
      organizationName: "Acme Support",
      organizationSlug: "acme",
      role: "owner",
    },
  ],
  deploymentMode: "single_tenant",
  searchEncryptionMode: "blind_tokens",
};

function json(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function errorJson(status: number, code: string, message: string): Response {
  return json({ error: { code, message } }, status);
}

function urlOf(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  return input instanceof URL ? input.toString() : input.url;
}

interface Call {
  readonly method: string;
  readonly url: string;
  readonly body: Record<string, unknown>;
  readonly init: RequestInit | undefined;
}

type Handler = (call: Call) => Response | Promise<Response> | undefined;

/**
 * Installs a fetch mock; unmatched requests get `{ items: [] }`. Returns the recorded calls.
 * Headers are validated like a real browser does (ByteString only, TypeError otherwise).
 */
function mockFetch(handler: Handler): Call[] {
  const calls: Call[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    new Headers(init?.headers);
    const call: Call = {
      method: (init?.method ?? "GET").toUpperCase(),
      url: urlOf(input),
      body:
        typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : {},
      init,
    };
    calls.push(call);
    const res = await handler(call);
    if (res) return res;
    if (call.url === "/api/organization/settings") return json(orgSettings());
    if (call.url === "/api/operations/readiness") {
      return errorJson(403, "forbidden", "Administrator role required.");
    }
    return json({ items: [], hasMore: false, nextCursor: null });
  });
  return calls;
}

function later(ms: number, payload: unknown): Promise<Response> {
  return new Promise((r) => setTimeout(() => r(json(payload)), ms));
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

function Providers({
  children,
  client,
  path = "/",
  session = SESSION,
}: {
  readonly children: ReactNode;
  readonly client?: QueryClient;
  readonly path?: string;
  /** `null`: not known yet, so AuthProvider asks the server. */
  readonly session?: AuthSession | null;
}): ReactElement {
  return (
    <ThemeProvider>
      <QueryClientProvider client={client ?? createAppQueryClient()}>
        <AuthProvider {...(session ? { initialSession: session } : {})}>
          <ToastProvider>
            <MemoryRouter initialEntries={[path]}>{children}</MemoryRouter>
          </ToastProvider>
        </AuthProvider>
      </QueryClientProvider>
    </ThemeProvider>
  );
}

/** Lets real time pass with React's normal scheduler (no act batching, so ordering is realistic). */
async function wait(ms: number): Promise<void> {
  const until = Date.now() + ms;
  await waitFor(() => expect(Date.now()).toBeGreaterThanOrEqual(until), { timeout: ms + 2_000 });
}

// jsdom has no layout: ProseMirror measures the caret when the editor is focused.
Object.assign(Range.prototype, {
  getClientRects: () => [],
  getBoundingClientRect: () => new DOMRect(),
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

/** Types through the TipTap instance attached to the contenteditable element. */
function typeInEditor(text: string): void {
  const el = screen.getByRole("textbox", { name: "Reply message" }) as HTMLElement & {
    editor: { commands: { insertContent: (value: string) => void } };
  };
  act(() => {
    el.editor.commands.insertContent(text);
  });
}

function serverDraft(body: string, extra: Record<string, unknown> = {}) {
  return {
    draft: {
      ticketId: "tkt_1",
      userId: "usr_alice",
      kind: "message",
      bodyFormat: "html",
      body,
      revision: 3,
      updatedAt: 1_700_000_000_000,
      ...extra,
    },
  };
}

describe("composer drafts", () => {
  it("restores a saved draft even when the editor mounts before GET /draft returns", async () => {
    const gate = deferred<Response>();
    const calls = mockFetch((c) => {
      if (c.method === "GET" && c.url.endsWith("/draft")) return gate.promise;
      if (c.method === "PUT") return json(serverDraft(String(c.body.body), { revision: 4 }));
      return undefined;
    });
    render(
      <Providers>
        <Composer
          orgId={ORG_ID}
          ticketId="tkt_1"
          customerName="Jane"
          onSendMessage={vi.fn(async () => undefined)}
        />
      </Providers>,
    );
    const editor = await screen.findByRole("textbox", { name: "Reply message" });
    await screen.findByRole("button", { name: "Bold" });
    await wait(50);
    await act(async () => {
      gate.resolve(json(serverDraft("<p>Saved yesterday</p>")));
    });
    await wait(900);
    const puts = calls.filter((c) => c.method === "PUT").map((c) => c.body.body);
    expect(puts).not.toContain("");
    expect(screen.getByRole("textbox", { name: "Reply message" })).toHaveTextContent(
      "Saved yesterday",
    );
    expect(editor).toBeDefined();
  });

  it("leaves no draft behind after a successful send", async () => {
    const calls = mockFetch((c) => {
      if (c.method === "GET" && c.url.endsWith("/draft")) return json({ draft: null });
      if (c.method === "PUT") return json(serverDraft(String(c.body.body), { revision: 1 }));
      if (c.method === "DELETE") return json({ ok: true });
      if (c.method === "POST") return later(100, { ok: true });
      return undefined;
    });
    function Harness(): ReactElement {
      const send = useMutation({
        mutationFn: () => api("/api/tickets/tkt_1/messages", { method: "POST" }),
      });
      return (
        <Composer
          orgId={ORG_ID}
          ticketId="tkt_1"
          customerName="Jane"
          isSending={send.isPending}
          onSendMessage={() => send.mutateAsync()}
        />
      );
    }
    render(
      <Providers>
        <Harness />
      </Providers>,
    );
    await screen.findByRole("button", { name: "Bold" });
    await wait(800);
    typeInEditor("Hello Jane");
    await wait(800);
    fireEvent.click(screen.getByRole("button", { name: /Send reply/ }));
    await wait(2_000);
    const writes = calls.filter((c) => c.method === "PUT" || c.method === "DELETE");
    expect(writes.map((c) => `${c.method} ${String(c.body.body ?? "")}`).at(-1)).toBe("DELETE ");
    expect(screen.queryByText(/Draft saved/)).not.toBeInTheDocument();
  });

  it("uploads attachments whose filename is not Latin-1", async () => {
    const calls = mockFetch((c) => {
      if (c.url.endsWith("/draft")) return json({ draft: null });
      if (c.url === "/api/attachments/upload-intent") {
        return json({ uploadUrl: "/api/attachments/upload/tok_1", uploadToken: "tok_1" }, 201);
      }
      if (c.url.startsWith("/api/attachments/upload/"))
        return json({ attachment: { id: "att_1" } });
      return undefined;
    });
    render(
      <Providers>
        <Composer
          orgId={ORG_ID}
          ticketId="tkt_1"
          customerName="Jane"
          onSendMessage={vi.fn(async () => undefined)}
        />
      </Providers>,
    );
    fireEvent.change(screen.getByLabelText("Attach files"), {
      target: {
        files: [new File(["x"], "\u30b9\u30af\u30ea\u30fc\u30f3.png", { type: "image/png" })],
      },
    });
    await wait(200);
    expect(calls.some((c) => c.method === "PUT" && c.url.includes("/upload/"))).toBe(true);
    expect(screen.queryByText("Failed")).not.toBeInTheDocument();
  });

  it("sends decoded plain text for a restored HTML draft", async () => {
    mockFetch((c) => {
      if (c.method === "GET" && c.url.includes("tkt_2")) {
        return json(serverDraft("<p>Tom &amp; Jerry &lt;3</p>", { ticketId: "tkt_2" }));
      }
      if (c.url.endsWith("/draft")) return json({ draft: null });
      return undefined;
    });
    const onSend = vi.fn(async (_input: unknown) => undefined);
    const client = createAppQueryClient();
    const ui = (ticketId: string) => (
      <Providers client={client}>
        <Composer orgId={ORG_ID} ticketId={ticketId} customerName="Jane" onSendMessage={onSend} />
      </Providers>
    );
    const view = render(ui("tkt_1"));
    await screen.findByRole("button", { name: "Bold" });
    await wait(50);
    view.rerender(ui("tkt_2"));
    await waitFor(() =>
      expect(screen.getByRole("textbox", { name: "Reply message" })).toHaveTextContent(
        "Tom & Jerry",
      ),
    );
    fireEvent.click(screen.getByRole("button", { name: /Send reply/ }));
    await waitFor(() => expect(onSend).toHaveBeenCalled());
    expect(onSend.mock.calls[0]?.[0]).toMatchObject({ bodyText: "Tom & Jerry <3" });
  });

  it("keeps the line breaks of a saved reply in the HTML that is emailed", async () => {
    mockFetch((c) => {
      if (c.url.endsWith("/draft")) return json({ draft: null });
      if (c.url.startsWith("/api/saved-replies")) {
        return json({
          items: [{ id: "sr_1", name: "Reset", content: "Hi there,\n\nUse the link.\nThanks" }],
          hasMore: false,
          nextCursor: null,
        });
      }
      return undefined;
    });
    const onSend = vi.fn(async (_input: { bodyHtml?: string | null }) => undefined);
    render(
      <Providers>
        <Composer orgId={ORG_ID} ticketId="tkt_1" customerName="Jane" onSendMessage={onSend} />
      </Providers>,
    );
    await screen.findByRole("button", { name: "Bold" });
    fireEvent.click(screen.getByRole("button", { name: /Saved replies/ }));
    fireEvent.click(await screen.findByRole("button", { name: "Reset" }));
    await wait(50);
    fireEvent.click(screen.getByRole("button", { name: /Send reply/ }));
    await waitFor(() => expect(onSend).toHaveBeenCalled());
    const html = onSend.mock.calls[0]?.[0].bodyHtml ?? "";
    // Outside a <pre>, a raw "\n" renders as a space in the customer's mail client.
    expect(html).not.toContain("\n");
    const lines = html.split(/<br\s*\/?>|<\/p>/).map((line) => line.replace(/<[^>]*>/g, "").trim());
    expect(lines.filter(Boolean)).toEqual(["Hi there,", "Use the link.", "Thanks"]);
  });

  it("reuses the same clientMessageId when the agent retries a failed send", async () => {
    let attempts = 0;
    const calls = mockFetch((c) => {
      if (c.url.endsWith("/draft")) return json({ draft: null });
      if (c.url === "/api/tickets/tkt_1") return json(detail());
      if (c.method === "POST" && c.url.endsWith("/messages")) {
        attempts += 1;
        // The server stored the message but the response was lost on the way back.
        if (attempts === 1) throw new TypeError("Failed to fetch");
        return json({ ticket: ticket({ version: 2 }), message: message({ id: "msg_9" }) }, 201);
      }
      return undefined;
    });
    function Harness(): ReactElement {
      const conversation = useConversation({ orgId: ORG_ID, ticketId: "tkt_1" });
      return (
        <Composer
          orgId={ORG_ID}
          ticketId="tkt_1"
          customerName="Jane"
          isSending={conversation.isSendingMessage}
          onSendMessage={conversation.sendMessage}
        />
      );
    }
    render(
      <Providers>
        <Harness />
      </Providers>,
    );
    await screen.findByRole("button", { name: "Bold" });
    await wait(100);
    typeInEditor("Refund issued");
    const posts = () => calls.filter((c) => c.url.endsWith("/messages"));
    fireEvent.click(screen.getByRole("button", { name: /Send reply/ }));
    await waitFor(() => expect(posts()).toHaveLength(1));
    await wait(100);
    fireEvent.click(screen.getByRole("button", { name: /Send reply/ }));
    await waitFor(() => expect(posts()).toHaveLength(2));
    expect(posts()[1]?.body.bodyText).toBe("Refund issued");
    expect(posts()[0]?.body.clientMessageId).toEqual(expect.stringMatching(/.{8,}/));
    expect(posts()[1]?.body.clientMessageId).toBe(posts()[0]?.body.clientMessageId);
  });

  it("keeps the latest text when switching A -> B -> A while A is still saving", async () => {
    let stored: { body: string; revision: number } | null = null;
    mockFetch(async (c) => {
      if (!c.url.includes("tkt_a")) return json({ draft: null });
      if (c.method === "PUT") {
        await new Promise((r) => setTimeout(r, 300));
        stored = { body: String(c.body.body), revision: (stored?.revision ?? 0) + 1 };
      }
      return json(
        stored ? serverDraft(stored.body, { ...stored, ticketId: "tkt_a" }) : { draft: null },
      );
    });
    const { result, rerender } = renderHook(
      ({ id }: { id: string }) => useDraft({ ticketId: id }),
      {
        initialProps: { id: "tkt_a" },
      },
    );
    await waitFor(() => expect(result.current.status).toBe("idle"));
    act(() => result.current.setBody("<p>important</p>", "html"));
    rerender({ id: "tkt_b" });
    await wait(30);
    rerender({ id: "tkt_a" });
    await wait(600);
    expect(result.current.body).toBe("<p>important</p>");
  });

  const openDraft = (ticketId: string) =>
    renderHook(({ id }: { id: string }) => useDraft({ ticketId: id }), {
      initialProps: { id: ticketId },
    });

  it("keeps text whose save failed until the agent comes back to the ticket", async () => {
    let isOffline = true;
    const calls = mockFetch((c) => {
      if (!c.url.includes("tkt_offline") || c.method === "GET") return json({ draft: null });
      return isOffline
        ? errorJson(503, "unavailable", "Try later.")
        : json(serverDraft(String(c.body.body)));
    });
    const { result, rerender } = openDraft("tkt_offline");
    await waitFor(() => expect(result.current.status).toBe("idle"));
    act(() => result.current.setBody("<p>do not lose me</p>", "html"));
    rerender({ id: "tkt_other" });
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true));
    await wait(50);
    rerender({ id: "tkt_offline" });
    await wait(50);
    expect(result.current).toMatchObject({ body: "<p>do not lose me</p>", status: "error" });
    isOffline = false;
    await act(() => result.current.retry());
    expect(result.current.status).toBe("saved");
  });

  it("does not call an emptied composer saved when a slow save ends after the send", async () => {
    const gate = deferred<Response>();
    const calls = mockFetch((c) => {
      if (c.method === "PUT") return gate.promise;
      return json(c.method === "DELETE" ? { ok: true } : { draft: null });
    });
    const { result } = openDraft("tkt_slow");
    await waitFor(() => expect(result.current.status).toBe("idle"));
    act(() => result.current.setBody("<p>sent</p>", "html"));
    act(() => void result.current.retry());
    await waitFor(() => expect(result.current.status).toBe("saving"));
    let cleared!: Promise<void>;
    act(() => {
      cleared = result.current.clear("<p>sent</p>");
    });
    gate.resolve(json(serverDraft("<p>sent</p>")));
    await act(() => cleared);
    expect(result.current).toMatchObject({ body: "", status: "idle", savedAt: null });
    expect(calls.at(-1)?.method).toBe("DELETE");
  });

  it("keeps text that replaced the sent message while it was on its way", async () => {
    const calls = mockFetch((c) =>
      json(c.method === "PUT" ? serverDraft(String(c.body.body)) : { draft: null }),
    );
    const { result } = openDraft("tkt_ai");
    await waitFor(() => expect(result.current.status).toBe("idle"));
    act(() => result.current.setBody("<p>sent</p>", "html"));
    act(() => result.current.setBody("An AI draft that arrived during the send", "plain"));
    await act(() => result.current.clear("<p>sent</p>"));
    expect(result.current.body).toBe("An AI draft that arrived during the send");
    expect(calls.map((c) => c.method)).not.toContain("DELETE");
  });

  it("deletes the stored draft when the agent left the ticket during the send", async () => {
    const calls = mockFetch((c) =>
      json(c.method === "GET" ? serverDraft("<p>sent</p>") : { draft: null }),
    );
    const { result, unmount } = openDraft("tkt_left");
    await waitFor(() => expect(result.current.body).toBe("<p>sent</p>"));
    const { clear } = result.current;
    unmount();
    await wait(20);
    await clear("<p>sent</p>");
    expect(calls.at(-1)?.method).toBe("DELETE");
  });

  it.each([
    { chosen: "internal_note", stored: "message" },
    { chosen: "message", stored: "internal_note" },
  ] as const)(
    "stays an internal note when $chosen is chosen while a stored $stored loads",
    async ({ chosen, stored }) => {
      const gate = deferred<Response>();
      mockFetch((c) => (c.method === "GET" ? gate.promise : undefined));
      const { result } = openDraft(`tkt_kind_${stored}`);
      act(() => result.current.setKind(chosen));
      gate.resolve(json(serverDraft("<p>He sounds angry</p>", { kind: stored })));
      await waitFor(() => expect(result.current.body).toBe("<p>He sounds angry</p>"));
      expect(result.current.kind).toBe("internal_note");
    },
  );

  it("forgets unsent text and failed sends when the agent signs out", async () => {
    const calls = mockFetch((c) => (c.url.endsWith("/draft") ? json({ draft: null }) : undefined));
    const sent: string[] = [];
    const onSend = vi.fn(async ({ clientMessageId }: { clientMessageId: string }) => {
      sent.push(clientMessageId);
      throw new TypeError("Failed to fetch");
    });
    const open = () =>
      render(
        <Providers>
          <Composer
            orgId={ORG_ID}
            ticketId="tkt_private"
            customerName="Jane"
            onSendMessage={onSend}
          />
        </Providers>,
      );
    const send = async () => {
      await screen.findByRole("button", { name: "Bold" });
      await wait(50);
      expect(screen.getByRole("textbox", { name: "Reply message" })).toHaveTextContent("");
      typeInEditor("My private words");
      fireEvent.click(screen.getByRole("button", { name: /Send reply/ }));
      await waitFor(() => expect(onSend).toHaveBeenCalled());
      await wait(20);
    };
    const first = open();
    await send();
    await act(() => purgeAllClientState(createAppQueryClient()));
    first.unmount();
    await wait(800);
    expect(calls.filter((c) => c.method === "PUT")).toEqual([]);

    onSend.mockClear();
    open();
    await send();
    expect(sent[1]).not.toBe(sent[0]);
  });

  it("a reply that arrives after signing out leaves the next agent's draft alone", async () => {
    const calls = mockFetch((c) => (c.url.endsWith("/draft") ? json({ draft: null }) : undefined));
    const answer = deferred<undefined>();
    const onSend = vi.fn(() => answer.promise);
    const view = render(
      <Providers>
        <Composer orgId={ORG_ID} ticketId="tkt_late" customerName="Jane" onSendMessage={onSend} />
      </Providers>,
    );
    await screen.findByRole("button", { name: "Bold" });
    await wait(50);
    typeInEditor("On its way");
    fireEvent.click(screen.getByRole("button", { name: /Send reply/ }));
    await waitFor(() => expect(onSend).toHaveBeenCalled());
    await act(() => purgeAllClientState(createAppQueryClient()));
    view.unmount();
    answer.resolve(undefined);
    await wait(50);
    expect(calls.filter((c) => c.method === "DELETE")).toEqual([]);
  });
});

function ticket(overrides: Record<string, unknown> = {}) {
  return {
    id: "tkt_1",
    organizationId: ORG_ID,
    number: 101,
    customerId: "cus_1",
    inboxId: "ibx_1",
    subject: "Cannot log in",
    status: "open",
    priority: "high",
    assignedUserId: null,
    assignedTeamId: null,
    lastMessagePreview: "",
    messageCount: 1,
    lastCustomerReplyAt: null,
    lastAgentReplyAt: null,
    lastReplyAt: null,
    version: 1,
    nextSlaDueAt: null,
    nextSlaKind: null,
    slaState: "none",
    firstResponseAt: null,
    snoozedUntil: null,
    snoozeReason: null,
    createdAt: 1_700_000_000_000,
    updatedAt: 1_700_000_100_000,
    ...overrides,
  };
}

function message(overrides: Record<string, unknown> = {}) {
  return {
    id: "msg_1",
    organizationId: ORG_ID,
    ticketId: "tkt_1",
    authorType: "customer",
    authorUserId: null,
    authorCustomerId: "cus_1",
    kind: "message",
    bodyFormat: "plain",
    bodyText: "Hello",
    bodyHtml: null,
    deliveryStatus: "received",
    createdAt: 1_700_000_100_000,
    ...overrides,
  };
}

function customer(overrides: Record<string, unknown> = {}) {
  return {
    id: "cus_1",
    organizationId: ORG_ID,
    name: "Jane Customer",
    email: "jane@customer.example",
    company: null,
    phone: null,
    notes: null,
    lastContactedAt: null,
    createdAt: 1_690_000_000_000,
    updatedAt: 1_690_000_000_000,
    ...overrides,
  };
}

function detail(over: Record<string, unknown> = {}, messages: readonly unknown[] = [message()]) {
  return {
    ticket: ticket(over),
    customer: customer(),
    messages,
    attachments: [],
    tags: [],
    draft: null,
  };
}

function member(userId: string, name: string, disabled = false): OrganizationMember {
  return {
    userId,
    email: `${userId}@rezolv.help`,
    name,
    avatarUrl: null,
    role: "agent",
    disabled,
    disabledAt: disabled ? 1 : null,
    lastLoginAt: null,
    createdAt: 1,
  };
}

const list = (items: readonly unknown[], extra: Record<string, unknown> = {}) =>
  json({ items, hasMore: false, nextCursor: null, ...extra });

const FILTERS: InboxFilters = { queue: "open", priority: "", q: "" };

function Ledger({ initial = FILTERS }: { readonly initial?: InboxFilters }): ReactElement {
  const [filters, setFilters] = useState<InboxFilters>(initial);
  const [ref] = useState(() => createRef<HTMLInputElement>());
  return (
    <TicketLedger
      orgId={ORG_ID}
      searchEncryptionMode="blind_tokens"
      filters={filters}
      selectedTicketId={null}
      counts={undefined}
      membersById={new Map()}
      searchInputRef={ref}
      onChangeFilters={setFilters}
      onOpenCreateDialog={() => undefined}
    />
  );
}

describe("inbox", () => {
  it("computes snooze presets when opened with the Z shortcut, not when mounted", async () => {
    mockFetch(() => undefined);
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-03-04T10:00:00Z"));
    const onSnooze = vi.fn(async (_input: { until: number }) => undefined);
    const ui = (open: boolean) => (
      <Providers>
        <SnoozePopover orgId={ORG_ID} open={open} onOpenChange={vi.fn()} onSnooze={onSnooze} />
      </Providers>
    );
    const view = render(ui(false));
    vi.setSystemTime(new Date("2026-03-04T13:00:00Z"));
    view.rerender(ui(true));
    const preset = await screen.findByRole("button", { name: /In 2 hours/ });
    await waitFor(() => expect(preset).toBeEnabled());
    fireEvent.click(preset);
    expect(onSnooze.mock.calls[0]?.[0].until).toBeGreaterThan(Date.now());
  });

  it("offers no snooze presets before the workspace's business hours are known", async () => {
    const gate = deferred<Response>();
    mockFetch((c) => (c.url.startsWith("/api/sla") ? gate.promise : undefined));
    render(
      <Providers>
        <SnoozePopover orgId={ORG_ID} open onOpenChange={vi.fn()} onSnooze={vi.fn()} />
      </Providers>,
    );
    const preset = await screen.findByRole("button", { name: /In 2 hours/ });
    expect(preset).toBeDisabled();
    gate.resolve(json({ businessHours: null, policies: [] }));
    await waitFor(() => expect(preset).toBeEnabled());
  });

  it("keeps a trailing space in the ticket search box after the debounce", async () => {
    mockFetch(() => undefined);
    render(
      <Providers>
        <Ledger />
      </Providers>,
    );
    const input = screen.getByRole("searchbox", { name: "Search tickets" });
    fireEvent.change(input, { target: { value: "refund " } });
    await wait(500);
    expect(input).toHaveValue("refund ");
  });

  it("does not create a ticket for a customer the form no longer shows as selected", async () => {
    const calls = mockFetch((c) => {
      if (c.url.startsWith("/api/customers")) {
        return list(
          c.url.includes("search=")
            ? [customer({ id: "cus_2", name: "Bob Other", email: "bob@other.example" })]
            : [customer()],
        );
      }
      if (c.url === "/api/tickets") return json({ ticket: ticket() }, 201);
      return undefined;
    });
    render(
      <Providers>
        <CreateTicketDialog
          orgId={ORG_ID}
          open
          onOpenChange={() => undefined}
          onCreated={() => undefined}
        />
      </Providers>,
    );
    const select = screen.getByLabelText("Select customer");
    await within(select).findByRole("option", { name: /Jane Customer/ });
    fireEvent.change(select, { target: { value: "cus_1" } });
    fireEvent.change(screen.getByLabelText("Customer"), { target: { value: "bob@other.example" } });
    await within(select).findByRole("option", { name: /Bob Other/ });
    fireEvent.change(screen.getByLabelText("Subject"), { target: { value: "Invoice" } });
    fireEvent.change(screen.getByLabelText("Initial message"), { target: { value: "Hi Bob" } });
    expect(select).toHaveDisplayValue("Choose a customer\u2026");
    fireEvent.click(screen.getByRole("button", { name: "Create ticket" }));
    await wait(100);
    const created = calls.filter((c) => c.method === "POST" && c.url === "/api/tickets");
    expect(created.map((c) => c.body.customerId)).not.toContain("cus_1");
  });

  it("does not show a ticket assigned to a disabled member as Unassigned", async () => {
    mockFetch(() => undefined);
    render(
      <Providers>
        <ContextBar
          orgId={ORG_ID}
          ticket={ticket({ assignedUserId: "usr_gone" }) as never}
          tags={[]}
          members={[member("usr_gone", "Gone Agent", true)]}
          onUpdateTicket={vi.fn(async () => undefined)}
          onAddTag={vi.fn(async () => undefined)}
          onRemoveTag={vi.fn(async () => undefined)}
        />
      </Providers>,
    );
    expect(screen.getByLabelText("Ticket assignee")).not.toHaveDisplayValue("Unassigned");
  });

  it("never shows older messages of ticket A inside ticket B", async () => {
    const older = deferred<Response>();
    mockFetch((c) => {
      if (c.url.startsWith("/api/tickets/tkt_a?before=")) return older.promise;
      if (c.url === "/api/tickets/tkt_a") {
        return json(detail({ id: "tkt_a", messageCount: 2 }, [message({ id: "a2" })]));
      }
      if (c.url === "/api/tickets/tkt_b") {
        return json(
          detail({ id: "tkt_b", number: 202 }, [message({ id: "b1", bodyText: "B question" })]),
        );
      }
      if (c.url.endsWith("/draft")) return json({ draft: null });
      return undefined;
    });
    const client = createAppQueryClient();
    const ui = (ticketId: string) => (
      <Providers client={client}>
        <ConversationPanel
          orgId={ORG_ID}
          ticketId={ticketId}
          currentRole="agent"
          filters={FILTERS}
          members={[]}
          membersById={new Map()}
          aiEnabled={false}
          snoozeOpen={false}
          onSnoozeOpenChange={() => undefined}
          composerRef={createRef()}
          onOpenCustomerInspector={() => undefined}
          onTicketDeleted={() => undefined}
        />
      </Providers>
    );
    const view = render(ui("tkt_a"));
    fireEvent.click(await screen.findByRole("button", { name: "Load older messages" }));
    view.rerender(ui("tkt_b"));
    await screen.findByText("B question");
    await act(async () => {
      older.resolve(
        json(detail({ id: "tkt_a" }, [message({ id: "a1", bodyText: "Secret of customer A" })])),
      );
    });
    await wait(50);
    expect(screen.queryByText("Secret of customer A")).not.toBeInTheDocument();
  });

  it("shows the customer on tickets whose customer is not in the first customers page", async () => {
    mockFetch((c) => {
      if (c.url.startsWith("/api/tickets?")) {
        return list([ticket({ customerId: "cus_old", customerName: "Old Timer" })]);
      }
      if (c.url === "/api/customers/cus_old") {
        return json({
          customer: customer({ id: "cus_old", name: "Old Timer" }),
          identities: [],
          tags: [],
          tickets: [],
        });
      }
      if (c.url.startsWith("/api/customers")) {
        return list([customer()], { hasMore: true, nextCursor: "c2" });
      }
      return undefined;
    });
    render(
      <Providers path="/inbox">
        <Routes>
          <Route path="/inbox/:ticketId?" element={<InboxPage />} />
        </Routes>
      </Providers>,
    );
    const row = (await screen.findByText("#101")).closest("tr") as HTMLElement;
    await wait(300);
    expect(within(row).queryByText("Customer")).not.toBeInTheDocument();
  });

  it("runs the G R chord when shell and inbox mount together with a ticket open", async () => {
    mockFetch((c) => {
      if (c.url === "/api/tickets/tkt_1") return json(detail());
      if (c.url.endsWith("/draft")) return json({ draft: null });
      return undefined;
    });
    render(
      <Providers path="/inbox/tkt_1">
        <Routes>
          <Route element={<AppShell />}>
            <Route path="/inbox/:ticketId?" element={<InboxPage />} />
            <Route path="/reports" element={<p>Reports page</p>} />
          </Route>
        </Routes>
      </Providers>,
    );
    await screen.findByRole("heading", { name: "Cannot log in" });
    fireEvent.keyDown(document.body, { key: "g" });
    fireEvent.keyDown(document.body, { key: "r" });
    expect(await screen.findByText("Reports page")).toBeInTheDocument();
  });
});

describe("customers", () => {
  it("does not revert the primary email when the profile is saved after changing it", async () => {
    let email = "jane@customer.example";
    const calls = mockFetch((c) => {
      if (c.url.endsWith("/primary")) {
        email = "new@customer.example";
        return json({ ok: true });
      }
      if (c.url === "/api/customers/cus_1" && c.method === "GET") {
        return json({
          customer: customer({ email }),
          identities: ["jane@customer.example", "new@customer.example"].map((address) => ({
            id: `idn_${address}`,
            customerId: "cus_1",
            kind: "email",
            address,
            isPrimary: address === email,
            source: "manual",
          })),
          tags: [],
          tickets: [],
        });
      }
      if (c.url === "/api/customers/cus_1") return json({ customer: customer({ email }) });
      return undefined;
    });
    render(
      <Providers>
        <CustomerDetailSheet
          customerId="cus_1"
          open
          onOpenChange={() => undefined}
          onSelectCustomer={() => undefined}
        />
      </Providers>,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Primary" }));
    await screen.findByText("Primary email updated.");
    await wait(200);
    fireEvent.click(screen.getByRole("button", { name: "Save profile" }));
    await screen.findByText("Customer profile saved.");
    const patch = calls.find((c) => c.method === "PATCH" && c.url === "/api/customers/cus_1");
    expect(patch?.body.email ?? email).toBe("new@customer.example");
  });
});

function article(overrides: Record<string, unknown> = {}) {
  return {
    id: "kb_1",
    organizationId: ORG_ID,
    title: "Billing FAQ",
    slug: "billing-faq",
    category: "Billing",
    bodyFormat: "plain",
    body: "Body",
    status: "draft",
    version: 1,
    publishedAt: null,
    createdByUserId: null,
    createdAt: 1_700_000_000_000,
    updatedAt: 1_700_000_000_000,
    ...overrides,
  };
}

describe("knowledge base", () => {
  it("keeps unsaved edits when the article is published from the list", async () => {
    mockFetch((c) => {
      if (c.method === "PATCH")
        return json({ article: article({ status: "published", version: 2 }) });
      if (c.url.startsWith("/api/knowledge-base")) return list([article()]);
      return undefined;
    });
    render(
      <Providers>
        <KnowledgeBasePage />
      </Providers>,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }));
    fireEvent.change(screen.getByLabelText("Title"), { target: { value: "Billing FAQ 2026" } });
    fireEvent.click(screen.getByRole("button", { name: "Publish" }));
    await screen.findByText("Article updated.");
    expect(screen.queryByDisplayValue("Billing FAQ 2026")).toBeInTheDocument();
  });

  it("tells the user when publishing from the list hits a version conflict", async () => {
    const calls = mockFetch((c) => {
      if (c.method === "PATCH") {
        return errorJson(409, "kb_version_conflict", "This article changed in another session.");
      }
      if (c.url.startsWith("/api/knowledge-base")) return list([article()]);
      return undefined;
    });
    render(
      <Providers>
        <KnowledgeBasePage />
      </Providers>,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Publish" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PATCH")).toBe(true));
    await wait(100);
    expect(screen.queryByText(/changed in another session/)).toBeInTheDocument();
  });

  it("gives access to articles beyond the first page", async () => {
    const calls = mockFetch((c) => {
      if (c.url.startsWith("/api/knowledge-base")) {
        return c.url.includes("cursor=")
          ? list([article({ id: "kb_51", title: "Article 51" })])
          : list([article()], { hasMore: true, nextCursor: "cur_50" });
      }
      return undefined;
    });
    render(
      <Providers>
        <KnowledgeBasePage />
      </Providers>,
    );
    await screen.findByRole("heading", { name: "Billing FAQ" });
    const more = screen.queryByRole("button", { name: /more|next|older/i });
    if (more) fireEvent.click(more);
    await wait(100);
    expect(calls.some((c) => c.url.includes("cursor=cur_50"))).toBe(true);
  });
});

describe("lists longer than the server page size", () => {
  it("gives Help Center visitors access to articles beyond the first page", async () => {
    const calls = mockFetch((c) => {
      if (!c.url.startsWith("/api/help-center/acme")) return undefined;
      const organization = { name: "Acme", slug: "acme" };
      return c.url.includes("cursor=")
        ? list([article({ id: "kb_51", title: "Article 51" })], { organization, categories: [] })
        : list([article()], { organization, categories: [], hasMore: true, nextCursor: "cur_50" });
    });
    render(
      <Providers path="/help/acme">
        <Routes>
          <Route path="/help/:workspace" element={<HelpCenterPage />} />
        </Routes>
      </Providers>,
    );
    await screen.findByText("Billing FAQ");
    const more = screen.queryByRole("button", { name: /more|next|older/i });
    if (more) fireEvent.click(more);
    await wait(100);
    expect(calls.some((c) => c.url.includes("cursor=cur_50"))).toBe(true);
  });

  it("lists the 51st team member", async () => {
    const members = Array.from({ length: 51 }, (_, i) => member(`usr_${i + 1}`, `Agent ${i + 1}`));
    mockFetch((c) => {
      if (!c.url.startsWith("/api/organization/members")) return undefined;
      // organization.ts: default 50, maximum 100, no cursor and no hasMore.
      const limit = Number(new URL(c.url, "http://x").searchParams.get("limit") ?? 50);
      return json({ items: members.slice(0, Math.min(limit, 100)) });
    });
    render(
      <Providers>
        <TeamPage />
      </Providers>,
    );
    await screen.findByText("Agent 50");
    expect(screen.queryByText("Agent 51")).toBeInTheDocument();
  });
});

describe("automations", () => {
  interface Rule {
    id: string;
    name: string;
    position: number;
    enabled: boolean;
    createdAt: number;
  }

  /** Sorts exactly like the server: position ASC, created_at ASC, id ASC. */
  function automationServer(): { readonly order: () => string[] } {
    const rules: Rule[] = ["A", "B", "C"].map((name, i) => ({
      id: `rule_${name}`,
      name,
      position: i,
      enabled: true,
      createdAt: i,
    }));
    const sorted = () =>
      [...rules].sort((a, b) => a.position - b.position || a.createdAt - b.createdAt);
    mockFetch((c) => {
      if (c.method === "PATCH") {
        const rule = rules.find((r) => c.url.endsWith(r.id))!;
        const { position, ...changes } = c.body as { position?: number };
        Object.assign(rule, changes);
        // A new position moves the rule there and renumbers the others, like the server does.
        if (position !== undefined) {
          const others = sorted().filter((r) => r !== rule);
          others.splice(position, 0, rule);
          others.forEach((r, i) => (r.position = i));
        }
        return json({ rule });
      }
      if (c.url === "/api/automations") {
        return json({ items: sorted().map((r) => ({ ...r, conditions: [], actions: [] })) });
      }
      return undefined;
    });
    return { order: () => sorted().map((r) => r.name) };
  }

  it("moves a rule up", async () => {
    const server = automationServer();
    render(
      <Providers>
        <AutomationsPage />
      </Providers>,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Move C up" }));
    await wait(400);
    expect(server.order()).toEqual(["A", "C", "B"]);
  });

  it("keeps the open rule editor when another rule is paused", async () => {
    automationServer();
    render(
      <Providers>
        <AutomationsPage />
      </Providers>,
    );
    await screen.findByRole("heading", { name: "A" });
    fireEvent.click(screen.getByRole("button", { name: "New rule" }));
    fireEvent.change(screen.getByLabelText("Rule name"), { target: { value: "My long rule" } });
    fireEvent.click(screen.getAllByRole("button", { name: "Pause" })[0]!);
    await screen.findByText("Automation rule updated.");
    expect(screen.queryByDisplayValue("My long rule")).toBeInTheDocument();
  });
});

const orgSettings = (model?: string) => ({
  organization: { ...SESSION.organization, createdAt: 1, updatedAt: 1 },
  settings: {
    satisfaction: { enabled: false },
    ai: {
      aiEnabled: true,
      aiEgressConsent: true,
      aiEgressConsentAt: 1,
      ...(model ? { model } : {}),
    },
    retention: {},
    general: {},
  },
});

function inbox(id: string, name: string, overrides: Record<string, unknown> = {}) {
  return {
    id,
    organizationId: ORG_ID,
    name,
    emailAddress: `${id}@rezolv.help`,
    provider: "cloudflare",
    isDefault: false,
    disabledAt: null,
    createdAt: 1,
    updatedAt: 1,
    ...overrides,
  };
}

describe("settings", () => {
  it("lets the admin clear the AI model override", async () => {
    let model: string | undefined = "@cf/old/model";
    const calls = mockFetch((c) => {
      if (c.url !== "/api/organization/settings") return undefined;
      if (c.method === "PATCH") {
        // organization.ts keeps the previous model when `model` is absent.
        const ai = c.body.ai as Record<string, unknown>;
        if ("model" in ai) model = (ai.model as string | null) ?? undefined;
      }
      return json(orgSettings(model));
    });
    render(
      <Providers>
        <AiSection />
      </Providers>,
    );
    fireEvent.change(await screen.findByLabelText("Model override (optional)"), {
      target: { value: "" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save AI settings" }));
    await waitFor(() => expect(calls.some((c) => c.method === "PATCH")).toBe(true));
    await wait(200);
    expect(model).toBeUndefined();
  });

  it("downloads a backup protected with a non-Latin-1 passphrase", async () => {
    const calls = mockFetch((c) => {
      if (c.url.endsWith("/schedule")) {
        return json({
          schedule: { enabled: false, dayOfWeek: 0, hourUtc: 3, lastScheduledAt: null },
        });
      }
      if (c.url.includes("/download/")) return new Response("{}");
      if (c.url === "/api/organization/backups") {
        return list([
          {
            id: "bak_1",
            organizationId: ORG_ID,
            status: "completed",
            objectPrefix: "x",
            sizeBytes: 10,
            rowCounts: { tickets: 1 },
            wrappingMode: "passphrase",
            startedAt: 1,
            completedAt: 2,
            expiresAt: null,
            error: null,
            createdAt: 1,
            updatedAt: 1,
          },
        ]);
      }
      return undefined;
    });
    render(
      <Providers>
        <BackupsSection />
      </Providers>,
    );
    fireEvent.change(await screen.findByLabelText(/Archive passphrase/), {
      target: { value: "z\u00e1loha-\u0159\u00edjen-2026" },
    });
    fireEvent.click(screen.getByRole("button", { name: /tickets \(1\)/ }));
    await wait(200);
    const download = calls.find((c) => c.url.includes("/download/"));
    expect(new Headers(download?.init?.headers).get("x-backup-passphrase-encoded")).toBe(
      encodeURIComponent("z\u00e1loha-\u0159\u00edjen-2026"),
    );
  });

  it("lists disabled inboxes right after visiting the API Keys section", async () => {
    mockFetch((c) => {
      if (c.url.startsWith("/api/organization/inboxes")) {
        const active = inbox("ibx_1", "Support");
        const disabled = inbox("ibx_2", "Old inbox", { disabledAt: 5 });
        return json({ items: c.url.includes("includeDisabled") ? [active, disabled] : [active] });
      }
      return undefined;
    });
    const client = createAppQueryClient();
    const view = render(
      <Providers client={client}>
        <ApiKeysSection />
      </Providers>,
    );
    await waitFor(() => expect(client.isFetching()).toBe(0));
    view.rerender(
      <Providers client={client}>
        <InboxesSection />
      </Providers>,
    );
    await wait(300);
    expect(screen.queryByText("Old inbox")).toBeInTheDocument();
  });

  it("says so when refreshing the webhook deliveries fails", async () => {
    let reads = 0;
    mockFetch((c) => {
      if (c.url === "/api/organization/webhooks") {
        return list([
          {
            id: "whk_1",
            kind: "generic",
            url: "https://hooks.example.com/x",
            events: ["ticket.created"],
            enabled: true,
            createdAt: 1,
            updatedAt: 1,
          },
        ]);
      }
      if (c.url.endsWith("/deliveries")) {
        reads += 1;
        return reads === 1 ? list([]) : errorJson(400, "bad_request", "Deliveries are down.");
      }
      return undefined;
    });
    const client = createAppQueryClient();
    render(
      <Providers client={client}>
        <WebhooksSection />
      </Providers>,
    );
    fireEvent.click(await screen.findByRole("button", { name: /deliveries/i }));
    await screen.findByText(/No delivery attempts recorded yet/);
    await act(() => client.invalidateQueries({ queryKey: ["webhook-deliveries"] }));
    expect(await screen.findByText("Deliveries are down.")).toBeInTheDocument();
    expect(screen.getByText(/No delivery attempts recorded yet/)).toBeInTheDocument();
  });

  it("keeps an open inbox edit form when another inbox is made default", async () => {
    mockFetch((c) => {
      if (c.method === "PATCH")
        return json({ inbox: inbox("ibx_2", "Sales", { isDefault: true }) });
      if (c.url.startsWith("/api/organization/inboxes")) {
        return json({ items: [inbox("ibx_1", "Support"), inbox("ibx_2", "Sales")] });
      }
      return undefined;
    });
    render(
      <Providers>
        <InboxesSection />
      </Providers>,
    );
    fireEvent.click((await screen.findAllByRole("button", { name: /^Edit/ }))[0]!);
    fireEvent.change(screen.getByLabelText("Inbox name"), { target: { value: "Support EU" } });
    fireEvent.click(screen.getByRole("button", { name: /default/i }));
    await screen.findByText("Inbox updated.");
    expect(screen.queryByDisplayValue("Support EU")).toBeInTheDocument();
  });

  const policy = (id: string, name: string) => ({
    id,
    organizationId: ORG_ID,
    name,
    priority: null,
    firstResponseMinutes: 60,
    resolutionMinutes: null,
    enabled: true,
    createdAt: 1,
    updatedAt: 1,
  });

  it("clears the SLA policy form after creating a policy", async () => {
    const calls = mockFetch((c) => {
      if (c.method === "POST") return json({ policy: policy("sla_1", "Urgent") }, 201);
      if (c.url === "/api/sla") return json({ businessHours: null, policies: [] });
      return undefined;
    });
    render(
      <Providers>
        <SlaSection />
      </Providers>,
    );
    fireEvent.change(await screen.findByLabelText("Policy name"), { target: { value: "Urgent" } });
    fireEvent.change(screen.getByLabelText("First response (minutes)"), {
      target: { value: "60" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add policy" }));
    await screen.findByText("SLA policy created.");
    expect(calls.filter((c) => c.method === "POST")).toHaveLength(1);
    expect(screen.getByLabelText("Policy name")).toHaveValue("");
  });

  it("keeps an open SLA policy edit form when another policy is paused", async () => {
    mockFetch((c) => {
      if (c.method === "PATCH") return json({ policy: policy("sla_2", "Low") });
      if (c.url === "/api/sla") {
        return json({
          businessHours: null,
          policies: [policy("sla_1", "Urgent"), policy("sla_2", "Low")],
        });
      }
      return undefined;
    });
    render(
      <Providers>
        <SlaSection />
      </Providers>,
    );
    fireEvent.click((await screen.findAllByRole("button", { name: "Edit" }))[0]!);
    fireEvent.change(screen.getByLabelText("Policy name"), { target: { value: "Urgent v2" } });
    fireEvent.click(screen.getAllByRole("button", { name: "Pause" })[1]!);
    await screen.findByText("SLA policy updated.");
    expect(screen.queryByDisplayValue("Urgent v2")).toBeInTheDocument();
  });

  it("opens the Account section from the account menu", async () => {
    mockFetch(() => undefined);
    const user = userEvent.setup();
    function Where(): ReactElement {
      const location = useLocation();
      return <output>{`${location.pathname}${location.hash}`}</output>;
    }
    render(
      <Providers path="/customers">
        <Where />
        <Routes>
          <Route element={<AppShell />}>
            <Route path="/customers" element={<p>Customers page</p>} />
            <Route path="/settings/:section?" element={<SettingsPage />} />
          </Route>
        </Routes>
      </Providers>,
    );
    await user.click(screen.getByRole("button", { name: /Account menu for/ }));
    await user.click(await screen.findByRole("menuitem", { name: /Account settings/ }));
    const nav = await screen.findByRole("navigation", { name: "Settings sections" });
    expect(within(nav).getByRole("link", { current: "page" })).toHaveTextContent("Account");
  });

  it("marks Settings as the current page on /settings/:section", async () => {
    mockFetch(() => undefined);
    render(
      <Providers path="/settings/sla">
        <Routes>
          <Route element={<AppShell />}>
            <Route path="/settings/:section?" element={<p>Section</p>} />
          </Route>
        </Routes>
      </Providers>,
    );
    const nav = screen.getByRole("navigation", { name: "Primary" });
    expect(within(nav).getByRole("link", { name: "Settings" })).toHaveAttribute(
      "aria-current",
      "page",
    );
  });
});

describe("command palette", () => {
  it("keeps the workspace on screen when the palette cannot be downloaded", async () => {
    mockFetch(() => undefined);
    vi.doMock("../shell/CommandPalette", () => {
      throw new TypeError("Failed to fetch dynamically imported module");
    });
    try {
      render(
        <Providers>
          <AppShell />
        </Providers>,
      );
      fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
      expect(await screen.findByText(/Could not load the command palette/)).toBeInTheDocument();
      expect(screen.getByRole("navigation", { name: "Primary" })).toBeInTheDocument();
    } finally {
      vi.doUnmock("../shell/CommandPalette");
    }
  });

  it("keeps the keyboard-selected command when ticket results arrive", async () => {
    mockFetch((c) =>
      c.url.startsWith("/api/search")
        ? json({ items: [ticket()], total: 1, mode: "blind_tokens" })
        : undefined,
    );
    render(
      <Providers>
        <CommandPalette open onOpenChange={() => undefined} />
      </Providers>,
    );
    const input = screen.getByRole("combobox");
    fireEvent.change(input, { target: { value: "ticket" } });
    fireEvent.keyDown(input, { key: "ArrowDown" });
    expect(screen.getByRole("option", { selected: true })).toHaveTextContent("Automations");
    await screen.findByText(/#101/);
    expect(screen.getByRole("option", { selected: true })).toHaveTextContent("Automations");
  });
});

describe("routes", () => {
  function Where(): ReactElement {
    return <output data-testid="path">{useLocation().pathname}</output>;
  }

  it("keeps a signed-in visitor off /login when the session check fails temporarily", async () => {
    let attempts = 0;
    mockFetch((c) => {
      if (c.url !== "/api/auth/me") return undefined;
      attempts += 1;
      return attempts === 1 ? errorJson(503, "unavailable", "Try later.") : json(SESSION);
    });
    render(
      <Providers path="/team" session={null}>
        <Where />
        <AppRoutes />
      </Providers>,
    );
    expect(await screen.findByText("Could not load your workspace")).toBeInTheDocument();
    expect(screen.getByTestId("path")).toHaveTextContent("/team");
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("navigation", { name: "Primary" })).toBeInTheDocument();
    expect(screen.getByTestId("path")).toHaveTextContent("/team");
  });

  it("keeps the agent signed in when reloading the session fails, unless it belongs to a new one", async () => {
    mockFetch((c) =>
      c.url === "/api/auth/me" ? errorJson(503, "unavailable", "Try later.") : undefined,
    );
    const { result } = renderHook(() => useAuth(), { wrapper: Providers });
    await act(() => result.current.refresh());
    expect(result.current).toMatchObject({ status: "authenticated", session: SESSION });
    await act(() => result.current.switchWorkspace("org_other"));
    expect(result.current).toMatchObject({ status: "error", session: null });
  });

  it("sends a signed-out visitor to /login", async () => {
    mockFetch((c) =>
      c.url === "/api/auth/me" ? errorJson(401, "unauthenticated", "Sign in.") : undefined,
    );
    render(
      <Providers path="/team" session={null}>
        <Where />
        <AppRoutes />
      </Providers>,
    );
    await waitFor(() => expect(screen.getByTestId("path")).toHaveTextContent("/login"));
  });

  it("remembers the page when a session expires, but not when the agent signs out", async () => {
    mockFetch(() => undefined);
    const visited: string[] = [];
    function Trail(): null {
      const { pathname, search } = useLocation();
      useEffect(() => void visited.push(pathname + search), [pathname, search]);
      return null;
    }
    const open = () => {
      visited.length = 0;
      return render(
        <Providers path="/team">
          <Trail />
          <AppRoutes />
        </Providers>,
      );
    };
    const expired = open();
    await screen.findByRole("navigation", { name: "Primary" });
    act(() => void window.dispatchEvent(new CustomEvent(UNAUTHENTICATED_EVENT)));
    await screen.findByRole("heading", { name: "Sign in to Rezolv" });
    expect(visited).toEqual(["/team", "/login?next=%2Fteam"]);
    expired.unmount();

    open();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: /Account menu for/ }));
    await user.click(await screen.findByRole("menuitem", { name: "Sign out" }));
    // A request cut off by the sign-out.
    act(() => void window.dispatchEvent(new CustomEvent(UNAUTHENTICATED_EVENT)));
    await screen.findByRole("heading", { name: "Sign in to Rezolv" });
    expect(visited).toEqual(["/team", "/login"]);
  });

  it("stays signed out when a request cut off by the sign-out fails late", async () => {
    mockFetch(() => undefined);
    const { result } = renderHook(() => useAuth(), { wrapper: Providers });
    await act(() => result.current.logout());
    expect(result.current.status).toBe("signed_out");
    const session = result.current.session;
    await act(async () => {
      window.dispatchEvent(new CustomEvent(UNAUTHENTICATED_EVENT));
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
    expect({ status: result.current.status, session }).toEqual({
      status: "signed_out",
      session: null,
    });
  });

  it("opens an agent's settings on a section the agent may read", async () => {
    const calls = mockFetch(() => undefined);
    render(
      <Providers path="/settings" session={{ ...SESSION, role: "agent" }}>
        <SettingsPage />
      </Providers>,
    );
    const nav = screen.getByRole("navigation", { name: "Settings sections" });
    expect(within(nav).getByRole("link", { current: "page" })).toHaveTextContent("Account");
    expect(await screen.findByLabelText("Current password")).toBeInTheDocument();
    expect(calls.map((c) => c.url)).not.toContain("/api/operations/readiness");
  });

  it("opens the new-ticket dialog from a /inbox?compose=new link", async () => {
    mockFetch(() => undefined);
    render(
      <Providers path="/inbox?compose=new">
        <Routes>
          <Route path="/inbox" element={<InboxPage />} />
        </Routes>
      </Providers>,
    );
    expect(await screen.findByRole("dialog", { name: "New ticket" })).toBeInTheDocument();
  });
});

describe("inbox actions", () => {
  it("says so when a bulk update skipped tickets, and keeps those selected", async () => {
    mockFetch((c) => {
      if (c.url === "/api/tickets/bulk") {
        return json({ updatedIds: ["tkt_1"], skippedIds: ["tkt_2"], updatedCount: 1 });
      }
      if (c.url.startsWith("/api/tickets?")) {
        return list([ticket({ number: 101 }), ticket({ id: "tkt_2", number: 102 })]);
      }
      return undefined;
    });
    render(
      <Providers>
        <Ledger />
      </Providers>,
    );
    fireEvent.click(await screen.findByLabelText("Select ticket #101"));
    fireEvent.click(screen.getByLabelText("Select ticket #102"));
    fireEvent.change(screen.getByLabelText("Bulk set status"), { target: { value: "pending" } });
    expect(await screen.findByText(/1 ticket skipped/)).toBeInTheDocument();
    expect(screen.getByLabelText("Select ticket #101")).not.toBeChecked();
    expect(screen.getByLabelText("Select ticket #102")).toBeChecked();
  });

  it("does not bring a selection back with the filters it was made with", async () => {
    mockFetch((c) =>
      c.url.startsWith("/api/tickets?") ? list([ticket({ number: 101 })]) : undefined,
    );
    const ledger = (filters: InboxFilters) => (
      <Providers client={client}>
        <TicketLedger
          orgId={ORG_ID}
          searchEncryptionMode="blind_tokens"
          filters={filters}
          selectedTicketId={null}
          counts={undefined}
          membersById={new Map()}
          searchInputRef={createRef<HTMLInputElement>()}
          onChangeFilters={() => undefined}
          onOpenCreateDialog={() => undefined}
        />
      </Providers>
    );
    const client = createAppQueryClient();
    const view = render(ledger(FILTERS));
    fireEvent.click(await screen.findByLabelText("Select ticket #101"));
    expect(screen.getByLabelText("Select ticket #101")).toBeChecked();
    view.rerender(ledger({ ...FILTERS, priority: "high" }));
    expect(await screen.findByLabelText("Select ticket #101")).not.toBeChecked();
    view.rerender(ledger(FILTERS));
    expect(await screen.findByLabelText("Select ticket #101")).not.toBeChecked();
  });

  it("reads the thread and the lists again after a tag change", async () => {
    const calls = mockFetch((c) => {
      if (c.url === "/api/tickets/tkt_1") return json(detail());
      if (c.url.endsWith("/tags")) return json({ tag: { id: "tag_1", name: "vip", color: "red" } });
      return undefined;
    });
    const client = createAppQueryClient();
    const invalidated = vi.spyOn(client, "invalidateQueries");
    const { result } = renderHook(() => useConversation({ orgId: ORG_ID, ticketId: "tkt_1" }), {
      wrapper: ({ children }: { children: ReactNode }) => (
        <Providers client={client}>{children}</Providers>
      ),
    });
    await waitFor(() => expect(result.current.data).toBeDefined());
    const reads = () => calls.filter((c) => c.url === "/api/tickets/tkt_1").length;
    await act(() => result.current.addTag({ tagId: "tag_1" }));
    await waitFor(() => expect(reads()).toBe(2));
    act(() => result.current.removeTag("tag_1"));
    await waitFor(() => expect(reads()).toBe(3));
    const listReads = invalidated.mock.calls.filter(([f]) => f?.queryKey?.[0] === "tickets");
    expect(listReads).toHaveLength(2);
  });

  it("stays in note mode after an internal note, so the next one is not emailed", async () => {
    mockFetch((c) => (c.url.endsWith("/draft") ? json({ draft: null }) : undefined));
    const onSend = vi.fn(async (_input: { kind: string }) => undefined);
    render(
      <Providers>
        <Composer orgId={ORG_ID} ticketId="tkt_1" customerName="Jane" onSendMessage={onSend} />
      </Providers>,
    );
    await screen.findByRole("button", { name: "Bold" });
    typeInEditor("Check the invoice first");
    fireEvent.click(screen.getByRole("tab", { name: /Internal Note/ }));
    fireEvent.click(screen.getByRole("button", { name: /Add note/ }));
    await waitFor(() => expect(onSend).toHaveBeenCalled());
    expect(onSend.mock.calls[0]?.[0].kind).toBe("internal_note");
    await wait(50);
    expect(screen.getByRole("tab", { name: /Internal Note/ })).toHaveAttribute(
      "aria-selected",
      "true",
    );
  });

  it("sends the reply with Ctrl+Enter from the composer only", () => {
    const onSend = vi.fn();
    render(
      <>
        <input aria-label="Search" />
        <div className="composer">
          <textarea aria-label="Reply" />
        </div>
      </>,
    );
    renderHook(() =>
      useInboxShortcuts({
        ticketIds: ["tkt_1"],
        selectedTicketId: "tkt_1",
        onSelectTicket: vi.fn(),
        onSend,
      }),
    );
    fireEvent.keyDown(screen.getByLabelText("Search"), { key: "Enter", ctrlKey: true });
    expect(onSend).not.toHaveBeenCalled();
    fireEvent.keyDown(screen.getByLabelText("Reply"), { key: "Enter", ctrlKey: true });
    expect(onSend).toHaveBeenCalledTimes(1);
  });
});
