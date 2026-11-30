// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { QueryClientProvider, type InfiniteData } from "@tanstack/react-query";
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
import type { ReactElement, ReactNode } from "react";
import { MemoryRouter, Route, Routes } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { axe } from "vitest-axe";
import { markKeyboardEventConsumed } from "../hooks/useChords";
import { conversationQueryKey, useConversation } from "../hooks/useConversation";
import { useDraft } from "../hooks/useDraft";
import { useInboxShortcuts } from "../hooks/useInboxShortcuts";
import { createAppQueryClient } from "../lib/queryClient";
import { Composer } from "../pages/inbox/Composer";
import { CreateTicketDialog } from "../pages/inbox/CreateTicketDialog";
import { InboxPage } from "../pages/inbox/InboxPage";
import { SnoozePopover } from "../pages/inbox/SnoozePopover";
import { ThreadMessage } from "../pages/inbox/ThreadMessage";
import { AuthProvider } from "../providers/AuthProvider";
import { ToastProvider } from "../providers/ToastProvider";
import type {
  AuthSession,
  CustomerRecord,
  MessageRecord,
  OrganizationMember,
  PaginatedResponse,
  TicketDetailResponse,
  TicketQueueCounts,
  TicketRecord,
} from "../types/api";

const ORG_ID = "org_test";

const MOCK_SESSION: AuthSession = {
  user: {
    id: "usr_alice",
    email: "alice@rezolv.help",
    name: "Alice Operator",
    avatarUrl: null,
  },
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

const MOCK_CUSTOMER: CustomerRecord = {
  id: "cus_1",
  organizationId: ORG_ID,
  name: "Jane Customer",
  email: "jane@customer.example",
  company: "Example Co",
  phone: "+1-555-0100",
  notes: "VIP billing account",
  encKeyVersion: "k1",
  lastContactedAt: 1_700_000_000_000,
  createdAt: 1_690_000_000_000,
  updatedAt: 1_700_000_000_000,
};

const MOCK_MEMBERS: readonly OrganizationMember[] = [
  {
    userId: "usr_alice",
    email: "alice@rezolv.help",
    name: "Alice Operator",
    avatarUrl: null,
    role: "owner",
    disabled: false,
    disabledAt: null,
    lastLoginAt: 1_700_000_000_000,
    createdAt: 1_690_000_000_000,
  },
  {
    userId: "usr_bob",
    email: "bob@rezolv.help",
    name: "Bob Agent",
    avatarUrl: null,
    role: "agent",
    disabled: false,
    disabledAt: null,
    lastLoginAt: 1_700_000_000_000,
    createdAt: 1_690_000_000_000,
  },
];

function makeTicket(overrides: Partial<TicketRecord> = {}): TicketRecord {
  return {
    id: "tkt_1",
    organizationId: ORG_ID,
    number: 101,
    customerId: MOCK_CUSTOMER.id,
    inboxId: "ibx_1",
    subject: "Cannot access billing portal",
    status: "open",
    priority: "high",
    assignedUserId: null,
    assignedTeamId: null,
    lastMessagePreview: "Getting a 403 error on login",
    encKeyVersion: "k1",
    messageCount: 2,
    lastCustomerReplyAt: 1_700_000_100_000,
    lastAgentReplyAt: null,
    lastReplyAt: 1_700_000_100_000,
    waitingSince: 1_700_000_100_000,
    resolvedAt: null,
    closedAt: null,
    version: 1,
    slaPolicyId: "sla_1",
    firstResponseDueAt: Date.now() + 2 * 3_600_000,
    resolutionDueAt: Date.now() + 24 * 3_600_000,
    firstResponseAt: null,
    nextSlaDueAt: Date.now() + 2 * 3_600_000,
    nextSlaKind: "first_response",
    slaState: "due_soon",
    slaBreachNotifiedAt: null,
    snoozedUntil: null,
    snoozeStartedAt: null,
    snoozeReason: null,
    snoozedTotalMs: 0,
    createdAt: 1_700_000_000_000,
    updatedAt: 1_700_000_100_000,
    ...overrides,
  };
}

function makeMessage(overrides: Partial<MessageRecord> = {}): MessageRecord {
  return {
    id: "msg_1",
    organizationId: ORG_ID,
    ticketId: "tkt_1",
    authorType: "customer",
    authorUserId: null,
    authorCustomerId: MOCK_CUSTOMER.id,
    kind: "message",
    bodyFormat: "plain",
    bodyText: "Latency is < 30s and <script>alert(1)</script> should render literally.",
    bodyHtml: null,
    encKeyVersion: "k1",
    providerMessageId: null,
    clientMessageId: null,
    rfcMessageId: null,
    deliveryStatus: "received",
    createdAt: 1_700_000_100_000,
    ...overrides,
  };
}

function makeTicketDetail(
  ticketOverrides: Partial<TicketRecord> = {},
  messages?: readonly MessageRecord[],
): TicketDetailResponse {
  const ticket = makeTicket(ticketOverrides);
  return {
    ticket,
    customer: MOCK_CUSTOMER,
    messages: messages ?? [
      makeMessage({ id: "msg_1", ticketId: ticket.id }),
      makeMessage({
        id: "msg_2",
        ticketId: ticket.id,
        authorType: "agent",
        authorUserId: "usr_alice",
        authorCustomerId: null,
        kind: "message",
        bodyFormat: "html",
        bodyText: "Checking now",
        bodyHtml: "<p>Checking <strong>now</strong></p>",
        deliveryStatus: "sent",
        createdAt: 1_700_000_200_000,
      }),
    ],
    attachments: [],
    tags: [{ id: "tag_1", name: "billing", color: "#7d2c8a" }],
    draft: null,
  };
}

const MOCK_COUNTS: TicketQueueCounts = {
  all: 4,
  open: 2,
  overdue: 0,
  due_soon: 1,
  pending: 1,
  unassigned: 1,
  mine: 1,
  waiting: 0,
  snoozed: 0,
  resolved: 1,
  closed: 0,
};

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function createWrapper(queryClient = createAppQueryClient(), initialEntries = ["/inbox"]) {
  return function Wrapper({ children }: { readonly children: ReactNode }): ReactElement {
    return (
      <QueryClientProvider client={queryClient}>
        <AuthProvider initialSession={MOCK_SESSION}>
          <ToastProvider>
            <MemoryRouter initialEntries={initialEntries}>{children}</MemoryRouter>
          </ToastProvider>
        </AuthProvider>
      </QueryClientProvider>
    );
  };
}

function getRequestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

// ---------------------------------------------------------------------------
// 1. useDraft (sync reset, debounce flush, hydration edits, 409 retry, guarded clear)
// ---------------------------------------------------------------------------

describe("useDraft", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  it("resets synchronously on ticketId change and flushes armed debounce for the previous ticket", async () => {
    const putCalls: Array<{ url: string; body: Record<string, unknown> }> = [];
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = getRequestUrl(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (method === "GET" && url.endsWith("/draft")) {
        return jsonResponse({ draft: null });
      }
      if (method === "PUT" && url.endsWith("/draft")) {
        const parsed = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        putCalls.push({ url, body: parsed });
        return jsonResponse({
          draft: {
            ticketId: url.includes("tkt_1") ? "tkt_1" : "tkt_2",
            userId: "usr_alice",
            kind: parsed.kind ?? "message",
            bodyFormat: parsed.bodyFormat ?? "html",
            body: parsed.body ?? "",
            revision: Number(parsed.revision ?? 0) + 1,
            updatedAt: Date.now(),
          },
        });
      }
      return jsonResponse({ ok: true });
    });

    const { result, rerender } = renderHook(
      ({ ticketId }: { ticketId: string | null }) => useDraft({ ticketId, debounceMs: 700 }),
      { initialProps: { ticketId: "tkt_1" as string | null } },
    );

    // Let initial GET finish
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    act(() => {
      result.current.setBody("<p>Unsaved reply for ticket 1</p>", "html");
    });
    expect(result.current.body).toBe("<p>Unsaved reply for ticket 1</p>");
    expect(putCalls).toHaveLength(0);

    // Switch to tkt_2 BEFORE 700ms debounce expires
    rerender({ ticketId: "tkt_2" });

    // Synchronous reset: tkt_1 text must NEVER flash on tkt_2
    expect(result.current.body).toBe("");

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
      await Promise.resolve();
    });

    // Armed debounce for tkt_1 was flushed immediately onto tkt_1's queue
    expect(putCalls).toHaveLength(1);
    expect(putCalls[0]!.url).toContain("/api/operations/tickets/tkt_1/draft");
    expect(putCalls[0]!.body.body).toBe("<p>Unsaved reply for ticket 1</p>");
    expect(fetchSpy).toHaveBeenCalled();
  });

  it("handles 409 draft_revision_conflict by refetching server revision and retrying PUT", async () => {
    let putAttempts = 0;
    const sentRevisions: number[] = [];

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = getRequestUrl(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (method === "GET" && url.includes("/draft")) {
        // Initial GET returns null; conflict refetch returns rev 4
        if (putAttempts === 0) {
          return jsonResponse({ draft: null });
        }
        return jsonResponse({
          draft: {
            ticketId: "tkt_1",
            userId: "usr_alice",
            kind: "message",
            bodyFormat: "plain",
            body: "other tab",
            revision: 4,
            updatedAt: 1_700_000_000_000,
          },
        });
      }
      if (method === "PUT" && url.includes("/draft")) {
        putAttempts += 1;
        const parsed = JSON.parse(String(init?.body ?? "{}")) as {
          revision: number;
          body: string;
          kind: "message" | "internal_note";
          bodyFormat: "plain" | "html";
        };
        sentRevisions.push(parsed.revision);
        if (putAttempts === 1) {
          return jsonResponse(
            {
              error: {
                code: "draft_revision_conflict",
                message: "Draft changed in another tab.",
              },
            },
            409,
          );
        }
        return jsonResponse({
          draft: {
            ticketId: "tkt_1",
            userId: "usr_alice",
            kind: parsed.kind,
            bodyFormat: parsed.bodyFormat,
            body: parsed.body,
            revision: parsed.revision + 1,
            updatedAt: 1_700_000_500_000,
          },
        });
      }
      return jsonResponse({ ok: true });
    });

    const { result } = renderHook(() => useDraft({ ticketId: "tkt_1", debounceMs: 700 }));

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    act(() => {
      result.current.setBody("Hello conflict recovery", "plain");
    });

    await act(async () => {
      await vi.advanceTimersByTimeAsync(750);
    });

    expect(sentRevisions).toEqual([0, 4]);
    expect(result.current.status).toBe("saved");
    expect(result.current.revision).toBe(5);
  });

  it("guards clear(targetTicketId) so clearing an old ticket never wipes a newly selected ticket", async () => {
    const deletedUrls: string[] = [];

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = getRequestUrl(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (method === "GET") {
        return jsonResponse({ draft: null });
      }
      if (method === "DELETE") {
        deletedUrls.push(url);
        return jsonResponse({ ok: true, deleted: true });
      }
      return jsonResponse({
        draft: {
          ticketId: "tkt_1",
          userId: "usr_alice",
          kind: "message",
          bodyFormat: "plain",
          body: "old",
          revision: 1,
          updatedAt: Date.now(),
        },
      });
    });

    const { result, rerender } = renderHook(
      ({ ticketId }: { ticketId: string }) => useDraft({ ticketId, debounceMs: 700 }),
      { initialProps: { ticketId: "tkt_1" } },
    );

    await act(async () => {
      await Promise.resolve();
    });

    rerender({ ticketId: "tkt_2" });
    await act(async () => {
      await Promise.resolve();
    });

    act(() => {
      result.current.setBody("Active draft for ticket 2", "plain");
    });

    // Clear tkt_1 AFTER switching to tkt_2
    await act(async () => {
      await result.current.clear("tkt_1");
    });

    expect(deletedUrls).toEqual(["/api/operations/tickets/tkt_1/draft"]);
    // Ticket 2's local draft MUST remain completely intact!
    expect(result.current.body).toBe("Active draft for ticket 2");
  });

  it("preserves edits typed during hydration and autosaves with the freshly hydrated server revision", async () => {
    const hydrateGate = deferred<Response>();
    const putCalls: Array<{ revision: number; body: string }> = [];

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = getRequestUrl(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (method === "GET" && url.includes("/draft")) {
        return hydrateGate.promise;
      }
      if (method === "PUT" && url.includes("/draft")) {
        const parsed = JSON.parse(String(init?.body ?? "{}")) as {
          revision: number;
          body: string;
        };
        putCalls.push(parsed);
        return jsonResponse({
          draft: {
            ticketId: "tkt_1",
            userId: "usr_alice",
            kind: "message",
            bodyFormat: "plain",
            body: parsed.body,
            revision: parsed.revision + 1,
            updatedAt: 1_700_000_900_000,
          },
        });
      }
      return jsonResponse({ ok: true });
    });

    const { result } = renderHook(() => useDraft({ ticketId: "tkt_1", debounceMs: 700 }));
    expect(result.current.isHydrating).toBe(true);

    // User starts typing BEFORE GET /draft resolves
    act(() => {
      result.current.setBody("Typed during hydration", "plain");
    });

    // Server returns an older server draft at revision 3
    hydrateGate.resolve(
      jsonResponse({
        draft: {
          ticketId: "tkt_1",
          userId: "usr_alice",
          kind: "message",
          bodyFormat: "plain",
          body: "Stale server text",
          revision: 3,
          updatedAt: 1_700_000_000_000,
        },
      }),
    );

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    // Must NOT clobber the user's in-progress typing
    expect(result.current.body).toBe("Typed during hydration");

    await act(async () => {
      await vi.advanceTimersByTimeAsync(750);
    });

    expect(putCalls).toEqual([
      {
        kind: "message",
        bodyFormat: "plain",
        revision: 3,
        body: "Typed during hydration",
      },
    ]);
    expect(result.current.status).toBe("saved");
    expect(result.current.revision).toBe(4);
  });
});

// ---------------------------------------------------------------------------
// 2. useConversation (serialized PATCH queue, real 409 toast/reload, delete cache prune)
// ---------------------------------------------------------------------------

describe("useConversation", () => {
  it("serializes rapid PATCH updates so versions chain v1 -> v2 -> v3 without self-409s", async () => {
    const queryClient = createAppQueryClient();
    const patch1Gate = deferred<Response>();
    const patch2Gate = deferred<Response>();
    const seenPatches: Array<{ version: number; payload: Record<string, unknown> }> = [];
    let currentTicket = makeTicket({ id: "tkt_1", version: 1, status: "open", priority: "normal" });

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = getRequestUrl(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (method === "GET" && url === "/api/tickets/tkt_1") {
        return jsonResponse(makeTicketDetail(currentTicket));
      }
      if (method === "PATCH" && url === "/api/tickets/tkt_1") {
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        const sentVersion = Number(body.version);
        seenPatches.push({ version: sentVersion, payload: body });
        if (seenPatches.length === 1) {
          return patch1Gate.promise;
        }
        return patch2Gate.promise;
      }
      return jsonResponse({ ok: true });
    });

    const { result } = renderHook(() => useConversation({ orgId: ORG_ID, ticketId: "tkt_1" }), {
      wrapper: createWrapper(queryClient),
    });

    await waitFor(() => {
      expect(result.current.data?.ticket.version).toBe(1);
    });

    // Fire two rapid mutations back-to-back without awaiting the first
    let p1!: Promise<TicketRecord>;
    let p2!: Promise<TicketRecord>;
    act(() => {
      p1 = result.current.updateTicket({ priority: "urgent" });
      p2 = result.current.updateTicket({ assignedUserId: "usr_bob" });
    });

    // Only the first PATCH should be in flight while patch1Gate is unresolved!
    await waitFor(() => {
      expect(seenPatches).toHaveLength(1);
    });
    expect(seenPatches[0]!.version).toBe(1);

    // Resolve first PATCH returning version 2
    currentTicket = { ...currentTicket, priority: "urgent", version: 2 };
    patch1Gate.resolve(jsonResponse({ ticket: currentTicket }));

    await waitFor(() => {
      expect(seenPatches).toHaveLength(2);
    });
    // Second PATCH automatically reads version 2 (no stale v1 self-409!)
    expect(seenPatches[1]!.version).toBe(2);

    currentTicket = { ...currentTicket, assignedUserId: "usr_bob", version: 3 };
    patch2Gate.resolve(jsonResponse({ ticket: currentTicket }));

    const [t1, t2] = await Promise.all([p1, p2]);
    expect(t1.version).toBe(2);
    expect(t2.version).toBe(3);
  });

  it("reloads conversation and displays an error toast on real teammate 409 ticket_version_conflict", async () => {
    const queryClient = createAppQueryClient();
    let getCount = 0;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = getRequestUrl(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (method === "GET" && url === "/api/tickets/tkt_1") {
        getCount += 1;
        return jsonResponse(
          makeTicketDetail({
            id: "tkt_1",
            version: getCount === 1 ? 1 : 2,
            status: getCount === 1 ? "open" : "resolved",
          }),
        );
      }
      if (method === "PATCH" && url === "/api/tickets/tkt_1") {
        return jsonResponse(
          {
            error: {
              code: "ticket_version_conflict",
              message: "Ticket was modified concurrently.",
            },
          },
          409,
        );
      }
      return jsonResponse({ ok: true });
    });

    const { result } = renderHook(() => useConversation({ orgId: ORG_ID, ticketId: "tkt_1" }), {
      wrapper: createWrapper(queryClient),
    });

    await waitFor(() => {
      expect(result.current.data?.ticket.version).toBe(1);
    });

    await expect(result.current.updateTicket({ status: "pending" })).rejects.toThrow();

    await waitFor(() => {
      expect(getCount).toBeGreaterThanOrEqual(2);
      expect(result.current.data?.ticket.status).toBe("resolved");
    });

    expect(screen.getByText(/Updated by a teammate — showing latest changes/i)).toBeInTheDocument();
  });

  it("removes conversation cache and prunes tickets cache BEFORE calling onDeleted", async () => {
    const queryClient = createAppQueryClient();
    const ticket1 = makeTicket({ id: "tkt_1", number: 101 });
    const ticket2 = makeTicket({ id: "tkt_2", number: 102, subject: "Second ticket" });

    // Pre-populate infinite tickets list cache
    const ticketsKey = ["tickets", ORG_ID, { queue: "open", priority: "", mode: "list" }];
    queryClient.setQueryData<InfiniteData<PaginatedResponse<TicketRecord>>>(ticketsKey, {
      pages: [{ items: [ticket1, ticket2], nextCursor: null, hasMore: false }],
      pageParams: [undefined],
    });

    let deleteMethodUrl = "";
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = getRequestUrl(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (method === "GET" && url === "/api/tickets/tkt_1") {
        return jsonResponse(makeTicketDetail(ticket1));
      }
      if (method === "DELETE" && url === "/api/privacy/tickets/tkt_1") {
        deleteMethodUrl = `${method} ${url}`;
        return jsonResponse({
          deleted: true,
          ticketId: "tkt_1",
          deletedAttachments: 0,
        });
      }
      return jsonResponse({ ok: true });
    });

    let conversationInCacheDuringOnDeleted: unknown = "unset";
    let remainingTicketIdsDuringOnDeleted: string[] = [];

    const onDeleted = vi.fn(() => {
      conversationInCacheDuringOnDeleted = queryClient.getQueryData(
        conversationQueryKey(ORG_ID, "tkt_1"),
      );
      const cachedPages =
        queryClient.getQueryData<InfiniteData<PaginatedResponse<TicketRecord>>>(ticketsKey);
      remainingTicketIdsDuringOnDeleted =
        cachedPages?.pages.flatMap((p) => p.items.map((t) => t.id)) ?? [];
    });

    const { result } = renderHook(
      () => useConversation({ orgId: ORG_ID, ticketId: "tkt_1", onDeleted }),
      { wrapper: createWrapper(queryClient) },
    );

    await waitFor(() => {
      expect(result.current.data?.ticket.id).toBe("tkt_1");
    });

    await act(async () => {
      await result.current.deleteTicket();
    });

    expect(deleteMethodUrl).toBe("DELETE /api/privacy/tickets/tkt_1");
    expect(onDeleted).toHaveBeenCalledWith("tkt_1");
    expect(conversationInCacheDuringOnDeleted).toBeUndefined();
    expect(remainingTicketIdsDuringOnDeleted).toEqual(["tkt_2"]);
  });
});

// ---------------------------------------------------------------------------
// 3. useInboxShortcuts (index 0 on j, editable/modal/consumed suppression)
// ---------------------------------------------------------------------------

describe("useInboxShortcuts", () => {
  it("selects index 0 on j when no ticket is selected, and navigates with j/k", () => {
    const onSelectTicket = vi.fn();
    const onFocusSearch = vi.fn();
    const onReply = vi.fn();
    const onInternalNote = vi.fn();
    const onSnooze = vi.fn();
    const onSend = vi.fn();

    const { rerender } = renderHook(
      ({ selected }: { selected: string | null }) =>
        useInboxShortcuts({
          ticketIds: ["tkt_1", "tkt_2", "tkt_3"],
          selectedTicketId: selected,
          onSelectTicket,
          onFocusSearch,
          onReply,
          onInternalNote,
          onSnooze,
          onSend,
        }),
      { initialProps: { selected: null as string | null } },
    );

    // None selected -> `j` MUST select index 0 ("tkt_1"), never skipping to index 1!
    fireEvent.keyDown(window, { key: "j" });
    expect(onSelectTicket).toHaveBeenLastCalledWith("tkt_1");

    rerender({ selected: "tkt_1" });
    fireEvent.keyDown(window, { key: "j" });
    expect(onSelectTicket).toHaveBeenLastCalledWith("tkt_2");

    rerender({ selected: "tkt_2" });
    fireEvent.keyDown(window, { key: "k" });
    expect(onSelectTicket).toHaveBeenLastCalledWith("tkt_1");

    fireEvent.keyDown(window, { key: "/" });
    expect(onFocusSearch).toHaveBeenCalledTimes(1);

    fireEvent.keyDown(window, { key: "r" });
    expect(onReply).toHaveBeenCalledTimes(1);

    fireEvent.keyDown(window, { key: "p" });
    expect(onInternalNote).toHaveBeenCalledTimes(1);

    fireEvent.keyDown(window, { key: "z" });
    expect(onSnooze).toHaveBeenCalledTimes(1);

    fireEvent.keyDown(window, { key: "Enter", metaKey: true });
    expect(onSend).toHaveBeenCalledTimes(1);
  });

  it("suppresses shortcuts inside editable targets, behind open modals, and when consumed", () => {
    const onSelectTicket = vi.fn();
    const onReply = vi.fn();
    const onSnooze = vi.fn();

    render(
      <div>
        <input data-testid="plain-input" />
        <div contentEditable suppressContentEditableWarning>
          <span data-testid="nested-editable">Nested text</span>
        </div>
      </div>,
    );

    renderHook(() =>
      useInboxShortcuts({
        ticketIds: ["tkt_1", "tkt_2"],
        selectedTicketId: "tkt_1",
        onSelectTicket,
        onReply,
        onSnooze,
      }),
    );

    // Editable input & nested contenteditable must suppress
    fireEvent.keyDown(screen.getByTestId("plain-input"), { key: "j" });
    fireEvent.keyDown(screen.getByTestId("nested-editable"), { key: "r" });
    expect(onSelectTicket).not.toHaveBeenCalled();
    expect(onReply).not.toHaveBeenCalled();

    // Open modal dialog in DOM must suppress even when event originates from non-editable button
    const dialog = document.createElement("div");
    dialog.setAttribute("role", "dialog");
    const btn = document.createElement("button");
    dialog.appendChild(btn);
    document.body.appendChild(dialog);
    try {
      fireEvent.keyDown(btn, { key: "z" });
      expect(onSnooze).not.toHaveBeenCalled();
    } finally {
      document.body.removeChild(dialog);
    }

    // Event already consumed via WeakSet (e.g. `g` chord) must not double-fire
    const consumedEvent = new KeyboardEvent("keydown", { key: "j", bubbles: true });
    markKeyboardEventConsumed(consumedEvent);
    window.dispatchEvent(consumedEvent);
    expect(onSelectTicket).not.toHaveBeenCalled();
  });
});

// ---------------------------------------------------------------------------
// 4. Composer (0-byte rejection, upload cancel AbortController, AI abort on switch, note mode)
// ---------------------------------------------------------------------------

describe("Composer", () => {
  it("rejects 0-byte files client-side with zero network calls and aborts in-flight uploads on cancel", async () => {
    const queryClient = createAppQueryClient();
    const uploadPutGate = deferred<Response>();
    let capturedUploadSignal: AbortSignal | undefined;
    let intentCalls = 0;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = getRequestUrl(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (method === "GET" && url.includes("/draft")) {
        return jsonResponse({ draft: null });
      }
      if (method === "POST" && url === "/api/attachments/upload-intent") {
        intentCalls += 1;
        return jsonResponse(
          {
            intentId: "int_1",
            attachmentId: "att_1",
            uploadToken: "tok_1",
            uploadUrl: "/api/attachments/upload/tok_1",
            objectKey: "org/att_1",
            expiresAt: Date.now() + 60_000,
            maxBytes: 15 * 1024 * 1024,
          },
          201,
        );
      }
      if (method === "PUT" && url === "/api/attachments/upload/tok_1") {
        capturedUploadSignal = init?.signal ?? undefined;
        return uploadPutGate.promise;
      }
      return jsonResponse({ ok: true });
    });

    const Wrapper = createWrapper(queryClient);
    render(
      <Wrapper>
        <Composer
          orgId={ORG_ID}
          ticketId="tkt_1"
          customerName="Jane Customer"
          aiEnabled={false}
          onSendMessage={vi.fn(async () => undefined)}
        />
      </Wrapper>,
    );

    const fileInput = screen.getByLabelText("Attach files") as HTMLInputElement;

    // 1. Upload 0-byte file -> immediately rejected with zero upload-intent calls
    const emptyFile = new File([], "empty.txt", { type: "text/plain" });
    fireEvent.change(fileInput, { target: { files: [emptyFile] } });

    expect(await screen.findByText(/Empty files cannot be attached/i)).toBeInTheDocument();
    expect(intentCalls).toBe(0);

    // 2. Upload valid file -> enters uploading state -> clicking Cancel aborts PUT signal
    const validFile = new File(["hello attachment"], "report.pdf", {
      type: "application/pdf",
    });
    fireEvent.change(fileInput, { target: { files: [validFile] } });

    await waitFor(() => {
      expect(intentCalls).toBe(1);
      expect(capturedUploadSignal).toBeDefined();
    });
    expect(capturedUploadSignal?.aborted).toBe(false);

    const cancelBtn = await screen.findByRole("button", {
      name: /Cancel upload report\.pdf/i,
    });
    fireEvent.click(cancelBtn);

    expect(capturedUploadSignal?.aborted).toBe(true);
    expect(screen.queryByText("report.pdf")).not.toBeInTheDocument();
  });

  it("aborts in-flight AI Draft on ticket switch and never injects text into the new ticket", async () => {
    const queryClient = createAppQueryClient();
    const aiGate = deferred<Response>();
    let capturedAiSignal: AbortSignal | undefined;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = getRequestUrl(input);
      const method = (init?.method ?? "GET").toUpperCase();
      if (method === "GET" && url.includes("/draft")) {
        return jsonResponse({ draft: null });
      }
      if (method === "POST" && url === "/api/assistant/draft") {
        capturedAiSignal = init?.signal ?? undefined;
        return aiGate.promise;
      }
      return jsonResponse({ ok: true });
    });

    const Wrapper = createWrapper(queryClient);
    const { rerender } = render(
      <Wrapper>
        <Composer
          orgId={ORG_ID}
          ticketId="tkt_1"
          customerName="Jane Customer"
          aiEnabled={true}
          onSendMessage={vi.fn(async () => undefined)}
        />
      </Wrapper>,
    );

    const aiDraftBtn = await screen.findByRole("button", { name: /AI Draft/i });
    fireEvent.click(aiDraftBtn);

    await waitFor(() => {
      expect(capturedAiSignal).toBeDefined();
    });
    expect(capturedAiSignal?.aborted).toBe(false);

    // Switch to Ticket 2 before AI response returns
    rerender(
      <Wrapper>
        <Composer
          orgId={ORG_ID}
          ticketId="tkt_2"
          customerName="Other Customer"
          aiEnabled={true}
          onSendMessage={vi.fn(async () => undefined)}
        />
      </Wrapper>,
    );

    expect(capturedAiSignal?.aborted).toBe(true);

    // Resolve stale AI response even after abort -> must NOT leak into tkt_2!
    aiGate.resolve(
      jsonResponse({
        result: "LEAKED DRAFT FOR TICKET 1",
        provider: "workers_ai",
        model: "@cf/meta/llama-3.1-8b-instruct",
        excludedInternalNotesCount: 1,
      }),
    );

    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(screen.queryByText(/LEAKED DRAFT FOR TICKET 1/)).not.toBeInTheDocument();
  });

  it("toggles amber Internal Note mode and updates TipTap toolbar aria-pressed & dynamic placeholder", async () => {
    const queryClient = createAppQueryClient();
    const user = userEvent.setup();

    vi.spyOn(globalThis, "fetch").mockImplementation(async () => jsonResponse({ draft: null }));

    const Wrapper = createWrapper(queryClient);
    const { container } = render(
      <Wrapper>
        <Composer
          orgId={ORG_ID}
          ticketId="tkt_1"
          customerName="Jane Customer"
          aiEnabled={false}
          onSendMessage={vi.fn(async () => undefined)}
        />
      </Wrapper>,
    );

    // Wait for lazy RichComposer chunk to mount
    const boldBtn = await screen.findByRole("button", { name: "Bold" });
    expect(boldBtn).toHaveAttribute("aria-pressed", "false");

    const composerSection = container.querySelector(".composer");
    expect(composerSection).not.toHaveClass("composer--note");

    // Verify dynamic placeholder updates when switching to Internal Note
    await user.click(screen.getByRole("tab", { name: /Internal Note/i }));
    expect(composerSection).toHaveClass("composer--note");

    await waitFor(() => {
      const placeholderEl = container.querySelector("[data-placeholder]");
      expect(placeholderEl?.getAttribute("data-placeholder")).toBe(
        "Add internal note for your team…",
      );
    });

    // Toggle Bold and verify reactive TipTap v3 useEditorState updates aria-pressed
    await user.click(boldBtn);
    await waitFor(() => {
      expect(boldBtn).toHaveAttribute("aria-pressed", "true");
    });
  });
});

// ---------------------------------------------------------------------------
// 5. ThreadMessage (explicit bodyFormat plain vs DOMPurify html)
// ---------------------------------------------------------------------------

describe("ThreadMessage", () => {
  it("renders bodyFormat='plain' strictly as literal text without HTML parsing", () => {
    const queryClient = createAppQueryClient();
    const Wrapper = createWrapper(queryClient);
    const membersMap = new Map(MOCK_MEMBERS.map((m) => [m.userId, m]));

    const plainMsg = makeMessage({
      bodyFormat: "plain",
      bodyText: "Response < 30s and <script>alert(1)</script> & <img src=x onerror=alert(1)>",
      bodyHtml: "<p>IGNORED HTML</p>",
    });

    const { container } = render(
      <Wrapper>
        <ThreadMessage
          message={plainMsg}
          customer={MOCK_CUSTOMER}
          attachments={[]}
          membersById={membersMap}
        />
      </Wrapper>,
    );

    expect(
      screen.getByText(
        "Response < 30s and <script>alert(1)</script> & <img src=x onerror=alert(1)>",
      ),
    ).toBeInTheDocument();
    expect(container.querySelector(".thread-body")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("img")).toBeNull();
  });

  it("renders bodyFormat='html' strictly via DOMPurify inside .thread-body and shows badges", () => {
    const queryClient = createAppQueryClient();
    const Wrapper = createWrapper(queryClient);
    const membersMap = new Map(MOCK_MEMBERS.map((m) => [m.userId, m]));

    const htmlMsg = makeMessage({
      authorType: "agent",
      authorUserId: "usr_alice",
      kind: "message",
      bodyFormat: "html",
      bodyText: "Safe fallback",
      bodyHtml:
        '<p>Hello <strong>Jane</strong> <script>alert("xss")</script><a href="https://rezolv.help/docs" onclick="evil()">Docs</a></p>',
      deliveryStatus: "sent",
    });

    const { container } = render(
      <Wrapper>
        <ThreadMessage
          message={htmlMsg}
          customer={MOCK_CUSTOMER}
          attachments={[
            {
              id: "att_42",
              ticketId: "tkt_1",
              messageId: htmlMsg.id,
              filename: "invoice.pdf",
              contentType: "application/pdf",
              size: 2048,
              checksum: "abc",
              createdAt: 1_700_000_200_000,
            },
          ]}
          membersById={membersMap}
        />
      </Wrapper>,
    );

    const threadBody = container.querySelector(".thread-body");
    expect(threadBody).not.toBeNull();
    expect(threadBody?.querySelector("script")).toBeNull();
    const link = within(threadBody as HTMLElement).getByRole("link", { name: "Docs" });
    expect(link).toHaveAttribute("href", "https://rezolv.help/docs");
    expect(link).toHaveAttribute("target", "_blank");
    expect(link).toHaveAttribute("rel", "noopener noreferrer");
    expect(link).not.toHaveAttribute("onclick");

    expect(screen.getByText("Sent")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /invoice\.pdf/i })).toHaveAttribute(
      "href",
      "/api/attachments/att_42",
    );
  });

  it("renders amber internal notes, system dividers, and Failed delivery badges", () => {
    const queryClient = createAppQueryClient();
    const Wrapper = createWrapper(queryClient);
    const membersMap = new Map(MOCK_MEMBERS.map((m) => [m.userId, m]));

    const noteMsg = makeMessage({
      id: "msg_note",
      authorType: "agent",
      authorUserId: "usr_alice",
      kind: "internal_note",
      bodyFormat: "plain",
      bodyText: "Escalating to billing engineering.",
    });
    const sysMsg = makeMessage({
      id: "msg_sys",
      authorType: "system",
      authorCustomerId: null,
      kind: "message",
      bodyFormat: "plain",
      bodyText: "Ticket assigned to Alice Operator",
    });
    const failedMsg = makeMessage({
      id: "msg_fail",
      authorType: "agent",
      authorUserId: "usr_bob",
      kind: "message",
      bodyFormat: "plain",
      bodyText: "Reply attempt",
      deliveryStatus: "failed",
    });

    const { container } = render(
      <Wrapper>
        <ThreadMessage
          message={noteMsg}
          customer={MOCK_CUSTOMER}
          attachments={[]}
          membersById={membersMap}
        />
        <ThreadMessage
          message={sysMsg}
          customer={MOCK_CUSTOMER}
          attachments={[]}
          membersById={membersMap}
        />
        <ThreadMessage
          message={failedMsg}
          customer={MOCK_CUSTOMER}
          attachments={[]}
          membersById={membersMap}
        />
      </Wrapper>,
    );

    expect(container.querySelector(".thread-msg--note")).not.toBeNull();
    expect(screen.getByText("Internal note")).toBeInTheDocument();
    expect(container.querySelector(".thread-msg--system")).not.toBeNull();
    expect(screen.getByText("Ticket assigned to Alice Operator")).toBeInTheDocument();
    expect(screen.getByText("Failed")).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// 6. InboxPage, SnoozePopover, CreateTicketDialog & vitest-axe
// ---------------------------------------------------------------------------

describe("InboxPage, SnoozePopover, CreateTicketDialog & accessibility", () => {
  function mockInboxApi() {
    const ticket1 = makeTicket({ id: "tkt_1", number: 101 });
    const ticket2 = makeTicket({
      id: "tkt_2",
      number: 102,
      subject: "Export invoice CSV",
      priority: "normal",
    });
    const detail1 = makeTicketDetail(ticket1);

    return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = getRequestUrl(input);
      const method = (init?.method ?? "GET").toUpperCase();

      if (url.startsWith("/api/tickets/counts")) {
        return jsonResponse({ counts: MOCK_COUNTS });
      }
      if (url.startsWith("/api/tickets/bulk") && method === "POST") {
        const body = JSON.parse(String(init?.body ?? "{}")) as { ticketIds: string[] };
        return jsonResponse({
          updatedIds: body.ticketIds,
          skippedIds: [],
          updatedCount: body.ticketIds.length,
        });
      }
      if (url === "/api/tickets/tkt_1" && method === "GET") {
        return jsonResponse(detail1);
      }
      if (url.startsWith("/api/tickets?") || url === "/api/tickets") {
        return jsonResponse({
          items: [ticket1, ticket2],
          nextCursor: null,
          hasMore: false,
        });
      }
      if (url.startsWith("/api/operations/views")) {
        return jsonResponse({ items: [] });
      }
      if (url.includes("/draft")) {
        return jsonResponse({ draft: null });
      }
      if (url.includes("/read") && method === "POST") {
        return jsonResponse({ ok: true });
      }
      if (url.startsWith("/api/operations/teams")) {
        return jsonResponse({
          items: [
            {
              id: "tm_1",
              organizationId: ORG_ID,
              name: "Billing",
              members: [],
              createdAt: 1,
              updatedAt: 1,
            },
          ],
        });
      }
      if (url.startsWith("/api/tags")) {
        return jsonResponse({
          items: [
            {
              id: "tag_1",
              organizationId: ORG_ID,
              name: "billing",
              color: "#7d2c8a",
              createdAt: 1,
            },
          ],
        });
      }
      if (url.startsWith("/api/organization/members")) {
        return jsonResponse({ items: MOCK_MEMBERS });
      }
      if (url.startsWith("/api/organization/inboxes")) {
        return jsonResponse({
          items: [
            {
              id: "ibx_1",
              organizationId: ORG_ID,
              name: "Support",
              emailAddress: "support@rezolv.help",
              provider: "cloudflare",
              isDefault: true,
              disabledAt: null,
              createdAt: 1,
              updatedAt: 1,
            },
          ],
        });
      }
      if (url.startsWith("/api/organization/settings")) {
        return jsonResponse({
          organization: { ...MOCK_SESSION.organization, createdAt: 1, updatedAt: 1 },
          settings: {
            satisfaction: { enabled: true },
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
      if (url.startsWith("/api/customers")) {
        return jsonResponse({ items: [MOCK_CUSTOMER], nextCursor: null, hasMore: false });
      }
      if (url.startsWith("/api/sla")) {
        return jsonResponse({ businessHours: null, policies: [] });
      }
      return jsonResponse({ ok: true });
    });
  }

  it("deduplicates Friday/weekend Snooze presets cleanly", async () => {
    const queryClient = createAppQueryClient();
    vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      jsonResponse({
        businessHours: {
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
        },
        policies: [],
      }),
    );

    // Friday 2026-11-27 15:00 UTC -> Tomorrow (next business day) & Monday both map to Mon 09:00 UTC
    const fridayAfternoonUtc = Date.UTC(2026, 10, 27, 15, 0, 0);
    const Wrapper = createWrapper(queryClient);

    render(
      <Wrapper>
        <SnoozePopover
          orgId={ORG_ID}
          open={true}
          onOpenChange={vi.fn()}
          onSnooze={vi.fn(async () => undefined)}
          nowMsOverride={fridayAfternoonUtc}
        />
      </Wrapper>,
    );

    await waitFor(() => {
      expect(screen.getByText("In 2 hours")).toBeInTheDocument();
    });

    // Only ONE Monday 09:00 preset should appear (no duplicate Monday option!)
    const mondayButtons = screen.getAllByText(/Mon 09:00/i);
    expect(mondayButtons).toHaveLength(1);
  });

  it("renders 3-pane Inbox with explicit data-open, clears bulk selection on filter change, and passes vitest-axe with 0 violations", async () => {
    mockInboxApi();
    const queryClient = createAppQueryClient();
    const user = userEvent.setup();

    const { container } = render(
      <QueryClientProvider client={queryClient}>
        <AuthProvider initialSession={MOCK_SESSION}>
          <ToastProvider>
            <MemoryRouter initialEntries={["/inbox/tkt_1"]}>
              <Routes>
                <Route path="/inbox" element={<InboxPage />} />
                <Route path="/inbox/:ticketId" element={<InboxPage />} />
              </Routes>
            </MemoryRouter>
          </ToastProvider>
        </AuthProvider>
      </QueryClientProvider>,
    );

    // Wait for ledger, conversation, and lazy RichComposer to finish loading
    await waitFor(() => {
      expect(
        screen.getByRole("heading", { name: "Cannot access billing portal" }),
      ).toBeInTheDocument();
    });
    await screen.findByRole("button", { name: "Bold" });

    // Mobile slide-over visibility uses explicit data-open="true"
    const panel = container.querySelector(".conversation-panel");
    expect(panel).toHaveAttribute("data-open", "true");

    // Search mode pill reflects blind_tokens
    expect(screen.getByText("Encrypted words")).toBeInTheDocument();

    // Select a ticket for bulk action -> switching priority filter MUST clear bulk selection!
    const checkbox = screen.getByLabelText("Select ticket #101");
    await user.click(checkbox);
    expect(screen.getByText(/1 selected/i)).toBeInTheDocument();

    // Switch queue -> mandatory clear of selectedTickets
    await user.click(screen.getByRole("link", { name: /Pending/i }));
    await waitFor(() => {
      expect(screen.queryByText(/1 selected/i)).not.toBeInTheDocument();
    });

    // Zero vitest-axe accessibility violations on the full 3-pane Inbox!
    const results = await axe(container);
    expect(results).toHaveNoViolations();
  });

  it("focuses the Customer field first in CreateTicketDialog and passes vitest-axe with 0 violations", async () => {
    mockInboxApi();
    const queryClient = createAppQueryClient();
    const Wrapper = createWrapper(queryClient);

    const { baseElement } = render(
      <Wrapper>
        <CreateTicketDialog orgId={ORG_ID} open={true} onOpenChange={vi.fn()} onCreated={vi.fn()} />
      </Wrapper>,
    );

    const customerInput = await screen.findByLabelText("Customer");
    await waitFor(() => {
      expect(document.activeElement).toBe(customerInput);
    });

    const dialog = screen.getByRole("dialog");
    const results = await axe(dialog);
    expect(results).toHaveNoViolations();
    expect(baseElement).toBeTruthy();
  });
});
