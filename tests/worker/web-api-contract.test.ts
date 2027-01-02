// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
// Contract between web app and API: every request the web app sends, with the body the web app builds,
// against the real Worker. Responses are checked against the interfaces in src/web/types/api.ts.
import { env } from "cloudflare:test";
import { beforeAll, describe, expect, it } from "vitest";
import journal from "../../drizzle/migrations/meta/_journal.json";
import { createKeyring, signCsatToken } from "../../src/crypto";
import { enableForeignKeys } from "../../src/db/client";
import type { Env } from "../../src/env";
import { CSRF_COOKIE_HOST, SESSION_COOKIE_HOST } from "../../src/middleware";
import { CSAT_RATINGS } from "../../src/shared/types";
import { createApp } from "../../src/worker/app";
import sharedTypesSource from "../../src/shared/types.ts?raw";
import webTypesSource from "../../src/web/types/api.ts?raw";

// --- A small reader of the web app's response interfaces ------------------------------------

type Check = (value: unknown, path: string, errors: string[]) => void;
interface Field {
  readonly optional: boolean;
  readonly check: Check;
}

function readTypes(source: string): (type: string) => Check {
  const code = source.replace(/\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
  const declarations = new Map<string, { readonly params: string[]; readonly type: string }>();
  for (const m of code.matchAll(
    /export interface (\w+)(?:<(\w+)[^>]*>)?(?: extends ([^{]+))? (\{[\s\S]*?\n\})/g,
  )) {
    declarations.set(m[1]!, {
      params: m[2] ? [m[2]] : [],
      type: `${m[4]!}${m[3] ? ` & ${m[3].split(/,(?![^<]*>)/).join(" & ")}` : ""}`,
    });
  }
  for (const m of code.matchAll(/export type (\w+) =([\s\S]*?);\n(?=\n|export)/g)) {
    declarations.set(m[1]!, { params: [], type: m[2]! });
  }

  const compile = (type: string, scope: ReadonlyMap<string, Check>): Check => {
    const tokens = type.match(/"[^"]*"|\w+|=>|[{}()[\]<>|&;:?,]/g) ?? [];
    let pos = 0;
    const peek = () => tokens[pos];
    const eat = (token: string) => {
      if (tokens[pos] !== token) {
        throw new Error(
          `Expected ${token}, got ${tokens.slice(pos, pos + 6).join(" ")} in ${type}`,
        );
      }
      pos += 1;
    };
    const union = (): Check => {
      if (peek() === "|") pos += 1;
      const options = [intersection()];
      while (peek() === "|") {
        pos += 1;
        options.push(intersection());
      }
      if (options.length === 1) return options[0]!;
      return (value, path, errors) => {
        const tries = options.map((option) => {
          const found: string[] = [];
          option(value, path, found);
          return found;
        });
        if (!tries.some((found) => found.length === 0)) {
          errors.push(...tries.reduce((a, b) => (b.length > a.length ? b : a)));
        }
      };
    };
    const intersection = (): Check => {
      const parts = [postfix()];
      while (peek() === "&") {
        pos += 1;
        parts.push(postfix());
      }
      return (value, path, errors) => parts.forEach((part) => part(value, path, errors));
    };
    const postfix = (): Check => {
      if (peek() === "readonly") pos += 1;
      let check = primary();
      while (peek() === "[") {
        eat("[");
        eat("]");
        const item = check;
        check = (value, path, errors) => {
          if (!Array.isArray(value)) errors.push(`${path}: expected array`);
          else value.forEach((entry, i) => item(entry, `${path}[${i}]`, errors));
        };
      }
      return check;
    };
    const typeOf =
      (name: string): Check =>
      (value, path, errors) => {
        if (typeof value !== name) {
          errors.push(`${path}: expected ${name}, got ${value === null ? "null" : typeof value}`);
        }
      };
    const primary = (): Check => {
      const token = tokens[pos++]!;
      if (token === "{") {
        const fields = new Map<string, Field>();
        while (peek() !== "}") {
          if (peek() === "readonly") pos += 1;
          const key = tokens[pos++]!;
          const optional = peek() === "?";
          if (optional) pos += 1;
          eat(":");
          fields.set(key, { optional, check: union() });
          if (peek() === ";") pos += 1;
        }
        eat("}");
        return (value, path, errors) => {
          if (typeof value !== "object" || value === null || Array.isArray(value)) {
            errors.push(`${path}: expected object`);
            return;
          }
          for (const [key, field] of fields) {
            const entry = (value as Record<string, unknown>)[key];
            if (entry === undefined) {
              if (!field.optional) errors.push(`${path}.${key}: missing`);
            } else {
              field.check(entry, `${path}.${key}`, errors);
            }
          }
        };
      }
      if (token === "(" && peek() === "typeof") {
        while (tokens[pos] && tokens[pos] !== "]") pos += 1;
        pos += 1;
        return () => undefined;
      }
      if (token === "(") {
        const inner = union();
        eat(")");
        return inner;
      }
      if (token.startsWith('"') || /^\d+$/.test(token) || token === "true" || token === "false") {
        const literal: unknown = JSON.parse(token);
        return (value, path, errors) => {
          if (value !== literal) errors.push(`${path}: expected ${token}, got ${String(value)}`);
        };
      }
      if (token === "null") {
        return (value, path, errors) => {
          if (value !== null) errors.push(`${path}: expected null`);
        };
      }
      if (token === "string" || token === "number" || token === "boolean") return typeOf(token);
      if (token === "unknown" || token === "typeof") return () => undefined;
      const args: Check[] = [];
      if (peek() === "<") {
        eat("<");
        args.push(union());
        while (peek() === ",") {
          pos += 1;
          args.push(union());
        }
        eat(">");
      }
      if (token === "Readonly") return args[0]!;
      if (token === "Record") {
        return (value, path, errors) => {
          if (typeof value !== "object" || value === null) errors.push(`${path}: expected record`);
          else Object.entries(value).forEach(([k, v]) => args[1]!(v, `${path}.${k}`, errors));
        };
      }
      const bound = scope.get(token);
      if (bound) return bound;
      const declared = declarations.get(token);
      // Enums are imported from src/shared/types.ts.
      if (token === "CsatRating") {
        return (value, path, errors) => {
          if (!CSAT_RATINGS.some((rating) => rating === value)) {
            errors.push(`${path}: expected a rating, got ${String(value)}`);
          }
        };
      }
      if (!declared) return typeOf("string");
      let compiled: Check | undefined;
      return (value, path, errors) => {
        compiled ??= compile(
          declared.type,
          new Map(declared.params.map((param, i) => [param, args[i] ?? (() => undefined)])),
        );
        compiled(value, path, errors);
      };
    };
    return union();
  };
  return (type) => compile(type, new Map());
}

const typeCheck = readTypes(
  (webTypesSource as string) +
    ((sharedTypesSource as string).match(
      /\nexport interface PaginatedResponse<T> \{[\s\S]*?\n\}/,
    )?.[0] ?? ""),
);

// --- Harness --------------------------------------------------------------------------------

const migrationSqlFiles = import.meta.glob("../../drizzle/migrations/*.sql", {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;
const ORIGIN = "https://rezolv.help";
const PASSWORD = "Correct-Horse-Battery-Staple-2026!";
const allow = { limit: async () => ({ success: true }) } as unknown as RateLimit;
const silentQueue = {
  send: async () => undefined,
  sendBatch: async () => undefined,
} as unknown as Queue<never>;
const testEnv: Env = {
  ...env,
  AUTH_RATE_LIMIT: allow,
  AUTH_STRICT_RATE_LIMIT: allow,
  WRITE_RATE_LIMIT: allow,
  PUBLIC_RATE_LIMIT: allow,
  OUTBOUND_MAIL_QUEUE: silentQueue,
  MAINTENANCE_QUEUE: silentQueue,
} as Env;
const app = createApp({ sendSystemMail: async () => undefined });

let cookie = "";
let csrf = "";

function keepCookies(res: Response): void {
  const jar: Record<string, string> = {};
  for (const header of res.headers.getSetCookie()) {
    const first = header.split(";")[0]!;
    const eq = first.indexOf("=");
    jar[first.slice(0, eq)] = first.slice(eq + 1);
  }
  csrf = jar[CSRF_COOKIE_HOST] ?? csrf;
  if (jar[SESSION_COOKIE_HOST]) {
    cookie = `${SESSION_COOKIE_HOST}=${jar[SESSION_COOKIE_HOST]}; ${CSRF_COOKIE_HOST}=${csrf}`;
  }
}

async function raw(
  method: string,
  path: string,
  body?: unknown,
  headers: Record<string, string> = {},
): Promise<Response> {
  const isBytes = body instanceof Uint8Array;
  return app.request(
    `${ORIGIN}${path}`,
    {
      method,
      headers: {
        Accept: "application/json",
        Origin: ORIGIN,
        ...(headers.Authorization ? {} : { Cookie: cookie, "X-CSRF-Token": csrf }),
        ...(body !== undefined && !isBytes ? { "Content-Type": "application/json" } : {}),
        ...headers,
      },
      ...(body === undefined
        ? {}
        : { body: isBytes ? new Uint8Array(body) : JSON.stringify(body) }),
    },
    testEnv,
  );
}

const problems: string[] = [];

/** Sends a request as the web app does and checks the answer against the web app's type. */
async function web<T = Record<string, never>>(
  method: string,
  path: string,
  type: string,
  body?: unknown,
  headers?: Record<string, string>,
): Promise<T> {
  const res = await raw(method, path, body, headers);
  const text = await res.text();
  const label = `${method} ${path.replace(/[a-z]+_[0-9a-zA-Z-]{12,}/g, ":id")}`;
  if (!res.ok) {
    problems.push(`${label} -> ${res.status} ${text.slice(0, 300)}`);
    return {} as T;
  }
  const json = (text ? JSON.parse(text) : undefined) as T;
  const errors: string[] = [];
  typeCheck(type)(json, "$", errors);
  for (const error of new Set(errors.map((e) => e.replace(/\[\d+\]/g, "[]")))) {
    problems.push(`${label} as ${type}: ${error}`);
  }
  return json;
}

function takeProblems(): string[] {
  return problems.splice(0);
}

interface Ticket {
  readonly id: string;
  readonly version: number;
  readonly number: number;
  readonly customerId: string;
}

let inboxId = "";
let userId = "";
let orgId = "";
let slug = "";

const newTicket = async (email: string, subject = "Printer on fire"): Promise<Ticket> =>
  (
    await web<{ ticket: Ticket }>("POST", "/api/tickets", "CreateTicketResponse", {
      subject,
      priority: "normal",
      bodyText: "It burns",
      bodyFormat: "plain",
      kind: "message",
      inboxId,
      customerEmail: email,
    })
  ).ticket;

beforeAll(async () => {
  await enableForeignKeys(env.DB);
  for (const entry of journal.entries) {
    for (const stmt of migrationSqlFiles[`../../drizzle/migrations/${entry.tag}.sql`]!.split(
      "--> statement-breakpoint",
    )) {
      if (stmt.trim()) await env.DB.prepare(stmt.trim()).run();
    }
  }
  await web("GET", "/api/auth/config", "AuthConfigResponse");
  const res = await raw("POST", "/api/auth/signup", {
    name: "Owner Alice",
    email: "owner@rezolv.help",
    password: PASSWORD,
    workspaceName: "Rezolv Support",
  });
  expect(res.status).toBe(201);
  keepCookies(res);
  const body = (await res.json()) as {
    user: { id: string };
    organization: { id: string; slug: string };
    inbox: { id: string };
  };
  const errors: string[] = [];
  typeCheck("SignupResponse")(body, "$", errors);
  expect(errors).toEqual([]);
  ({ id: userId } = body.user);
  ({ id: orgId, slug } = body.organization);
  inboxId = body.inbox.id;
});

describe("web app requests against the Worker", () => {
  it("checker reports missing and mistyped fields", () => {
    const errors: string[] = [];
    typeCheck("PaginatedResponse<TicketListItem>")(
      { items: [{ id: 1 }], nextCursor: null, hasMore: false },
      "$",
      errors,
    );
    expect(errors).toContain("$.items[0].id: expected string, got number");
    expect(errors).toContain("$.items[0].customerName: missing");
  });

  it("auth and session", async () => {
    await web("GET", "/api/auth/config", "AuthConfigResponse");
    await web("GET", "/api/auth/me", "AuthSession");
    await web("POST", "/api/auth/forgot-password", "OkResponse", { email: "nobody@rezolv.help" });
    const login = await raw("POST", "/api/auth/login", {
      email: "owner@rezolv.help",
      password: PASSWORD,
    });
    expect(login.status).toBe(200);
    keepCookies(login);
    const errors: string[] = [];
    typeCheck("LoginResponse")(await login.json(), "$", errors);
    expect(errors).toEqual([]);
    const { inviteUrl } = await web<{ inviteUrl: string; invitation: { id: string } }>(
      "POST",
      "/api/organization/invitations",
      "CreateInvitationResponse",
      { email: "agent@rezolv.help", role: "agent" },
    );
    const token = new URL(inviteUrl).searchParams.get("token")!;
    await web("GET", `/api/auth/invitations/${token}`, "InvitationPreviewResponse");
    await web(
      "GET",
      "/api/organization/invitations?limit=100",
      "PaginatedResponse<OrganizationInvitation>",
    );
    const owner = { cookie, csrf };
    cookie = "";
    csrf = "";
    const accepted = await raw("POST", "/api/auth/accept-invitation", {
      token,
      name: "Agent Bob",
      password: PASSWORD,
    });
    expect(accepted.status).toBe(200);
    const acceptedErrors: string[] = [];
    typeCheck("AcceptInvitationResponse")(await accepted.json(), "$", acceptedErrors);
    expect(acceptedErrors).toEqual([]);
    ({ cookie, csrf } = owner);
    const members = await web<{ items: { userId: string; role: string }[] }>(
      "GET",
      "/api/organization/members?limit=100",
      "PaginatedResponse<OrganizationMember>",
    );
    const agent = members.items.find((m) => m.role === "agent")!;
    await web("PATCH", `/api/organization/members/${agent.userId}`, "UpdateMemberResponse", {
      role: "admin",
    });
    await web("PATCH", `/api/organization/members/${agent.userId}`, "UpdateMemberResponse", {
      disabled: true,
    });
    const second = await web<{ invitation: { id: string } }>(
      "POST",
      "/api/organization/invitations",
      "CreateInvitationResponse",
      { email: "other@rezolv.help", role: "admin" },
    );
    await web("DELETE", `/api/organization/invitations/${second.invitation.id}`, "OkResponse");
    expect(takeProblems()).toEqual([]);
  });

  it("inbox: tickets, messages, drafts, tags, views, notifications, search", async () => {
    const ticket = await newTicket("jane@example.com");
    const path = `/api/tickets/${ticket.id}`;
    await web("GET", "/api/tickets?queue=open&limit=30", "PaginatedResponse<TicketListItem>");
    for (const queue of [
      "all",
      "open",
      "overdue",
      "due_soon",
      "pending",
      "unassigned",
      "mine",
      "waiting",
      "snoozed",
      "resolved",
      "closed",
    ]) {
      await web(
        "GET",
        `/api/tickets?queue=${queue}&limit=30&priority=high`,
        "PaginatedResponse<TicketListItem>",
      );
    }
    await web("GET", "/api/tickets/counts", "TicketCountsResponse");
    await web("GET", path, "TicketDetailResponse");
    await web("POST", `/api/operations/tickets/${ticket.id}/read`, "unknown");

    let { version } = (
      await web<{ ticket: Ticket }>("PATCH", path, "UpdateTicketResponse", {
        priority: "high",
        version: ticket.version,
      })
    ).ticket;
    for (const patch of [
      { assignedUserId: userId },
      { assignedUserId: null },
      { assignedTeamId: null },
      { status: "pending" },
      { inboxId },
    ]) {
      version = (
        await web<{ ticket: Ticket }>("PATCH", path, "UpdateTicketResponse", { ...patch, version })
      ).ticket.version;
    }

    const draftPath = `/api/operations/tickets/${ticket.id}/draft`;
    await web("GET", draftPath, "TicketDraftResponse");
    const { draft } = await web<{ draft: { revision: number } }>(
      "PUT",
      draftPath,
      "TicketDraftResponse",
      {
        kind: "message",
        bodyFormat: "html",
        body: "<p>Half</p>",
        revision: 0,
      },
    );
    await web("PUT", draftPath, "TicketDraftResponse", {
      kind: "internal_note",
      bodyFormat: "html",
      body: "<p>Half way</p>",
      revision: draft.revision,
    });
    await web("GET", path, "TicketDetailResponse");
    const conflict = await raw("PUT", draftPath, {
      kind: "message",
      bodyFormat: "html",
      body: "x",
      revision: 0,
    });
    expect(((await conflict.json()) as { error: { code: string } }).error.code).toBe(
      "draft_revision_conflict",
    );
    await web("DELETE", draftPath, "unknown");

    const file = new TextEncoder().encode("hello");
    const intent = await web<{ uploadUrl: string }>(
      "POST",
      "/api/attachments/upload-intent",
      "UploadIntentResponse",
      { ticketId: ticket.id, filename: "sån 中.txt", contentType: "text/plain", size: file.length },
    );
    const { attachment } = await web<{ attachment: { id: string } }>(
      "PUT",
      `${intent.uploadUrl}?filename=${encodeURIComponent("sån 中.txt")}`,
      "CompleteUploadResponse",
      file,
      { "Content-Type": "text/plain" },
    );
    const sent = await web<{ ticket: Ticket; message: { id: string } }>(
      "POST",
      `${path}/messages`,
      "AddMessageResponse",
      {
        bodyText: "Hello",
        bodyHtml: "<p>Hello</p>",
        bodyFormat: "html",
        kind: "message",
        clientMessageId: crypto.randomUUID(),
        attachmentIds: [attachment.id],
        version,
      },
    );
    version = sent.ticket.version;
    const download = await raw("GET", `/api/attachments/${attachment.id}`);
    expect(await download.text()).toBe("hello");
    await web("GET", path, "TicketDetailResponse");
    await web("GET", `${path}?before=${sent.message.id}`, "TicketDetailResponse");

    version = (
      await web<{ ticket: Ticket }>("POST", `${path}/snooze`, "UpdateTicketResponse", {
        until: Date.now() + 3_600_000,
        reason: null,
        version,
      })
    ).ticket.version;
    await web("DELETE", `${path}/snooze?version=${version}`, "WakeTicketResponse");

    const { tag } = await web<{ tag: { id: string } }>(
      "POST",
      `${path}/tags`,
      "{ tag: CustomerTagSummary }",
      {
        name: "billing",
      },
    );
    await web("DELETE", `${path}/tags/${tag.id}`, "unknown");
    await web("POST", `${path}/tags`, "{ tag: CustomerTagSummary }", { tagId: tag.id });
    await web("GET", "/api/tags?limit=100", "PaginatedResponse<CustomerTagSummary>");

    await web("POST", "/api/tickets/bulk", "BulkUpdateTicketsResponse", {
      ticketIds: [ticket.id],
      status: "resolved",
    });
    await web("POST", "/api/tickets/bulk", "BulkUpdateTicketsResponse", {
      ticketIds: [ticket.id],
      priority: "low",
    });

    const { view } = await web<{ view: { id: string } }>(
      "POST",
      "/api/operations/views",
      "{ view: SavedViewRecord }",
      {
        name: "Urgent",
        visibility: "shared",
        filters: { queue: "open", priority: "urgent", q: "fire" },
      },
    );
    await web("GET", "/api/operations/views?limit=100", "PaginatedResponse<SavedViewRecord>");
    await web("DELETE", `/api/operations/views/${view.id}`, "unknown");

    const found = await web<{ items: unknown[] }>(
      "GET",
      "/api/search?q=printer&limit=50",
      "SearchTicketsResponse",
    );
    expect(found.items).toHaveLength(1);
    await web("GET", "/api/search?q=pr&limit=10", "SearchTicketsResponse");

    await web("GET", "/api/operations/notifications?limit=30", "NotificationsListResponse");
    await web("POST", "/api/operations/notifications/read-all", "unknown");
    await web("GET", "/api/operations/dashboard", "DashboardResponse");
    await web("DELETE", `/api/privacy/tickets/${ticket.id}`, "EraseTicketResponse");
    const gone = await web<{ items: unknown[] }>(
      "GET",
      "/api/search?q=printer&limit=50",
      "SearchTicketsResponse",
    );
    expect(gone.items).toHaveLength(0);
    const fts = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM sqlite_master WHERE name LIKE '%search%'",
    ).first<{ n: number }>();
    expect(fts!.n).toBeGreaterThan(0);
    expect(takeProblems()).toEqual([]);
  });

  it("customers and privacy", async () => {
    const created = await web<{ customer: { id: string } }>(
      "POST",
      "/api/customers",
      "{ customer: CustomerRecord }",
      {
        name: "Jane Doe",
        email: "jd@example.com",
        company: null,
      },
    );
    const path = `/api/customers/${created.customer.id}`;
    const duplicate = await raw("POST", "/api/customers", {
      name: "Jane Doe",
      email: "jd@example.com",
      company: null,
    });
    const duplicateBody = (await duplicate.json()) as {
      error: { code: string; details: { ownerCustomerId: string } };
    };
    expect(duplicateBody.error.code).toBe("identity_in_use");
    expect(duplicateBody.error.details.ownerCustomerId).toBe(created.customer.id);
    await web("PATCH", path, "{ customer: CustomerRecord }", { company: "ACME", phone: "123" });
    await web("PATCH", path, "{ customer: CustomerRecord }", { company: null, notes: "VIP" });
    await web("PATCH", path, "{ customer: CustomerRecord }", { email: "jd2@example.com" });
    await web("POST", `${path}/identities`, "unknown", { address: "alias@example.com" });
    await web("GET", path, "CustomerDetailResponse");
    await web("GET", "/api/customers?search=jane", "PaginatedResponse<CustomerRecord>");
    await web(
      "GET",
      "/api/customers?limit=25&search=jd2%40example.com",
      "PaginatedResponse<CustomerRecord>",
    );
    const other = await newTicket("dupe@example.com", "Other");
    await web("POST", `${path}/merge`, "MergeCustomersResponse", {
      sourceCustomerId: other.customerId,
    });
    const merged = await web<{ tickets: unknown[] }>("GET", path, "CustomerDetailResponse");
    expect(merged.tickets).toHaveLength(1);
    await web("GET", `/api/privacy/customers/${created.customer.id}/export`, "unknown");
    await web(
      "GET",
      `/api/privacy/customers/${created.customer.id}/export?audience=internal`,
      "unknown",
    );
    await web("DELETE", `/api/privacy/customers/${created.customer.id}`, "EraseCustomerResponse");
    expect(takeProblems()).toEqual([]);
  });

  it("teams, saved replies, knowledge base, help center, automations", async () => {
    const { team } = await web<{ team: { id: string } }>(
      "POST",
      "/api/operations/teams",
      "{ team: TeamRecord }",
      {
        name: "Tier 2",
      },
    );
    await web("GET", "/api/operations/teams?limit=100", "PaginatedResponse<TeamRecord>");
    await web(
      "PATCH",
      `/api/operations/teams/${team.id}`,
      "{ team: { id: string; name: string } }",
      {
        name: "Tier 3",
      },
    );
    await web("GET", "/api/saved-replies?limit=100", "PaginatedResponse<SavedReplyRecord>");

    const { article } = await web<{ article: { id: string; version: number; slug: string } }>(
      "POST",
      "/api/knowledge-base",
      "{ article: KbArticleRecord }",
      { title: "How to", category: "General", bodyFormat: "plain", body: "Steps", status: "draft" },
    );
    const articlePath = `/api/knowledge-base/${article.id}`;
    await web("GET", articlePath, "{ article: KbArticleRecord }");
    await web("PATCH", articlePath, "{ article: KbArticleRecord }", {
      status: "published",
      version: article.version,
    });
    await web(
      "GET",
      "/api/knowledge-base?q=how&status=published&category=General",
      "PaginatedResponse<KbArticleRecord>",
    );
    await web("GET", `/api/help-center/${slug}`, "PublicHelpCenterListResponse");
    await web(
      "GET",
      `/api/help-center/${slug}?q=steps&category=General`,
      "PublicHelpCenterListResponse",
    );
    await web("GET", `/api/help-center/${slug}/${article.slug}`, "PublicHelpCenterDetailResponse");
    await web("DELETE", articlePath, "unknown");

    const { tag } = await web<{ tag: { id: string } }>("POST", "/api/tags", "unknown", {
      name: "automation-target",
    });
    const rules: string[] = [];
    for (const name of ["one", "two", "three"]) {
      const { rule } = await web<{ rule: { id: string } }>(
        "POST",
        "/api/automations",
        "{ rule: AutomationRuleRecord }",
        {
          name,
          enabled: true,
          conditions: [
            { type: "subject_contains", value: "fire", operator: "contains" },
            { type: "inbox_id", value: inboxId, operator: "equals" },
          ],
          actions: [
            { type: "set_priority", value: "urgent" },
            { type: "add_tag", value: tag.id },
            { type: "assign_team", value: team.id },
            { type: "snooze_minutes", value: 60 },
          ],
        },
      );
      rules.push(rule?.id);
    }
    await web("PATCH", `/api/automations/${rules[0]}`, "{ rule: AutomationRuleRecord }", {
      enabled: false,
    });
    const before = await web<{ items: { id: string; position: number }[] }>(
      "GET",
      "/api/automations",
      "{ items: readonly AutomationRuleRecord[] }",
    );
    await web(
      "PATCH",
      `/api/automations/${before.items[2]!.id}`,
      "{ rule: AutomationRuleRecord }",
      {
        position: before.items[1]!.position,
      },
    );
    const after = await web<{ items: { id: string }[] }>("GET", "/api/automations", "unknown");
    expect(after.items.map((r) => r.id)).toEqual([
      before.items[0]!.id,
      before.items[2]!.id,
      before.items[1]!.id,
    ]);
    const hit = await newTicket("auto@example.com", "Fire again");
    await web("GET", `/api/tickets/${hit.id}`, "TicketDetailResponse");
    const runs = await web<{ items: unknown[] }>(
      "GET",
      "/api/automations/runs",
      "PaginatedResponse<AutomationRunRecord>",
    );
    expect(runs.items.length).toBeGreaterThan(0);
    for (const id of rules) await web("DELETE", `/api/automations/${id}`, "unknown");
    await web("DELETE", `/api/operations/teams/${team.id}`, "unknown");
    expect(takeProblems()).toEqual([]);
  });

  it("settings", async () => {
    await web("GET", "/api/organization/settings", "OrganizationSettingsResponse");
    await web("PATCH", "/api/organization/settings", "OrganizationSettingsResponse", {
      name: "Rezolv Support",
      supportEmail: "help@rezolv.help",
      retention: { resolvedTicketRetentionDays: 365, closedTicketRetentionDays: null },
    });
    await web("PATCH", "/api/organization/settings", "OrganizationSettingsResponse", {
      ai: { aiEnabled: true, aiEgressConsent: true, model: "some-model" },
    });
    await web("PATCH", "/api/organization/settings", "OrganizationSettingsResponse", {
      ai: { aiEnabled: false, aiEgressConsent: false, model: null },
    });
    await web("GET", "/api/organization/encryption", "OrganizationEncryptionResponse");

    await web(
      "GET",
      "/api/organization/inboxes?limit=100",
      "{ items: readonly OrganizationInbox[] }",
    );
    const { inbox } = await web<{ inbox: { id: string } }>(
      "POST",
      "/api/organization/inboxes",
      "InboxMutationResponse",
      {
        name: "Sales",
        emailAddress: "sales@rezolv.help",
        provider: "cloudflare",
        isDefault: false,
      },
    );
    await web("PATCH", `/api/organization/inboxes/${inbox.id}`, "InboxMutationResponse", {
      isDefault: true,
    });
    await web("PATCH", `/api/organization/inboxes/${inboxId}`, "InboxMutationResponse", {
      isDefault: true,
    });
    await web("DELETE", `/api/organization/inboxes/${inbox.id}`, "OkResponse");
    await web(
      "GET",
      "/api/organization/inboxes?includeDisabled=true&limit=100",
      "{ items: readonly OrganizationInbox[] }",
    );
    await web("PATCH", `/api/organization/inboxes/${inbox.id}`, "InboxMutationResponse", {
      disabled: false,
    });

    const key = await web<{ apiKey: { id: string } }>(
      "POST",
      "/api/organization/api-keys",
      "CreateApiKeyResponse",
      {
        name: "CI",
        scopes: ["tickets:read", "mcp:read"],
        inboxIds: null,
      },
    );
    await web("POST", "/api/organization/api-keys", "CreateApiKeyResponse", {
      name: "CI 2",
      scopes: ["tickets:read"],
      inboxIds: [inboxId],
      expiresAt: Date.now() + 86_400_000,
    });
    await web("GET", "/api/organization/api-keys", "PaginatedResponse<ApiKeySummary>");
    await web("DELETE", `/api/organization/api-keys/${key.apiKey.id}`, "OkResponse");

    await web("PUT", "/api/sla/business-hours", "{ businessHours: BusinessHoursSchedule }", {
      enabled: true,
      timeZone: "Europe/Berlin",
      days: [0, 1, 2, 3, 4, 5, 6].map((dayOfWeek) => ({
        dayOfWeek,
        enabled: dayOfWeek >= 1 && dayOfWeek <= 5,
        startMinute: 540,
        endMinute: 1020,
      })),
      holidays: ["2027-12-25"],
    });
    const { policy } = await web<{ policy: { id: string } }>(
      "POST",
      "/api/sla/policies",
      "{ policy: SlaPolicyItem }",
      {
        name: "Default",
        priority: null,
        firstResponseMinutes: 60,
        resolutionMinutes: null,
        enabled: true,
      },
    );
    await web("PATCH", `/api/sla/policies/${policy.id}`, "{ policy: SlaPolicyItem }", {
      enabled: false,
    });
    await web("GET", "/api/sla", "SlaOverviewResponse");
    await web("DELETE", `/api/sla/policies/${policy.id}`, "OkResponse");

    await web("PATCH", "/api/satisfaction/settings", "SatisfactionSettingsResponse", {
      enabled: true,
      question: "How was it?",
      delayMinutes: 5,
    });
    await web("PATCH", "/api/satisfaction/settings", "SatisfactionSettingsResponse", {
      enabled: true,
      question: null,
      delayMinutes: 0,
    });
    await web("GET", "/api/satisfaction/settings", "SatisfactionSettingsResponse");

    await web("GET", "/api/organization/webhooks", "{ items: readonly WebhookEndpointSummary[] }");
    await web("GET", "/api/organization/backups", "PaginatedResponse<BackupSummary>");
    await web("GET", "/api/organization/backups/schedule", "{ schedule: BackupScheduleSetting }");
    await web("PUT", "/api/organization/backups/schedule", "{ schedule: BackupScheduleSetting }", {
      enabled: true,
      dayOfWeek: 0,
      hourUtc: 3,
    });
    await web("GET", "/api/operations/readiness", "DeploymentReadinessReport");
    await web("GET", "/api/mail-recovery", "MailRecoveryResponse");
    for (const days of [7, 14, 30, 90]) {
      await web("GET", `/api/reports/summary?days=${days}`, "ReportSummaryResponse");
    }
    const csv = await raw("GET", "/api/reports/export?days=30");
    expect(csv.status).toBe(200);
    expect(await csv.text()).toContain("\n");
    expect(takeProblems()).toEqual([]);
  });

  it("public survey", async () => {
    const ticket = await newTicket("rate@example.com");
    const keyring = await createKeyring(testEnv);
    const now = Date.now();
    await env.DB.prepare(
      `INSERT INTO csat_surveys (id, organization_id, ticket_id, customer_id, enc_key_version, sent_at,
         expires_at, created_at, updated_at) VALUES ('csat_review', ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        orgId,
        ticket.id,
        ticket.customerId,
        keyring.activeKeyId,
        now,
        now + 86_400_000,
        now,
        now,
      )
      .run();
    const token = await signCsatToken(keyring, {
      ticketId: ticket.id,
      rating: 5,
      expiresAtSec: Math.floor(now / 1_000) + 86_400,
    });
    await web("GET", `/api/csat/${encodeURIComponent(token)}`, "CsatPublicStateResponse");
    await web("POST", `/api/csat/${encodeURIComponent(token)}`, "SubmitCsatResponse", {
      rating: 5,
    });
    await web("POST", `/api/csat/${encodeURIComponent(token)}`, "SubmitCsatResponse", {
      comment: "Nice",
    });
    await web("GET", `/api/csat/${encodeURIComponent(token)}`, "CsatPublicStateResponse");
    expect(takeProblems()).toEqual([]);
  });

  it("simultaneous edits of one ticket all land or are refused, and the totals stay right", async () => {
    const ticket = await newTicket("race@example.com", "Race");
    const path = `/api/tickets/${ticket.id}`;
    const results = await Promise.all([
      ...Array.from({ length: 8 }, (_, i) =>
        raw("POST", `${path}/messages`, {
          bodyText: `m${i}`,
          bodyFormat: "plain",
          kind: i % 2 ? "internal_note" : "message",
          clientMessageId: `client-message-${i % 6}`,
        }),
      ),
      ...["low", "high", "urgent"].map((priority) => raw("PATCH", path, { priority })),
      ...[1, 2, 3].map(() => raw("POST", `${path}/tags`, { name: "same new tag" })),
      raw("POST", `${path}/snooze`, { until: Date.now() + 3_600_000 }),
      raw("DELETE", `${path}/snooze`),
      raw("POST", "/api/tickets/bulk", { ticketIds: [ticket.id], assignedUserId: userId }),
    ]);
    const statuses = results.map((res) => res.status);
    console.log("RACE", statuses.join(" "));
    expect(statuses.filter((status) => status >= 500)).toEqual([]);
    const detail = await web<{
      ticket: { messageCount: number };
      messages: { clientMessageId: string | null }[];
      tags: unknown[];
    }>("GET", path, "TicketDetailResponse");
    expect(detail.messages).toHaveLength(detail.ticket.messageCount);
    // Every message reported as saved is there, and there once.
    const savedIds = statuses
      .slice(0, 8)
      .flatMap((status, i) => (status < 300 ? `client-message-${i % 6}` : []));
    const clientIds = detail.messages.flatMap((m) => m.clientMessageId ?? []);
    expect(clientIds.sort()).toEqual([...new Set(savedIds)].sort());
    expect(detail.tags).toHaveLength(1);
    expect(takeProblems()).toEqual([]);
  });
});
