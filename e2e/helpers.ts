// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { expect, type APIRequestContext, type ConsoleMessage, type Page } from "@playwright/test";

export type E2eTheme = "light" | "dark";

export const THEME_COLORS: Readonly<Record<E2eTheme, string>> = {
  light: "#3f0e40",
  dark: "#19171d",
};

export const E2E_OWNER = {
  name: "Alex Morgan",
  email: "owner@rezolv.help",
  password: "Rezolv-E2E-Owner-Password-2026!",
  workspaceName: "Rezolv E2E Support",
  supportEmail: "support@rezolv.help",
} as const;

export interface AuthConfigDto {
  readonly deploymentMode: "single_tenant" | "invite_only" | "multi_tenant";
  readonly bootstrapped: boolean;
  readonly allowSignups: boolean;
  readonly turnstileSiteKey: string | null;
  readonly allowedInboxDomains: readonly string[];
  readonly searchEncryptionMode: "blind_tokens" | "metadata_only" | "plaintext_fts";
  readonly bootstrapTokenRequired: boolean;
}

export interface AuthMeDto {
  readonly user: {
    readonly id: string;
    readonly email: string;
    readonly name: string;
  };
  readonly organization: {
    readonly id: string;
    readonly name: string;
    readonly slug: string;
    readonly supportEmail: string;
  };
  readonly role: "owner" | "admin" | "agent";
}

export interface DevMailCaptureDto {
  readonly id: string;
  readonly organizationId: string | null;
  readonly to: string;
  readonly from: string;
  readonly subject: string;
  readonly text: string;
  readonly html: string | null;
  readonly headers: Readonly<Record<string, unknown>>;
  readonly createdAt: number;
}

export interface CsatPublicStateDto {
  readonly valid: boolean;
  readonly expired: boolean;
  readonly alreadyRated: boolean;
  readonly hasComment: boolean;
  readonly canAddComment: boolean;
  readonly selectedRating: number | null;
  readonly submittedRating: number | null;
  readonly organizationName: string | null;
  readonly ticketNumber: number | null;
}

export interface ErrorMonitorOptions {
  /** Allow expected browser 401 console resource errors (e.g. unauthenticated `/api/auth/me` probes). */
  readonly allowHttp401?: boolean;
  /** Allow expected browser 404 console resource errors (e.g. testing 404 recovery flows). */
  readonly allowHttp404?: boolean;
}

export interface PageErrorMonitor {
  readonly pageErrors: string[];
  readonly consoleErrors: string[];
  readonly allowHttp404: () => void;
  readonly assertClean: () => void;
}

export function getExpectedTheme(projectName: string): E2eTheme {
  return projectName.includes("dark") ? "dark" : "light";
}

export function isMobileProject(projectName: string): boolean {
  return projectName.includes("mobile");
}

function isExpectedResourceConsoleError(
  text: string,
  allow401: boolean,
  allow404: boolean,
): boolean {
  if (!text.includes("Failed to load resource: the server responded with a status of")) {
    return false;
  }
  if (allow401 && text.includes("status of 401")) {
    return true;
  }
  if (allow404 && text.includes("status of 404")) {
    return true;
  }
  return false;
}

/**
 * Attaches listeners asserting zero uncaught `pageerror` exceptions and zero unexpected
 * browser `console.error` emissions across a test.
 */
export function attachErrorMonitors(
  page: Page,
  options: ErrorMonitorOptions = {},
): PageErrorMonitor {
  const pageErrors: string[] = [];
  const consoleErrors: string[] = [];
  const allow401 = options.allowHttp401 ?? true;
  let allow404 = options.allowHttp404 ?? false;

  page.on("pageerror", (error: Error) => {
    pageErrors.push(error.stack ?? error.message);
  });

  page.on("console", (message: ConsoleMessage) => {
    if (message.type() !== "error") {
      return;
    }
    const text = message.text();
    if (isExpectedResourceConsoleError(text, allow401, allow404)) {
      return;
    }
    consoleErrors.push(text);
  });

  return {
    pageErrors,
    consoleErrors,
    allowHttp404: () => {
      allow404 = true;
    },
    assertClean: () => {
      expect(pageErrors, `Uncaught pageerror(s):\n${pageErrors.join("\n")}`).toEqual([]);
      expect(consoleErrors, `Unexpected console.error(s):\n${consoleErrors.join("\n")}`).toEqual(
        [],
      );
    },
  };
}

/**
 * Verifies `<html data-theme="...">` and `<meta name="theme-color">` match `expectedTheme`.
 */
export async function expectDocumentTheme(page: Page, expectedTheme: E2eTheme): Promise<void> {
  await expect(page.locator("html")).toHaveAttribute("data-theme", expectedTheme);
  const themeColor = await page.locator('meta[name="theme-color"]').getAttribute("content");
  expect(themeColor).toBe(THEME_COLORS[expectedTheme]);
}

/**
 * Reloads the page and asserts `public/theme-init.js` applied `expectedTheme` synchronously
 * by `domcontentloaded` (before React hydration completes) for zero-FOUC theme persistence.
 */
export async function reloadAndAssertZeroFoucTheme(
  page: Page,
  expectedTheme: E2eTheme,
): Promise<void> {
  await page.reload({ waitUntil: "domcontentloaded" });
  const domThemeAtLoad = await page.evaluate(() => document.documentElement.dataset.theme ?? null);
  expect(domThemeAtLoad).toBe(expectedTheme);
  await expectDocumentTheme(page, expectedTheme);
}

export async function getAuthConfig(request: APIRequestContext): Promise<AuthConfigDto> {
  const res = await request.get("/api/auth/config");
  expect(res.ok(), `GET /api/auth/config failed with ${res.status()}`).toBe(true);
  return (await res.json()) as AuthConfigDto;
}

export async function getAuthMe(request: APIRequestContext): Promise<AuthMeDto> {
  const res = await request.get("/api/auth/me");
  expect(res.ok(), `GET /api/auth/me failed with ${res.status()}`).toBe(true);
  return (await res.json()) as AuthMeDto;
}

export async function openMobileNavIfNeeded(page: Page, isMobile: boolean): Promise<void> {
  if (!isMobile) {
    return;
  }
  const rail = page.locator("#app-nav-rail");
  const isOpen = (await rail.getAttribute("data-mobile-open")) === "true";
  if (!isOpen) {
    await page.getByRole("button", { name: "Menu" }).click();
    await expect(rail).toHaveAttribute("data-mobile-open", "true");
  }
}

export async function closeMobileNavIfOpen(page: Page, isMobile: boolean): Promise<void> {
  if (!isMobile) {
    return;
  }
  const rail = page.locator("#app-nav-rail");
  const isOpen = (await rail.getAttribute("data-mobile-open")) === "true";
  if (isOpen) {
    await page.getByRole("button", { name: "Close navigation menu" }).click();
    await expect(rail).not.toHaveAttribute("data-mobile-open", "true");
  }
}

export async function signOutViaUi(page: Page, isMobile: boolean): Promise<void> {
  await openMobileNavIfNeeded(page, isMobile);
  await page.getByRole("button", { name: /^Account menu for / }).click();
  await page.getByRole("menuitem", { name: "Sign out" }).click();
  await page.waitForURL(/\/login$/);
  await expect(page.getByRole("heading", { name: "Sign in to Rezolv" })).toBeVisible();
}

export async function loginViaUi(
  page: Page,
  credentials: { readonly email: string; readonly password: string } = E2E_OWNER,
): Promise<void> {
  await page.goto("/login");
  await expect(page.getByRole("heading", { name: "Sign in to Rezolv" })).toBeVisible();
  await page.getByLabel("Email address").fill(credentials.email);
  await page.getByLabel("Password").fill(credentials.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.waitForURL(/\/inbox/);
  await expect(page.getByRole("region", { name: "Ticket list" })).toBeVisible();
}

export async function bootstrapOwnerViaUi(page: Page): Promise<void> {
  await page.goto("/signup");
  await expect(page.getByRole("heading", { name: "Create owner account" })).toBeVisible();
  await page.getByLabel("Full name").fill(E2E_OWNER.name);
  await page.getByLabel("Owner email").fill(E2E_OWNER.email);
  await page.getByLabel("Password").fill(E2E_OWNER.password);
  await page.getByLabel("Workspace name").fill(E2E_OWNER.workspaceName);
  await page.getByLabel("Default support address (optional)").fill(E2E_OWNER.supportEmail);
  await page.getByRole("button", { name: "Create owner account" }).click();

  await page.waitForURL(/\/(setup|inbox)/);
  if (new URL(page.url()).pathname === "/setup") {
    await expect(page.getByRole("heading", { name: "Deployment Setup" })).toBeVisible();
    await page.getByRole("link", { name: "Go to Inbox" }).first().click();
    await page.waitForURL(/\/inbox/);
  }
  await expect(page.getByRole("region", { name: "Ticket list" })).toBeVisible();
}

export async function fetchDevMail(page: Page, limit = 50): Promise<readonly DevMailCaptureDto[]> {
  const res = await page.request.get(`/api/operations/dev-mail?limit=${limit}`);
  expect(res.ok(), `GET /api/operations/dev-mail failed with ${res.status()}`).toBe(true);
  const payload = (await res.json()) as { readonly items: readonly DevMailCaptureDto[] };
  return payload.items;
}

/**
 * Polls `GET /api/operations/dev-mail` until an email matching `predicate` is captured
 * by the local outbound queue consumer.
 */
export async function waitForDevMail(
  page: Page,
  predicate: (item: DevMailCaptureDto) => boolean,
  timeoutMs = 20_000,
): Promise<DevMailCaptureDto> {
  let matched: DevMailCaptureDto | undefined;
  await expect
    .poll(
      async () => {
        const items = await fetchDevMail(page, 50);
        matched = items.find(predicate);
        return Boolean(matched);
      },
      {
        message: "Expected matching captured email in GET /api/operations/dev-mail",
        timeout: timeoutMs,
        intervals: [250, 500, 1_000],
      },
    )
    .toBe(true);

  if (!matched) {
    throw new Error("Matching captured email was not found.");
  }
  return matched;
}

/**
 * Extracts a signed `/rate/<token>` CSAT token from captured email text or HTML.
 */
export function extractCsatToken(mail: DevMailCaptureDto): string | null {
  const sources = [mail.text, mail.html ?? ""];
  for (const source of sources) {
    const match = source.match(/\/rate\/([A-Za-z0-9._~-]+)/);
    if (match?.[1]) {
      return match[1];
    }
  }
  return null;
}

export async function getPublicCsatState(
  request: APIRequestContext,
  token: string,
): Promise<CsatPublicStateDto> {
  const res = await request.get(`/api/csat/${encodeURIComponent(token)}`);
  expect(res.ok(), `GET /api/csat/:token failed with ${res.status()}`).toBe(true);
  return (await res.json()) as CsatPublicStateDto;
}
