// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { expect, test, type Cookie, type Page } from "@playwright/test";
import {
  attachErrorMonitors,
  bootstrapOwnerViaUi,
  closeMobileNavIfOpen,
  E2E_OWNER,
  expectDocumentTheme,
  extractCsatToken,
  getAuthConfig,
  getAuthMe,
  getExpectedTheme,
  getPublicCsatState,
  isMobileProject,
  loginViaUi,
  openMobileNavIfNeeded,
  reloadAndAssertZeroFoucTheme,
  signOutViaUi,
  waitForDevMail,
  type E2eTheme,
} from "./helpers";

/**
 * Creates a ticket for a fresh customer via `CreateTicketDialog` and returns its ticket ID.
 */
async function createTicketViaDialog(
  page: Page,
  input: {
    readonly customerEmail: string;
    readonly customerName: string;
    readonly subject: string;
    readonly body: string;
  },
): Promise<string> {
  await page.getByRole("button", { name: "New ticket" }).first().click();

  const dialog = page.getByRole("dialog", { name: "New ticket" });
  await expect(dialog).toBeVisible();

  await dialog.getByRole("button", { name: "New customer" }).click();
  await dialog.getByLabel("Customer email").fill(input.customerEmail);
  await dialog.getByLabel("Customer name").fill(input.customerName);
  await dialog.getByLabel("Subject").fill(input.subject);
  await dialog.getByLabel("Initial message").fill(input.body);
  await dialog.getByRole("button", { name: "Create ticket" }).click();

  await page.waitForURL(/\/inbox\/tkt_[^/?#]+/);
  const match = new URL(page.url()).pathname.match(/\/inbox\/([^/]+)$/);
  expect(match?.[1], "Expected created ticket ID in /inbox/:ticketId URL").toBeTruthy();

  const ticketId = decodeURIComponent(match![1]!);
  await expect(page.getByRole("heading", { name: input.subject })).toBeVisible();
  return ticketId;
}

test.describe.serial("Rezolv E2E Journeys", () => {
  // Reuse authenticated owner session cookies across Tests 2–5 within each project so the
  // full 4-project suite stays comfortably below AUTH_STRICT_RATE_LIMIT (5 logins / 60s).
  let projectSessionCookies: Cookie[] = [];
  let workspaceSlug = "";

  test("1. Single Mode bootstrap, locked signup, login & zero-FOUC theme persistence", async ({
    page,
    context,
  }, testInfo) => {
    const monitors = attachErrorMonitors(page);
    const expectedTheme = getExpectedTheme(testInfo.project.name);
    const toggledTheme: E2eTheme = expectedTheme === "dark" ? "light" : "dark";
    const mobile = isMobileProject(testInfo.project.name);

    const initialConfig = await getAuthConfig(page.request);
    expect(initialConfig.deploymentMode).toBe("single_tenant");

    if (!initialConfig.bootstrapped) {
      await bootstrapOwnerViaUi(page);
      await expectDocumentTheme(page, expectedTheme);

      // Single Mode displays a static workspace badge (never a multi-tenant switcher)
      await openMobileNavIfNeeded(page, mobile);
      await expect(page.getByTestId("single-mode-workspace-badge")).toBeVisible();
      await closeMobileNavIfOpen(page, mobile);

      await signOutViaUi(page, mobile);
    }

    // Visiting /signup after bootstrap MUST render Single Mode locked state
    await page.goto("/signup");
    await expectDocumentTheme(page, expectedTheme);
    await expect(page.getByRole("heading", { name: "Signups locked" })).toBeVisible();
    await expect(
      page.getByText(/Single Mode is locked after initial owner bootstrap/i),
    ).toBeVisible();

    // Navigate to /login and verify signup CTA is hidden in Single Mode
    await page.getByRole("link", { name: "Sign in to Rezolv" }).click();
    await page.waitForURL(/\/login$/);
    await expect(page.getByRole("heading", { name: "Sign in to Rezolv" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Create owner account" })).toHaveCount(0);

    // Toggle theme on /login and verify zero-FOUC persistence across full reload
    await expectDocumentTheme(page, expectedTheme);
    await page
      .getByRole("button", { name: new RegExp(`Switch to ${toggledTheme} theme`, "i") })
      .click();
    await expectDocumentTheme(page, toggledTheme);
    await reloadAndAssertZeroFoucTheme(page, toggledTheme);
    await expect(page.getByRole("heading", { name: "Sign in to Rezolv" })).toBeVisible();

    // Restore project's canonical theme and verify persistence across reload
    await page
      .getByRole("button", { name: new RegExp(`Switch to ${expectedTheme} theme`, "i") })
      .click();
    await expectDocumentTheme(page, expectedTheme);
    await reloadAndAssertZeroFoucTheme(page, expectedTheme);

    // Sign in and verify authenticated session + theme persistence on /inbox
    await loginViaUi(page, E2E_OWNER);
    await reloadAndAssertZeroFoucTheme(page, expectedTheme);
    await expect(page.getByRole("region", { name: "Ticket list" })).toBeVisible();

    const me = await getAuthMe(page.request);
    workspaceSlug = me.organization.slug;
    expect(workspaceSlug.length).toBeGreaterThan(0);

    projectSessionCookies = await context.cookies();
    expect(projectSessionCookies.length).toBeGreaterThan(0);

    monitors.assertClean();
  });

  test("2. Inbox triage, rich HTML reply, attachment, Dev Mail, snooze & GDPR delete", async ({
    page,
    context,
  }, testInfo) => {
    const monitors = attachErrorMonitors(page);
    const expectedTheme = getExpectedTheme(testInfo.project.name);
    const mobile = isMobileProject(testInfo.project.name);
    const runTag = `${testInfo.project.name}-${Date.now()}`;
    const customerEmail = `triage-${runTag}@example.com`;
    const subject = `E2E Triage ${runTag}`;
    const replyMarker = `RichReply-${runTag}`;
    const attachmentName = `diagnostic-${runTag}.txt`;
    const attachmentContent = `Rezolv attachment payload ${runTag}\nStatus: OK`;

    await context.addCookies(projectSessionCookies);
    await page.goto("/inbox");
    await expectDocumentTheme(page, expectedTheme);
    await expect(page.getByRole("region", { name: "Ticket list" })).toBeVisible();

    // Verify encrypted blind-token search mode indicator is visible in ledger toolbar
    await expect(page.locator(".search-mode-pill--encrypted")).toBeVisible();

    // Create ticket via CreateTicketDialog
    const ticketId = await createTicketViaDialog(page, {
      customerEmail,
      customerName: `Triage Customer ${testInfo.project.name}`,
      subject,
      body: `Initial triage message < 30s latency check (${runTag}).`,
    });

    const conversationPanel = page.locator("section.conversation-panel");
    await expect(conversationPanel).toHaveAttribute("data-open", "true");

    // On mobile (390×844), verify slide-over data-open="true" + Back button round-trip
    if (mobile) {
      const backLink = page.getByRole("link", { name: "Back to ticket list" });
      await expect(backLink).toBeVisible();
      await backLink.click();
      await expect(conversationPanel).toHaveAttribute("data-open", "false");

      // Agent-initiated tickets start in Waiting on customer; switch queue to All to re-open from ledger
      await page.getByLabel("Select ticket queue").selectOption("all");
      const ticketLink = page.getByRole("link", { name: new RegExp(subject) });
      await expect(ticketLink).toBeVisible();
      await ticketLink.click();
      await page.waitForURL(new RegExp(`/inbox/${ticketId}`));
      await expect(conversationPanel).toHaveAttribute("data-open", "true");
    }

    // Update Priority and Status via ContextBar
    const prioritySelect = page.getByLabel("Ticket priority");
    const statusSelect = page.getByLabel("Ticket status");
    await prioritySelect.selectOption("high");
    await expect(prioritySelect).toHaveValue("high");

    await statusSelect.selectOption("pending");
    await expect(statusSelect).toHaveValue("pending");

    // Compose rich HTML reply with TipTap v3 toolbar + upload attachment
    const toolbar = page.getByRole("toolbar", { name: "Text formatting" });
    await expect(toolbar).toBeVisible();

    const editor = page.getByRole("textbox", { name: "Reply message" });
    await editor.click();
    await expect(editor).toBeFocused();

    const boldButton = toolbar.getByRole("button", { name: "Bold" });
    await boldButton.click();
    await expect(boldButton).toHaveAttribute("aria-pressed", "true");
    await expect(editor).toBeFocused();
    await editor.pressSequentially(replyMarker, { delay: 10 });
    await boldButton.click();
    await expect(boldButton).toHaveAttribute("aria-pressed", "false");
    await expect(editor).toBeFocused();
    await editor.pressSequentially(" followed by standard detail.", { delay: 10 });

    // Upload attachment and wait for completion badge
    const fileInput = page.locator('input[type="file"][aria-label="Attach files"]');
    await fileInput.setInputFiles({
      name: attachmentName,
      mimeType: "text/plain",
      buffer: Buffer.from(attachmentContent, "utf-8"),
    });

    const readyAttachmentChip = page
      .locator('.composer-attachments .attachment-chip[data-upload-status="ready"]')
      .filter({ hasText: attachmentName });
    await expect(readyAttachmentChip).toBeVisible();

    await page.getByRole("button", { name: /Send reply/i }).click();

    // Confirm rendered rich HTML reply (<strong>) and downloadable attachment chip in thread
    const thread = page.locator(".thread");
    await expect(thread.locator(".thread-body strong", { hasText: replyMarker })).toBeVisible();

    const threadAttachmentLink = thread.locator("a.attachment-chip", { hasText: attachmentName });
    await expect(threadAttachmentLink).toBeVisible();
    await expect(threadAttachmentLink).toHaveAttribute("download", attachmentName);
    const downloadHref = await threadAttachmentLink.getAttribute("href");
    expect(downloadHref).toMatch(/^\/api\/attachments\//);

    const downloadRes = await page.request.get(downloadHref!);
    expect(downloadRes.ok(), `Attachment download returned ${downloadRes.status()}`).toBe(true);
    expect(await downloadRes.text()).toBe(attachmentContent);

    // Wait for local outbound queue consumer to capture outbound email in D1 mail_captures
    const capturedMail = await waitForDevMail(
      page,
      (item) =>
        item.to.toLowerCase() === customerEmail.toLowerCase() && item.text.includes(replyMarker),
    );
    expect(capturedMail.html ?? "").toContain(`<strong>${replyMarker}</strong>`);

    // Verify captured outbound email renders in Settings -> Dev Mail UI
    await page.goto("/settings/dev-mail");
    await expect(page.getByRole("heading", { name: "Dev Mail" })).toBeVisible();
    const mailCard = page.getByTestId(`dev-mail-item-${capturedMail.id}`);
    await expect(mailCard).toBeVisible();
    await expect(mailCard).toContainText(replyMarker);

    // Return to ticket and test Snooze + Unsnooze
    await page.goto(`/inbox/${encodeURIComponent(ticketId)}?queue=all`);
    await expect(page.getByRole("heading", { name: subject })).toBeVisible();

    await page.getByRole("button", { name: "Snooze ticket" }).click();
    const snoozeMenu = page.locator(".snooze-menu");
    await expect(snoozeMenu).toBeVisible();
    const snoozeReason = `Waiting on logs ${runTag}`;
    await snoozeMenu.getByLabel("Reason (optional)").fill(snoozeReason);
    await snoozeMenu.locator("button.menu-item").first().click();

    const snoozeBanner = page.locator(".snooze-banner");
    await expect(snoozeBanner).toBeVisible();
    await expect(snoozeBanner).toContainText("Snoozed until");
    await expect(snoozeBanner).toContainText(snoozeReason);

    await snoozeBanner.getByRole("button", { name: "Unsnooze" }).click();
    await expect(snoozeBanner).toHaveCount(0);

    // Admin GDPR Delete via ConfirmAlertDialog & reload proving zero resurrection
    monitors.allowHttp404();
    await page.getByRole("button", { name: "Delete ticket" }).click();
    const confirmDialog = page.getByRole("alertdialog");
    await expect(confirmDialog).toBeVisible();
    await expect(confirmDialog).toContainText("Delete ticket #");
    await confirmDialog.getByRole("button", { name: "Delete permanently" }).click();

    await page.waitForURL((url) => url.pathname === "/inbox");
    await page.goto("/inbox?queue=all");
    await expect(page.getByRole("region", { name: "Ticket list" })).toBeVisible();
    await expect(page.getByRole("link", { name: new RegExp(subject) })).toHaveCount(0);

    // Direct navigation to deleted ticket MUST return 404 error state (and stay visible on mobile!)
    await page.goto(`/inbox/${encodeURIComponent(ticketId)}?queue=all`);
    await expect(conversationPanel).toHaveAttribute("data-open", "true");
    await expect(page.getByText("Could not load conversation")).toBeVisible();

    monitors.assertClean();
  });

  test("3. Knowledge Base publishing & unauthenticated Public Help Center", async ({
    page,
    context,
    browser,
  }, testInfo) => {
    const monitors = attachErrorMonitors(page);
    const expectedTheme = getExpectedTheme(testInfo.project.name);
    const runTag = `${testInfo.project.name}-${Date.now()}`;
    const plainSlug = `plain-safe-${runTag}`;
    const htmlSlug = `html-formatted-${runTag}`;
    const plainTitle = `Plain Literal Guide ${runTag}`;
    const htmlTitle = `HTML Formatted Guide ${runTag}`;
    const literalScriptSnippet = `<script>window.__rezolvPlainXss = "boom";</script>`;
    const plainBody = `Literal rendering check: ${literalScriptSnippet} and response time < 30s.`;
    const htmlBody = `<p>Welcome to <strong>Rezolv Help</strong> (${runTag}).</p><script>window.__rezolvHtmlXss = "boom";</script><ul><li>Encrypted storage</li></ul>`;

    await context.addCookies(projectSessionCookies);
    if (!workspaceSlug) {
      workspaceSlug = (await getAuthMe(page.request)).organization.slug;
    }

    await page.goto("/knowledge-base");
    await expectDocumentTheme(page, expectedTheme);
    await expect(page.getByRole("heading", { name: "Knowledge Base" })).toBeVisible();

    // Author & publish Plain-text KB article with literal <script>
    await page.getByRole("button", { name: "New article" }).click();
    await page.getByLabel("Title").fill(plainTitle);
    await page.getByLabel("Slug").fill(plainSlug);
    await page.locator("#kb-category-input").fill("Security");
    await page.locator("#kb-status-select").selectOption("published");
    await expect(page.getByRole("button", { name: "Plain text", exact: true })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    await page.getByLabel("Article body").fill(plainBody);
    await page.getByRole("button", { name: "Create article" }).click();
    await expect(page.getByRole("heading", { name: plainTitle })).toBeVisible();

    // Author & publish HTML KB article (with stripped script + allowlisted markup)
    await page.getByRole("button", { name: "New article" }).click();
    await page.getByLabel("Title").fill(htmlTitle);
    await page.getByLabel("Slug").fill(htmlSlug);
    await page.locator("#kb-category-input").fill("Guides");
    await page.locator("#kb-status-select").selectOption("published");
    await page.getByRole("button", { name: "HTML", exact: true }).click();
    await expect(page.getByRole("button", { name: "HTML", exact: true })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    await page.getByLabel("Article body").fill(htmlBody);
    await page.getByRole("button", { name: "Create article" }).click();
    await expect(page.getByRole("heading", { name: htmlTitle })).toBeVisible();

    // Open unauthenticated browser context to test public Help Center
    const publicContext = await browser.newContext({
      baseURL: testInfo.project.use.baseURL,
      viewport: testInfo.project.use.viewport,
      colorScheme: expectedTheme,
    });
    const publicPage = await publicContext.newPage();
    const publicMonitors = attachErrorMonitors(publicPage);

    try {
      const encodedWorkspace = encodeURIComponent(workspaceSlug);
      await publicPage.goto(`/help/${encodedWorkspace}`);
      await expectDocumentTheme(publicPage, expectedTheme);
      await expect(publicPage.getByRole("heading", { name: /Help Center$/ })).toBeVisible();
      await expect(publicPage.getByRole("link", { name: new RegExp(plainTitle) })).toBeVisible();
      await expect(publicPage.getByRole("link", { name: new RegExp(htmlTitle) })).toBeVisible();

      // Verify plain article renders <script> literally as text with zero script tags executed
      await publicPage.getByRole("link", { name: new RegExp(plainTitle) }).click();
      await publicPage.waitForURL(new RegExp(`/help/${encodedWorkspace}/${plainSlug}$`));
      const plainProse = publicPage.locator(".kb-prose--plain");
      await expect(plainProse).toBeVisible();
      await expect(plainProse).toContainText(literalScriptSnippet);
      await expect(plainProse).toContainText("response time < 30s.");
      await expect(plainProse.locator("script")).toHaveCount(0);
      const plainXssFlag = await publicPage.evaluate(
        () => (window as unknown as { __rezolvPlainXss?: unknown }).__rezolvPlainXss,
      );
      expect(plainXssFlag).toBeUndefined();

      // Verify HTML article renders sanitized allowlisted elements and strips <script>
      await publicPage.goto(`/help/${encodedWorkspace}/${encodeURIComponent(htmlSlug)}`);
      const htmlProse = publicPage.locator(".kb-prose");
      await expect(htmlProse.locator("strong", { hasText: "Rezolv Help" })).toBeVisible();
      await expect(htmlProse.locator("li", { hasText: "Encrypted storage" })).toBeVisible();
      await expect(htmlProse.locator("script")).toHaveCount(0);
      const htmlXssFlag = await publicPage.evaluate(
        () => (window as unknown as { __rezolvHtmlXss?: unknown }).__rezolvHtmlXss,
      );
      expect(htmlXssFlag).toBeUndefined();

      // Verify clean 404 article recovery back to /help/:workspace (never sticky error / never /login)
      publicMonitors.allowHttp404();
      await publicPage.goto(`/help/${encodedWorkspace}/missing-article-${runTag}`);
      await expect(publicPage.getByText("Article not found")).toBeVisible();
      await publicPage.getByRole("link", { name: "Back to Help Center" }).last().click();
      await publicPage.waitForURL(new RegExp(`/help/${encodedWorkspace}$`));
      await expect(publicPage.getByRole("link", { name: new RegExp(plainTitle) })).toBeVisible();
      await expect(publicPage.getByText("Article not found")).toHaveCount(0);

      publicMonitors.assertClean();
    } finally {
      await publicContext.close();
    }

    monitors.assertClean();
  });

  test("4. Public CSAT (/rate/:token): zero-mutation GET, rating + follow-up comment & reload", async ({
    page,
    context,
    browser,
  }, testInfo) => {
    const monitors = attachErrorMonitors(page);
    const expectedTheme = getExpectedTheme(testInfo.project.name);
    const runTag = `${testInfo.project.name}-${Date.now()}`;
    const customerEmail = `csat-${runTag}@example.com`;
    const subject = `CSAT Survey ${runTag}`;
    const replyMarker = `ResolvedReply-${runTag}`;

    await context.addCookies(projectSessionCookies);

    // Ensure CSAT surveys are enabled in Settings -> Satisfaction
    await page.goto("/settings/satisfaction");
    await expectDocumentTheme(page, expectedTheme);
    await expect(page.getByRole("heading", { name: "Satisfaction", exact: true })).toBeVisible();

    const csatCheckbox = page.locator('input[type="checkbox"]').first();
    if (!(await csatCheckbox.isChecked())) {
      await csatCheckbox.check();
    }
    await page.getByLabel("Survey delay (minutes)").fill("0");
    await page.getByRole("button", { name: "Save satisfaction settings" }).click();
    await expect(page.getByText("Enabled", { exact: true })).toBeVisible();

    // Create ticket, mark resolved, and send a public reply so outbound worker embeds /rate/:token
    await page.goto("/inbox");
    await createTicketViaDialog(page, {
      customerEmail,
      customerName: `CSAT Customer ${testInfo.project.name}`,
      subject,
      body: `Please help resolve ${runTag}.`,
    });

    await page.getByRole("button", { name: "Resolve ticket" }).click();
    await expect(page.getByLabel("Ticket status")).toHaveValue("resolved");

    const editor = page.getByRole("textbox", { name: "Reply message" });
    await expect(editor).toBeVisible();
    await editor.click();
    await expect(editor).toBeFocused();
    await editor.pressSequentially(`${replyMarker}: Your ticket is resolved!`, { delay: 10 });
    await page.getByRole("button", { name: /Send reply/i }).click();

    // Capture the outbound email containing the signed /rate/:token links
    const csatMail = await waitForDevMail(
      page,
      (item) =>
        item.to.toLowerCase() === customerEmail.toLowerCase() &&
        item.text.includes(replyMarker) &&
        item.text.includes("/rate/"),
    );

    const csatToken = extractCsatToken(csatMail);
    expect(csatToken, "Expected signed /rate/:token URL in captured resolved reply").toBeTruthy();

    // Open unauthenticated browser context for public /rate/:token journey
    const publicContext = await browser.newContext({
      baseURL: testInfo.project.use.baseURL,
      viewport: testInfo.project.use.viewport,
      colorScheme: expectedTheme,
    });
    const publicPage = await publicContext.newPage();
    const publicMonitors = attachErrorMonitors(publicPage);

    try {
      const stateBefore = await getPublicCsatState(publicPage.request, csatToken!);
      expect(stateBefore.valid).toBe(true);
      expect(stateBefore.alreadyRated).toBe(false);
      expect(stateBefore.hasComment).toBe(false);

      // Visit /rate/:token and reload BEFORE submitting to verify zero mutation on GET
      await publicPage.goto(`/rate/${encodeURIComponent(csatToken!)}`);
      await expectDocumentTheme(publicPage, expectedTheme);
      await expect(
        publicPage.getByRole("heading", { name: "How was your support experience?" }),
      ).toBeVisible();

      await publicPage.reload();
      await expect(
        publicPage.getByRole("heading", { name: "How was your support experience?" }),
      ).toBeVisible();
      const stateAfterGet = await getPublicCsatState(publicPage.request, csatToken!);
      expect(stateAfterGet.alreadyRated).toBe(false);

      // Phase 1: submit rating without initial comment so we also verify write-once follow-up note
      const greatOption = publicPage.getByRole("radio", { name: /Great/ });
      await greatOption.click();
      await expect(greatOption).toHaveAttribute("aria-checked", "true");
      await publicPage.getByRole("button", { name: "Submit rating" }).click();

      await expect(publicPage.getByRole("heading", { name: /Thank you for rating/ })).toBeVisible();
      await expect(publicPage.getByText("Rated: Great")).toBeVisible();

      // Phase 2: submit follow-up comment
      const followUpInput = publicPage.locator("#csat-followup-comment");
      await expect(followUpInput).toBeVisible();
      await followUpInput.fill(`Fast and clear resolution (${runTag})!`);
      await publicPage.getByRole("button", { name: "Save comment" }).click();
      await expect(publicPage.getByText("Thanks — your note has been recorded.")).toBeVisible();

      // Reload and confirm alreadyRated + hasComment persist (no duplicate comment form!)
      await publicPage.reload();
      await expect(publicPage.getByRole("heading", { name: /Thank you for rating/ })).toBeVisible();
      await expect(publicPage.getByText("Rated: Great")).toBeVisible();
      await expect(publicPage.getByText("Thanks — your note has been recorded.")).toBeVisible();
      await expect(publicPage.locator("#csat-followup-comment")).toHaveCount(0);

      const finalState = await getPublicCsatState(publicPage.request, csatToken!);
      expect(finalState.alreadyRated).toBe(true);
      expect(finalState.hasComment).toBe(true);
      expect(finalState.canAddComment).toBe(false);

      publicMonitors.assertClean();
    } finally {
      await publicContext.close();
    }

    monitors.assertClean();
  });

  test("5. Settings & security verification (FLE, mail delivery, mail recovery & API keys)", async ({
    page,
    context,
  }, testInfo) => {
    const monitors = attachErrorMonitors(page);
    const expectedTheme = getExpectedTheme(testInfo.project.name);
    const runTag = `${testInfo.project.name}-${Date.now()}`;
    const apiKeyName = `E2E Key ${runTag}`;

    await context.addCookies(projectSessionCookies);

    // 5a. Security & Encryption (/settings/security)
    await page.goto("/settings/security");
    await expectDocumentTheme(page, expectedTheme);
    await expect(
      page.getByRole("heading", { name: "Security & Encryption", exact: true }),
    ).toBeVisible();
    await expect(page.getByText("Active — AES-256-GCM")).toBeVisible();
    await expect(page.locator("dd", { hasText: "k1" }).first()).toBeVisible();
    await expect(page.locator(".search-mode-pill--encrypted")).toContainText("blind_tokens");
    await expect(page.getByText("Single Mode (single_tenant)")).toBeVisible();
    await expect(page.getByText("rezolv.help", { exact: true })).toBeVisible();

    // 5b. Mail Delivery (/settings/mail-delivery)
    await page.goto("/settings/mail-delivery");
    await expect(page.getByRole("heading", { name: "Mail Delivery", exact: true })).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "Local Capture Mode (capture)", exact: true }),
    ).toBeVisible();
    await expect(page.getByRole("link", { name: "Inspect captured emails" })).toHaveAttribute(
      "href",
      "/settings/dev-mail",
    );

    // 5c. Mail Recovery (/settings/mail-recovery)
    await page.goto("/settings/mail-recovery");
    await expect(page.getByRole("heading", { name: "Mail Recovery", exact: true })).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "Failed & Uncertain Outbound Jobs", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "Failed Inbound Events", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "Dead-Letter Queue (DLQ) Records", exact: true }),
    ).toBeVisible();

    // 5d. API Keys (/settings/api-keys) + non-dismissible SecretRevealModal
    await page.goto("/settings/api-keys");
    await expect(page.getByRole("heading", { name: "API Keys", exact: true })).toBeVisible();
    await page.locator("#apikey-name").fill(apiKeyName);
    await page.getByRole("button", { name: "Create API key" }).click();

    const secretDialog = page.getByRole("dialog", { name: "Copy your new API key" });
    await expect(secretDialog).toBeVisible();

    const secretValueText = (
      await secretDialog.getByTestId("secret-reveal-value").innerText()
    ).trim();
    expect(secretValueText).toMatch(/^rzv_live_[A-Za-z0-9_-]+$/);

    const doneButton = secretDialog.getByRole("button", { name: "Done" });
    await expect(doneButton).toBeDisabled();

    // Non-dismissible check: Escape and outside pointer clicks MUST NOT dismiss the modal
    await page.keyboard.press("Escape");
    await expect(secretDialog).toBeVisible();
    await page.mouse.click(4, 4);
    await expect(secretDialog).toBeVisible();

    // Acknowledge storage checkbox enables Done button and cleanly closes modal
    await secretDialog.getByRole("checkbox").check();
    await expect(doneButton).toBeEnabled();
    await doneButton.click();
    await expect(secretDialog).toHaveCount(0);

    // Verify minted key row renders in Workspace API keys table
    const keysTable = page.getByRole("table", { name: "Workspace API keys" });
    await expect(keysTable).toContainText(apiKeyName);
    await expect(keysTable).toContainText("rzv_live_");

    monitors.assertClean();
  });
});
