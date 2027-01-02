# Changelog

All notable changes to **Rezolv** (`rezolv.help`) are documented in this file.

The format is based on [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Clean-room MIT-licensed repository foundation, DCO 1.1 contribution workflow, team `CODEOWNERS`, Dependabot configuration, and issue/PR templates.
- Single Mode (`DEPLOYMENT_MODE=single_tenant`) deployment architecture with atomic first-owner bootstrap lock and tenant-scoped D1 schema design (`organization_id`).
- Application-layer Field-Level Encryption (FLE) specification and operational runbooks (`HKDF-SHA-256` + `AES-256-GCM`, 6-field AAD, HMAC-SHA-256 blind indexes, fail-closed `SEARCH_ENCRYPTION_MODE=blind_tokens`, native R2 `SSE-C`, and zero-downtime key rotation).
- First-class Cloudflare Email Service deployment guide (`Email Routing`, `send_email`, `rezolv-email-events`, `cf-bounce.rezolv.help` DNS, and `MAIL_PROVIDER` zero-downtime cutover/rollback) alongside pluggable HTTP mail transport support (`http-resend`, `http-postmark`, `http-custom`, `capture`).
- CSP-safe zero-FOUC static theme initialization script (`public/theme-init.js`).

### Changed

- Ticket, customer, and mail writes run as single atomic D1 batches, which cuts their database round trips by half or more. Ticket lists, details, and email or number searches no longer read the whole workspace.
- **New migrations `0002_ticket_list_index` and `0003_search_rebuild`.** Apply them before deploying this version; `/api/ready` reports not ready without the first. The second indexes all tickets again in the background, starting one hour after it is applied, so deploy within that hour (otherwise see [the deployment guide](docs/deployment.md#4-deploy-apply-migrations--verify-readiness)). Until a ticket has been indexed again, MCP search finds it only by number or customer email.
- `/api/v1/sla` and `/api/v1/satisfaction` now require `tickets:read` or `tickets:write` on API keys.
- List endpoints return `items`, `nextCursor`, and `hasMore`. Ticket details return the newest 200 messages; request older ones with `?before=`.
- `POST /api/v1/customers` returns `403` for API keys restricted to specific inboxes.
- SLA targets that can never be reached within the configured business hours are refused with `400`.
- The MCP endpoint answers notification-only requests with `202`.
- Backup downloads accept a URL-encoded passphrase in `x-backup-passphrase-encoded`.
- Suppressed inbound mail is kept for 7 days and failed inbound mail for 30 days. Erasing a customer deletes all suppressed mail of the workspace at once.
- The web app loads each page on demand, so the first load is smaller.

### Fixed

- **Mail:** temporary storage errors no longer lose inbound mail or attachments, temporary bounces and out-of-office replies no longer suppress a customer, a lost provider response no longer leads to a second email, and a customer reply reopens a waiting, pending, or closed ticket.
- **Backups and maintenance:** scheduled and large backups run to completion, retention and pruning reach every organization, and key rotation continues past a damaged row.
- **Privacy:** exports and erasures cover every ticket, messages written on other customers' tickets, and undelivered mail, including automatic replies, bounces, and failed mail sent through a bounce address. MCP search no longer matches words that only occur in internal notes.
- **Tickets and search:** retried replies are saved once, customers' original words stay searchable on long tickets, and snoozing no longer moves a ticket to a different SLA policy or repeats a breach alert.
- **Accounts:** overlapping edits no longer re-enable a disabled member or inbox, a temporary failure no longer uses up an invitation or password reset link, and a session revoked during a password change can no longer complete it.
- **Customers:** deleting an email address while it is being made the primary one no longer leaves a customer without a primary address.
- **Web app:** drafts survive ticket switches, retries, and failed saves, and are forgotten on sign-out, signing out always leads to the plain sign-in page, internal-note mode stays on after a note, attachments with non-Latin names upload, and lists reach items beyond the first page.
