# Rezolv (`rezolv.help`)

**Rezolv** is an MIT-licensed, open-source customer support helpdesk engineered natively for **Cloudflare Workers**, combining **Single Mode** simplicity, mandatory **application-layer Field-Level Encryption (FLE)**, **first-class Cloudflare Email Service** integration, and **Bend 2 formal verification**.

## Origin & Clean-Room Implementation

Rezolv was inspired by **[ResolveHQ](https://getresolvehq.com)** ([github.com/mirza-rizvi/ResolveHQ](https://github.com/mirza-rizvi/ResolveHQ)), a Cloudflare-native helpdesk distributed under a closed, source-available license (not an OSI-approved open-source license — it restricts commercial/SaaS use and forbids redistribution).

Because ResolveHQ's license does not allow open-source reuse or redistribution, Rezolv was built independently from scratch as a clean-room implementation: we reverse-engineered the product's workflows, UX surface, and domain behavior into a standalone technical specification derived from the application, and implemented Rezolv from the ground up under the **MIT License** without copying any source code from ResolveHQ. Rezolv is not affiliated with or endorsed by ResolveHQ, and diverges significantly in architecture (adding Single Mode bootstrap locking, application-layer Field-Level Encryption with blind indexes, Bend 2 formal verification, and native Cloudflare Email Service + pluggable mail transports).

## Architecture Highlights

- **Single Mode by Default (`DEPLOYMENT_MODE=single_tenant`):** First-run owner bootstrap at `/signup` atomically locks public registration via singleton `system_state`, while retaining `organization_id` across every tenant-owned table for strict isolation, cryptographic AAD binding, and optional multi-tenant opt-in.
- **Application-Layer Field-Level Encryption (FLE):** Native Web Crypto (`HKDF-SHA-256` + `AES-256-GCM`) encrypts sensitive customer, ticket, message, draft, webhook, and integration fields at rest with canonical 6-field AAD binding, domain-separated `HMAC-SHA-256` blind indexes, fail-closed `SEARCH_ENCRYPTION_MODE` (`blind_tokens` default, `metadata_only` strict, explicit opt-in `plaintext_fts`), native R2 `SSE-C`, and bounded zero-downtime key rotation (`ENCRYPTION_KEYS`).
- **First-Class Cloudflare Email Service + Pluggable HTTP Transport:** Native inbound Email Routing (`email()`) streaming raw MIME to private R2 and outbound `send_email` binding with raw `Uint8Array` attachments (20 MiB cap), generation-fenced delivery, and `rezolv-email-events` delivery telemetry — plus pluggable HTTP adapters (`http-resend`, `http-postmark`, `http-custom`) and offline `capture` mode selectable via `MAIL_PROVIDER`.
- **Bend 2 Formal Verification:** Seven domain and security modules (`authz`, `ticket_sla`, `mail_delivery`, `mail_inbound`, `net_html`, `privacy_graph`, `crypto_fle`) verified with the Lean 4-proved `BendTT` kernel (`bend formal/PROOF.bend --verdict`), combining direct Tier 1 `.mjs` execution behind typed TypeScript adapters with a Tier 2 `fast-check` differential HTML sanitizer oracle.
- **Accessible Operator UX (WCAG 2.1 AA):** React 19, TypeScript strict mode, Vite, React Router, TanStack Query v5, Radix UI overlays, TipTap v3 rich composer, zero-FOUC light/dark themes (`/theme-init.js`), self-hosted `@fontsource/lato` (`font-src 'self'`), SLA business-hours math, snooze presets, automations, Knowledge Base & public Help Center, public CSAT, reports/CSV export, and a read-only MCP JSON-RPC endpoint (`/api/mcp`).

## Cloudflare Plan, Resource & Cost Expectations

| Capability | Workers Free Plan | Workers Paid Plan ($5/mo base) | Notes |
| :--- | :--- | :--- | :--- |
| **Inbound Email Routing** | Unlimited messages, 25 MiB MIME cap | Unlimited messages, 25 MiB MIME cap | Streams raw MIME to private R2 before async queue parsing. |
| **Outbound Cloudflare `send_email`** | Pre-verified account recipients only | Arbitrary external recipients (3,000 emails/mo included; $0.35 / 1,000 extra) | **Workers Paid is required** for external customer replies over Cloudflare Email Sending. Use `http-resend`, `http-postmark`, or `http-custom` on Free or non-Cloudflare DNS. |
| **Attachment Ceilings** | 20 MiB raw (`cloudflare`) / 10 MiB Base64 (`http-*`) | Same (25 MiB total encoded Cloudflare limit, 15 MiB per file) | Raw `Uint8Array` passing avoids V8 128 MiB isolate OOM on large replies. |
| **Worker CPU Budget** | 10 ms/request | 30 s default (configurable up to 5 min) | PBKDF2 (100k iterations), FLE decryption (~2.5 ms for a 50-message thread), and MIME parsing make **Workers Paid** the recommended production tier. |
| **Delivery Telemetry Queue** | 10,000 Queue ops/day | 1,000,000 Queue ops/mo ($0.40/M extra) | Per-domain `rezolv-email-events` subscription + DLQ. |

## Local Development (Offline-Ready)

Rezolv runs completely locally with zero Cloudflare credentials using `DEV_MAIL_MODE=capture`:

```bash
nodebox npm install
cp .dev.vars.local.example .dev.vars
nodebox npm run db:migrate:local
nodebox -p 8787 npm run dev      # Worker API + D1/R2/Queues (`wrangler dev --ip 0.0.0.0`)
nodebox -p 5173 npm run dev:web  # Frontend Vite dev server (`vite --host`)
```

- Outbound replies and system emails (password resets, invitations) are captured into local D1 (`mail_captures`) and viewable in **Settings -> Dev Mail** even when `send_email` is configured in `wrangler.jsonc`.
- Open the local frontend URL (`http://localhost:5173`) or Worker URL (`http://localhost:8787`) and complete the first-run **Rezolv Owner Setup** flow at `/signup`.
- Run `nodebox npm run db:reset:local -- --force` and `nodebox npm run db:seed:local` to reset local D1/R2 state and load realistic encrypted demo fixtures, or `nodebox npm run smoke -- --url http://127.0.0.1:8787` to probe a running deployment.

## Verification & Quality Gates

```bash
nodebox npm run typecheck         # tsc -b across worker, web, and test/e2e tsconfigs
nodebox npm run lint              # eslint . --max-warnings 0
nodebox npm run format:check      # prettier --check across source, tests, scripts, configs
nodebox npm run formal:verify     # Bend 2 --verdict, Tier 1/2 extraction check, differential tests
nodebox npm run db:check          # D1 migration replay, FK check, and Drizzle snapshot parity
nodebox npm run cloudflare:check  # wrangler.jsonc bindings, DLQs, FLE secrets, Single Mode, docs parity
nodebox npm run security:check    # Synchronized CSP & security-header parity check
nodebox npm run test:worker       # Worker integration tests (@cloudflare/vitest-plugin)
nodebox npm run test:web          # Frontend unit, hook, and vitest-axe accessibility tests
nodebox npm run test:e2e          # Playwright Chromium E2E suite (desktop + mobile)
nodebox npm run build             # Production Vite client bundle build
nodebox npm run deploy:dry-run    # Cloudflare Worker bundle & binding validation
```

Two suites need more than the default `nodebox` image: prefix worker tests with `NODEBOX_IMAGE=node:24-bookworm` (CA certificates) and E2E tests with `NODEBOX_IMAGE=mcr.microsoft.com/playwright:v1.65.1-noble` (browsers).

## Production Deployment

See the full provisioning, DNS (`cf-bounce.rezolv.help`), FLE key rotation, zero-downtime `MAIL_PROVIDER` cutover/rollback, and webhook verification guide in **[docs/deployment.md](./docs/deployment.md)**.

## Documentation & Governance

- **Deployment & Operations:** [docs/deployment.md](./docs/deployment.md)
- **Contributing & DCO 1.1:** [CONTRIBUTING.md](./CONTRIBUTING.md)
- **Project Governance:** [GOVERNANCE.md](./GOVERNANCE.md)
- **Security Policy:** [SECURITY.md](./SECURITY.md)
- **Code of Conduct:** [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)
- **Changelog:** [CHANGELOG.md](./CHANGELOG.md)
- **License & Third-Party Notices:** [LICENSE](./LICENSE) · [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)
