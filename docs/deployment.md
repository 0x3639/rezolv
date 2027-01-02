# Deploying & Operating Rezolv (`rezolv.help`)

This runbook covers provisioning, DNS configuration, Field-Level Encryption (FLE) secrets, Cloudflare Email Service onboarding, pluggable HTTP mail fallback, zero-downtime cutover/rollback, key rotation, and outbound webhook signature verification for **Rezolv** on Cloudflare Workers.

---

## 1. Prerequisites & Plan Boundaries

- **Node.js 22+** and lockfile-pinned **Wrangler >= 4.139.0** (`npx wrangler`)
- A Cloudflare account with your support domain (e.g., `rezolv.help`) on Cloudflare DNS if using native Cloudflare Email Service
- **Cloudflare Workers Paid ($5/mo base) is strongly recommended for production:**
  - **Outbound Email Sending (`send_email`):** Workers Free restricts `send_email` to pre-verified addresses on your own Cloudflare account. External customer replies require **Workers Paid** (includes 3,000 emails/month; $0.35 per additional 1,000 emails).
  - **CPU & Queues Budgets:** PBKDF2 password derivation (100,000 iterations), Web Crypto FLE decryption (~2.5 ms for a 50-message thread), and MIME parsing run reliably within Workers Paid's 30s CPU ceiling (vs. Workers Free's 10 ms budget).
  - **Workers Free / External DNS Alternative:** Deploy with `MAIL_PROVIDER=http-resend`, `http-postmark`, or `http-custom` (10 MiB JSON-Base64 attachment cap vs. 20 MiB raw `Uint8Array` on native Cloudflare `send_email`).

> **Note on "Deploy to Cloudflare" One-Click Templates:** Cloudflare's one-click button cannot automatically provision `send_email` domain onboarding or `wrangler queues subscription create` bindings. Complete Steps 2–4 below after initial Worker creation.

---

## 2. Provision Cloudflare Storage, Queues & Secrets

### 2.1 Create D1 Database, R2 Bucket & Queues

```bash
# D1 database and private R2 attachment/backup bucket
npx wrangler d1 create rezolv
npx wrangler r2 bucket create rezolv-attachments

# Core mail, maintenance, and delivery-telemetry queues + DLQs
npx wrangler queues create rezolv-mail-inbound
npx wrangler queues create rezolv-mail-inbound-dlq
npx wrangler queues create rezolv-mail-outbound
npx wrangler queues create rezolv-mail-outbound-dlq
npx wrangler queues create rezolv-maintenance
npx wrangler queues create rezolv-maintenance-dlq
npx wrangler queues create rezolv-email-events
npx wrangler queues create rezolv-email-events-dlq
```

Update `database_id` in `wrangler.jsonc` with the ID returned by `wrangler d1 create rezolv`.

### 2.2 Generate & Upload Required Secrets

Every production deployment fails closed (`503 service_misconfigured`) unless both `AUTH_SECRET` (>= 32 bytes decoded entropy) and `ENCRYPTION_KEYS` (JSON keyring of exact 32-byte base64url AES-256 keys) are configured.

Generate cryptographically random keys locally:

```bash
# 32-byte base64url AUTH_SECRET (43 chars)
node -e 'console.log(require("node:crypto").randomBytes(32).toString("base64url"))'

# Initial ENCRYPTION_KEYS JSON keyring with a 32-byte base64url key "k1"
node -e 'const k = require("node:crypto").randomBytes(32).toString("base64url"); console.log(JSON.stringify({ active: "k1", keys: { k1: k } }))'
```

Upload secrets via Wrangler (never commit real secrets to Git or `.dev.vars` templates):

```bash
npx wrangler secret put AUTH_SECRET
npx wrangler secret put ENCRYPTION_KEYS
npx wrangler secret put SYSTEM_MAIL_FROM   # e.g., no-reply@rezolv.help (NEVER *.workers.dev)
```

Optional secrets depending on features enabled:

- **Turnstile Bot Protection** (recommended; mandatory if opting into `DEPLOYMENT_MODE=multi_tenant`): `TURNSTILE_SITE_KEY`, `TURNSTILE_SECRET_KEY` (both must be set together or auth fails closed).
- **Pluggable HTTP Mail Transports:**
  - `http-resend`: `RESEND_API_KEY`, `RESEND_WEBHOOK_SECRET`
  - `http-postmark`: `POSTMARK_SERVER_TOKEN`, `POSTMARK_WEBHOOK_TOKEN`
  - `http-custom`: `MAIL_HTTP_ENDPOINT`, `MAIL_HTTP_API_KEY`, `MAIL_HTTP_WEBHOOK_SECRET`
- **External LLM Provider** (only when workspace AI opt-in is enabled): `OPENAI_API_KEY`

---

## 3. Configure Cloudflare Email Service (`rezolv.help`)

Cloudflare Email Routing (inbound) and Cloudflare Email Sending (outbound) use distinct DNS records and DKIM selectors.

### 3.1 Onboard Sending Domain & Verify DNS

```bash
# Onboard every inbox domain AND the SYSTEM_MAIL_FROM domain
npx wrangler email sending enable rezolv.help
npx wrangler email sending dns rezolv.help
```

Verify that all required DNS records propagate cleanly:

| Purpose | DNS Name (`rezolv.help` example) | Type | Expected Value / Signal | Managed By |
| :--- | :--- | :--- | :--- | :--- |
| **Inbound MX** | `rezolv.help` | `MX` | `*.mx.cloudflare.net` | Cloudflare Email Routing |
| **Inbound SPF** | `rezolv.help` | `TXT` | Includes `include:_spf.mx.cloudflare.net` (merged into single SPF record) | Cloudflare Email Routing |
| **Inbound DKIM** | `cf2024-1._domainkey.rezolv.help` | `TXT` | `v=DKIM1; ...` | Cloudflare Email Routing |
| **Outbound Return-Path SPF** | `cf-bounce.rezolv.help` | `TXT` | `v=spf1 include:_spf.mx.cloudflare.net ~all` | Cloudflare Email Sending |
| **Outbound Bounce MX** | `cf-bounce.rezolv.help` | `MX` | Cloudflare bounce MX | Cloudflare Email Sending |
| **Outbound DKIM** | `cf-bounce._domainkey.rezolv.help` | `TXT` | `v=DKIM1; h=sha256; k=rsa; p=...` | Cloudflare Email Sending |
| **DMARC Policy** | `_dmarc.rezolv.help` | `TXT` | `v=DMARC1; p=none;` (graduate to `quarantine` / `reject`) | Domain Operator |
| **Email Routing Rules** | `support@rezolv.help` (+ Catch-All if `OUTBOUND_REPLY_TOKEN=enabled`) | Dashboard / CLI | Action: Send to Worker (`rezolv`) | Domain Operator |

### 3.2 Subscribe Delivery Telemetry Queue (Per Sending Domain)

Create **one Queues event subscription per verified sending domain**. Both `--zone-id` and `--domain` are required by `wrangler >= 4.139.0`, and event names must include the `message.` prefix:

```bash
npx wrangler queues subscription create rezolv-email-events \
  --source email.sending \
  --zone-id <CLOUDFLARE_ZONE_ID> \
  --domain rezolv.help \
  --events message.delivered,message.bounced,message.failed,message.rejected,message.complained,message.deferred
```

Repeat for any additional verified sending domain configured in `ALLOWED_INBOX_DOMAINS`.

---

## 4. Deploy, Apply Migrations & Verify Readiness

```bash
# 1. Validate wrangler.jsonc bindings, DLQs, FLE config, Single Mode, and docs parity
npm run cloudflare:check

# 2. Apply D1 SQL migrations remotely
npx wrangler d1 migrations apply DB --remote

# 3. Build and deploy the Worker + Static Assets
npm run build
npx wrangler deploy

# 4. Run post-deploy smoke verification
npm run smoke -- https://rezolv.help
```

Migration `0003_search_rebuild` has the new version index all tickets again, starting one hour after step 2. If the previous version was still live by then, MCP search keeps missing tickets by their words, although it never shows more than it should. In that case, queue the work again once the new version is live:

```bash
npx wrangler d1 execute DB --remote --file drizzle/migrations/0003_search_rebuild.sql
```

### First-Run Single Mode Bootstrap

1. Visit `https://rezolv.help/signup` to create the initial owner account and configure your primary support inbox (e.g., `support@rezolv.help`).
2. Submitting the bootstrap form atomically writes `system_state (id = 1)` and locks public registration permanently in default `DEPLOYMENT_MODE=single_tenant`.
3. Open **Settings -> Setup & health** (or `/setup`) and run **Re-check** to verify D1 migrations, `ENCRYPTION_KEYS`, `SEARCH_ENCRYPTION_MODE`, `SYSTEM_MAIL_FROM`, and `cf-bounce.<domain>` SPF/MX/DKIM records.

### Automated CI/CD Deployments (GitHub Actions)

`.github/workflows/deploy.yml` supports CI-gated deployments (`workflow_run` after green `CI` pushes to `main`) and manual `workflow_dispatch` runs for `staging` and `production`. Automatic deploys on `main` are **opt-in** so unprovisioned forks and repositories stay green by default:

1. Provision Cloudflare D1/R2/Queues above and replace the placeholder `database_id` (`00000000-0000-0000-0000-000000000000`) in `wrangler.jsonc`.
2. Create GitHub Environments named `staging` and `production` (configure required reviewers on `production`) with environment secrets `CLOUDFLARE_API_TOKEN`, `CLOUDFLARE_ACCOUNT_ID`, and optionally `READY_PROBE_TOKEN`, plus environment variables `STAGING_URL` / `PRODUCTION_URL`.
3. Set the repository Actions variable `CLOUDFLARE_DEPLOY_ENABLED=true` (*Settings -> Secrets and variables -> Actions -> Variables*) to enable automatic staging-to-production deployments after green `CI` runs on `main`, or trigger deployments on demand via **Actions -> Deploy -> Run workflow**.

---

## 5. Runtime Security & Encryption Settings

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `DEPLOYMENT_MODE` | `single_tenant` | Single Mode locks public signup after first-owner bootstrap. Set `multi_tenant` only with Turnstile configured. |
| `ALLOWED_INBOX_DOMAINS` | `rezolv.help` | Comma-separated allowlist of domains permitted for workspace support inboxes. |
| `SEARCH_ENCRYPTION_MODE` | `blind_tokens` | Fail-closed search indexing mode: `blind_tokens` (keyed exact-word HMAC tokens, zero plaintext in FTS5), `metadata_only` (strictest, no subject/body search tokens), or explicit opt-in `plaintext_fts` (displays UI warning). |
| `R2_SSEC_ENABLED` | `true` | Enables native Cloudflare R2 SSE-C using per-tenant 32-byte keys derived via HKDF-SHA-256 from `ENCRYPTION_KEYS`. |
| `MAIL_PROVIDER` | *(auto)* | Explicit transport override: `cloudflare`, `http-resend`, `http-postmark`, `http-custom`, or `capture`. When unset, `DEV_MAIL_MODE=capture` takes precedence for offline dev, followed by `EMAIL` binding, then configured HTTP credentials. |

### Zero-Downtime `ENCRYPTION_KEYS` Rotation

1. Generate a new 32-byte base64url key (e.g., `k2`) and upload an updated `ENCRYPTION_KEYS` JSON secret keeping all active historical keys alongside the new `"active"` key:
   ```json
   {
     "active": "k2",
     "keys": {
       "k1": "<existing-32B-base64url>",
       "k2": "<new-32B-base64url>"
     }
   }
   ```
2. All new writes immediately encrypt under `k2`, while reads, blind-index uniqueness checks, and `blind_tokens` search seamlessly support both `k2` and `k1`.
3. The 5-minute maintenance cron (`rotateEncryptedFields`) re-encrypts up to **20 rows per tick** (including blind indexes, search tokens, and R2 SSE-C objects). Monitor progress in **Settings -> Security & Encryption**.
4. Once remaining rows on `k1` reach `0`, wait **30 more days** before you remove `k1` from `ENCRYPTION_KEYS` and update the secret. Raw inbound mail that failed to process stays in R2 under the key it was received with for up to 30 days, and could no longer be retried without `k1`. You can skip the wait if **Settings -> Mail Recovery** lists no failed inbound mail.

---

## 6. Zero-Downtime Mail Cutover & Instant Rollback

When migrating an existing deployment from Resend (or another HTTP provider) onto native Cloudflare Email Sending:

1. **Pre-Flight (Zero Impact):** Provision Workers Paid, onboard sending domains (`wrangler email sending enable`), verify `cf-bounce.<domain>` DNS, set `SYSTEM_MAIL_FROM=no-reply@rezolv.help`, and create `rezolv-email-events` + per-domain queue subscription(s).
2. **Dark Deploy:** Deploy with `send_email` and `rezolv-email-events` active in `wrangler.jsonc`, while setting Worker variable `MAIL_PROVIDER=http-resend` and keeping `RESEND_API_KEY` / `RESEND_WEBHOOK_SECRET` intact. Verify `npm run smoke -- https://rezolv.help`.
3. **Cutover:** Switch Worker variable `MAIL_PROVIDER=cloudflare` (instant; no rebuild or schema migration). Run **Settings -> Setup & health** and verify:
   - Ticket reply with attachment arrives with passing `DKIM` (`s=cf-bounce`) and `SPF` (`cf-bounce.rezolv.help`).
   - `cf.email.sending.message.delivered` marks `provider_delivery_events.processed_at` with zero `rezolv-email-events-dlq` entries.
   - Customer reply to `support@rezolv.help` threads onto the same ticket via `In-Reply-To` / `References`.
   - Password reset / invite from `no-reply@rezolv.help` records in `system_mail_deliveries` and acks cleanly with zero unmatched retries.
4. **Instant Rollback (RTO < 1 minute):** Set `MAIL_PROVIDER=http-resend` via Cloudflare dashboard or Wrangler. Existing HTTP webhook routes remain hot and idempotently deduplicated on `(provider, external_event_id)`. Review any `delivery_uncertain` jobs in **Settings -> Mail Recovery** before manually retrying.
5. **Decommission Old Provider (Day +7 to +14):** After late bounces clear, remove `RESEND_API_KEY` / `RESEND_WEBHOOK_SECRET` (`npx wrangler secret delete ...`) and clean up unused SPF includes.

---

## 7. Outbound Webhooks, SSRF Boundaries & Signature Verification

### SSRF Defense-in-Depth & Honest TCB Boundaries

Rezolv protects outbound webhook delivery with three layered controls:

1. **Lexical & IP CIDR Classifier (`classifyDestination`):** Enforces `https:` in production, strips trailing dots, blocks private suffixes and `selfHosts`, and rejects all IANA non-globally-reachable IPv4/IPv6 ranges (including IPv4-mapped/translated/compatible, NAT64, 6to4, and unconditional `169.254.0.0/16` + `fe80::/10` metadata blocks).
2. **Pre-Send DNS-over-HTTPS Check:** Resolves `A`/`AAAA`/`CNAME` records before calling `fetch()` and validates every returned address.
3. **Cloudflare Runtime Egress Guard:** `wrangler.jsonc` enables `compatibility_flags: ["nodejs_compat", "global_fetch_strictly_public"]`, disables redirects (`redirect: "manual"`), enforces a 10s timeout, and discards response bodies.

> **Trusted Computing Base Note:** Because Cloudflare Workers `fetch()` cannot pin a TCP socket to a pre-resolved IP, lexical + DoH checks prevent static private-IP targeting while `global_fetch_strictly_public` prevents same-zone origin loopback. Operators with strict internal network boundaries should additionally enforce egress firewall policies outside the Worker.

### Production-Safe Webhook Signature Verification (Node.js)

Generic outbound webhooks send `X-Rezolv-Event: <event>` and `X-Rezolv-Signature: t=<unix-seconds>,v1=<hex-hmac-sha256>`, where the HMAC-SHA-256 is computed over `${timestamp}.${rawBody}` using your webhook signing secret.

Always parse the header defensively, enforce a replay window, and compare digests with `crypto.timingSafeEqual` after verifying equal byte lengths:

```javascript
import crypto from "node:crypto";

const MAX_AGE_SECONDS = 300; // 5-minute replay window

/**
 * Verify an incoming Rezolv webhook request using constant-time comparison.
 * Pass the exact raw UTF-8 request body string (before JSON.parse).
 */
export function verifyRezolvWebhookSignature(rawBody, signatureHeader, signingSecret, nowSeconds = Math.floor(Date.now() / 1000)) {
  if (typeof rawBody !== "string" || typeof signatureHeader !== "string" || typeof signingSecret !== "string" || !signingSecret) {
    return false;
  }

  let timestampStr = null;
  const v1Signatures = [];

  for (const part of signatureHeader.split(",")) {
    const eqIndex = part.indexOf("=");
    if (eqIndex <= 0) continue;
    const key = part.slice(0, eqIndex).trim();
    const value = part.slice(eqIndex + 1).trim();
    if (key === "t" && /^\d+$/.test(value)) {
      timestampStr = value;
    } else if (key === "v1" && /^[0-9a-f]{64}$/i.test(value)) {
      v1Signatures.push(value.toLowerCase());
    }
  }

  if (!timestampStr || v1Signatures.length === 0) {
    return false;
  }

  const timestamp = Number.parseInt(timestampStr, 10);
  if (!Number.isSafeInteger(timestamp) || Math.abs(nowSeconds - timestamp) > MAX_AGE_SECONDS) {
    return false;
  }

  const expected = crypto
    .createHmac("sha256", signingSecret)
    .update(`${timestampStr}.${rawBody}`, "utf8")
    .digest();

  return v1Signatures.some((hexSig) => {
    const candidate = Buffer.from(hexSig, "hex");
    if (candidate.byteLength !== expected.byteLength) {
      return false;
    }
    return crypto.timingSafeEqual(candidate, expected);
  });
}
```
