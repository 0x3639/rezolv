# Security Policy

Rezolv (`rezolv.help`) treats security as a first-class engineering invariant, backed by application-layer Field-Level Encryption (FLE) and Bend 2 formal verification. We appreciate responsible disclosure of any potential vulnerability.

## Supported Versions

Security fixes are released for the current minor release line and `main`:

| Version | Supported |
| :--- | :--- |
| `0.1.x` / `main` | Yes |
| Older snapshots | No — upgrade to the latest release |

## Reporting a Vulnerability

**Do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Use one of the following private channels:

1. **Security Email (Primary):** Send an email to **[security@rezolv.help](mailto:security@rezolv.help)**.
2. **GitHub Private Vulnerability Reporting (Secondary, once enabled on `0x3639/rezolv`):** Open a private Security Advisory (GHSA) at <https://github.com/0x3639/rezolv/security/advisories/new>.

Please include:

- Affected Rezolv version or commit SHA
- Deployment configuration (e.g., `DEPLOYMENT_MODE`, `SEARCH_ENCRYPTION_MODE`, active `MAIL_PROVIDER`, Cloudflare Workers Free vs. Paid)
- Clear reproduction steps or a minimal proof of concept
- Assessment of impact (e.g., cross-tenant access, plaintext exposure, auth bypass, XSS, SSRF, DoS)

## Response & Disclosure SLAs

- **Acknowledgement:** Within **72 hours** of receiving your report.
- **Triage & Assessment:** Within **7 days**, including confirmation, severity assessment (CVSS v3.1), and an initial remediation timeline.
- **Coordinated Disclosure & CVE Assignment:** For confirmed vulnerabilities, `@0x3639` coordinates a patched release and requests a CVE identifier through the **GitHub CVE Numbering Authority (CNA)** via GitHub Security Advisories before public disclosure.

## Scope & Shared Responsibility

### Software Vulnerabilities (In Scope)

Reports targeting the Rezolv application itself are in scope, including:

- Authentication, session cookie (`__Host-rezolv_session`), CSRF, or Origin validation flaws
- Single Mode bootstrap lock bypasses or multi-organization / inbox authorization leaks
- API key (`rzv_live_*`) or MCP JSON-RPC scope/role escalation
- Field-Level Encryption (FLE) defects: plaintext persistence in D1/FTS5 under default modes, AAD substitution, blind-index domain separation failures, key-rotation regressions, or R2 SSE-C misapplication
- Internal note (`internal_note`) leakage into external customer replies, DSAR exports, or AI prompts
- HTML sanitizer (`sanitizeHtml` / DOMPurify) XSS, CSP header drift, or CSV formula-injection bypasses
- Outbound webhook SSRF classifier bypasses or timing side channels in HMAC/secret verification
- Inbound email loop/bounce handling or MIME processing DoS vulnerabilities
- Discrepancies between formal specifications (`formal/**/*.bend`) and runtime TypeScript adapters (`src/core/adapters/**`)

### Self-Hosted Operator Configuration (Out of Scope as Software Bugs)

Rezolv is self-hosted on each operator's Cloudflare account. Operational security of an individual deployment depends on the operator maintaining:

- Strong, high-entropy Worker Secrets (`AUTH_SECRET` >= 32 bytes; `ENCRYPTION_KEYS` 32-byte base64url AES-256 keys) and timely key rotation
- Least-privilege Cloudflare API tokens, account access controls, and DNS/MX/SPF/DKIM/DMARC records (including `cf-bounce.<domain>` and `SYSTEM_MAIL_FROM`)
- Accurate `ALLOWED_INBOX_DOMAINS`, `APP_URL`, and Cloudflare Turnstile keys (mandatory if opting into `DEPLOYMENT_MODE=multi_tenant`)
- Informed opt-in decisions when enabling `SEARCH_ENCRYPTION_MODE=plaintext_fts` or enabling workspace AI assistance (`ai_enabled`, which transmits decrypted external thread text to the configured LLM)
- Network-level egress boundaries beyond Cloudflare's `global_fetch_strictly_public` compatibility flag and Rezolv's pre-send DoH SSRF checks (see our honest Trusted Computing Base notes in [docs/deployment.md](./docs/deployment.md))
