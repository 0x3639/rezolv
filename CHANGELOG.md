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
