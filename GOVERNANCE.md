# Rezolv Governance

Rezolv (`rezolv`) is an open-source project licensed under the [MIT License](./LICENSE) with symmetric contributions under the [Developer Certificate of Origin (DCO 1.1)](./CONTRIBUTING.md#developer-certificate-of-origin-dco-11). This document defines project roles, maintainer continuity, decision-making rules, and release practices.

## 1. Project Roles

### Contributor

Anyone who participates in the project by opening issues, reporting bugs, reviewing PRs, improving documentation, or submitting code or formal proofs. Contributors retain copyright to their patches and license them under the MIT License via DCO 1.1 (`inbound = outbound`).

### Triager

Trusted community members granted issue-triage permissions (labeling, closing duplicates, requesting reproduction steps, moderating Discussions) by `@rezolv-help/maintainers`.

### Committer

Sustained contributors with a demonstrated track record of high-quality reviews and contributions across one or more areas (backend/D1, security/FLE, frontend/a11y, email/ops, or Bend 2 formal verification). Committers may review PRs and merge non-RFC changes once all required checks and CODEOWNERS reviews pass.

### Maintainer (`@rezolv-help/maintainers`)

Project stewards responsible for overall architecture, security disclosures, releases, repository administration, and enforcing the [Code of Conduct](./CODE_OF_CONDUCT.md).

- **Minimum Maintainer Continuity (Bus-Factor Floor):** Rezolv requires **at least 2 active maintainers** with repository administration, release-signing, and security-advisory access so no single individual is a single point of failure. If active maintainer count ever drops below 2, recruiting and onboarding an additional maintainer becomes the highest governance priority.
- **Specialist Review Teams:**
  - `@rezolv-help/security` — owns cryptographic/FLE code, authentication/CSRF, SSRF/sanitization, and `SECURITY.md` vulnerability response.
  - `@rezolv-help/formal-methods` — owns `formal/LAWS.bend`, `formal/**/LAWS.bend`, Bend 2 proof suites, and `src/core/adapters/**`.
- **Emeritus Status:** Maintainers stepping back for an extended period (or inactive for 6+ months after check-in) may transition to Emeritus Maintainer status and step down from administrative privileges cleanly without stigma.

## 2. Decision-Making Process

### Lazy Consensus (Day-to-Day Changes)

Routine bug fixes, documentation updates, tests, and non-breaking improvements follow **lazy consensus**:

1. Open a pull request against `main` with clear context and passing CI gates.
2. Any required `CODEOWNERS` team approves the change.
3. If no blocking technical objection is raised within **72 hours** (or immediately upon maintainer approval for straightforward fixes), the change may be merged.

### RFC Process (Significant & Breaking Changes)

An **RFC issue** (labeled `rfc`) with a minimum **7-day public comment period** is required before merging any of the following:

- D1 relational schema migrations affecting core domain tables or public data contracts
- Cryptographic envelope, AAD tuple, blind-index, or key-ring format changes
- Breaking REST (`/api/v1/*`) or MCP (`/api/mcp`) contract changes
- Adding, modifying, or weakening formal invariant statements in `formal/LAWS.bend` or `formal/**/LAWS.bend`
- Major dependency additions or changes to CI verification gates
- Changes to project licensing or this governance document

### Voting & Tie-Breaking

When lazy consensus cannot be reached after good-faith discussion:

- **Standard Technical Decisions & Role Nominations:** Simple majority (`> 50%`) of active maintainers participating in a 7-day recorded vote on the relevant issue/RFC.
- **Governance, Licensing & Maintainer Removal:** Two-thirds (`>= 2/3`) supermajority of all active maintainers.
- Maintainers must recuse themselves from votes where they have a direct conflict of interest.

## 3. Branch Protection & Release Model

- **Protected `main` Branch:** `main` is always releasable. Direct pushes are disabled; all changes land via pull requests using squash merge or linear history after passing all required CI checks (typecheck, lint, format, Bend 2 `--verdict` + differential tests, schema/config parity, Worker/Web/E2E test suites, security audit, DCO, and SPDX checks).
- **Working Branches:** Development happens in short-lived feature or fix branches (`feat/*`, `fix/*`, `docs/*`, `formal/*`).
- **Semantic Versioning & Signed Releases:** Releases follow [Semantic Versioning 2.0.0](https://semver.org/) using signed Git tags (`vX.Y.Z`).
- **Release Pipeline:**
  1. Release PR bumps version metadata in `package.json` and finalizes the release entry in [`CHANGELOG.md`](./CHANGELOG.md) (Keep a Changelog 1.1.0).
  2. Pushing a signed tag `vX.Y.Z` triggers automated GitHub Release publication with release notes and a CycloneDX SBOM artifact.
  3. Deployments are strictly CI-gated through protected GitHub Environments (`staging` auto-deploys on green `main` CI with post-deploy smoke checks; `production` requires explicit maintainer approval).
