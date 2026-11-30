# Contributing to Rezolv

Thank you for contributing to **Rezolv** (`rezolv.help`). All participation is governed by our [Code of Conduct](./CODE_OF_CONDUCT.md) and [Governance](./GOVERNANCE.md).

## Licensing & Symmetric Contributions

Rezolv is licensed under the **[MIT License](./LICENSE)**. We follow the **inbound = outbound** model: contributors retain copyright to their work and license contributions to everyone under the MIT License — no Contributor License Agreement (CLA) is required.

### Developer Certificate of Origin (DCO 1.1)

Every commit in a pull request must certify origin under the **[Developer Certificate of Origin 1.1](https://developercertificate.org/)** by including a `Signed-off-by` trailer:

```text
Signed-off-by: Your Name <you@example.com>
```

Sign commits automatically with Git's `-s` flag:

```bash
git commit -s -m "fix(mail): clear send_attempted_at on retryable throttle"
```

By adding `Signed-off-by`, you certify that you created the contribution yourself (or have the right to submit it under the MIT License) and understand that it is public and redistributed with the project. CI checks every commit for a valid DCO trailer.

### Clean-Room Provenance

All code, SQL migrations, formal specifications, CSS stylesheets, test fixtures, and documentation must be original work or sourced strictly from MIT-compatible public dependencies. Never copy source code, DDL, stylesheets, assets, or prose from non-OSI or source-available repositories.

### SPDX License Headers

Every authored source file, formal proof, static script, and helper script must start with SPDX license and copyright headers enforced by `reuse lint` in CI:

<!-- REUSE-IgnoreStart -->
- TypeScript / JavaScript: `// SPDX-License-Identifier: MIT` and `// SPDX-FileCopyrightText: 2026 Rezolv Contributors` (or `/* ... */` in `.css`)
- Bend 2 / YAML / TOML: `# SPDX-License-Identifier: MIT` and `# SPDX-FileCopyrightText: 2026 Rezolv Contributors`
<!-- REUSE-IgnoreEnd -->

## Local Development Workflow

1. Fork and clone the repository, then create a short-lived topic branch from `main` (`feat/*`, `fix/*`, `docs/*`, `formal/*`).
2. Bootstrap local development offline (using `nodebox` inside sandboxed workspaces):
   ```bash
   nodebox npm install
   cp .dev.vars.local.example .dev.vars
   nodebox npm run db:migrate:local
   nodebox -p 8787 npm run dev      # Worker API + D1/R2/Queues (`wrangler dev --ip 0.0.0.0`)
   nodebox -p 5173 npm run dev:web  # Frontend Vite dev server (`vite --host`)
   ```
   *(Automated full local D1/R2 reset via `db:reset:local` and post-deploy `smoke` are planned Phase 6 ops scripts.)*
3. Write cross-platform Node ESM scripts (`scripts/*.mjs`) using only Node built-ins and declared `package.json` dependencies — do not add Bash-only `.sh` helper scripts or undeclared transitive imports.

## Formal Proof PR Discipline (Bend 2)

Rezolv enforces security and domain invariants across 7 Bend 2 modules (`authz`, `ticket_sla`, `mail_delivery`, `mail_inbound`, `net_html`, `privacy_graph`, `crypto_fle`):

- **Human-Owned Specification Boundary:** `formal/LAWS.bend`, `formal/**/LAWS.bend`, and `src/core/adapters/**` are protected in `.github/CODEOWNERS` by `@rezolv-help/formal-methods` and `@rezolv-help/maintainers`.
- **Never Weaken Laws to Pass CI:** Do not relax a `law` statement, add `@unsafe` escapes, or bypass an adapter to work around a failing proof. If a specification invariant legitimately changes, open an RFC issue first per [GOVERNANCE.md](./GOVERNANCE.md).
- **Reproducible Verification & Zero Extraction Drift:** Whenever modifying `formal/**` or `src/core/**`, run the pinned Nix devShell verification flow and commit regenerated Tier 1 outputs:
  ```bash
  nix develop --command bend formal/PROOF.bend --verdict
  nix develop --command node scripts/build-formal.mjs --tier1
  nix develop --command node scripts/build-formal.mjs --tier2-oracle
  git diff --exit-code src/core/generated/
  npm run test:differential
  ```
- **Adapter Discipline:** Keep TypeScript boundary adapters in `src/core/adapters/*.ts` concise, strictly typed (zero unsafe `as` casts), fail-closed, and covered by contract tests in `tests/formal-differential/adapters.contract.test.ts`.

## Pull Request Quality Gates

Before opening or marking a PR ready for review, verify that every CI check passes locally:

1. **Typecheck (all configs including tests & E2E):** `npm run typecheck` (`tsc -b --pretty false`)
2. **Lint (zero warnings):** `npm run lint` (`eslint . --max-warnings 0`)
3. **Formatting:** `npm run format:check` (`prettier --check`)
4. **Formal Verification:** `npm run formal:verify` (when Bend/Nix is available locally; always enforced in CI)
5. **Schema & Cloudflare Parity:** `npm run db:check && npm run cloudflare:check`
   - Any D1 schema change must include matching Drizzle ORM definitions, SQL migration(s) with explicit `FOREIGN KEY` constraints, and up-to-date Drizzle snapshots.
6. **Test Suites:**
   - Worker integration tests: `npm test`
   - Web unit & `vitest-axe` a11y tests: `npm run test:web`
   - Browser E2E tests (for UI/workflow changes): `npm run test:e2e`
7. **Bundle & Changelog:** Confirm `npm run build` stays within bundle budgets and add a concise entry under `[Unreleased]` in [`CHANGELOG.md`](./CHANGELOG.md) for user-visible changes.

## Significant Changes (RFCs)

For D1 schema changes, cryptographic/FLE format updates, breaking REST/MCP API modifications, or `LAWS.bend` changes, open an issue labeled `rfc` before writing implementation code so maintainers and contributors can review the design first.
