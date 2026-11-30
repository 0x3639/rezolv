## Summary

<!-- Explain what this pull request changes and why. -->

Fixes / Related issue or RFC: #

## Type of Change

- [ ] Bug fix
- [ ] New feature
- [ ] Security / FLE hardening
- [ ] Formal verification (`formal/**` or `src/core/adapters/**`)
- [ ] Database schema / migration (`src/db/**`, `drizzle/**`)
- [ ] Documentation / ops / CI

## Contributor Checklist

### Governance, Licensing & Provenance
- [ ] Every commit includes a valid DCO 1.1 `Signed-off-by: Name <email>` trailer (`git commit -s`).
<!-- REUSE-IgnoreStart -->
- [ ] All newly added source, script, and formal files carry `SPDX-License-Identifier: MIT` and `SPDX-FileCopyrightText: 2026 Rezolv Contributors` headers.
<!-- REUSE-IgnoreEnd -->
- [ ] All changes are original clean-room work using only MIT-compatible dependencies.

### Verification & Quality Gates
- [ ] `npm run typecheck` (`tsc -b --pretty false`) passes across worker, web, and test/e2e configs.
- [ ] `npm run lint` (`eslint . --max-warnings 0`) and `npm run format:check` pass cleanly.
- [ ] Unit, Worker integration (`npm test`), and Web/a11y (`npm run test:web`) tests cover the change (and `npm run test:e2e` where UI/workflows changed).
- [ ] `npm run cloudflare:check` passes (if `wrangler.jsonc`, bindings, mail, FLE, or deployment docs changed).

### Schema & Formal Proofs (check if applicable)
- [ ] **D1 Schema / Migrations:** `npm run db:check` passes; explicit `FOREIGN KEY` constraints and Drizzle snapshots are in sync.
- [ ] **Bend 2 Formal Verification:** `bend formal/PROOF.bend --verdict` passes, `scripts/build-formal.mjs` outputs in `src/core/generated/` have zero diff, differential tests pass, and no `LAWS.bend` invariant was weakened without an approved RFC.
- [ ] **Changelog:** User-visible changes are summarized under `[Unreleased]` in `CHANGELOG.md`.
