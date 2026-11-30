// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import type { ReactElement } from "react";

export function App(): ReactElement {
  return (
    <main className="app-loading" aria-live="polite">
      <h1>Rezolv</h1>
      <p>Self-hosted helpdesk on Cloudflare Workers.</p>
    </main>
  );
}
