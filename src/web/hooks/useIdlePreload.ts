// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useEffect } from "react";

/**
 * Downloads a lazily loaded part once the page has settled, so that it opens without a wait and
 * still does not delay the first paint. `load` must be a module-level function.
 */
export function useIdlePreload(load: () => Promise<unknown>): void {
  useEffect(() => {
    // A failed preload is retried when the part is opened.
    const preload = () => void load().catch(() => undefined);
    // Safari has no requestIdleCallback.
    if (typeof window.requestIdleCallback === "function") {
      const handle = window.requestIdleCallback(preload, { timeout: 5_000 });
      return () => window.cancelIdleCallback(handle);
    }
    const timer = setTimeout(preload, 2_000);
    return () => clearTimeout(timer);
  }, [load]);
}
