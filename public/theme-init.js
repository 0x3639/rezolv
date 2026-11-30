// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
(() => {
  const STORAGE_KEY = "rezolv-theme";
  const THEME_COLORS = {
    light: "#3f0e40",
    dark: "#19171d",
  };

  let theme = null;
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "light" || saved === "dark") {
      theme = saved;
    }
  } catch {
    // Ignore SecurityError or storage restrictions in sandboxed browsers.
  }

  if (theme === null) {
    try {
      theme =
        typeof window.matchMedia === "function" &&
        window.matchMedia("(prefers-color-scheme: dark)").matches
          ? "dark"
          : "light";
    } catch {
      theme = "light";
    }
  }

  document.documentElement.dataset.theme = theme;

  const color = THEME_COLORS[theme];
  const syncThemeColor = () => {
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) {
      meta.setAttribute("content", color);
    }
  };

  if (document.querySelector('meta[name="theme-color"]')) {
    syncThemeColor();
  } else {
    document.addEventListener("DOMContentLoaded", syncThemeColor, { once: true });
  }
})();
