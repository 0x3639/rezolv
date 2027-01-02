// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Moon, Sun } from "lucide-react";
import type { CSSProperties, ReactElement } from "react";
import { useTheme } from "../../providers/ThemeProvider";

interface ThemeToggleProps {
  readonly className?: string;
  readonly style?: CSSProperties;
  /** Shows "Light" or "Dark" next to the icon. */
  readonly withText?: boolean;
}

export function ThemeToggle({
  className = "btn btn--ghost btn--icon",
  style,
  withText = false,
}: ThemeToggleProps): ReactElement {
  const { theme, toggleTheme } = useTheme();
  const isDark = theme === "dark";
  const Icon = isDark ? Sun : Moon;
  return (
    <button
      type="button"
      className={className}
      style={style}
      aria-label={isDark ? "Switch to light theme" : "Switch to dark theme"}
      onClick={toggleTheme}
    >
      <Icon size={withText ? 15 : 16} aria-hidden="true" />
      {withText ? <span>{isDark ? "Light" : "Dark"}</span> : null}
    </button>
  );
}
