// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import type { LucideIcon } from "lucide-react";
import type { CSSProperties, ReactElement, ReactNode } from "react";

interface BannerProps {
  readonly tone: "neutral" | "green" | "amber" | "red" | "blue";
  readonly role?: "alert" | "status";
  readonly icon?: LucideIcon;
  readonly style?: CSSProperties;
  readonly children: ReactNode;
}

/** Full-width notice inside a page, form or dialog. */
export function Banner({ tone, role, icon: Icon, style, children }: BannerProps): ReactElement {
  const message = <span>{children}</span>;
  return (
    <div className={`banner banner--${tone}`} role={role} style={style}>
      {Icon ? (
        <div style={{ display: "flex", alignItems: "flex-start", gap: "8px" }}>
          <Icon size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: "2px" }} />
          {message}
        </div>
      ) : (
        message
      )}
    </div>
  );
}
