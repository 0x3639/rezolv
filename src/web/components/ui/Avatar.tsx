// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import type { ReactElement } from "react";
import { cn } from "../../lib/cn";

export type AvatarVariant = "agent" | "account" | "customer" | "team" | "neutral";

interface AvatarProps {
  readonly name: string;
  readonly variant?: AvatarVariant;
  readonly size?: "sm" | "md";
}

function getInitials(name: string): string {
  const parts = name.split(/[\s@._-]+/).filter((part) => part.length > 0);
  const [first, last] = [parts[0], parts.at(-1)];
  if (!first || !last) {
    return "?";
  }
  return (parts.length === 1 ? first.slice(0, 2) : `${first[0]}${last[0]}`).toUpperCase();
}

/** Decorative initials; the name itself is always shown as text next to it. */
export function Avatar({ name, variant = "agent", size = "md" }: AvatarProps): ReactElement {
  return (
    <span
      className={cn("avatar", `avatar--${variant}`, size === "sm" && "avatar--sm")}
      aria-hidden="true"
    >
      {getInitials(name)}
    </span>
  );
}
