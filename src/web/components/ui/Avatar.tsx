// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import type { ReactElement } from "react";
import { cn } from "../../lib/cn";

export type AvatarVariant = "agent" | "account" | "customer" | "team" | "neutral";
export type AvatarSize = "sm" | "md" | "lg";

export interface AvatarProps {
  readonly name: string;
  readonly variant?: AvatarVariant;
  readonly size?: AvatarSize;
  readonly decorative?: boolean;
  readonly className?: string;
}

export function getInitials(name: string): string {
  const cleaned = name.trim();
  if (!cleaned) {
    return "?";
  }
  const parts = cleaned.split(/[\s@._-]+/).filter((p) => p.length > 0);
  if (parts.length === 0) {
    return "?";
  }
  if (parts.length === 1) {
    return parts[0]!.slice(0, 2).toUpperCase();
  }
  return `${parts[0]![0] ?? ""}${parts[parts.length - 1]![0] ?? ""}`.toUpperCase();
}

export function Avatar({
  name,
  variant = "agent",
  size = "md",
  decorative = true,
  className,
}: AvatarProps): ReactElement {
  const initials = getInitials(name);
  return (
    <span
      className={cn(
        "avatar",
        `avatar--${variant}`,
        size === "sm" && "avatar--sm",
        size === "lg" && "avatar--lg",
        className,
      )}
      aria-hidden={decorative || undefined}
      aria-label={decorative ? undefined : name}
    >
      {initials}
    </span>
  );
}
