// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import type { ComponentPropsWithRef, ReactElement } from "react";
import { cn } from "../../lib/cn";
import { STATUS_LABELS } from "../../lib/labels";
import type { TicketStatus } from "../../types/api";

export type BadgeTone = "neutral" | "green" | "amber" | "red" | "blue" | "violet";

interface BadgeProps extends ComponentPropsWithRef<"span"> {
  readonly tone?: BadgeTone;
}

export function Badge({ tone = "neutral", className, ...props }: BadgeProps): ReactElement {
  return <span className={cn("badge", `badge--${tone}`, className)} {...props} />;
}

/** Row of badges for a list of plain values such as scopes, events or key ids. */
export function BadgeList({
  values,
  tone = "neutral",
  gap = "6px",
}: {
  readonly values: readonly string[];
  readonly tone?: BadgeTone | ((value: string) => BadgeTone);
  readonly gap?: string;
}): ReactElement {
  return (
    <div className="row" style={{ gap }}>
      {values.map((value) => (
        <Badge
          key={value}
          tone={typeof tone === "function" ? tone(value) : tone}
          className="font-mono"
        >
          {value}
        </Badge>
      ))}
    </div>
  );
}

interface StatusDotProps {
  readonly status: TicketStatus;
  readonly compact?: boolean;
}

export function StatusDot({ status, compact = false }: StatusDotProps): ReactElement {
  return (
    <span className="status-dot-wrap">
      <span
        className={cn("status-dot", `status-dot--${status}`, compact && "status-dot--sm")}
        aria-hidden="true"
      />
      <span className="sr-only">Status: {STATUS_LABELS[status]}</span>
    </span>
  );
}
