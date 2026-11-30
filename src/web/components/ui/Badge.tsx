// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import type { ComponentPropsWithRef, ReactElement } from "react";
import { cn } from "../../lib/cn";
import type { TicketStatus } from "../../types/api";

export type BadgeTone = "neutral" | "green" | "amber" | "red" | "blue" | "violet";

export interface BadgeProps extends ComponentPropsWithRef<"span"> {
  readonly tone?: BadgeTone;
}

export function Badge({ tone = "neutral", className, ...props }: BadgeProps): ReactElement {
  return <span className={cn("badge", `badge--${tone}`, className)} {...props} />;
}

const STATUS_LABELS: Readonly<Record<TicketStatus, string>> = {
  open: "Open",
  pending: "Pending",
  waiting_customer: "Waiting on customer",
  resolved: "Resolved",
  closed: "Closed",
};

export interface StatusDotProps {
  readonly status: TicketStatus;
  readonly compact?: boolean;
  readonly className?: string;
}

export function StatusDot({ status, compact = false, className }: StatusDotProps): ReactElement {
  return (
    <span className={cn("status-dot-wrap", className)}>
      <span
        className={cn("status-dot", `status-dot--${status}`, compact && "status-dot--sm")}
        aria-hidden="true"
      />
      <span className="sr-only">Status: {STATUS_LABELS[status]}</span>
    </span>
  );
}
