// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import type { CSSProperties, ReactElement } from "react";
import { cn } from "../../lib/cn";

export interface SkeletonProps {
  readonly width?: string | number;
  readonly height?: string | number;
  readonly className?: string;
  readonly style?: CSSProperties;
}

export function Skeleton({
  width = "100%",
  height = 16,
  className,
  style,
}: SkeletonProps): ReactElement {
  return (
    <span
      aria-hidden="true"
      className={cn("skeleton", className)}
      style={{ width, height, ...style }}
    />
  );
}

export interface SkeletonLinesProps {
  readonly lines?: number;
  readonly height?: number;
  readonly className?: string;
}

export function SkeletonLines({
  lines = 3,
  height = 14,
  className,
}: SkeletonLinesProps): ReactElement {
  return (
    <div
      aria-hidden="true"
      className={className}
      style={{ display: "flex", flexDirection: "column", gap: "8px" }}
    >
      {Array.from({ length: lines }, (_, index) => (
        <Skeleton
          key={index}
          height={height}
          width={index === lines - 1 && lines > 1 ? "68%" : "100%"}
        />
      ))}
    </div>
  );
}
