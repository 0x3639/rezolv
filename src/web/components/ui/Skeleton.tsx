// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import type { ReactElement } from "react";

interface SkeletonProps {
  readonly width?: string | number;
  readonly height?: string | number;
}

export function Skeleton({ width = "100%", height = 16 }: SkeletonProps): ReactElement {
  return <span aria-hidden="true" className="skeleton" style={{ width, height }} />;
}

interface SkeletonLinesProps {
  readonly lines?: number;
  readonly height?: number;
}

export function SkeletonLines({ lines = 3, height = 14 }: SkeletonLinesProps): ReactElement {
  return (
    <div aria-hidden="true" className="stack" style={{ gap: "8px" }}>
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
