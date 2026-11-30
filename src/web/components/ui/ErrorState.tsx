// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { AlertCircle } from "lucide-react";
import type { ReactElement, ReactNode } from "react";
import { cn } from "../../lib/cn";
import { Button } from "./Button";

export interface ErrorStateProps {
  readonly title?: string;
  readonly description?: string;
  readonly error?: unknown;
  readonly onRetry?: () => void;
  readonly retryLabel?: string;
  readonly action?: ReactNode;
  readonly className?: string;
}

function getErrorMessage(error: unknown): string | undefined {
  if (error instanceof Error && error.message.trim().length > 0) {
    return error.message;
  }
  if (typeof error === "string" && error.trim().length > 0) {
    return error;
  }
  return undefined;
}

export function ErrorState({
  title = "Something went wrong",
  description,
  error,
  onRetry,
  retryLabel = "Try again",
  action,
  className,
}: ErrorStateProps): ReactElement {
  const message = description ?? getErrorMessage(error) ?? "An unexpected error occurred.";

  return (
    <div role="alert" className={cn("error-state", className)}>
      <AlertCircle size={20} aria-hidden="true" />
      <h2 className="error-state-title">{title}</h2>
      <p className="error-state-description">{message}</p>
      {onRetry || action ? (
        <div className="form-actions">
          {onRetry ? (
            <Button variant="ghost" size="sm" onClick={onRetry}>
              {retryLabel}
            </Button>
          ) : null}
          {action}
        </div>
      ) : null}
    </div>
  );
}
