// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { AlertCircle } from "lucide-react";
import type { ReactElement, ReactNode } from "react";
import { getErrorMessage } from "../../lib/api";
import { Button } from "./Button";

interface ErrorStateProps {
  readonly title: string;
  readonly description?: string;
  readonly error?: unknown;
  readonly onRetry?: () => void;
  readonly retryLabel?: string;
  readonly action?: ReactNode;
}

export function ErrorState({
  title,
  description,
  error,
  onRetry,
  retryLabel = "Try again",
  action,
}: ErrorStateProps): ReactElement {
  return (
    <div role="alert" className="error-state">
      <AlertCircle size={20} aria-hidden="true" />
      <h2 className="error-state-title">{title}</h2>
      <p className="error-state-description">{description ?? getErrorMessage(error)}</p>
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

/** `ErrorState` for a failed query, with Retry wired to refetch it. */
export function QueryError({
  query,
  ...props
}: Omit<ErrorStateProps, "error" | "onRetry"> & {
  readonly query: { readonly error: unknown; readonly refetch: () => Promise<unknown> };
}): ReactElement {
  return <ErrorState {...props} error={query.error} onRetry={() => void query.refetch()} />;
}
