// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { RefreshCw } from "lucide-react";
import type { CSSProperties, ReactElement, ReactNode } from "react";
import { getErrorMessage } from "../../lib/api";
import { Button, type ButtonVariant } from "./Button";
import { ErrorState, QueryError } from "./ErrorState";
import { FormError } from "./Field";
import { SkeletonLines } from "./Skeleton";

interface ViewableQuery<T> {
  readonly data: T | undefined;
  readonly error: unknown;
  readonly isError: boolean;
  readonly refetch: () => Promise<unknown>;
}

export interface RefreshableQuery<T> extends ViewableQuery<T> {
  readonly isFetching: boolean;
}

interface QueryViewProps<T> {
  readonly query: ViewableQuery<T>;
  readonly errorTitle: string;
  readonly skeletonLines?: number;
  /** Puts the skeleton in a card announced with this name. */
  readonly loadingLabel?: string;
  readonly children: (data: T) => ReactNode;
}

/** Loading skeleton, retryable error or content of a query. */
export function QueryView<T>({
  query,
  errorTitle,
  skeletonLines = 6,
  loadingLabel,
  children,
}: QueryViewProps<T>): ReactElement {
  if (query.data !== undefined) {
    return (
      <>
        {/* A failed background refresh must not replace what somebody is reading or editing. */}
        <FormError message={query.isError ? getErrorMessage(query.error) : null} />
        {children(query.data)}
      </>
    );
  }
  if (query.isError) {
    return <QueryError title={errorTitle} query={query} />;
  }
  const skeleton = <SkeletonLines lines={skeletonLines} />;
  return loadingLabel ? (
    <div className="card" role="status" aria-busy="true" aria-label={loadingLabel}>
      {skeleton}
    </div>
  ) : (
    skeleton
  );
}

export function RefreshButton({
  query,
  label = "Refresh",
}: {
  readonly query: Pick<RefreshableQuery<unknown>, "isFetching" | "refetch">;
  readonly label?: string;
}): ReactElement {
  return (
    <Button
      variant="ghost"
      size="sm"
      loading={query.isFetching}
      onClick={() => void query.refetch()}
    >
      <RefreshCw size={14} aria-hidden="true" />
      {label}
    </Button>
  );
}

interface LoadMoreProps {
  readonly list: {
    readonly hasNextPage: boolean;
    readonly isFetchingNextPage: boolean;
    readonly nextPageError: unknown;
    readonly fetchNextPage: () => Promise<unknown>;
  };
  readonly label?: string;
  readonly variant?: ButtonVariant;
  readonly style?: CSSProperties;
}

/** Button below a paged list; turns into a retryable error when the next page fails to load. */
export function LoadMore({
  list,
  label = "Load more",
  variant = "secondary",
  style,
}: LoadMoreProps): ReactElement | null {
  if (!list.hasNextPage) {
    return null;
  }
  const loadMore = () => void list.fetchNextPage();
  return (
    <div style={{ textAlign: "center", ...style }}>
      {list.nextPageError ? (
        <ErrorState
          title="Could not load more"
          error={list.nextPageError}
          onRetry={loadMore}
          retryLabel="Retry loading more"
        />
      ) : (
        <Button variant={variant} size="sm" loading={list.isFetchingNextPage} onClick={loadMore}>
          {label}
        </Button>
      )}
    </div>
  );
}
