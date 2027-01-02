// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useInfiniteQuery, type QueryKey } from "@tanstack/react-query";
import { useMemo } from "react";
import { api, withQuery } from "../lib/api";
import { mergeById } from "../lib/collections";
import type { PaginatedResponse } from "../types/api";

interface PagedListOptions {
  readonly queryKey: QueryKey;
  readonly path: string;
  /** Filters; they are sent to the server and become part of the query key. */
  readonly params?: Readonly<Record<string, string>>;
  readonly enabled?: boolean;
  readonly pollMs?: number;
}

/** Cursor-paginated feed that grows with `fetchNextPage`. */
export function usePagedList<
  T extends { readonly id: string },
  TPage extends PaginatedResponse<T> = PaginatedResponse<T>,
>({ queryKey, path, params = {}, enabled = true, pollMs }: PagedListOptions) {
  const query = useInfiniteQuery({
    queryKey: [...queryKey, params],
    enabled,
    initialPageParam: "",
    queryFn: ({ pageParam, signal }) =>
      api<TPage>(withQuery(path, { ...params, cursor: pageParam }), { signal }),
    getNextPageParam: (page) => (page.hasMore ? page.nextCursor : null),
    // A poll refetches every loaded page, so stop once there is more than one (Spec 03 §3.2).
    refetchInterval: ({ state }) =>
      pollMs !== undefined && (state.data?.pages.length ?? 0) <= 1 ? pollMs : false,
  });
  const pages = query.data?.pages;
  const nextPageFailed = query.isFetchNextPageError;

  return {
    /** Every loaded record; cursors can overlap when records move between pages. */
    data: useMemo(() => pages && mergeById(pages.map((page) => page.items)), [pages]),
    firstPage: pages?.[0],
    error: query.error,
    isError: query.isError && !nextPageFailed,
    refetch: query.refetch,
    hasNextPage: query.hasNextPage,
    isFetchingNextPage: query.isFetchingNextPage,
    fetchNextPage: query.fetchNextPage,
    nextPageError: nextPageFailed ? query.error : null,
  };
}
