// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import {
  useMutation,
  useQueryClient,
  type QueryKey,
  type UseMutationOptions,
  type UseMutationResult,
} from "@tanstack/react-query";
import { useState } from "react";
import { getErrorMessage } from "../lib/api";
import { useToast } from "../providers/ToastProvider";

interface AppMutationOptions<TData, TVariables> extends Pick<
  UseMutationOptions,
  "mutationKey" | "scope"
> {
  readonly mutationFn: (variables: TVariables) => Promise<TData>;
  /** Query key prefixes refetched after success; the mutation stays pending until they settle. */
  readonly invalidate?: readonly QueryKey[];
  readonly success?: string | ((data: TData, variables: TVariables) => string);
  /** Shown when the server error carries no message of its own. */
  readonly errorFallback?: string;
  /** Set to `false` where the form already shows `formError` inline and a toast would repeat it. */
  readonly errorToast?: boolean;
  readonly onSuccess?: (data: TData, variables: TVariables) => void | Promise<void>;
  /** Return `true` when the error was fully handled, to skip the default toast and `formError`. */
  readonly onError?: (error: unknown, variables: TVariables) => boolean | void;
}

type AppMutation<TData, TVariables> = UseMutationResult<TData, Error, TVariables> & {
  /** Last validation or server error, for display inside the form. */
  readonly formError: string | null;
  readonly setFormError: (message: string | null) => void;
};

/** `useMutation` with the app's standard success toast, cache invalidation and error reporting. */
export function useAppMutation<TData, TVariables = void>({
  mutationFn,
  invalidate = [],
  success,
  errorFallback,
  errorToast = true,
  onSuccess,
  onError,
  ...options
}: AppMutationOptions<TData, TVariables>): AppMutation<TData, TVariables> {
  const queryClient = useQueryClient();
  const toast = useToast();
  const [formError, setFormError] = useState<string | null>(null);

  const mutation = useMutation<TData, Error, TVariables>({
    ...options,
    mutationFn,
    onMutate: () => setFormError(null),
    onSuccess: async (data, variables) => {
      await onSuccess?.(data, variables);
      if (success !== undefined) {
        toast.success(typeof success === "string" ? success : success(data, variables));
      }
      await Promise.all(invalidate.map((queryKey) => queryClient.invalidateQueries({ queryKey })));
    },
    onError: (error, variables) => {
      if (onError?.(error, variables) === true) {
        return;
      }
      const message = getErrorMessage(error, errorFallback);
      setFormError(message);
      if (errorToast) {
        toast.error(message);
      }
    },
  });

  return { ...mutation, formError, setFormError };
}
