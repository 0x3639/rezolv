// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { QueryClientProvider, type QueryClient } from "@tanstack/react-query";
import { useState, type ReactElement } from "react";
import { RouterProvider } from "react-router";
import { RootErrorBoundary } from "./components/ui";
import { appQueryClient } from "./lib/queryClient";
import { AuthProvider } from "./providers/AuthProvider";
import { ThemeProvider } from "./providers/ThemeProvider";
import { ToastProvider } from "./providers/ToastProvider";
import { createAppRouter, type AppRouteSlots } from "./router";

export interface AppProps {
  readonly queryClient?: QueryClient;
  readonly router?: ReturnType<typeof createAppRouter>;
  readonly routeSlots?: AppRouteSlots;
}

export function App({
  queryClient = appQueryClient,
  router: providedRouter,
  routeSlots,
}: AppProps = {}): ReactElement {
  const [defaultRouter] = useState(() => providedRouter ?? createAppRouter(routeSlots));
  const activeRouter = providedRouter ?? defaultRouter;

  return (
    <RootErrorBoundary>
      <ThemeProvider>
        <QueryClientProvider client={queryClient}>
          <AuthProvider>
            <ToastProvider>
              <RouterProvider router={activeRouter} />
            </ToastProvider>
          </AuthProvider>
        </QueryClientProvider>
      </ThemeProvider>
    </RootErrorBoundary>
  );
}
