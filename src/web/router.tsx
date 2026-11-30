// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { lazy, Suspense, type ComponentType, type ReactElement, type ReactNode } from "react";
import {
  createBrowserRouter,
  createMemoryRouter,
  isRouteErrorResponse,
  Link,
  Navigate,
  Outlet,
  useLocation,
  useRouteError,
  type RouteObject,
} from "react-router";
import { Button, ErrorState } from "./components/ui";
import { useAuth } from "./providers/AuthProvider";

// Public & Auth lazy chunks (lean — ZERO static imports of AppShell, InboxPage, or RichComposer)
const LazyLoginPage = lazy(() =>
  import("./pages/auth/LoginPage").then((m) => ({ default: m.LoginPage })),
);
const LazySignupPage = lazy(() =>
  import("./pages/auth/SignupPage").then((m) => ({ default: m.SignupPage })),
);
const LazyForgotPasswordPage = lazy(() =>
  import("./pages/auth/ForgotPasswordPage").then((m) => ({ default: m.ForgotPasswordPage })),
);
const LazyResetPasswordPage = lazy(() =>
  import("./pages/auth/ResetPasswordPage").then((m) => ({ default: m.ResetPasswordPage })),
);
const LazyAcceptInvitePage = lazy(() =>
  import("./pages/auth/AcceptInvitePage").then((m) => ({ default: m.AcceptInvitePage })),
);
const LazySetupPage = lazy(() =>
  import("./pages/auth/SetupPage").then((m) => ({ default: m.SetupPage })),
);
const LazyHelpCenterPage = lazy(() =>
  import("./pages/public/HelpCenterPage").then((m) => ({ default: m.HelpCenterPage })),
);
const LazyRatePage = lazy(() =>
  import("./pages/public/RatePage").then((m) => ({ default: m.RatePage })),
);

// Authenticated workspace shell & page lazy chunks
const LazyAppShell = lazy(() => import("./shell/AppShell").then((m) => ({ default: m.AppShell })));
const LazyInboxPage = lazy(() =>
  import("./pages/inbox/InboxPage").then((m) => ({ default: m.InboxPage })),
);
const LazyDashboardPage = lazy(() =>
  import("./pages/DashboardPage").then((m) => ({ default: m.DashboardPage })),
);
const LazyCustomersPage = lazy(() =>
  import("./pages/CustomersPage").then((m) => ({ default: m.CustomersPage })),
);
const LazyAutomationsPage = lazy(() =>
  import("./pages/AutomationsPage").then((m) => ({ default: m.AutomationsPage })),
);
const LazyKnowledgeBasePage = lazy(() =>
  import("./pages/KnowledgeBasePage").then((m) => ({ default: m.KnowledgeBasePage })),
);
const LazyReportsPage = lazy(() =>
  import("./pages/ReportsPage").then((m) => ({ default: m.ReportsPage })),
);
const LazyTeamPage = lazy(() => import("./pages/TeamPage").then((m) => ({ default: m.TeamPage })));
const LazySettingsPage = lazy(() =>
  import("./pages/settings/SettingsPage").then((m) => ({ default: m.SettingsPage })),
);

export function RouteLoadingFallback(): ReactElement {
  return (
    <div className="app-loading" aria-live="polite">
      Loading…
    </div>
  );
}

export function LazyRoute({ children }: { readonly children: ReactNode }): ReactElement {
  return <Suspense fallback={<RouteLoadingFallback />}>{children}</Suspense>;
}

export function RouteError(): ReactElement {
  const error = useRouteError();
  let title = "Something went wrong";
  let description = "This view encountered an unexpected error.";

  if (isRouteErrorResponse(error)) {
    title = `${error.status} ${error.statusText || "Error"}`;
    description = typeof error.data === "string" ? error.data : description;
  } else if (error instanceof Error && error.message.trim().length > 0) {
    description = error.message;
  }

  return (
    <div className="standard-page">
      <ErrorState
        title={title}
        description={description}
        onRetry={() => {
          window.location.reload();
        }}
        retryLabel="Reload view"
        action={
          <Button asChild variant="primary" size="sm">
            <Link to="/inbox">Back to Inbox</Link>
          </Button>
        }
      />
    </div>
  );
}

export function RequireAuth(): ReactElement {
  const { status } = useAuth();
  const location = useLocation();

  if (status === "loading") {
    return (
      <main className="app-loading" aria-live="polite">
        Loading workspace…
      </main>
    );
  }

  if (status !== "authenticated") {
    const nextTarget = `${location.pathname}${location.search}`;
    const loginPath =
      nextTarget && nextTarget !== "/" && nextTarget !== "/login"
        ? `/login?next=${encodeURIComponent(nextTarget)}`
        : "/login";
    return <Navigate to={loginPath} replace />;
  }

  return <Outlet />;
}

export interface AppRouteSlots {
  readonly appShell?: ComponentType;
  readonly login?: ComponentType;
  readonly signup?: ComponentType;
  readonly acceptInvite?: ComponentType;
  readonly forgotPassword?: ComponentType;
  readonly resetPassword?: ComponentType;
  readonly helpCenter?: ComponentType;
  readonly csatRate?: ComponentType;
  readonly inbox?: ComponentType;
  readonly dashboard?: ComponentType;
  readonly customers?: ComponentType;
  readonly knowledgeBase?: ComponentType;
  readonly reports?: ComponentType;
  readonly automations?: ComponentType;
  readonly team?: ComponentType;
  readonly settings?: ComponentType;
  readonly setup?: ComponentType;
}

function renderLazy(Component: ComponentType): ReactElement {
  return (
    <LazyRoute>
      <Component />
    </LazyRoute>
  );
}

function KeyedShellWrapper({ Shell }: { readonly Shell: ComponentType }): ReactElement {
  const { session } = useAuth();
  return (
    <LazyRoute>
      <Shell key={session?.organization.id ?? "workspace"} />
    </LazyRoute>
  );
}

export function buildAppRoutes(slots: AppRouteSlots = {}): RouteObject[] {
  const ShellComponent = slots.appShell ?? LazyAppShell;
  const LoginComponent = slots.login ?? LazyLoginPage;
  const SignupComponent = slots.signup ?? LazySignupPage;
  const ForgotPasswordComponent = slots.forgotPassword ?? LazyForgotPasswordPage;
  const ResetPasswordComponent = slots.resetPassword ?? LazyResetPasswordPage;
  const AcceptInviteComponent = slots.acceptInvite ?? LazyAcceptInvitePage;
  const SetupComponent = slots.setup ?? LazySetupPage;
  const HelpCenterComponent = slots.helpCenter ?? LazyHelpCenterPage;
  const RateComponent = slots.csatRate ?? LazyRatePage;
  const InboxComponent = slots.inbox ?? LazyInboxPage;
  const DashboardComponent = slots.dashboard ?? LazyDashboardPage;
  const CustomersComponent = slots.customers ?? LazyCustomersPage;
  const AutomationsComponent = slots.automations ?? LazyAutomationsPage;
  const KnowledgeBaseComponent = slots.knowledgeBase ?? LazyKnowledgeBasePage;
  const ReportsComponent = slots.reports ?? LazyReportsPage;
  const TeamComponent = slots.team ?? LazyTeamPage;
  const SettingsComponent = slots.settings ?? LazySettingsPage;

  return [
    {
      path: "/login",
      element: renderLazy(LoginComponent),
      errorElement: <RouteError />,
    },
    {
      path: "/signup",
      element: renderLazy(SignupComponent),
      errorElement: <RouteError />,
    },
    {
      path: "/accept-invite",
      element: renderLazy(AcceptInviteComponent),
      errorElement: <RouteError />,
    },
    {
      path: "/accept-invitation",
      element: renderLazy(AcceptInviteComponent),
      errorElement: <RouteError />,
    },
    {
      path: "/forgot-password",
      element: renderLazy(ForgotPasswordComponent),
      errorElement: <RouteError />,
    },
    {
      path: "/reset-password",
      element: renderLazy(ResetPasswordComponent),
      errorElement: <RouteError />,
    },
    {
      path: "/help/:workspace",
      element: renderLazy(HelpCenterComponent),
      errorElement: <RouteError />,
    },
    {
      path: "/help/:workspace/:articleSlug",
      element: renderLazy(HelpCenterComponent),
      errorElement: <RouteError />,
    },
    {
      path: "/rate/:token",
      element: renderLazy(RateComponent),
      errorElement: <RouteError />,
    },
    {
      element: <RequireAuth />,
      errorElement: <RouteError />,
      children: [
        {
          path: "/setup",
          element: <main>{renderLazy(SetupComponent)}</main>,
          errorElement: <RouteError />,
        },
        {
          element: <KeyedShellWrapper Shell={ShellComponent} />,
          errorElement: <RouteError />,
          children: [
            {
              index: true,
              element: <Navigate to="/inbox" replace />,
            },
            {
              path: "/inbox",
              element: renderLazy(InboxComponent),
              errorElement: <RouteError />,
            },
            {
              path: "/inbox/:ticketId",
              element: renderLazy(InboxComponent),
              errorElement: <RouteError />,
            },
            {
              path: "/dashboard",
              element: renderLazy(DashboardComponent),
              errorElement: <RouteError />,
            },
            {
              path: "/customers",
              element: renderLazy(CustomersComponent),
              errorElement: <RouteError />,
            },
            {
              path: "/automations",
              element: renderLazy(AutomationsComponent),
              errorElement: <RouteError />,
            },
            {
              path: "/knowledge-base",
              element: renderLazy(KnowledgeBaseComponent),
              errorElement: <RouteError />,
            },
            {
              path: "/reports",
              element: renderLazy(ReportsComponent),
              errorElement: <RouteError />,
            },
            {
              path: "/team",
              element: renderLazy(TeamComponent),
              errorElement: <RouteError />,
            },
            {
              path: "/settings",
              element: renderLazy(SettingsComponent),
              errorElement: <RouteError />,
            },
            {
              path: "/settings/:section",
              element: renderLazy(SettingsComponent),
              errorElement: <RouteError />,
            },
          ],
        },
      ],
    },
    {
      path: "*",
      element: (
        <main className="standard-page">
          <ErrorState
            title="Page not found"
            description="The page you requested does not exist."
            action={
              <Button asChild variant="primary" size="sm">
                <Link to="/inbox">Go to Inbox</Link>
              </Button>
            }
          />
        </main>
      ),
    },
  ];
}

export interface CreateAppRouterOptions {
  readonly memory?: boolean;
  readonly initialEntries?: string[];
}

export function createAppRouter(
  routesOrSlots?: RouteObject[] | AppRouteSlots,
  options: CreateAppRouterOptions = {},
): ReturnType<typeof createBrowserRouter> {
  const routes = Array.isArray(routesOrSlots) ? routesOrSlots : buildAppRoutes(routesOrSlots);
  if (options.memory) {
    return createMemoryRouter(routes, {
      initialEntries: options.initialEntries ?? ["/"],
    });
  }
  return createBrowserRouter(routes);
}
