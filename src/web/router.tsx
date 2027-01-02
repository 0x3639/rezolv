// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import {
  Component,
  Fragment,
  Suspense,
  useEffect,
  type ComponentType,
  type ReactElement,
  type ReactNode,
} from "react";
import { Link, Navigate, Outlet, useLocation, useRoutes, type RouteObject } from "react-router";
import { Button } from "./components/ui/Button";
import { ErrorState } from "./components/ui/ErrorState";
import { readCsrfCookie } from "./lib/api";
import { lazyNamed } from "./lib/lazyNamed";
import { useAuth } from "./providers/AuthProvider";

/*
 * This module is part of the entry chunk every visitor downloads, including on the login, Help
 * Center and rating pages. Import single component files here, never the `components/ui` barrel,
 * load every page lazily, and use React Router's declarative API: its data routers
 * (`createBrowserRouter`) add about 60 kB and nothing here needs them.
 */

interface PageErrorBoundaryProps {
  readonly pathname: string;
  readonly children: ReactNode;
}

/** Replaces a crashed page with a recovery card; the navigation around it keeps working. */
class PageErrorBoundary extends Component<PageErrorBoundaryProps, { readonly error: unknown }> {
  override state = { error: null };

  static getDerivedStateFromError(error: unknown) {
    return { error: error ?? new Error() };
  }

  override componentDidUpdate(previous: PageErrorBoundaryProps): void {
    if (this.state.error && previous.pathname !== this.props.pathname) {
      this.setState({ error: null });
    }
  }

  override render(): ReactNode {
    const error: unknown = this.state.error;
    if (!error) {
      return this.props.children;
    }
    return (
      <div className="standard-page">
        <ErrorState
          title="Something went wrong"
          description={
            (error instanceof Error && error.message.trim()) ||
            "This view encountered an unexpected error."
          }
          onRetry={() => window.location.reload()}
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
}

function PageFrame({ children }: { readonly children: ReactNode }): ReactElement {
  return (
    <PageErrorBoundary pathname={useLocation().pathname}>
      <Suspense
        fallback={
          <div className="app-loading" aria-live="polite">
            Loading…
          </div>
        }
      >
        {children}
      </Suspense>
    </PageErrorBoundary>
  );
}

function lazyPage<K extends string>(
  load: () => Promise<Record<K, ComponentType>>,
  name: K,
): ReactElement {
  const Page = lazyNamed(load, name);
  return (
    <PageFrame>
      <Page />
    </PageFrame>
  );
}

const loginPage = lazyPage(() => import("./pages/auth/LoginPage"), "LoginPage");
const signupPage = lazyPage(() => import("./pages/auth/SignupPage"), "SignupPage");
const forgotPasswordPage = lazyPage(
  () => import("./pages/auth/ForgotPasswordPage"),
  "ForgotPasswordPage",
);
const resetPasswordPage = lazyPage(
  () => import("./pages/auth/ResetPasswordPage"),
  "ResetPasswordPage",
);
const acceptInvitePage = lazyPage(
  () => import("./pages/auth/AcceptInvitePage"),
  "AcceptInvitePage",
);
const setupPage = lazyPage(() => import("./pages/auth/SetupPage"), "SetupPage");
const helpCenterPage = lazyPage(() => import("./pages/public/HelpCenterPage"), "HelpCenterPage");
const ratePage = lazyPage(() => import("./pages/public/RatePage"), "RatePage");

const loadShell = () => import("./shell/AppShell");
const appShell = lazyPage(loadShell, "AppShell");
const inboxPage = lazyPage(() => import("./pages/inbox/InboxPage"), "InboxPage");
const dashboardPage = lazyPage(() => import("./pages/DashboardPage"), "DashboardPage");
const customersPage = lazyPage(() => import("./pages/CustomersPage"), "CustomersPage");
const automationsPage = lazyPage(() => import("./pages/AutomationsPage"), "AutomationsPage");
const knowledgeBasePage = lazyPage(() => import("./pages/KnowledgeBasePage"), "KnowledgeBasePage");
const reportsPage = lazyPage(() => import("./pages/ReportsPage"), "ReportsPage");
const teamPage = lazyPage(() => import("./pages/TeamPage"), "TeamPage");
const settingsPage = lazyPage(() => import("./pages/settings/SettingsPage"), "SettingsPage");

function RequireAuth(): ReactElement {
  const { status, error, refresh } = useAuth();
  const location = useLocation();

  // The CSRF cookie suggests a signed-in visitor: load the shell while /api/auth/me is answered.
  useEffect(() => {
    if (readCsrfCookie()) {
      // `lazy` tries again, and reports the error, if this fails.
      loadShell().catch(() => undefined);
    }
  }, []);

  if (status === "loading") {
    return (
      <main className="app-loading" aria-live="polite">
        Loading workspace…
      </main>
    );
  }

  if (status === "error") {
    return (
      <main className="app-loading">
        <ErrorState
          title="Could not load your workspace"
          error={error}
          onRetry={() => void refresh()}
        />
      </main>
    );
  }

  if (status === "signed_out") {
    return <Navigate to="/login" replace />;
  }

  if (status !== "authenticated") {
    const nextTarget = `${location.pathname}${location.search}`;
    const loginPath =
      nextTarget !== "/" ? `/login?next=${encodeURIComponent(nextTarget)}` : "/login";
    return <Navigate to={loginPath} replace />;
  }

  return <Outlet />;
}

/** Remounts the whole workspace when the organization changes. */
function KeyedShell(): ReactElement {
  const { session } = useAuth();
  return <Fragment key={session?.organization.id}>{appShell}</Fragment>;
}

const APP_ROUTES: RouteObject[] = [
  { path: "/login", element: loginPage },
  { path: "/signup", element: signupPage },
  { path: "/accept-invite", element: acceptInvitePage },
  { path: "/accept-invitation", element: acceptInvitePage },
  { path: "/forgot-password", element: forgotPasswordPage },
  { path: "/reset-password", element: resetPasswordPage },
  { path: "/help/:workspace", element: helpCenterPage },
  { path: "/help/:workspace/:articleSlug", element: helpCenterPage },
  { path: "/rate/:token", element: ratePage },
  {
    element: <RequireAuth />,
    children: [
      { path: "/setup", element: <main>{setupPage}</main> },
      {
        element: <KeyedShell />,
        children: [
          { index: true, element: <Navigate to="/inbox" replace /> },
          { path: "/inbox", element: inboxPage },
          { path: "/inbox/:ticketId", element: inboxPage },
          { path: "/dashboard", element: dashboardPage },
          { path: "/customers", element: customersPage },
          { path: "/automations", element: automationsPage },
          { path: "/knowledge-base", element: knowledgeBasePage },
          { path: "/reports", element: reportsPage },
          { path: "/team", element: teamPage },
          { path: "/settings", element: settingsPage },
          { path: "/settings/:section", element: settingsPage },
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

export function AppRoutes(): ReactElement | null {
  return useRoutes(APP_ROUTES);
}
