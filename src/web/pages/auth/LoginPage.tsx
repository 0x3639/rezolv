// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { AlertTriangle } from "lucide-react";
import { useState, type ReactElement } from "react";
import { Link, Navigate, useNavigate, useSearchParams } from "react-router";
import { Banner } from "../../components/ui/Banner";
import { Button } from "../../components/ui/Button";
import { TextField } from "../../components/ui/Field";
import { useAppMutation } from "../../hooks/useAppMutation";
import { api } from "../../lib/api";
import { safeRedirectPath } from "../../lib/safeRedirect";
import { PENDING_INVITE_TOKEN_KEY, safeSessionStorage } from "../../lib/safeStorage";
import { useAuth } from "../../providers/AuthProvider";
import type { LoginResponse } from "../../types/api";
import { AuthForm, AuthLayout, useAuthConfig, useTurnstile } from "./AuthLayout";

/** `/api/ready` answers 503 with a JSON body while the deployment is not ready. */
async function probeDeploymentReady(signal: AbortSignal): Promise<boolean> {
  const response = await fetch("/api/ready", { credentials: "same-origin", signal });
  const payload = (await response.json().catch(() => null)) as { ready?: unknown } | null;
  return typeof payload?.ready === "boolean" ? payload.ready : response.ok;
}

export function LoginPage(): ReactElement {
  const auth = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");

  const config = useAuthConfig().data;
  const readyQuery = useQuery({
    queryKey: ["ready"],
    queryFn: ({ signal }) => probeDeploymentReady(signal),
    retry: false,
  });

  const redirectTarget = safeRedirectPath(searchParams.get("next"));

  const login = useAppMutation({
    mutationFn: (body: { email: string; password: string; turnstileToken?: string }) =>
      api<LoginResponse>("/api/auth/login", { method: "POST", body, skipUnauthEvent: true }),
    onSuccess: async () => {
      // Signing in purges client state, including the invitation this login was started for.
      const pendingInvite = redirectTarget.startsWith("/accept-invit")
        ? safeSessionStorage.getItem(PENDING_INVITE_TOKEN_KEY)
        : null;
      await auth.completeAuthTransition();
      if (pendingInvite) {
        safeSessionStorage.setItem(PENDING_INVITE_TOKEN_KEY, pendingInvite);
      }
      navigate(redirectTarget, { replace: true });
    },
    onError: () => turnstile.reset(),
    errorToast: false,
    errorFallback: "Could not sign in. Please try again.",
  });
  const turnstile = useTurnstile("login", login.setFormError);

  if (auth.status === "authenticated" && !login.isPending) {
    return <Navigate to={redirectTarget} replace />;
  }

  const handleSubmit = (): void => {
    const trimmedEmail = email.trim();
    if (trimmedEmail.length === 0 || password.length === 0) {
      login.setFormError("Enter your email address and password.");
    } else if (turnstile.unsolved) {
      login.setFormError("Complete the verification challenge before signing in.");
    } else {
      login.mutate({ email: trimmedEmail, password, ...turnstile.payload });
    }
  };

  return (
    <AuthLayout title="Sign in to Rezolv" subtitle="Enter your workspace credentials to continue.">
      {readyQuery.data === false ? (
        <Banner tone="amber" role="status" icon={AlertTriangle}>
          Deployment readiness check reported not ready. Verify D1 migrations and{" "}
          <code>ENCRYPTION_KEYS</code> before signing in.
        </Banner>
      ) : null}

      <AuthForm
        error={login.formError}
        submitLabel="Sign in"
        busy={login.isPending}
        onSubmit={handleSubmit}
      >
        <TextField
          id="login-email"
          label="Email address"
          name="email"
          type="email"
          autoComplete="email"
          placeholder="you@rezolv.help"
          value={email}
          onChange={setEmail}
          required
        />
        <div className="field">
          <div className="row row--between" style={{ gap: "8px" }}>
            <label className="field-label" htmlFor="login-password">
              Password
            </label>
            <Link to="/forgot-password" className="strong" style={{ fontSize: "var(--text-meta)" }}>
              Forgot password?
            </Link>
          </div>
          <input
            id="login-password"
            name="password"
            type="password"
            autoComplete="current-password"
            className="input"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
          />
        </div>
        {turnstile.widget}
      </AuthForm>

      {config && (!config.bootstrapped || config.allowSignups) ? (
        <div className="card card--surface stack" style={{ gap: "10px", marginTop: "6px" }}>
          <p className="body-copy" style={{ margin: 0 }}>
            {config.bootstrapped
              ? "Need a new workspace on this deployment?"
              : "First time running Rezolv? Initialize your workspace and owner account."}
          </p>
          <Button asChild variant="secondary" fullWidth>
            <Link to="/signup">Create owner account</Link>
          </Button>
        </div>
      ) : null}
    </AuthLayout>
  );
}
