// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery } from "@tanstack/react-query";
import { AlertTriangle } from "lucide-react";
import { useId, useState, type FormEvent, type ReactElement } from "react";
import { Link, Navigate, useNavigate, useSearchParams } from "react-router";
import { Button } from "../../components/ui";
import {
  api,
  PENDING_INVITE_TOKEN_KEY,
  queryKeys,
  safeRedirectPath,
  safeSessionStorage,
} from "../../lib";
import { useAuth } from "../../providers";
import type { LoginResponse, ReadyProbeResponse } from "../../types/api";
import { AuthLayout, useAuthConfig } from "./AuthLayout";
import { TurnstileWidget } from "./TurnstileWidget";

async function probeDeploymentReady(signal?: AbortSignal): Promise<ReadyProbeResponse> {
  const response = await fetch("/api/ready", {
    method: "GET",
    credentials: "same-origin",
    headers: { Accept: "application/json" },
    signal,
  });

  try {
    const payload = (await response.json()) as Partial<ReadyProbeResponse>;
    if (typeof payload.ready === "boolean") {
      return {
        ready: payload.ready,
        migrationsApplied: payload.migrationsApplied,
        migrationsExpected: payload.migrationsExpected,
        missingMigrations: payload.missingMigrations,
      };
    }
  } catch {
    // Non-JSON response falls back to HTTP status check below.
  }

  return { ready: response.ok };
}

export function LoginPage(): ReactElement {
  const auth = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const emailId = useId();
  const passwordId = useId();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);
  const [turnstileReset, setTurnstileReset] = useState(0);
  const [formError, setFormError] = useState<string | null>(null);
  const [completingLogin, setCompletingLogin] = useState(false);

  const configQuery = useAuthConfig();
  const readyQuery = useQuery({
    queryKey: queryKeys.ready(),
    queryFn: ({ signal }) => probeDeploymentReady(signal),
    staleTime: 30_000,
    retry: false,
  });

  const redirectTarget = safeRedirectPath(searchParams.get("next"));

  const loginMutation = useMutation({
    mutationFn: async (payload: {
      readonly email: string;
      readonly password: string;
      readonly turnstileToken?: string;
    }) =>
      api<LoginResponse>("/api/auth/login", {
        method: "POST",
        body: payload,
        skipUnauthEvent: true,
      }),
    onSuccess: async () => {
      setCompletingLogin(true);
      try {
        const preservesInvite =
          redirectTarget === "/accept-invite" || redirectTarget === "/accept-invitation";
        const stashedInvite = preservesInvite
          ? safeSessionStorage.getItem(PENDING_INVITE_TOKEN_KEY)
          : null;

        await auth.completeAuthTransition();

        if (preservesInvite && stashedInvite) {
          safeSessionStorage.setItem(PENDING_INVITE_TOKEN_KEY, stashedInvite);
        }

        navigate(redirectTarget, { replace: true });
      } finally {
        setCompletingLogin(false);
      }
    },
    onError: (err: unknown) => {
      setTurnstileToken(null);
      setTurnstileReset((prev) => prev + 1);
      setFormError(err instanceof Error ? err.message : "Could not sign in. Please try again.");
    },
  });

  if (auth.status === "authenticated" && !completingLogin) {
    return <Navigate to={redirectTarget} replace />;
  }

  const config = configQuery.data;
  const showCreateOwnerLink = Boolean(config && (!config.bootstrapped || config.allowSignups));
  const turnstileSiteKey = config?.turnstileSiteKey ?? null;
  const deploymentNotReady = readyQuery.data !== undefined && !readyQuery.data.ready;

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    setFormError(null);

    const trimmedEmail = email.trim();
    if (trimmedEmail.length === 0 || password.length === 0) {
      setFormError("Enter your email address and password.");
      return;
    }

    if (turnstileSiteKey && !turnstileToken) {
      setFormError("Complete the verification challenge before signing in.");
      return;
    }

    loginMutation.mutate({
      email: trimmedEmail,
      password,
      ...(turnstileToken ? { turnstileToken } : {}),
    });
  };

  return (
    <AuthLayout title="Sign in to Rezolv" subtitle="Enter your workspace credentials to continue.">
      {deploymentNotReady ? (
        <div className="banner banner--amber" role="status">
          <div style={{ display: "flex", alignItems: "flex-start", gap: "8px" }}>
            <AlertTriangle
              size={16}
              aria-hidden="true"
              style={{ flexShrink: 0, marginTop: "2px" }}
            />
            <span>
              Deployment readiness check reported not ready. Verify D1 migrations and{" "}
              <code>ENCRYPTION_KEYS</code> before signing in.
            </span>
          </div>
        </div>
      ) : null}

      {formError ? (
        <div className="banner banner--red" role="alert">
          <span>{formError}</span>
        </div>
      ) : null}

      <form
        onSubmit={handleSubmit}
        noValidate
        style={{ display: "flex", flexDirection: "column", gap: "14px" }}
      >
        <div className="field">
          <label className="field-label" htmlFor={emailId}>
            Email address
          </label>
          <input
            id={emailId}
            name="email"
            type="email"
            autoComplete="email"
            className="input"
            placeholder="you@rezolv.help"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            required
          />
        </div>

        <div className="field">
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: "8px",
            }}
          >
            <label className="field-label" htmlFor={passwordId}>
              Password
            </label>
            <Link to="/forgot-password" style={{ fontSize: "var(--text-meta)", fontWeight: 700 }}>
              Forgot password?
            </Link>
          </div>
          <input
            id={passwordId}
            name="password"
            type="password"
            autoComplete="current-password"
            className="input"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
          />
        </div>

        <TurnstileWidget
          siteKey={turnstileSiteKey}
          action="login"
          resetSignal={turnstileReset}
          onToken={setTurnstileToken}
          onError={(msg) => setFormError(msg)}
        />

        <Button type="submit" variant="primary" fullWidth loading={loginMutation.isPending}>
          Sign in
        </Button>
      </form>

      {showCreateOwnerLink ? (
        <div
          className="card card--surface"
          style={{
            display: "flex",
            flexDirection: "column",
            gap: "10px",
            marginTop: "6px",
          }}
        >
          <p style={{ margin: 0, fontSize: "var(--text-ui)", color: "var(--fg-secondary)" }}>
            {config && !config.bootstrapped
              ? "First time running Rezolv? Initialize your workspace and owner account."
              : "Need a new workspace on this deployment?"}
          </p>
          <Button asChild variant="secondary" fullWidth>
            <Link to="/signup">Create owner account</Link>
          </Button>
        </div>
      ) : null}
    </AuthLayout>
  );
}
