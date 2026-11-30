// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Lock } from "lucide-react";
import { useId, useState, type FormEvent, type ReactElement } from "react";
import { Link, Navigate, useNavigate } from "react-router";
import { Button, ErrorState, SkeletonLines } from "../../components/ui";
import { api, queryKeys } from "../../lib";
import { useAuth, useToast } from "../../providers";
import type { SignupResponse } from "../../types/api";
import { AuthLayout, useAuthConfig } from "./AuthLayout";
import { TurnstileWidget } from "./TurnstileWidget";

const MIN_PASSWORD_LENGTH = 12;
const MAX_PASSWORD_LENGTH = 128;

export function SignupPage(): ReactElement {
  const auth = useAuth();
  const toast = useToast();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const nameId = useId();
  const emailId = useId();
  const passwordId = useId();
  const passwordHintId = useId();
  const workspaceNameId = useId();
  const supportEmailId = useId();
  const bootstrapTokenId = useId();

  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [workspaceName, setWorkspaceName] = useState("");
  const [supportEmail, setSupportEmail] = useState("");
  const [bootstrapToken, setBootstrapToken] = useState("");
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);
  const [turnstileReset, setTurnstileReset] = useState(0);
  const [formError, setFormError] = useState<string | null>(null);
  const [completedSignup, setCompletedSignup] = useState(false);

  const configQuery = useAuthConfig();

  const signupMutation = useMutation({
    mutationFn: (payload: {
      readonly name: string;
      readonly email: string;
      readonly password: string;
      readonly workspaceName: string;
      readonly supportEmail?: string;
      readonly bootstrapToken?: string;
      readonly turnstileToken?: string;
    }) =>
      api<SignupResponse>("/api/auth/signup", {
        method: "POST",
        body: payload,
        skipUnauthEvent: true,
      }),
    onSuccess: async () => {
      setCompletedSignup(true);
      await auth.completeAuthTransition();
      void queryClient.invalidateQueries({ queryKey: queryKeys.authConfig() });
      toast.success("Workspace initialized. Welcome to Rezolv.");
      navigate("/setup", { replace: true });
    },
    onError: (err: unknown) => {
      setTurnstileToken(null);
      setTurnstileReset((prev) => prev + 1);
      setFormError(err instanceof Error ? err.message : "Could not create owner account.");
    },
  });

  if (auth.status === "authenticated") {
    return <Navigate to={completedSignup ? "/setup" : "/inbox"} replace />;
  }

  const config = configQuery.data;
  const canSignup = Boolean(config && (!config.bootstrapped || config.allowSignups));
  const defaultDomain = config?.allowedInboxDomains[0] ?? "rezolv.help";

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    setFormError(null);

    const trimmedName = name.trim();
    const trimmedEmail = email.trim();
    const trimmedWorkspace = workspaceName.trim();
    const trimmedSupport = supportEmail.trim();
    const trimmedBootstrap = bootstrapToken.trim();

    if (trimmedName.length === 0) {
      setFormError("Enter your full name.");
      return;
    }
    if (trimmedEmail.length === 0) {
      setFormError("Enter your email address.");
      return;
    }
    if (password.length < MIN_PASSWORD_LENGTH || password.length > MAX_PASSWORD_LENGTH) {
      setFormError(
        `Password must be between ${MIN_PASSWORD_LENGTH} and ${MAX_PASSWORD_LENGTH} characters.`,
      );
      return;
    }
    if (trimmedWorkspace.length === 0) {
      setFormError("Enter a workspace name.");
      return;
    }
    if (config?.bootstrapTokenRequired && trimmedBootstrap.length === 0) {
      setFormError("A bootstrap token is required to initialize this workspace.");
      return;
    }
    if (config?.turnstileSiteKey && !turnstileToken) {
      setFormError("Complete the verification challenge before creating your account.");
      return;
    }

    signupMutation.mutate({
      name: trimmedName,
      email: trimmedEmail,
      password,
      workspaceName: trimmedWorkspace,
      ...(trimmedSupport.length > 0 ? { supportEmail: trimmedSupport } : {}),
      ...(trimmedBootstrap.length > 0 ? { bootstrapToken: trimmedBootstrap } : {}),
      ...(turnstileToken ? { turnstileToken } : {}),
    });
  };

  return (
    <AuthLayout
      title={canSignup ? "Create owner account" : "Signups locked"}
      subtitle={
        canSignup
          ? "Bootstrap your Single Mode Rezolv helpdesk and primary support inbox."
          : "This Rezolv instance is already initialized."
      }
    >
      {configQuery.isLoading ? (
        <SkeletonLines lines={5} />
      ) : configQuery.isError ? (
        <ErrorState
          title="Could not load signup status"
          error={configQuery.error}
          onRetry={() => void configQuery.refetch()}
        />
      ) : !canSignup ? (
        <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          <div className="banner banner--neutral" role="status">
            <div style={{ display: "flex", alignItems: "flex-start", gap: "8px" }}>
              <Lock size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: "2px" }} />
              <span>
                Single Mode is locked after initial owner bootstrap. Sign in with an existing
                account or ask your workspace administrator for an invitation link.
              </span>
            </div>
          </div>
          <Button asChild variant="primary" fullWidth>
            <Link to="/login">Sign in to Rezolv</Link>
          </Button>
        </div>
      ) : (
        <>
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
              <label className="field-label" htmlFor={nameId}>
                Full name
              </label>
              <input
                id={nameId}
                name="name"
                type="text"
                autoComplete="name"
                className="input"
                placeholder="Alex Morgan"
                value={name}
                onChange={(event) => setName(event.target.value)}
                required
              />
            </div>

            <div className="field">
              <label className="field-label" htmlFor={emailId}>
                Owner email
              </label>
              <input
                id={emailId}
                name="email"
                type="email"
                autoComplete="email"
                className="input"
                placeholder={`owner@${defaultDomain}`}
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                required
              />
            </div>

            <div className="field">
              <label className="field-label" htmlFor={passwordId}>
                Password
              </label>
              <input
                id={passwordId}
                name="password"
                type="password"
                autoComplete="new-password"
                className="input"
                minLength={MIN_PASSWORD_LENGTH}
                maxLength={MAX_PASSWORD_LENGTH}
                aria-describedby={passwordHintId}
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                required
              />
              <span id={passwordHintId} className="field-hint">
                Use 12 to 128 characters.
              </span>
            </div>

            <div className="field">
              <label className="field-label" htmlFor={workspaceNameId}>
                Workspace name
              </label>
              <input
                id={workspaceNameId}
                name="workspaceName"
                type="text"
                autoComplete="organization"
                className="input"
                placeholder="Acme Support"
                value={workspaceName}
                onChange={(event) => setWorkspaceName(event.target.value)}
                required
              />
            </div>

            <div className="field">
              <label className="field-label" htmlFor={supportEmailId}>
                Default support address (optional)
              </label>
              <input
                id={supportEmailId}
                name="supportEmail"
                type="email"
                className="input"
                placeholder={`support@${defaultDomain}`}
                value={supportEmail}
                onChange={(event) => setSupportEmail(event.target.value)}
              />
            </div>

            {!config?.bootstrapped ? (
              <div className="field">
                <label className="field-label" htmlFor={bootstrapTokenId}>
                  {config?.bootstrapTokenRequired
                    ? "Bootstrap token"
                    : "Bootstrap token (optional)"}
                </label>
                <input
                  id={bootstrapTokenId}
                  name="bootstrapToken"
                  type="password"
                  autoComplete="off"
                  className="input"
                  value={bootstrapToken}
                  onChange={(event) => setBootstrapToken(event.target.value)}
                  required={Boolean(config?.bootstrapTokenRequired)}
                />
              </div>
            ) : null}

            <TurnstileWidget
              siteKey={config?.turnstileSiteKey}
              action="signup"
              resetSignal={turnstileReset}
              onToken={setTurnstileToken}
              onError={(msg) => setFormError(msg)}
            />

            <Button type="submit" variant="primary" fullWidth loading={signupMutation.isPending}>
              Create owner account
            </Button>
          </form>

          <p
            style={{
              margin: 0,
              fontSize: "var(--text-ui)",
              color: "var(--fg-secondary)",
              textAlign: "center",
            }}
          >
            Already have an account?{" "}
            <Link to="/login" style={{ fontWeight: 700 }}>
              Sign in
            </Link>
          </p>
        </>
      )}
    </AuthLayout>
  );
}
