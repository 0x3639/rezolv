// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQueryClient } from "@tanstack/react-query";
import { Lock } from "lucide-react";
import { useState, type ReactElement } from "react";
import { Navigate, useNavigate } from "react-router";
import { QueryError } from "../../components/ui/ErrorState";
import { TextField } from "../../components/ui/Field";
import { SkeletonLines } from "../../components/ui/Skeleton";
import { useAppMutation } from "../../hooks/useAppMutation";
import { api } from "../../lib/api";
import { useAuth } from "../../providers/AuthProvider";
import type { SignupResponse } from "../../types/api";
import {
  authConfigKey,
  AuthForm,
  AuthLayout,
  AuthNotice,
  NewPasswordField,
  passwordLengthError,
  SignInPrompt,
  useAuthConfig,
  useTurnstile,
} from "./AuthLayout";

interface SignupBody {
  readonly name: string;
  readonly email: string;
  readonly password: string;
  readonly workspaceName: string;
  readonly supportEmail?: string;
  readonly bootstrapToken?: string;
  readonly turnstileToken?: string;
}

export function SignupPage(): ReactElement {
  const auth = useAuth();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [workspaceName, setWorkspaceName] = useState("");
  const [supportEmail, setSupportEmail] = useState("");
  const [bootstrapToken, setBootstrapToken] = useState("");
  const [completedSignup, setCompletedSignup] = useState(false);

  const configQuery = useAuthConfig();
  const config = configQuery.data;

  const signup = useAppMutation({
    mutationFn: (body: SignupBody) =>
      api<SignupResponse>("/api/auth/signup", { method: "POST", body, skipUnauthEvent: true }),
    onSuccess: async () => {
      setCompletedSignup(true);
      await auth.completeAuthTransition();
      void queryClient.invalidateQueries({ queryKey: authConfigKey });
      navigate("/setup", { replace: true });
    },
    success: "Workspace initialized. Welcome to Rezolv.",
    onError: () => turnstile.reset(),
    errorToast: false,
    errorFallback: "Could not create owner account.",
  });
  const turnstile = useTurnstile("signup", signup.setFormError);

  if (auth.status === "authenticated") {
    return <Navigate to={completedSignup ? "/setup" : "/inbox"} replace />;
  }

  const canSignup = Boolean(config && (!config.bootstrapped || config.allowSignups));
  const defaultDomain = config?.allowedInboxDomains[0] ?? "rezolv.help";

  const handleSubmit = (): void => {
    const body = {
      name: name.trim(),
      email: email.trim(),
      password,
      workspaceName: workspaceName.trim(),
      supportEmail: supportEmail.trim() || undefined,
      bootstrapToken: bootstrapToken.trim() || undefined,
    };
    const problem =
      (!body.name && "Enter your full name.") ||
      (!body.email && "Enter your email address.") ||
      passwordLengthError(password) ||
      (!body.workspaceName && "Enter a workspace name.") ||
      (config?.bootstrapTokenRequired &&
        !body.bootstrapToken &&
        "A bootstrap token is required to initialize this workspace.") ||
      (turnstile.unsolved && "Complete the verification challenge before creating your account.");
    if (problem) {
      signup.setFormError(problem);
    } else {
      signup.mutate({ ...body, ...turnstile.payload });
    }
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
        <QueryError title="Could not load signup status" query={configQuery} />
      ) : !canSignup ? (
        <AuthNotice
          tone="neutral"
          role="status"
          icon={Lock}
          linkTo="/login"
          linkLabel="Sign in to Rezolv"
        >
          Single Mode is locked after initial owner bootstrap. Sign in with an existing account or
          ask your workspace administrator for an invitation link.
        </AuthNotice>
      ) : (
        <>
          <AuthForm
            error={signup.formError}
            submitLabel="Create owner account"
            busy={signup.isPending}
            onSubmit={handleSubmit}
          >
            <TextField
              id="signup-name"
              label="Full name"
              name="name"
              autoComplete="name"
              placeholder="Alex Morgan"
              value={name}
              onChange={setName}
              required
            />
            <TextField
              id="signup-email"
              label="Owner email"
              name="email"
              type="email"
              autoComplete="email"
              placeholder={`owner@${defaultDomain}`}
              value={email}
              onChange={setEmail}
              required
            />
            <NewPasswordField id="signup-password" value={password} onChange={setPassword} />
            <TextField
              id="signup-workspace"
              label="Workspace name"
              name="workspaceName"
              autoComplete="organization"
              placeholder="Acme Support"
              value={workspaceName}
              onChange={setWorkspaceName}
              required
            />
            <TextField
              id="signup-support-email"
              label="Default support address (optional)"
              name="supportEmail"
              type="email"
              placeholder={`support@${defaultDomain}`}
              value={supportEmail}
              onChange={setSupportEmail}
            />
            {!config?.bootstrapped ? (
              <TextField
                id="signup-bootstrap-token"
                label={
                  config?.bootstrapTokenRequired ? "Bootstrap token" : "Bootstrap token (optional)"
                }
                name="bootstrapToken"
                type="password"
                autoComplete="off"
                value={bootstrapToken}
                onChange={setBootstrapToken}
                required={config?.bootstrapTokenRequired}
              />
            ) : null}
            {turnstile.widget}
          </AuthForm>

          <SignInPrompt prompt="Already have an account?" linkLabel="Sign in" />
        </>
      )}
    </AuthLayout>
  );
}
