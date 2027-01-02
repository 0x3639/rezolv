// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useState, type ReactElement } from "react";
import { TextField } from "../../components/ui/Field";
import { useAppMutation } from "../../hooks/useAppMutation";
import { api } from "../../lib/api";
import type { OkResponse } from "../../types/api";
import { AuthForm, AuthLayout, AuthNotice, SignInPrompt, useTurnstile } from "./AuthLayout";

export function ForgotPasswordPage(): ReactElement {
  const [email, setEmail] = useState("");

  const requestLink = useAppMutation({
    mutationFn: (body: { email: string; turnstileToken?: string }) =>
      api<OkResponse>("/api/auth/forgot-password", {
        method: "POST",
        body,
        skipUnauthEvent: true,
      }),
    onError: () => turnstile.reset(),
    errorToast: false,
    errorFallback: "Could not process password reset.",
  });
  const turnstile = useTurnstile("forgot_password", requestLink.setFormError);

  const handleSubmit = (): void => {
    const trimmedEmail = email.trim();
    if (trimmedEmail.length === 0) {
      requestLink.setFormError("Enter your email address.");
    } else if (turnstile.unsolved) {
      requestLink.setFormError("Complete the verification challenge before continuing.");
    } else {
      requestLink.mutate({ email: trimmedEmail, ...turnstile.payload });
    }
  };

  return (
    <AuthLayout
      title="Reset your password"
      subtitle="Enter your email address and we will send a time-limited reset link."
    >
      {requestLink.isSuccess ? (
        <AuthNotice tone="green" role="status" linkTo="/login" linkLabel="Back to sign in">
          If an account matches that email address, we have sent a password reset link. Check your
          inbox — links expire after 30 minutes.
        </AuthNotice>
      ) : (
        <>
          <AuthForm
            error={requestLink.formError}
            submitLabel="Send reset link"
            busy={requestLink.isPending}
            onSubmit={handleSubmit}
          >
            <TextField
              id="forgot-email"
              label="Email address"
              name="email"
              type="email"
              autoComplete="email"
              placeholder="you@rezolv.help"
              value={email}
              onChange={setEmail}
              required
            />
            {turnstile.widget}
          </AuthForm>

          <SignInPrompt prompt="Remembered your password?" linkLabel="Back to sign in" />
        </>
      )}
    </AuthLayout>
  );
}
