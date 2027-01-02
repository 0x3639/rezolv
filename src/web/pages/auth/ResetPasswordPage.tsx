// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useState, type ReactElement } from "react";
import { useNavigate } from "react-router";
import { TextField } from "../../components/ui/Field";
import { useAppMutation } from "../../hooks/useAppMutation";
import { api } from "../../lib/api";
import type { OkResponse } from "../../types/api";
import {
  AuthForm,
  AuthLayout,
  AuthNotice,
  NewPasswordField,
  passwordLengthError,
  SignInPrompt,
  useUrlToken,
} from "./AuthLayout";

export function ResetPasswordPage(): ReactElement {
  const navigate = useNavigate();
  const token = useUrlToken();
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");

  const reset = useAppMutation({
    mutationFn: () =>
      api<OkResponse>("/api/auth/reset-password", {
        method: "POST",
        body: { token, password },
        skipUnauthEvent: true,
      }),
    onSuccess: () => void navigate("/login", { replace: true }),
    success: "Password updated. Sign in with your new password.",
    errorToast: false,
    errorFallback: "Could not reset password.",
  });

  const handleSubmit = (): void => {
    const problem =
      passwordLengthError(password) || (password !== confirmPassword && "Passwords do not match.");
    if (problem) {
      reset.setFormError(problem);
    } else {
      reset.mutate();
    }
  };

  return (
    <AuthLayout
      title="Choose a new password"
      subtitle="Updating your password will invalidate all other active sessions."
    >
      {token.length === 0 ? (
        <AuthNotice
          tone="red"
          role="alert"
          linkTo="/forgot-password"
          linkLabel="Request a new reset link"
        >
          This password reset link is missing a token or has expired.
        </AuthNotice>
      ) : (
        <>
          <AuthForm
            error={reset.formError}
            submitLabel="Update password"
            busy={reset.isPending}
            onSubmit={handleSubmit}
          >
            <NewPasswordField
              id="reset-password"
              label="New password"
              value={password}
              onChange={setPassword}
            />
            <TextField
              id="reset-confirm-password"
              label="Confirm new password"
              name="confirmPassword"
              type="password"
              autoComplete="new-password"
              value={confirmPassword}
              onChange={setConfirmPassword}
              required
            />
          </AuthForm>

          <SignInPrompt linkLabel="Back to sign in" />
        </>
      )}
    </AuthLayout>
  );
}
