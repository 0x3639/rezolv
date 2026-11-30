// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation } from "@tanstack/react-query";
import { useEffect, useId, useState, type FormEvent, type ReactElement } from "react";
import { Link, useLocation, useNavigate } from "react-router";
import { Button } from "../../components/ui";
import { api } from "../../lib";
import { useToast } from "../../providers";
import type { OkResponse } from "../../types/api";
import { AuthLayout } from "./AuthLayout";

const MIN_PASSWORD_LENGTH = 12;
const MAX_PASSWORD_LENGTH = 128;

function extractQueryToken(routerSearch: string): string {
  const fromRouter = new URLSearchParams(routerSearch).get("token")?.trim();
  if (fromRouter) {
    return fromRouter;
  }
  if (typeof window !== "undefined") {
    return new URLSearchParams(window.location.search).get("token")?.trim() ?? "";
  }
  return "";
}

export function ResetPasswordPage(): ReactElement {
  const location = useLocation();
  const navigate = useNavigate();
  const toast = useToast();

  const passwordId = useId();
  const confirmId = useId();
  const passwordHintId = useId();

  const [token] = useState<string>(() => extractQueryToken(location.search));
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  // Immediately scrub `?token=` from browser history on mount (Spec 03 §2.1).
  useEffect(() => {
    if (typeof window === "undefined") {
      return;
    }
    if (
      new URLSearchParams(location.search).has("token") ||
      new URLSearchParams(window.location.search).has("token")
    ) {
      window.history.replaceState(null, "", "/reset-password");
    }
  }, [location.search]);

  const resetMutation = useMutation({
    mutationFn: (payload: { readonly token: string; readonly password: string }) =>
      api<OkResponse>("/api/auth/reset-password", {
        method: "POST",
        body: payload,
        skipUnauthEvent: true,
      }),
    onSuccess: () => {
      toast.success("Password updated. Sign in with your new password.");
      navigate("/login", { replace: true });
    },
    onError: (err: unknown) => {
      setFormError(err instanceof Error ? err.message : "Could not reset password.");
    },
  });

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    setFormError(null);

    if (password.length < MIN_PASSWORD_LENGTH || password.length > MAX_PASSWORD_LENGTH) {
      setFormError(
        `Password must be between ${MIN_PASSWORD_LENGTH} and ${MAX_PASSWORD_LENGTH} characters.`,
      );
      return;
    }
    if (password !== confirmPassword) {
      setFormError("Passwords do not match.");
      return;
    }

    resetMutation.mutate({ token, password });
  };

  return (
    <AuthLayout
      title="Choose a new password"
      subtitle="Updating your password will invalidate all other active sessions."
    >
      {token.length === 0 ? (
        <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          <div className="banner banner--red" role="alert">
            <span>This password reset link is missing a token or has expired.</span>
          </div>
          <Button asChild variant="primary" fullWidth>
            <Link to="/forgot-password">Request a new reset link</Link>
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
              <label className="field-label" htmlFor={passwordId}>
                New password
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
              <label className="field-label" htmlFor={confirmId}>
                Confirm new password
              </label>
              <input
                id={confirmId}
                name="confirmPassword"
                type="password"
                autoComplete="new-password"
                className="input"
                minLength={MIN_PASSWORD_LENGTH}
                maxLength={MAX_PASSWORD_LENGTH}
                value={confirmPassword}
                onChange={(event) => setConfirmPassword(event.target.value)}
                required
              />
            </div>

            <Button type="submit" variant="primary" fullWidth loading={resetMutation.isPending}>
              Update password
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
            <Link to="/login" style={{ fontWeight: 700 }}>
              Back to sign in
            </Link>
          </p>
        </>
      )}
    </AuthLayout>
  );
}
