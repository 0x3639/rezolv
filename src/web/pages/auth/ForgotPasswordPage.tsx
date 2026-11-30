// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation } from "@tanstack/react-query";
import { useId, useState, type FormEvent, type ReactElement } from "react";
import { Link } from "react-router";
import { Button } from "../../components/ui";
import { api } from "../../lib";
import type { OkResponse } from "../../types/api";
import { AuthLayout, useAuthConfig } from "./AuthLayout";
import { TurnstileWidget } from "./TurnstileWidget";

export function ForgotPasswordPage(): ReactElement {
  const emailId = useId();
  const [email, setEmail] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);
  const [turnstileReset, setTurnstileReset] = useState(0);
  const [formError, setFormError] = useState<string | null>(null);

  const configQuery = useAuthConfig();
  const turnstileSiteKey = configQuery.data?.turnstileSiteKey ?? null;

  const forgotMutation = useMutation({
    mutationFn: (payload: { readonly email: string; readonly turnstileToken?: string }) =>
      api<OkResponse>("/api/auth/forgot-password", {
        method: "POST",
        body: payload,
        skipUnauthEvent: true,
      }),
    onSuccess: () => {
      setSubmitted(true);
      setFormError(null);
    },
    onError: (err: unknown) => {
      setTurnstileToken(null);
      setTurnstileReset((prev) => prev + 1);
      setFormError(err instanceof Error ? err.message : "Could not process password reset.");
    },
  });

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    setFormError(null);

    const trimmedEmail = email.trim();
    if (trimmedEmail.length === 0) {
      setFormError("Enter your email address.");
      return;
    }

    if (turnstileSiteKey && !turnstileToken) {
      setFormError("Complete the verification challenge before continuing.");
      return;
    }

    forgotMutation.mutate({
      email: trimmedEmail,
      ...(turnstileToken ? { turnstileToken } : {}),
    });
  };

  return (
    <AuthLayout
      title="Reset your password"
      subtitle="Enter your email address and we will send a time-limited reset link."
    >
      {submitted ? (
        <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          <div className="banner banner--green" role="status">
            <span>
              If an account matches that email address, we have sent a password reset link. Check
              your inbox — links expire after 30 minutes.
            </span>
          </div>
          <Button asChild variant="primary" fullWidth>
            <Link to="/login">Back to sign in</Link>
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

            <TurnstileWidget
              siteKey={turnstileSiteKey}
              action="forgot_password"
              resetSignal={turnstileReset}
              onToken={setTurnstileToken}
              onError={(msg) => setFormError(msg)}
            />

            <Button type="submit" variant="primary" fullWidth loading={forgotMutation.isPending}>
              Send reset link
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
            Remembered your password?{" "}
            <Link to="/login" style={{ fontWeight: 700 }}>
              Back to sign in
            </Link>
          </p>
        </>
      )}
    </AuthLayout>
  );
}
