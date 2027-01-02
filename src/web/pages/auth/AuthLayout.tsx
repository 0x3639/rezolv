// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import { Lock, Mail, ShieldCheck } from "lucide-react";
import {
  useEffect,
  useState,
  type ComponentProps,
  type CSSProperties,
  type ReactElement,
  type ReactNode,
  type SubmitEventHandler,
} from "react";
import { Link, useLocation } from "react-router";
import { Banner } from "../../components/ui/Banner";
import { Button } from "../../components/ui/Button";
import { FormError, TextField } from "../../components/ui/Field";
import { ThemeToggle } from "../../components/ui/ThemeToggle";
import { api } from "../../lib/api";
import type { AuthConfigResponse } from "../../types/api";
import { TurnstileWidget } from "./TurnstileWidget";

const MIN_PASSWORD_LENGTH = 12;
const MAX_PASSWORD_LENGTH = 128;

export function passwordLengthError(password: string): string | null {
  return password.length < MIN_PASSWORD_LENGTH || password.length > MAX_PASSWORD_LENGTH
    ? `Password must be between ${MIN_PASSWORD_LENGTH} and ${MAX_PASSWORD_LENGTH} characters.`
    : null;
}

export const authConfigKey = ["auth-config"] as const;

export function useAuthConfig(): UseQueryResult<AuthConfigResponse> {
  return useQuery({
    queryKey: authConfigKey,
    queryFn: ({ signal }) => api<AuthConfigResponse>("/api/auth/config", { signal }),
    staleTime: 5 * 60_000,
  });
}

/**
 * Reads `?token=` once and immediately scrubs it from the address bar, so the secret does not
 * persist in browser history (Spec 03 §2.1).
 */
export function useUrlToken(): string {
  const { pathname, search } = useLocation();
  const [token] = useState(() => new URLSearchParams(search).get("token")?.trim() ?? "");
  useEffect(() => {
    if (token) {
      window.history.replaceState(null, "", pathname);
    }
  }, [pathname, token]);
  return token;
}

interface TurnstileState {
  /** Request fields proving the challenge was solved; empty when the deployment has none. */
  readonly payload: { readonly turnstileToken?: string };
  /** The deployment requires a challenge that is not solved yet. */
  readonly unsolved: boolean;
  /** Tokens are single-use: ask for a new one after a failed request. */
  readonly reset: () => void;
  readonly widget: ReactElement;
}

export function useTurnstile(action: string, onError: (message: string) => void): TurnstileState {
  const siteKey = useAuthConfig().data?.turnstileSiteKey;
  const [token, setToken] = useState<string | null>(null);
  const [resetSignal, setResetSignal] = useState(0);
  return {
    payload: token ? { turnstileToken: token } : {},
    unsolved: Boolean(siteKey && !token),
    reset: () => {
      setToken(null);
      setResetSignal((prev) => prev + 1);
    },
    widget: (
      <TurnstileWidget
        siteKey={siteKey}
        action={action}
        resetSignal={resetSignal}
        onToken={setToken}
        onError={onError}
      />
    ),
  };
}

/** Form with its error banner above and one full-width submit button below the fields. */
export function AuthForm({
  error,
  submitLabel,
  busy,
  onSubmit,
  children,
}: {
  readonly error: string | null;
  readonly submitLabel: string;
  readonly busy: boolean;
  readonly onSubmit: () => void;
  readonly children: ReactNode;
}): ReactElement {
  const handleSubmit: SubmitEventHandler<HTMLFormElement> = (event) => {
    event.preventDefault();
    onSubmit();
  };
  return (
    <>
      <FormError message={error} />
      <form onSubmit={handleSubmit} noValidate className="stack" style={{ gap: "14px" }}>
        {children}
        <Button type="submit" variant="primary" fullWidth loading={busy}>
          {submitLabel}
        </Button>
      </form>
    </>
  );
}

export function NewPasswordField({
  label = "Password",
  ...props
}: Pick<ComponentProps<typeof TextField>, "id" | "value" | "onChange"> & {
  readonly label?: string;
}): ReactElement {
  return (
    <TextField
      label={label}
      name="password"
      type="password"
      autoComplete="new-password"
      minLength={MIN_PASSWORD_LENGTH}
      maxLength={MAX_PASSWORD_LENGTH}
      hint="Use 12 to 128 characters."
      required
      {...props}
    />
  );
}

/** A message that replaces the form, with the one link that leads on from there. */
export function AuthNotice({
  linkTo,
  linkLabel,
  ...banner
}: ComponentProps<typeof Banner> & {
  readonly linkTo: string;
  readonly linkLabel: string;
}): ReactElement {
  return (
    <div className="stack" style={{ gap: "16px" }}>
      <Banner {...banner} />
      <Button asChild variant="primary" fullWidth>
        <Link to={linkTo}>{linkLabel}</Link>
      </Button>
    </div>
  );
}

/** "Prompt? Link" line below the form that leads back to the login page. */
export function SignInPrompt({
  prompt,
  linkLabel,
}: {
  readonly prompt?: string;
  readonly linkLabel: string;
}): ReactElement {
  return (
    <p className="body-copy" style={{ margin: 0, textAlign: "center" }}>
      {prompt}{" "}
      <Link to="/login" className="strong">
        {linkLabel}
      </Link>
    </p>
  );
}

const HIGHLIGHTS = [
  {
    Icon: Lock,
    text: "AES-256-GCM Field-Level Encryption with encrypted blind-token search",
  },
  {
    Icon: ShieldCheck,
    text: "Single Mode locks public signups atomically after owner bootstrap",
  },
  {
    Icon: Mail,
    text: "Native Cloudflare Email Routing & pluggable HTTP mail delivery",
  },
] as const;

const LOGO_STYLE: CSSProperties = {
  display: "inline-flex",
  alignItems: "center",
  justifyContent: "center",
  width: "28px",
  height: "28px",
  borderRadius: "var(--radius-sm)",
  backgroundColor: "var(--rail-bg)",
  color: "#ffffff",
  fontWeight: 900,
  fontSize: "0.875rem",
};

interface AuthLayoutProps {
  readonly title: string;
  readonly subtitle: string;
  readonly children: ReactNode;
}

export function AuthLayout({ title, subtitle, children }: AuthLayoutProps): ReactElement {
  return (
    <div className="auth-layout">
      <main className="auth-panel">
        <div className="auth-form-stack">
          <div className="row row--between" style={{ marginBottom: "8px" }}>
            <div className="row">
              <span aria-hidden="true" style={LOGO_STYLE}>
                R
              </span>
              <span style={{ fontWeight: 900, fontSize: "1rem", letterSpacing: "-0.015em" }}>
                Rezolv
              </span>
            </div>
            <ThemeToggle />
          </div>

          <header className="stack" style={{ gap: "6px" }}>
            <h1 className="auth-title">{title}</h1>
            <p className="page-subtitle">{subtitle}</p>
          </header>

          {children}
        </div>
      </main>

      <aside className="auth-aside" aria-label="About Rezolv">
        <div className="stack" style={{ maxWidth: "420px", gap: "20px" }}>
          <h2
            style={{
              fontSize: "var(--text-page-title)",
              fontWeight: 900,
              lineHeight: 1.2,
              letterSpacing: "-0.02em",
            }}
          >
            Self-hosted email support built for Cloudflare Workers.
          </h2>
          <p style={{ color: "var(--rail-fg-muted)", fontSize: "var(--text-body-lg)" }}>
            Fast triage, transparent SLA tracking, and mandatory Field-Level Encryption under your
            own domain.
          </p>
          <ul
            className="stack"
            style={{
              listStyle: "none",
              margin: 0,
              padding: 0,
              color: "var(--rail-fg)",
              fontSize: "var(--text-ui)",
            }}
          >
            {HIGHLIGHTS.map(({ Icon, text }) => (
              <li key={text} style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                <Icon size={16} aria-hidden="true" style={{ flexShrink: 0 }} />
                <span>{text}</span>
              </li>
            ))}
          </ul>
        </div>
      </aside>
    </div>
  );
}
