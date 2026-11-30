// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, LogOut } from "lucide-react";
import { useEffect, useId, useState, type FormEvent, type ReactElement } from "react";
import { Link, useLocation, useNavigate } from "react-router";
import { Badge, Button, ErrorState, SkeletonLines } from "../../components/ui";
import {
  api,
  ApiError,
  encodePathSegment,
  PENDING_INVITE_TOKEN_KEY,
  safeSessionStorage,
} from "../../lib";
import { useAuth, useToast } from "../../providers";
import type { AcceptInvitationResponse, InvitationPreviewResponse } from "../../types/api";
import { AuthLayout } from "./AuthLayout";

const MIN_PASSWORD_LENGTH = 12;
const MAX_PASSWORD_LENGTH = 128;

function resolveInitialInviteToken(routerSearch: string): string {
  const fromRouter = new URLSearchParams(routerSearch).get("token")?.trim();
  if (fromRouter) {
    return fromRouter;
  }
  if (typeof window !== "undefined") {
    const fromWindow = new URLSearchParams(window.location.search).get("token")?.trim();
    if (fromWindow) {
      return fromWindow;
    }
  }
  return safeSessionStorage.getItem(PENDING_INVITE_TOKEN_KEY)?.trim() ?? "";
}

/**
 * Mirrors server `maskEmail` (`src/routes/auth.ts`) to detect wrong-account sign-in client-side
 * without exposing raw invited PII.
 */
function maskEmailForComparison(email: string): string {
  const normalized = email.trim().normalize("NFKC").toLowerCase();
  const atIndex = normalized.indexOf("@");
  if (atIndex <= 0) {
    return "***";
  }
  const local = normalized.slice(0, atIndex);
  const domain = normalized.slice(atIndex + 1);
  const maskedLocal =
    local.length <= 1
      ? "*"
      : local.length === 2
        ? `${local[0]}***`
        : `${local[0]}***${local[local.length - 1]}`;
  const domainParts = domain.split(".");
  if (domainParts.length < 2) {
    return `${maskedLocal}@***`;
  }
  const firstLabel = domainParts[0] ?? "";
  const tld = domainParts.slice(1).join(".");
  const maskedDomainHead = firstLabel.length > 0 ? `${firstLabel[0]}***` : "***";
  return `${maskedLocal}@${maskedDomainHead}.${tld}`;
}

export function AcceptInvitePage(): ReactElement {
  const auth = useAuth();
  const toast = useToast();
  const location = useLocation();
  const navigate = useNavigate();

  const nameId = useId();
  const passwordId = useId();
  const passwordHintId = useId();

  const [token] = useState<string>(() => resolveInitialInviteToken(location.search));
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [accountExistsPrompt, setAccountExistsPrompt] = useState(false);
  const [wrongAccountDetected, setWrongAccountDetected] = useState(false);
  const [signingOut, setSigningOut] = useState(false);

  // Immediately scrub `?token=` from URL via replaceState so secret tokens do not persist in history.
  useEffect(() => {
    if (typeof window === "undefined") {
      return;
    }
    if (
      new URLSearchParams(location.search).has("token") ||
      new URLSearchParams(window.location.search).has("token")
    ) {
      const cleanPath = location.pathname || "/accept-invite";
      window.history.replaceState(null, "", cleanPath);
    }
  }, [location.pathname, location.search]);

  const previewQuery = useQuery({
    queryKey: ["invitation-preview", token],
    queryFn: ({ signal }) =>
      api<InvitationPreviewResponse>(`/api/auth/invitations/${encodePathSegment(token)}`, {
        signal,
        skipUnauthEvent: true,
      }),
    enabled: token.length > 0,
    retry: false,
  });

  const acceptMutation = useMutation({
    mutationFn: (payload: {
      readonly token: string;
      readonly name?: string;
      readonly password?: string;
    }) =>
      api<AcceptInvitationResponse>("/api/auth/accept-invitation", {
        method: "POST",
        body: payload,
        skipUnauthEvent: true,
      }),
    onSuccess: async (data) => {
      await auth.completeAuthTransition();
      toast.success(`Joined ${data.organization.name}.`);
      navigate("/inbox", { replace: true });
    },
    onError: (err: unknown) => {
      if (err instanceof ApiError) {
        if (err.code === "account_exists") {
          setAccountExistsPrompt(true);
          setFormError(err.message);
          return;
        }
        if (err.details?.reason === "wrong_account") {
          setWrongAccountDetected(true);
          setFormError(null);
          return;
        }
      }
      setFormError(err instanceof Error ? err.message : "Could not accept invitation.");
    },
  });

  const handleStashAndSignIn = (): void => {
    if (token.length > 0) {
      safeSessionStorage.setItem(PENDING_INVITE_TOKEN_KEY, token);
    }
    navigate("/login?next=/accept-invite", { replace: true });
  };

  const handleSignOutAndSwitch = async (): Promise<void> => {
    if (signingOut) {
      return;
    }
    setSigningOut(true);
    try {
      // Logout purges all client state (including PENDING_INVITE_TOKEN_KEY), so stash right after!
      await auth.logout();
      if (token.length > 0) {
        safeSessionStorage.setItem(PENDING_INVITE_TOKEN_KEY, token);
      }
      navigate("/login?next=/accept-invite", { replace: true });
    } finally {
      setSigningOut(false);
    }
  };

  const handleNewAccountSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    setFormError(null);
    setAccountExistsPrompt(false);

    const trimmedName = name.trim();
    if (trimmedName.length === 0) {
      setFormError("Enter your full name.");
      return;
    }
    if (password.length < MIN_PASSWORD_LENGTH || password.length > MAX_PASSWORD_LENGTH) {
      setFormError(
        `Password must be between ${MIN_PASSWORD_LENGTH} and ${MAX_PASSWORD_LENGTH} characters.`,
      );
      return;
    }

    acceptMutation.mutate({
      token,
      name: trimmedName,
      password,
    });
  };

  const preview = previewQuery.data;
  const isSignedIn = auth.status === "authenticated" && auth.session !== null;
  const isWrongAccount =
    isSignedIn &&
    preview !== undefined &&
    (wrongAccountDetected ||
      maskEmailForComparison(auth.session.user.email) !== preview.maskedEmail);

  return (
    <AuthLayout
      title="Accept workspace invitation"
      subtitle={
        preview
          ? `Join ${preview.organizationName} as ${preview.role}.`
          : "Verify your invitation to join your team on Rezolv."
      }
    >
      {token.length === 0 ? (
        <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          <div className="banner banner--red" role="alert">
            <span>
              This invitation link is missing a token. Ask your administrator for a new invite.
            </span>
          </div>
          <Button asChild variant="primary" fullWidth>
            <Link to="/login">Go to sign in</Link>
          </Button>
        </div>
      ) : previewQuery.isLoading || auth.status === "loading" ? (
        <SkeletonLines lines={4} />
      ) : previewQuery.isError || !preview ? (
        <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          <ErrorState
            title="Invitation not found"
            error={previewQuery.error}
            onRetry={() => void previewQuery.refetch()}
          />
          <Button asChild variant="secondary" fullWidth>
            <Link to="/login">Back to sign in</Link>
          </Button>
        </div>
      ) : preview.accepted ? (
        <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          <div className="banner banner--green" role="status">
            <span>This invitation has already been accepted.</span>
          </div>
          <Button asChild variant="primary" fullWidth>
            <Link to="/login">Sign in to Rezolv</Link>
          </Button>
        </div>
      ) : preview.expired ? (
        <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          <div className="banner banner--amber" role="status">
            <span>
              This invitation has expired. Ask your workspace administrator to send a new link.
            </span>
          </div>
          <Button asChild variant="primary" fullWidth>
            <Link to="/login">Back to sign in</Link>
          </Button>
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
          <div
            className="card card--surface"
            style={{ display: "flex", flexDirection: "column", gap: "8px" }}
          >
            <div
              style={{
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: "8px",
              }}
            >
              <strong>{preview.organizationName}</strong>
              <Badge tone="blue">{preview.role}</Badge>
            </div>
            <div style={{ fontSize: "var(--text-ui)", color: "var(--fg-secondary)" }}>
              Invited email: <code>{preview.maskedEmail}</code>
            </div>
          </div>

          {formError ? (
            <div className="banner banner--red" role="alert">
              <span>{formError}</span>
            </div>
          ) : null}

          {isWrongAccount && auth.session ? (
            /* State (c): Signed in with a different account */
            <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <div className="banner banner--amber" role="alert">
                <div style={{ display: "flex", alignItems: "flex-start", gap: "8px" }}>
                  <AlertTriangle
                    size={16}
                    aria-hidden="true"
                    style={{ flexShrink: 0, marginTop: "2px" }}
                  />
                  <span>
                    You are currently signed in as <strong>{auth.session.user.email}</strong>, which
                    does not match this invitation (<code>{preview.maskedEmail}</code>). Sign out to
                    continue with the invited account.
                  </span>
                </div>
              </div>
              <Button
                variant="primary"
                fullWidth
                loading={signingOut}
                onClick={() => void handleSignOutAndSwitch()}
              >
                <LogOut size={15} aria-hidden="true" />
                Sign out and switch account
              </Button>
            </div>
          ) : isSignedIn && auth.session ? (
            /* State (b): Signed in with matching account — one-click accept */
            <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <div className="banner banner--blue" role="status">
                <div style={{ display: "flex", alignItems: "flex-start", gap: "8px" }}>
                  <CheckCircle2
                    size={16}
                    aria-hidden="true"
                    style={{ flexShrink: 0, marginTop: "2px" }}
                  />
                  <span>
                    Signed in as <strong>{auth.session.user.email}</strong>. Accept this invitation
                    to join {preview.organizationName}.
                  </span>
                </div>
              </div>
              <Button
                variant="primary"
                fullWidth
                loading={acceptMutation.isPending}
                onClick={() => acceptMutation.mutate({ token })}
              >
                Accept invitation
              </Button>
              <Button
                variant="ghost"
                fullWidth
                loading={signingOut}
                onClick={() => void handleSignOutAndSwitch()}
              >
                Not your account? Sign out
              </Button>
            </div>
          ) : (
            /* State (a): Signed out — new user signup form (or sign-in redirect for existing user) */
            <>
              {accountExistsPrompt ? (
                <Button variant="primary" fullWidth onClick={handleStashAndSignIn}>
                  Sign in to accept invitation
                </Button>
              ) : null}

              <form
                onSubmit={handleNewAccountSubmit}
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

                <Button
                  type="submit"
                  variant="primary"
                  fullWidth
                  loading={acceptMutation.isPending}
                >
                  Create account and join
                </Button>
              </form>

              <Button variant="ghost" fullWidth onClick={handleStashAndSignIn}>
                Already have an account? Sign in to accept
              </Button>
            </>
          )}
        </div>
      )}
    </AuthLayout>
  );
}
