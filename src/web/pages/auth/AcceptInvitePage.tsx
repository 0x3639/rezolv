// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, LogOut } from "lucide-react";
import { useState, type ReactElement } from "react";
import { Link, useNavigate } from "react-router";
import { Badge } from "../../components/ui/Badge";
import { Banner } from "../../components/ui/Banner";
import { Button } from "../../components/ui/Button";
import { QueryError } from "../../components/ui/ErrorState";
import { FormError, TextField } from "../../components/ui/Field";
import { SkeletonLines } from "../../components/ui/Skeleton";
import { useAppMutation } from "../../hooks/useAppMutation";
import { api, ApiError, encodePathSegment } from "../../lib/api";
import { PENDING_INVITE_TOKEN_KEY, safeSessionStorage } from "../../lib/safeStorage";
import { useAuth } from "../../providers/AuthProvider";
import type { AcceptInvitationResponse, InvitationPreviewResponse } from "../../types/api";
import {
  AuthForm,
  AuthLayout,
  AuthNotice,
  NewPasswordField,
  passwordLengthError,
  useUrlToken,
} from "./AuthLayout";

const SIGN_IN_PATH = "/login?next=/accept-invite";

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
  const [firstLabel = "", ...tld] = normalized.slice(atIndex + 1).split(".");
  const maskedLocal =
    local.length <= 1 ? "*" : `${local[0]}***${local.length > 2 ? local[local.length - 1] : ""}`;
  const maskedDomain = tld.length === 0 ? "***" : `${firstLabel.slice(0, 1)}***.${tld.join(".")}`;
  return `${maskedLocal}@${maskedDomain}`;
}

interface AcceptBody {
  readonly token: string;
  readonly name?: string;
  readonly password?: string;
}

/** The invitation is valid: accept it as the signed-in user, switch account or sign up. */
function PendingInvitation({
  token,
  preview,
}: {
  readonly token: string;
  readonly preview: InvitationPreviewResponse;
}): ReactElement {
  const { session, completeAuthTransition, logout } = useAuth();
  const navigate = useNavigate();
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");

  const accept = useAppMutation({
    mutationFn: (body: AcceptBody) =>
      api<AcceptInvitationResponse>("/api/auth/accept-invitation", {
        method: "POST",
        body,
        skipUnauthEvent: true,
      }),
    onSuccess: async () => {
      await completeAuthTransition();
      navigate("/inbox", { replace: true });
    },
    success: ({ organization }) => `Joined ${organization.name}.`,
    errorToast: false,
    errorFallback: "Could not accept invitation.",
  });

  // Signing in or out replaces the client state, so the invitation is stashed for the way back.
  const goToSignIn = (): void => {
    safeSessionStorage.setItem(PENDING_INVITE_TOKEN_KEY, token);
    navigate(SIGN_IN_PATH, { replace: true });
  };

  const signOut = useAppMutation({ mutationFn: logout, onSuccess: goToSignIn });

  const acceptError = accept.error instanceof ApiError ? accept.error : null;
  const rejectedAccount = acceptError?.details?.reason === "wrong_account";
  const formError = <FormError message={rejectedAccount ? null : accept.formError} />;

  if (!session) {
    const handleSubmit = (): void => {
      const problem = (!name.trim() && "Enter your full name.") || passwordLengthError(password);
      if (problem) {
        accept.setFormError(problem);
      } else {
        accept.mutate({ token, name: name.trim(), password });
      }
    };
    return (
      <>
        {formError}
        {acceptError?.code === "account_exists" ? (
          <Button variant="primary" fullWidth onClick={goToSignIn}>
            Sign in to accept invitation
          </Button>
        ) : null}

        <AuthForm
          error={null}
          submitLabel="Create account and join"
          busy={accept.isPending}
          onSubmit={handleSubmit}
        >
          <TextField
            id="invite-name"
            label="Full name"
            name="name"
            autoComplete="name"
            placeholder="Alex Morgan"
            value={name}
            onChange={setName}
            required
          />
          <NewPasswordField id="invite-password" value={password} onChange={setPassword} />
        </AuthForm>

        <Button variant="ghost" fullWidth onClick={goToSignIn}>
          Already have an account? Sign in to accept
        </Button>
      </>
    );
  }

  const { email } = session.user;
  if (rejectedAccount || maskEmailForComparison(email) !== preview.maskedEmail) {
    return (
      <div className="stack">
        <Banner tone="amber" role="alert" icon={AlertTriangle}>
          You are currently signed in as <strong>{email}</strong>, which does not match this
          invitation (<code>{preview.maskedEmail}</code>). Sign out to continue with the invited
          account.
        </Banner>
        <Button
          variant="primary"
          fullWidth
          loading={signOut.isPending}
          onClick={() => signOut.mutate()}
        >
          <LogOut size={15} aria-hidden="true" />
          Sign out and switch account
        </Button>
      </div>
    );
  }

  return (
    <>
      {formError}
      <div className="stack">
        <Banner tone="blue" role="status" icon={CheckCircle2}>
          Signed in as <strong>{email}</strong>. Accept this invitation to join{" "}
          {preview.organizationName}.
        </Banner>
        <Button
          variant="primary"
          fullWidth
          loading={accept.isPending}
          onClick={() => accept.mutate({ token })}
        >
          Accept invitation
        </Button>
        <Button
          variant="ghost"
          fullWidth
          loading={signOut.isPending}
          onClick={() => signOut.mutate()}
        >
          Not your account? Sign out
        </Button>
      </div>
    </>
  );
}

export function AcceptInvitePage(): ReactElement {
  const auth = useAuth();
  const urlToken = useUrlToken();
  const [token] = useState(
    () => urlToken || (safeSessionStorage.getItem(PENDING_INVITE_TOKEN_KEY)?.trim() ?? ""),
  );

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
  const preview = previewQuery.data;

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
        <AuthNotice tone="red" role="alert" linkTo="/login" linkLabel="Go to sign in">
          This invitation link is missing a token. Ask your administrator for a new invite.
        </AuthNotice>
      ) : previewQuery.isLoading || auth.status === "loading" ? (
        <SkeletonLines lines={4} />
      ) : !preview ? (
        <div className="stack" style={{ gap: "16px" }}>
          <QueryError title="Invitation not found" query={previewQuery} />
          <Button asChild variant="secondary" fullWidth>
            <Link to="/login">Back to sign in</Link>
          </Button>
        </div>
      ) : preview.accepted ? (
        <AuthNotice tone="green" role="status" linkTo="/login" linkLabel="Sign in to Rezolv">
          This invitation has already been accepted.
        </AuthNotice>
      ) : preview.expired ? (
        <AuthNotice tone="amber" role="status" linkTo="/login" linkLabel="Back to sign in">
          This invitation has expired. Ask your workspace administrator to send a new link.
        </AuthNotice>
      ) : (
        <div className="stack" style={{ gap: "16px" }}>
          <div className="card card--surface stack" style={{ gap: "8px" }}>
            <div className="row row--between" style={{ gap: "8px" }}>
              <strong>{preview.organizationName}</strong>
              <Badge tone="blue">{preview.role}</Badge>
            </div>
            <div className="body-copy">
              Invited email: <code>{preview.maskedEmail}</code>
            </div>
          </div>
          <PendingInvitation token={token} preview={preview} />
        </div>
      )}
    </AuthLayout>
  );
}
