// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery } from "@tanstack/react-query";
import { Moon, Sun } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import { useParams } from "react-router";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { ErrorState } from "../../components/ui/ErrorState";
import { SkeletonLines } from "../../components/ui/Skeleton";
import { api, ApiError, encodePathSegment } from "../../lib/api";
import { useTheme } from "../../providers/ThemeProvider";
import type { CsatPublicStateResponse, CsatRating, SubmitCsatResponse } from "../../types/api";

interface RatingMeta {
  readonly value: CsatRating;
  readonly emoji: string;
  readonly label: string;
}

const RATING_OPTIONS: readonly RatingMeta[] = [
  { value: 5, emoji: "😊", label: "Great" },
  { value: 3, emoji: "😐", label: "Okay" },
  { value: 1, emoji: "😞", label: "Not great" },
];

function resolveValidRating(raw: unknown): RatingMeta | null {
  if (raw === 1 || raw === 3 || raw === 5) {
    return RATING_OPTIONS.find((opt) => opt.value === raw) ?? null;
  }
  return null;
}

function ThemeToggle(): ReactElement {
  const { theme, toggleTheme } = useTheme();
  return (
    <Button
      variant="ghost"
      size="sm"
      aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
      onClick={toggleTheme}
    >
      {theme === "dark" ? (
        <Sun size={15} aria-hidden="true" />
      ) : (
        <Moon size={15} aria-hidden="true" />
      )}
      <span>{theme === "dark" ? "Light" : "Dark"}</span>
    </Button>
  );
}

interface RateFormCardProps {
  readonly token: string;
  readonly initialState: CsatPublicStateResponse;
  readonly onRefresh: () => void;
}

function RateFormCard({ token, initialState, onRefresh }: RateFormCardProps): ReactElement {
  const initialSelected = resolveValidRating(initialState.selectedRating)?.value ?? null;
  const [selectedRating, setSelectedRating] = useState<CsatRating | null>(initialSelected);
  const [comment, setComment] = useState("");
  const [submittedState, setSubmittedState] = useState<SubmitCsatResponse | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const alreadyRated = submittedState !== null ? true : initialState.alreadyRated;
  const hasComment = submittedState !== null ? submittedState.hasComment : initialState.hasComment;
  const canAddComment =
    submittedState !== null ? submittedState.canAddComment : initialState.canAddComment;
  const effectiveSubmittedRating = resolveValidRating(
    submittedState !== null ? submittedState.rating : initialState.submittedRating,
  );
  const orgName =
    submittedState?.organizationName ?? initialState.organizationName ?? "Support Team";
  const ticketNumber = submittedState?.ticketNumber ?? initialState.ticketNumber;

  const submitMutation = useMutation({
    mutationFn: (payload: { readonly rating?: CsatRating; readonly comment?: string }) =>
      api<SubmitCsatResponse>(`/api/csat/${encodePathSegment(token)}`, {
        method: "POST",
        body: payload,
        skipUnauthEvent: true,
      }),
    onSuccess: (res) => {
      setSubmittedState(res);
      setSubmitError(null);
      setComment("");
    },
    onError: (err: unknown) => {
      if (err instanceof ApiError && err.status === 409) {
        setSubmitError(err.message);
        onRefresh();
        return;
      }
      setSubmitError(err instanceof Error ? err.message : "Could not submit your feedback.");
    },
  });

  const handleInitialSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (selectedRating === null || submitMutation.isPending) {
      return;
    }
    setSubmitError(null);
    const trimmed = comment.trim();
    submitMutation.mutate({
      rating: selectedRating,
      ...(trimmed.length > 0 ? { comment: trimmed } : {}),
    });
  };

  const handleFollowUpCommentSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmed = comment.trim();
    if (trimmed.length === 0 || submitMutation.isPending) {
      return;
    }
    setSubmitError(null);
    submitMutation.mutate({ comment: trimmed });
  };

  if (alreadyRated) {
    return (
      <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
        <div style={{ textAlign: "center", display: "flex", flexDirection: "column", gap: "6px" }}>
          {effectiveSubmittedRating ? (
            <div style={{ fontSize: "44px", lineHeight: 1 }} aria-hidden="true">
              {effectiveSubmittedRating.emoji}
            </div>
          ) : null}
          <h1 style={{ fontSize: "var(--text-panel-title)", fontWeight: 700 }}>
            Thank you for rating {orgName}
          </h1>
          <div style={{ display: "flex", justifyContent: "center", gap: "6px", flexWrap: "wrap" }}>
            {ticketNumber !== null ? <Badge tone="neutral">Ticket #{ticketNumber}</Badge> : null}
            {effectiveSubmittedRating ? (
              <Badge tone="green">Rated: {effectiveSubmittedRating.label}</Badge>
            ) : (
              <Badge tone="green">Rating recorded</Badge>
            )}
          </div>
        </div>

        {submitError ? (
          <div className="banner banner--amber" role="alert">
            {submitError}
          </div>
        ) : null}

        {hasComment ? (
          <div className="banner banner--green" role="status">
            Thanks — your note has been recorded.
          </div>
        ) : canAddComment ? (
          <form
            onSubmit={handleFollowUpCommentSubmit}
            style={{ display: "flex", flexDirection: "column", gap: "12px" }}
          >
            <div className="field">
              <label className="field-label" htmlFor="csat-followup-comment">
                Add an optional note (write-once within 15 minutes)
              </label>
              <textarea
                id="csat-followup-comment"
                className="textarea"
                maxLength={2000}
                placeholder="Tell us what went well or how we can improve…"
                value={comment}
                onChange={(e) => setComment(e.target.value)}
                required
              />
            </div>
            <Button
              type="submit"
              variant="primary"
              fullWidth
              loading={submitMutation.isPending}
              disabled={comment.trim().length === 0}
            >
              Save comment
            </Button>
          </form>
        ) : (
          <p
            style={{
              textAlign: "center",
              color: "var(--fg-secondary)",
              fontSize: "var(--text-ui)",
            }}
          >
            Your response has been recorded. You may close this tab.
          </p>
        )}
      </div>
    );
  }

  return (
    <form
      onSubmit={handleInitialSubmit}
      style={{ display: "flex", flexDirection: "column", gap: "16px" }}
    >
      <div style={{ textAlign: "center", display: "flex", flexDirection: "column", gap: "6px" }}>
        <h1 style={{ fontSize: "var(--text-panel-title)", fontWeight: 700 }}>
          How was your support experience?
        </h1>
        <p style={{ color: "var(--fg-secondary)", fontSize: "var(--text-ui)" }}>
          {orgName}
          {ticketNumber !== null ? ` · Ticket #${ticketNumber}` : ""}
        </p>
      </div>

      {submitError ? (
        <div className="banner banner--red" role="alert">
          {submitError}
        </div>
      ) : null}

      <div
        role="radiogroup"
        aria-label="Satisfaction rating"
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(3, minmax(0, 1fr))",
          gap: "8px",
        }}
      >
        {RATING_OPTIONS.map((option) => {
          const isSelected = selectedRating === option.value;
          return (
            <button
              key={option.value}
              type="button"
              role="radio"
              aria-checked={isSelected}
              onClick={() => setSelectedRating(option.value)}
              style={{
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                justifyContent: "center",
                gap: "6px",
                padding: "14px 8px",
                borderRadius: "var(--radius-md)",
                border: isSelected
                  ? "2px solid var(--action-bg)"
                  : "1px solid var(--border-control)",
                backgroundColor: isSelected ? "var(--badge-green-bg)" : "var(--bg-canvas)",
                color: isSelected ? "var(--badge-green-ink)" : "var(--fg-primary)",
                fontWeight: 700,
                fontSize: "var(--text-ui)",
              }}
            >
              <span style={{ fontSize: "32px", lineHeight: 1 }} aria-hidden="true">
                {option.emoji}
              </span>
              <span>{option.label}</span>
            </button>
          );
        })}
      </div>

      <div className="field">
        <label className="field-label" htmlFor="csat-initial-comment">
          Optional comment
        </label>
        <textarea
          id="csat-initial-comment"
          className="textarea"
          maxLength={2000}
          placeholder="Anything else you'd like to share?"
          value={comment}
          onChange={(e) => setComment(e.target.value)}
        />
      </div>

      <Button
        type="submit"
        variant="primary"
        fullWidth
        loading={submitMutation.isPending}
        disabled={selectedRating === null}
      >
        Submit rating
      </Button>
    </form>
  );
}

export function RatePage(): ReactElement {
  const { token = "" } = useParams<{ token: string }>();

  const surveyQuery = useQuery({
    queryKey: ["csat-state", token],
    queryFn: ({ signal }) =>
      api<CsatPublicStateResponse>(`/api/csat/${encodePathSegment(token)}`, {
        signal,
        skipUnauthEvent: true,
      }),
    enabled: token.length > 0,
  });

  return (
    <main className="csat-layout">
      <div
        style={{
          width: "100%",
          maxWidth: "440px",
          display: "flex",
          justifyContent: "flex-end",
          marginBottom: "12px",
        }}
      >
        <ThemeToggle />
      </div>

      <div className="csat-card">
        {token.length === 0 ? (
          <ErrorState
            title="Invalid survey link"
            description="This satisfaction survey link is incomplete."
          />
        ) : surveyQuery.isPending ? (
          <div aria-busy="true" aria-label="Loading satisfaction survey">
            <h1
              style={{ fontSize: "var(--text-panel-title)", fontWeight: 700, marginBottom: "12px" }}
            >
              Rate your support experience
            </h1>
            <SkeletonLines lines={4} />
          </div>
        ) : surveyQuery.isError ? (
          <ErrorState
            title="Could not load survey"
            error={surveyQuery.error}
            onRetry={() => {
              void surveyQuery.refetch();
            }}
          />
        ) : surveyQuery.data.expired ? (
          <div
            style={{ textAlign: "center", display: "flex", flexDirection: "column", gap: "8px" }}
          >
            <h1 style={{ fontSize: "var(--text-panel-title)", fontWeight: 700 }}>
              Survey link expired
            </h1>
            <p style={{ color: "var(--fg-secondary)", fontSize: "var(--text-ui)" }}>
              This feedback link has expired and can no longer be submitted.
            </p>
          </div>
        ) : !surveyQuery.data.valid ? (
          <div
            style={{ textAlign: "center", display: "flex", flexDirection: "column", gap: "8px" }}
          >
            <h1 style={{ fontSize: "var(--text-panel-title)", fontWeight: 700 }}>
              Invalid survey link
            </h1>
            <p style={{ color: "var(--fg-secondary)", fontSize: "var(--text-ui)" }}>
              We could not verify this satisfaction survey link.
            </p>
          </div>
        ) : (
          <RateFormCard
            key={`${token}:${surveyQuery.data.alreadyRated}:${surveyQuery.data.hasComment}`}
            token={token}
            initialState={surveyQuery.data}
            onRefresh={() => {
              void surveyQuery.refetch();
            }}
          />
        )}
      </div>
    </main>
  );
}

export default RatePage;
