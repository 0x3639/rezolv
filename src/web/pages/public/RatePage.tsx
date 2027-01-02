// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactElement } from "react";
import { useParams } from "react-router";
import { Badge } from "../../components/ui/Badge";
import { Banner } from "../../components/ui/Banner";
import { Button } from "../../components/ui/Button";
import { ErrorState, QueryError } from "../../components/ui/ErrorState";
import { TextAreaField } from "../../components/ui/Field";
import { SkeletonLines } from "../../components/ui/Skeleton";
import { ThemeToggle } from "../../components/ui/ThemeToggle";
import { api, ApiError, encodePathSegment, getErrorMessage } from "../../lib/api";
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

const findRating = (value: unknown): RatingMeta | undefined =>
  RATING_OPTIONS.find((option) => option.value === value);

const titleStyle = { fontSize: "var(--text-panel-title)", fontWeight: 700 } as const;
const textStyle = { color: "var(--fg-secondary)", fontSize: "var(--text-ui)" } as const;

function SurveyNotice({
  title,
  message,
}: {
  readonly title: string;
  readonly message: string;
}): ReactElement {
  return (
    <div className="stack" style={{ textAlign: "center", gap: "8px" }}>
      <h1 style={titleStyle}>{title}</h1>
      <p style={textStyle}>{message}</p>
    </div>
  );
}

interface RateFormCardProps {
  readonly token: string;
  readonly survey: CsatPublicStateResponse;
  readonly onRefresh: () => void;
}

function RateFormCard({ token, survey, onRefresh }: RateFormCardProps): ReactElement {
  const [selectedRating, setSelectedRating] = useState(findRating(survey.selectedRating)?.value);
  const [comment, setComment] = useState("");
  const [answer, setAnswer] = useState<SubmitCsatResponse | null>(null);

  const submit = useMutation({
    mutationFn: (payload: { readonly rating?: CsatRating; readonly comment?: string }) =>
      api<SubmitCsatResponse>(`/api/csat/${encodePathSegment(token)}`, {
        method: "POST",
        body: payload,
        skipUnauthEvent: true,
      }),
    onSuccess: (result) => {
      setAnswer(result);
      setComment("");
    },
    onError: (error) => {
      if (error instanceof ApiError && error.status === 409) {
        onRefresh();
      }
    },
  });

  const { hasComment, canAddComment, ticketNumber, organizationName } = answer ?? survey;
  const orgName = organizationName ?? "Support Team";
  const errorMessage = submit.isError
    ? getErrorMessage(submit.error, "Could not submit your feedback.")
    : null;

  const handleSubmit = (event: FormEvent<HTMLFormElement>, rating?: CsatRating) => {
    event.preventDefault();
    const trimmed = comment.trim();
    if ((rating !== undefined || trimmed) && !submit.isPending) {
      submit.mutate({
        ...(rating !== undefined ? { rating } : {}),
        ...(trimmed ? { comment: trimmed } : {}),
      });
    }
  };

  if (answer || survey.alreadyRated) {
    const submitted = findRating(answer ? answer.rating : survey.submittedRating);
    return (
      <div className="stack" style={{ gap: "16px" }}>
        <div className="stack" style={{ textAlign: "center", gap: "6px" }}>
          {submitted ? (
            <div style={{ fontSize: "44px", lineHeight: 1 }} aria-hidden="true">
              {submitted.emoji}
            </div>
          ) : null}
          <h1 style={titleStyle}>Thank you for rating {orgName}</h1>
          <div className="row" style={{ justifyContent: "center", gap: "6px" }}>
            {ticketNumber !== null ? <Badge>Ticket #{ticketNumber}</Badge> : null}
            <Badge tone="green">
              {submitted ? `Rated: ${submitted.label}` : "Rating recorded"}
            </Badge>
          </div>
        </div>

        {errorMessage ? (
          <Banner tone="amber" role="alert">
            {errorMessage}
          </Banner>
        ) : null}

        {hasComment ? (
          <Banner tone="green" role="status">
            Thanks — your note has been recorded.
          </Banner>
        ) : canAddComment ? (
          <form onSubmit={(event) => handleSubmit(event)} className="stack">
            <TextAreaField
              id="csat-followup-comment"
              label="Add an optional note (write-once within 15 minutes)"
              maxLength={2000}
              placeholder="Tell us what went well or how we can improve…"
              value={comment}
              onChange={setComment}
              required
            />
            <Button
              type="submit"
              variant="primary"
              fullWidth
              loading={submit.isPending}
              disabled={!comment.trim()}
            >
              Save comment
            </Button>
          </form>
        ) : (
          <p style={{ ...textStyle, textAlign: "center" }}>
            Your response has been recorded. You may close this tab.
          </p>
        )}
      </div>
    );
  }

  return (
    <form
      onSubmit={(event) => handleSubmit(event, selectedRating)}
      className="stack"
      style={{ gap: "16px" }}
    >
      <div className="stack" style={{ textAlign: "center", gap: "6px" }}>
        <h1 style={titleStyle}>How was your support experience?</h1>
        <p style={textStyle}>
          {orgName}
          {ticketNumber !== null ? ` · Ticket #${ticketNumber}` : ""}
        </p>
      </div>

      {errorMessage ? (
        <Banner tone="red" role="alert">
          {errorMessage}
        </Banner>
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
              className="stack strong"
              style={{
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

      <TextAreaField
        id="csat-initial-comment"
        label="Optional comment"
        maxLength={2000}
        placeholder="Anything else you'd like to share?"
        value={comment}
        onChange={setComment}
      />

      <Button
        type="submit"
        variant="primary"
        fullWidth
        loading={submit.isPending}
        disabled={selectedRating === undefined}
      >
        Submit rating
      </Button>
    </form>
  );
}

/** Nothing is recorded until the visitor submits: mail scanners open every link they find. */
function Survey({ token }: { readonly token: string }): ReactElement {
  const query = useQuery({
    queryKey: ["csat-state", token],
    queryFn: ({ signal }) =>
      api<CsatPublicStateResponse>(`/api/csat/${encodePathSegment(token)}`, {
        signal,
        skipUnauthEvent: true,
      }),
  });
  if (query.isPending) {
    return (
      <div aria-busy="true" aria-label="Loading satisfaction survey">
        <h1 style={{ ...titleStyle, marginBottom: "12px" }}>Rate your support experience</h1>
        <SkeletonLines lines={4} />
      </div>
    );
  }
  if (query.isError) {
    return <QueryError title="Could not load survey" query={query} />;
  }
  if (query.data.expired) {
    return (
      <SurveyNotice
        title="Survey link expired"
        message="This feedback link has expired and can no longer be submitted."
      />
    );
  }
  if (!query.data.valid) {
    return (
      <SurveyNotice
        title="Invalid survey link"
        message="We could not verify this satisfaction survey link."
      />
    );
  }
  return (
    <RateFormCard
      key={`${token}:${query.data.alreadyRated}:${query.data.hasComment}`}
      token={token}
      survey={query.data}
      onRefresh={() => void query.refetch()}
    />
  );
}

export function RatePage(): ReactElement {
  const { token = "" } = useParams<{ token: string }>();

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
        <ThemeToggle withText className="btn btn--ghost btn--sm" />
      </div>

      <div className="csat-card">
        {token ? (
          <Survey token={token} />
        ) : (
          <ErrorState
            title="Invalid survey link"
            description="This satisfaction survey link is incomplete."
          />
        )}
      </div>
    </main>
  );
}
