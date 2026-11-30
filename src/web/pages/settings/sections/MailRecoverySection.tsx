// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw, RotateCcw } from "lucide-react";
import { useState, type ReactElement } from "react";
import { Link } from "react-router";
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  SkeletonLines,
  type BadgeTone,
} from "../../../components/ui";
import { api, encodePathSegment, formatDateTime, queryKeys } from "../../../lib";
import { useToast } from "../../../providers/ToastProvider";
import type {
  InboundRecoveryEvent,
  MailDlqRecord,
  MailRecoveryResponse,
  OutboundRecoveryJob,
  RetryMailResponse,
} from "../../../types/api";
import { getErrorMessage, SettingsSectionShell } from "./sectionMeta";

type OutboundJobWithOptionalTicket = OutboundRecoveryJob & {
  readonly ticketId?: string | null;
  readonly ticketNumber?: number | null;
};

type InboundEventWithOptionalTicket = InboundRecoveryEvent & {
  readonly ticketId?: string | null;
  readonly ticketNumber?: number | null;
};

function isImmutableTerminalReason(reason: string | null): boolean {
  return reason === "complained" || reason === "suppressed";
}

function getReasonTone(reason: string | null): BadgeTone {
  if (!reason) return "neutral";
  if (reason === "delivery_uncertain") return "amber";
  return "red";
}

function resolveTicketLink(
  ticketId: string | null | undefined,
  ticketNumber?: number | null,
): ReactElement | null {
  if (!ticketId || ticketId.trim().length === 0) {
    return null;
  }
  return (
    <Link to={`/inbox/${encodePathSegment(ticketId)}`}>
      {typeof ticketNumber === "number" ? `Ticket #${ticketNumber}` : `Ticket ${ticketId}`}
    </Link>
  );
}

function OutboundJobCard({
  job,
  busy,
  onRetry,
}: {
  readonly job: OutboundJobWithOptionalTicket;
  readonly busy: boolean;
  readonly onRetry: (payload: {
    id: string;
    generation: number;
    ackDuplicateRisk: boolean;
  }) => void;
}): ReactElement {
  const needsAck =
    job.requiresDuplicateRiskAck ||
    job.terminalReason === "delivery_uncertain" ||
    job.sendAttemptedAt !== null;
  const blocked = isImmutableTerminalReason(job.terminalReason);
  const [ackChecked, setAckChecked] = useState(false);

  const ticketLink = resolveTicketLink(job.ticketId, job.ticketNumber);

  return (
    <div className="card" data-testid={`outbound-job-${job.id}`}>
      <div className="card-header" style={{ marginBottom: "8px" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
          <code style={{ fontFamily: "var(--font-mono)", fontWeight: "var(--weight-bold)" }}>
            {job.id}
          </code>
          <Badge tone={job.status === "failed" ? "red" : "amber"}>{job.status}</Badge>
          {job.terminalReason ? (
            <Badge tone={getReasonTone(job.terminalReason)}>{job.terminalReason}</Badge>
          ) : null}
          {ticketLink}
        </div>
        <span className="field-hint">
          Gen {job.generation} · {job.attempts} attempt{job.attempts === 1 ? "" : "s"} ·{" "}
          {formatDateTime(job.updatedAt)}
        </span>
      </div>

      {job.lastError ? (
        <p
          style={{
            fontSize: "var(--text-ui)",
            color: "var(--badge-red-ink)",
            marginBottom: "10px",
          }}
        >
          {job.lastError}
        </p>
      ) : null}

      {blocked ? (
        <div className="banner banner--red">
          <span>
            Blocked from manual retry ({job.terminalReason}): recipient complaint or suppression is
            immutable.
          </span>
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
          {needsAck ? (
            <div className="banner banner--amber">
              <label
                style={{
                  display: "flex",
                  alignItems: "flex-start",
                  gap: "8px",
                  cursor: "pointer",
                  width: "100%",
                }}
              >
                <input
                  type="checkbox"
                  checked={ackChecked}
                  onChange={(e) => setAckChecked(e.target.checked)}
                  disabled={busy}
                  style={{ marginTop: "3px" }}
                />
                <span>
                  I acknowledge this outbound delivery is uncertain (
                  <code style={{ fontFamily: "var(--font-mono)" }}>ack_duplicate_risk</code>) and
                  retrying may send a duplicate email to the customer.
                </span>
              </label>
            </div>
          ) : null}

          <div className="form-actions">
            <Button
              variant="secondary"
              size="sm"
              disabled={busy || (needsAck && !ackChecked)}
              loading={busy}
              onClick={() =>
                onRetry({
                  id: job.id,
                  generation: job.generation,
                  ackDuplicateRisk: needsAck && ackChecked,
                })
              }
            >
              <RotateCcw size={14} aria-hidden="true" />
              Retry outbound delivery
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}

export function MailRecoverySection(): ReactElement {
  const toast = useToast();
  const queryClient = useQueryClient();

  const query = useQuery({
    queryKey: queryKeys.mailRecovery(),
    queryFn: ({ signal }) => api<MailRecoveryResponse>("/api/mail-recovery", { signal }),
  });

  const retryOutboundMutation = useMutation({
    mutationFn: ({
      id,
      generation,
      ackDuplicateRisk,
    }: {
      id: string;
      generation: number;
      ackDuplicateRisk: boolean;
    }) =>
      api<RetryMailResponse>(`/api/mail-recovery/outbound/${encodePathSegment(id)}/retry`, {
        method: "POST",
        body: ackDuplicateRisk ? { ack_duplicate_risk: true, generation } : { generation },
      }),
    onSuccess: async (res) => {
      await queryClient.invalidateQueries({ queryKey: queryKeys.mailRecovery() });
      toast.success(`Outbound job ${res.id} re-queued (generation ${res.generation}).`);
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "Failed to retry outbound mail job."));
    },
  });

  const retryInboundMutation = useMutation({
    mutationFn: ({ id, generation }: { id: string; generation: number }) =>
      api<RetryMailResponse>(`/api/mail-recovery/inbound/${encodePathSegment(id)}/retry`, {
        method: "POST",
        body: { generation },
      }),
    onSuccess: async (res) => {
      await queryClient.invalidateQueries({ queryKey: queryKeys.mailRecovery() });
      toast.success(`Inbound event ${res.id} re-queued (generation ${res.generation}).`);
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "Failed to retry inbound mail event."));
    },
  });

  const refreshButton = (
    <div style={{ marginTop: "8px", display: "flex", gap: "8px", flexWrap: "wrap" }}>
      <Button
        variant="ghost"
        size="sm"
        loading={query.isFetching && !query.isPending}
        onClick={() => {
          void query.refetch();
        }}
      >
        <RefreshCw size={14} aria-hidden="true" />
        Refresh
      </Button>
      <Button asChild variant="ghost" size="sm">
        <Link to="/inbox">Open Inbox</Link>
      </Button>
    </div>
  );

  if (query.isPending) {
    return (
      <SettingsSectionShell
        id="mail-recovery"
        title="Mail Recovery"
        description="Inspect and safely recover stopped outbound replies, failed inbound events, and dead-letter queue records."
      >
        <SkeletonLines lines={5} />
      </SettingsSectionShell>
    );
  }

  if (query.isError) {
    return (
      <SettingsSectionShell
        id="mail-recovery"
        title="Mail Recovery"
        description="Inspect and safely recover stopped outbound replies, failed inbound events, and dead-letter queue records."
      >
        <ErrorState
          title="Could not load mail recovery queues"
          error={query.error}
          onRetry={() => {
            void query.refetch();
          }}
        />
      </SettingsSectionShell>
    );
  }

  const outboundJobs = query.data.outboundJobs as readonly OutboundJobWithOptionalTicket[];
  const inboundEvents = query.data.inboundEvents as readonly InboundEventWithOptionalTicket[];
  const dlqRecords: readonly MailDlqRecord[] = query.data.dlqRecords;

  return (
    <SettingsSectionShell
      id="mail-recovery"
      title="Mail Recovery"
      description="Inspect and safely recover stopped outbound replies, failed inbound events, and dead-letter queue records."
      introExtra={refreshButton}
    >
      {/* Outbound failed / uncertain jobs */}
      <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
        <div className="card-header" style={{ marginBottom: 0 }}>
          <h3 className="card-title">Failed &amp; Uncertain Outbound Jobs</h3>
          <Badge tone={outboundJobs.length > 0 ? "amber" : "green"}>{outboundJobs.length}</Badge>
        </div>

        {outboundJobs.length === 0 ? (
          <EmptyState
            title="No stopped outbound mail jobs"
            description="All outbound ticket replies have been dispatched cleanly."
          />
        ) : (
          outboundJobs.map((job) => (
            <OutboundJobCard
              key={`${job.id}:${job.generation}`}
              job={job}
              busy={
                retryOutboundMutation.isPending && retryOutboundMutation.variables?.id === job.id
              }
              onRetry={(payload) => retryOutboundMutation.mutate(payload)}
            />
          ))
        )}
      </div>

      {/* Inbound failed events */}
      <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
        <div className="card-header" style={{ marginBottom: 0 }}>
          <h3 className="card-title">Failed Inbound Events</h3>
          <Badge tone={inboundEvents.length > 0 ? "red" : "green"}>{inboundEvents.length}</Badge>
        </div>

        {inboundEvents.length === 0 ? (
          <EmptyState
            title="No failed inbound events"
            description="Inbound customer emails are processing without errors."
          />
        ) : (
          inboundEvents.map((event) => {
            const cannotRetry = event.terminalReason === "staging_failed";
            const ticketLink = resolveTicketLink(event.ticketId, event.ticketNumber);
            const busy =
              retryInboundMutation.isPending && retryInboundMutation.variables?.id === event.id;
            return (
              <div key={`${event.id}:${event.generation}`} className="card">
                <div className="card-header" style={{ marginBottom: "6px" }}>
                  <div
                    style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}
                  >
                    <code
                      style={{ fontFamily: "var(--font-mono)", fontWeight: "var(--weight-bold)" }}
                    >
                      {event.id}
                    </code>
                    <Badge tone="red">{event.status}</Badge>
                    {event.terminalReason ? (
                      <Badge tone="amber">{event.terminalReason}</Badge>
                    ) : null}
                    {ticketLink}
                  </div>
                  <span className="field-hint">
                    Gen {event.generation} · {formatDateTime(event.updatedAt)}
                  </span>
                </div>
                {event.lastError ? (
                  <p
                    style={{
                      fontSize: "var(--text-ui)",
                      color: "var(--badge-red-ink)",
                      marginBottom: "10px",
                    }}
                  >
                    {event.lastError}
                  </p>
                ) : null}
                <div className="form-actions">
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={cannotRetry || busy}
                    loading={busy}
                    onClick={() =>
                      retryInboundMutation.mutate({ id: event.id, generation: event.generation })
                    }
                  >
                    <RotateCcw size={14} aria-hidden="true" />
                    {cannotRetry ? "Cannot retry (staging failed)" : "Retry inbound event"}
                  </Button>
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* DLQ records */}
      <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
        <div className="card-header" style={{ marginBottom: 0 }}>
          <h3 className="card-title">Dead-Letter Queue (DLQ) Records</h3>
          <Badge tone={dlqRecords.length > 0 ? "amber" : "neutral"}>{dlqRecords.length}</Badge>
        </div>

        {dlqRecords.length === 0 ? (
          <p className="field-hint">No dead-letter queue records recorded.</p>
        ) : (
          <div className="table-scroll">
            <table className="data-table" aria-label="Dead-letter queue records">
              <thead>
                <tr>
                  <th scope="col">Queue</th>
                  <th scope="col">Kind</th>
                  <th scope="col">Reference</th>
                  <th scope="col">Recorded</th>
                </tr>
              </thead>
              <tbody>
                {dlqRecords.map((rec) => (
                  <tr key={rec.id}>
                    <td style={{ fontFamily: "var(--font-mono)" }}>{rec.queueName}</td>
                    <td>{rec.kind}</td>
                    <td style={{ fontFamily: "var(--font-mono)" }}>
                      {rec.reference.startsWith("tkt_") ? (
                        <Link to={`/inbox/${encodePathSegment(rec.reference)}`}>
                          {rec.reference}
                        </Link>
                      ) : (
                        rec.reference
                      )}
                    </td>
                    <td>{formatDateTime(rec.createdAt)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </SettingsSectionShell>
  );
}
