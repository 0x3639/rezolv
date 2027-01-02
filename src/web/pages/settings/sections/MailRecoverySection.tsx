// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { RotateCcw } from "lucide-react";
import { useState, type ReactElement, type ReactNode } from "react";
import { Link } from "react-router";
import { Badge, Button, CheckboxField, EmptyState, type BadgeTone } from "../../../components/ui";
import { useAppMutation } from "../../../hooks/useAppMutation";
import { api, encodePathSegment, formatDateTime } from "../../../lib";
import type {
  InboundRecoveryEvent,
  MailDlqRecord,
  MailRecoveryResponse,
  OutboundRecoveryJob,
  RetryMailResponse,
} from "../../../types/api";
import { SettingsQuerySection } from "./sectionMeta";

const QUERY_KEY = ["mail-recovery"] as const;

interface RetryRequest {
  readonly id: string;
  readonly generation: number;
  readonly ackDuplicateRisk?: boolean;
}

function useRetryMail(direction: "outbound" | "inbound") {
  const label = direction === "outbound" ? "Outbound job" : "Inbound event";
  return useAppMutation({
    mutationFn: ({ id, generation, ackDuplicateRisk }: RetryRequest) =>
      api<RetryMailResponse>(`/api/mail-recovery/${direction}/${encodePathSegment(id)}/retry`, {
        method: "POST",
        body: ackDuplicateRisk ? { ack_duplicate_risk: true, generation } : { generation },
      }),
    invalidate: [QUERY_KEY],
    success: (res) => `${label} ${res.id} re-queued (generation ${res.generation}).`,
    errorFallback: `Failed to retry ${direction} mail ${direction === "outbound" ? "job" : "event"}.`,
  });
}

function RecoverySection({
  title,
  count,
  tone,
  children,
}: {
  readonly title: string;
  readonly count: number;
  readonly tone: BadgeTone;
  readonly children: ReactNode;
}): ReactElement {
  return (
    <div className="stack" style={{ gap: "10px" }}>
      <div className="card-header" style={{ marginBottom: 0 }}>
        <h3 className="card-title">{title}</h3>
        <Badge tone={tone}>{count}</Badge>
      </div>
      {children}
    </div>
  );
}

function RecoveryItem({
  item,
  statusTone,
  reasonTone,
  meta,
  testId,
  children,
}: {
  readonly item: OutboundRecoveryJob | InboundRecoveryEvent;
  readonly statusTone: BadgeTone;
  readonly reasonTone: BadgeTone;
  readonly meta?: string;
  readonly testId?: string;
  readonly children: ReactNode;
}): ReactElement {
  const ticketId = "ticketId" in item ? item.ticketId : null;
  return (
    <div className="card" data-testid={testId}>
      <div className="card-header" style={{ marginBottom: "8px" }}>
        <div className="row">
          <code className="strong">{item.id}</code>
          <Badge tone={statusTone}>{item.status}</Badge>
          {item.terminalReason ? <Badge tone={reasonTone}>{item.terminalReason}</Badge> : null}
          {ticketId ? (
            <Link to={`/inbox/${encodePathSegment(ticketId)}`}>Ticket {ticketId}</Link>
          ) : null}
        </div>
        <span className="field-hint">
          Gen {item.generation} · {meta}
          {formatDateTime(item.updatedAt)}
        </span>
      </div>
      {item.lastError ? (
        <p className="body-copy" style={{ color: "var(--badge-red-ink)", marginBottom: "10px" }}>
          {item.lastError}
        </p>
      ) : null}
      {children}
    </div>
  );
}

function OutboundJobCard({
  job,
  busy,
  onRetry,
}: {
  readonly job: OutboundRecoveryJob;
  readonly busy: boolean;
  readonly onRetry: (request: RetryRequest) => void;
}): ReactElement {
  const [ackChecked, setAckChecked] = useState(false);
  const uncertain = job.terminalReason === "delivery_uncertain";
  const needsAck = job.requiresDuplicateRiskAck || uncertain || job.sendAttemptedAt !== null;
  const blocked = job.terminalReason === "complained" || job.terminalReason === "suppressed";

  return (
    <RecoveryItem
      item={job}
      testId={`outbound-job-${job.id}`}
      statusTone={job.status === "failed" ? "red" : "amber"}
      reasonTone={uncertain ? "amber" : "red"}
      meta={`${job.attempts} attempt${job.attempts === 1 ? "" : "s"} · `}
    >
      {blocked ? (
        <div className="banner banner--red">
          <span>
            Blocked from manual retry ({job.terminalReason}): recipient complaint or suppression is
            immutable.
          </span>
        </div>
      ) : (
        <div className="stack" style={{ gap: "10px" }}>
          {needsAck ? (
            <div className="banner banner--amber">
              <CheckboxField
                multiline
                checked={ackChecked}
                onChange={setAckChecked}
                disabled={busy}
                style={{ width: "100%", fontSize: "inherit" }}
              >
                I acknowledge this outbound delivery is uncertain (<code>ack_duplicate_risk</code>)
                and retrying may send a duplicate email to the customer.
              </CheckboxField>
            </div>
          ) : null}

          <div className="form-actions">
            <Button
              variant="secondary"
              size="sm"
              disabled={needsAck && !ackChecked}
              loading={busy}
              onClick={() =>
                onRetry({ id: job.id, generation: job.generation, ackDuplicateRisk: needsAck })
              }
            >
              <RotateCcw size={14} aria-hidden="true" />
              Retry outbound delivery
            </Button>
          </div>
        </div>
      )}
    </RecoveryItem>
  );
}

function DlqTable({ records }: { readonly records: readonly MailDlqRecord[] }): ReactElement {
  return (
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
          {records.map((rec) => (
            <tr key={rec.id}>
              <td className="font-mono">{rec.queueName}</td>
              <td>{rec.kind}</td>
              <td className="font-mono">
                {rec.reference.startsWith("tkt_") ? (
                  <Link to={`/inbox/${encodePathSegment(rec.reference)}`}>{rec.reference}</Link>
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
  );
}

function RecoveryQueues({ data }: { readonly data: MailRecoveryResponse }): ReactElement {
  const { outboundJobs, inboundEvents, dlqRecords } = data;
  const retryOutbound = useRetryMail("outbound");
  const retryInbound = useRetryMail("inbound");

  return (
    <>
      <RecoverySection
        title="Failed &amp; Uncertain Outbound Jobs"
        count={outboundJobs.length}
        tone={outboundJobs.length > 0 ? "amber" : "green"}
      >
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
              busy={retryOutbound.isPending && retryOutbound.variables.id === job.id}
              onRetry={retryOutbound.mutate}
            />
          ))
        )}
      </RecoverySection>

      <RecoverySection
        title="Failed Inbound Events"
        count={inboundEvents.length}
        tone={inboundEvents.length > 0 ? "red" : "green"}
      >
        {inboundEvents.length === 0 ? (
          <EmptyState
            title="No failed inbound events"
            description="Inbound customer emails are processing without errors."
          />
        ) : (
          inboundEvents.map((event) => {
            const cannotRetry = event.terminalReason === "staging_failed";
            return (
              <RecoveryItem
                key={`${event.id}:${event.generation}`}
                item={event}
                statusTone="red"
                reasonTone="amber"
              >
                <div className="form-actions">
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={cannotRetry}
                    loading={retryInbound.isPending && retryInbound.variables.id === event.id}
                    onClick={() =>
                      retryInbound.mutate({ id: event.id, generation: event.generation })
                    }
                  >
                    <RotateCcw size={14} aria-hidden="true" />
                    {cannotRetry ? "Cannot retry (staging failed)" : "Retry inbound event"}
                  </Button>
                </div>
              </RecoveryItem>
            );
          })
        )}
      </RecoverySection>

      <RecoverySection
        title="Dead-Letter Queue (DLQ) Records"
        count={dlqRecords.length}
        tone={dlqRecords.length > 0 ? "amber" : "neutral"}
      >
        {dlqRecords.length === 0 ? (
          <p className="field-hint">No dead-letter queue records recorded.</p>
        ) : (
          <DlqTable records={dlqRecords} />
        )}
      </RecoverySection>
    </>
  );
}

export function MailRecoverySection(): ReactElement {
  const query = useQuery({
    queryKey: QUERY_KEY,
    queryFn: ({ signal }) => api<MailRecoveryResponse>("/api/mail-recovery", { signal }),
  });

  return (
    <SettingsQuerySection
      id="mail-recovery"
      description="Inspect and safely recover stopped outbound replies, failed inbound events, and dead-letter queue records."
      query={query}
      errorTitle="Could not load mail recovery queues"
      refreshLabel="Refresh"
      actions={
        <Button asChild variant="ghost" size="sm">
          <Link to="/inbox">Open Inbox</Link>
        </Button>
      }
    >
      {(data) => <RecoveryQueues data={data} />}
    </SettingsQuerySection>
  );
}
