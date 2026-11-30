// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { Clock, Moon } from "lucide-react";
import { useMemo, useState, type FormEvent, type ReactElement } from "react";
import { Button, Popover, PopoverContent, PopoverTrigger } from "../../components/ui";
import type { SnoozeTicketInput } from "../../hooks/useConversation";
import { api } from "../../lib/api";
import {
  computeSnoozePresets,
  formatDateTime,
  formatLocalDateTimeInputMin,
} from "../../lib/format";
import type { SlaOverviewResponse, TicketRecord } from "../../types/api";

export interface SnoozePopoverProps {
  readonly orgId: string | undefined;
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly isSnoozing?: boolean;
  readonly onSnooze: (input: SnoozeTicketInput) => Promise<unknown>;
  /** Optional override for deterministic time in tests. */
  readonly nowMsOverride?: number;
}

export function SnoozePopover({
  orgId,
  open,
  onOpenChange,
  isSnoozing = false,
  onSnooze,
  nowMsOverride,
}: SnoozePopoverProps): ReactElement {
  const [openedAtMs, setOpenedAtMs] = useState<number>(() => nowMsOverride ?? Date.now());
  const [customDateTime, setCustomDateTime] = useState("");
  const [reason, setReason] = useState("");
  const [validationError, setValidationError] = useState<string | null>(null);

  const slaQuery = useQuery<SlaOverviewResponse>({
    queryKey: ["sla-settings", orgId],
    enabled: Boolean(orgId),
    queryFn: ({ signal }) =>
      api<SlaOverviewResponse>("/api/sla", {
        method: "GET",
        signal,
      }),
  });

  const referenceNowMs = nowMsOverride ?? openedAtMs;

  const presets = useMemo(
    () => computeSnoozePresets(referenceNowMs, slaQuery.data?.businessHours),
    [referenceNowMs, slaQuery.data?.businessHours],
  );

  const minDateTimeStr = useMemo(
    () => formatLocalDateTimeInputMin(referenceNowMs),
    [referenceNowMs],
  );

  const handleOpenChange = (nextOpen: boolean) => {
    if (nextOpen) {
      setOpenedAtMs(nowMsOverride ?? Date.now());
      setValidationError(null);
    }
    onOpenChange(nextOpen);
  };

  const applySnooze = async (untilMs: number) => {
    const trimmedReason = reason.trim();
    try {
      await onSnooze({
        until: untilMs,
        ...(trimmedReason.length > 0 ? { reason: trimmedReason } : {}),
      });
      setCustomDateTime("");
      setReason("");
      setValidationError(null);
      onOpenChange(false);
    } catch {
      // Error toast is emitted by useConversation.
    }
  };

  const handleCustomSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!customDateTime) {
      setValidationError("Choose a future date and time.");
      return;
    }
    const parsedMs = new Date(customDateTime).getTime();
    const floorMs = nowMsOverride ?? Date.now();
    if (!Number.isFinite(parsedMs) || parsedMs <= floorMs) {
      setValidationError("Snooze time must be in the future.");
      return;
    }
    setValidationError(null);
    void applySnooze(parsedMs);
  };

  return (
    <Popover open={open} onOpenChange={handleOpenChange}>
      <PopoverTrigger asChild>
        <Button variant="ghost" size="sm" aria-label="Snooze ticket">
          <Clock size={14} aria-hidden="true" />
          <span>Snooze</span>
          <kbd aria-hidden="true">Z</kbd>
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="snooze-menu" aria-label="Snooze options">
        <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
          <div className="menu-label">Snooze until</div>

          <div style={{ display: "flex", flexDirection: "column", gap: "2px" }}>
            {presets.map((preset) => (
              <button
                key={preset.id}
                type="button"
                className="menu-item"
                style={{ width: "100%", border: 0, background: "transparent", textAlign: "left" }}
                disabled={isSnoozing}
                onClick={() => {
                  void applySnooze(preset.untilMs);
                }}
              >
                <span>{preset.label}</span>
                <span className="thread-msg-meta">{preset.description}</span>
              </button>
            ))}
          </div>

          <div className="menu-separator" />

          <form
            onSubmit={handleCustomSubmit}
            style={{ display: "flex", flexDirection: "column", gap: "8px", padding: "0 4px" }}
          >
            <div className="field">
              <label htmlFor="snooze-custom-datetime" className="field-label">
                Custom date &amp; time
              </label>
              <input
                id="snooze-custom-datetime"
                type="datetime-local"
                className="input input--sm"
                min={minDateTimeStr}
                value={customDateTime}
                aria-invalid={validationError ? "true" : undefined}
                onChange={(event) => {
                  setCustomDateTime(event.target.value);
                  setValidationError(null);
                }}
              />
              {validationError ? (
                <span className="field-error" role="alert">
                  {validationError}
                </span>
              ) : null}
            </div>

            <div className="field">
              <label htmlFor="snooze-reason-input" className="field-label">
                Reason (optional)
              </label>
              <input
                id="snooze-reason-input"
                type="text"
                className="input input--sm"
                placeholder="Waiting on billing review…"
                maxLength={500}
                value={reason}
                onChange={(event) => setReason(event.target.value)}
              />
            </div>

            <Button type="submit" variant="primary" size="sm" loading={isSnoozing} fullWidth>
              Snooze ticket
            </Button>
          </form>
        </div>
      </PopoverContent>
    </Popover>
  );
}

export interface SnoozeBannerProps {
  readonly ticket: TicketRecord;
  readonly isUnsnoozing?: boolean;
  readonly onUnsnooze: () => Promise<unknown>;
}

export function SnoozeBanner({
  ticket,
  isUnsnoozing = false,
  onUnsnooze,
}: SnoozeBannerProps): ReactElement | null {
  const [renderedAtMs] = useState(() => Date.now());

  if (ticket.snoozedUntil === null || ticket.snoozedUntil <= renderedAtMs) {
    return null;
  }

  return (
    <div className="snooze-banner" role="status">
      <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
        <Moon size={15} aria-hidden="true" />
        <span>
          Snoozed until {formatDateTime(ticket.snoozedUntil)}
          {ticket.snoozeReason ? ` — ${ticket.snoozeReason}` : ""}
        </span>
        <span style={{ fontWeight: 400 }}>Customer replies wake this ticket early.</span>
      </div>
      <Button
        variant="ghost"
        size="sm"
        loading={isUnsnoozing}
        onClick={() => {
          void onUnsnooze().catch(() => undefined);
        }}
      >
        Unsnooze
      </Button>
    </div>
  );
}
