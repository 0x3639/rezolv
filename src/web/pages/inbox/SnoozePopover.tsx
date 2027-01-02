// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Clock, Moon } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import { Button } from "../../components/ui/Button";
import { Popover, PopoverContent, PopoverTrigger } from "../../components/ui/Popover";
import type { SnoozeTicketInput } from "../../hooks/useConversation";
import { useSlaSettings } from "../../hooks/useWorkspaceData";
import {
  computeSnoozePresets,
  formatDateTime,
  formatLocalDateTimeInputMin,
} from "../../lib/format";
import type { TicketRecord } from "../../types/api";

interface SnoozeFormProps {
  readonly orgId: string | undefined;
  readonly isSnoozing?: boolean;
  readonly onSnooze: (input: SnoozeTicketInput) => Promise<unknown>;
  /** Optional override for deterministic time in tests. */
  readonly nowMsOverride?: number;
}

interface SnoozePopoverProps extends SnoozeFormProps {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
}

export function SnoozePopover({
  open,
  onOpenChange,
  onSnooze,
  ...props
}: SnoozePopoverProps): ReactElement {
  return (
    <Popover open={open} onOpenChange={onOpenChange}>
      <PopoverTrigger asChild>
        <Button variant="ghost" size="sm" aria-label="Snooze ticket">
          <Clock size={14} aria-hidden="true" />
          <span>Snooze</span>
          <kbd aria-hidden="true">Z</kbd>
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="snooze-menu" aria-label="Snooze options">
        <SnoozeForm
          {...props}
          onSnooze={async (input) => {
            await onSnooze(input);
            onOpenChange(false);
          }}
        />
      </PopoverContent>
    </Popover>
  );
}

/** Mounted each time the popover opens, so the presets count from that moment. */
function SnoozeForm({
  orgId,
  isSnoozing = false,
  onSnooze,
  nowMsOverride,
}: SnoozeFormProps): ReactElement {
  const [openedAtMs] = useState(() => nowMsOverride ?? Date.now());
  const [customDateTime, setCustomDateTime] = useState("");
  const [reason, setReason] = useState("");
  const [validationError, setValidationError] = useState<string | null>(null);

  const sla = useSlaSettings(orgId);
  const presets = computeSnoozePresets(openedAtMs, sla.data?.businessHours);

  const applySnooze = (until: number) => {
    const trimmedReason = reason.trim();
    onSnooze({ until, ...(trimmedReason ? { reason: trimmedReason } : {}) }).catch(() => {
      // useConversation reports the error; the form stays open.
    });
  };

  const handleCustomSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!customDateTime) {
      setValidationError("Choose a future date and time.");
      return;
    }
    const until = new Date(customDateTime).getTime();
    if (!Number.isFinite(until) || until <= (nowMsOverride ?? Date.now())) {
      setValidationError("Snooze time must be in the future.");
      return;
    }
    applySnooze(until);
  };

  return (
    <div className="stack" style={{ gap: "8px" }}>
      <div className="menu-label">Snooze until</div>

      <div className="stack" style={{ gap: "2px" }}>
        {presets.map((preset) => (
          <button
            key={preset.id}
            type="button"
            className="menu-item menu-item--button"
            // Until the business hours are known, the presets follow the default ones.
            disabled={isSnoozing || sla.isLoading}
            onClick={() => applySnooze(preset.untilMs)}
          >
            <span>{preset.label}</span>
            <span className="thread-msg-meta">{preset.description}</span>
          </button>
        ))}
      </div>

      <div className="menu-separator" />

      <form
        onSubmit={handleCustomSubmit}
        className="stack"
        style={{ gap: "8px", padding: "0 4px" }}
      >
        <div className="field">
          <label htmlFor="snooze-custom-datetime" className="field-label">
            Custom date &amp; time
          </label>
          <input
            id="snooze-custom-datetime"
            type="datetime-local"
            className="input input--sm"
            min={formatLocalDateTimeInputMin(openedAtMs)}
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
  );
}

export function SnoozeBanner({
  ticket,
  isUnsnoozing,
  onUnsnooze,
}: {
  readonly ticket: TicketRecord;
  readonly isUnsnoozing: boolean;
  readonly onUnsnooze: () => void;
}): ReactElement | null {
  const [renderedAtMs] = useState(() => Date.now());

  if (ticket.snoozedUntil === null || ticket.snoozedUntil <= renderedAtMs) {
    return null;
  }

  return (
    <div className="snooze-banner" role="status">
      <div className="row">
        <Moon size={15} aria-hidden="true" />
        <span>
          Snoozed until {formatDateTime(ticket.snoozedUntil)}
          {ticket.snoozeReason ? ` — ${ticket.snoozeReason}` : ""}
        </span>
        <span style={{ fontWeight: 400 }}>Customer replies wake this ticket early.</span>
      </div>
      <Button variant="ghost" size="sm" loading={isUnsnoozing} onClick={onUnsnooze}>
        Unsnooze
      </Button>
    </div>
  );
}
