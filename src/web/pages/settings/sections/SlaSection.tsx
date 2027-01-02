// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Plus, Trash2 } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import { TICKET_PRIORITIES } from "../../../../shared/types";
import {
  Badge,
  Button,
  CheckboxField,
  ConfirmTargetDialog,
  EmptyState,
  FormError,
  SelectField,
  TextField,
} from "../../../components/ui";
import { useAppMutation } from "../../../hooks/useAppMutation";
import { useSlaSettings } from "../../../hooks/useWorkspaceData";
import { useWorkspace } from "../../../hooks/useWorkspace";
import { api, encodePathSegment } from "../../../lib";
import type {
  BusinessHoursDay,
  BusinessHoursSchedule,
  DayOfWeek,
  OkResponse,
  SlaPolicyItem,
  TicketPriority,
} from "../../../types/api";
import { SettingsQuerySection } from "./sectionMeta";

const DAYS: readonly { readonly dayOfWeek: DayOfWeek; readonly name: string }[] = [
  { dayOfWeek: 0, name: "Sunday" },
  { dayOfWeek: 1, name: "Monday" },
  { dayOfWeek: 2, name: "Tuesday" },
  { dayOfWeek: 3, name: "Wednesday" },
  { dayOfWeek: 4, name: "Thursday" },
  { dayOfWeek: 5, name: "Friday" },
  { dayOfWeek: 6, name: "Saturday" },
];

const COMMON_TIMEZONES = [
  "UTC",
  "America/New_York",
  "America/Chicago",
  "America/Denver",
  "America/Los_Angeles",
  "Europe/London",
  "Europe/Berlin",
  "Europe/Paris",
  "Asia/Singapore",
  "Asia/Tokyo",
  "Australia/Sydney",
] as const;

const PRIORITY_CHOICES: readonly { readonly value: TicketPriority | ""; readonly label: string }[] =
  [
    { value: "", label: "Default (all unmatched priorities)" },
    ...TICKET_PRIORITIES.map((value) => ({ value, label: value })),
  ];

/** Policies and business hours feed the due dates shown in ticket lists and counts. */
const SLA_QUERY_KEYS = [["sla-settings"], ["tickets"], ["ticket-counts"]];

const DEFAULT_START_MINUTE = 9 * 60;
const DEFAULT_END_MINUTE = 17 * 60;

function minutesToTimeStr(minutes: number): string {
  const clamped = Math.max(0, Math.min(1439, minutes));
  const hh = String(Math.floor(clamped / 60)).padStart(2, "0");
  const mm = String(clamped % 60).padStart(2, "0");
  return `${hh}:${mm}`;
}

function timeStrToMinutes(value: string): number {
  const [hhStr, mmStr] = value.split(":");
  const hh = Number(hhStr);
  const mm = Number(mmStr);
  if (!Number.isInteger(hh) || !Number.isInteger(mm)) {
    return DEFAULT_START_MINUTE;
  }
  return Math.max(0, Math.min(1440, hh * 60 + mm));
}

/** One row per weekday; days the schedule does not mention default to Mon–Fri, 9 to 5. */
function normalizeDays(source: readonly BusinessHoursDay[] = []): BusinessHoursDay[] {
  return DAYS.map(
    ({ dayOfWeek }) =>
      source.find((day) => day.dayOfWeek === dayOfWeek) ?? {
        dayOfWeek,
        enabled: dayOfWeek >= 1 && dayOfWeek <= 5,
        startMinute: DEFAULT_START_MINUTE,
        endMinute: DEFAULT_END_MINUTE,
      },
  );
}

function BusinessHoursForm({
  initial,
  canEdit,
}: {
  readonly initial: BusinessHoursSchedule | null;
  readonly canEdit: boolean;
}): ReactElement {
  const [enabled, setEnabled] = useState(initial?.enabled ?? true);
  const [timeZone, setTimeZone] = useState(initial?.timeZone ?? "UTC");
  const [days, setDays] = useState(() => normalizeDays(initial?.days));
  const [holidays, setHolidays] = useState<readonly string[]>(initial?.holidays ?? []);
  const [newHoliday, setNewHoliday] = useState("");

  const save = useAppMutation({
    mutationFn: (body: BusinessHoursSchedule) =>
      api<{ businessHours: BusinessHoursSchedule }>("/api/sla/business-hours", {
        method: "PUT",
        body,
      }),
    invalidate: SLA_QUERY_KEYS,
    success: "Business hours saved.",
    errorFallback: "Failed to save business hours.",
  });
  const locked = !canEdit || save.isPending;

  const updateDay = (dayOfWeek: DayOfWeek, patch: Partial<BusinessHoursDay>): void => {
    setDays((prev) => prev.map((d) => (d.dayOfWeek === dayOfWeek ? { ...d, ...patch } : d)));
  };

  const handleAddHoliday = (): void => {
    const trimmed = newHoliday.trim();
    if (!/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) {
      save.setFormError("Holiday must be in YYYY-MM-DD format.");
      return;
    }
    setHolidays((prev) => [...new Set([...prev, trimmed])].sort());
    setNewHoliday("");
    save.setFormError(null);
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (locked) {
      return;
    }
    if (timeZone.trim().length === 0) {
      save.setFormError("IANA timezone is required.");
      return;
    }
    save.mutate({ enabled, timeZone: timeZone.trim(), days, holidays });
  };

  return (
    <form className="card" onSubmit={handleSubmit} noValidate>
      <div className="card-header">
        <h3 className="card-title">Business Hours</h3>
        <CheckboxField checked={enabled} onChange={setEnabled} disabled={locked}>
          Enforce business hours
        </CheckboxField>
      </div>

      <FormError message={save.formError} style={{ marginBottom: "12px" }} />

      <div className="stack" style={{ gap: "14px" }}>
        <div>
          <TextField
            id="sla-timezone"
            label="IANA Timezone"
            list="sla-timezone-list"
            value={timeZone}
            onChange={setTimeZone}
            disabled={locked}
            placeholder="America/New_York"
          />
          <datalist id="sla-timezone-list">
            {COMMON_TIMEZONES.map((tz) => (
              <option key={tz} value={tz} />
            ))}
          </datalist>
        </div>

        <div className="stack" style={{ gap: "8px" }}>
          <span className="field-label">Weekly Schedule</span>
          {days.map((day) => {
            const name = DAYS[day.dayOfWeek]?.name ?? "";
            return (
              <div
                key={day.dayOfWeek}
                style={{
                  display: "grid",
                  gridTemplateColumns: "minmax(110px, 140px) repeat(2, minmax(110px, 1fr))",
                  alignItems: "center",
                  gap: "10px",
                }}
              >
                <CheckboxField
                  checked={day.enabled}
                  onChange={(checked) => updateDay(day.dayOfWeek, { enabled: checked })}
                  disabled={locked}
                >
                  {name}
                </CheckboxField>
                {(["start", "end"] as const).map((edge) => (
                  <input
                    key={edge}
                    type="time"
                    aria-label={`${name} ${edge} time`}
                    className="input input--sm"
                    value={minutesToTimeStr(day[`${edge}Minute`])}
                    onChange={(event) =>
                      updateDay(day.dayOfWeek, {
                        [`${edge}Minute`]: timeStrToMinutes(event.target.value),
                      })
                    }
                    disabled={locked || !day.enabled}
                  />
                ))}
              </div>
            );
          })}
        </div>

        <div>
          <TextField
            id="sla-new-holiday"
            label="Holidays (YYYY-MM-DD)"
            type="date"
            compact
            value={newHoliday}
            onChange={setNewHoliday}
            disabled={locked}
            addon={
              <Button
                variant="ghost"
                size="sm"
                disabled={locked || newHoliday.trim().length === 0}
                onClick={handleAddHoliday}
              >
                Add holiday
              </Button>
            }
          />
          {holidays.length > 0 ? (
            <div className="row" style={{ gap: "6px", marginTop: "12px" }}>
              {holidays.map((date) => (
                <Badge key={date} className="font-mono">
                  {date}
                  {canEdit ? (
                    <button
                      type="button"
                      className="strong"
                      aria-label={`Remove holiday ${date}`}
                      onClick={() => setHolidays((prev) => prev.filter((h) => h !== date))}
                      style={{ marginLeft: "4px" }}
                    >
                      ×
                    </button>
                  ) : null}
                </Badge>
              ))}
            </div>
          ) : null}
        </div>

        <div className="form-actions">
          <Button
            type="submit"
            variant="primary"
            size="sm"
            disabled={!canEdit}
            loading={save.isPending}
          >
            Save business hours
          </Button>
        </div>
      </div>
    </form>
  );
}

type PolicyInput = Pick<
  SlaPolicyItem,
  "name" | "priority" | "firstResponseMinutes" | "resolutionMinutes" | "enabled"
>;

interface PolicyEditorProps {
  readonly editing: SlaPolicyItem | null;
  readonly busy: boolean;
  readonly onSubmit: (policy: PolicyInput) => void;
  readonly onCancel: () => void;
}

/** Empty means "no target"; `undefined` marks anything that is not a positive integer. */
function parseTargetMinutes(value: string): number | null | undefined {
  const trimmed = value.trim();
  if (trimmed === "") {
    return null;
  }
  const minutes = Number(trimmed);
  return Number.isInteger(minutes) && minutes >= 1 ? minutes : undefined;
}

function PolicyEditor({ editing, busy, onSubmit, onCancel }: PolicyEditorProps): ReactElement {
  const [name, setName] = useState(editing?.name ?? "");
  const [priority, setPriority] = useState<TicketPriority | "">(editing?.priority ?? "");
  const [firstResponse, setFirstResponse] = useState(String(editing?.firstResponseMinutes ?? ""));
  const [resolution, setResolution] = useState(String(editing?.resolutionMinutes ?? ""));
  const [enabled, setEnabled] = useState(editing?.enabled ?? true);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    const firstResponseMinutes = parseTargetMinutes(firstResponse);
    const resolutionMinutes = parseTargetMinutes(resolution);
    if (!name.trim()) {
      setError("Policy name is required.");
    } else if (firstResponseMinutes === undefined) {
      setError("First response minutes must be a positive integer.");
    } else if (resolutionMinutes === undefined) {
      setError("Resolution minutes must be a positive integer.");
    } else if (firstResponseMinutes === null && resolutionMinutes === null) {
      setError("Set at least one of First Response or Resolution target minutes.");
    } else {
      setError(null);
      onSubmit({
        name: name.trim(),
        priority: priority || null,
        firstResponseMinutes,
        resolutionMinutes,
        enabled,
      });
    }
  };

  return (
    <form className="card card--surface" onSubmit={handleSubmit} noValidate>
      <h4 className="strong" style={{ fontSize: "var(--text-ui)", marginBottom: "10px" }}>
        {editing ? `Edit SLA policy: ${editing.name}` : "Create SLA policy"}
      </h4>
      <FormError message={error} style={{ marginBottom: "10px" }} />

      <div className="form-grid">
        <TextField
          id="sla-policy-name"
          label="Policy name"
          compact
          value={name}
          onChange={setName}
          placeholder="Urgent SLA"
          disabled={busy}
          required
        />
        <SelectField
          id="sla-policy-priority"
          label="Applies to priority"
          compact
          value={priority}
          onChange={setPriority}
          options={PRIORITY_CHOICES}
          disabled={busy}
        />
        <TextField
          id="sla-policy-fr"
          label="First response (minutes)"
          type="number"
          min={1}
          compact
          value={firstResponse}
          onChange={setFirstResponse}
          placeholder="60"
          disabled={busy}
        />
        <TextField
          id="sla-policy-res"
          label="Resolution (minutes)"
          type="number"
          min={1}
          compact
          value={resolution}
          onChange={setResolution}
          placeholder="480"
          disabled={busy}
        />
      </div>

      <div className="row row--between" style={{ marginTop: "12px" }}>
        <CheckboxField checked={enabled} onChange={setEnabled} disabled={busy}>
          Policy enabled
        </CheckboxField>

        <div className="form-actions">
          {editing ? (
            <Button variant="ghost" size="sm" onClick={onCancel} disabled={busy}>
              Cancel
            </Button>
          ) : null}
          <Button type="submit" variant="primary" size="sm" loading={busy}>
            <Plus size={14} aria-hidden="true" />
            {editing ? "Save changes" : "Add policy"}
          </Button>
        </div>
      </div>
    </form>
  );
}

const formatTarget = (minutes: number | null): string => (minutes != null ? `${minutes}m` : "—");

export function SlaSection(): ReactElement {
  const { isAdmin: canEdit, orgId } = useWorkspace();

  // `null` edits nothing, i.e. shows the create form; `formKey` starts a fresh form.
  const [editing, setEditing] = useState<SlaPolicyItem | null>(null);
  const [formKey, setFormKey] = useState(0);
  const [deleteTarget, setDeleteTarget] = useState<SlaPolicyItem | null>(null);

  const openEditor = (policy: SlaPolicyItem | null): void => {
    setEditing(policy);
    setFormKey((prev) => prev + 1);
  };

  const query = useSlaSettings(orgId);

  const create = useAppMutation({
    mutationFn: (body: PolicyInput) =>
      api<{ policy: SlaPolicyItem }>("/api/sla/policies", { method: "POST", body }),
    // An emptied form keeps a second click from creating the same policy again.
    onSuccess: () => openEditor(null),
    invalidate: SLA_QUERY_KEYS,
    success: "SLA policy created.",
    errorFallback: "Failed to create SLA policy.",
  });

  const update = useAppMutation({
    mutationFn: ({ id, patch }: { readonly id: string; readonly patch: Partial<PolicyInput> }) =>
      api<{ policy: SlaPolicyItem }>(`/api/sla/policies/${encodePathSegment(id)}`, {
        method: "PATCH",
        body: patch,
      }),
    invalidate: SLA_QUERY_KEYS,
    success: "SLA policy updated.",
    errorFallback: "Failed to update SLA policy.",
  });

  const remove = useAppMutation({
    mutationFn: ({ id }: SlaPolicyItem) =>
      api<OkResponse>(`/api/sla/policies/${encodePathSegment(id)}`, { method: "DELETE" }),
    onSuccess: (_, policy) => {
      setDeleteTarget(null);
      if (editing?.id === policy.id) {
        openEditor(null);
      }
    },
    invalidate: SLA_QUERY_KEYS,
    success: "SLA policy deleted.",
    errorFallback: "Failed to delete SLA policy.",
  });

  return (
    <SettingsQuerySection
      id="sla"
      description="Configure IANA business hours, holiday exclusions, and response/resolution SLA policies."
      query={query}
      errorTitle="Could not load SLA configuration"
    >
      {({ businessHours, policies }) => (
        <>
          <BusinessHoursForm
            key={JSON.stringify(businessHours)}
            initial={businessHours}
            canEdit={canEdit}
          />

          <div className="card stack">
            <div className="card-header" style={{ marginBottom: 0 }}>
              <h3 className="card-title">SLA Policies</h3>
              <Badge>{policies.length}</Badge>
            </div>

            {canEdit ? (
              <PolicyEditor
                key={formKey}
                editing={editing}
                busy={create.isPending || update.isPending}
                onCancel={() => openEditor(null)}
                onSubmit={(policy) => {
                  if (editing) {
                    update.mutate(
                      { id: editing.id, patch: policy },
                      // Pausing another policy must not close this editor.
                      { onSuccess: () => openEditor(null) },
                    );
                  } else {
                    create.mutate(policy);
                  }
                }}
              />
            ) : null}

            {policies.length === 0 ? (
              <EmptyState
                title="No SLA policies configured"
                description="Create priority-specific or default SLA policies to track first-response and resolution targets."
              />
            ) : (
              <div className="stack" style={{ gap: "8px" }}>
                {policies.map((policy) => (
                  <div key={policy.id} className="card row row--between">
                    <div className="stack" style={{ gap: "4px" }}>
                      <div className="row">
                        <span className="strong">{policy.name}</span>
                        <Badge tone={policy.priority ? "blue" : "violet"}>
                          {policy.priority ? `Priority: ${policy.priority}` : "Default"}
                        </Badge>
                        <Badge tone={policy.enabled ? "green" : "neutral"}>
                          {policy.enabled ? "Enabled" : "Paused"}
                        </Badge>
                      </div>
                      <span className="field-hint">
                        First response: {formatTarget(policy.firstResponseMinutes)} · Resolution:{" "}
                        {formatTarget(policy.resolutionMinutes)}
                      </span>
                    </div>

                    {canEdit ? (
                      <div className="form-actions">
                        <Button
                          variant="ghost"
                          size="sm"
                          // The open editor has its own switch and would overwrite this one.
                          disabled={update.isPending || editing?.id === policy.id}
                          onClick={() =>
                            update.mutate({ id: policy.id, patch: { enabled: !policy.enabled } })
                          }
                        >
                          {policy.enabled ? "Pause" : "Enable"}
                        </Button>
                        <Button variant="ghost" size="sm" onClick={() => openEditor(policy)}>
                          Edit
                        </Button>
                        <Button variant="danger" size="sm" onClick={() => setDeleteTarget(policy)}>
                          <Trash2 size={14} aria-hidden="true" />
                          Delete
                        </Button>
                      </div>
                    ) : null}
                  </div>
                ))}
              </div>
            )}
          </div>

          <ConfirmTargetDialog
            target={deleteTarget}
            onClose={() => setDeleteTarget(null)}
            title="Delete SLA policy?"
            description={({ name }) =>
              `Delete "${name}"? New tickets will no longer be evaluated against this policy.`
            }
            confirmLabel="Delete policy"
            busy={remove.isPending}
            onConfirm={remove.mutate}
          />
        </>
      )}
    </SettingsQuerySection>
  );
}
