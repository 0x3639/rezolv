// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Trash2 } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import {
  Badge,
  Button,
  ConfirmAlertDialog,
  EmptyState,
  ErrorState,
  SkeletonLines,
} from "../../../components/ui";
import { api, encodePathSegment, queryKeys } from "../../../lib";
import { useAuth } from "../../../providers/AuthProvider";
import { useToast } from "../../../providers/ToastProvider";
import { TICKET_PRIORITIES } from "../../../../shared/types";
import type {
  BusinessHoursDay,
  BusinessHoursSchedule,
  DayOfWeek,
  SlaOverviewResponse,
  SlaPolicyItem,
  TicketPriority,
} from "../../../types/api";
import { getErrorMessage, isAdminRole, SettingsSectionShell } from "./sectionMeta";

const DAY_LABELS: readonly { readonly dayOfWeek: DayOfWeek; readonly name: string }[] = [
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

const DEFAULT_DAYS: readonly BusinessHoursDay[] = DAY_LABELS.map(({ dayOfWeek }) => ({
  dayOfWeek,
  enabled: dayOfWeek >= 1 && dayOfWeek <= 5,
  startMinute: 540,
  endMinute: 1020,
}));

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
    return 540;
  }
  return Math.max(0, Math.min(1440, hh * 60 + mm));
}

function normalizeDays(source: readonly BusinessHoursDay[] | undefined): BusinessHoursDay[] {
  const map = new Map<DayOfWeek, BusinessHoursDay>();
  for (const d of DEFAULT_DAYS) {
    map.set(d.dayOfWeek, d);
  }
  if (source) {
    for (const d of source) {
      map.set(d.dayOfWeek, d);
    }
  }
  return DAY_LABELS.map(({ dayOfWeek }) => map.get(dayOfWeek)!);
}

function BusinessHoursForm({
  initial,
  canEdit,
  onSaved,
}: {
  readonly initial: BusinessHoursSchedule | null;
  readonly canEdit: boolean;
  readonly onSaved: () => Promise<void>;
}): ReactElement {
  const toast = useToast();
  const [enabled, setEnabled] = useState(initial?.enabled ?? true);
  const [timeZone, setTimeZone] = useState(initial?.timeZone ?? "UTC");
  const [days, setDays] = useState<BusinessHoursDay[]>(() => normalizeDays(initial?.days));
  const [holidays, setHolidays] = useState<string[]>(() => [...(initial?.holidays ?? [])]);
  const [newHoliday, setNewHoliday] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  const saveMutation = useMutation({
    mutationFn: (payload: BusinessHoursSchedule) =>
      api<{ businessHours: BusinessHoursSchedule }>("/api/sla/business-hours", {
        method: "PUT",
        body: payload,
      }),
    onSuccess: async () => {
      setFormError(null);
      await onSaved();
      toast.success("Business hours saved.");
    },
    onError: (err) => {
      const msg = getErrorMessage(err, "Failed to save business hours.");
      setFormError(msg);
      toast.error(msg);
    },
  });

  const updateDay = (dayOfWeek: DayOfWeek, patch: Partial<BusinessHoursDay>): void => {
    setDays((prev) => prev.map((d) => (d.dayOfWeek === dayOfWeek ? { ...d, ...patch } : d)));
  };

  const handleAddHoliday = (): void => {
    const trimmed = newHoliday.trim();
    if (!/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) {
      setFormError("Holiday must be in YYYY-MM-DD format.");
      return;
    }
    if (!holidays.includes(trimmed)) {
      setHolidays((prev) => [...prev, trimmed].sort());
    }
    setNewHoliday("");
    setFormError(null);
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (!canEdit || saveMutation.isPending) {
      return;
    }
    if (timeZone.trim().length === 0) {
      setFormError("IANA timezone is required.");
      return;
    }
    setFormError(null);
    saveMutation.mutate({
      enabled,
      timeZone: timeZone.trim(),
      days,
      holidays,
    });
  };

  return (
    <form className="card" onSubmit={handleSubmit} noValidate>
      <div className="card-header">
        <h3 className="card-title">Business Hours</h3>
        <label
          style={{
            display: "flex",
            alignItems: "center",
            gap: "6px",
            fontSize: "var(--text-ui)",
            cursor: "pointer",
          }}
        >
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
            disabled={!canEdit || saveMutation.isPending}
          />
          <span>Enforce business hours</span>
        </label>
      </div>

      {formError ? (
        <div className="banner banner--red" role="alert" style={{ marginBottom: "12px" }}>
          <span>{formError}</span>
        </div>
      ) : null}

      <div style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
        <div className="field">
          <label className="field-label" htmlFor="sla-timezone">
            IANA Timezone
          </label>
          <input
            id="sla-timezone"
            list="sla-timezone-list"
            className="input"
            value={timeZone}
            onChange={(e) => setTimeZone(e.target.value)}
            disabled={!canEdit || saveMutation.isPending}
            placeholder="America/New_York"
          />
          <datalist id="sla-timezone-list">
            {COMMON_TIMEZONES.map((tz) => (
              <option key={tz} value={tz} />
            ))}
          </datalist>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
          <span className="field-label">Weekly Schedule</span>
          {DAY_LABELS.map(({ dayOfWeek, name }) => {
            const row = days.find((d) => d.dayOfWeek === dayOfWeek) ?? DEFAULT_DAYS[dayOfWeek]!;
            return (
              <div
                key={dayOfWeek}
                style={{
                  display: "grid",
                  gridTemplateColumns: "minmax(110px, 140px) repeat(2, minmax(110px, 1fr))",
                  alignItems: "center",
                  gap: "10px",
                }}
              >
                <label
                  style={{
                    display: "flex",
                    alignItems: "center",
                    gap: "8px",
                    fontSize: "var(--text-ui)",
                    cursor: "pointer",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={row.enabled}
                    onChange={(e) => updateDay(dayOfWeek, { enabled: e.target.checked })}
                    disabled={!canEdit || saveMutation.isPending}
                  />
                  <span>{name}</span>
                </label>
                <input
                  type="time"
                  aria-label={`${name} start time`}
                  className="input input--sm"
                  value={minutesToTimeStr(row.startMinute)}
                  onChange={(e) =>
                    updateDay(dayOfWeek, { startMinute: timeStrToMinutes(e.target.value) })
                  }
                  disabled={!canEdit || !row.enabled || saveMutation.isPending}
                />
                <input
                  type="time"
                  aria-label={`${name} end time`}
                  className="input input--sm"
                  value={minutesToTimeStr(row.endMinute)}
                  onChange={(e) =>
                    updateDay(dayOfWeek, { endMinute: timeStrToMinutes(e.target.value) })
                  }
                  disabled={!canEdit || !row.enabled || saveMutation.isPending}
                />
              </div>
            );
          })}
        </div>

        <div className="field">
          <label className="field-label" htmlFor="sla-new-holiday">
            Holidays (YYYY-MM-DD)
          </label>
          <div className="input-group">
            <input
              id="sla-new-holiday"
              type="date"
              className="input input--sm"
              value={newHoliday}
              onChange={(e) => setNewHoliday(e.target.value)}
              disabled={!canEdit || saveMutation.isPending}
            />
            <Button
              variant="ghost"
              size="sm"
              disabled={!canEdit || saveMutation.isPending || newHoliday.trim().length === 0}
              onClick={handleAddHoliday}
            >
              Add holiday
            </Button>
          </div>
          {holidays.length > 0 ? (
            <div style={{ display: "flex", flexWrap: "wrap", gap: "6px", marginTop: "6px" }}>
              {holidays.map((dateStr) => (
                <Badge key={dateStr} tone="neutral" style={{ fontFamily: "var(--font-mono)" }}>
                  {dateStr}
                  {canEdit ? (
                    <button
                      type="button"
                      aria-label={`Remove holiday ${dateStr}`}
                      onClick={() => setHolidays((prev) => prev.filter((h) => h !== dateStr))}
                      style={{ marginLeft: "4px", fontWeight: "var(--weight-bold)" }}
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
            loading={saveMutation.isPending}
          >
            Save business hours
          </Button>
        </div>
      </div>
    </form>
  );
}

interface PolicyEditorProps {
  readonly editing: SlaPolicyItem | null;
  readonly busy: boolean;
  readonly onSubmit: (payload: {
    name: string;
    priority: TicketPriority | null;
    firstResponseMinutes: number | null;
    resolutionMinutes: number | null;
    enabled: boolean;
  }) => void;
  readonly onCancel?: () => void;
}

function PolicyEditor({ editing, busy, onSubmit, onCancel }: PolicyEditorProps): ReactElement {
  const [name, setName] = useState(editing?.name ?? "");
  const [priority, setPriority] = useState<string>(editing?.priority ?? "");
  const [firstResponse, setFirstResponse] = useState(
    editing?.firstResponseMinutes != null ? String(editing.firstResponseMinutes) : "",
  );
  const [resolution, setResolution] = useState(
    editing?.resolutionMinutes != null ? String(editing.resolutionMinutes) : "",
  );
  const [enabled, setEnabled] = useState(editing?.enabled ?? true);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    const trimmedName = name.trim();
    if (!trimmedName) {
      setError("Policy name is required.");
      return;
    }
    const frNum = firstResponse.trim() ? Number(firstResponse.trim()) : null;
    const resNum = resolution.trim() ? Number(resolution.trim()) : null;
    if (frNum !== null && (!Number.isInteger(frNum) || frNum < 1)) {
      setError("First response minutes must be a positive integer.");
      return;
    }
    if (resNum !== null && (!Number.isInteger(resNum) || resNum < 1)) {
      setError("Resolution minutes must be a positive integer.");
      return;
    }
    if (frNum === null && resNum === null) {
      setError("Set at least one of First Response or Resolution target minutes.");
      return;
    }
    setError(null);
    onSubmit({
      name: trimmedName,
      priority: priority ? (priority as TicketPriority) : null,
      firstResponseMinutes: frNum,
      resolutionMinutes: resNum,
      enabled,
    });
  };

  return (
    <form className="card card--surface" onSubmit={handleSubmit} noValidate>
      <h4
        style={{
          fontSize: "var(--text-ui)",
          fontWeight: "var(--weight-bold)",
          marginBottom: "10px",
        }}
      >
        {editing ? `Edit SLA policy: ${editing.name}` : "Create SLA policy"}
      </h4>
      {error ? (
        <div className="banner banner--red" role="alert" style={{ marginBottom: "10px" }}>
          <span>{error}</span>
        </div>
      ) : null}

      <div className="form-grid">
        <div className="field">
          <label className="field-label" htmlFor="sla-policy-name">
            Policy name
          </label>
          <input
            id="sla-policy-name"
            className="input input--sm"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Urgent SLA"
            disabled={busy}
            required
          />
        </div>

        <div className="field">
          <label className="field-label" htmlFor="sla-policy-priority">
            Applies to priority
          </label>
          <select
            id="sla-policy-priority"
            className="select select--sm"
            value={priority}
            onChange={(e) => setPriority(e.target.value)}
            disabled={busy}
          >
            <option value="">Default (all unmatched priorities)</option>
            {TICKET_PRIORITIES.map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>
        </div>

        <div className="field">
          <label className="field-label" htmlFor="sla-policy-fr">
            First response (minutes)
          </label>
          <input
            id="sla-policy-fr"
            type="number"
            min={1}
            className="input input--sm"
            value={firstResponse}
            onChange={(e) => setFirstResponse(e.target.value)}
            placeholder="60"
            disabled={busy}
          />
        </div>

        <div className="field">
          <label className="field-label" htmlFor="sla-policy-res">
            Resolution (minutes)
          </label>
          <input
            id="sla-policy-res"
            type="number"
            min={1}
            className="input input--sm"
            value={resolution}
            onChange={(e) => setResolution(e.target.value)}
            placeholder="480"
            disabled={busy}
          />
        </div>
      </div>

      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "12px",
          flexWrap: "wrap",
          marginTop: "12px",
        }}
      >
        <label
          style={{
            display: "flex",
            alignItems: "center",
            gap: "6px",
            fontSize: "var(--text-ui)",
            cursor: "pointer",
          }}
        >
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
            disabled={busy}
          />
          <span>Policy enabled</span>
        </label>

        <div className="form-actions">
          {onCancel ? (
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

export function SlaSection(): ReactElement {
  const { session } = useAuth();
  const canEdit = isAdminRole(session?.role);
  const toast = useToast();
  const queryClient = useQueryClient();

  const [editingPolicy, setEditingPolicy] = useState<SlaPolicyItem | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<SlaPolicyItem | null>(null);

  const query = useQuery({
    queryKey: queryKeys.slaSettings(),
    queryFn: ({ signal }) => api<SlaOverviewResponse>("/api/sla", { signal }),
  });

  const invalidateSla = async (): Promise<void> => {
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: queryKeys.slaSettings() }),
      queryClient.invalidateQueries({ queryKey: queryKeys.tickets() }),
      queryClient.invalidateQueries({ queryKey: queryKeys.ticketCounts() }),
    ]);
  };

  const createPolicyMutation = useMutation({
    mutationFn: (payload: {
      name: string;
      priority: TicketPriority | null;
      firstResponseMinutes: number | null;
      resolutionMinutes: number | null;
      enabled: boolean;
    }) =>
      api<{ policy: SlaPolicyItem }>("/api/sla/policies", {
        method: "POST",
        body: payload,
      }),
    onSuccess: async () => {
      await invalidateSla();
      toast.success("SLA policy created.");
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "Failed to create SLA policy."));
    },
  });

  const updatePolicyMutation = useMutation({
    mutationFn: ({
      id,
      patch,
    }: {
      id: string;
      patch: {
        name?: string;
        priority?: TicketPriority | null;
        firstResponseMinutes?: number | null;
        resolutionMinutes?: number | null;
        enabled?: boolean;
      };
    }) =>
      api<{ policy: SlaPolicyItem }>(`/api/sla/policies/${encodePathSegment(id)}`, {
        method: "PATCH",
        body: patch,
      }),
    onSuccess: async () => {
      setEditingPolicy(null);
      await invalidateSla();
      toast.success("SLA policy updated.");
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "Failed to update SLA policy."));
    },
  });

  const deletePolicyMutation = useMutation({
    mutationFn: (id: string) =>
      api<{ ok: true }>(`/api/sla/policies/${encodePathSegment(id)}`, {
        method: "DELETE",
      }),
    onSuccess: async () => {
      setDeleteTarget(null);
      await invalidateSla();
      toast.success("SLA policy deleted.");
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "Failed to delete SLA policy."));
    },
  });

  if (query.isPending) {
    return (
      <SettingsSectionShell
        id="sla"
        title="SLA"
        description="Configure IANA business hours, holiday exclusions, and response/resolution SLA policies."
      >
        <SkeletonLines lines={5} />
      </SettingsSectionShell>
    );
  }

  if (query.isError) {
    return (
      <SettingsSectionShell
        id="sla"
        title="SLA"
        description="Configure IANA business hours, holiday exclusions, and response/resolution SLA policies."
      >
        <ErrorState
          title="Could not load SLA configuration"
          error={query.error}
          onRetry={() => {
            void query.refetch();
          }}
        />
      </SettingsSectionShell>
    );
  }

  const { businessHours, policies } = query.data;
  const bhKey = JSON.stringify(businessHours ?? "none");

  return (
    <SettingsSectionShell
      id="sla"
      title="SLA"
      description="Configure IANA business hours, holiday exclusions, and response/resolution SLA policies."
    >
      <BusinessHoursForm
        key={bhKey}
        initial={businessHours}
        canEdit={canEdit}
        onSaved={invalidateSla}
      />

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
        <div className="card-header" style={{ marginBottom: 0 }}>
          <h3 className="card-title">SLA Policies</h3>
          <Badge tone="neutral">{policies.length}</Badge>
        </div>

        {canEdit ? (
          <PolicyEditor
            key={editingPolicy ? `${editingPolicy.id}:${editingPolicy.updatedAt}` : "new"}
            editing={editingPolicy}
            busy={createPolicyMutation.isPending || updatePolicyMutation.isPending}
            onCancel={editingPolicy ? () => setEditingPolicy(null) : undefined}
            onSubmit={(payload) => {
              if (editingPolicy) {
                updatePolicyMutation.mutate({ id: editingPolicy.id, patch: payload });
              } else {
                createPolicyMutation.mutate(payload);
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
          <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
            {policies.map((policy) => (
              <div
                key={policy.id}
                className="card"
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: "12px",
                  flexWrap: "wrap",
                }}
              >
                <div style={{ display: "flex", flexDirection: "column", gap: "4px" }}>
                  <div
                    style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}
                  >
                    <span style={{ fontWeight: "var(--weight-bold)" }}>{policy.name}</span>
                    <Badge tone={policy.priority ? "blue" : "violet"}>
                      {policy.priority ? `Priority: ${policy.priority}` : "Default"}
                    </Badge>
                    <Badge tone={policy.enabled ? "green" : "neutral"}>
                      {policy.enabled ? "Enabled" : "Paused"}
                    </Badge>
                  </div>
                  <span className="field-hint">
                    First response:{" "}
                    {policy.firstResponseMinutes != null ? `${policy.firstResponseMinutes}m` : "—"}{" "}
                    · Resolution:{" "}
                    {policy.resolutionMinutes != null ? `${policy.resolutionMinutes}m` : "—"}
                  </span>
                </div>

                {canEdit ? (
                  <div className="form-actions">
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={updatePolicyMutation.isPending}
                      onClick={() =>
                        updatePolicyMutation.mutate({
                          id: policy.id,
                          patch: { enabled: !policy.enabled },
                        })
                      }
                    >
                      {policy.enabled ? "Pause" : "Enable"}
                    </Button>
                    <Button variant="ghost" size="sm" onClick={() => setEditingPolicy(policy)}>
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

      <ConfirmAlertDialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title="Delete SLA policy?"
        description={
          deleteTarget
            ? `Delete "${deleteTarget.name}"? New tickets will no longer be evaluated against this policy.`
            : ""
        }
        confirmLabel="Delete policy"
        busy={deletePolicyMutation.isPending}
        onConfirm={() => {
          if (deleteTarget) {
            deletePolicyMutation.mutate(deleteTarget.id);
          }
        }}
      />
    </SettingsSectionShell>
  );
}
