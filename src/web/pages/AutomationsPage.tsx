// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, Pause, Pencil, Play, Plus, Trash2, Zap } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import { Link } from "react-router";
import {
  Badge,
  Button,
  ConfirmAlertDialog,
  EmptyState,
  ErrorState,
  SkeletonLines,
} from "../components/ui";
import { api, encodePathSegment, formatRelativeTime } from "../lib";
import { useAuth, useToast } from "../providers";
import type {
  AutomationAction,
  AutomationCondition,
  AutomationRuleRecord,
  AutomationRunRecord,
  InboxesListResponse,
  MembersListResponse,
  OrganizationInbox,
  OrganizationMember,
  PaginatedResponse,
  TagRecord,
  TeamRecord,
  TicketPriority,
  TicketStatus,
} from "../types/api";

const PRIORITIES: readonly TicketPriority[] = ["low", "normal", "high", "urgent"];
const STATUSES: readonly TicketStatus[] = [
  "open",
  "pending",
  "waiting_customer",
  "resolved",
  "closed",
];

type ConditionType = AutomationCondition["type"];
type ActionType = AutomationAction["type"];

const CONDITION_LABELS: Readonly<Record<ConditionType, string>> = {
  inbox_id: "Inbox",
  priority: "Priority",
  status: "Status",
  subject_contains: "Subject contains",
  customer_tag: "Customer tag",
  ticket_tag: "Ticket tag",
};

const ACTION_LABELS: Readonly<Record<ActionType, string>> = {
  set_priority: "Set priority",
  set_status: "Set status",
  assign_user: "Assign member",
  assign_team: "Assign team",
  add_tag: "Add tag",
  remove_tag: "Remove tag",
  snooze_minutes: "Snooze (minutes)",
};

type EditorState =
  | { readonly mode: "closed" }
  | { readonly mode: "create" }
  | { readonly mode: "edit"; readonly rule: AutomationRuleRecord };

function defaultConditionForType(
  type: ConditionType,
  inboxes: readonly OrganizationInbox[],
  tags: readonly TagRecord[],
): AutomationCondition {
  switch (type) {
    case "inbox_id":
      return { type: "inbox_id", operator: "equals", value: inboxes[0]?.id ?? "" };
    case "priority":
      return { type: "priority", operator: "equals", value: "high" };
    case "status":
      return { type: "status", operator: "equals", value: "open" };
    case "subject_contains":
      return { type: "subject_contains", operator: "contains", value: "" };
    case "customer_tag":
      return { type: "customer_tag", operator: "has", value: tags[0]?.id ?? "" };
    case "ticket_tag":
      return { type: "ticket_tag", operator: "has", value: tags[0]?.id ?? "" };
  }
}

function defaultActionForType(
  type: ActionType,
  members: readonly OrganizationMember[],
  teams: readonly TeamRecord[],
  tags: readonly TagRecord[],
): AutomationAction {
  switch (type) {
    case "set_priority":
      return { type: "set_priority", value: "high" };
    case "set_status":
      return { type: "set_status", value: "open" };
    case "assign_user":
      return { type: "assign_user", value: members[0]?.userId ?? "" };
    case "assign_team":
      return { type: "assign_team", value: teams[0]?.id ?? "" };
    case "add_tag":
      return { type: "add_tag", value: tags[0]?.id ?? "" };
    case "remove_tag":
      return { type: "remove_tag", value: tags[0]?.id ?? "" };
    case "snooze_minutes":
      return { type: "snooze_minutes", value: 60 };
  }
}

function summarizeCondition(
  cond: AutomationCondition,
  inboxMap: ReadonlyMap<string, string>,
  tagMap: ReadonlyMap<string, string>,
): string {
  const label = CONDITION_LABELS[cond.type];
  if (cond.type === "inbox_id") {
    return `${label} ${cond.operator ?? "equals"} ${inboxMap.get(cond.value) ?? cond.value}`;
  }
  if (cond.type === "customer_tag" || cond.type === "ticket_tag") {
    return `${label} ${cond.operator ?? "has"} ${tagMap.get(cond.value) ?? cond.value}`;
  }
  return `${label} ${cond.operator ?? "equals"} "${cond.value}"`;
}

function summarizeAction(
  action: AutomationAction,
  memberMap: ReadonlyMap<string, string>,
  teamMap: ReadonlyMap<string, string>,
  tagMap: ReadonlyMap<string, string>,
): string {
  switch (action.type) {
    case "set_priority":
      return `Set priority → ${action.value}`;
    case "set_status":
      return `Set status → ${action.value}`;
    case "assign_user":
      return `Assign → ${memberMap.get(action.value) ?? action.value}`;
    case "assign_team":
      return `Assign team → ${teamMap.get(action.value) ?? action.value}`;
    case "add_tag":
      return `Add tag → ${tagMap.get(action.value) ?? action.value}`;
    case "remove_tag":
      return `Remove tag → ${tagMap.get(action.value) ?? action.value}`;
    case "snooze_minutes":
      return `Snooze → ${action.value}m`;
  }
}

interface RuleEditorProps {
  readonly initialRule: AutomationRuleRecord | null;
  readonly activeMembers: readonly OrganizationMember[];
  readonly activeInboxes: readonly OrganizationInbox[];
  readonly tags: readonly TagRecord[];
  readonly teams: readonly TeamRecord[];
  readonly busy: boolean;
  readonly onCancel: () => void;
  readonly onSubmit: (payload: {
    readonly name: string;
    readonly enabled: boolean;
    readonly conditions: readonly AutomationCondition[];
    readonly actions: readonly AutomationAction[];
  }) => void;
}

function RuleEditor({
  initialRule,
  activeMembers,
  activeInboxes,
  tags,
  teams,
  busy,
  onCancel,
  onSubmit,
}: RuleEditorProps): ReactElement {
  const [name, setName] = useState(initialRule?.name ?? "");
  const [enabled, setEnabled] = useState(initialRule ? initialRule.enabled : true);
  const [conditions, setConditions] = useState<AutomationCondition[]>(() =>
    initialRule ? [...initialRule.conditions] : [],
  );
  const [actions, setActions] = useState<AutomationAction[]>(() =>
    initialRule && initialRule.actions.length > 0
      ? [...initialRule.actions]
      : [{ type: "set_priority", value: "high" }],
  );
  const [validationError, setValidationError] = useState<string | null>(null);

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setValidationError(null);
    const trimmedName = name.trim();
    if (!trimmedName) {
      setValidationError("Rule name is required.");
      return;
    }
    if (actions.length === 0) {
      setValidationError("Add at least one action.");
      return;
    }
    for (const cond of conditions) {
      if (cond.value.trim().length === 0) {
        setValidationError(`Condition "${CONDITION_LABELS[cond.type]}" requires a value.`);
        return;
      }
    }
    for (const act of actions) {
      if (act.type === "snooze_minutes") {
        if (!Number.isInteger(act.value) || act.value < 1) {
          setValidationError("Snooze minutes must be a positive whole number.");
          return;
        }
      } else if (act.value.trim().length === 0) {
        setValidationError(`Action "${ACTION_LABELS[act.type]}" requires a value.`);
        return;
      }
    }
    onSubmit({
      name: trimmedName,
      enabled,
      conditions,
      actions,
    });
  };

  return (
    <form
      onSubmit={handleSubmit}
      className="card"
      style={{ display: "flex", flexDirection: "column", gap: "16px" }}
      aria-label={initialRule ? `Edit rule ${initialRule.name}` : "Create automation rule"}
    >
      <div className="card-header" style={{ marginBottom: 0 }}>
        <h2 className="card-title">
          {initialRule ? `Edit rule: ${initialRule.name}` : "New automation rule"}
        </h2>
        <label
          style={{
            display: "inline-flex",
            alignItems: "center",
            gap: "6px",
            fontSize: "var(--text-ui)",
            fontWeight: 700,
          }}
        >
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          <span>Enabled</span>
        </label>
      </div>

      {validationError ? (
        <div className="banner banner--red" role="alert">
          {validationError}
        </div>
      ) : null}

      <div className="field">
        <label className="field-label" htmlFor="automation-rule-name">
          Rule name
        </label>
        <input
          id="automation-rule-name"
          className="input"
          placeholder="e.g. Escalate billing tickets"
          value={name}
          onChange={(e) => setName(e.target.value)}
          required
        />
      </div>

      {/* Conditions */}
      <fieldset
        style={{
          border: "1px solid var(--border-subtle)",
          borderRadius: "var(--radius-md)",
          padding: "12px",
          display: "flex",
          flexDirection: "column",
          gap: "10px",
        }}
      >
        <legend className="field-label" style={{ padding: "0 4px" }}>
          Conditions (all must match)
        </legend>

        {conditions.length === 0 ? (
          <p className="field-hint">No conditions — matches all incoming/updated tickets.</p>
        ) : (
          conditions.map((cond, idx) => (
            <div
              key={idx}
              style={{
                display: "grid",
                gridTemplateColumns:
                  "minmax(150px, 1fr) minmax(120px, 0.8fr) minmax(160px, 1.4fr) auto",
                gap: "8px",
                alignItems: "center",
              }}
            >
              <select
                aria-label={`Condition ${idx + 1} field`}
                className="select select--sm"
                value={cond.type}
                onChange={(e) => {
                  const nextType = e.target.value as ConditionType;
                  setConditions((prev) =>
                    prev.map((item, i) =>
                      i === idx ? defaultConditionForType(nextType, activeInboxes, tags) : item,
                    ),
                  );
                }}
              >
                {(Object.keys(CONDITION_LABELS) as ConditionType[]).map((t) => (
                  <option key={t} value={t}>
                    {CONDITION_LABELS[t]}
                  </option>
                ))}
              </select>

              {cond.type === "subject_contains" ? (
                <select
                  aria-label={`Condition ${idx + 1} operator`}
                  className="select select--sm"
                  value={cond.operator ?? "contains"}
                  onChange={(e) => {
                    const operator = e.target.value as "contains" | "not_contains";
                    setConditions((prev) =>
                      prev.map((item, i) =>
                        i === idx && item.type === "subject_contains"
                          ? { ...item, operator }
                          : item,
                      ),
                    );
                  }}
                >
                  <option value="contains">Contains</option>
                  <option value="not_contains">Does not contain</option>
                </select>
              ) : cond.type === "customer_tag" || cond.type === "ticket_tag" ? (
                <select
                  aria-label={`Condition ${idx + 1} operator`}
                  className="select select--sm"
                  value={cond.operator ?? "has"}
                  onChange={(e) => {
                    const operator = e.target.value as "has" | "not_has";
                    setConditions((prev) =>
                      prev.map((item, i) =>
                        i === idx && (item.type === "customer_tag" || item.type === "ticket_tag")
                          ? { ...item, operator }
                          : item,
                      ),
                    );
                  }}
                >
                  <option value="has">Has</option>
                  <option value="not_has">Does not have</option>
                </select>
              ) : (
                <select
                  aria-label={`Condition ${idx + 1} operator`}
                  className="select select--sm"
                  value={cond.operator ?? "equals"}
                  onChange={(e) => {
                    const operator = e.target.value as "equals" | "not_equals";
                    setConditions((prev) =>
                      prev.map((item, i) =>
                        i === idx &&
                        (item.type === "inbox_id" ||
                          item.type === "priority" ||
                          item.type === "status")
                          ? { ...item, operator }
                          : item,
                      ),
                    );
                  }}
                >
                  <option value="equals">Equals</option>
                  <option value="not_equals">Not equals</option>
                </select>
              )}

              {/* Condition value control */}
              {cond.type === "inbox_id" ? (
                <select
                  aria-label={`Condition ${idx + 1} value`}
                  className="select select--sm"
                  value={cond.value}
                  onChange={(e) => {
                    const value = e.target.value;
                    setConditions((prev) =>
                      prev.map((item, i) =>
                        i === idx && item.type === "inbox_id" ? { ...item, value } : item,
                      ),
                    );
                  }}
                >
                  {activeInboxes.length === 0 ? <option value="">No inboxes</option> : null}
                  {cond.value && !activeInboxes.some((inb) => inb.id === cond.value) ? (
                    <option value={cond.value}>{cond.value}</option>
                  ) : null}
                  {activeInboxes.map((inb) => (
                    <option key={inb.id} value={inb.id}>
                      {inb.name} ({inb.emailAddress})
                    </option>
                  ))}
                </select>
              ) : cond.type === "priority" ? (
                <select
                  aria-label={`Condition ${idx + 1} value`}
                  className="select select--sm"
                  value={cond.value}
                  onChange={(e) => {
                    const value = e.target.value as TicketPriority;
                    setConditions((prev) =>
                      prev.map((item, i) =>
                        i === idx && item.type === "priority" ? { ...item, value } : item,
                      ),
                    );
                  }}
                >
                  {PRIORITIES.map((p) => (
                    <option key={p} value={p}>
                      {p}
                    </option>
                  ))}
                </select>
              ) : cond.type === "status" ? (
                <select
                  aria-label={`Condition ${idx + 1} value`}
                  className="select select--sm"
                  value={cond.value}
                  onChange={(e) => {
                    const value = e.target.value as TicketStatus;
                    setConditions((prev) =>
                      prev.map((item, i) =>
                        i === idx && item.type === "status" ? { ...item, value } : item,
                      ),
                    );
                  }}
                >
                  {STATUSES.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
              ) : cond.type === "subject_contains" ? (
                <input
                  aria-label={`Condition ${idx + 1} value`}
                  className="input input--sm"
                  placeholder="Keyword…"
                  value={cond.value}
                  onChange={(e) => {
                    const value = e.target.value;
                    setConditions((prev) =>
                      prev.map((item, i) =>
                        i === idx && item.type === "subject_contains" ? { ...item, value } : item,
                      ),
                    );
                  }}
                />
              ) : tags.length > 0 ? (
                <select
                  aria-label={`Condition ${idx + 1} value`}
                  className="select select--sm"
                  value={cond.value}
                  onChange={(e) => {
                    const value = e.target.value;
                    setConditions((prev) =>
                      prev.map((item, i) =>
                        i === idx && (item.type === "customer_tag" || item.type === "ticket_tag")
                          ? { ...item, value }
                          : item,
                      ),
                    );
                  }}
                >
                  {cond.value && !tags.some((t) => t.id === cond.value || t.name === cond.value) ? (
                    <option value={cond.value}>{cond.value}</option>
                  ) : null}
                  {tags.map((tag) => (
                    <option key={tag.id} value={tag.id}>
                      {tag.name}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  aria-label={`Condition ${idx + 1} value`}
                  className="input input--sm"
                  placeholder="Tag name or ID"
                  value={cond.value}
                  onChange={(e) => {
                    const value = e.target.value;
                    setConditions((prev) =>
                      prev.map((item, i) =>
                        i === idx && (item.type === "customer_tag" || item.type === "ticket_tag")
                          ? { ...item, value }
                          : item,
                      ),
                    );
                  }}
                />
              )}

              <Button
                variant="ghost"
                size="sm"
                aria-label={`Remove condition ${idx + 1}`}
                onClick={() => setConditions((prev) => prev.filter((_, i) => i !== idx))}
              >
                <Trash2 size={14} aria-hidden="true" />
              </Button>
            </div>
          ))
        )}

        <div>
          <Button
            variant="ghost"
            size="sm"
            onClick={() =>
              setConditions((prev) => [
                ...prev,
                defaultConditionForType("subject_contains", activeInboxes, tags),
              ])
            }
          >
            <Plus size={14} aria-hidden="true" />
            Add condition
          </Button>
        </div>
      </fieldset>

      {/* Actions */}
      <fieldset
        style={{
          border: "1px solid var(--border-subtle)",
          borderRadius: "var(--radius-md)",
          padding: "12px",
          display: "flex",
          flexDirection: "column",
          gap: "10px",
        }}
      >
        <legend className="field-label" style={{ padding: "0 4px" }}>
          Actions
        </legend>

        {actions.map((action, idx) => (
          <div
            key={idx}
            style={{
              display: "grid",
              gridTemplateColumns: "minmax(160px, 1fr) minmax(180px, 1.5fr) auto",
              gap: "8px",
              alignItems: "center",
            }}
          >
            <select
              aria-label={`Action ${idx + 1} type`}
              className="select select--sm"
              value={action.type}
              onChange={(e) => {
                const nextType = e.target.value as ActionType;
                setActions((prev) =>
                  prev.map((item, i) =>
                    i === idx ? defaultActionForType(nextType, activeMembers, teams, tags) : item,
                  ),
                );
              }}
            >
              {(Object.keys(ACTION_LABELS) as ActionType[]).map((t) => (
                <option key={t} value={t}>
                  {ACTION_LABELS[t]}
                </option>
              ))}
            </select>

            {action.type === "set_priority" ? (
              <select
                aria-label={`Action ${idx + 1} value`}
                className="select select--sm"
                value={action.value}
                onChange={(e) => {
                  const value = e.target.value as TicketPriority;
                  setActions((prev) =>
                    prev.map((item, i) =>
                      i === idx && item.type === "set_priority" ? { ...item, value } : item,
                    ),
                  );
                }}
              >
                {PRIORITIES.map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>
            ) : action.type === "set_status" ? (
              <select
                aria-label={`Action ${idx + 1} value`}
                className="select select--sm"
                value={action.value}
                onChange={(e) => {
                  const value = e.target.value as TicketStatus;
                  setActions((prev) =>
                    prev.map((item, i) =>
                      i === idx && item.type === "set_status" ? { ...item, value } : item,
                    ),
                  );
                }}
              >
                {STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            ) : action.type === "assign_user" ? (
              <select
                aria-label={`Action ${idx + 1} value`}
                className="select select--sm"
                value={action.value}
                onChange={(e) => {
                  const value = e.target.value;
                  setActions((prev) =>
                    prev.map((item, i) =>
                      i === idx && item.type === "assign_user" ? { ...item, value } : item,
                    ),
                  );
                }}
              >
                {activeMembers.length === 0 ? <option value="">No active members</option> : null}
                {action.value && !activeMembers.some((m) => m.userId === action.value) ? (
                  <option value={action.value}>{action.value}</option>
                ) : null}
                {activeMembers.map((member) => (
                  <option key={member.userId} value={member.userId}>
                    {member.name} ({member.email})
                  </option>
                ))}
              </select>
            ) : action.type === "assign_team" ? (
              <select
                aria-label={`Action ${idx + 1} value`}
                className="select select--sm"
                value={action.value}
                onChange={(e) => {
                  const value = e.target.value;
                  setActions((prev) =>
                    prev.map((item, i) =>
                      i === idx && item.type === "assign_team" ? { ...item, value } : item,
                    ),
                  );
                }}
              >
                {teams.length === 0 ? <option value="">No teams</option> : null}
                {action.value && !teams.some((t) => t.id === action.value) ? (
                  <option value={action.value}>{action.value}</option>
                ) : null}
                {teams.map((team) => (
                  <option key={team.id} value={team.id}>
                    {team.name}
                  </option>
                ))}
              </select>
            ) : action.type === "snooze_minutes" ? (
              <input
                aria-label={`Action ${idx + 1} value`}
                type="number"
                min={1}
                max={43200}
                className="input input--sm"
                value={action.value}
                onChange={(e) => {
                  const value = Number.parseInt(e.target.value, 10);
                  setActions((prev) =>
                    prev.map((item, i) =>
                      i === idx && item.type === "snooze_minutes"
                        ? { ...item, value: Number.isFinite(value) ? value : 1 }
                        : item,
                    ),
                  );
                }}
              />
            ) : tags.length > 0 ? (
              <select
                aria-label={`Action ${idx + 1} value`}
                className="select select--sm"
                value={action.value}
                onChange={(e) => {
                  const value = e.target.value;
                  setActions((prev) =>
                    prev.map((item, i) =>
                      i === idx && (item.type === "add_tag" || item.type === "remove_tag")
                        ? { ...item, value }
                        : item,
                    ),
                  );
                }}
              >
                {action.value &&
                !tags.some((t) => t.id === action.value || t.name === action.value) ? (
                  <option value={action.value}>{action.value}</option>
                ) : null}
                {tags.map((tag) => (
                  <option key={tag.id} value={tag.id}>
                    {tag.name}
                  </option>
                ))}
              </select>
            ) : (
              <input
                aria-label={`Action ${idx + 1} value`}
                className="input input--sm"
                placeholder="Tag name or ID"
                value={action.value}
                onChange={(e) => {
                  const value = e.target.value;
                  setActions((prev) =>
                    prev.map((item, i) =>
                      i === idx && (item.type === "add_tag" || item.type === "remove_tag")
                        ? { ...item, value }
                        : item,
                    ),
                  );
                }}
              />
            )}

            <Button
              variant="ghost"
              size="sm"
              aria-label={`Remove action ${idx + 1}`}
              disabled={actions.length <= 1}
              onClick={() => setActions((prev) => prev.filter((_, i) => i !== idx))}
            >
              <Trash2 size={14} aria-hidden="true" />
            </Button>
          </div>
        ))}

        <div>
          <Button
            variant="ghost"
            size="sm"
            onClick={() =>
              setActions((prev) => [
                ...prev,
                defaultActionForType("set_priority", activeMembers, teams, tags),
              ])
            }
          >
            <Plus size={14} aria-hidden="true" />
            Add action
          </Button>
        </div>
      </fieldset>

      <div className="form-actions">
        <Button variant="ghost" size="sm" disabled={busy} onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" variant="primary" size="sm" loading={busy}>
          {initialRule ? "Save changes" : "Create rule"}
        </Button>
      </div>
    </form>
  );
}

export function AutomationsPage(): ReactElement {
  const { session } = useAuth();
  const orgId = session?.organization.id ?? "workspace";
  const isAdminOrOwner = session?.role === "admin" || session?.role === "owner";
  const queryClient = useQueryClient();
  const toast = useToast();

  const [editorState, setEditorState] = useState<EditorState>({ mode: "closed" });
  const [deleteTarget, setDeleteTarget] = useState<AutomationRuleRecord | null>(null);

  const rulesQuery = useQuery({
    queryKey: ["automations", orgId],
    queryFn: ({ signal }) =>
      api<{ items: readonly AutomationRuleRecord[] }>("/api/automations", { signal }),
  });

  const runsQuery = useQuery({
    queryKey: ["automation-runs", orgId],
    queryFn: ({ signal }) =>
      api<PaginatedResponse<AutomationRunRecord>>("/api/automations/runs", { signal }),
  });

  const membersQuery = useQuery({
    queryKey: ["members", orgId],
    queryFn: ({ signal }) => api<MembersListResponse>("/api/organization/members", { signal }),
  });

  const tagsQuery = useQuery({
    queryKey: ["tags", orgId],
    queryFn: ({ signal }) => api<{ items: readonly TagRecord[] }>("/api/tags", { signal }),
  });

  const inboxesQuery = useQuery({
    queryKey: ["inboxes", orgId],
    queryFn: ({ signal }) => api<InboxesListResponse>("/api/organization/inboxes", { signal }),
  });

  const teamsQuery = useQuery({
    queryKey: ["teams", orgId],
    queryFn: ({ signal }) =>
      api<{ items: readonly TeamRecord[] }>("/api/operations/teams", { signal }),
  });

  const activeMembers = (membersQuery.data?.items ?? []).filter((m) => !m.disabled);
  const activeInboxes = (inboxesQuery.data?.items ?? []).filter((i) => i.disabledAt === null);
  const tags = tagsQuery.data?.items ?? [];
  const teams = teamsQuery.data?.items ?? [];

  const memberMap = new Map(activeMembers.map((m) => [m.userId, m.name]));
  const inboxMap = new Map(activeInboxes.map((i) => [i.id, i.name]));
  const tagMap = new Map(tags.map((t) => [t.id, t.name]));
  const teamMap = new Map(teams.map((t) => [t.id, t.name]));

  const createRuleMutation = useMutation({
    mutationFn: (payload: {
      readonly name: string;
      readonly enabled: boolean;
      readonly conditions: readonly AutomationCondition[];
      readonly actions: readonly AutomationAction[];
    }) =>
      api<{ rule: AutomationRuleRecord }>("/api/automations", {
        method: "POST",
        body: payload,
      }),
    onSuccess: async () => {
      setEditorState({ mode: "closed" });
      toast.success("Automation rule created.");
      await queryClient.invalidateQueries({ queryKey: ["automations", orgId] });
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : "Failed to create automation rule.");
    },
  });

  const updateRuleMutation = useMutation({
    mutationFn: ({
      id,
      patch,
    }: {
      readonly id: string;
      readonly patch: {
        readonly name?: string;
        readonly enabled?: boolean;
        readonly position?: number;
        readonly conditions?: readonly AutomationCondition[];
        readonly actions?: readonly AutomationAction[];
      };
    }) =>
      api<{ rule: AutomationRuleRecord }>(`/api/automations/${encodePathSegment(id)}`, {
        method: "PATCH",
        body: patch,
      }),
    onSuccess: async () => {
      setEditorState({ mode: "closed" });
      toast.success("Automation rule updated.");
      await queryClient.invalidateQueries({ queryKey: ["automations", orgId] });
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : "Failed to update automation rule.");
    },
  });

  const deleteRuleMutation = useMutation({
    mutationFn: (id: string) =>
      api(`/api/automations/${encodePathSegment(id)}`, { method: "DELETE" }),
    onSuccess: async (_res, deletedId) => {
      setDeleteTarget(null);
      if (editorState.mode === "edit" && editorState.rule.id === deletedId) {
        setEditorState({ mode: "closed" });
      }
      toast.success("Automation rule deleted.");
      await queryClient.invalidateQueries({ queryKey: ["automations", orgId] });
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : "Failed to delete automation rule.");
    },
  });

  const rules = rulesQuery.data?.items ?? [];

  const handleReorder = (index: number, direction: -1 | 1) => {
    const current = rules[index];
    const target = rules[index + direction];
    if (!current || !target) {
      return;
    }
    const nextPosition =
      current.position === target.position ? Math.max(0, index + direction) : target.position;
    updateRuleMutation.mutate({ id: current.id, patch: { position: nextPosition } });
  };

  return (
    <div className="standard-page">
      <header className="page-header">
        <div className="page-header-copy">
          <h1 className="page-title">Automations</h1>
          <p className="page-subtitle">
            Route, prioritize, tag, and snooze tickets automatically in order.
          </p>
        </div>
        {isAdminOrOwner ? (
          <div className="page-header-actions">
            <Button variant="primary" size="sm" onClick={() => setEditorState({ mode: "create" })}>
              <Plus size={15} aria-hidden="true" />
              New rule
            </Button>
          </div>
        ) : null}
      </header>

      {editorState.mode !== "closed" && isAdminOrOwner ? (
        <RuleEditor
          key={editorState.mode === "create" ? "new" : editorState.rule.id}
          initialRule={editorState.mode === "edit" ? editorState.rule : null}
          activeMembers={activeMembers}
          activeInboxes={activeInboxes}
          tags={tags}
          teams={teams}
          busy={createRuleMutation.isPending || updateRuleMutation.isPending}
          onCancel={() => setEditorState({ mode: "closed" })}
          onSubmit={(payload) => {
            if (editorState.mode === "create") {
              createRuleMutation.mutate(payload);
            } else {
              updateRuleMutation.mutate({ id: editorState.rule.id, patch: payload });
            }
          }}
        />
      ) : null}

      {/* Rules list */}
      <section
        aria-labelledby="automation-rules-heading"
        style={{ display: "flex", flexDirection: "column", gap: "10px" }}
      >
        <h2 id="automation-rules-heading" className="card-title">
          Rules
        </h2>

        {rulesQuery.isPending ? (
          <div className="card" aria-busy="true" aria-label="Loading automation rules">
            <SkeletonLines lines={5} />
          </div>
        ) : rulesQuery.isError ? (
          <ErrorState
            title="Could not load automation rules"
            error={rulesQuery.error}
            onRetry={() => {
              void rulesQuery.refetch();
            }}
          />
        ) : rules.length === 0 ? (
          <EmptyState
            icon={<Zap size={24} />}
            title="No automation rules yet"
            description="Create rules to automatically assign, prioritize, or tag incoming tickets."
          />
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
            {rules.map((rule, index) => (
              <article
                key={rule.id}
                className="card"
                style={{ display: "flex", flexDirection: "column", gap: "10px" }}
              >
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: "12px",
                    flexWrap: "wrap",
                  }}
                >
                  <div
                    style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}
                  >
                    <h3 style={{ fontSize: "var(--text-row-title)", fontWeight: 700 }}>
                      {rule.name}
                    </h3>
                    <Badge tone={rule.enabled ? "green" : "neutral"}>
                      {rule.enabled ? "Active" : "Paused"}
                    </Badge>
                  </div>

                  {isAdminOrOwner ? (
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: "6px",
                        flexWrap: "wrap",
                      }}
                    >
                      <Button
                        variant="ghost"
                        size="sm"
                        aria-label={`Move ${rule.name} up`}
                        disabled={index === 0 || updateRuleMutation.isPending}
                        onClick={() => handleReorder(index, -1)}
                      >
                        <ArrowUp size={13} aria-hidden="true" />
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        aria-label={`Move ${rule.name} down`}
                        disabled={index === rules.length - 1 || updateRuleMutation.isPending}
                        onClick={() => handleReorder(index, 1)}
                      >
                        <ArrowDown size={13} aria-hidden="true" />
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        disabled={updateRuleMutation.isPending}
                        onClick={() =>
                          updateRuleMutation.mutate({
                            id: rule.id,
                            patch: { enabled: !rule.enabled },
                          })
                        }
                      >
                        {rule.enabled ? (
                          <>
                            <Pause size={13} aria-hidden="true" />
                            Pause
                          </>
                        ) : (
                          <>
                            <Play size={13} aria-hidden="true" />
                            Resume
                          </>
                        )}
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => setEditorState({ mode: "edit", rule })}
                      >
                        <Pencil size={13} aria-hidden="true" />
                        Edit
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        aria-label={`Delete ${rule.name}`}
                        onClick={() => setDeleteTarget(rule)}
                      >
                        <Trash2 size={13} aria-hidden="true" />
                      </Button>
                    </div>
                  ) : null}
                </div>

                <div
                  style={{
                    display: "flex",
                    flexWrap: "wrap",
                    gap: "6px",
                    fontSize: "var(--text-meta)",
                  }}
                >
                  {rule.conditions.length === 0 ? (
                    <Badge tone="neutral">All tickets</Badge>
                  ) : (
                    rule.conditions.map((cond, idx) => (
                      <Badge key={`c-${idx}`} tone="blue">
                        If: {summarizeCondition(cond, inboxMap, tagMap)}
                      </Badge>
                    ))
                  )}
                  {rule.actions.map((act, idx) => (
                    <Badge key={`a-${idx}`} tone="violet">
                      Then: {summarizeAction(act, memberMap, teamMap, tagMap)}
                    </Badge>
                  ))}
                </div>
              </article>
            ))}
          </div>
        )}
      </section>

      {/* Recent Runs */}
      <section
        aria-labelledby="automation-runs-heading"
        style={{ display: "flex", flexDirection: "column", gap: "10px" }}
      >
        <h2 id="automation-runs-heading" className="card-title">
          Recent runs
        </h2>

        {runsQuery.isPending ? (
          <div className="card" aria-busy="true" aria-label="Loading automation runs">
            <SkeletonLines lines={4} />
          </div>
        ) : runsQuery.isError ? (
          <ErrorState
            title="Could not load recent automation runs"
            error={runsQuery.error}
            onRetry={() => {
              void runsQuery.refetch();
            }}
          />
        ) : runsQuery.data.items.length === 0 ? (
          <EmptyState
            title="No automation runs recorded"
            description="Matching rule executions will appear here with the actions applied."
          />
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Rule</th>
                  <th scope="col">Ticket</th>
                  <th scope="col">Event</th>
                  <th scope="col">Actions applied</th>
                  <th scope="col">Time</th>
                </tr>
              </thead>
              <tbody>
                {runsQuery.data.items.map((run) => (
                  <tr key={run.id}>
                    <td style={{ fontWeight: 700 }}>{run.ruleName}</td>
                    <td style={{ fontFamily: "var(--font-mono)" }}>
                      <Link to={`/inbox/${encodePathSegment(run.ticketId)}`}>
                        #{run.ticketNumber}
                      </Link>
                    </td>
                    <td>{run.eventKey}</td>
                    <td>{run.applied.length}</td>
                    <td
                      style={{ fontVariantNumeric: "tabular-nums", color: "var(--fg-secondary)" }}
                    >
                      {formatRelativeTime(run.createdAt)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <ConfirmAlertDialog
        open={deleteTarget !== null}
        onOpenChange={(nextOpen) => {
          if (!nextOpen) {
            setDeleteTarget(null);
          }
        }}
        title="Delete automation rule?"
        description={
          deleteTarget
            ? `Delete "${deleteTarget.name}"? Past automation runs will remain in the audit log.`
            : ""
        }
        confirmLabel="Delete rule"
        variant="danger"
        busy={deleteRuleMutation.isPending}
        onConfirm={async () => {
          if (!deleteTarget) {
            return;
          }
          await deleteRuleMutation.mutateAsync(deleteTarget.id);
        }}
      />
    </div>
  );
}

export default AutomationsPage;
