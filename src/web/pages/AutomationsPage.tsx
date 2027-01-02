// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, Pause, Pencil, Play, Plus, Trash2, Zap } from "lucide-react";
import { useState, type FormEvent, type ReactElement, type ReactNode } from "react";
import { Link } from "react-router";
import {
  Badge,
  Button,
  CheckboxField,
  ConfirmTargetDialog,
  DataTable,
  EmptyState,
  FormError,
  LoadMore,
  Page,
  PageSection,
  QueryView,
  TextField,
} from "../components/ui";
import { useAppMutation } from "../hooks/useAppMutation";
import { usePagedList } from "../hooks/usePagedList";
import { useActiveInboxes, useMembers, useTags, useTeams } from "../hooks/useWorkspaceData";
import { useWorkspace } from "../hooks/useWorkspace";
import { api, encodePathSegment, formatRelativeTime, type SelectOption } from "../lib";
import type {
  AutomationAction,
  AutomationCondition,
  AutomationRuleRecord,
  AutomationRunRecord,
} from "../types/api";

type ConditionType = AutomationCondition["type"];
type ActionType = AutomationAction["type"];
type PickerKind = "inbox" | "priority" | "status" | "user" | "team" | "tag";
type ValueKind = PickerKind | "text" | "minutes";

const EQUALITY = [
  { value: "equals", label: "Equals" },
  { value: "not_equals", label: "Not equals" },
];
const MEMBERSHIP = [
  { value: "has", label: "Has" },
  { value: "not_has", label: "Does not have" },
];
const TEXT_MATCH = [
  { value: "contains", label: "Contains" },
  { value: "not_contains", label: "Does not contain" },
];

interface ConditionMeta {
  readonly label: string;
  readonly kind: ValueKind;
  readonly operators: readonly SelectOption[];
}

const CONDITIONS: Readonly<Record<ConditionType, ConditionMeta>> = {
  inbox_id: { label: "Inbox", kind: "inbox", operators: EQUALITY },
  priority: { label: "Priority", kind: "priority", operators: EQUALITY },
  status: { label: "Status", kind: "status", operators: EQUALITY },
  subject_contains: { label: "Subject contains", kind: "text", operators: TEXT_MATCH },
  customer_tag: { label: "Customer tag", kind: "tag", operators: MEMBERSHIP },
  ticket_tag: { label: "Ticket tag", kind: "tag", operators: MEMBERSHIP },
};

interface ActionMeta {
  readonly label: string;
  /** Wording on the rule card, in front of the value. */
  readonly summary: string;
  readonly kind: ValueKind;
}

const ACTIONS: Readonly<Record<ActionType, ActionMeta>> = {
  set_priority: { label: "Set priority", summary: "Set priority", kind: "priority" },
  set_status: { label: "Set status", summary: "Set status", kind: "status" },
  assign_user: { label: "Assign member", summary: "Assign", kind: "user" },
  assign_team: { label: "Assign team", summary: "Assign team", kind: "team" },
  add_tag: { label: "Add tag", summary: "Add tag", kind: "tag" },
  remove_tag: { label: "Remove tag", summary: "Remove tag", kind: "tag" },
  snooze_minutes: { label: "Snooze (minutes)", summary: "Snooze", kind: "minutes" },
};

const toTypeOptions = (
  metas: Readonly<Record<string, { readonly label: string }>>,
): SelectOption[] => Object.entries(metas).map(([value, { label }]) => ({ value, label }));
const CONDITION_TYPES = toTypeOptions(CONDITIONS);
const ACTION_TYPES = toTypeOptions(ACTIONS);

const toPlainOptions = (values: readonly string[]): SelectOption[] =>
  values.map((value) => ({ value, label: value }));
const PRIORITIES = toPlainOptions(["low", "normal", "high", "urgent"]);
const STATUSES = toPlainOptions(["open", "pending", "waiting_customer", "resolved", "closed"]);

const EMPTY_PICKER_LABELS: Partial<Record<PickerKind, string>> = {
  inbox: "No inboxes",
  user: "No active members",
  team: "No teams",
};

/** What rule values can refer to. */
interface References {
  readonly options: Readonly<Record<PickerKind, readonly SelectOption[]>>;
  /** Names by id, including records that can no longer be picked. */
  readonly names: ReadonlyMap<string, string>;
}

function useReferences(orgId: string | undefined): References {
  const members = useMembers(orgId).data ?? [];
  const inboxes = useActiveInboxes(orgId).data ?? [];
  const teams = useTeams(orgId).data ?? [];
  const tags = useTags(orgId).data ?? [];
  const byName = (records: readonly { readonly id: string; readonly name: string }[]) =>
    records.map(({ id, name }) => ({ value: id, label: name }));
  return {
    options: {
      priority: PRIORITIES,
      status: STATUSES,
      inbox: inboxes.map(({ id, name, emailAddress }) => ({
        value: id,
        label: `${name} (${emailAddress})`,
      })),
      user: members
        .filter((member) => !member.disabled)
        .map(({ userId, name, email }) => ({ value: userId, label: `${name} (${email})` })),
      team: byName(teams),
      tag: byName(tags),
    },
    names: new Map([
      ...members.map(({ userId, name }) => [userId, name] as const),
      ...[...inboxes, ...teams, ...tags].map(({ id, name }) => [id, name] as const),
    ]),
  };
}

function defaultValue(kind: ValueKind, { options }: References): string | number {
  switch (kind) {
    case "text":
      return "";
    case "minutes":
      return 60;
    case "priority":
      return "high";
    default:
      return options[kind][0]?.value ?? "";
  }
}

// Each type goes with its own operators and values; the tables above keep them in step, which
// TypeScript cannot follow.
const createCondition = (type: ConditionType, references: References): AutomationCondition =>
  ({
    type,
    operator: CONDITIONS[type].operators[0]?.value,
    value: defaultValue(CONDITIONS[type].kind, references),
  }) as AutomationCondition;
const createAction = (type: ActionType, references: References): AutomationAction =>
  ({ type, value: defaultValue(ACTIONS[type].kind, references) }) as AutomationAction;

function summarizeCondition(condition: AutomationCondition, { names }: References): string {
  const { label, kind, operators } = CONDITIONS[condition.type];
  const value =
    kind === "inbox" || kind === "tag"
      ? (names.get(condition.value) ?? condition.value)
      : `"${condition.value}"`;
  return `${label} ${condition.operator ?? operators[0]?.value} ${value}`;
}

function summarizeAction(action: AutomationAction, { names }: References): string {
  const value =
    action.type === "snooze_minutes"
      ? `${action.value}m`
      : (names.get(action.value) ?? action.value);
  return `${ACTIONS[action.type].summary} → ${value}`;
}

function validateRule(
  name: string,
  conditions: readonly AutomationCondition[],
  actions: readonly AutomationAction[],
): string | null {
  if (!name.trim()) {
    return "Rule name is required.";
  }
  for (const { type, value } of conditions) {
    if (!value.trim()) {
      return `Condition "${CONDITIONS[type].label}" requires a value.`;
    }
  }
  for (const action of actions) {
    if (action.type === "snooze_minutes") {
      if (action.value < 1) {
        return "Snooze minutes must be a positive whole number.";
      }
    } else if (!action.value.trim()) {
      return `Action "${ACTIONS[action.type].label}" requires a value.`;
    }
  }
  return null;
}

function CompactSelect({
  label,
  value,
  options,
  onChange,
}: {
  readonly label: string;
  readonly value: string;
  readonly options: readonly SelectOption[];
  readonly onChange: (value: string) => void;
}): ReactElement {
  return (
    <select
      aria-label={label}
      className="select select--sm"
      value={value}
      onChange={(event) => onChange(event.target.value)}
    >
      {options.map((option) => (
        <option key={option.value} value={option.value}>
          {option.label}
        </option>
      ))}
    </select>
  );
}

function ValueControl({
  kind,
  label,
  value,
  references: { options, names },
  onChange,
}: {
  readonly kind: ValueKind;
  readonly label: string;
  readonly value: string | number;
  readonly references: References;
  readonly onChange: (value: string | number) => void;
}): ReactElement {
  if (kind === "minutes") {
    return (
      <input
        aria-label={label}
        type="number"
        min={1}
        max={43200}
        className="input input--sm"
        value={value}
        onChange={(event) => onChange(Number.parseInt(event.target.value, 10) || 1)}
      />
    );
  }
  if (kind === "text" || (kind === "tag" && options.tag.length === 0)) {
    return (
      <input
        aria-label={label}
        className="input input--sm"
        placeholder={kind === "text" ? "Keyword…" : "Tag name or ID"}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
    );
  }
  const choices = [...options[kind]];
  const current = String(value);
  if (!choices.some((choice) => choice.value === current)) {
    // Keeps showing a value that can no longer be picked, such as a disabled member.
    choices.unshift({
      value: current,
      label: current ? (names.get(current) ?? current) : (EMPTY_PICKER_LABELS[kind] ?? ""),
    });
  }
  return <CompactSelect label={label} value={current} options={choices} onChange={onChange} />;
}

function RuleParts({
  legend,
  addLabel,
  onAdd,
  children,
}: {
  readonly legend: string;
  readonly addLabel: string;
  readonly onAdd: () => void;
  readonly children: ReactNode;
}): ReactElement {
  return (
    <fieldset
      className="stack"
      style={{
        border: "1px solid var(--border-subtle)",
        borderRadius: "var(--radius-md)",
        padding: "12px",
        gap: "10px",
      }}
    >
      <legend className="field-label" style={{ padding: "0 4px" }}>
        {legend}
      </legend>
      {children}
      <div>
        <Button variant="ghost" size="sm" onClick={onAdd}>
          <Plus size={14} aria-hidden="true" />
          {addLabel}
        </Button>
      </div>
    </fieldset>
  );
}

function RulePartRow({
  name,
  columns,
  removable = true,
  onRemove,
  children,
}: {
  readonly name: string;
  readonly columns: string;
  readonly removable?: boolean;
  readonly onRemove: () => void;
  readonly children: ReactNode;
}): ReactElement {
  return (
    <div
      style={{
        display: "grid",
        gridTemplateColumns: `${columns} auto`,
        gap: "8px",
        alignItems: "center",
      }}
    >
      {children}
      <Button
        variant="ghost"
        size="sm"
        aria-label={`Remove ${name}`}
        disabled={!removable}
        onClick={onRemove}
      >
        <Trash2 size={14} aria-hidden="true" />
      </Button>
    </div>
  );
}

const rulePath = (id: string): string => `/api/automations/${encodePathSegment(id)}`;
const RULE_KEYS = [["automations"]] as const;

type RuleForm = Pick<AutomationRuleRecord, "name" | "enabled" | "conditions" | "actions">;
const EMPTY_RULE: RuleForm = { name: "", enabled: true, conditions: [], actions: [] };

interface RuleEditorProps {
  /** The live record, so that pausing the rule in the list also shows here; `null` adds a rule. */
  readonly rule: AutomationRuleRecord | null;
  readonly references: References;
  readonly onClose: () => void;
}

function RuleEditor({ rule, references, onClose }: RuleEditorProps): ReactElement {
  const [edits, setEdits] = useState<Partial<RuleForm>>({});
  const form = { ...(rule ?? EMPTY_RULE), ...edits };
  const { name, enabled, conditions } = form;
  const actions =
    form.actions.length > 0 ? form.actions : [createAction("set_priority", references)];

  const save = useAppMutation({
    mutationFn: () => {
      const body: RuleForm = { name: name.trim(), enabled, conditions, actions };
      return rule
        ? api(rulePath(rule.id), { method: "PATCH", body })
        : api("/api/automations", { method: "POST", body });
    },
    onSuccess: onClose,
    invalidate: RULE_KEYS,
    success: rule ? "Automation rule updated." : "Automation rule created.",
    errorFallback: rule ? "Failed to update automation rule." : "Failed to create automation rule.",
  });

  const change = (fields: Partial<RuleForm>) => setEdits((prev) => ({ ...prev, ...fields }));
  const setCondition = (index: number, condition: object) =>
    change({
      conditions: conditions.with(index, {
        ...conditions[index],
        ...condition,
      } as AutomationCondition),
    });
  const setAction = (index: number, action: object) =>
    change({ actions: actions.with(index, { ...actions[index], ...action } as AutomationAction) });

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const problem = validateRule(name, conditions, actions);
    if (problem) {
      save.setFormError(problem);
    } else {
      save.mutate();
    }
  };

  return (
    <form
      onSubmit={handleSubmit}
      className="card stack"
      style={{ gap: "16px" }}
      aria-label={rule ? `Edit rule ${rule.name}` : "Create automation rule"}
    >
      <div className="card-header" style={{ marginBottom: 0 }}>
        <h2 className="card-title">{rule ? `Edit rule: ${rule.name}` : "New automation rule"}</h2>
        <CheckboxField
          checked={enabled}
          onChange={(checked) => change({ enabled: checked })}
          style={{ gap: "6px", fontWeight: 700 }}
        >
          Enabled
        </CheckboxField>
      </div>

      <FormError message={save.formError} />

      <TextField
        id="automation-rule-name"
        label="Rule name"
        placeholder="e.g. Escalate billing tickets"
        value={name}
        onChange={(value) => change({ name: value })}
        required
      />

      <RuleParts
        legend="Conditions (all must match)"
        addLabel="Add condition"
        onAdd={() =>
          change({ conditions: [...conditions, createCondition("subject_contains", references)] })
        }
      >
        {conditions.length === 0 ? (
          <p className="field-hint">No conditions — matches all incoming/updated tickets.</p>
        ) : (
          conditions.map((condition, index) => {
            const { kind, operators } = CONDITIONS[condition.type];
            const label = `Condition ${index + 1}`;
            return (
              <RulePartRow
                key={index}
                name={`condition ${index + 1}`}
                columns="minmax(150px, 1fr) minmax(120px, 0.8fr) minmax(160px, 1.4fr)"
                onRemove={() => change({ conditions: conditions.toSpliced(index, 1) })}
              >
                <CompactSelect
                  label={`${label} field`}
                  value={condition.type}
                  options={CONDITION_TYPES}
                  onChange={(type) =>
                    setCondition(index, createCondition(type as ConditionType, references))
                  }
                />
                <CompactSelect
                  label={`${label} operator`}
                  value={condition.operator ?? operators[0]?.value ?? ""}
                  options={operators}
                  onChange={(operator) => setCondition(index, { operator })}
                />
                <ValueControl
                  kind={kind}
                  label={`${label} value`}
                  value={condition.value}
                  references={references}
                  onChange={(value) => setCondition(index, { value })}
                />
              </RulePartRow>
            );
          })
        )}
      </RuleParts>

      <RuleParts
        legend="Actions"
        addLabel="Add action"
        onAdd={() => change({ actions: [...actions, createAction("set_priority", references)] })}
      >
        {actions.map((action, index) => (
          <RulePartRow
            key={index}
            name={`action ${index + 1}`}
            columns="minmax(160px, 1fr) minmax(180px, 1.5fr)"
            removable={actions.length > 1}
            onRemove={() => change({ actions: actions.toSpliced(index, 1) })}
          >
            <CompactSelect
              label={`Action ${index + 1} type`}
              value={action.type}
              options={ACTION_TYPES}
              onChange={(type) => setAction(index, createAction(type as ActionType, references))}
            />
            <ValueControl
              kind={ACTIONS[action.type].kind}
              label={`Action ${index + 1} value`}
              value={action.value}
              references={references}
              onChange={(value) => setAction(index, { value })}
            />
          </RulePartRow>
        ))}
      </RuleParts>

      <div className="form-actions">
        <Button variant="ghost" size="sm" disabled={save.isPending} onClick={onClose}>
          Cancel
        </Button>
        <Button type="submit" variant="primary" size="sm" loading={save.isPending}>
          {rule ? "Save changes" : "Create rule"}
        </Button>
      </div>
    </form>
  );
}

interface RuleListProps {
  readonly rules: readonly AutomationRuleRecord[];
  readonly references: References;
  readonly canEdit: boolean;
  readonly onEdit: (rule: AutomationRuleRecord) => void;
}

function RuleList({ rules, references, canEdit, onEdit }: RuleListProps): ReactElement {
  const [deleteTarget, setDeleteTarget] = useState<AutomationRuleRecord | null>(null);

  const update = useAppMutation({
    mutationFn: ({
      id,
      ...patch
    }: Partial<AutomationRuleRecord> & Pick<AutomationRuleRecord, "id">) =>
      api(rulePath(id), { method: "PATCH", body: patch }),
    invalidate: RULE_KEYS,
    success: "Automation rule updated.",
    errorFallback: "Failed to update automation rule.",
  });

  const remove = useAppMutation({
    mutationFn: ({ id }: AutomationRuleRecord) => api(rulePath(id), { method: "DELETE" }),
    onSuccess: () => setDeleteTarget(null),
    invalidate: RULE_KEYS,
    success: "Automation rule deleted.",
    errorFallback: "Failed to delete automation rule.",
  });

  const moveButton = (index: number, offset: -1 | 1) => {
    const rule = rules[index]!;
    const neighbour = rules[index + offset];
    const Icon = offset === -1 ? ArrowUp : ArrowDown;
    return (
      <Button
        variant="ghost"
        size="sm"
        aria-label={`Move ${rule.name} ${offset === -1 ? "up" : "down"}`}
        disabled={!neighbour || update.isPending}
        onClick={() => {
          if (neighbour) {
            // Takes the neighbour's place; the server renumbers the other rules. Rules that were
            // never reordered can share a position, where only the index tells them apart.
            const position =
              neighbour.position === rule.position ? index + offset : neighbour.position;
            update.mutate({ id: rule.id, position });
          }
        }}
      >
        <Icon size={13} aria-hidden="true" />
      </Button>
    );
  };

  return (
    <div className="stack" style={{ gap: "8px" }}>
      {rules.map((rule, index) => {
        const ToggleIcon = rule.enabled ? Pause : Play;
        return (
          <article key={rule.id} className="card stack" style={{ gap: "10px" }}>
            <div className="row row--between">
              <div className="row">
                <h3 className="strong" style={{ fontSize: "var(--text-row-title)" }}>
                  {rule.name}
                </h3>
                <Badge tone={rule.enabled ? "green" : "neutral"}>
                  {rule.enabled ? "Active" : "Paused"}
                </Badge>
              </div>

              {canEdit ? (
                <div className="row" style={{ gap: "6px" }}>
                  {moveButton(index, -1)}
                  {moveButton(index, 1)}
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={update.isPending}
                    onClick={() => update.mutate({ id: rule.id, enabled: !rule.enabled })}
                  >
                    <ToggleIcon size={13} aria-hidden="true" />
                    {rule.enabled ? "Pause" : "Resume"}
                  </Button>
                  <Button variant="ghost" size="sm" onClick={() => onEdit(rule)}>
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

            <div className="row" style={{ gap: "6px", fontSize: "var(--text-meta)" }}>
              {rule.conditions.length === 0 ? <Badge>All tickets</Badge> : null}
              {rule.conditions.map((condition, conditionIndex) => (
                <Badge key={`c-${conditionIndex}`} tone="blue">
                  If: {summarizeCondition(condition, references)}
                </Badge>
              ))}
              {rule.actions.map((action, actionIndex) => (
                <Badge key={`a-${actionIndex}`} tone="violet">
                  Then: {summarizeAction(action, references)}
                </Badge>
              ))}
            </div>
          </article>
        );
      })}

      <ConfirmTargetDialog
        target={deleteTarget}
        onClose={() => setDeleteTarget(null)}
        title="Delete automation rule?"
        description={({ name }) =>
          `Delete "${name}"? Past automation runs will remain in the audit log.`
        }
        confirmLabel="Delete rule"
        busy={remove.isPending}
        onConfirm={remove.mutate}
      />
    </div>
  );
}

function RecentRuns({ orgId }: { readonly orgId: string | undefined }): ReactElement {
  const list = usePagedList<AutomationRunRecord>({
    queryKey: ["automation-runs", orgId],
    path: "/api/automations/runs",
  });
  return (
    <QueryView
      query={list}
      errorTitle="Could not load recent automation runs"
      loadingLabel="Loading automation runs"
      skeletonLines={4}
    >
      {(runs) =>
        runs.length === 0 ? (
          <EmptyState
            title="No automation runs recorded"
            description="Matching rule executions will appear here with the actions applied."
          />
        ) : (
          <>
            <DataTable columns={["Rule", "Ticket", "Event", "Actions applied", "Time"]}>
              {runs.map((run) => (
                <tr key={run.id}>
                  <td className="strong">{run.ruleName}</td>
                  <td className="font-mono">
                    <Link to={`/inbox/${encodePathSegment(run.ticketId)}`}>
                      #{run.ticketNumber}
                    </Link>
                  </td>
                  <td>{run.eventKey}</td>
                  <td>{run.applied.length}</td>
                  <td className="tabular-nums" style={{ color: "var(--fg-secondary)" }}>
                    {formatRelativeTime(run.createdAt)}
                  </td>
                </tr>
              ))}
            </DataTable>
            <LoadMore list={list} label="Load more runs" />
          </>
        )
      }
    </QueryView>
  );
}

export function AutomationsPage(): ReactElement {
  const { orgId, isAdmin } = useWorkspace();
  /** Id of the rule in the editor, or `null` for a new one. */
  const [editor, setEditor] = useState<{ readonly ruleId: string | null } | null>(null);
  const references = useReferences(orgId);

  const rulesQuery = useQuery({
    queryKey: ["automations", orgId],
    queryFn: async ({ signal }) =>
      (await api<{ items: readonly AutomationRuleRecord[] }>("/api/automations", { signal })).items,
  });
  const editedRule = rulesQuery.data?.find((rule) => rule.id === editor?.ruleId) ?? null;
  const editorOpen = editor !== null && (editor.ruleId === null || editedRule !== null);

  return (
    <Page
      title="Automations"
      subtitle="Route, prioritize, tag, and snooze tickets automatically in order."
      actions={
        isAdmin ? (
          <Button variant="primary" size="sm" onClick={() => setEditor({ ruleId: null })}>
            <Plus size={15} aria-hidden="true" />
            New rule
          </Button>
        ) : null
      }
    >
      {editorOpen && isAdmin ? (
        <RuleEditor
          key={editor.ruleId}
          rule={editedRule}
          references={references}
          onClose={() => setEditor(null)}
        />
      ) : null}

      <PageSection title="Rules">
        <QueryView
          query={rulesQuery}
          errorTitle="Could not load automation rules"
          loadingLabel="Loading automation rules"
          skeletonLines={5}
        >
          {(rules) =>
            rules.length === 0 ? (
              <EmptyState
                icon={<Zap size={24} />}
                title="No automation rules yet"
                description="Create rules to automatically assign, prioritize, or tag incoming tickets."
              />
            ) : (
              <RuleList
                rules={rules}
                references={references}
                canEdit={isAdmin}
                onEdit={(rule) => setEditor({ ruleId: rule.id })}
              />
            )
          }
        </QueryView>
      </PageSection>

      <PageSection title="Recent runs">
        <RecentRuns orgId={orgId} />
      </PageSection>
    </Page>
  );
}
