// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Plus, Tag as TagIcon, X } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Popover, PopoverContent, PopoverTrigger } from "../../components/ui/Popover";
import type { AddTagInput, TicketPatch } from "../../hooks/useConversation";
import { useTags, useTeams } from "../../hooks/useWorkspaceData";
import { cn } from "../../lib/cn";
import { PRIORITY_OPTIONS, STATUS_OPTIONS } from "../../lib/labels";
import type { CustomerTagSummary, OrganizationMember, TicketRecord } from "../../types/api";

interface ContextBarProps {
  readonly orgId: string | undefined;
  readonly ticket: TicketRecord;
  readonly tags: readonly CustomerTagSummary[];
  readonly members: readonly OrganizationMember[];
  readonly onUpdateTicket: (patch: TicketPatch) => void;
  readonly onAddTag: (input: AddTagInput) => Promise<unknown>;
  readonly onRemoveTag: (tagId: string) => void;
}

interface Option<T extends string> {
  readonly value: T;
  readonly label: string;
}

/**
 * A select without the current value among its options would show the first one instead, here
 * "Unassigned" or "No team" for a ticket that does have an owner.
 */
function withCurrent(
  options: readonly Option<string>[],
  current: string | null,
  label: string,
): readonly Option<string>[] {
  return current === null || options.some((option) => option.value === current)
    ? options
    : [...options, { value: current, label }];
}

export function ContextBar({
  orgId,
  ticket,
  tags,
  members,
  onUpdateTicket,
  onAddTag,
  onRemoveTag,
}: ContextBarProps): ReactElement {
  const teams = useTeams(orgId);
  const { assignedUserId, assignedTeamId } = ticket;

  const assignee = members.find((member) => member.userId === assignedUserId);
  const unknownAssignee = members.length === 0 ? "Loading…" : "Former member";
  const assigneeOptions = withCurrent(
    members
      .filter((member) => !member.disabled)
      .map((member) => ({ value: member.userId, label: member.name })),
    assignedUserId,
    assignee ? `${assignee.name} (disabled)` : unknownAssignee,
  );
  const teamOptions = withCurrent(
    (teams.data ?? []).map((team) => ({ value: team.id, label: team.name })),
    assignedTeamId,
    teams.isSuccess ? "Deleted team" : "Loading…",
  );

  return (
    <div className="context-bar" role="region" aria-label="Ticket properties">
      <ContextSelect
        label="Ticket status"
        value={ticket.status}
        options={STATUS_OPTIONS}
        onChange={(status) => onUpdateTicket({ status })}
      />
      <ContextSelect
        label="Ticket priority"
        value={ticket.priority}
        options={PRIORITY_OPTIONS}
        onChange={(priority) => onUpdateTicket({ priority })}
      />
      <ContextSelect
        label="Ticket assignee"
        value={assignedUserId ?? ""}
        options={[{ value: "", label: "Unassigned" }, ...assigneeOptions]}
        onChange={(userId) => onUpdateTicket({ assignedUserId: userId || null })}
      />
      <ContextSelect
        label="Assigned team"
        className="context-team-control"
        value={assignedTeamId ?? ""}
        options={[{ value: "", label: "No team" }, ...teamOptions]}
        onChange={(teamId) => onUpdateTicket({ assignedTeamId: teamId || null })}
      />

      <div className="context-tags-row row" style={{ gap: "6px" }}>
        {tags.map((tag) => (
          <Badge key={tag.id} tone="violet">
            <TagIcon size={11} aria-hidden="true" />
            <span>{tag.name}</span>
            <button
              type="button"
              className="chip-remove"
              aria-label={`Remove tag ${tag.name}`}
              onClick={() => onRemoveTag(tag.id)}
              style={{ marginLeft: "2px" }}
            >
              <X size={11} aria-hidden="true" />
            </button>
          </Badge>
        ))}
        <AddTagPopover orgId={orgId} attached={tags} onAddTag={onAddTag} />
      </div>
    </div>
  );
}

function ContextSelect<T extends string>({
  label,
  className,
  value,
  options,
  onChange,
}: {
  readonly label: string;
  readonly className?: string;
  readonly value: T;
  readonly options: readonly Option<T>[];
  readonly onChange: (value: T) => void;
}): ReactElement {
  return (
    <select
      aria-label={label}
      className={cn("select context-select", className)}
      value={value}
      onChange={(event) => onChange(event.target.value as T)}
    >
      {options.map((option) => (
        <option key={option.value} value={option.value}>
          {option.label}
        </option>
      ))}
    </select>
  );
}

const MAX_TAG_SUGGESTIONS = 12;

function AddTagPopover({
  orgId,
  attached,
  onAddTag,
}: {
  readonly orgId: string | undefined;
  readonly attached: readonly CustomerTagSummary[];
  readonly onAddTag: (input: AddTagInput) => Promise<unknown>;
}): ReactElement {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [isAdding, setIsAdding] = useState(false);
  const allTags = useTags(orgId, open);

  const suggestions = (allTags.data ?? [])
    .filter((tag) => !attached.some((other) => other.id === tag.id))
    .slice(0, MAX_TAG_SUGGESTIONS);

  const add = async (input: AddTagInput) => {
    setIsAdding(true);
    try {
      await onAddTag(input);
      setName("");
      setOpen(false);
    } catch {
      // useConversation reports the error; the popover stays open for another attempt.
    }
    setIsAdding(false);
  };

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (name.trim()) {
      void add({ name: name.trim() });
    }
  };

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button variant="ghost" size="sm" aria-label="Add tag">
          <Plus size={13} aria-hidden="true" />
          Tag
        </Button>
      </PopoverTrigger>
      <PopoverContent align="start">
        <form onSubmit={handleSubmit} className="stack" style={{ gap: "8px" }}>
          <label htmlFor="add-ticket-tag-input" className="field-label">
            Add tag
          </label>
          <div className="input-group">
            <input
              id="add-ticket-tag-input"
              type="text"
              className="input input--sm"
              placeholder="Tag name…"
              value={name}
              onChange={(event) => setName(event.target.value)}
              maxLength={64}
            />
            <Button type="submit" variant="primary" size="sm" loading={isAdding}>
              Add
            </Button>
          </div>
          {suggestions.length > 0 ? (
            <div className="row" style={{ gap: "4px" }}>
              {suggestions.map((tag) => (
                <Button
                  key={tag.id}
                  variant="ghost"
                  size="sm"
                  disabled={isAdding}
                  onClick={() => void add({ tagId: tag.id })}
                >
                  {tag.name}
                </Button>
              ))}
            </div>
          ) : null}
        </form>
      </PopoverContent>
    </Popover>
  );
}
