// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { Plus, Tag as TagIcon, X } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import { Badge, Button, Popover, PopoverContent, PopoverTrigger } from "../../components/ui";
import type { AddTagInput, TicketPatchPayload } from "../../hooks/useConversation";
import { api } from "../../lib/api";
import type {
  CustomerTagSummary,
  OrganizationMember,
  TagRecord,
  TeamRecord,
  TicketPriority,
  TicketRecord,
  TicketStatus,
} from "../../types/api";
import { TICKET_PRIORITY_OPTIONS, TICKET_STATUS_OPTIONS } from "./constants";

interface TeamsListResponse {
  readonly items: readonly TeamRecord[];
}

interface TagsListResponse {
  readonly items: readonly TagRecord[];
}

export interface ContextBarProps {
  readonly orgId: string | undefined;
  readonly ticket: TicketRecord;
  readonly tags: readonly CustomerTagSummary[];
  readonly members: readonly OrganizationMember[];
  readonly onUpdateTicket: (patch: TicketPatchPayload) => Promise<unknown>;
  readonly onAddTag: (input: AddTagInput) => Promise<unknown>;
  readonly onRemoveTag: (tagId: string) => Promise<unknown>;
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
  const [tagPopoverOpen, setTagPopoverOpen] = useState(false);
  const [newTagName, setNewTagName] = useState("");
  const [addingTag, setAddingTag] = useState(false);

  const activeMembers = members.filter((m) => !m.disabled);

  const teamsQuery = useQuery<TeamsListResponse>({
    queryKey: ["teams", orgId],
    enabled: Boolean(orgId),
    queryFn: ({ signal }) =>
      api<TeamsListResponse>("/api/operations/teams", {
        method: "GET",
        signal,
      }),
  });

  const tagsQuery = useQuery<TagsListResponse>({
    queryKey: ["tags", orgId],
    enabled: Boolean(orgId),
    queryFn: ({ signal }) =>
      api<TagsListResponse>("/api/tags", {
        method: "GET",
        signal,
      }),
  });

  const attachedTagIds = new Set(tags.map((t) => t.id));
  const availableTags = (tagsQuery.data?.items ?? []).filter((t) => !attachedTagIds.has(t.id));

  const handleCreateOrAttachTag = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmed = newTagName.trim();
    if (!trimmed || addingTag) {
      return;
    }
    setAddingTag(true);
    try {
      await onAddTag({ name: trimmed });
      setNewTagName("");
      setTagPopoverOpen(false);
    } catch {
      // Error toast is handled by useConversation.
    } finally {
      setAddingTag(false);
    }
  };

  return (
    <div className="context-bar" role="region" aria-label="Ticket properties">
      <select
        aria-label="Ticket status"
        className="select context-select"
        value={ticket.status}
        onChange={(event) => {
          void onUpdateTicket({ status: event.target.value as TicketStatus }).catch(
            () => undefined,
          );
        }}
      >
        {TICKET_STATUS_OPTIONS.map((opt) => (
          <option key={opt.value} value={opt.value}>
            {opt.label}
          </option>
        ))}
      </select>

      <select
        aria-label="Ticket priority"
        className="select context-select"
        value={ticket.priority}
        onChange={(event) => {
          void onUpdateTicket({ priority: event.target.value as TicketPriority }).catch(
            () => undefined,
          );
        }}
      >
        {TICKET_PRIORITY_OPTIONS.map((opt) => (
          <option key={opt.value} value={opt.value}>
            {opt.label}
          </option>
        ))}
      </select>

      <select
        aria-label="Ticket assignee"
        className="select context-select"
        value={ticket.assignedUserId ?? ""}
        onChange={(event) => {
          const val = event.target.value;
          void onUpdateTicket({ assignedUserId: val ? val : null }).catch(() => undefined);
        }}
      >
        <option value="">Unassigned</option>
        {activeMembers.map((member) => (
          <option key={member.userId} value={member.userId}>
            {member.name}
          </option>
        ))}
      </select>

      <select
        aria-label="Assigned team"
        className="select context-select context-team-control"
        value={ticket.assignedTeamId ?? ""}
        onChange={(event) => {
          const val = event.target.value;
          void onUpdateTicket({ assignedTeamId: val ? val : null }).catch(() => undefined);
        }}
      >
        <option value="">No team</option>
        {(teamsQuery.data?.items ?? []).map((team) => (
          <option key={team.id} value={team.id}>
            {team.name}
          </option>
        ))}
      </select>

      <div
        className="context-tags-row"
        style={{ display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" }}
      >
        {tags.map((tag) => (
          <Badge key={tag.id} tone="violet">
            <TagIcon size={11} aria-hidden="true" />
            <span>{tag.name}</span>
            <button
              type="button"
              aria-label={`Remove tag ${tag.name}`}
              onClick={() => {
                void onRemoveTag(tag.id).catch(() => undefined);
              }}
              style={{
                display: "inline-flex",
                alignItems: "center",
                border: 0,
                background: "transparent",
                color: "inherit",
                padding: 0,
                marginLeft: "2px",
              }}
            >
              <X size={11} aria-hidden="true" />
            </button>
          </Badge>
        ))}

        <Popover open={tagPopoverOpen} onOpenChange={setTagPopoverOpen}>
          <PopoverTrigger asChild>
            <Button variant="ghost" size="sm" aria-label="Add tag">
              <Plus size={13} aria-hidden="true" />
              Tag
            </Button>
          </PopoverTrigger>
          <PopoverContent align="start">
            <form
              onSubmit={(event) => {
                void handleCreateOrAttachTag(event);
              }}
              style={{ display: "flex", flexDirection: "column", gap: "8px" }}
            >
              <label htmlFor="add-ticket-tag-input" className="field-label">
                Add tag
              </label>
              <div className="input-group">
                <input
                  id="add-ticket-tag-input"
                  type="text"
                  className="input input--sm"
                  placeholder="Tag name…"
                  value={newTagName}
                  onChange={(event) => setNewTagName(event.target.value)}
                  maxLength={64}
                />
                <Button type="submit" variant="primary" size="sm" loading={addingTag}>
                  Add
                </Button>
              </div>
              {availableTags.length > 0 ? (
                <div style={{ display: "flex", flexWrap: "wrap", gap: "4px" }}>
                  {availableTags.slice(0, 12).map((tag) => (
                    <Button
                      key={tag.id}
                      variant="ghost"
                      size="sm"
                      onClick={() => {
                        void onAddTag({ tagId: tag.id })
                          .then(() => setTagPopoverOpen(false))
                          .catch(() => undefined);
                      }}
                    >
                      {tag.name}
                    </Button>
                  ))}
                </div>
              ) : null}
            </form>
          </PopoverContent>
        </Popover>
      </div>
    </div>
  );
}
