// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { MailPlus, Shield, Trash2, UserCheck, UserX } from "lucide-react";
import { Fragment, useState, type FormEvent, type ReactElement } from "react";
import {
  Avatar,
  Badge,
  Button,
  CardSection,
  CopyButton,
  DataTable,
  EmptyState,
  Page,
  PageSection,
  QueryView,
  SelectField,
  TextField,
} from "../components/ui";
import { useAppMutation } from "../hooks/useAppMutation";
import { useInvitations, useMembers } from "../hooks/useWorkspaceData";
import { useWorkspace } from "../hooks/useWorkspace";
import { api, encodePathSegment, formatDateTime, type LabelMeta } from "../lib";
import type {
  CreateInvitationResponse,
  InviteRole,
  OrganizationInvitation,
  OrganizationMember,
  Role,
  UpdateMemberResponse,
} from "../types/api";

const ROLE_RANK: Readonly<Record<Role, number>> = { agent: 1, admin: 2, owner: 3 };

const ROLE_META: Readonly<Record<Role, LabelMeta & { readonly boundaries: string }>> = {
  owner: {
    label: "Owner",
    tone: "violet",
    boundaries:
      "Full workspace administration, including inviting and managing admins, exporting internal GDPR records, and configuring encryption, backups, and security settings.",
  },
  admin: {
    label: "Admin",
    tone: "blue",
    boundaries:
      "Manages agents, inboxes, automations, Knowledge Base articles, reports, customer merges, and customer GDPR exports/erasure. Cannot modify owners or peer admins.",
  },
  agent: {
    label: "Agent",
    tone: "neutral",
    boundaries:
      "Triages tickets, replies to customers, writes internal notes, and manages customer profiles and identities without administrative workspace changes.",
  },
};

const ASSIGNABLE_ROLES = (["agent", "admin"] as const).map((value) => ({
  value,
  label: ROLE_META[value].label,
}));

function RoleBadge({ role }: { readonly role: Role }): ReactElement {
  return <Badge tone={ROLE_META[role].tone}>{ROLE_META[role].label}</Badge>;
}

function InviteSection(): ReactElement {
  const { isOwner } = useWorkspace();
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<InviteRole>("agent");

  const invite = useAppMutation({
    mutationFn: () =>
      api<CreateInvitationResponse>("/api/organization/invitations", {
        method: "POST",
        body: { email: email.trim(), role },
      }),
    onSuccess: () => setEmail(""),
    invalidate: [["invitations"]],
    success: ({ invitation }) => `Invitation created for ${invitation.email}.`,
    errorFallback: "Failed to send invitation.",
  });

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (email.trim() && !invite.isPending) {
      invite.mutate();
    }
  };

  return (
    <CardSection title="Invite a teammate" surface>
      <form onSubmit={handleSubmit} className="form-grid" style={{ alignItems: "end" }}>
        <TextField
          id="invite-email-input"
          label="Email address"
          type="email"
          placeholder="teammate@rezolv.help"
          value={email}
          onChange={setEmail}
          required
        />
        <SelectField
          id="invite-role-select"
          label="Role"
          value={role}
          onChange={setRole}
          disabled={!isOwner}
          options={isOwner ? ASSIGNABLE_ROLES : ASSIGNABLE_ROLES.slice(0, 1)}
        />
        <div>
          <Button type="submit" variant="primary" fullWidth loading={invite.isPending}>
            <MailPlus size={15} aria-hidden="true" />
            Send invite
          </Button>
        </div>
      </form>

      {invite.data ? (
        <div
          className="banner banner--green"
          role="status"
          style={{ marginTop: "14px", flexDirection: "column", alignItems: "stretch" }}
        >
          <strong>Share this one-time invitation link with your teammate:</strong>
          <div className="code-snippet-row">
            <pre className="code-snippet">{invite.data.inviteUrl}</pre>
            <CopyButton
              text={invite.data.inviteUrl}
              label="Copy invite link"
              variant="secondary"
              successToast="Invite link copied."
              errorToast="Could not copy invite link."
            />
          </div>
        </div>
      ) : null}
    </CardSection>
  );
}

function MembersTable({
  members,
}: {
  readonly members: readonly OrganizationMember[];
}): ReactElement {
  const { session, role: ownRole, isOwner, isAdmin } = useWorkspace();
  const ownUserId = session?.user.id;

  const update = useAppMutation({
    mutationFn: ({
      userId,
      patch,
    }: {
      readonly userId: string;
      readonly patch: { readonly role?: Role; readonly disabled?: boolean };
    }) =>
      api<UpdateMemberResponse>(`/api/organization/members/${encodePathSegment(userId)}`, {
        method: "PATCH",
        body: patch,
      }),
    invalidate: [["members"]],
    success: "Member updated.",
    errorFallback: "Failed to update member.",
  });

  return (
    <DataTable columns={["Member", "Role", "Status", ...(isAdmin ? ["Actions"] : [])]}>
      {members.map((member) => {
        const { userId, name, role, disabled } = member;
        const isSelf = userId === ownUserId;
        const manageable = !isSelf && ROLE_RANK[ownRole] > ROLE_RANK[role];
        const ToggleIcon = disabled ? UserCheck : UserX;
        return (
          <tr key={userId}>
            <td>
              <div className="row" style={{ flexWrap: "nowrap", gap: "10px" }}>
                <Avatar name={name} variant="agent" size="sm" />
                <div>
                  <div className="row" style={{ flexWrap: "nowrap", gap: "6px" }}>
                    <strong>{name}</strong>
                    {isSelf ? <Badge>You</Badge> : null}
                  </div>
                  <div className="meta">{member.email}</div>
                </div>
              </div>
            </td>
            <td>
              {manageable && isOwner ? (
                <select
                  aria-label={`Role for ${name}`}
                  className="select select--sm"
                  style={{ width: "auto" }}
                  value={role}
                  disabled={update.isPending}
                  onChange={(event) =>
                    update.mutate({ userId, patch: { role: event.target.value as Role } })
                  }
                >
                  {ASSIGNABLE_ROLES.map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </select>
              ) : (
                <RoleBadge role={role} />
              )}
            </td>
            <td>
              <Badge tone={disabled ? "neutral" : "green"}>
                {disabled ? "Disabled" : "Active"}
              </Badge>
            </td>
            {isAdmin ? (
              <td>
                {manageable ? (
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={update.isPending}
                    onClick={() => update.mutate({ userId, patch: { disabled: !disabled } })}
                  >
                    <ToggleIcon size={13} aria-hidden="true" />
                    {disabled ? "Enable" : "Disable"}
                  </Button>
                ) : (
                  <span className="meta">—</span>
                )}
              </td>
            ) : null}
          </tr>
        );
      })}
    </DataTable>
  );
}

function InvitationsTable({
  invitations,
}: {
  readonly invitations: readonly OrganizationInvitation[];
}): ReactElement {
  const revoke = useAppMutation({
    mutationFn: (id: string) =>
      api(`/api/organization/invitations/${encodePathSegment(id)}`, { method: "DELETE" }),
    invalidate: [["invitations"]],
    success: "Invitation revoked.",
    errorFallback: "Failed to revoke invitation.",
  });

  return (
    <DataTable columns={["Email", "Role", "Expires", "Actions"]}>
      {invitations.map((invitation) => (
        <tr key={invitation.id}>
          <td className="strong">{invitation.email}</td>
          <td>
            <RoleBadge role={invitation.role} />
          </td>
          <td className="tabular-nums" style={{ color: "var(--fg-secondary)" }}>
            {invitation.expired ? (
              <Badge tone="amber">Expired</Badge>
            ) : (
              formatDateTime(invitation.expiresAt)
            )}
          </td>
          <td>
            <Button
              variant="ghost"
              size="sm"
              disabled={revoke.isPending}
              onClick={() => revoke.mutate(invitation.id)}
            >
              <Trash2 size={13} aria-hidden="true" />
              Revoke
            </Button>
          </td>
        </tr>
      ))}
    </DataTable>
  );
}

export function TeamPage(): ReactElement {
  const { orgId, isAdmin } = useWorkspace();
  const membersQuery = useMembers(orgId);
  const invitationsQuery = useInvitations(orgId, isAdmin);

  return (
    <Page
      title="Team"
      subtitle="Manage workspace members, roles, and pending teammate invitations."
    >
      {isAdmin ? <InviteSection /> : null}

      <PageSection title="Members">
        <QueryView
          query={membersQuery}
          errorTitle="Could not load team members"
          loadingLabel="Loading team members"
          skeletonLines={5}
        >
          {(members) => <MembersTable members={members} />}
        </QueryView>
      </PageSection>

      {isAdmin ? (
        <PageSection title="Pending invitations">
          <QueryView
            query={invitationsQuery}
            errorTitle="Could not load invitations"
            loadingLabel="Loading pending invitations"
            skeletonLines={3}
          >
            {(invitations) => {
              const pending = invitations.filter(({ acceptedAt }) => acceptedAt === null);
              return pending.length === 0 ? (
                <EmptyState
                  title="No pending invitations"
                  description="Active invitations awaiting acceptance will appear here."
                />
              ) : (
                <InvitationsTable invitations={pending} />
              );
            }}
          </QueryView>
        </PageSection>
      ) : null}

      <CardSection
        title={
          <span style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}>
            <Shield size={16} aria-hidden="true" />
            Role boundaries
          </span>
        }
      >
        <dl
          style={{
            display: "grid",
            gridTemplateColumns: "90px minmax(0, 1fr)",
            gap: "10px 16px",
            fontSize: "var(--text-ui)",
          }}
        >
          {(["owner", "admin", "agent"] as const).map((role) => (
            <Fragment key={role}>
              <dt className="strong">{ROLE_META[role].label}</dt>
              <dd style={{ color: "var(--fg-secondary)" }}>{ROLE_META[role].boundaries}</dd>
            </Fragment>
          ))}
        </dl>
      </CardSection>
    </Page>
  );
}
