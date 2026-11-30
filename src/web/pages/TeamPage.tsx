// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, MailPlus, Shield, Trash2, UserCheck, UserX } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import {
  Avatar,
  Badge,
  Button,
  EmptyState,
  ErrorState,
  SkeletonLines,
  type BadgeTone,
} from "../components/ui";
import { api, encodePathSegment, formatDateTime } from "../lib";
import { useAuth, useToast } from "../providers";
import type {
  CreateInvitationResponse,
  InvitationsListResponse,
  InviteRole,
  MembersListResponse,
  OrganizationMember,
  Role,
  UpdateMemberResponse,
} from "../types/api";

const ROLE_RANK: Readonly<Record<Role, number>> = {
  agent: 1,
  admin: 2,
  owner: 3,
};

const ROLE_TONE: Readonly<Record<Role, BadgeTone>> = {
  owner: "violet",
  admin: "blue",
  agent: "neutral",
};

const ROLE_LABELS: Readonly<Record<Role, string>> = {
  owner: "Owner",
  admin: "Admin",
  agent: "Agent",
};

function canManageTargetMember(
  actorRole: Role,
  actorUserId: string,
  target: OrganizationMember,
): boolean {
  if (target.userId === actorUserId) {
    return false;
  }
  return ROLE_RANK[actorRole] > ROLE_RANK[target.role];
}

export function TeamPage(): ReactElement {
  const { session } = useAuth();
  const orgId = session?.organization.id ?? "workspace";
  const currentUserId = session?.user.id ?? "";
  const currentRole: Role = session?.role ?? "agent";
  const isOwner = currentRole === "owner";
  const isAdminOrOwner = currentRole === "admin" || currentRole === "owner";
  const queryClient = useQueryClient();
  const toast = useToast();

  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<InviteRole>("agent");
  const [latestInviteUrl, setLatestInviteUrl] = useState<string | null>(null);
  const [copiedInvite, setCopiedInvite] = useState(false);

  const membersQuery = useQuery({
    queryKey: ["members", orgId],
    queryFn: ({ signal }) => api<MembersListResponse>("/api/organization/members", { signal }),
  });

  const invitationsQuery = useQuery({
    queryKey: ["invitations", orgId],
    queryFn: ({ signal }) =>
      api<InvitationsListResponse>("/api/organization/invitations", { signal }),
    enabled: isAdminOrOwner,
  });

  const inviteMutation = useMutation({
    mutationFn: () =>
      api<CreateInvitationResponse>("/api/organization/invitations", {
        method: "POST",
        body: {
          email: inviteEmail.trim(),
          role: isOwner ? inviteRole : "agent",
        },
      }),
    onSuccess: async (res) => {
      setInviteEmail("");
      setLatestInviteUrl(res.inviteUrl);
      setCopiedInvite(false);
      toast.success(`Invitation created for ${res.invitation.email}.`);
      await queryClient.invalidateQueries({ queryKey: ["invitations"] });
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : "Failed to send invitation.");
    },
  });

  const updateMemberMutation = useMutation({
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
    onSuccess: async () => {
      toast.success("Member updated.");
      await queryClient.invalidateQueries({ queryKey: ["members"] });
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : "Failed to update member.");
    },
  });

  const revokeInviteMutation = useMutation({
    mutationFn: (invitationId: string) =>
      api(`/api/organization/invitations/${encodePathSegment(invitationId)}`, {
        method: "DELETE",
      }),
    onSuccess: async () => {
      toast.success("Invitation revoked.");
      await queryClient.invalidateQueries({ queryKey: ["invitations"] });
    },
    onError: (err: unknown) => {
      toast.error(err instanceof Error ? err.message : "Failed to revoke invitation.");
    },
  });

  const handleInviteSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!inviteEmail.trim() || inviteMutation.isPending) {
      return;
    }
    inviteMutation.mutate();
  };

  const handleCopyInvite = async () => {
    if (!latestInviteUrl) {
      return;
    }
    try {
      await navigator.clipboard.writeText(latestInviteUrl);
      setCopiedInvite(true);
      toast.success("Invite link copied.");
      window.setTimeout(() => setCopiedInvite(false), 2000);
    } catch {
      toast.error("Could not copy invite link.");
    }
  };

  const members = membersQuery.data?.items ?? [];
  const pendingInvitations = (invitationsQuery.data?.items ?? []).filter(
    (inv) => inv.acceptedAt === null,
  );

  return (
    <div className="standard-page">
      <header className="page-header">
        <div className="page-header-copy">
          <h1 className="page-title">Team</h1>
          <p className="page-subtitle">
            Manage workspace members, roles, and pending teammate invitations.
          </p>
        </div>
      </header>

      {/* Admin/Owner Invite Form */}
      {isAdminOrOwner ? (
        <section className="card card--surface" aria-labelledby="team-invite-heading">
          <h2 id="team-invite-heading" className="card-title" style={{ marginBottom: "12px" }}>
            Invite a teammate
          </h2>
          <form onSubmit={handleInviteSubmit} className="form-grid" style={{ alignItems: "end" }}>
            <div className="field">
              <label className="field-label" htmlFor="invite-email-input">
                Email address
              </label>
              <input
                id="invite-email-input"
                type="email"
                className="input"
                placeholder="teammate@rezolv.help"
                value={inviteEmail}
                onChange={(e) => setInviteEmail(e.target.value)}
                required
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="invite-role-select">
                Role
              </label>
              <select
                id="invite-role-select"
                className="select"
                value={isOwner ? inviteRole : "agent"}
                onChange={(e) => setInviteRole(e.target.value as InviteRole)}
                disabled={!isOwner}
              >
                <option value="agent">Agent</option>
                {isOwner ? <option value="admin">Admin</option> : null}
              </select>
            </div>
            <div>
              <Button type="submit" variant="primary" fullWidth loading={inviteMutation.isPending}>
                <MailPlus size={15} aria-hidden="true" />
                Send invite
              </Button>
            </div>
          </form>

          {latestInviteUrl ? (
            <div
              className="banner banner--green"
              role="status"
              style={{ marginTop: "14px", flexDirection: "column", alignItems: "stretch" }}
            >
              <strong>Share this one-time invitation link with your teammate:</strong>
              <div className="code-snippet-row">
                <pre className="code-snippet">{latestInviteUrl}</pre>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    void handleCopyInvite();
                  }}
                >
                  {copiedInvite ? (
                    <Check size={14} aria-hidden="true" />
                  ) : (
                    <Copy size={14} aria-hidden="true" />
                  )}
                  {copiedInvite ? "Copied" : "Copy invite link"}
                </Button>
              </div>
            </div>
          ) : null}
        </section>
      ) : null}

      {/* Members List */}
      <section
        aria-labelledby="team-members-heading"
        style={{ display: "flex", flexDirection: "column", gap: "10px" }}
      >
        <h2 id="team-members-heading" className="card-title">
          Members
        </h2>

        {membersQuery.isPending ? (
          <div className="card" aria-busy="true" aria-label="Loading team members">
            <SkeletonLines lines={5} />
          </div>
        ) : membersQuery.isError ? (
          <ErrorState
            title="Could not load team members"
            error={membersQuery.error}
            onRetry={() => {
              void membersQuery.refetch();
            }}
          />
        ) : members.length === 0 ? (
          <EmptyState title="No members found" description="Invite teammates to collaborate." />
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Member</th>
                  <th scope="col">Role</th>
                  <th scope="col">Status</th>
                  {isAdminOrOwner ? <th scope="col">Actions</th> : null}
                </tr>
              </thead>
              <tbody>
                {members.map((member) => {
                  const isSelf = member.userId === currentUserId;
                  const manageable = canManageTargetMember(currentRole, currentUserId, member);
                  return (
                    <tr key={member.userId}>
                      <td>
                        <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
                          <Avatar name={member.name} variant="agent" size="sm" />
                          <div>
                            <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                              <strong style={{ fontWeight: 700 }}>{member.name}</strong>
                              {isSelf ? <Badge tone="neutral">You</Badge> : null}
                            </div>
                            <div style={{ fontSize: "var(--text-meta)", color: "var(--fg-muted)" }}>
                              {member.email}
                            </div>
                          </div>
                        </div>
                      </td>
                      <td>
                        {manageable && isOwner ? (
                          <select
                            aria-label={`Role for ${member.name}`}
                            className="select select--sm"
                            style={{ width: "auto" }}
                            value={member.role}
                            disabled={updateMemberMutation.isPending}
                            onChange={(e) =>
                              updateMemberMutation.mutate({
                                userId: member.userId,
                                patch: { role: e.target.value as Role },
                              })
                            }
                          >
                            <option value="agent">Agent</option>
                            <option value="admin">Admin</option>
                          </select>
                        ) : (
                          <Badge tone={ROLE_TONE[member.role]}>{ROLE_LABELS[member.role]}</Badge>
                        )}
                      </td>
                      <td>
                        <Badge tone={member.disabled ? "neutral" : "green"}>
                          {member.disabled ? "Disabled" : "Active"}
                        </Badge>
                      </td>
                      {isAdminOrOwner ? (
                        <td>
                          {manageable ? (
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={updateMemberMutation.isPending}
                              onClick={() =>
                                updateMemberMutation.mutate({
                                  userId: member.userId,
                                  patch: { disabled: !member.disabled },
                                })
                              }
                            >
                              {member.disabled ? (
                                <>
                                  <UserCheck size={13} aria-hidden="true" />
                                  Enable
                                </>
                              ) : (
                                <>
                                  <UserX size={13} aria-hidden="true" />
                                  Disable
                                </>
                              )}
                            </Button>
                          ) : (
                            <span
                              style={{ fontSize: "var(--text-meta)", color: "var(--fg-muted)" }}
                            >
                              —
                            </span>
                          )}
                        </td>
                      ) : null}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Pending Invitations */}
      {isAdminOrOwner ? (
        <section
          aria-labelledby="team-invitations-heading"
          style={{ display: "flex", flexDirection: "column", gap: "10px" }}
        >
          <h2 id="team-invitations-heading" className="card-title">
            Pending invitations
          </h2>

          {invitationsQuery.isPending ? (
            <div className="card" aria-busy="true" aria-label="Loading pending invitations">
              <SkeletonLines lines={3} />
            </div>
          ) : invitationsQuery.isError ? (
            <ErrorState
              title="Could not load invitations"
              error={invitationsQuery.error}
              onRetry={() => {
                void invitationsQuery.refetch();
              }}
            />
          ) : pendingInvitations.length === 0 ? (
            <EmptyState
              title="No pending invitations"
              description="Active invitations awaiting acceptance will appear here."
            />
          ) : (
            <div className="table-scroll">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">Email</th>
                    <th scope="col">Role</th>
                    <th scope="col">Expires</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {pendingInvitations.map((inv) => (
                    <tr key={inv.id}>
                      <td style={{ fontWeight: 700 }}>{inv.email}</td>
                      <td>
                        <Badge tone={ROLE_TONE[inv.role]}>{ROLE_LABELS[inv.role]}</Badge>
                      </td>
                      <td
                        style={{ fontVariantNumeric: "tabular-nums", color: "var(--fg-secondary)" }}
                      >
                        {inv.expired ? (
                          <Badge tone="amber">Expired</Badge>
                        ) : (
                          formatDateTime(inv.expiresAt)
                        )}
                      </td>
                      <td>
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={revokeInviteMutation.isPending}
                          onClick={() => revokeInviteMutation.mutate(inv.id)}
                        >
                          <Trash2 size={13} aria-hidden="true" />
                          Revoke
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ) : null}

      {/* Accessible Role Boundaries <dl> */}
      <section className="card" aria-labelledby="team-role-boundaries-heading">
        <div className="card-header">
          <h2
            id="team-role-boundaries-heading"
            className="card-title"
            style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}
          >
            <Shield size={16} aria-hidden="true" />
            Role boundaries
          </h2>
        </div>
        <dl
          style={{
            display: "grid",
            gridTemplateColumns: "90px minmax(0, 1fr)",
            rowGap: "10px",
            columnGap: "16px",
            margin: 0,
            fontSize: "var(--text-ui)",
          }}
        >
          <dt style={{ fontWeight: 700 }}>Owner</dt>
          <dd style={{ margin: 0, color: "var(--fg-secondary)" }}>
            Full workspace administration, including inviting and managing admins, exporting
            internal GDPR records, and configuring encryption, backups, and security settings.
          </dd>
          <dt style={{ fontWeight: 700 }}>Admin</dt>
          <dd style={{ margin: 0, color: "var(--fg-secondary)" }}>
            Manages agents, inboxes, automations, Knowledge Base articles, reports, customer merges,
            and customer GDPR exports/erasure. Cannot modify owners or peer admins.
          </dd>
          <dt style={{ fontWeight: 700 }}>Agent</dt>
          <dd style={{ margin: 0, color: "var(--fg-secondary)" }}>
            Triages tickets, replies to customers, writes internal notes, and manages customer
            profiles and identities without administrative workspace changes.
          </dd>
        </dl>
      </section>
    </div>
  );
}

export default TeamPage;
