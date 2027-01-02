// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useAuth } from "../providers/AuthProvider";
import type { AuthSession, Role } from "../types/api";

interface Workspace {
  readonly session: AuthSession | null;
  readonly orgId: string | undefined;
  readonly role: Role;
  readonly isOwner: boolean;
  /** Admins and owners. */
  readonly isAdmin: boolean;
}

/** The signed-in workspace and what the user may do in it; treated as an agent until known. */
export function useWorkspace(): Workspace {
  const { session } = useAuth();
  const role = session?.role ?? "agent";
  return {
    session,
    orgId: session?.organization.id,
    role,
    isOwner: role === "owner",
    isAdmin: role !== "agent",
  };
}
