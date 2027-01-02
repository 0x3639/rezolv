// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Moon, Sun } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import { Badge, Button, FormError, TextField } from "../../../components/ui";
import { useAppMutation } from "../../../hooks/useAppMutation";
import { api } from "../../../lib";
import { useAuth } from "../../../providers/AuthProvider";
import { useTheme } from "../../../providers/ThemeProvider";
import type { OkResponse } from "../../../types/api";
import { SettingsSectionShell } from "./sectionMeta";

const THEME_CHOICES = [
  { theme: "light", label: "Light", Icon: Sun },
  { theme: "dark", label: "Dark", Icon: Moon },
] as const;

export function AccountSection(): ReactElement {
  const { session } = useAuth();
  const { theme, setTheme } = useTheme();

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");

  const changePassword = useAppMutation({
    mutationFn: (body: { currentPassword: string; newPassword: string }) =>
      api<OkResponse>("/api/auth/change-password", { method: "POST", body }),
    onSuccess: () => {
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
    },
    success: "Password updated. Other active sessions have been signed out.",
    errorFallback: "Failed to update password.",
  });

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (changePassword.isPending) {
      return;
    }
    if (currentPassword.length === 0) {
      changePassword.setFormError("Current password is required.");
    } else if (newPassword.length < 12) {
      changePassword.setFormError("New password must be at least 12 characters long.");
    } else if (newPassword !== confirmPassword) {
      changePassword.setFormError("New password and confirmation do not match.");
    } else {
      changePassword.mutate({ currentPassword, newPassword });
    }
  };

  return (
    <SettingsSectionShell
      id="account"
      description="Update your password and choose your preferred light or dark workspace appearance."
    >
      {session ? (
        <div className="card card--surface">
          <div className="card-header" style={{ marginBottom: "4px" }}>
            <h3 className="card-title">{session.user.name}</h3>
            <Badge tone="violet">{session.role}</Badge>
          </div>
          <p className="body-copy">
            {session.user.email} · {session.organization.name}
          </p>
        </div>
      ) : null}

      <div className="card">
        <div className="card-header" style={{ marginBottom: "8px" }}>
          <h3 className="card-title">Appearance</h3>
          <Badge tone="neutral">{theme === "dark" ? "Dark" : "Light"}</Badge>
        </div>
        <p className="body-copy" style={{ marginBottom: "12px" }}>
          Theme preference is synced across all workspace and public portal pages.
        </p>
        <div className="row">
          {THEME_CHOICES.map((choice) => (
            <Button
              key={choice.theme}
              variant={theme === choice.theme ? "primary" : "ghost"}
              size="sm"
              aria-pressed={theme === choice.theme}
              onClick={() => setTheme(choice.theme)}
            >
              <choice.Icon size={14} aria-hidden="true" />
              {choice.label}
            </Button>
          ))}
        </div>
      </div>

      <form className="card" onSubmit={handleSubmit} noValidate>
        <h3 className="card-title" style={{ marginBottom: "12px" }}>
          Change Password
        </h3>
        <FormError message={changePassword.formError} style={{ marginBottom: "12px" }} />

        <div className="stack" style={{ gap: "14px" }}>
          <TextField
            id="account-current-password"
            label="Current password"
            type="password"
            value={currentPassword}
            onChange={setCurrentPassword}
            autoComplete="current-password"
            disabled={changePassword.isPending}
            required
          />
          <TextField
            id="account-new-password"
            label="New password"
            type="password"
            value={newPassword}
            onChange={setNewPassword}
            autoComplete="new-password"
            disabled={changePassword.isPending}
            required
            hint="Use at least 12 characters."
          />
          <TextField
            id="account-confirm-password"
            label="Confirm new password"
            type="password"
            value={confirmPassword}
            onChange={setConfirmPassword}
            autoComplete="new-password"
            disabled={changePassword.isPending}
            required
          />

          <div className="form-actions">
            <Button type="submit" variant="primary" size="sm" loading={changePassword.isPending}>
              Update password
            </Button>
          </div>
        </div>
      </form>
    </SettingsSectionShell>
  );
}
