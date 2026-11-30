// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation } from "@tanstack/react-query";
import { Moon, Sun } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import { Badge, Button } from "../../../components/ui";
import { api } from "../../../lib";
import { useAuth } from "../../../providers/AuthProvider";
import { useTheme } from "../../../providers/ThemeProvider";
import { useToast } from "../../../providers/ToastProvider";
import type { OkResponse } from "../../../types/api";
import { getErrorMessage, SettingsSectionShell } from "./sectionMeta";

export function AccountSection(): ReactElement {
  const { session } = useAuth();
  const { theme, setTheme } = useTheme();
  const toast = useToast();

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  const changePasswordMutation = useMutation({
    mutationFn: (payload: { currentPassword: string; newPassword: string }) =>
      api<OkResponse>("/api/auth/change-password", {
        method: "POST",
        body: payload,
      }),
    onSuccess: () => {
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setFormError(null);
      toast.success("Password updated. Other active sessions have been signed out.");
    },
    onError: (err) => {
      const msg = getErrorMessage(err, "Failed to update password.");
      setFormError(msg);
      toast.error(msg);
    },
  });

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (changePasswordMutation.isPending) {
      return;
    }
    if (currentPassword.length === 0) {
      setFormError("Current password is required.");
      return;
    }
    if (newPassword.length < 12) {
      setFormError("New password must be at least 12 characters long.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setFormError("New password and confirmation do not match.");
      return;
    }
    setFormError(null);
    changePasswordMutation.mutate({ currentPassword, newPassword });
  };

  return (
    <SettingsSectionShell
      id="account"
      title="Account"
      description="Update your password and choose your preferred light or dark workspace appearance."
    >
      {/* Identity */}
      {session ? (
        <div className="card card--surface">
          <div className="card-header" style={{ marginBottom: "4px" }}>
            <h3 className="card-title">{session.user.name}</h3>
            <Badge tone="violet">{session.role}</Badge>
          </div>
          <p style={{ fontSize: "var(--text-ui)", color: "var(--fg-secondary)" }}>
            {session.user.email} · {session.organization.name}
          </p>
        </div>
      ) : null}

      {/* Appearance / Theme switcher */}
      <div className="card">
        <div className="card-header" style={{ marginBottom: "8px" }}>
          <h3 className="card-title">Appearance</h3>
          <Badge tone="neutral">{theme === "dark" ? "Dark" : "Light"}</Badge>
        </div>
        <p
          style={{ fontSize: "var(--text-ui)", color: "var(--fg-secondary)", marginBottom: "12px" }}
        >
          Theme preference is synced across all workspace and public portal pages.
        </p>
        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          <Button
            variant={theme === "light" ? "primary" : "ghost"}
            size="sm"
            aria-pressed={theme === "light"}
            onClick={() => setTheme("light")}
          >
            <Sun size={14} aria-hidden="true" />
            Light
          </Button>
          <Button
            variant={theme === "dark" ? "primary" : "ghost"}
            size="sm"
            aria-pressed={theme === "dark"}
            onClick={() => setTheme("dark")}
          >
            <Moon size={14} aria-hidden="true" />
            Dark
          </Button>
        </div>
      </div>

      {/* Change Password */}
      <form className="card" onSubmit={handleSubmit} noValidate>
        <h3 className="card-title" style={{ marginBottom: "12px" }}>
          Change Password
        </h3>

        {formError ? (
          <div className="banner banner--red" role="alert" style={{ marginBottom: "12px" }}>
            <span>{formError}</span>
          </div>
        ) : null}

        <div style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
          <div className="field">
            <label className="field-label" htmlFor="account-current-password">
              Current password
            </label>
            <input
              id="account-current-password"
              type="password"
              className="input"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              autoComplete="current-password"
              disabled={changePasswordMutation.isPending}
              required
            />
          </div>

          <div className="field">
            <label className="field-label" htmlFor="account-new-password">
              New password
            </label>
            <input
              id="account-new-password"
              type="password"
              className="input"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              autoComplete="new-password"
              disabled={changePasswordMutation.isPending}
              required
            />
            <span className="field-hint">Use at least 12 characters.</span>
          </div>

          <div className="field">
            <label className="field-label" htmlFor="account-confirm-password">
              Confirm new password
            </label>
            <input
              id="account-confirm-password"
              type="password"
              className="input"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              autoComplete="new-password"
              disabled={changePasswordMutation.isPending}
              required
            />
          </div>

          <div className="form-actions">
            <Button
              type="submit"
              variant="primary"
              size="sm"
              loading={changePasswordMutation.isPending}
            >
              Update password
            </Button>
          </div>
        </div>
      </form>
    </SettingsSectionShell>
  );
}
