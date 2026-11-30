// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, Eye, EyeOff, HardDrive, RefreshCw } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  SkeletonLines,
  type BadgeTone,
} from "../../../components/ui";
import { api, encodePathSegment, formatBytes, formatDateTime, queryKeys } from "../../../lib";
import { useToast } from "../../../providers/ToastProvider";
import type {
  BackupScheduleSetting,
  BackupStatus,
  BackupSummary,
  PaginatedResponse,
} from "../../../types/api";
import { getErrorMessage, SettingsSectionShell } from "./sectionMeta";

const DAY_NAMES = [
  "Sunday",
  "Monday",
  "Tuesday",
  "Wednesday",
  "Thursday",
  "Friday",
  "Saturday",
] as const;

const BACKUP_TONE: Readonly<Record<BackupStatus, BadgeTone>> = {
  running: "blue",
  completed: "green",
  failed: "red",
  expired: "neutral",
};

function BackupScheduleForm({
  initial,
}: {
  readonly initial: BackupScheduleSetting;
}): ReactElement {
  const toast = useToast();
  const queryClient = useQueryClient();

  const [enabled, setEnabled] = useState(initial.enabled);
  const [dayOfWeek, setDayOfWeek] = useState(initial.dayOfWeek);
  const [hourUtc, setHourUtc] = useState(initial.hourUtc);

  const mutation = useMutation({
    mutationFn: (payload: { enabled: boolean; dayOfWeek: number; hourUtc: number }) =>
      api<{ schedule: BackupScheduleSetting }>("/api/organization/backups/schedule", {
        method: "PUT",
        body: payload,
      }),
    onSuccess: async (res) => {
      queryClient.setQueryData(queryKeys.backupSchedule(), res);
      await queryClient.invalidateQueries({ queryKey: queryKeys.backupSchedule() });
      toast.success("Weekly backup schedule saved.");
    },
    onError: (err) => {
      toast.error(getErrorMessage(err, "Failed to update backup schedule."));
    },
  });

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    mutation.mutate({ enabled, dayOfWeek, hourUtc });
  };

  return (
    <form className="card" onSubmit={handleSubmit}>
      <div className="card-header">
        <h3 className="card-title">Weekly Automated Schedule</h3>
        <Badge tone={enabled ? "green" : "neutral"}>{enabled ? "Scheduled" : "Off"}</Badge>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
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
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
            disabled={mutation.isPending}
          />
          <span>Run an automatic encrypted backup once per week</span>
        </label>

        <div className="form-grid">
          <div className="field">
            <label className="field-label" htmlFor="backup-schedule-day">
              Day of week (UTC)
            </label>
            <select
              id="backup-schedule-day"
              className="select"
              value={dayOfWeek}
              onChange={(e) => setDayOfWeek(Number(e.target.value))}
              disabled={!enabled || mutation.isPending}
            >
              {DAY_NAMES.map((dayName, idx) => (
                <option key={dayName} value={idx}>
                  {dayName}
                </option>
              ))}
            </select>
          </div>

          <div className="field">
            <label className="field-label" htmlFor="backup-schedule-hour">
              Hour (UTC)
            </label>
            <select
              id="backup-schedule-hour"
              className="select"
              value={hourUtc}
              onChange={(e) => setHourUtc(Number(e.target.value))}
              disabled={!enabled || mutation.isPending}
            >
              {Array.from({ length: 24 }, (_, hr) => (
                <option key={hr} value={hr}>
                  {String(hr).padStart(2, "0")}:00 UTC
                </option>
              ))}
            </select>
          </div>
        </div>

        {initial.lastScheduledAt ? (
          <span className="field-hint">
            Last scheduled backup: {formatDateTime(initial.lastScheduledAt)}
          </span>
        ) : null}

        <div className="form-actions">
          <Button type="submit" variant="primary" size="sm" loading={mutation.isPending}>
            Save schedule
          </Button>
        </div>
      </div>
    </form>
  );
}

export function BackupsSection(): ReactElement {
  const toast = useToast();
  const queryClient = useQueryClient();

  const [passphrase, setPassphrase] = useState("");
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [downloadPassphrases, setDownloadPassphrases] = useState<Readonly<Record<string, string>>>(
    {},
  );
  const [downloadingKey, setDownloadingKey] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);

  const backupsQuery = useQuery({
    queryKey: queryKeys.backups(),
    queryFn: ({ signal }) =>
      api<PaginatedResponse<BackupSummary>>("/api/organization/backups", { signal }),
    refetchInterval: (q) =>
      q.state.data?.items.some((item) => item.status === "running") ? 5_000 : false,
  });

  const scheduleQuery = useQuery({
    queryKey: queryKeys.backupSchedule(),
    queryFn: ({ signal }) =>
      api<{ schedule: BackupScheduleSetting }>("/api/organization/backups/schedule", { signal }),
  });

  const createBackupMutation = useMutation({
    mutationFn: (rawPassphrase: string) =>
      api<{ backup: BackupSummary }>("/api/organization/backups", {
        method: "POST",
        body: rawPassphrase.length > 0 ? { passphrase: rawPassphrase } : {},
      }),
    onSuccess: async () => {
      setPassphrase("");
      setFormError(null);
      await queryClient.invalidateQueries({ queryKey: queryKeys.backups() });
      toast.success("Encrypted backup started.");
    },
    onError: (err) => {
      const msg = getErrorMessage(err, "Failed to start backup.");
      setFormError(msg);
      toast.error(msg);
    },
  });

  const handleStartBackup = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (createBackupMutation.isPending) {
      return;
    }
    if (passphrase.length > 0 && passphrase.length < 12) {
      setFormError(
        "Backup passphrase must be at least 12 characters (or leave blank for org key).",
      );
      return;
    }
    setFormError(null);
    createBackupMutation.mutate(passphrase);
  };

  const handleDownloadTable = async (backup: BackupSummary, table: string): Promise<void> => {
    const key = `${backup.id}:${table}`;
    const headerPassphrase = downloadPassphrases[backup.id] ?? "";
    if (backup.wrappingMode === "passphrase" && headerPassphrase.length === 0) {
      toast.error("Enter the backup passphrase before downloading a passphrase-wrapped table.");
      return;
    }
    setDownloadingKey(key);
    try {
      const url = `/api/organization/backups/${encodePathSegment(backup.id)}/download/${encodePathSegment(table)}`;
      const headers: Record<string, string> = { Accept: "application/x-ndjson" };
      if (backup.wrappingMode === "passphrase" && headerPassphrase.length > 0) {
        headers["x-backup-passphrase"] = headerPassphrase;
      }
      const response = await fetch(url, {
        method: "GET",
        credentials: "same-origin",
        headers,
      });
      if (!response.ok) {
        throw new Error(`Download failed (${response.status}).`);
      }
      const blob = await response.blob();
      const objectUrl = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = `${backup.id}-${table}.ndjson`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(objectUrl);
      toast.success(`Downloaded ${table}.ndjson.`);
    } catch (err) {
      toast.error(getErrorMessage(err, `Failed to download ${table}.ndjson.`));
    } finally {
      setDownloadingKey(null);
    }
  };

  const refreshButton = (
    <div style={{ marginTop: "8px" }}>
      <Button
        variant="ghost"
        size="sm"
        loading={backupsQuery.isFetching && !backupsQuery.isPending}
        onClick={() => {
          void backupsQuery.refetch();
        }}
      >
        <RefreshCw size={14} aria-hidden="true" />
        Refresh
      </Button>
    </div>
  );

  if (backupsQuery.isPending) {
    return (
      <SettingsSectionShell
        id="backups"
        title="Backups"
        description="Export encrypted per-table NDJSON archives stored in R2 (7-day retention) and configure weekly schedules."
      >
        <SkeletonLines lines={5} />
      </SettingsSectionShell>
    );
  }

  if (backupsQuery.isError) {
    return (
      <SettingsSectionShell
        id="backups"
        title="Backups"
        description="Export encrypted per-table NDJSON archives stored in R2 (7-day retention) and configure weekly schedules."
      >
        <ErrorState
          title="Could not load backups"
          error={backupsQuery.error}
          onRetry={() => {
            void backupsQuery.refetch();
          }}
        />
      </SettingsSectionShell>
    );
  }

  const backups = backupsQuery.data.items;
  const hasRunning = backups.some((b) => b.status === "running");

  return (
    <SettingsSectionShell
      id="backups"
      title="Backups"
      description="Export encrypted per-table NDJSON archives stored in R2 (7-day retention) and configure weekly schedules."
      introExtra={refreshButton}
    >
      {/* Create manual backup */}
      <form className="card" onSubmit={handleStartBackup} noValidate>
        <h3 className="card-title" style={{ marginBottom: "10px" }}>
          Create Encrypted Backup
        </h3>
        {formError ? (
          <div className="banner banner--red" role="alert" style={{ marginBottom: "10px" }}>
            <span>{formError}</span>
          </div>
        ) : null}

        <div className="field" style={{ marginBottom: "12px" }}>
          <label className="field-label" htmlFor="backup-passphrase">
            Optional backup passphrase
          </label>
          <div className="input-group">
            <input
              id="backup-passphrase"
              type={showPassphrase ? "text" : "password"}
              className="input"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder="Leave empty to wrap with workspace FLE key"
              autoComplete="new-password"
              disabled={createBackupMutation.isPending}
            />
            <Button
              variant="ghost"
              size="icon"
              aria-label={showPassphrase ? "Hide passphrase" : "Show passphrase"}
              aria-pressed={showPassphrase}
              onClick={() => setShowPassphrase((prev) => !prev)}
            >
              {showPassphrase ? (
                <EyeOff size={16} aria-hidden="true" />
              ) : (
                <Eye size={16} aria-hidden="true" />
              )}
            </Button>
          </div>
          <span className="field-hint">
            Optional: enter at least 12 characters to wrap the backup archive DEK with PBKDF2-100k.
          </span>
        </div>

        <div className="form-actions">
          <Button
            type="submit"
            variant="primary"
            size="sm"
            loading={createBackupMutation.isPending}
          >
            <HardDrive size={14} aria-hidden="true" />
            Start backup
          </Button>
        </div>
      </form>

      {/* Running backup status banner */}
      {hasRunning ? (
        <div className="banner banner--blue" role="status">
          <span>
            Backup in progress — checking status automatically every 5 seconds until completion.
          </span>
        </div>
      ) : null}

      {/* Backups List */}
      {backups.length === 0 ? (
        <EmptyState
          icon={<HardDrive size={24} />}
          title="No backups created yet"
          description="Start a manual backup or enable the weekly schedule below to export your workspace data."
        />
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
          {backups.map((backup) => {
            const tables = Object.entries(backup.rowCounts);
            return (
              <div key={backup.id} className="card" data-testid={`backup-row-${backup.id}`}>
                <div className="card-header" style={{ marginBottom: "8px" }}>
                  <div
                    style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}
                  >
                    <code
                      style={{ fontFamily: "var(--font-mono)", fontWeight: "var(--weight-bold)" }}
                    >
                      {backup.id}
                    </code>
                    <Badge tone={BACKUP_TONE[backup.status]}>{backup.status}</Badge>
                    <Badge tone="neutral">
                      {backup.wrappingMode === "passphrase" ? "Passphrase" : "Org FLE key"}
                    </Badge>
                  </div>
                  <span className="field-hint">
                    {formatBytes(backup.sizeBytes)} · {formatDateTime(backup.createdAt)}
                  </span>
                </div>

                {backup.error ? (
                  <p className="field-error" style={{ marginBottom: "8px" }}>
                    {backup.error}
                  </p>
                ) : null}

                {backup.status === "completed" && tables.length > 0 ? (
                  <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
                    {backup.wrappingMode === "passphrase" ? (
                      <div className="field">
                        <label className="field-label" htmlFor={`backup-dl-pass-${backup.id}`}>
                          Archive passphrase (required to decrypt downloads)
                        </label>
                        <input
                          id={`backup-dl-pass-${backup.id}`}
                          type="password"
                          className="input input--sm"
                          value={downloadPassphrases[backup.id] ?? ""}
                          onChange={(e) =>
                            setDownloadPassphrases((prev) => ({
                              ...prev,
                              [backup.id]: e.target.value,
                            }))
                          }
                          placeholder="Enter backup passphrase"
                          autoComplete="off"
                        />
                      </div>
                    ) : null}

                    <div style={{ display: "flex", flexWrap: "wrap", gap: "6px" }}>
                      {tables.map(([table, count]) => {
                        const dlKey = `${backup.id}:${table}`;
                        return (
                          <Button
                            key={table}
                            variant="ghost"
                            size="sm"
                            loading={downloadingKey === dlKey}
                            onClick={() => {
                              void handleDownloadTable(backup, table);
                            }}
                          >
                            <Download size={13} aria-hidden="true" />
                            <span>
                              {table} ({count})
                            </span>
                          </Button>
                        );
                      })}
                    </div>
                  </div>
                ) : null}
              </div>
            );
          })}
        </div>
      )}

      {/* Weekly Schedule */}
      {scheduleQuery.isPending ? (
        <div className="card">
          <SkeletonLines lines={3} />
        </div>
      ) : scheduleQuery.isError ? (
        <ErrorState
          title="Could not load backup schedule"
          error={scheduleQuery.error}
          onRetry={() => {
            void scheduleQuery.refetch();
          }}
        />
      ) : (
        <BackupScheduleForm
          key={`${scheduleQuery.data.schedule.enabled}:${scheduleQuery.data.schedule.dayOfWeek}:${scheduleQuery.data.schedule.hourUtc}`}
          initial={scheduleQuery.data.schedule}
        />
      )}
    </SettingsSectionShell>
  );
}
