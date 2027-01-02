// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { Download, HardDrive } from "lucide-react";
import { useState, type FormEvent, type ReactElement } from "react";
import {
  Badge,
  Button,
  CheckboxField,
  EmptyState,
  FormError,
  QueryError,
  SecretField,
  SelectField,
  SkeletonLines,
  TextField,
  type BadgeTone,
} from "../../../components/ui";
import { useAppMutation } from "../../../hooks/useAppMutation";
import { api, encodePathSegment, formatBytes, formatDateTime } from "../../../lib";
import { saveBlob } from "../../../lib/browser";
import type {
  BackupScheduleSetting,
  BackupStatus,
  BackupSummary,
  PaginatedResponse,
} from "../../../types/api";
import { SettingsQuerySection } from "./sectionMeta";

const DAY_OPTIONS = [
  "Sunday",
  "Monday",
  "Tuesday",
  "Wednesday",
  "Thursday",
  "Friday",
  "Saturday",
].map((label, day) => ({ value: String(day), label }));

const HOUR_OPTIONS = Array.from({ length: 24 }, (_, hour) => ({
  value: String(hour),
  label: `${String(hour).padStart(2, "0")}:00 UTC`,
}));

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
  const [enabled, setEnabled] = useState(initial.enabled);
  const [dayOfWeek, setDayOfWeek] = useState(String(initial.dayOfWeek));
  const [hourUtc, setHourUtc] = useState(String(initial.hourUtc));

  const save = useAppMutation({
    mutationFn: () =>
      api<{ schedule: BackupScheduleSetting }>("/api/organization/backups/schedule", {
        method: "PUT",
        body: { enabled, dayOfWeek: Number(dayOfWeek), hourUtc: Number(hourUtc) },
      }),
    invalidate: [["backup-schedule"]],
    success: "Weekly backup schedule saved.",
    errorFallback: "Failed to update backup schedule.",
  });

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    save.mutate();
  };

  return (
    <form className="card" onSubmit={handleSubmit}>
      <div className="card-header">
        <h3 className="card-title">Weekly Automated Schedule</h3>
        <Badge tone={enabled ? "green" : "neutral"}>{enabled ? "Scheduled" : "Off"}</Badge>
      </div>

      <div className="stack">
        <CheckboxField checked={enabled} onChange={setEnabled} disabled={save.isPending}>
          Run an automatic encrypted backup once per week
        </CheckboxField>

        <div className="form-grid">
          <SelectField
            id="backup-schedule-day"
            label="Day of week (UTC)"
            value={dayOfWeek}
            onChange={setDayOfWeek}
            options={DAY_OPTIONS}
            disabled={!enabled || save.isPending}
          />
          <SelectField
            id="backup-schedule-hour"
            label="Hour (UTC)"
            value={hourUtc}
            onChange={setHourUtc}
            options={HOUR_OPTIONS}
            disabled={!enabled || save.isPending}
          />
        </div>

        {initial.lastScheduledAt ? (
          <span className="field-hint">
            Last scheduled backup: {formatDateTime(initial.lastScheduledAt)}
          </span>
        ) : null}

        <div className="form-actions">
          <Button type="submit" variant="primary" size="sm" loading={save.isPending}>
            Save schedule
          </Button>
        </div>
      </div>
    </form>
  );
}

function WeeklySchedule(): ReactElement {
  const query = useQuery({
    queryKey: ["backup-schedule"],
    queryFn: ({ signal }) =>
      api<{ schedule: BackupScheduleSetting }>("/api/organization/backups/schedule", { signal }),
  });

  if (query.data) {
    const { schedule } = query.data;
    return (
      <BackupScheduleForm
        key={`${schedule.enabled}:${schedule.dayOfWeek}:${schedule.hourUtc}`}
        initial={schedule}
      />
    );
  }
  return query.isError ? (
    <QueryError title="Could not load backup schedule" query={query} />
  ) : (
    <div className="card">
      <SkeletonLines lines={3} />
    </div>
  );
}

function CreateBackupForm(): ReactElement {
  const [passphrase, setPassphrase] = useState("");

  const create = useAppMutation({
    mutationFn: () =>
      api<{ backup: BackupSummary }>("/api/organization/backups", {
        method: "POST",
        body: passphrase.length > 0 ? { passphrase } : {},
      }),
    onSuccess: () => setPassphrase(""),
    invalidate: [["backups"]],
    success: "Encrypted backup started.",
    errorFallback: "Failed to start backup.",
  });

  const handleSubmit = (event: FormEvent<HTMLFormElement>): void => {
    event.preventDefault();
    if (create.isPending) {
      return;
    }
    if (passphrase.length > 0 && passphrase.length < 12) {
      create.setFormError(
        "Backup passphrase must be at least 12 characters (or leave blank for org key).",
      );
      return;
    }
    create.mutate();
  };

  return (
    <form className="card" onSubmit={handleSubmit} noValidate>
      <h3 className="card-title" style={{ marginBottom: "10px" }}>
        Create Encrypted Backup
      </h3>
      <FormError message={create.formError} style={{ marginBottom: "10px" }} />

      <SecretField
        id="backup-passphrase"
        label="Optional backup passphrase"
        secretName="passphrase"
        fieldStyle={{ marginBottom: "12px" }}
        value={passphrase}
        onChange={setPassphrase}
        placeholder="Leave empty to wrap with workspace FLE key"
        autoComplete="new-password"
        disabled={create.isPending}
        hint="Optional: enter at least 12 characters to wrap the backup archive DEK with PBKDF2-100k."
      />

      <div className="form-actions">
        <Button type="submit" variant="primary" size="sm" loading={create.isPending}>
          <HardDrive size={14} aria-hidden="true" />
          Start backup
        </Button>
      </div>
    </form>
  );
}

function BackupCard({ backup }: { readonly backup: BackupSummary }): ReactElement {
  const [passphrase, setPassphrase] = useState("");
  const needsPassphrase = backup.wrappingMode === "passphrase";
  const tables = Object.entries(backup.rowCounts);

  const download = useAppMutation({
    mutationFn: async (table: string) => {
      if (needsPassphrase && passphrase.length === 0) {
        throw new Error(
          "Enter the backup passphrase before downloading a passphrase-wrapped table.",
        );
      }
      const response = await fetch(
        `/api/organization/backups/${encodePathSegment(backup.id)}/download/${encodePathSegment(table)}`,
        {
          credentials: "same-origin",
          headers: {
            Accept: "application/x-ndjson",
            // Header values are limited to Latin-1, passphrases are not.
            ...(needsPassphrase
              ? { "x-backup-passphrase-encoded": encodeURIComponent(passphrase) }
              : {}),
          },
        },
      );
      if (!response.ok) {
        throw new Error(`Download failed (${response.status}).`);
      }
      saveBlob(await response.blob(), `${backup.id}-${table}.ndjson`);
    },
    success: (_, table) => `Downloaded ${table}.ndjson.`,
    errorFallback: "Failed to download the backup table.",
  });

  return (
    <div className="card" data-testid={`backup-row-${backup.id}`}>
      <div className="card-header" style={{ marginBottom: "8px" }}>
        <div className="row">
          <code className="strong">{backup.id}</code>
          <Badge tone={BACKUP_TONE[backup.status]}>{backup.status}</Badge>
          <Badge tone="neutral">{needsPassphrase ? "Passphrase" : "Org FLE key"}</Badge>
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
        <div className="stack" style={{ gap: "8px" }}>
          {needsPassphrase ? (
            <TextField
              id={`backup-dl-pass-${backup.id}`}
              label="Archive passphrase (required to decrypt downloads)"
              type="password"
              compact
              value={passphrase}
              onChange={setPassphrase}
              placeholder="Enter backup passphrase"
              autoComplete="off"
            />
          ) : null}

          <div className="row" style={{ gap: "6px" }}>
            {tables.map(([table, count]) => (
              <Button
                key={table}
                variant="ghost"
                size="sm"
                loading={download.isPending && download.variables === table}
                onClick={() => download.mutate(table)}
              >
                <Download size={13} aria-hidden="true" />
                <span>
                  {table} ({count})
                </span>
              </Button>
            ))}
          </div>
        </div>
      ) : null}
    </div>
  );
}

export function BackupsSection(): ReactElement {
  const query = useQuery({
    queryKey: ["backups"],
    queryFn: ({ signal }) =>
      api<PaginatedResponse<BackupSummary>>("/api/organization/backups", { signal }),
    refetchInterval: (q) =>
      q.state.data?.items.some((item) => item.status === "running") ? 5_000 : false,
  });

  return (
    <SettingsQuerySection
      id="backups"
      description="Export encrypted per-table NDJSON archives stored in R2 (7-day retention) and configure weekly schedules."
      query={query}
      errorTitle="Could not load backups"
      refreshLabel="Refresh"
    >
      {({ items: backups }) => (
        <>
          <CreateBackupForm />

          {backups.some((backup) => backup.status === "running") ? (
            <div className="banner banner--blue" role="status">
              <span>
                Backup in progress — checking status automatically every 5 seconds until completion.
              </span>
            </div>
          ) : null}

          {backups.length === 0 ? (
            <EmptyState
              icon={<HardDrive size={24} />}
              title="No backups created yet"
              description="Start a manual backup or enable the weekly schedule below to export your workspace data."
            />
          ) : (
            <div className="stack" style={{ gap: "10px" }}>
              {backups.map((backup) => (
                <BackupCard key={backup.id} backup={backup} />
              ))}
            </div>
          )}

          <WeeklySchedule />
        </>
      )}
    </SettingsQuerySection>
  );
}
