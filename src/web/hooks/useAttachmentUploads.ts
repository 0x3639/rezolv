// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useEffect, useRef, useState } from "react";
import { api, getErrorMessage } from "../lib/api";
import { validateAttachmentFile } from "../lib/format";
import { useToast } from "../providers/ToastProvider";
import type { CompleteUploadResponse, UploadIntentResponse } from "../types/api";

interface PendingAttachment {
  readonly localId: number;
  readonly filename: string;
  readonly size: number;
  readonly status: "uploading" | "ready" | "error";
  readonly attachmentId?: string;
  /** Stops the upload. */
  readonly controller: AbortController;
}

let lastLocalId = 0;

/** Files picked for the next message; uploads still running when the composer closes are aborted. */
export function useAttachmentUploads(ticketId: string) {
  const toast = useToast();
  const [attachments, setAttachments] = useState<readonly PendingAttachment[]>([]);
  const attachmentsRef = useRef(attachments);

  useEffect(() => {
    attachmentsRef.current = attachments;
  }, [attachments]);
  useEffect(() => () => attachmentsRef.current.forEach((item) => item.controller.abort()), []);

  const upload = async (file: File): Promise<void> => {
    const preflight = validateAttachmentFile(file);
    if (!preflight.ok) {
      toast.error(preflight.error);
      return;
    }

    lastLocalId += 1;
    const localId = lastLocalId;
    const controller = new AbortController();
    const { signal } = controller;
    const update = (change: Partial<PendingAttachment>) =>
      setAttachments((prev) =>
        prev.map((item) => (item.localId === localId ? { ...item, ...change } : item)),
      );
    setAttachments((prev) => [
      ...prev,
      { localId, filename: file.name, size: file.size, status: "uploading", controller },
    ]);

    try {
      const contentType = file.type || "application/octet-stream";
      const { uploadUrl } = await api<UploadIntentResponse>("/api/attachments/upload-intent", {
        method: "POST",
        signal,
        body: { ticketId, filename: file.name, contentType, size: file.size },
      });
      // The name travels in the URL because headers cannot carry characters outside Latin-1.
      const { attachment } = await api<CompleteUploadResponse>(
        `${uploadUrl}?filename=${encodeURIComponent(file.name)}`,
        { method: "PUT", signal, headers: { "Content-Type": contentType }, body: file },
      );
      update({ status: "ready", attachmentId: attachment.id });
    } catch (error: unknown) {
      if (!signal.aborted) {
        update({ status: "error" });
        toast.error(
          `Attachment "${file.name}" failed: ${getErrorMessage(error, "Upload failed.")}`,
        );
      }
    }
  };

  return {
    attachments,
    isUploading: attachments.some((item) => item.status === "uploading"),
    readyIds: attachments.flatMap((item) => item.attachmentId ?? []),
    add: (files: Iterable<File>) => {
      for (const file of files) {
        void upload(file);
      }
    },
    remove: (localId: number) => {
      attachments.find((item) => item.localId === localId)?.controller.abort();
      setAttachments((prev) => prev.filter((item) => item.localId !== localId));
    },
    clear: () => setAttachments([]),
  };
}
