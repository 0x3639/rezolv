// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery } from "@tanstack/react-query";
import { BookOpen, Languages, Paperclip, RotateCcw, Send, Sparkles, X } from "lucide-react";
import {
  forwardRef,
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useImperativeHandle,
  useRef,
  useState,
  type ChangeEvent,
  type KeyboardEvent,
  type ReactElement,
} from "react";
import { Badge, Button, Popover, PopoverContent, PopoverTrigger } from "../../components/ui";
import type { SendMessageInput } from "../../hooks/useConversation";
import { useDraft } from "../../hooks/useDraft";
import { api } from "../../lib/api";
import { cn } from "../../lib/cn";
import { formatBytes, formatTimeHHMM, validateAttachmentFile } from "../../lib/format";
import { useToast } from "../../providers/ToastProvider";
import type {
  AiProviderKind,
  AssistantResult,
  CompleteUploadResponse,
  MessageKind,
  PaginatedResponse,
  SavedReplyRecord,
  UploadIntentResponse,
} from "../../types/api";
import type { RichComposerChange, RichComposerHandle } from "./RichComposer";

const LazyRichComposer = lazy(() => import("./RichComposer"));

export interface ComposerHandle {
  readonly focusReply: () => void;
  readonly focusInternalNote: () => void;
  readonly submit: () => void;
}

export interface ComposerProps {
  readonly orgId: string | undefined;
  readonly ticketId: string;
  readonly customerName: string;
  readonly aiEnabled?: boolean;
  readonly isSending?: boolean;
  readonly onSendMessage: (input: SendMessageInput) => Promise<unknown>;
}

interface PendingAttachment {
  readonly localId: string;
  readonly filename: string;
  readonly size: number;
  readonly status: "uploading" | "ready" | "error";
  readonly attachmentId?: string;
  readonly error?: string;
  readonly controller: AbortController;
}

interface AiSummaryState {
  readonly ticketId: string;
  readonly text: string;
  readonly provider: AiProviderKind;
  readonly excludedInternalNotesCount: number;
}

interface TranslationRestoreState {
  readonly ticketId: string;
  readonly previousBody: string;
  readonly previousFormat: "plain" | "html";
  readonly provider: AiProviderKind;
}

function stripHtmlTags(input: string): string {
  return input
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|li|blockquote|pre)>/gi, "\n")
    .replace(/<[^>]+>/g, "")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function formatProviderName(provider: AiProviderKind): string {
  return provider === "workers_ai" ? "Cloudflare Workers AI" : "OpenAI-compatible";
}

function createLocalAttachmentId(): string {
  return `att_local_${Date.now()}_${Math.random().toString(36).slice(2, 9)}`;
}

export const Composer = forwardRef<ComposerHandle, ComposerProps>(function Composer(
  { orgId, ticketId, customerName, aiEnabled = false, isSending = false, onSendMessage },
  ref,
): ReactElement {
  const toast = useToast();
  const draft = useDraft({ ticketId });

  const richComposerRef = useRef<RichComposerHandle | null>(null);
  const fallbackTextareaRef = useRef<HTMLTextAreaElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const activeTicketIdRef = useRef<string>(ticketId);
  const aiAbortRef = useRef<AbortController | null>(null);
  const attachmentsRef = useRef<readonly PendingAttachment[]>([]);

  const [plainTextState, setPlainTextState] = useState<{
    readonly ticketId: string;
    readonly text: string;
  }>({ ticketId, text: "" });

  if (plainTextState.ticketId !== ticketId) {
    setPlainTextState({ ticketId, text: "" });
  }

  const [attachments, setAttachments] = useState<readonly PendingAttachment[]>([]);
  const [savedRepliesOpen, setSavedRepliesOpen] = useState(false);
  const [aiActionPending, setAiActionPending] = useState<
    "draft" | "summarize" | "translate" | null
  >(null);
  const [aiProviderBanner, setAiProviderBanner] = useState<{
    readonly ticketId: string;
    readonly provider: AiProviderKind;
    readonly excludedInternalNotesCount: number;
  } | null>(null);
  const [aiSummary, setAiSummary] = useState<AiSummaryState | null>(null);
  const [preTranslation, setPreTranslation] = useState<TranslationRestoreState | null>(null);

  useEffect(() => {
    attachmentsRef.current = attachments;
  }, [attachments]);

  // Abort in-flight AI requests and attachment uploads whenever ticket switches or unmounts
  useEffect(() => {
    activeTicketIdRef.current = ticketId;

    return () => {
      aiAbortRef.current?.abort();
      aiAbortRef.current = null;
      for (const item of attachmentsRef.current) {
        if (item.status === "uploading") {
          item.controller.abort();
        }
      }
      setAttachments([]);
      setAiActionPending(null);
    };
  }, [ticketId]);

  const savedRepliesQuery = useQuery<PaginatedResponse<SavedReplyRecord>>({
    queryKey: ["saved-replies", orgId],
    enabled: Boolean(orgId) && savedRepliesOpen,
    queryFn: ({ signal }) =>
      api<PaginatedResponse<SavedReplyRecord>>("/api/saved-replies?limit=50", {
        method: "GET",
        signal,
      }),
  });

  const isNoteMode = draft.kind === "internal_note";
  const placeholder = isNoteMode
    ? "Add internal note for your team…"
    : `Reply to ${customerName || "customer"}…`;

  const resolvedPlainText =
    plainTextState.text.length > 0
      ? plainTextState.text
      : draft.bodyFormat === "html"
        ? stripHtmlTags(draft.body)
        : draft.body.trim();

  const hasUploadingAttachments = attachments.some((a) => a.status === "uploading");
  const readyAttachmentIds = attachments
    .filter((a) => a.status === "ready" && typeof a.attachmentId === "string")
    .map((a) => a.attachmentId as string);

  const canSend =
    !isSending &&
    !hasUploadingAttachments &&
    (resolvedPlainText.length > 0 || readyAttachmentIds.length > 0);

  const focusEditor = useCallback(() => {
    if (richComposerRef.current) {
      richComposerRef.current.focus();
      return;
    }
    fallbackTextareaRef.current?.focus();
  }, []);

  const handleSubmit = useCallback(async () => {
    if (!canSend) {
      return;
    }
    const originTicketId = activeTicketIdRef.current;
    const isHtml = draft.bodyFormat === "html" && draft.body.trim().length > 0;
    const bodyText = resolvedPlainText.length > 0 ? resolvedPlainText : "(Attachment)";

    try {
      await onSendMessage({
        bodyText,
        bodyHtml: isHtml ? draft.body : null,
        bodyFormat: isHtml ? "html" : "plain",
        kind: draft.kind,
        attachmentIds: readyAttachmentIds,
      });

      // Only wipe local UI attachments if still on the originating ticket
      if (activeTicketIdRef.current === originTicketId) {
        setAttachments([]);
        setPlainTextState({ ticketId: originTicketId, text: "" });
        setPreTranslation(null);
      }
      await draft.clear(originTicketId);
    } catch {
      // Error toast already shown by useConversation.
    }
  }, [canSend, draft, onSendMessage, readyAttachmentIds, resolvedPlainText]);

  useImperativeHandle(
    ref,
    () => ({
      focusReply: () => {
        draft.setKind("message");
        focusEditor();
      },
      focusInternalNote: () => {
        draft.setKind("internal_note");
        focusEditor();
      },
      submit: () => {
        void handleSubmit();
      },
    }),
    [draft, focusEditor, handleSubmit],
  );

  const handleRichChange = useCallback(
    (change: RichComposerChange) => {
      setPlainTextState({
        ticketId: activeTicketIdRef.current,
        text: change.text,
      });
      draft.setBody(change.html, "html");
    },
    [draft],
  );

  const handleFallbackChange = (event: ChangeEvent<HTMLTextAreaElement>) => {
    const val = event.target.value;
    setPlainTextState({ ticketId, text: val.trim() });
    draft.setBody(val, "plain");
  };

  const handleFallbackKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if ((event.metaKey || event.ctrlKey) && !event.altKey && event.key === "Enter") {
      event.preventDefault();
      void handleSubmit();
    }
  };

  const handleInsertSavedReply = (reply: SavedReplyRecord) => {
    if (richComposerRef.current) {
      richComposerRef.current.insertText(reply.content);
    } else {
      const next = draft.body.length > 0 ? `${draft.body}\n\n${reply.content}` : reply.content;
      setPlainTextState({ ticketId, text: next.trim() });
      draft.setBody(next, "plain");
    }
    setSavedRepliesOpen(false);
    focusEditor();
  };

  // --- Multi-file attachments with preflight validation & per-file AbortController ---

  const uploadSingleFile = async (file: File, originTicketId: string) => {
    const preflight = validateAttachmentFile({
      name: file.name,
      size: file.size,
      type: file.type,
    });
    if (!preflight.ok) {
      toast.error(preflight.error);
      return;
    }

    const localId = createLocalAttachmentId();
    const controller = new AbortController();
    const pendingEntry: PendingAttachment = {
      localId,
      filename: file.name,
      size: file.size,
      status: "uploading",
      controller,
    };

    setAttachments((prev) => [...prev, pendingEntry]);

    try {
      const contentType = file.type || "application/octet-stream";
      const intent = await api<UploadIntentResponse>("/api/attachments/upload-intent", {
        method: "POST",
        signal: controller.signal,
        body: {
          ticketId: originTicketId,
          filename: file.name,
          contentType,
          size: file.size,
        },
      });

      if (controller.signal.aborted || activeTicketIdRef.current !== originTicketId) {
        return;
      }

      const completed = await api<CompleteUploadResponse>(intent.uploadUrl, {
        method: "PUT",
        signal: controller.signal,
        headers: {
          "Content-Type": contentType,
          "x-attachment-filename": file.name,
        },
        body: file,
      });

      if (controller.signal.aborted || activeTicketIdRef.current !== originTicketId) {
        return;
      }

      setAttachments((prev) =>
        prev.map((item) =>
          item.localId === localId
            ? {
                ...item,
                status: "ready",
                attachmentId: completed.attachment.id,
              }
            : item,
        ),
      );
    } catch (err: unknown) {
      if (controller.signal.aborted || activeTicketIdRef.current !== originTicketId) {
        return;
      }
      const message = err instanceof Error ? err.message : "Upload failed.";
      setAttachments((prev) =>
        prev.map((item) =>
          item.localId === localId ? { ...item, status: "error", error: message } : item,
        ),
      );
      toast.error(`Attachment "${file.name}" failed: ${message}`);
    }
  };

  const handleFilesSelected = (event: ChangeEvent<HTMLInputElement>) => {
    const fileList = event.target.files;
    if (!fileList || fileList.length === 0) {
      return;
    }
    const files = Array.from(fileList);
    event.target.value = "";
    const originTicketId = activeTicketIdRef.current;
    for (const file of files) {
      void uploadSingleFile(file, originTicketId);
    }
  };

  const handleRemoveAttachment = (localId: string) => {
    const target = attachmentsRef.current.find((a) => a.localId === localId);
    if (target && target.status === "uploading") {
      target.controller.abort();
    }
    setAttachments((prev) => prev.filter((a) => a.localId !== localId));
  };

  // --- Optional AI Assist (AbortController + originTicketId guard + provider disclosure) ---

  const runAiAction = async <T,>(
    kind: "draft" | "summarize" | "translate",
    request: (signal: AbortSignal) => Promise<AssistantResult<T>>,
    onSuccess: (res: AssistantResult<T>, originTicketId: string) => void,
  ) => {
    aiAbortRef.current?.abort();
    const controller = new AbortController();
    aiAbortRef.current = controller;
    const originTicketId = activeTicketIdRef.current;
    setAiActionPending(kind);

    try {
      const res = await request(controller.signal);
      // Strict guard: never write AI output if aborted or if operator switched tickets!
      if (controller.signal.aborted || activeTicketIdRef.current !== originTicketId) {
        return;
      }
      setAiProviderBanner({
        ticketId: originTicketId,
        provider: res.provider,
        excludedInternalNotesCount: res.excludedInternalNotesCount,
      });
      onSuccess(res, originTicketId);
    } catch (err: unknown) {
      if (controller.signal.aborted || activeTicketIdRef.current !== originTicketId) {
        return;
      }
      toast.error(err instanceof Error ? err.message : "AI action failed.");
    } finally {
      if (aiAbortRef.current === controller) {
        aiAbortRef.current = null;
        if (activeTicketIdRef.current === originTicketId) {
          setAiActionPending(null);
        }
      }
    }
  };

  const handleAiDraft = () => {
    const originTicketId = activeTicketIdRef.current;
    void runAiAction(
      "draft",
      (signal) =>
        api<AssistantResult<string>>("/api/assistant/draft", {
          method: "POST",
          signal,
          body: { ticketId: originTicketId },
        }),
      (res) => {
        if (richComposerRef.current) {
          richComposerRef.current.setContent(res.result, "plain");
        } else {
          setPlainTextState({ ticketId: originTicketId, text: res.result.trim() });
          draft.setBody(res.result, "plain");
        }
      },
    );
  };

  const handleAiSummarize = () => {
    const originTicketId = activeTicketIdRef.current;
    void runAiAction(
      "summarize",
      (signal) =>
        api<AssistantResult<string>>("/api/assistant/summarize", {
          method: "POST",
          signal,
          body: { ticketId: originTicketId },
        }),
      (res) => {
        setAiSummary({
          ticketId: originTicketId,
          text: res.result,
          provider: res.provider,
          excludedInternalNotesCount: res.excludedInternalNotesCount,
        });
      },
    );
  };

  const handleAiTranslateDraft = () => {
    if (resolvedPlainText.length === 0) {
      toast.info("Write a draft message before translating.");
      return;
    }
    const originTicketId = activeTicketIdRef.current;
    const snapshotBody = draft.body;
    const snapshotFormat = draft.bodyFormat;
    const targetLanguage =
      typeof navigator !== "undefined" && navigator.language ? navigator.language : "en";

    void runAiAction(
      "translate",
      (signal) =>
        api<AssistantResult<string>>("/api/assistant/translate", {
          method: "POST",
          signal,
          body: {
            ticketId: originTicketId,
            text: resolvedPlainText,
            targetLanguage,
          },
        }),
      (res) => {
        setPreTranslation({
          ticketId: originTicketId,
          previousBody: snapshotBody,
          previousFormat: snapshotFormat,
          provider: res.provider,
        });
        if (richComposerRef.current) {
          richComposerRef.current.setContent(res.result, "plain");
        } else {
          setPlainTextState({ ticketId: originTicketId, text: res.result.trim() });
          draft.setBody(res.result, "plain");
        }
      },
    );
  };

  const handleRestorePreTranslation = () => {
    if (!preTranslation || preTranslation.ticketId !== ticketId) {
      return;
    }
    if (richComposerRef.current) {
      richComposerRef.current.setContent(
        preTranslation.previousBody,
        preTranslation.previousFormat,
      );
    } else {
      draft.setBody(preTranslation.previousBody, preTranslation.previousFormat);
      setPlainTextState({
        ticketId,
        text:
          preTranslation.previousFormat === "html"
            ? stripHtmlTags(preTranslation.previousBody)
            : preTranslation.previousBody.trim(),
      });
    }
    setPreTranslation(null);
  };

  const activeAiSummary = aiSummary?.ticketId === ticketId ? aiSummary : null;
  const activePreTranslation = preTranslation?.ticketId === ticketId ? preTranslation : null;
  const activeProviderDisclosure =
    aiProviderBanner?.ticketId === ticketId ? aiProviderBanner : null;

  const setComposerTab = (kind: MessageKind) => {
    draft.setKind(kind);
  };

  return (
    <section className={cn("composer", isNoteMode && "composer--note")} aria-label="Reply composer">
      <div className="composer-tabs">
        <div className="composer-tab-group" role="tablist" aria-label="Message mode">
          <button
            type="button"
            role="tab"
            className="composer-tab"
            aria-selected={!isNoteMode}
            onClick={() => setComposerTab("message")}
          >
            Reply <kbd aria-hidden="true">R</kbd>
          </button>
          <button
            type="button"
            role="tab"
            className="composer-tab"
            aria-selected={isNoteMode}
            onClick={() => setComposerTab("internal_note")}
          >
            Internal Note <kbd aria-hidden="true">P</kbd>
          </button>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "6px", flexWrap: "wrap" }}>
          <Popover open={savedRepliesOpen} onOpenChange={setSavedRepliesOpen}>
            <PopoverTrigger asChild>
              <Button variant="ghost" size="sm">
                <BookOpen size={13} aria-hidden="true" />
                Saved replies
              </Button>
            </PopoverTrigger>
            <PopoverContent align="end">
              <div className="menu-label">Insert saved reply</div>
              {savedRepliesQuery.isLoading ? (
                <div className="thread-msg-meta" style={{ padding: "8px" }}>
                  Loading saved replies…
                </div>
              ) : savedRepliesQuery.isError ? (
                <div style={{ padding: "8px" }}>
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      void savedRepliesQuery.refetch();
                    }}
                  >
                    Retry
                  </Button>
                </div>
              ) : (savedRepliesQuery.data?.items.length ?? 0) === 0 ? (
                <div className="thread-msg-meta" style={{ padding: "8px" }}>
                  No saved replies configured.
                </div>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: "2px" }}>
                  {savedRepliesQuery.data?.items.map((reply) => (
                    <button
                      key={reply.id}
                      type="button"
                      className="menu-item"
                      style={{
                        width: "100%",
                        border: 0,
                        background: "transparent",
                        textAlign: "left",
                      }}
                      onClick={() => handleInsertSavedReply(reply)}
                    >
                      <span>{reply.name}</span>
                      {reply.category ? (
                        <span className="thread-msg-meta">{reply.category}</span>
                      ) : null}
                    </button>
                  ))}
                </div>
              )}
            </PopoverContent>
          </Popover>

          {aiEnabled ? (
            <>
              {!isNoteMode ? (
                <Button
                  variant="ghost"
                  size="sm"
                  loading={aiActionPending === "draft"}
                  disabled={aiActionPending !== null && aiActionPending !== "draft"}
                  onClick={handleAiDraft}
                >
                  <Sparkles size={13} aria-hidden="true" />
                  AI Draft
                </Button>
              ) : null}
              <Button
                variant="ghost"
                size="sm"
                loading={aiActionPending === "summarize"}
                disabled={aiActionPending !== null && aiActionPending !== "summarize"}
                onClick={handleAiSummarize}
              >
                <Sparkles size={13} aria-hidden="true" />
                Summarize
              </Button>
              <Button
                variant="ghost"
                size="sm"
                loading={aiActionPending === "translate"}
                disabled={aiActionPending !== null && aiActionPending !== "translate"}
                onClick={handleAiTranslateDraft}
              >
                <Languages size={13} aria-hidden="true" />
                Translate draft
              </Button>
            </>
          ) : null}
        </div>
      </div>

      {activeProviderDisclosure ? (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "8px",
            padding: "4px 12px",
            backgroundColor: "var(--badge-blue-bg)",
            color: "var(--badge-blue-ink)",
            fontSize: "var(--text-meta)",
            borderBottom: "1px solid var(--border-subtle)",
          }}
        >
          <span>
            AI provider: {formatProviderName(activeProviderDisclosure.provider)} · Internal notes
            are excluded from AI context
            {activeProviderDisclosure.excludedInternalNotesCount > 0
              ? ` (${activeProviderDisclosure.excludedInternalNotesCount} excluded)`
              : ""}
            .
          </span>
        </div>
      ) : null}

      {activeAiSummary ? (
        <div className="banner banner--blue" style={{ margin: "8px 12px 0", padding: "8px 12px" }}>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ fontWeight: 700, marginBottom: "4px" }}>
              Thread summary ({formatProviderName(activeAiSummary.provider)})
            </div>
            <p style={{ margin: 0, whiteSpace: "pre-wrap" }}>{activeAiSummary.text}</p>
          </div>
          <Button
            variant="ghost"
            size="icon"
            aria-label="Dismiss summary"
            onClick={() => setAiSummary(null)}
          >
            <X size={14} aria-hidden="true" />
          </Button>
        </div>
      ) : null}

      {activePreTranslation ? (
        <div
          className="banner banner--neutral"
          style={{ margin: "8px 12px 0", padding: "6px 12px", alignItems: "center" }}
        >
          <span>Draft translated via {formatProviderName(activePreTranslation.provider)}.</span>
          <Button variant="ghost" size="sm" onClick={handleRestorePreTranslation}>
            <RotateCcw size={13} aria-hidden="true" />
            Before translation
          </Button>
        </div>
      ) : null}

      <Suspense
        fallback={
          <div className="composer-editor">
            <textarea
              ref={fallbackTextareaRef}
              aria-label={isNoteMode ? "Internal note" : "Reply message"}
              className="textarea"
              placeholder={placeholder}
              value={draft.bodyFormat === "html" ? stripHtmlTags(draft.body) : draft.body}
              disabled={isSending}
              onChange={handleFallbackChange}
              onKeyDown={handleFallbackKeyDown}
              style={{ border: 0, padding: 0, minHeight: "64px" }}
            />
          </div>
        }
      >
        <LazyRichComposer
          ref={richComposerRef}
          value={draft.body}
          bodyFormat={draft.bodyFormat}
          placeholder={placeholder}
          disabled={isSending}
          ariaLabel={isNoteMode ? "Internal note" : "Reply message"}
          onChange={handleRichChange}
          onSubmitShortcut={() => {
            void handleSubmit();
          }}
        />
      </Suspense>

      {attachments.length > 0 ? (
        <div className="composer-attachments" aria-label="Pending attachments">
          {attachments.map((att) => (
            <span key={att.localId} className="attachment-chip" data-upload-status={att.status}>
              {att.status === "uploading" ? (
                <span className="spinner" aria-hidden="true" />
              ) : (
                <Paperclip size={12} aria-hidden="true" />
              )}
              <span
                style={{
                  maxWidth: "180px",
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                  whiteSpace: "nowrap",
                }}
              >
                {att.filename}
              </span>
              <span className="thread-msg-meta">{formatBytes(att.size)}</span>
              {att.status === "error" ? <Badge tone="red">Failed</Badge> : null}
              <button
                type="button"
                aria-label={
                  att.status === "uploading"
                    ? `Cancel upload ${att.filename}`
                    : `Remove attachment ${att.filename}`
                }
                onClick={() => handleRemoveAttachment(att.localId)}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  border: 0,
                  background: "transparent",
                  color: "inherit",
                  padding: 0,
                }}
              >
                <X size={12} aria-hidden="true" />
              </button>
            </span>
          ))}
        </div>
      ) : null}

      <div className="composer-footer">
        <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
          <input
            ref={fileInputRef}
            type="file"
            multiple
            aria-label="Attach files"
            className="sr-only"
            onChange={handleFilesSelected}
          />
          <Button
            variant="ghost"
            size="sm"
            onClick={() => fileInputRef.current?.click()}
            disabled={isSending}
          >
            <Paperclip size={14} aria-hidden="true" />
            Attach
          </Button>

          <span className="thread-msg-meta" aria-live="polite">
            {draft.status === "saving" ? (
              "Saving…"
            ) : draft.status === "saved" && draft.savedAt !== null ? (
              `Draft saved · ${formatTimeHHMM(draft.savedAt)}`
            ) : draft.status === "error" ? (
              <span style={{ color: "var(--badge-red-ink)" }}>
                Draft could not be saved —{" "}
                <button
                  type="button"
                  onClick={() => {
                    void draft.retry();
                  }}
                  style={{
                    border: 0,
                    background: "transparent",
                    color: "inherit",
                    textDecoration: "underline",
                    padding: 0,
                    fontWeight: 700,
                  }}
                >
                  Retry
                </button>
              </span>
            ) : null}
          </span>
        </div>

        <Button
          variant="primary"
          size="sm"
          loading={isSending}
          disabled={!canSend}
          onClick={() => {
            void handleSubmit();
          }}
        >
          <Send size={13} aria-hidden="true" />
          <span>{isNoteMode ? "Add note" : "Send reply"}</span>
          <kbd aria-hidden="true">⌘↵</kbd>
        </Button>
      </div>
    </section>
  );
});
