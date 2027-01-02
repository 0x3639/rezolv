// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { BookOpen, Languages, Paperclip, RotateCcw, Send, Sparkles, X } from "lucide-react";
import {
  lazy,
  Suspense,
  useEffect,
  useImperativeHandle,
  useRef,
  useState,
  type ReactElement,
  type Ref,
} from "react";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";
import { Popover, PopoverContent, PopoverTrigger } from "../../components/ui/Popover";
import { useAttachmentUploads } from "../../hooks/useAttachmentUploads";
import type { SendMessageInput } from "../../hooks/useConversation";
import { useDraft } from "../../hooks/useDraft";
import { useSavedReplies } from "../../hooks/useWorkspaceData";
import { api, getErrorMessage } from "../../lib/api";
import { createId, userLanguage } from "../../lib/browser";
import { cn } from "../../lib/cn";
import { formatBytes, formatTimeHHMM } from "../../lib/format";
import { AI_PROVIDER_LABELS } from "../../lib/labels";
import { onPurgeClientState } from "../../lib/queryClient";
import { useToast } from "../../providers/ToastProvider";
import type {
  AiProviderKind,
  AssistantResult,
  BodyFormat,
  SavedReplyRecord,
} from "../../types/api";
import type { RichComposerHandle } from "./RichComposer";

const RichComposer = lazy(() => import("./RichComposer"));

export interface ComposerHandle {
  readonly focusReply: () => void;
  readonly focusInternalNote: () => void;
  readonly submit: () => void;
}

interface ComposerProps {
  readonly ref?: Ref<ComposerHandle>;
  readonly orgId: string | undefined;
  readonly ticketId: string;
  readonly customerName: string;
  readonly aiEnabled?: boolean;
  readonly isSending?: boolean;
  readonly onSendMessage: (input: SendMessageInput) => Promise<unknown>;
}

type AiAction = "draft" | "summarize" | "translate";

/**
 * Messages whose sending failed, by ticket. The server may have stored one even though its answer
 * was lost, so sending the same message again must reuse its id. Kept outside the component to
 * survive switching tickets before trying again.
 */
const failedSends = new Map<string, { readonly content: string; readonly id: string }>();
onPurgeClientState(() => failedSends.clear());

function clientMessageIdFor(ticketId: string, content: string): string {
  const failed = failedSends.get(ticketId);
  return failed?.content === content ? failed.id : createId();
}

function htmlToText(html: string): string {
  const withLineBreaks = html
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|li|blockquote|pre)>/gi, "\n");
  const { body } = new DOMParser().parseFromString(withLineBreaks, "text/html");
  return body.textContent.replace(/\n{3,}/g, "\n\n").trim();
}

function AiButton({
  action,
  pending,
  onClick,
  children,
}: {
  readonly action: AiAction;
  readonly pending: AiAction | null;
  readonly onClick: () => void;
  readonly children: string;
}): ReactElement {
  const Icon = action === "translate" ? Languages : Sparkles;
  return (
    <Button
      variant="ghost"
      size="sm"
      loading={pending === action}
      disabled={pending !== null}
      onClick={onClick}
    >
      <Icon size={13} aria-hidden="true" />
      {children}
    </Button>
  );
}

/** Reply and note editor. Uploads, AI requests and notices belong to one ticket and end with it. */
export function Composer(props: ComposerProps): ReactElement {
  return <TicketComposer key={props.ticketId} {...props} />;
}

function TicketComposer({
  ref,
  orgId,
  ticketId,
  customerName,
  aiEnabled = false,
  isSending = false,
  onSendMessage,
}: ComposerProps): ReactElement {
  const toast = useToast();
  const draft = useDraft({ ticketId });
  const uploads = useAttachmentUploads(ticketId);

  const editorRef = useRef<RichComposerHandle>(null);
  const fallbackRef = useRef<HTMLTextAreaElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const aiRequestRef = useRef<AbortController>(null);

  // The editor's own plain text; null while the body did not come from the editor.
  const [editorText, setEditorText] = useState<string | null>(null);
  const [aiPending, setAiPending] = useState<AiAction | null>(null);
  const [aiDisclosure, setAiDisclosure] = useState<AssistantResult<string> | null>(null);
  const [aiSummary, setAiSummary] = useState<AssistantResult<string> | null>(null);
  const [beforeTranslation, setBeforeTranslation] = useState<{
    readonly body: string;
    readonly bodyFormat: BodyFormat;
    readonly provider: AiProviderKind;
  } | null>(null);

  useEffect(() => () => aiRequestRef.current?.abort(), []);

  const isNoteMode = draft.kind === "internal_note";
  const placeholder = isNoteMode
    ? "Add internal note for your team…"
    : `Reply to ${customerName || "customer"}…`;
  const editorLabel = isNoteMode ? "Internal note" : "Reply message";
  const isHtml = draft.bodyFormat === "html";
  const draftText = isHtml ? htmlToText(draft.body) : draft.body;
  const bodyText = (editorText ?? draftText).trim();
  const canSend =
    !isSending && !uploads.isUploading && (bodyText.length > 0 || uploads.readyIds.length > 0);

  const focusEditor = () => (editorRef.current ?? fallbackRef.current)?.focus();

  const replaceBody = (body: string, format: BodyFormat) => {
    if (editorRef.current) {
      editorRef.current.setContent(body, format);
    } else {
      setEditorText(null);
      draft.setBody(body, format);
    }
  };

  const submit = async () => {
    if (!canSend) {
      return;
    }
    const message = {
      bodyText: bodyText || "(Attachment)",
      bodyHtml: isHtml && draft.body ? draft.body : null,
      bodyFormat: isHtml && draft.body ? "html" : "plain",
      kind: draft.kind,
      attachmentIds: uploads.readyIds,
    } as const;
    const content = JSON.stringify(message);
    const clientMessageId = clientMessageIdFor(ticketId, content);
    failedSends.set(ticketId, { content, id: clientMessageId });
    try {
      await onSendMessage({ ...message, clientMessageId });
    } catch {
      // useConversation has shown the error; the text stays for another attempt.
      return;
    }
    failedSends.delete(ticketId);
    setEditorText(null);
    setBeforeTranslation(null);
    uploads.clear();
    await draft.clear(draft.body);
  };

  useImperativeHandle(ref, () => ({
    focusReply: () => {
      draft.setKind("message");
      focusEditor();
    },
    focusInternalNote: () => {
      draft.setKind("internal_note");
      focusEditor();
    },
    submit: () => void submit(),
  }));

  const insertSavedReply = (reply: SavedReplyRecord) => {
    if (editorRef.current) {
      editorRef.current.insertText(reply.content);
    } else {
      draft.setBody(bodyText ? `${bodyText}\n\n${reply.content}` : reply.content, "plain");
    }
    focusEditor();
  };

  const runAi = async (
    action: AiAction,
    onResult: (result: AssistantResult<string>) => void,
    input: { readonly text?: string; readonly targetLanguage?: string } = {},
  ) => {
    const controller = new AbortController();
    aiRequestRef.current = controller;
    setAiPending(action);
    try {
      const result = await api<AssistantResult<string>>(`/api/assistant/${action}`, {
        method: "POST",
        signal: controller.signal,
        body: { ticketId, ...input },
      });
      if (!controller.signal.aborted) {
        setAiDisclosure(result);
        onResult(result);
      }
    } catch (error: unknown) {
      if (!controller.signal.aborted) {
        toast.error(getErrorMessage(error, "AI action failed."));
      }
    }
    setAiPending(null);
  };

  const translateDraft = () => {
    if (bodyText.length === 0) {
      toast.info("Write a draft message before translating.");
      return;
    }
    const { body, bodyFormat } = draft;
    void runAi(
      "translate",
      ({ result, provider }) => {
        setBeforeTranslation({ body, bodyFormat, provider });
        replaceBody(result, "plain");
      },
      { text: bodyText, targetLanguage: userLanguage() },
    );
  };

  const modeTab = (kind: typeof draft.kind, label: string, shortcut: string) => (
    <button
      type="button"
      role="tab"
      className="composer-tab"
      aria-selected={draft.kind === kind}
      onClick={() => draft.setKind(kind)}
    >
      {label} <kbd aria-hidden="true">{shortcut}</kbd>
    </button>
  );

  return (
    <section className={cn("composer", isNoteMode && "composer--note")} aria-label="Reply composer">
      <div className="composer-tabs">
        <div className="composer-tab-group" role="tablist" aria-label="Message mode">
          {modeTab("message", "Reply", "R")}
          {modeTab("internal_note", "Internal Note", "P")}
        </div>

        <div className="row" style={{ gap: "6px" }}>
          <SavedRepliesPopover orgId={orgId} onInsert={insertSavedReply} />
          {aiEnabled ? (
            <>
              {isNoteMode ? null : (
                <AiButton
                  action="draft"
                  pending={aiPending}
                  onClick={() => void runAi("draft", ({ result }) => replaceBody(result, "plain"))}
                >
                  AI Draft
                </AiButton>
              )}
              <AiButton
                action="summarize"
                pending={aiPending}
                onClick={() => void runAi("summarize", setAiSummary)}
              >
                Summarize
              </AiButton>
              <AiButton action="translate" pending={aiPending} onClick={translateDraft}>
                Translate draft
              </AiButton>
            </>
          ) : null}
        </div>
      </div>

      {aiDisclosure ? (
        <div
          style={{
            padding: "4px 12px",
            backgroundColor: "var(--badge-blue-bg)",
            color: "var(--badge-blue-ink)",
            fontSize: "var(--text-meta)",
            borderBottom: "1px solid var(--border-subtle)",
          }}
        >
          AI provider: {AI_PROVIDER_LABELS[aiDisclosure.provider]} · Internal notes are excluded
          from AI context
          {aiDisclosure.excludedInternalNotesCount > 0
            ? ` (${aiDisclosure.excludedInternalNotesCount} excluded)`
            : ""}
          .
        </div>
      ) : null}

      {aiSummary ? (
        <div className="banner banner--blue" style={{ margin: "8px 12px 0", padding: "8px 12px" }}>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div className="strong" style={{ marginBottom: "4px" }}>
              Thread summary ({AI_PROVIDER_LABELS[aiSummary.provider]})
            </div>
            <p style={{ margin: 0, whiteSpace: "pre-wrap" }}>{aiSummary.result}</p>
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

      {beforeTranslation ? (
        <div
          className="banner banner--neutral"
          style={{ margin: "8px 12px 0", padding: "6px 12px", alignItems: "center" }}
        >
          <span>Draft translated via {AI_PROVIDER_LABELS[beforeTranslation.provider]}.</span>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              replaceBody(beforeTranslation.body, beforeTranslation.bodyFormat);
              setBeforeTranslation(null);
            }}
          >
            <RotateCcw size={13} aria-hidden="true" />
            Before translation
          </Button>
        </div>
      ) : null}

      <Suspense
        fallback={
          <div className="composer-editor">
            <textarea
              ref={fallbackRef}
              aria-label={editorLabel}
              className="textarea"
              placeholder={placeholder}
              value={draftText}
              disabled={isSending}
              onChange={(event) => draft.setBody(event.target.value, "plain")}
              style={{ border: 0, padding: 0, minHeight: "64px" }}
            />
          </div>
        }
      >
        <RichComposer
          ref={editorRef}
          value={draft.body}
          bodyFormat={draft.bodyFormat}
          placeholder={placeholder}
          disabled={isSending}
          ariaLabel={editorLabel}
          onChange={({ html, text }) => {
            setEditorText(text);
            draft.setBody(html, "html");
          }}
          onSubmitShortcut={() => void submit()}
        />
      </Suspense>

      {uploads.attachments.length > 0 ? (
        <div className="composer-attachments" aria-label="Pending attachments">
          {uploads.attachments.map(({ localId, filename, size, status }) => (
            <span key={localId} className="attachment-chip" data-upload-status={status}>
              {status === "uploading" ? (
                <span className="spinner" aria-hidden="true" />
              ) : (
                <Paperclip size={12} aria-hidden="true" />
              )}
              <span className="truncate" style={{ maxWidth: "180px" }}>
                {filename}
              </span>
              <span className="thread-msg-meta">{formatBytes(size)}</span>
              {status === "error" ? <Badge tone="red">Failed</Badge> : null}
              <button
                type="button"
                className="chip-remove"
                aria-label={
                  status === "uploading"
                    ? `Cancel upload ${filename}`
                    : `Remove attachment ${filename}`
                }
                onClick={() => uploads.remove(localId)}
              >
                <X size={12} aria-hidden="true" />
              </button>
            </span>
          ))}
        </div>
      ) : null}

      <div className="composer-footer">
        <div className="row">
          <input
            ref={fileInputRef}
            type="file"
            multiple
            aria-label="Attach files"
            className="sr-only"
            onChange={(event) => {
              uploads.add(Array.from(event.target.files ?? []));
              // Lets the same file be picked again after it was removed.
              event.target.value = "";
            }}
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
            {draft.status === "saving" ? "Saving…" : null}
            {draft.status === "saved" && draft.savedAt !== null
              ? `Draft saved · ${formatTimeHHMM(draft.savedAt)}`
              : null}
            {draft.status === "error" ? (
              <span style={{ color: "var(--badge-red-ink)" }}>
                Draft could not be saved —{" "}
                <button
                  type="button"
                  onClick={() => void draft.retry()}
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
          onClick={() => void submit()}
        >
          <Send size={13} aria-hidden="true" />
          <span>{isNoteMode ? "Add note" : "Send reply"}</span>
          <kbd aria-hidden="true">⌘↵</kbd>
        </Button>
      </div>
    </section>
  );
}

function SavedRepliesPopover({
  orgId,
  onInsert,
}: {
  readonly orgId: string | undefined;
  readonly onInsert: (reply: SavedReplyRecord) => void;
}): ReactElement {
  const [open, setOpen] = useState(false);
  const replies = useSavedReplies(orgId, open);

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button variant="ghost" size="sm">
          <BookOpen size={13} aria-hidden="true" />
          Saved replies
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end">
        <div className="menu-label">Insert saved reply</div>
        {replies.data && replies.data.length > 0 ? (
          <div className="stack" style={{ gap: "2px" }}>
            {replies.data.map((reply) => (
              <button
                key={reply.id}
                type="button"
                className="menu-item menu-item--button"
                onClick={() => {
                  setOpen(false);
                  onInsert(reply);
                }}
              >
                <span>{reply.name}</span>
                {reply.category ? <span className="thread-msg-meta">{reply.category}</span> : null}
              </button>
            ))}
          </div>
        ) : (
          <div className="thread-msg-meta" style={{ padding: "8px" }}>
            {replies.isError ? (
              <Button variant="ghost" size="sm" onClick={() => void replies.refetch()}>
                Retry
              </Button>
            ) : replies.data ? (
              "No saved replies configured."
            ) : (
              "Loading saved replies…"
            )}
          </div>
        )}
      </PopoverContent>
    </Popover>
  );
}
