// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import LinkExtension from "@tiptap/extension-link";
import Placeholder from "@tiptap/extension-placeholder";
import { EditorContent, useEditor, useEditorState } from "@tiptap/react";
import StarterKit from "@tiptap/starter-kit";
import {
  Bold,
  Code,
  Italic,
  Link2,
  List,
  ListOrdered,
  Quote,
  Underline as UnderlineIcon,
} from "lucide-react";
import {
  forwardRef,
  useEffect,
  useImperativeHandle,
  useRef,
  useState,
  type FormEvent,
  type ReactElement,
} from "react";
import { Button } from "../../components/ui";
import type { BodyFormat } from "../../types/api";

export interface RichComposerChange {
  readonly html: string;
  readonly text: string;
  readonly isEmpty: boolean;
}

export interface RichComposerHandle {
  readonly focus: () => void;
  readonly insertText: (text: string) => void;
  readonly setContent: (content: string, format: BodyFormat) => void;
}

export interface RichComposerProps {
  readonly value: string;
  readonly bodyFormat: BodyFormat;
  readonly placeholder: string;
  readonly disabled?: boolean;
  readonly ariaLabel?: string;
  readonly onChange: (change: RichComposerChange) => void;
  readonly onSubmitShortcut?: () => void;
}

const SAFE_LINK_SCHEME_RE = /^(?:https?:|mailto:)/i;

function plainTextToHtml(text: string): string {
  const normalized = text.replace(/\r\n?/g, "\n");
  if (normalized.length === 0) {
    return "";
  }
  const escaped = normalized
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
  return escaped
    .split(/\n{2,}/)
    .map((para) => `<p>${para.replaceAll("\n", "<br>")}</p>`)
    .join("");
}

/**
 * Async-loaded TipTap v3 rich composer (Spec 03 §3.4):
 * - Lazy-loaded via `React.lazy(() => import("./RichComposer"))` so public/auth bundles stay lean.
 * - Uses `@tiptap/starter-kit` (which bundles Bold, Italic, Underline, BulletList, OrderedList,
 *   Code, Blockquote in TipTap v3), `@tiptap/extension-link`, and `@tiptap/extension-placeholder`.
 * - Reactive toolbar active states isolated via TipTap v3 `useEditorState`.
 * - Ref-backed dynamic placeholder synchronized inside `useEffect` (React 19 strict-hook safe).
 */
export const RichComposer = forwardRef<RichComposerHandle, RichComposerProps>(function RichComposer(
  {
    value,
    bodyFormat,
    placeholder,
    disabled = false,
    ariaLabel = "Message editor",
    onChange,
    onSubmitShortcut,
  },
  ref,
): ReactElement {
  const placeholderRef = useRef<string>(placeholder);
  const onChangeRef = useRef(onChange);
  const onSubmitRef = useRef(onSubmitShortcut);
  const lastEmittedValueRef = useRef<string>(value);

  const [linkEditorOpen, setLinkEditorOpen] = useState(false);
  const [linkHref, setLinkHref] = useState("");
  const [linkError, setLinkError] = useState<string | null>(null);

  useEffect(() => {
    onChangeRef.current = onChange;
    onSubmitRef.current = onSubmitShortcut;
  }, [onChange, onSubmitShortcut]);

  const initialContent = bodyFormat === "html" ? value : plainTextToHtml(value);

  const editor = useEditor({
    immediatelyRender: false,
    editable: !disabled,
    content: initialContent,
    extensions: [
      StarterKit.configure({
        link: false,
        heading: false,
        horizontalRule: false,
        strike: false,
      }),
      LinkExtension.configure({
        openOnClick: false,
        autolink: true,
        HTMLAttributes: {
          rel: "noopener noreferrer",
          target: "_blank",
        },
      }),
      Placeholder.configure({
        placeholder: () => placeholderRef.current,
      }),
    ],
    editorProps: {
      attributes: {
        "aria-label": ariaLabel,
        role: "textbox",
        "aria-multiline": "true",
      },
      handleKeyDown: (_view, event) => {
        if ((event.metaKey || event.ctrlKey) && !event.altKey && event.key === "Enter") {
          event.preventDefault();
          onSubmitRef.current?.();
          return true;
        }
        return false;
      },
    },
    onUpdate: ({ editor: activeEditor }) => {
      const html = activeEditor.getHTML();
      const text = activeEditor.getText({ blockSeparator: "\n\n" }).trim();
      const isEmpty = text.length === 0;
      const normalizedHtml = isEmpty ? "" : html;
      lastEmittedValueRef.current = normalizedHtml;
      onChangeRef.current({
        html: normalizedHtml,
        text,
        isEmpty,
      });
    },
  });

  // Dynamic placeholder synchronization (React 19 compliant: ref written inside useEffect)
  useEffect(() => {
    placeholderRef.current = placeholder;
    if (editor && !editor.isDestroyed) {
      editor.view.dispatch(editor.state.tr);
    }
  }, [editor, placeholder]);

  useEffect(() => {
    if (editor && !editor.isDestroyed) {
      editor.setEditable(!disabled);
    }
  }, [disabled, editor]);

  // Sync external value changes (ticket switch reset, hydration, AI draft, clear)
  useEffect(() => {
    if (!editor || editor.isDestroyed) {
      return;
    }
    if (value === lastEmittedValueRef.current) {
      return;
    }
    const nextContent = bodyFormat === "html" ? value : plainTextToHtml(value);
    lastEmittedValueRef.current = value;
    editor.commands.setContent(nextContent || "", { emitUpdate: false });
  }, [bodyFormat, editor, value]);

  useImperativeHandle(
    ref,
    () => ({
      focus: () => {
        editor?.commands.focus("end");
      },
      insertText: (text: string) => {
        if (!editor || editor.isDestroyed) {
          return;
        }
        editor.chain().focus().insertContent(text).run();
      },
      setContent: (content: string, format: BodyFormat) => {
        if (!editor || editor.isDestroyed) {
          return;
        }
        const html = format === "html" ? content : plainTextToHtml(content);
        editor.commands.setContent(html || "", { emitUpdate: true });
      },
    }),
    [editor],
  );

  const marks = useEditorState({
    editor,
    selector: ({ editor: activeEditor }) => ({
      bold: activeEditor?.isActive("bold") ?? false,
      italic: activeEditor?.isActive("italic") ?? false,
      underline: activeEditor?.isActive("underline") ?? false,
      bulletList: activeEditor?.isActive("bulletList") ?? false,
      orderedList: activeEditor?.isActive("orderedList") ?? false,
      code: activeEditor?.isActive("code") ?? false,
      blockquote: activeEditor?.isActive("blockquote") ?? false,
      link: activeEditor?.isActive("link") ?? false,
    }),
  });

  const handleToggleLinkBar = () => {
    if (!editor) {
      return;
    }
    if (linkEditorOpen) {
      setLinkEditorOpen(false);
      setLinkError(null);
      return;
    }
    const existingHref =
      typeof editor.getAttributes("link").href === "string"
        ? (editor.getAttributes("link").href as string)
        : "";
    setLinkHref(existingHref);
    setLinkError(null);
    setLinkEditorOpen(true);
  };

  const handleApplyLink = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editor) {
      return;
    }
    const trimmed = linkHref.trim();
    if (trimmed.length === 0) {
      editor.chain().focus().extendMarkRange("link").unsetLink().run();
      setLinkEditorOpen(false);
      setLinkError(null);
      return;
    }
    if (!SAFE_LINK_SCHEME_RE.test(trimmed)) {
      setLinkError("Links must begin with https://, http://, or mailto:.");
      return;
    }
    editor.chain().focus().extendMarkRange("link").setLink({ href: trimmed }).run();
    setLinkEditorOpen(false);
    setLinkError(null);
  };

  return (
    <div>
      <div className="composer-toolbar" role="toolbar" aria-label="Text formatting">
        <button
          type="button"
          className="composer-format-btn"
          aria-label="Bold"
          aria-pressed={Boolean(marks?.bold)}
          disabled={disabled || !editor}
          onClick={() => editor?.chain().focus().toggleBold().run()}
        >
          <Bold size={15} aria-hidden="true" />
        </button>
        <button
          type="button"
          className="composer-format-btn"
          aria-label="Italic"
          aria-pressed={Boolean(marks?.italic)}
          disabled={disabled || !editor}
          onClick={() => editor?.chain().focus().toggleItalic().run()}
        >
          <Italic size={15} aria-hidden="true" />
        </button>
        <button
          type="button"
          className="composer-format-btn"
          aria-label="Underline"
          aria-pressed={Boolean(marks?.underline)}
          disabled={disabled || !editor}
          onClick={() => editor?.chain().focus().toggleUnderline().run()}
        >
          <UnderlineIcon size={15} aria-hidden="true" />
        </button>
        <button
          type="button"
          className="composer-format-btn"
          aria-label="Bullet list"
          aria-pressed={Boolean(marks?.bulletList)}
          disabled={disabled || !editor}
          onClick={() => editor?.chain().focus().toggleBulletList().run()}
        >
          <List size={15} aria-hidden="true" />
        </button>
        <button
          type="button"
          className="composer-format-btn"
          aria-label="Ordered list"
          aria-pressed={Boolean(marks?.orderedList)}
          disabled={disabled || !editor}
          onClick={() => editor?.chain().focus().toggleOrderedList().run()}
        >
          <ListOrdered size={15} aria-hidden="true" />
        </button>
        <button
          type="button"
          className="composer-format-btn"
          aria-label="Inline code"
          aria-pressed={Boolean(marks?.code)}
          disabled={disabled || !editor}
          onClick={() => editor?.chain().focus().toggleCode().run()}
        >
          <Code size={15} aria-hidden="true" />
        </button>
        <button
          type="button"
          className="composer-format-btn"
          aria-label="Blockquote"
          aria-pressed={Boolean(marks?.blockquote)}
          disabled={disabled || !editor}
          onClick={() => editor?.chain().focus().toggleBlockquote().run()}
        >
          <Quote size={15} aria-hidden="true" />
        </button>
        <button
          type="button"
          className="composer-format-btn"
          aria-label="Insert link"
          aria-pressed={Boolean(marks?.link)}
          disabled={disabled || !editor}
          onClick={handleToggleLinkBar}
        >
          <Link2 size={15} aria-hidden="true" />
        </button>
      </div>

      {linkEditorOpen ? (
        <form
          onSubmit={handleApplyLink}
          style={{
            display: "flex",
            flexDirection: "column",
            gap: "4px",
            padding: "6px 12px",
            borderBottom: "1px solid var(--border-subtle)",
            backgroundColor: "var(--bg-surface)",
          }}
        >
          <div className="input-group">
            <label htmlFor="composer-link-url" className="sr-only">
              Link URL
            </label>
            <input
              id="composer-link-url"
              type="url"
              className="input input--sm"
              placeholder="https://example.com"
              value={linkHref}
              onChange={(event) => {
                setLinkHref(event.target.value);
                setLinkError(null);
              }}
            />
            <Button type="submit" variant="primary" size="sm">
              Apply
            </Button>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                setLinkEditorOpen(false);
                setLinkError(null);
              }}
            >
              Cancel
            </Button>
          </div>
          {linkError ? (
            <span className="field-error" role="alert">
              {linkError}
            </span>
          ) : null}
        </form>
      ) : null}

      <div className="composer-editor">
        <EditorContent editor={editor} />
      </div>
    </div>
  );
});

export default RichComposer;
