// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import LinkExtension from "@tiptap/extension-link";
import Placeholder from "@tiptap/extension-placeholder";
import { EditorContent, useEditor, useEditorState, type Editor } from "@tiptap/react";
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
  type LucideIcon,
} from "lucide-react";
import {
  useEffect,
  useImperativeHandle,
  useRef,
  useState,
  type FormEvent,
  type ReactElement,
  type Ref,
} from "react";
import { Button } from "../../components/ui/Button";
import type { BodyFormat } from "../../types/api";

interface RichComposerChange {
  readonly html: string;
  readonly text: string;
}

export interface RichComposerHandle {
  readonly focus: () => void;
  readonly insertText: (text: string) => void;
  readonly setContent: (content: string, format: BodyFormat) => void;
}

interface RichComposerProps {
  readonly ref?: Ref<RichComposerHandle>;
  readonly value: string;
  readonly bodyFormat: BodyFormat;
  readonly placeholder: string;
  readonly disabled: boolean;
  readonly ariaLabel: string;
  readonly onChange: (change: RichComposerChange) => void;
  readonly onSubmitShortcut: () => void;
}

const SAFE_LINK_SCHEME_RE = /^(?:https?:|mailto:)/i;

const FORMATS: readonly {
  readonly name: string;
  readonly label: string;
  readonly Icon: LucideIcon;
  readonly toggle: (editor: Editor) => void;
}[] = [
  {
    name: "bold",
    label: "Bold",
    Icon: Bold,
    toggle: (editor) => editor.chain().focus().toggleBold().run(),
  },
  {
    name: "italic",
    label: "Italic",
    Icon: Italic,
    toggle: (editor) => editor.chain().focus().toggleItalic().run(),
  },
  {
    name: "underline",
    label: "Underline",
    Icon: UnderlineIcon,
    toggle: (editor) => editor.chain().focus().toggleUnderline().run(),
  },
  {
    name: "bulletList",
    label: "Bullet list",
    Icon: List,
    toggle: (editor) => editor.chain().focus().toggleBulletList().run(),
  },
  {
    name: "orderedList",
    label: "Ordered list",
    Icon: ListOrdered,
    toggle: (editor) => editor.chain().focus().toggleOrderedList().run(),
  },
  {
    name: "code",
    label: "Inline code",
    Icon: Code,
    toggle: (editor) => editor.chain().focus().toggleCode().run(),
  },
  {
    name: "blockquote",
    label: "Blockquote",
    Icon: Quote,
    toggle: (editor) => editor.chain().focus().toggleBlockquote().run(),
  },
];

/** Escaped paragraphs of a plain text; single line breaks stay inside their paragraph. */
function toParagraphs(text: string): string[] {
  return text
    .replace(/\r\n?/g, "\n")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .split(/\n{2,}/)
    .map((paragraph) => paragraph.replaceAll("\n", "<br>"));
}

function toHtml(content: string, format: BodyFormat): string {
  return format === "html" || content.length === 0
    ? content
    : `<p>${toParagraphs(content).join("</p><p>")}</p>`;
}

/**
 * TipTap reply editor (Spec 03 §3.4). Composer loads it lazily so that the ticket list does not
 * wait for the editor code. The default export is what `React.lazy` expects.
 */
export default function RichComposer({
  ref,
  value,
  bodyFormat,
  placeholder,
  disabled,
  ariaLabel,
  onChange,
  onSubmitShortcut,
}: RichComposerProps): ReactElement {
  const lastEmittedValueRef = useRef(value);

  const [linkHref, setLinkHref] = useState<string | null>(null);
  const [linkError, setLinkError] = useState<string | null>(null);

  const editor = useEditor({
    immediatelyRender: false,
    editable: !disabled,
    content: toHtml(value, bodyFormat),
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
      // The extension keeps this function, so it reads the current text from the attribute below.
      Placeholder.configure({
        placeholder: ({ editor: activeEditor }) =>
          activeEditor.view.dom.getAttribute("aria-placeholder") ?? "",
      }),
    ],
    editorProps: {
      attributes: {
        "aria-label": ariaLabel,
        role: "textbox",
        "aria-multiline": "true",
        "aria-placeholder": placeholder,
      },
      handleKeyDown: (_view, event) => {
        if ((event.metaKey || event.ctrlKey) && !event.altKey && event.key === "Enter") {
          event.preventDefault();
          onSubmitShortcut();
          return true;
        }
        return false;
      },
    },
    onUpdate: ({ editor: activeEditor }) => {
      const text = activeEditor.getText({ blockSeparator: "\n\n" }).trim();
      const html = text.length === 0 ? "" : activeEditor.getHTML();
      lastEmittedValueRef.current = html;
      onChange({ html, text });
    },
  });

  // An empty transaction makes the placeholder extension read the new text.
  useEffect(() => {
    if (editor && !editor.isDestroyed) {
      editor.view.dispatch(editor.state.tr);
    }
  }, [editor, placeholder]);

  // Without `false` this emits an update, which would save the editor's current (still empty)
  // text over the stored draft.
  useEffect(() => {
    if (editor && !editor.isDestroyed) {
      editor.setEditable(!disabled, false);
    }
  }, [disabled, editor]);

  // Takes over text that did not come from typing here: a loaded draft, or the reset after a send.
  useEffect(() => {
    if (editor && !editor.isDestroyed && value !== lastEmittedValueRef.current) {
      lastEmittedValueRef.current = value;
      editor.commands.setContent(toHtml(value, bodyFormat), { emitUpdate: false });
    }
  }, [bodyFormat, editor, value]);

  useImperativeHandle(
    ref,
    () => ({
      focus: () => {
        editor?.commands.focus("end");
      },
      insertText: (text) => {
        // A single paragraph continues the line at the cursor.
        const html =
          toParagraphs(text).length === 1 ? toParagraphs(text)[0] : toHtml(text, "plain");
        editor
          ?.chain()
          .focus()
          .insertContent(html ?? "")
          .run();
      },
      setContent: (content, format) => {
        editor?.commands.setContent(toHtml(content, format), { emitUpdate: true });
      },
    }),
    [editor],
  );

  const activeFormats = useEditorState({
    editor,
    selector: ({ editor: activeEditor }) =>
      [...FORMATS.map((format) => format.name), "link"].filter((name) =>
        activeEditor?.isActive(name),
      ),
  });

  const closeLinkBar = () => {
    setLinkHref(null);
    setLinkError(null);
  };

  const handleToggleLinkBar = () => {
    if (linkHref !== null) {
      closeLinkBar();
      return;
    }
    const href: unknown = editor?.getAttributes("link").href;
    setLinkHref(typeof href === "string" ? href : "");
  };

  const handleApplyLink = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const href = linkHref?.trim() ?? "";
    if (href.length > 0 && !SAFE_LINK_SCHEME_RE.test(href)) {
      setLinkError("Links must begin with https://, http://, or mailto:.");
      return;
    }
    const chain = editor?.chain().focus().extendMarkRange("link");
    (href.length > 0 ? chain?.setLink({ href }) : chain?.unsetLink())?.run();
    closeLinkBar();
  };

  const formatButton = (name: string, label: string, Icon: LucideIcon, onClick: () => void) => (
    <button
      key={name}
      type="button"
      className="composer-format-btn"
      aria-label={label}
      aria-pressed={activeFormats?.includes(name) ?? false}
      disabled={disabled || !editor}
      onClick={onClick}
    >
      <Icon size={15} aria-hidden="true" />
    </button>
  );

  return (
    <div>
      <div className="composer-toolbar" role="toolbar" aria-label="Text formatting">
        {FORMATS.map(({ name, label, Icon, toggle }) =>
          formatButton(name, label, Icon, () => editor && toggle(editor)),
        )}
        {formatButton("link", "Insert link", Link2, handleToggleLinkBar)}
      </div>

      {linkHref !== null ? (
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
            <Button variant="ghost" size="sm" onClick={closeLinkBar}>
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
}
