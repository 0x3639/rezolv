// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Check, Copy } from "lucide-react";
import { useState, type ReactElement, type ReactNode } from "react";
import { useToast } from "../../providers/ToastProvider";
import { Button, type ButtonVariant } from "./Button";

interface CopyButtonProps {
  readonly text: string;
  readonly label?: string;
  readonly variant?: ButtonVariant;
  readonly successToast?: string;
  readonly errorToast?: string;
}

/** Copies `text` and confirms with a toast; the label stays "Copied" until the text changes. */
export function CopyButton({
  text,
  label = "Copy",
  variant = "ghost",
  successToast = "Copied to clipboard.",
  errorToast = "Could not copy to clipboard.",
}: CopyButtonProps): ReactElement {
  const toast = useToast();
  const [copiedText, setCopiedText] = useState<string | null>(null);
  const copied = copiedText === text;
  const Icon = copied ? Check : Copy;

  const handleCopy = async (): Promise<void> => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedText(text);
      toast.success(successToast);
    } catch {
      // Also reached without `navigator.clipboard`, which browsers omit on insecure origins.
      toast.error(errorToast);
    }
  };

  return (
    <Button variant={variant} size="sm" onClick={() => void handleCopy()}>
      <Icon size={14} aria-hidden="true" />
      {copied ? "Copied" : label}
    </Button>
  );
}

/** Labelled read-only code block with a copy button. */
export function CopySnippet({
  heading,
  testId,
  ...button
}: CopyButtonProps & { readonly heading: ReactNode; readonly testId?: string }): ReactElement {
  return (
    <div className="field">
      <span className="field-label">{heading}</span>
      <div className="code-snippet-row">
        <pre className="code-snippet" data-testid={testId}>
          <code>{button.text}</code>
        </pre>
        <CopyButton {...button} />
      </div>
    </div>
  );
}
