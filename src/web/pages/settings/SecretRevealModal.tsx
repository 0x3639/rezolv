// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { AlertTriangle, Check, Copy } from "lucide-react";
import { useState, type ReactElement } from "react";
import { Button, Modal } from "../../components/ui";
import { useToast } from "../../providers/ToastProvider";
import { copyText } from "./sections/sectionMeta";

export interface SecretRevealModalProps {
  readonly open: boolean;
  readonly title: string;
  readonly description?: string;
  readonly secretLabel: string;
  readonly secretValue: string;
  readonly warningText?: string;
  readonly confirmLabel?: string;
  readonly closeLabel?: string;
  readonly onClose: () => void;
}

interface SecretRevealContentProps {
  readonly secretLabel: string;
  readonly secretValue: string;
  readonly warningText: string;
  readonly confirmLabel: string;
  readonly confirmed: boolean;
  readonly onConfirmedChange: (checked: boolean) => void;
}

function SecretRevealContent({
  secretLabel,
  secretValue,
  warningText,
  confirmLabel,
  confirmed,
  onConfirmedChange,
}: SecretRevealContentProps): ReactElement {
  const toast = useToast();
  const [copied, setCopied] = useState(false);

  const handleCopy = async (): Promise<void> => {
    const ok = await copyText(secretValue);
    if (ok) {
      setCopied(true);
      toast.success("Secret copied to clipboard.");
    } else {
      toast.error("Could not copy automatically. Select and copy the secret manually.");
    }
  };

  return (
    <>
      <div className="banner banner--amber" role="alert">
        <div style={{ display: "flex", alignItems: "flex-start", gap: "8px" }}>
          <AlertTriangle size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: "2px" }} />
          <span>{warningText}</span>
        </div>
      </div>

      <div className="field">
        <span className="field-label">{secretLabel}</span>
        <div className="code-snippet-row">
          <pre className="code-snippet" data-testid="secret-reveal-value">
            <code>{secretValue}</code>
          </pre>
          <Button
            variant="secondary"
            size="sm"
            onClick={() => {
              void handleCopy();
            }}
          >
            {copied ? (
              <>
                <Check size={14} aria-hidden="true" />
                Copied
              </>
            ) : (
              <>
                <Copy size={14} aria-hidden="true" />
                Copy
              </>
            )}
          </Button>
        </div>
      </div>

      <label
        style={{
          display: "flex",
          alignItems: "flex-start",
          gap: "8px",
          fontSize: "var(--text-ui)",
          cursor: "pointer",
        }}
      >
        <input
          type="checkbox"
          checked={confirmed}
          onChange={(event) => onConfirmedChange(event.target.checked)}
          style={{ marginTop: "3px" }}
        />
        <span>{confirmLabel}</span>
      </label>
    </>
  );
}

/**
 * Non-dismissible Radix Dialog for displaying one-time secrets (API keys `rzv_live_…`
 * and webhook signing secrets). Blocks Escape, outside clicks, and close buttons until
 * the operator explicitly confirms they have stored the secret (Spec 03 §2.4).
 */
export function SecretRevealModal({
  open,
  title,
  description = "Copy and store this secret securely. It will not be shown again once closed.",
  secretLabel,
  secretValue,
  warningText = "This secret is shown only once and cannot be retrieved later. Store it in your password manager or secrets vault before closing.",
  confirmLabel = "I have copied and stored this secret securely.",
  closeLabel = "Done",
  onClose,
}: SecretRevealModalProps): ReactElement {
  const [confirmed, setConfirmed] = useState(false);

  const handleClose = (): void => {
    if (!confirmed) {
      return;
    }
    setConfirmed(false);
    onClose();
  };

  return (
    <Modal
      open={open}
      onOpenChange={() => {
        // Intentionally non-dismissible; operator must confirm and click Done.
      }}
      nonDismissible
      critical
      title={title}
      description={description}
      footer={
        <Button variant="primary" disabled={!confirmed} onClick={handleClose}>
          {closeLabel}
        </Button>
      }
    >
      {open ? (
        <SecretRevealContent
          key={secretValue}
          secretLabel={secretLabel}
          secretValue={secretValue}
          warningText={warningText}
          confirmLabel={confirmLabel}
          confirmed={confirmed}
          onConfirmedChange={setConfirmed}
        />
      ) : null}
    </Modal>
  );
}
