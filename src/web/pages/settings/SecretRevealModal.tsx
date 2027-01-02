// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { AlertTriangle } from "lucide-react";
import { useState, type ReactElement } from "react";
import { Button, CheckboxField, CopySnippet, Modal } from "../../components/ui";

interface SecretRevealModalProps {
  /** The modal is open while this is set. */
  readonly secret: string | null;
  readonly title: string;
  readonly description: string;
  readonly secretLabel: string;
  readonly onClose: () => void;
}

/**
 * Non-dismissible Radix Dialog for displaying one-time secrets (API keys `rzv_live_…`
 * and webhook signing secrets). Blocks Escape, outside clicks, and close buttons until
 * the operator explicitly confirms they have stored the secret (Spec 03 §2.4).
 */
export function SecretRevealModal({
  secret,
  title,
  description,
  secretLabel,
  onClose,
}: SecretRevealModalProps): ReactElement {
  const [confirmed, setConfirmed] = useState(false);

  return (
    <Modal
      open={secret !== null}
      onOpenChange={() => {
        // Intentionally non-dismissible; operator must confirm and click Done.
      }}
      nonDismissible
      title={title}
      description={description}
      footer={
        <Button
          variant="primary"
          disabled={!confirmed}
          onClick={() => {
            setConfirmed(false);
            onClose();
          }}
        >
          Done
        </Button>
      }
    >
      <div className="banner banner--amber" role="alert">
        <div style={{ display: "flex", alignItems: "flex-start", gap: "8px" }}>
          <AlertTriangle size={16} aria-hidden="true" style={{ flexShrink: 0, marginTop: "2px" }} />
          <span>
            This secret is shown only once and cannot be retrieved later. Store it in your password
            manager or secrets vault before closing.
          </span>
        </div>
      </div>

      <CopySnippet
        heading={secretLabel}
        testId="secret-reveal-value"
        text={secret ?? ""}
        variant="secondary"
        successToast="Secret copied to clipboard."
        errorToast="Could not copy automatically. Select and copy the secret manually."
      />

      <CheckboxField multiline checked={confirmed} onChange={setConfirmed}>
        I have copied and stored this secret securely.
      </CheckboxField>
    </Modal>
  );
}
