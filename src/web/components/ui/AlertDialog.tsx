// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import * as AlertDialogPrimitive from "@radix-ui/react-alert-dialog";
import type { ReactElement } from "react";
import { Button } from "./Button";

interface ConfirmAlertDialogProps {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly title: string;
  readonly description: string;
  readonly confirmLabel: string;
  readonly busy?: boolean;
  readonly onConfirm: () => void;
}

/** Confirmation for destructive actions. */
export function ConfirmAlertDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel,
  busy = false,
  onConfirm,
}: ConfirmAlertDialogProps): ReactElement {
  return (
    <AlertDialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <AlertDialogPrimitive.Portal>
        <AlertDialogPrimitive.Overlay className="overlay-backdrop" />
        <AlertDialogPrimitive.Content className="dialog-content dialog-content--sm">
          <div className="dialog-header">
            <div>
              <AlertDialogPrimitive.Title className="dialog-title">
                {title}
              </AlertDialogPrimitive.Title>
              <AlertDialogPrimitive.Description className="dialog-description">
                {description}
              </AlertDialogPrimitive.Description>
            </div>
          </div>
          <div className="dialog-footer">
            <AlertDialogPrimitive.Cancel asChild>
              <Button variant="ghost" disabled={busy}>
                Cancel
              </Button>
            </AlertDialogPrimitive.Cancel>
            <Button variant="danger" loading={busy} onClick={onConfirm}>
              {confirmLabel}
            </Button>
          </div>
        </AlertDialogPrimitive.Content>
      </AlertDialogPrimitive.Portal>
    </AlertDialogPrimitive.Root>
  );
}

interface ConfirmTargetDialogProps<T> extends Pick<
  ConfirmAlertDialogProps,
  "title" | "confirmLabel" | "busy"
> {
  /** The record awaiting confirmation; the dialog is open while this is set. */
  readonly target: T | null;
  readonly onClose: () => void;
  readonly description: (target: T) => string;
  readonly onConfirm: (target: T) => void;
}

export function ConfirmTargetDialog<T>({
  target,
  onClose,
  description,
  onConfirm,
  ...props
}: ConfirmTargetDialogProps<T>): ReactElement {
  return (
    <ConfirmAlertDialog
      {...props}
      open={target !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      description={target !== null ? description(target) : ""}
      onConfirm={() => {
        if (target !== null) onConfirm(target);
      }}
    />
  );
}
