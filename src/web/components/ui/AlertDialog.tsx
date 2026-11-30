// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import * as AlertDialogPrimitive from "@radix-ui/react-alert-dialog";
import type { ReactElement, ReactNode } from "react";
import { cn } from "../../lib/cn";
import { Button } from "./Button";

export const AlertDialog = AlertDialogPrimitive.Root;
export const AlertDialogTrigger = AlertDialogPrimitive.Trigger;
export const AlertDialogPortal = AlertDialogPrimitive.Portal;
export const AlertDialogOverlay = AlertDialogPrimitive.Overlay;
export const AlertDialogContent = AlertDialogPrimitive.Content;
export const AlertDialogTitle = AlertDialogPrimitive.Title;
export const AlertDialogDescription = AlertDialogPrimitive.Description;
export const AlertDialogAction = AlertDialogPrimitive.Action;
export const AlertDialogCancel = AlertDialogPrimitive.Cancel;

export interface ConfirmAlertDialogProps {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly title: string;
  readonly description: string;
  readonly confirmLabel?: string;
  readonly cancelLabel?: string;
  readonly variant?: "danger" | "primary";
  readonly busy?: boolean;
  readonly children?: ReactNode;
  readonly onConfirm: () => void | Promise<void>;
  readonly contentClassName?: string;
}

export function ConfirmAlertDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  variant = "danger",
  busy = false,
  children,
  onConfirm,
  contentClassName,
}: ConfirmAlertDialogProps): ReactElement {
  return (
    <AlertDialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <AlertDialogPrimitive.Portal>
        <AlertDialogPrimitive.Overlay className="overlay-backdrop" />
        <AlertDialogPrimitive.Content
          className={cn("dialog-content dialog-content--sm", contentClassName)}
        >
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
          {children ? <div className="dialog-body">{children}</div> : null}
          <div className="dialog-footer">
            <AlertDialogPrimitive.Cancel asChild>
              <Button variant="ghost" disabled={busy}>
                {cancelLabel}
              </Button>
            </AlertDialogPrimitive.Cancel>
            <Button
              variant={variant}
              loading={busy}
              onClick={() => {
                void onConfirm();
              }}
            >
              {confirmLabel}
            </Button>
          </div>
        </AlertDialogPrimitive.Content>
      </AlertDialogPrimitive.Portal>
    </AlertDialogPrimitive.Root>
  );
}
