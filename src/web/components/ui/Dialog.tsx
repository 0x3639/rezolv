// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import * as DialogPrimitive from "@radix-ui/react-dialog";
import { X } from "lucide-react";
import { useRef, type ReactElement, type ReactNode } from "react";
import { cn } from "../../lib/cn";

export const Dialog = DialogPrimitive.Root;
export const DialogTrigger = DialogPrimitive.Trigger;
export const DialogClose = DialogPrimitive.Close;
export const DialogPortal = DialogPrimitive.Portal;
export const DialogTitle = DialogPrimitive.Title;
export const DialogDescription = DialogPrimitive.Description;

const FIRST_FORM_FIELD_SELECTOR =
  "[data-autofocus], input:not([type='hidden']):not(:disabled), select:not(:disabled), textarea:not(:disabled)";

function focusFirstFormField(container: HTMLElement | null, event: Event): void {
  if (!container) {
    return;
  }
  const body = container.querySelector(".dialog-body") ?? container;
  const field = body.querySelector<HTMLElement>(FIRST_FORM_FIELD_SELECTOR);
  if (field) {
    event.preventDefault();
    field.focus();
  }
}

export interface ModalProps {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly title: string;
  readonly description?: string;
  readonly size?: "sm" | "md" | "lg";
  /**
   * Prevents closing via Escape, outside pointer click, or close button.
   * Use for critical one-time secret reveal modals (API Key, Webhook Signing Secret).
   */
  readonly nonDismissible?: boolean;
  readonly critical?: boolean;
  readonly hideCloseButton?: boolean;
  readonly footer?: ReactNode;
  readonly children: ReactNode;
  readonly contentClassName?: string;
  readonly onOpenAutoFocus?: (event: Event) => void;
}

export function Modal({
  open,
  onOpenChange,
  title,
  description,
  size = "md",
  nonDismissible = false,
  critical = false,
  hideCloseButton = false,
  footer,
  children,
  contentClassName,
  onOpenAutoFocus,
}: ModalProps): ReactElement {
  const contentRef = useRef<HTMLDivElement>(null);
  const isCritical = critical || nonDismissible;

  const handleOpenChange = (nextOpen: boolean) => {
    if (!nextOpen && nonDismissible) {
      return;
    }
    onOpenChange(nextOpen);
  };

  return (
    <DialogPrimitive.Root open={open} onOpenChange={handleOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay
          className={cn("overlay-backdrop", isCritical && "overlay-backdrop--critical")}
        />
        <DialogPrimitive.Content
          ref={contentRef}
          aria-describedby={description ? undefined : undefined}
          className={cn(
            "dialog-content",
            size === "sm" && "dialog-content--sm",
            size === "lg" && "dialog-content--lg",
            isCritical && "dialog-content--critical",
            contentClassName,
          )}
          onOpenAutoFocus={(event) => {
            if (onOpenAutoFocus) {
              onOpenAutoFocus(event);
              return;
            }
            focusFirstFormField(contentRef.current, event);
          }}
          onEscapeKeyDown={(event) => {
            if (nonDismissible) {
              event.preventDefault();
            }
          }}
          onPointerDownOutside={(event) => {
            if (nonDismissible) {
              event.preventDefault();
            }
          }}
          onInteractOutside={(event) => {
            if (nonDismissible) {
              event.preventDefault();
            }
          }}
        >
          <div className="dialog-header">
            <div>
              <DialogPrimitive.Title className="dialog-title">{title}</DialogPrimitive.Title>
              {description ? (
                <DialogPrimitive.Description className="dialog-description">
                  {description}
                </DialogPrimitive.Description>
              ) : null}
            </div>
            {!nonDismissible && !hideCloseButton ? (
              <DialogPrimitive.Close asChild>
                <button
                  type="button"
                  className="btn btn--ghost btn--icon"
                  aria-label="Close dialog"
                >
                  <X size={16} aria-hidden="true" />
                </button>
              </DialogPrimitive.Close>
            ) : null}
          </div>
          <div className="dialog-body">{children}</div>
          {footer ? <div className="dialog-footer">{footer}</div> : null}
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}

export interface SheetProps {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly title: string;
  readonly eyebrow?: string;
  readonly description?: string;
  readonly side?: "right" | "left";
  readonly compact?: boolean;
  readonly footer?: ReactNode;
  readonly children: ReactNode;
  readonly contentClassName?: string;
  readonly onOpenAutoFocus?: (event: Event) => void;
}

export function Sheet({
  open,
  onOpenChange,
  title,
  eyebrow,
  description,
  side = "right",
  compact = false,
  footer,
  children,
  contentClassName,
  onOpenAutoFocus,
}: SheetProps): ReactElement {
  const contentRef = useRef<HTMLDivElement>(null);

  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="overlay-backdrop overlay-backdrop--sheet" />
        <DialogPrimitive.Content
          ref={contentRef}
          aria-describedby={description ? undefined : undefined}
          className={cn(
            "sheet-content",
            side === "left" ? "sheet-content--left" : "sheet-content--right",
            compact && "sheet-content--compact",
            contentClassName,
          )}
          onOpenAutoFocus={(event) => {
            if (onOpenAutoFocus) {
              onOpenAutoFocus(event);
              return;
            }
            focusFirstFormField(contentRef.current, event);
          }}
        >
          <div className="dialog-header">
            <div>
              {eyebrow ? <div className="kpi-label">{eyebrow}</div> : null}
              <DialogPrimitive.Title className="dialog-title">{title}</DialogPrimitive.Title>
              {description ? (
                <DialogPrimitive.Description className="dialog-description">
                  {description}
                </DialogPrimitive.Description>
              ) : null}
            </div>
            <DialogPrimitive.Close asChild>
              <button type="button" className="btn btn--ghost btn--icon" aria-label="Close panel">
                <X size={16} aria-hidden="true" />
              </button>
            </DialogPrimitive.Close>
          </div>
          <div className="dialog-body">{children}</div>
          {footer ? <div className="dialog-footer">{footer}</div> : null}
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}
