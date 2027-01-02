// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import * as DialogPrimitive from "@radix-ui/react-dialog";
import { X } from "lucide-react";
import { useRef, type ReactElement, type ReactNode } from "react";
import { cn } from "../../lib/cn";

const FIRST_FORM_FIELD_SELECTOR =
  "[data-autofocus], input:not([type='hidden']):not(:disabled), select:not(:disabled), textarea:not(:disabled)";

/** Focuses the first form field instead of the Close button, which Radix would pick. */
function focusFirstFormField(container: HTMLElement | null, event: Event): void {
  const body = container?.querySelector(".dialog-body") ?? container;
  const field = body?.querySelector<HTMLElement>(FIRST_FORM_FIELD_SELECTOR);
  if (field) {
    event.preventDefault();
    field.focus();
  }
}

interface DialogShellProps {
  readonly open: boolean;
  readonly onOpenChange: (open: boolean) => void;
  readonly title: string;
  readonly description?: string;
  readonly eyebrow?: string;
  readonly footer?: ReactNode;
  readonly children: ReactNode;
  readonly contentClassName: string;
  readonly overlayClassName?: string | false;
  /** Accessible name of the Close button; omit it to leave the dialog without one. */
  readonly closeLabel?: string;
  readonly dismissible?: boolean;
}

function DialogShell({
  open,
  onOpenChange,
  title,
  description,
  eyebrow,
  footer,
  children,
  contentClassName,
  overlayClassName,
  closeLabel,
  dismissible = true,
}: DialogShellProps): ReactElement {
  const contentRef = useRef<HTMLDivElement>(null);
  const keepOpen = dismissible ? undefined : (event: Event) => event.preventDefault();

  return (
    <DialogPrimitive.Root
      open={open}
      onOpenChange={(nextOpen) => {
        if (nextOpen || dismissible) onOpenChange(nextOpen);
      }}
    >
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className={cn("overlay-backdrop", overlayClassName)} />
        <DialogPrimitive.Content
          ref={contentRef}
          // Radix warns about a missing description unless told there is none.
          {...(description ? {} : { "aria-describedby": undefined })}
          className={contentClassName}
          onOpenAutoFocus={(event) => focusFirstFormField(contentRef.current, event)}
          onEscapeKeyDown={keepOpen}
          onInteractOutside={keepOpen}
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
            {closeLabel ? (
              <DialogPrimitive.Close asChild>
                <button type="button" className="btn btn--ghost btn--icon" aria-label={closeLabel}>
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

type ModalProps = Omit<
  DialogShellProps,
  "eyebrow" | "contentClassName" | "overlayClassName" | "closeLabel" | "dismissible"
> & {
  /**
   * Prevents closing via Escape, outside pointer click, or close button.
   * Use for critical one-time secret reveal modals (API Key, Webhook Signing Secret).
   */
  readonly nonDismissible?: boolean;
  readonly contentClassName?: string;
};

export function Modal({
  nonDismissible = false,
  contentClassName,
  ...props
}: ModalProps): ReactElement {
  return (
    <DialogShell
      {...props}
      dismissible={!nonDismissible}
      closeLabel={nonDismissible ? undefined : "Close dialog"}
      overlayClassName={nonDismissible && "overlay-backdrop--critical"}
      contentClassName={cn(
        "dialog-content",
        nonDismissible && "dialog-content--critical",
        contentClassName,
      )}
    />
  );
}

interface SheetProps extends Pick<
  DialogShellProps,
  "open" | "onOpenChange" | "title" | "eyebrow" | "description" | "children"
> {
  readonly compact?: boolean;
}

/** Panel that slides in from the right edge. */
export function Sheet({ compact = false, ...props }: SheetProps): ReactElement {
  return (
    <DialogShell
      {...props}
      closeLabel="Close panel"
      overlayClassName="overlay-backdrop--sheet"
      contentClassName={cn(
        "sheet-content sheet-content--right",
        compact && "sheet-content--compact",
      )}
    />
  );
}
