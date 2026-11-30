// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Slot } from "@radix-ui/react-slot";
import type { ComponentPropsWithRef, ReactElement } from "react";
import { cn } from "../../lib/cn";

export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";
export type ButtonSize = "md" | "sm" | "icon";

export interface ButtonProps extends ComponentPropsWithRef<"button"> {
  readonly variant?: ButtonVariant;
  readonly size?: ButtonSize;
  readonly fullWidth?: boolean;
  readonly loading?: boolean;
  readonly asChild?: boolean;
}

export function Button({
  variant = "ghost",
  size = "md",
  fullWidth = false,
  loading = false,
  asChild = false,
  className,
  disabled,
  type = "button",
  children,
  ...rest
}: ButtonProps): ReactElement {
  const classes = cn(
    "btn",
    `btn--${variant}`,
    size === "sm" && "btn--sm",
    size === "icon" && "btn--icon",
    fullWidth && "btn--full",
    className,
  );

  if (asChild) {
    return (
      <Slot
        className={classes}
        aria-busy={loading || undefined}
        aria-disabled={disabled || loading || undefined}
        {...rest}
      >
        {children}
      </Slot>
    );
  }

  return (
    <button
      type={type}
      className={classes}
      disabled={Boolean(disabled || loading)}
      aria-busy={loading || undefined}
      {...rest}
    >
      {loading ? <span className="spinner" aria-hidden="true" /> : null}
      {children}
    </button>
  );
}
