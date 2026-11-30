// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import * as DropdownMenuPrimitive from "@radix-ui/react-dropdown-menu";
import type { ComponentPropsWithRef, ReactElement } from "react";
import { cn } from "../../lib/cn";

export const DropdownMenu = DropdownMenuPrimitive.Root;
export const DropdownMenuTrigger = DropdownMenuPrimitive.Trigger;
export const DropdownMenuGroup = DropdownMenuPrimitive.Group;

export type DropdownMenuContentProps = ComponentPropsWithRef<typeof DropdownMenuPrimitive.Content>;

export function DropdownMenuContent({
  className,
  align = "end",
  sideOffset = 6,
  ...props
}: DropdownMenuContentProps): ReactElement {
  return (
    <DropdownMenuPrimitive.Portal>
      <DropdownMenuPrimitive.Content
        align={align}
        sideOffset={sideOffset}
        className={cn("menu-content", className)}
        {...props}
      />
    </DropdownMenuPrimitive.Portal>
  );
}

export interface DropdownMenuItemProps extends ComponentPropsWithRef<
  typeof DropdownMenuPrimitive.Item
> {
  readonly danger?: boolean;
}

export function DropdownMenuItem({
  className,
  danger = false,
  ...props
}: DropdownMenuItemProps): ReactElement {
  return (
    <DropdownMenuPrimitive.Item
      className={cn("menu-item", danger && "menu-item--danger", className)}
      {...props}
    />
  );
}

export type DropdownMenuLabelProps = ComponentPropsWithRef<typeof DropdownMenuPrimitive.Label>;

export function DropdownMenuLabel({ className, ...props }: DropdownMenuLabelProps): ReactElement {
  return <DropdownMenuPrimitive.Label className={cn("menu-label", className)} {...props} />;
}

export type DropdownMenuSeparatorProps = ComponentPropsWithRef<
  typeof DropdownMenuPrimitive.Separator
>;

export function DropdownMenuSeparator({
  className,
  ...props
}: DropdownMenuSeparatorProps): ReactElement {
  return <DropdownMenuPrimitive.Separator className={cn("menu-separator", className)} {...props} />;
}
