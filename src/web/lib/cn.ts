// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

export type ClassValue = string | false | null | undefined;

export function cn(...inputs: readonly ClassValue[]): string {
  return inputs
    .filter((value): value is string => typeof value === "string" && value.length > 0)
    .join(" ");
}
