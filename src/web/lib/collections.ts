// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

/** Adds `value` to the list, or removes it when already present. */
export function toggleItem<T>(items: readonly T[], value: T): T[] {
  return items.includes(value) ? items.filter((item) => item !== value) : [...items, value];
}

/** Joins pages in order, keeping one copy of records that more than one of them contains. */
export function mergeById<T extends { readonly id: string }>(
  pages: readonly (readonly T[])[],
): T[] {
  return [...new Map(pages.flat().map((record) => [record.id, record])).values()];
}
