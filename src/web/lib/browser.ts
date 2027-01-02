// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

/** Offers `blob` to the user as a file download. */
export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

/** Random id; `crypto.randomUUID` does not exist on pages served over plain HTTP. */
export function createId(): string {
  return typeof crypto.randomUUID === "function"
    ? crypto.randomUUID()
    : `id_${Date.now()}_${Math.random().toString(36).slice(2, 12)}`;
}

/** Language to translate into. */
export function userLanguage(): string {
  return navigator.language || "en";
}
