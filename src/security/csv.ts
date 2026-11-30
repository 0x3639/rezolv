// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

// Neutralize CSV formula injection (Spec 02 §5.3.5):
// cells beginning with [\t\r\n=+\-@] or leading whitespace followed by [=+\-@].
const FORMULA_TRIGGER_PATTERN = /^[\t\r\n=+\-@]|^\s+[=+\-@]/;
const RFC4180_NEEDS_QUOTING_PATTERN = /[",\r\n]/;

function stringifyCellValue(value: unknown): string {
  if (value === null || value === undefined) {
    return "";
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (typeof value === "string") {
    return value;
  }
  if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") {
    return String(value);
  }
  return JSON.stringify(value);
}

/**
 * Neutralizes spreadsheet formula injection (`/^[\t\r\n=+\-@]/` or after
 * leading whitespace) with a leading single quote `'` and applies RFC 4180
 * quoting when the cell contains commas, double quotes, CR, or LF.
 * Genuine finite JS numeric values (e.g. `-5`, `-3.14`) remain unprefixed.
 */
export function escapeCsvCell(value: unknown): string {
  if (typeof value === "number") {
    return Number.isFinite(value) ? String(value) : "";
  }
  if (typeof value === "bigint") {
    return String(value);
  }
  let text = stringifyCellValue(value);
  if (FORMULA_TRIGGER_PATTERN.test(text)) {
    text = `'${text}`;
  }
  if (RFC4180_NEEDS_QUOTING_PATTERN.test(text)) {
    return `"${text.replaceAll('"', '""')}"`;
  }
  return text;
}

/** Formats a single CSV row without a trailing line terminator. */
export function formatCsvRow(cells: readonly unknown[]): string {
  return cells.map(escapeCsvCell).join(",");
}

/**
 * Streams RFC 4180 CSV bytes (`\r\n` terminated) lazily from an async or sync
 * row iterable with O(1) memory footprint on Cloudflare Workers.
 */
export function createCsvReadableStream(
  headers: readonly string[],
  rows: AsyncIterable<readonly unknown[]> | Iterable<readonly unknown[]>,
): ReadableStream<Uint8Array> {
  const encoder = new TextEncoder();
  let headerSent = false;
  let iterator: AsyncIterator<readonly unknown[]> | Iterator<readonly unknown[]> | null = null;

  const getIterator = (): AsyncIterator<readonly unknown[]> | Iterator<readonly unknown[]> => {
    if (iterator !== null) {
      return iterator;
    }
    if (Symbol.asyncIterator in rows) {
      iterator = rows[Symbol.asyncIterator]();
    } else {
      iterator = rows[Symbol.iterator]();
    }
    return iterator;
  };

  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (!headerSent) {
        headerSent = true;
        controller.enqueue(encoder.encode(`${formatCsvRow(headers)}\r\n`));
        return;
      }

      const it = getIterator();
      const next = await it.next();
      if (next.done) {
        controller.close();
        return;
      }
      controller.enqueue(encoder.encode(`${formatCsvRow(next.value)}\r\n`));
    },
    async cancel() {
      if (iterator !== null && typeof iterator.return === "function") {
        await iterator.return();
      }
    },
  });
}
