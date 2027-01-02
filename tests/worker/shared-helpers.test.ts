// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors
import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  clearKeyringCache,
  createKeyring,
  decodeBase64Url,
  decryptField,
  decryptRow,
  encodeBase64Url,
  encryptColumns,
  isEncryptedEnvelope,
} from "../../src/crypto";
import { camelRow, type DbRow } from "../../src/db/rows";

describe("shared row & crypto helpers", () => {
  it("round-trips base64url for every length and matches the RFC 4648 alphabet", () => {
    for (let n = 0; n < 70; n++) {
      const bytes = crypto.getRandomValues(new Uint8Array(n));
      const text = encodeBase64Url(bytes);
      expect(text).toMatch(/^[A-Za-z0-9_-]*$/);
      expect([...decodeBase64Url(text)]).toEqual([...bytes]);
    }
    expect(encodeBase64Url(new Uint8Array([0xfb, 0xff, 0xfe]))).toBe("-__-");
  });

  it("rejects padded, standard-alphabet, whitespace, bad-length and non-canonical base64url", () => {
    for (const bad of ["QQ==", "+/+/", "QUJD\n", " QUJD", "A", "AAAAA", "QR", "QUK", "é"]) {
      expect(() => decodeBase64Url(bad), bad).toThrow(RangeError);
    }
  });

  it("encrypts and decrypts whole rows with per-column AAD and null passthrough", async () => {
    const keyring = createKeyring(env);
    const ctx = { organizationId: "org_1", tableName: "customers", rowId: "cus_1" };
    const enc = await encryptColumns(keyring, ctx, { name: "Zoë", phone: null, notes: undefined });
    expect(enc.phone).toBeNull();
    expect(enc.notes).toBeNull();
    expect(isEncryptedEnvelope(enc.name)).toBe(true);
    expect(await decryptField(keyring, { ...ctx, columnName: "name" }, enc.name)).toBe("Zoë");

    const row = { id: "cus_1", organization_id: "org_1", name: enc.name, phone: null, other: 7 };
    expect(await decryptRow(keyring, "customers", row, ["name", "phone"])).toEqual({
      ...row,
      name: "Zoë",
    });
    await expect(
      decryptRow(keyring, "customers", { ...row, id: "cus_2" }, ["name"]),
    ).rejects.toThrow();
    await expect(
      decryptRow(keyring, "customers", { ...row, name: "x" }, ["name"]),
    ).rejects.toThrow();
  });

  it("maps snake_case rows to camelCase records", () => {
    interface Rec {
      readonly id: string;
      readonly lastMessagePreview: string | null;
      readonly snoozedTotalMs: number;
    }
    const row: DbRow<Rec> = { id: "a", last_message_preview: null, snoozed_total_ms: 3 };
    const rec: Rec = camelRow(row);
    expect(rec).toEqual({ id: "a", lastMessagePreview: null, snoozedTotalMs: 3 });
  });

  it("reuses a keyring only while the master secrets are unchanged", async () => {
    clearKeyringCache();
    const first = createKeyring(env);
    await first.getSessionTokenKey();
    expect(createKeyring(env)).toBe(first);
    const rotated = {
      AUTH_SECRET: env.AUTH_SECRET,
      ENCRYPTION_KEYS: JSON.stringify({
        active: "k2",
        keys: { k2: encodeBase64Url(new Uint8Array(32).fill(9)) },
      }),
    };
    expect(createKeyring(rotated).activeKeyId).toBe("k2");
    expect(() => createKeyring({ ...rotated, AUTH_SECRET: "" })).toThrow();
  });
});
