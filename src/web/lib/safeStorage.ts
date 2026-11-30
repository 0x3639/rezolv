// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

export const THEME_STORAGE_KEY = "rezolv-theme";
export const SETUP_BANNER_DISMISSED_KEY = "rezolv-setup-banner-dismissed";
export const PENDING_INVITE_TOKEN_KEY = "rezolv-pending-invite-token";

export interface SafeStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): boolean;
  removeItem(key: string): boolean;
}

function createSafeStorage(resolver: () => Storage | null): SafeStorage {
  return {
    getItem(key: string): string | null {
      try {
        return resolver()?.getItem(key) ?? null;
      } catch {
        return null;
      }
    },
    setItem(key: string, value: string): boolean {
      try {
        const storage = resolver();
        if (!storage) {
          return false;
        }
        storage.setItem(key, value);
        return true;
      } catch {
        return false;
      }
    },
    removeItem(key: string): boolean {
      try {
        const storage = resolver();
        if (!storage) {
          return false;
        }
        storage.removeItem(key);
        return true;
      } catch {
        return false;
      }
    },
  };
}

export const safeLocalStorage: SafeStorage = createSafeStorage(() =>
  typeof window !== "undefined" ? window.localStorage : null,
);

export const safeSessionStorage: SafeStorage = createSafeStorage(() =>
  typeof window !== "undefined" ? window.sessionStorage : null,
);
