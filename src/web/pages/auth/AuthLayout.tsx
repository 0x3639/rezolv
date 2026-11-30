// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useQuery, type UseQueryResult } from "@tanstack/react-query";
import { Lock, Mail, Moon, ShieldCheck, Sun } from "lucide-react";
import type { ReactElement, ReactNode } from "react";
import { api, queryKeys } from "../../lib";
import { useTheme } from "../../providers";
import type { AuthConfigResponse } from "../../types/api";

export function useAuthConfig(): UseQueryResult<AuthConfigResponse, Error> {
  return useQuery({
    queryKey: queryKeys.authConfig(),
    queryFn: ({ signal }) => api<AuthConfigResponse>("/api/auth/config", { signal }),
    staleTime: 5 * 60_000,
  });
}

export interface AuthLayoutProps {
  readonly title: string;
  readonly subtitle?: string;
  readonly children: ReactNode;
}

export function AuthLayout({ title, subtitle, children }: AuthLayoutProps): ReactElement {
  const { theme, toggleTheme } = useTheme();

  return (
    <div className="auth-layout">
      <main className="auth-panel">
        <div className="auth-form-stack">
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: "12px",
              marginBottom: "8px",
            }}
          >
            <div style={{ display: "inline-flex", alignItems: "center", gap: "8px" }}>
              <span
                aria-hidden="true"
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  justifyContent: "center",
                  width: "28px",
                  height: "28px",
                  borderRadius: "var(--radius-sm)",
                  backgroundColor: "var(--rail-bg)",
                  color: "#ffffff",
                  fontWeight: 900,
                  fontSize: "0.875rem",
                }}
              >
                R
              </span>
              <span style={{ fontWeight: 900, fontSize: "1rem", letterSpacing: "-0.015em" }}>
                Rezolv
              </span>
            </div>

            <button
              type="button"
              className="btn btn--ghost btn--icon"
              aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
              onClick={toggleTheme}
            >
              {theme === "dark" ? (
                <Sun size={16} aria-hidden="true" />
              ) : (
                <Moon size={16} aria-hidden="true" />
              )}
            </button>
          </div>

          <header style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
            <h1 className="auth-title">{title}</h1>
            {subtitle ? <p className="page-subtitle">{subtitle}</p> : null}
          </header>

          {children}
        </div>
      </main>

      <aside className="auth-aside" aria-label="About Rezolv">
        <div style={{ maxWidth: "420px", display: "flex", flexDirection: "column", gap: "20px" }}>
          <h2
            style={{
              fontSize: "var(--text-page-title)",
              fontWeight: 900,
              lineHeight: 1.2,
              letterSpacing: "-0.02em",
            }}
          >
            Self-hosted email support built for Cloudflare Workers.
          </h2>
          <p style={{ color: "var(--rail-fg-muted)", fontSize: "var(--text-body-lg)" }}>
            Fast triage, transparent SLA tracking, and mandatory Field-Level Encryption under your
            own domain.
          </p>
          <ul
            style={{
              listStyle: "none",
              margin: 0,
              padding: 0,
              display: "flex",
              flexDirection: "column",
              gap: "12px",
              color: "var(--rail-fg)",
              fontSize: "var(--text-ui)",
            }}
          >
            <li style={{ display: "flex", alignItems: "center", gap: "10px" }}>
              <Lock size={16} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>AES-256-GCM Field-Level Encryption with encrypted blind-token search</span>
            </li>
            <li style={{ display: "flex", alignItems: "center", gap: "10px" }}>
              <ShieldCheck size={16} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>Single Mode locks public signups atomically after owner bootstrap</span>
            </li>
            <li style={{ display: "flex", alignItems: "center", gap: "10px" }}>
              <Mail size={16} aria-hidden="true" style={{ flexShrink: 0 }} />
              <span>Native Cloudflare Email Routing &amp; pluggable HTTP mail delivery</span>
            </li>
          </ul>
        </div>
      </aside>
    </div>
  );
}
