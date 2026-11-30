// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { Check, Copy, Eye, EyeOff } from "lucide-react";
import { useState, type ReactElement } from "react";
import { Link } from "react-router";
import { Badge, Button } from "../../../components/ui";
import { useToast } from "../../../providers/ToastProvider";
import { copyText, SettingsSectionShell, shellSingleQuote } from "./sectionMeta";

const MCP_ENDPOINT_URL = "https://rezolv.help/api/mcp";
const DEFAULT_KEY_PLACEHOLDER = "rzv_live_your_key_here";

const MCP_TOOLS = [
  {
    name: "search_tickets",
    desc: "Search tickets within authorized inbox scope honoring SEARCH_ENCRYPTION_MODE.",
  },
  {
    name: "get_ticket",
    desc: "Fetch a ticket and external customer-visible messages (internal notes strictly excluded).",
  },
  {
    name: "list_queues",
    desc: "Return live ticket counts across all 11 support queues.",
  },
  {
    name: "get_customer",
    desc: "Look up a customer profile by ID or email blind index (private notes omitted).",
  },
  {
    name: "search_knowledge_base",
    desc: "Search published Knowledge Base articles.",
  },
] as const;

export function McpSection(): ReactElement {
  const toast = useToast();
  const [apiKeyPreview, setApiKeyPreview] = useState("");
  const [showKey, setShowKey] = useState(false);
  const [copiedId, setCopiedId] = useState<"cli" | "json" | "url" | null>(null);

  const effectiveKey =
    apiKeyPreview.trim().length > 0 ? apiKeyPreview.trim() : DEFAULT_KEY_PLACEHOLDER;

  const cliSnippet = `claude mcp add --transport http rezolv ${shellSingleQuote(MCP_ENDPOINT_URL)} --header ${shellSingleQuote(`Authorization: Bearer ${effectiveKey}`)}`;

  const jsonSnippet = JSON.stringify(
    {
      mcpServers: {
        rezolv: {
          url: MCP_ENDPOINT_URL,
          headers: {
            Authorization: `Bearer ${effectiveKey}`,
          },
        },
      },
    },
    null,
    2,
  );

  const handleCopy = async (id: "cli" | "json" | "url", value: string): Promise<void> => {
    const ok = await copyText(value);
    if (ok) {
      setCopiedId(id);
      toast.success("Copied to clipboard.");
    } else {
      toast.error("Could not copy to clipboard.");
    }
  };

  return (
    <SettingsSectionShell
      id="mcp"
      title="MCP"
      description="Connect read-only Model Context Protocol (MCP) clients using an API key granted the mcp:read scope."
    >
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
        <div className="card-header" style={{ marginBottom: 0 }}>
          <h3 className="card-title">MCP Streamable HTTP Endpoint</h3>
          <Badge tone="green">Read-Only v1</Badge>
        </div>

        <div className="field">
          <span className="field-label">Endpoint URL</span>
          <div className="code-snippet-row">
            <pre className="code-snippet">
              <code>{MCP_ENDPOINT_URL}</code>
            </pre>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                void handleCopy("url", MCP_ENDPOINT_URL);
              }}
            >
              {copiedId === "url" ? (
                <>
                  <Check size={14} aria-hidden="true" />
                  Copied
                </>
              ) : (
                <>
                  <Copy size={14} aria-hidden="true" />
                  Copy URL
                </>
              )}
            </Button>
          </div>
        </div>

        <div className="field">
          <label className="field-label" htmlFor="mcp-api-key-preview">
            API key preview (optional, never stored)
          </label>
          <div className="input-group">
            <input
              id="mcp-api-key-preview"
              type={showKey ? "text" : "password"}
              className="input"
              value={apiKeyPreview}
              onChange={(e) => setApiKeyPreview(e.target.value)}
              placeholder={DEFAULT_KEY_PLACEHOLDER}
              autoComplete="off"
              spellCheck={false}
            />
            <Button
              variant="ghost"
              size="icon"
              aria-label={showKey ? "Hide API key" : "Show API key"}
              aria-pressed={showKey}
              onClick={() => setShowKey((prev) => !prev)}
            >
              {showKey ? (
                <EyeOff size={16} aria-hidden="true" />
              ) : (
                <Eye size={16} aria-hidden="true" />
              )}
            </Button>
          </div>
          <span className="field-hint">
            Paste a newly minted key to interpolate into the snippets below, or{" "}
            <Link to="/settings/api-keys">create an API key with mcp:read scope</Link>.
          </span>
        </div>

        <div className="field">
          <span className="field-label">CLI snippet (single-quoted safe)</span>
          <div className="code-snippet-row">
            <pre className="code-snippet" data-testid="mcp-cli-snippet">
              <code>{cliSnippet}</code>
            </pre>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                void handleCopy("cli", cliSnippet);
              }}
            >
              {copiedId === "cli" ? (
                <>
                  <Check size={14} aria-hidden="true" />
                  Copied
                </>
              ) : (
                <>
                  <Copy size={14} aria-hidden="true" />
                  Copy CLI
                </>
              )}
            </Button>
          </div>
        </div>

        <div className="field">
          <span className="field-label">JSON client config</span>
          <div className="code-snippet-row">
            <pre className="code-snippet" data-testid="mcp-json-snippet">
              <code>{jsonSnippet}</code>
            </pre>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                void handleCopy("json", jsonSnippet);
              }}
            >
              {copiedId === "json" ? (
                <>
                  <Check size={14} aria-hidden="true" />
                  Copied
                </>
              ) : (
                <>
                  <Copy size={14} aria-hidden="true" />
                  Copy JSON
                </>
              )}
            </Button>
          </div>
        </div>
      </div>

      <div className="card">
        <h3 className="card-title" style={{ marginBottom: "10px" }}>
          Exposed MCP Tools
        </h3>
        <ul
          style={{
            listStyle: "none",
            margin: 0,
            padding: 0,
            display: "flex",
            flexDirection: "column",
            gap: "8px",
          }}
        >
          {MCP_TOOLS.map((tool) => (
            <li
              key={tool.name}
              style={{
                display: "flex",
                flexDirection: "column",
                gap: "2px",
                fontSize: "var(--text-ui)",
              }}
            >
              <code style={{ fontFamily: "var(--font-mono)", fontWeight: "var(--weight-bold)" }}>
                {tool.name}
              </code>
              <span style={{ color: "var(--fg-secondary)" }}>{tool.desc}</span>
            </li>
          ))}
        </ul>
      </div>
    </SettingsSectionShell>
  );
}
