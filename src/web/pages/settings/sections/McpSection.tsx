// SPDX-License-Identifier: MIT
// SPDX-FileCopyrightText: 2026 Rezolv Contributors

import { useState, type ReactElement } from "react";
import { Link } from "react-router";
import { Badge, CopySnippet, SecretField } from "../../../components/ui";
import { SettingsSectionShell } from "./sectionMeta";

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

/**
 * Safely wraps a string in POSIX single quotes so interpolated API keys or URLs
 * cannot trigger shell expansion when copied into a terminal.
 */
function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

export function McpSection(): ReactElement {
  const [apiKeyPreview, setApiKeyPreview] = useState("");

  const authorization = `Bearer ${apiKeyPreview.trim() || DEFAULT_KEY_PLACEHOLDER}`;
  const cliSnippet = `claude mcp add --transport http rezolv ${shellSingleQuote(MCP_ENDPOINT_URL)} --header ${shellSingleQuote(`Authorization: ${authorization}`)}`;
  const jsonSnippet = JSON.stringify(
    {
      mcpServers: {
        rezolv: { url: MCP_ENDPOINT_URL, headers: { Authorization: authorization } },
      },
    },
    null,
    2,
  );

  return (
    <SettingsSectionShell
      id="mcp"
      description="Connect read-only Model Context Protocol (MCP) clients using an API key granted the mcp:read scope."
    >
      <div className="card stack" style={{ gap: "14px" }}>
        <div className="card-header" style={{ marginBottom: 0 }}>
          <h3 className="card-title">MCP Streamable HTTP Endpoint</h3>
          <Badge tone="green">Read-Only v1</Badge>
        </div>

        <CopySnippet heading="Endpoint URL" text={MCP_ENDPOINT_URL} label="Copy URL" />
        <SecretField
          id="mcp-api-key-preview"
          label="API key preview (optional, never stored)"
          secretName="API key"
          value={apiKeyPreview}
          onChange={setApiKeyPreview}
          placeholder={DEFAULT_KEY_PLACEHOLDER}
          autoComplete="off"
          spellCheck={false}
          hint={
            <>
              Paste a newly minted key to interpolate into the snippets below, or{" "}
              <Link to="/settings/api-keys">create an API key with mcp:read scope</Link>.
            </>
          }
        />
        <CopySnippet
          heading="CLI snippet (single-quoted safe)"
          testId="mcp-cli-snippet"
          text={cliSnippet}
          label="Copy CLI"
          variant="secondary"
        />
        <CopySnippet
          heading="JSON client config"
          testId="mcp-json-snippet"
          text={jsonSnippet}
          label="Copy JSON"
          variant="secondary"
        />
      </div>

      <div className="card">
        <h3 className="card-title" style={{ marginBottom: "10px" }}>
          Exposed MCP Tools
        </h3>
        <ul className="stack" style={{ gap: "8px", listStyle: "none", margin: 0, padding: 0 }}>
          {MCP_TOOLS.map((tool) => (
            <li key={tool.name} className="stack body-copy" style={{ gap: "2px" }}>
              <code className="strong" style={{ color: "var(--fg-primary)" }}>
                {tool.name}
              </code>
              <span>{tool.desc}</span>
            </li>
          ))}
        </ul>
      </div>
    </SettingsSectionShell>
  );
}
