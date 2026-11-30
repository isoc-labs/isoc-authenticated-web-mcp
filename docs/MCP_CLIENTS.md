# Multi-client MCP OAuth connection guide

Production MCP URL: `https://browser.isoc.ooo/mcp`. The OAuth compatibility update is live as of 2026-11-30. No separate ISOC account, client secret or API key is needed. Use your existing AI account and your own Stellar Cyber documentation access.

| Supported client | Setup | Verified client |
|---|---|---|
| ChatGPT | Add custom remote MCP server; approve in browser. | Hosted web |
| Claude | Add custom connector by URL; approve in browser. | Hosted web |
| Claude Code | `claude mcp add --transport http isoc-web https://browser.isoc.ooo/mcp`; run `/mcp` and authenticate. | 2.1.332 |
| Codex | `codex mcp add isoc-web --url https://browser.isoc.ooo/mcp`; run `codex mcp login isoc-web` if needed. | 0.172.0 |

## First use

Approve the OAuth connection in your normal browser, then ask the AI to use ISOC Web MCP to search Stellar Cyber documentation. If sign-in is required, open the link returned by authenticate and enter your email/verification code only in the browser. Return to the same AI connection and retry your question. Each connection has its own site session; a valid session persists across chats. For ChatGPT and Claude, the same configured account can also use the connector on mobile where supported.

If the MCP server is already registered, retry authentication first; do not remove a working connection. The server accepts variable native loopback ports and validates the exact authorized callback during token exchange. If a failure persists, report the client version and error, never credentials or tokens. See [OAuth integration](OAUTH_INTEGRATION.md) for supported registration methods and restrictions.

## Qualification and scope

The four clients passed scoped actual-client authentication, search/fetch, original PNG/PDF retrieval and logout/reauthentication on runtime source 70dfaff (same binary as production). File handling depends on the client and local environment. After production deployment, an existing ChatGPT connection retained authentication and searched/fetched successfully. Public production CIMD and callback/consent preflight passed for ChatGPT, Claude Code and Codex; these preflight checks did not create new production user sessions. Cursor, VS Code and Gemini are not part of the verified client support matrix; MCP Inspector is a supplemental diagnostic client. Formal whole-product acceptance remains separate. Development-only endpoint: `https://browser-dev.isoc.ooo/mcp`; do not replace production connections with it.

Vendor references: [Claude Code](https://code.claude.com/docs/en/mcp), [Codex](https://learn.chatgpt.com/docs/extend/mcp), [Cursor](https://cursor.com/docs/mcp), [VS Code](https://code.visualstudio.com/docs/agents/reference/mcp-configuration), [Gemini CLI](https://geminicli.com/docs/tools/mcp-server/), [MCP Inspector](https://github.com/modelcontextprotocol/inspector).
