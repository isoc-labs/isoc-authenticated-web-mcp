# Multi-client MCP OAuth connection guide — development candidate

Endpoint after a separately approved deployment: `https://browser.isoc.ooo/mcp`.
Do not infer that the currently deployed endpoint has the new OAuth features.
Active development-only acceptance endpoint: `https://browser-dev.isoc.ooo/mcp` (separate state; do not replace the production connector).

| Client | Candidate setup | Qualification |
|---|---|---|
| ChatGPT | Add the remote MCP URL as a custom connector; approve in browser. | Prior release only; retest candidate. |
| Claude | Add the URL as a custom connector; approve in browser. | Prior release only; retest candidate. |
| Claude Code | `claude mcp add --transport http isoc-web <MCP_URL>`, then authenticate in `/mcp`. | 2.1.332: actual CLI OAuth login and MCP Connected against the isolated fixture and public development HTTPS endpoint. |
| Codex | `codex mcp add isoc-web --url <MCP_URL>`, then `codex mcp login isoc-web` if needed. | 0.172.0: actual CLI CIMD and DCR OAuth login against public development HTTPS; local logout passed with test-only file credential store. Tool invocation pending. |
| Cursor | Add remote MCP URL in MCP settings. | Exact mixed Cursor web/native registration policy tested; actual client pending. |
| VS Code | Add HTTP server with `type: http` and `url: <MCP_URL>` in MCP configuration. | Public CIMD metadata and registered callbacks accepted; actual IDE pending. |
| Gemini CLI | Configure an MCP server with `httpUrl: <MCP_URL>`; use `/mcp auth isoc-web` when needed. | 0.71.1: actual configuration added; untrusted-workspace policy disabled connection. OAuth pending in an authorized workspace. |
| MCP Inspector | Select Streamable HTTP and enter MCP URL; use its OAuth flow. | 2.17.0: actual mcpdo CLI OAuth, tools/list and auth_status against isolated fixture and public development HTTPS. |

The server supports DCR, configured public client IDs, and public-client CIMD with S256 PKCE. It does not support every client authentication method, arbitrary HTTP redirects, wildcard callback domains or arbitrary CIMD URL syntax. See [OAuth integration](OAUTH_INTEGRATION.md) for the precise profile. Client versions and host UI may change; consult the vendor documentation.

After OAuth consent, call `auth_status`; for a site that requires login, use `authenticate` and open its private handoff link. Enter credentials only on the intended website authentication flow, never in chat. Verify search and fetch, refresh/reconnect, isolation, and logout/revocation. Do not expose tokens or authorization codes.

For a registration rejection, check the entire redirect URI array, application type, token endpoint authentication method and exact resource. Native loopback registration may omit the port or supply a nonzero port; only the port may change during authorization. Token exchange requires the exact authorization redirect. An unrecognized HTTPS callback needs review and an operator-approved exact policy entry or pre-registration. Do not disable PKCE or validation.

Local browser fixture (optional test dependency, not runtime dependency):
`cargo build -p isoc-server --locked` then
`python scripts/test-native-browser-oauth.py --binary target/debug/isoc-server`
with Playwright Chromium installed. The fixture uses an isolated state directory and loopback TLS proxy, not the live service. Actual browser callback/PKCE/MCP tools/revoke: localhost, IPv4, IPv6, pre-registered IPv4. Separate actual-client tests at source fcb7e68 qualified Claude Code login/Connected, Codex CIMD and DCR login, and Inspector login/tools/list/auth_status. Public metadata transport for VS Code, Claude Code and Codex passed; these are not hosted-client or real website authentication acceptance.

Vendor references: [Claude Code](https://code.claude.com/docs/en/mcp), [Codex](https://learn.chatgpt.com/docs/extend/mcp), [Cursor](https://cursor.com/docs/mcp), [VS Code](https://code.visualstudio.com/docs/agents/reference/mcp-configuration), [Gemini CLI](https://geminicli.com/docs/tools/mcp-server/), [MCP Inspector](https://github.com/modelcontextprotocol/inspector).
