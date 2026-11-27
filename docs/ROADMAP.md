# Roadmap / active development packet
Implementer: CHATGPT_CHAT. Development host: DEV DR Atlas (dev-atlas). Local repository /home/aella/isoc-authenticated-web-mcp, main. Intended private GitHub: isoc-labs/isoc-authenticated-web-mcp (404, current GitHub tool does not expose create_repository). No production change authorized by this packet.
- [x] P0 local MCP/identity/profile/search/login handoff prototype + synthetic E2E, pinned dependencies and local encrypted profile backup/restore.
- [ ] P1 worker trust boundary: separate sandboxed Chromium process implemented and synthetic tested; remaining independently enforced network egress, per-identity OS sandbox, resource quotas and expiry cleanup, generic document search/real-site navigation and login UX.
- [ ] P2 zero-manual-registration OAuth, token lifecycle/revocation, HTTPS and real client compatibility.
- [ ] P3 authorized Stellar Cyber OTP and second-site search, restart/expiry/re-auth, actual ChatGPT/Claude/Gemini as supported.
- [ ] P4 security audit, real user acceptance, owner-approved production deployment.

Next Action: establish private origin when creation is available; implement P1 egress isolation in an isolated dev worker with no global firewall/permission modifications. Unprivileged user/network namespace and Chromium sandbox launch succeeded on dev-atlas; Docker/Podman/slirp4netns/pasta not present. Do not open public endpoint or use real credentials until isolation is proven. Synthetic test app is deliberately limited to a single loopback fixture. Plan generic supported-site navigation/search without scraping bypass or sharing credentials. No real website or public client PASS yet. No manual user registry; stable automatically provisioned OAuth subject only.

Evidence: local synthetic SDK + actual Chromium integration and 9 targeted unit tests PASS at product-code revision 237cf038b444172a7441ae060af08df9223a9372; managed baseline upgraded to 58c2aef219f30a3da8ab75a2f14b2578507d81f9 with canonical upgrade tool. No external GitHub CI, production or named user gate PASS.
