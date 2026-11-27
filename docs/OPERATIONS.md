# Rust service operations

## Current development acceptance
Endpoint https://browser.isoc.ooo/mcp, host dev-atlas. Candidate c43f11f runs as enabled isoc-web-development.service (debug build for owner testing). Its 24-hour limit was removed on 2026-11-28 KST; Restart=on-failure. The existing state directory and HTTPS address were retained. Two profiles survived restart, and the real ChatGPT MCP authenticated search/fetch succeeded without another login. The release build of that revision and its CI passed. Two independent encrypted profiles were observed; preserve them. This is not a production service.

## Configuration and deployment
The binary listens on loopback only. The dedicated Nginx vhost terminates verified public TLS; never expose the backend port. Exact Host, configured callback and site origin policy apply. Use a non-root service user and private state. Inactive persistent unit and environment examples are under deploy/. Nginx example is config/nginx-rust-staging.example.conf. Do not install or enable the persistent unit or change public ingress until the approved candidate and cutover are ready.

## Health
GET /health must report engine rust-http and status ok. Unauthenticated MCP requests return 401 with OAuth resource metadata. Confirm the five tools through the synthetic HTTPS protocol smoke and actual authorized client. Existing unrelated virtual hosts must continue to return their baseline status. Do not log request bodies, tokens, grant links, email addresses or website documents.

## State, backup and rollback
One private state directory holds OAuth SQLite (including any WAL/SHM files), profile.key and encrypted profiles/. Keep its directory mode 0700 and sensitive files 0600. Backup is offline after clean service stop; preserve the whole state and its original subjects. Never copy a profile to a different connection or site. Backup and restore must be tested with synthetic state, verified integrity and a distinct restore destination before the real cutover. The old Python backup format is incompatible with Rust. Dedicated Rust backup/restore implementation is pending; do not use the old Python command on Rust state.

Deploy an immutable release binary and record its Git SHA and digest. Preserve previous binary/config and offline state backup; check new instance against same URL, verify health and actual authenticated clients. If health or session retention fails, roll back to the previous known-good binary and configuration. Never overwrite live state with an unverified snapshot. Exact steps and release acceptance evidence must be recorded before production transition.
