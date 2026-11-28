# Rust migration

The approved architecture is HTTP-only. The old Python prototype and its tests are temporary migration references, not runtime dependencies. No server-side browser, browser worker, external identity provider or fallback is in scope.

Actual ChatGPT and Claude connections, Stellar Cyber OTP and search/fetch succeeded on c43f11f. Native and Engineering System CI and the optimized build passed for that revision. The bounded read queue is introduced by 319088c; the ef64baf workspace tests, Clippy and release build plus isolated release smoke passed. A 20-session synthetic HTTPS read workload also passed. Rust backup/restore now implemented and synthetic restore verified; commands registered, final CI pending. The live development binary remains c43f11f.

Remove displaced source, tests and dependency files only after equivalent in-scope Rust verification, including backup/restore and remaining integration checks. Do not mark missing tests as passed. Historical decisions are preserved in Git; do not revive retired prototypes.
