# Rust migration

The approved architecture is HTTP-only. The old Python prototype and its tests are temporary migration references, not runtime dependencies. No server-side browser, browser worker, external identity provider or fallback is in scope.

Actual ChatGPT and Claude connections, Stellar Cyber OTP and search/fetch succeeded on c43f11f. Native and Engineering System CI and the optimized build passed for that revision. The bounded read queue is introduced by 319088c; qualify that candidate before deployment.

Remove displaced source, tests and dependency files only after equivalent in-scope Rust verification, including backup/restore and remaining integration checks. Do not mark missing tests as passed. Historical decisions are preserved in Git; do not revive retired prototypes.
