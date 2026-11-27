#!/usr/bin/env bash
# Rust core quality gate. Needs only rustup and a C toolchain; no Python, no browser.
set -euo pipefail
cd "$(dirname "$0")/../.."
bash scripts/ci/rust-toolchain.sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --release --locked
