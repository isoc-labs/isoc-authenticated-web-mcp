#!/usr/bin/env bash
# Install the exact Rust toolchain pinned in rust-toolchain.toml (minimal profile).
set -euo pipefail
cd "$(dirname "$0")/../.."
channel=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)
[[ -n $channel ]] || { echo "no channel in rust-toolchain.toml" >&2; exit 1; }
rustup toolchain install "$channel" --profile minimal --component rustfmt --component clippy
cargo --version
rustc --version
