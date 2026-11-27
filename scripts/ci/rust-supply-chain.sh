#!/usr/bin/env bash
# Rust dependency gate: advisories, yanked crates, licences, bans and sources.
# cargo-deny and cargo-audit are downloaded as pinned release binaries and verified against
# SHA-256 digests recorded here (computed independently of the release page), instead of
# compiling them on every run.
set -euo pipefail
cd "$(dirname "$0")/../.."
[[ $(uname -m) == x86_64 && $(uname -s) == Linux ]] || { echo "x86_64 Linux required" >&2; exit 1; }

bash scripts/ci/rust-toolchain.sh
bin=${RUNNER_TEMP:-/tmp}/isoc-rust-tools
mkdir -p "$bin"

fetch() { # name url sha256 member
  local name=$1 url=$2 sha=$3 member=$4
  curl --fail --silent --show-error --location --retry 3 --output "$bin/$name.tgz" "$url"
  echo "$sha  $bin/$name.tgz" | sha256sum --check --strict -
  tar -xzf "$bin/$name.tgz" -C "$bin" --strip-components=1 "$member"
}

fetch cargo-deny \
  https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.1/cargo-deny-0.22.1-x86_64-unknown-linux-musl.tar.gz \
  13f7e825e9cb811c2f8de63f29b0f45851dfb53004029f0f2501af524728364d \
  cargo-deny-0.22.1-x86_64-unknown-linux-musl/cargo-deny
fetch cargo-audit \
  https://github.com/rustsec/rustsec/releases/download/cargo-audit/v0.23.0/cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz \
  4f01c74ed84b2dffd0b1d37012a62cdf2a92c96e25bdf8eec7fcc0d4d3eb7811 \
  cargo-audit-x86_64-unknown-linux-musl-v0.23.0/cargo-audit
chmod +x "$bin/cargo-deny" "$bin/cargo-audit"
export PATH="$bin:$PATH"

cargo-deny --version
cargo-audit --version
cargo-deny --locked check
cargo-audit audit --deny warnings
