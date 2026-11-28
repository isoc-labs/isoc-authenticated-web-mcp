#!/usr/bin/env bash
# Restore only into a new isolated directory. Never overwrite live state.
set -euo pipefail
umask 077
[[ $# == 2 ]] || { echo 'Usage: state-restore.sh PRIVATE_BACKUP NEW_STATE' >&2; exit 2; }
src=$(realpath -e -- "$1")
dest=$(realpath -m -- "$2")
[[ -f $src/SHA256SUMS && ! -L $src/SHA256SUMS && $(stat -c '%a:%u' "$src") == "700:$(id -u)" ]] || exit 2
[[ -d $src/profiles && ! -L $src/profiles ]] || exit 2
while IFS= read -r line; do
    [[ $line =~ ^[0-9a-f]{64}[[:space:]][[:space:]](profile\.key|oauth\.sqlite(-wal|-shm)?|profiles/[0-9a-f]{64}-[0-9a-f]{64}\.profile)$ ]] || exit 2
    path=${line:66}
    [[ -f $src/$path && ! -L $src/$path && $(stat -c '%a:%u' "$src/$path") == "600:$(id -u)" ]] || exit 2
done < "$src/SHA256SUMS"
(cd "$src"; sha256sum --check --status SHA256SUMS)
bash "$(dirname "$0")/state-backup.sh" "$src" "$dest"
cmp -s "$src/SHA256SUMS" "$dest/SHA256SUMS"
echo 'Restored state matches backup manifest'
