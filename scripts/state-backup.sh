#!/usr/bin/env bash
# Offline local backup only. Never print sensitive file contents.
set -euo pipefail
umask 077
[[ $# == 2 ]] || { echo 'Usage: state-backup.sh STOPPED_STATE NEW_BACKUP' >&2; exit 2; }
src=$(realpath -e -- "$1")
dest=$(realpath -m -- "$2")
[[ -d $src && ! -L $1 && ! -e $dest && ! -L $2 && $dest != "$src" && $dest != "$src/"* ]] || exit 2
[[ $(stat -c '%a:%u' "$src") == "700:$(id -u)" ]] || exit 2
# Require a lock created by the new service. Older candidates must be stopped
# and migrated to the new locking contract before using this tool.
[[ -f $src/.state.lock && ! -L $src/.state.lock && $(stat -c '%a:%u' "$src/.state.lock") == "600:$(id -u)" ]] || exit 2
exec 9<>"$src/.state.lock"
flock -n 9 || { echo 'Service state is in use' >&2; exit 3; }
for f in profile.key oauth.sqlite; do
    [[ -f $src/$f && ! -L $src/$f && $(stat -c '%a:%u' "$src/$f") == "600:$(id -u)" ]] || exit 2
done
[[ -d $src/profiles && ! -L $src/profiles && $(stat -c '%a:%u' "$src/profiles") == "700:$(id -u)" ]] || exit 2
[[ $(find "$src/profiles" -mindepth 1 -maxdepth 1 ! -type f -print | wc -l) == 0 ]] || exit 2
shopt -s nullglob
files=(profile.key oauth.sqlite)
for f in oauth.sqlite-wal oauth.sqlite-shm; do
    if [[ -e $src/$f || -L $src/$f ]]; then
        [[ -f $src/$f && ! -L $src/$f && $(stat -c '%a:%u' "$src/$f") == "600:$(id -u)" ]] || exit 2
        files+=("$f")
    fi
done
for f in "$src"/profiles/*; do
    name=${f##*/}
    [[ $name =~ ^[0-9a-f]{64}-[0-9a-f]{64}\.profile$ && $(stat -c '%a:%u' "$f") == "600:$(id -u)" ]] || exit 2
    files+=("profiles/$name")
done
mkdir -m 700 -- "$dest"
mkdir -m 700 -- "$dest/profiles"
for f in "${files[@]}"; do
    install -m 600 -- "$src/$f" "$dest/$f"
done
: > "$dest/.state.lock"
(cd "$dest"; sha256sum -- "${files[@]}" > SHA256SUMS; sha256sum --check --status SHA256SUMS)
sync -f "$dest"
echo "Private state copy verified: ${#files[@]} files"
