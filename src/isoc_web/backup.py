"""Offline local development backup; contains sensitive key material."""
import os
import re
import sys
from pathlib import Path
import shutil


def backup(source: Path, destination: Path):
    if source.is_symlink() or not source.is_dir() or source.stat().st_mode & 0o077:
        raise ValueError('source must be a private directory')
    source = source.resolve()
    if destination.is_symlink() or destination.exists() or destination.resolve().is_relative_to(source):
        raise ValueError('destination must be new and outside source')
    if any((source/f'identities.sqlite{x}').exists() for x in ('-wal','-shm','-journal')):
        raise ValueError('stop the service before backing up state')
    files=[source/'profile.key',source/'identities.sqlite']
    files+=sorted(p for p in source.iterdir() if re.fullmatch(r'[0-9a-f]{32}-[0-9a-f]{64}\.profile',p.name))
    if any(p.is_symlink() or not p.is_file() or p.stat().st_mode & 0o077 for p in files):
        raise ValueError('invalid or non-private state file')
    destination.mkdir(mode=0o700,exist_ok=False)
    for p in files:
        fd=os.open(destination/p.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as out,p.open('rb') as inp:
            shutil.copyfileobj(inp,out)
            out.flush();os.fsync(out.fileno())

if __name__=='__main__':
    if len(sys.argv)!=3:raise SystemExit('usage: python -m isoc_web.backup STOPPED_PRIVATE_STATE NEW_PRIVATE_BACKUP')
    backup(Path(sys.argv[1]),Path(sys.argv[2]))
