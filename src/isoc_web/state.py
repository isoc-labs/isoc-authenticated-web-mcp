import hashlib
import json
import os
import re
import secrets
import sqlite3
import tempfile
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken


class State:
    def __init__(self, root: Path):
        self.root = root
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if root.is_symlink() or root.stat().st_mode & 0o077:
            raise ValueError("state directory must be private")
        keypath = root / "profile.key"
        try:
            fd = os.open(keypath, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "wb") as f:
                f.write(Fernet.generate_key())
        if keypath.is_symlink() or keypath.stat().st_mode & 0o077:
            raise ValueError("profile key must be private")
        self.crypto = Fernet(keypath.read_bytes())
        dbpath = root / "identities.sqlite"
        fd = os.open(dbpath, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        if dbpath.stat().st_mode & 0o077:
            raise ValueError("identity database must be private")
        self.db = sqlite3.connect(dbpath)
        self.db.execute("CREATE TABLE IF NOT EXISTS identities (digest TEXT PRIMARY KEY, subject TEXT UNIQUE NOT NULL)")
        self.db.commit()

    @staticmethod
    def digest(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def provision(self) -> str:
        token = secrets.token_urlsafe(32)
        self.db.execute("INSERT INTO identities VALUES (?, ?)", (self.digest(token), secrets.token_hex(16)))
        self.db.commit()
        return token

    def subject(self, token: str) -> str | None:
        if len(token) > 256:
            return None
        row = self.db.execute("SELECT subject FROM identities WHERE digest = ?", (self.digest(token),)).fetchone()
        return row[0] if row else None

    def path(self, subject: str, origin: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{32}", subject):
            raise ValueError("invalid subject")
        return self.root / f"{subject}-{self.digest(origin)}.profile"

    def save(self, subject: str, origin: str, storage: dict):
        target = self.path(subject, origin)
        value = self.crypto.encrypt(json.dumps({"subject": subject, "origin": origin, "storage": storage}).encode())
        fd, temp = tempfile.mkstemp(dir=self.root)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(value)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp, target)
        finally:
            if os.path.exists(temp):
                os.unlink(temp)

    def load(self, subject: str, origin: str) -> dict | None:
        try:
            raw = self.path(subject, origin).read_bytes()
        except FileNotFoundError:
            return None
        try:
            v = json.loads(self.crypto.decrypt(raw))
        except (InvalidToken, ValueError) as exc:
            raise ValueError("invalid encrypted profile") from exc
        if v.get("subject") != subject or v.get("origin") != origin or not isinstance(v.get("storage"), dict):
            raise ValueError("profile identity mismatch")
        return v["storage"]

    def delete(self, subject: str, origin: str):
        self.path(subject, origin).unlink(missing_ok=True)

    def close(self):
        self.db.close()
