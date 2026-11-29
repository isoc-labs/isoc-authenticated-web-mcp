#!/usr/bin/env python3
"""Client-side original file materialization. No network or credentials."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tempfile

MAX_FILE = 16 * 1024 * 1024

def digest(data):
    return hashlib.sha256(data).hexdigest()

def materialize(records, destination, base):
    if not isinstance(records, list) or not 1 <= len(records) <= 32:
        raise ValueError("expected 1–32 chunk records")
    first = records[0]["metadata"]
    identity = ("url", "filename", "mime_type", "total_bytes", "sha256", "revision")
    total = first["total_bytes"]
    if type(total) is not int or not 0 < total <= MAX_FILE:
        raise ValueError("invalid total_bytes")
    if first["revision"] != first["sha256"]:
        raise ValueError("revision mismatch")
    ordered = sorted(records, key=lambda r: r["metadata"]["offset"])
    offset = 0
    whole = bytearray()
    for record in ordered:
        meta = record["metadata"]
        if (meta["status"] != "ok" or meta["content_kind"] != "file"
                or meta["offset_unit"] != "bytes"
                or any(meta[k] != first[k] for k in identity)):
            raise ValueError("mixed or invalid file metadata")
        length = meta["chunk_bytes"]
        if (type(meta["offset"]) is not int or meta["offset"] != offset
                or type(length) is not int or not 0 < length <= 524288
                or offset + length > total):
            raise ValueError("gap, overlap, or invalid chunk size")
        with (base / record["path"]).open("rb") as stream:
            data = stream.read(length + 1)
        if len(data) != length or digest(data) != meta["chunk_sha256"]:
            raise ValueError("chunk size or SHA-256 mismatch")
        offset += length
        if meta["next_offset"] != (offset if offset < total else None):
            raise ValueError("invalid continuation")
        whole.extend(data)
    if offset != total or digest(whole) != first["sha256"]:
        raise ValueError("incomplete file or final SHA-256 mismatch")
    # Publish only verified bytes; never overwrite an existing destination.
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        verified = Path(tmp) / "verified"
        with verified.open("xb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(whole)
        os.link(verified, destination)
    return {"status": "PASS", "path": str(destination), "bytes": total,
            "sha256": first["sha256"], "mime_type": first["mime_type"]}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="JSON list of {metadata, path} records")
    parser.add_argument("output", type=Path, help="new local output path")
    args = parser.parse_args()
    try:
        records = json.loads(args.manifest.read_text())
        print(json.dumps(materialize(records, args.output, args.manifest.parent)))
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(1, f"Materialization failed: {error}\n")

if __name__ == "__main__":
    main()
