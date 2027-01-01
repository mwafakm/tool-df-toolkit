#!/usr/bin/env python3
"""DF Toolkit — small, dependency-free digital forensics helpers.

Commands:
  hash      Compute cryptographic hashes of a file (integrity / chain of custody).
  metadata  Show file metadata: size, timestamps, type guess, permissions.
  timeline  Walk a directory and emit a sorted file-activity timeline (JSON/CSV).

Standard library only. Read-only: nothing here modifies the evidence it reads.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import mimetypes
import os
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path

CHUNK = 1024 * 1024
ALGORITHMS = ("md5", "sha1", "sha256", "sha512")


def hash_file(path: Path, algorithms=ALGORITHMS) -> dict:
    """Return {algorithm: hexdigest} for *path*, reading it exactly once."""
    hashers = {name: hashlib.new(name) for name in algorithms}
    with path.open("rb") as fh:
        while chunk := fh.read(CHUNK):
            for h in hashers.values():
                h.update(chunk)
    return {name: h.hexdigest() for name, h in hashers.items()}


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def file_metadata(path: Path) -> dict:
    st = path.stat()
    mime, _ = mimetypes.guess_type(path.name)
    return {
        "path": str(path),
        "name": path.name,
        "size_bytes": st.st_size,
        "mime_guess": mime or "unknown",
        "permissions": stat.filemode(st.st_mode),
        "created_utc": _iso(st.st_ctime),
        "modified_utc": _iso(st.st_mtime),
        "accessed_utc": _iso(st.st_atime),
    }


def build_timeline(root: Path) -> list[dict]:
    """One row per file under *root*, sorted by modification time (UTC)."""
    rows = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            p = Path(dirpath) / name
            try:
                st = p.stat()
            except OSError:
                continue
            rows.append({
                "modified_utc": _iso(st.st_mtime),
                "created_utc": _iso(st.st_ctime),
                "size_bytes": st.st_size,
                "path": str(p.relative_to(root)),
            })
    rows.sort(key=lambda r: (r["modified_utc"], r["path"]))
    return rows


def timeline_csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf, fieldnames=["modified_utc", "created_utc", "size_bytes", "path"])
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="df-toolkit", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_hash = sub.add_parser("hash", help="hash a file for integrity verification")
    p_hash.add_argument("file")
    p_hash.add_argument("--algo", choices=ALGORITHMS,
                        help="single algorithm (default: all)")

    p_meta = sub.add_parser("metadata", help="show file metadata as JSON")
    p_meta.add_argument("file")

    p_time = sub.add_parser("timeline", help="build a file-activity timeline")
    p_time.add_argument("directory")
    p_time.add_argument("--format", choices=("json", "csv"), default="json")

    args = parser.parse_args(argv)

    if args.command == "hash":
        path = Path(args.file)
        if not path.is_file():
            print(f"error: not a file: {path}", file=sys.stderr)
            return 2
        algos = (args.algo,) if args.algo else ALGORITHMS
        for name, digest in hash_file(path, algos).items():
            print(f"{name:7} {digest}  {path}")
        return 0

    if args.command == "metadata":
        path = Path(args.file)
        if not path.is_file():
            print(f"error: not a file: {path}", file=sys.stderr)
            return 2
        print(json.dumps(file_metadata(path), indent=2))
        return 0

    if args.command == "timeline":
        root = Path(args.directory)
        if not root.is_dir():
            print(f"error: not a directory: {root}", file=sys.stderr)
            return 2
        rows = build_timeline(root)
        if args.format == "csv":
            print(timeline_csv(rows), end="")
        else:
            print(json.dumps(rows, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
