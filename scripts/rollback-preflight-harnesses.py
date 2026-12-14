#!/usr/bin/env python3
"""Rollback preflight: carry persisted CLI harness revocations into --harnesses-file.

Runbook order:
  1. Stop/quiesce the current xmsg daemon (revocation writer) before running this
     script so no revocation can be committed after the SQLite snapshot.
  2. For read-only declarative configs (e.g. under /nix/store), pass --output
     pointing to a writable private copy rather than mutating the Nix store.
  3. Start the older daemon only with the resulting --harnesses-file, or omit
     --harnesses-file if this preflight exits non-zero.
"""
import argparse
import json
import os
import sqlite3
import sys
import tempfile


def is_nix_store_path(path: str) -> bool:
    abs_path = os.path.abspath(path)
    real_path = os.path.realpath(path)
    return abs_path.startswith("/nix/store/") or real_path.startswith("/nix/store/")


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Export persisted revoked_harnesses rows into a harnesses JSON file. "
            "Stop/quiesce the current daemon first; use --output for read-only configs."
        )
    )
    parser.add_argument("--db", required=True, help="Path to xmsg.db")
    parser.add_argument("--harnesses-file", required=True, help="Path to source harnesses JSON file")
    parser.add_argument(
        "--output",
        help="Writable output path (required when --harnesses-file is under /nix/store or read-only)",
    )
    args = parser.parse_args()

    out_path = args.output or args.harnesses_file
    if is_nix_store_path(out_path):
        print(
            f"error: refusing to write under /nix/store ({out_path}); pass --output with a writable private copy",
            file=sys.stderr,
        )
        return 1

    if not os.path.exists(args.db):
        print(f"error: database not found: {args.db}", file=sys.stderr)
        return 1

    conn = sqlite3.connect(f"file:{os.path.abspath(args.db)}?mode=ro", uri=True)
    try:
        has_table = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='revoked_harnesses'"
        ).fetchone()
        if not has_table:
            print("error: revoked_harnesses table absent in database", file=sys.stderr)
            return 1
        db_revoked = [
            row[0]
            for row in conn.execute("SELECT name FROM revoked_harnesses ORDER BY name")
        ]
    finally:
        conn.close()

    with open(args.harnesses_file, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        print("error: harnesses file root must be a JSON object", file=sys.stderr)
        return 1

    existing = data.get("revoked_harnesses", [])
    if not isinstance(existing, list) or not all(isinstance(x, str) for x in existing):
        print("error: revoked_harnesses must be a list of strings", file=sys.stderr)
        return 1

    merged = sorted(set(existing) | set(db_revoked))
    if out_path == args.harnesses_file and merged == existing and "revoked_harnesses" in data:
        print(f"ok: {len(merged)} revoked harness(es) already carried in {out_path}")
        return 0

    data["revoked_harnesses"] = merged
    mode = os.stat(args.harnesses_file).st_mode & 0o600
    if mode == 0:
        mode = 0o600
    parent = os.path.dirname(os.path.abspath(out_path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".harnesses-preflight-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(data, out, indent=2)
            out.write("\n")
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, out_path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise

    print(f"ok: exported {len(merged)} revoked harness(es) into {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
