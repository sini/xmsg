#!/usr/bin/env python3
"""Record a lightweight receipt for an ordinary test suite that was already run.

Never executes tests itself; captures the immutable tree, base, test selection,
evaluator, lock/config digests, and observed result into a JSON receipt.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def git_rev_parse(repo: Path, rev: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(repo), "rev-parse", rev], text=True
    ).strip()


def sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_receipt(
    repo: Path,
    *,
    head: str,
    base: str,
    selection: str,
    evaluator: str,
    config: dict[str, str],
    result: str,
    exit_code: int,
) -> dict[str, object]:
    head_sha = git_rev_parse(repo, head)
    tree_sha = git_rev_parse(repo, f"{head_sha}^{{tree}}")
    base_sha = git_rev_parse(repo, base)
    return {
        "schema": "xmsg.ordinary-receipt.v1",
        "head": head_sha,
        "tree": tree_sha,
        "base": base_sha,
        "selection": selection,
        "evaluator": evaluator,
        "locks": {
            "Cargo.lock": sha256_file(repo / "Cargo.lock"),
            "ci/flake.lock": sha256_file(repo / "ci/flake.lock"),
        },
        "config": config,
        "result": result,
        "exit_code": exit_code,
        "recorded_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def parse_kv(items: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise ValueError(f"--config expects KEY=VALUE, got: {item!r}")
        k, v = item.split("=", 1)
        out[k] = v
    return out


def self_test() -> None:
    repo = Path(__file__).resolve().parent.parent
    receipt = build_receipt(
        repo,
        head="HEAD",
        base="HEAD",
        selection="ci#checks.x86_64-linux.tests",
        evaluator="self-test",
        config={"cap": "12G"},
        result="PASS",
        exit_code=0,
    )
    assert receipt["schema"] == "xmsg.ordinary-receipt.v1"
    assert len(str(receipt["head"])) == 40
    assert len(str(receipt["tree"])) == 40
    assert receipt["locks"]["Cargo.lock"] is not None
    assert receipt["locks"]["ci/flake.lock"] is not None
    assert receipt["result"] == "PASS"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--base", default="HEAD")
    parser.add_argument("--selection", default="")
    parser.add_argument("--evaluator", default="")
    parser.add_argument("--config", action="append", default=[], help="KEY=VALUE")
    parser.add_argument("--result", choices=["PASS", "FAIL"], default="PASS")
    parser.add_argument("--exit-code", type=int, default=0)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        self_test()
        print("ordinary-receipt: self-test PASS")
        return 0

    if not args.selection or not args.evaluator:
        parser.error("--selection and --evaluator are required unless --self-test is set")

    receipt = build_receipt(
        args.repo,
        head=args.head,
        base=args.base,
        selection=args.selection,
        evaluator=args.evaluator,
        config=parse_kv(args.config),
        result=args.result,
        exit_code=args.exit_code,
    )
    payload = json.dumps(receipt, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload)
    else:
        sys.stdout.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
