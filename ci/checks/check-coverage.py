#!/usr/bin/env python3
"""Verify that .github/workflows/ci.yml covers every ./ci#checks.x86_64-linux attribute."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ENV_GROUPS = (
    "FAST_CHECKS",
    "PACKAGE_CHECKS",
    "SHARED_CLIENT_CHECKS",
    "TEST_CHECKS",
    "COMPAT_CHECKS",
)


def load_workflow_env(path: Path) -> dict[str, list[str]]:
    """Parse top-level env check lists (inline or folded `>-`) from ci.yml."""
    lines = path.read_text(encoding="utf-8").splitlines()
    in_env = False
    current_key: str | None = None
    raw: dict[str, list[str]] = {}

    for line in lines:
        if line.startswith("env:"):
            in_env = True
            current_key = None
            continue
        if in_env and line and not line.startswith(" "):
            break
        if not in_env:
            continue

        if current_key is not None:
            if line.startswith("    ") and line.strip():
                raw[current_key].extend(line.strip().split())
                continue
            current_key = None

        if line.startswith("  ") and not line.startswith("    ") and ":" in line:
            key, _, val = line[2:].partition(":")
            key = key.strip()
            val = val.strip()
            if key in ENV_GROUPS:
                if val == ">-":
                    raw[key] = []
                    current_key = key
                elif val:
                    raw[key] = val.split()
                else:
                    raw[key] = []

    for group in ENV_GROUPS:
        if not raw.get(group):
            raise ValueError(f"could not read {group} from {path}")
    return raw


def check_coverage(workflow_path: Path, expected: list[str]) -> list[str]:
    groups = load_workflow_env(workflow_path)
    seen: dict[str, str] = {}
    duplicates: list[str] = []
    for group in ENV_GROUPS:
        for name in groups[group]:
            if name in seen:
                duplicates.append(f"{name} (in {seen[name]} and {group})")
            else:
                seen[name] = group
    if duplicates:
        raise ValueError(f"Duplicate CI checks in {workflow_path}: {', '.join(duplicates)}")

    expected_sorted = sorted(expected)
    covered_sorted = sorted(seen.keys())
    if expected_sorted != covered_sorted:
        missing = sorted(set(expected_sorted) - set(covered_sorted))
        extra = sorted(set(covered_sorted) - set(expected_sorted))
        raise ValueError(
            "CI check coverage mismatch!\n"
            f"Missing from {workflow_path}: {missing}\n"
            f"Extra in {workflow_path}: {extra}\n"
            f"Flake checks: {json.dumps(expected_sorted)}\n"
            f"Workflow checks: {json.dumps(covered_sorted)}"
        )
    return expected_sorted


def eval_flake_checks(flake_ref: str) -> list[str]:
    out = subprocess.check_output(
        ["nix", "eval", flake_ref, "--apply", "builtins.attrNames", "--json"],
        text=True,
    )
    parsed = json.loads(out)
    if not isinstance(parsed, list) or not all(isinstance(x, str) for x in parsed):
        raise ValueError(f"Unexpected nix eval output for {flake_ref}: {out!r}")
    return parsed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workflow", type=Path, default=Path(".github/workflows/ci.yml"))
    parser.add_argument("--flake-ref", default="./ci#checks.x86_64-linux")
    parser.add_argument("--expected-json", type=str, default=None)
    parser.add_argument("--print-group", choices=ENV_GROUPS, default=None)
    args = parser.parse_args()

    if args.print_group is not None:
        groups = load_workflow_env(args.workflow)
        for item in groups[args.print_group]:
            print(item)
        return 0

    expected = (
        json.loads(args.expected_json)
        if args.expected_json is not None
        else eval_flake_checks(args.flake_ref)
    )
    try:
        covered = check_coverage(args.workflow, expected)
    except ValueError as err:
        print(str(err), file=sys.stderr)
        return 1

    print(f"All {len(covered)} checks covered.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
