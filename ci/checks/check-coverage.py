#!/usr/bin/env python3
"""Verify the Linux command inventory against every ./ci#checks.x86_64-linux attribute."""

import argparse
import json
import subprocess
from pathlib import Path

INVENTORY = Path(__file__).resolve().parents[1] / "run/linux-checks.json"
GROUPS = (
    "clippy",
    "deps",
    "executor-contracts",
    "package",
    "tests",
    "shared-client",
    "shared-client-compat",
)


def load_groups(path):
    pairs = json.loads(path.read_text(), object_pairs_hook=list)
    groups = dict(pairs)
    if len(groups) != len(pairs) or set(groups) != set(GROUPS):
        raise ValueError(f"expected one entry for each Linux check group: {GROUPS}")
    seen = {}
    for group, checks in groups.items():
        if not isinstance(checks, list) or not checks:
            raise ValueError(f"empty or malformed check group: {group}")
        for name in checks:
            if not isinstance(name, str) or not name:
                raise ValueError(f"malformed check in {group}: {name!r}")
            if name in seen:
                raise ValueError(
                    f"Duplicate CI check: {name} (in {seen[name]} and {group})"
                )
            seen[name] = group
    return groups


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=INVENTORY)
    parser.add_argument("--flake-ref", default="./ci#checks.x86_64-linux")
    parser.add_argument("--expected-json")
    parser.add_argument("--print-group", choices=GROUPS)
    args = parser.parse_args()

    try:
        groups = load_groups(args.inventory)
    except ValueError as error:
        parser.error(str(error))
    if args.print_group:
        print(*groups[args.print_group], sep="\n")
        return
    expected = json.loads(
        args.expected_json
        if args.expected_json is not None
        else subprocess.check_output(
            ["nix", "eval", args.flake_ref, "--apply", "builtins.attrNames", "--json"]
        )
    )
    if not isinstance(expected, list) or not all(
        isinstance(name, str) for name in expected
    ):
        parser.error("expected an array of flake check names")
    covered = sorted(name for checks in groups.values() for name in checks)
    if sorted(expected) != covered:
        parser.error(
            "CI check coverage mismatch!\n"
            f"Missing from {args.inventory}: {sorted(set(expected) - set(covered))}\n"
            f"Extra in {args.inventory}: {sorted(set(covered) - set(expected))}"
        )
    print(f"All {len(covered)} checks covered.")


if __name__ == "__main__":
    main()
