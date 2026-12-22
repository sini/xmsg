#!/usr/bin/env python3
"""Check inventory drift against synthetic target trees."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT = Path(__file__).with_name("check-coverage.py")
INVENTORY = SCRIPT.resolve().parents[1] / "run/linux-checks.json"


def main():
    groups = json.loads(INVENTORY.read_text())
    expected = [name for group in groups.values() for name in group]
    expected.append("synthetic-new-check")
    with tempfile.TemporaryDirectory() as tmp:
        inventory = Path(tmp) / "inventory.json"

        def check(*args):
            inventory.write_text(json.dumps(groups))
            return subprocess.run(
                [sys.executable, str(SCRIPT), "--inventory", str(inventory), *args],
                capture_output=True,
                text=True,
            )

        options = ["--expected-json", json.dumps(expected)]
        omitted = check(*options)
        assert omitted.returncode and "CI check coverage mismatch!" in omitted.stderr
        assert "synthetic-new-check" in omitted.stderr
        groups["deps"].append("synthetic-new-check")
        listed = check(*options)
        assert listed.returncode == 0, listed.stderr
        assert f"All {len(expected)} checks covered." in listed.stdout
        order = check("--print-group", "deps")
        assert order.returncode == 0 and order.stdout.splitlines() == groups["deps"]
        groups["tests"].append("synthetic-new-check")
        duplicate = check(*options)
        assert duplicate.returncode and "Duplicate CI check" in duplicate.stderr
        groups["tests"].pop()
        groups["package"].append("orphan")
        extra = check(*options)
        assert (
            extra.returncode and "orphan" in extra.stderr and "Extra in" in extra.stderr
        )
        groups["tests"].clear()
        empty = check(*options)
        assert empty.returncode and "empty or malformed check group" in empty.stderr

    print("check-coverage-tests: all 6 controls passed")


if __name__ == "__main__":
    main()
