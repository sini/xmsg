#!/usr/bin/env python3
"""Tests for ci/checks/check-coverage.py against synthetic target trees."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT = Path(__file__).with_name("check-coverage.py")
SPEC = importlib.util.spec_from_file_location("check_coverage", SCRIPT)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def main() -> int:
    repo_wf = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml"
    base_text = repo_wf.read_text(encoding="utf-8")
    base_groups = MOD.load_workflow_env(repo_wf)
    all_base = sorted(name for group in MOD.ENV_GROUPS for name in base_groups[group])

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        wf_file = root / ".github" / "workflows" / "ci.yml"
        wf_file.parent.mkdir(parents=True, exist_ok=True)

        # Control 1: candidate adds a new nix check AND lists it in target ci.yml -> PASS
        wf_file.write_text(
            base_text.replace("    treefmt-tree-root\n", "    treefmt-tree-root\n    synthetic-new-check\n", 1),
            encoding="utf-8",
        )
        expected_added = sorted([*all_base, "synthetic-new-check"])
        res_pass = subprocess.run(
            [sys.executable, str(SCRIPT), "--workflow", str(wf_file), "--expected-json", json.dumps(expected_added)],
            capture_output=True,
            text=True,
        )
        assert res_pass.returncode == 0, f"Expected pass when new check is listed, got {res_pass.returncode}: {res_pass.stderr}"
        assert f"All {len(expected_added)} checks covered." in res_pass.stdout

        # Control 2: candidate adds a new nix check but FORGETS to list it -> FAIL
        wf_file.write_text(base_text, encoding="utf-8")
        res_fail = subprocess.run(
            [sys.executable, str(SCRIPT), "--workflow", str(wf_file), "--expected-json", json.dumps(expected_added)],
            capture_output=True,
            text=True,
        )
        assert res_fail.returncode != 0, "Expected failure when new check is omitted from target ci.yml"
        assert "CI check coverage mismatch!" in res_fail.stderr
        assert "synthetic-new-check" in res_fail.stderr

        # Control 3: --print-group emits the target tree's list in order
        res_group = subprocess.run(
            [sys.executable, str(SCRIPT), "--workflow", str(wf_file), "--print-group", "TEST_CHECKS"],
            capture_output=True,
            text=True,
            check=True,
        )
        assert res_group.stdout.splitlines() == base_groups["TEST_CHECKS"]

    print("check-coverage-tests: all 3 controls passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
