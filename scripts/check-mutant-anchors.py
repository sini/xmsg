#!/usr/bin/env python3
"""Run every source mutant inventory's no-build anchor check."""

import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
checks = [(script,) for script in sorted((root / "scripts").glob("*-mutants.py"))]
checks += [
    (root / "extensions/executor/scripts/control_faults.py",),
    (root / "tests/enroll_hub_mutants.py",),
    (root / "tests/enroll_mutants.py", "--cases", root / "tests/enroll_mutants.json"),
    (root / "tests/enroll_mutants.py", "--cases", root / "tests/e2e_mutants.json"),
    (root / "tests/enroll_mutants.py", "--cases", root / "tests/session_control_mutants.json"),
    (root / "tests/claude_install_mutants.py", "--manifest", root / "tests/claude_install_mutants.json"),
    (root / "tests/claude_install_mutants.py", "--manifest", root / "tests/claude_install_review_mutants.json"),
]
results = [
    subprocess.run([sys.executable, *command, "--check-anchors"], cwd=root, check=False)
    for command in checks
]
sys.exit(int(any(result.returncode for result in results)))
