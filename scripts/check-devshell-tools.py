#!/usr/bin/env python3
"""Verify that every host tool invoked by self-hosted-routable `nix develop` steps resolves."""

from __future__ import annotations

import shutil
import sys

# Enumerated from .github/workflows/executor-contracts.yml (contracts) and
# .github/workflows/macos.yml (native-tests, lock-probe) plus their helper scripts
# (capture.sh, test_capture.py, control_faults.py, census.py).
REQUIRED_DEVSHELL_TOOLS = (
    "bash",
    "cargo",
    "cat",
    "clippy-driver",
    "git",
    "mkdir",
    "mktemp",
    "python3",
    "rm",
    "rustc",
    "rustfmt",
    "sleep",
    "tee",
    "timeout",
    "wc",
)


def find_missing(tools: tuple[str, ...]) -> list[str]:
    return [tool for tool in tools if shutil.which(tool) is None]


def main(argv: list[str]) -> int:
    missing = find_missing(REQUIRED_DEVSHELL_TOOLS)
    if missing:
        print(f"RED: missing devShell tools: {', '.join(missing)}", file=sys.stderr)
        return 1
    print(f"GREEN: all {len(REQUIRED_DEVSHELL_TOOLS)} devShell tools resolve")

    if "--self-test" in argv:
        planted = (*REQUIRED_DEVSHELL_TOOLS, "__xmsg_planted_missing_tool__")
        planted_missing = find_missing(planted)
        if planted_missing != ["__xmsg_planted_missing_tool__"]:
            print(
                f"FAIL: planted missing-tool control returned {planted_missing!r}",
                file=sys.stderr,
            )
            return 1
        print("RED (expected): planted missing-tool control caught ['__xmsg_planted_missing_tool__']")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
