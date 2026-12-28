"""Check the ordinary suite's measured counts and complete integration target inventory."""
import argparse
import json
from pathlib import Path
import re
import tomllib


def expected_platform_counts(expected, platform):
    platform_expected = dict(expected["platforms"][platform])
    baseline = expected.get("baseline")
    if isinstance(baseline, dict) and "base" in baseline:
        derived = baseline["base"][platform] + sum(
            entry["tests"]
            for entry in baseline.get("additions", [])
            if platform in entry.get("platforms", ("linux", "darwin"))
        )
        if "passed" in platform_expected and platform_expected["passed"] != derived:
            raise ValueError(
                f"ordinary expected passed count for {platform} is stale: "
                f"got {platform_expected['passed']}, expected {derived}"
            )
        platform_expected["passed"] = derived
    return platform_expected


def check_static(expected, cargo):
    """Catch a badly merged counts file without running the suite."""
    targets = [row["path"] for row in cargo["test"]]
    if len(targets) != len(set(targets)) or sorted(targets) != expected["integration_targets"]:
        raise ValueError("ordinary test target inventory mismatch")
    for platform, counts in expected["platforms"].items():
        # One summary per integration target, plus the library, the binary and the doc tests.
        if counts["summaries"] != len(targets) + 3:
            raise ValueError(
                f"ordinary expected summaries for {platform}: "
                f"got {counts['summaries']}, expected {len(targets) + 3}"
            )


def check(expected, platform, cargo, log):
    targets = [row["path"] for row in cargo["test"]]
    required = expected["integration_targets"]
    if len(targets) != len(set(targets)) or sorted(targets) != required:
        raise ValueError("ordinary test target inventory mismatch")
    executed = re.findall(r"^\s*Running (tests/\S+\.rs) \(", log, re.MULTILINE)
    if sorted(executed) != required:
        raise ValueError("ordinary executed target inventory mismatch")
    rows = [tuple(map(int, row)) for row in re.findall(
        r"^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", log, re.MULTILINE)]
    actual = dict(zip(("passed", "failed", "ignored"), (sum(row[i] for row in rows) for i in range(3))))
    actual["summaries"] = len(rows)
    if actual != expected_platform_counts(expected, platform):
        raise ValueError(f"ordinary result counts mismatch: {actual}")
    print("ordinary-suite-complete " + json.dumps({"platform": platform, "targets": len(targets), **actual}, sort_keys=True))
    return actual


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--expected", type=Path, required=True)
    parser.add_argument("--platform", choices=("linux", "darwin"))
    parser.add_argument("--cargo-toml", type=Path, default=Path("Cargo.toml"))
    parser.add_argument("log", type=Path, nargs="?")
    args = parser.parse_args()
    expected = json.loads(args.expected.read_text())
    cargo = tomllib.loads(args.cargo_toml.read_text())
    if args.log is None:
        check_static(expected, cargo)
        return
    if args.platform is None:
        parser.error("--platform is required with a log")
    check(expected, args.platform, cargo, args.log.read_text())


if __name__ == "__main__":
    main()
