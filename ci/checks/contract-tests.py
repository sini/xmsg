"""Census Linux feature-only tests independently of the ordinary default suite."""

import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

TARGETS = [
    "src/lib.rs",
    "tests/enroll_hub.rs",
    "tests/fed_p1.rs",
    "tests/gate_dtxj_command_production.rs",
    "tests/gate_xf5_fed_send_retry_trace.rs",
]
COMMAND = ["cargo", "test", "--locked", "--color", "never", "--lib"]
for target in TARGETS[1:]:
    COMMAND.extend(["--test", Path(target).stem])


def run(feature, options):
    flags = ["--features", feature] if feature else []
    command = [*COMMAND, *flags, "--", *options]
    # Child diagnostics can split a libtest line when stderr shares stdout.
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode or "--list" not in options:
        print(result.stderr, result.stdout, sep="\n", flush=True)
    result.check_returncode()
    headers = re.findall(
        r"^\s*Running (?:unittests )?\S+\.rs \(.+$", result.stderr, re.M
    )
    if "--list" in options:
        groups = re.split(r"^\d+ tests?, \d+ benchmarks?$", result.stdout, flags=re.M)
    else:
        groups = re.split(r"^test result: ok\..*$", result.stdout, flags=re.M)
    if len(groups) != len(headers) + 1 or groups[-1].strip():
        raise SystemExit("incomplete contract test output")
    return "\n".join(header + "\n" + group for header, group in zip(headers, groups))


def cases(log, pattern):
    current = None
    targets = []
    result = Counter()
    for line in log.splitlines():
        start = re.match(r"^\s*Running (?:unittests )?(\S+\.rs) \(", line)
        if start:
            current = start[1]
            targets.append(current)
        elif match := re.fullmatch(pattern, line):
            result[(current, match[1])] += 1
    if sorted(targets) != sorted(TARGETS):
        raise SystemExit(f"contract test binaries mismatch: {targets}")
    return result


def check(actual, expected, label):
    if actual != expected:
        raise SystemExit(
            f"{label}: missing {expected - actual}, unexpected {actual - expected}"
        )


def main():
    pins = json.loads(Path(sys.argv[1]).read_text())
    baseline = cases(run(None, ["--list"]), r"(\S+): test")
    combined = Counter()
    for feature in ("mail-grpc", "read-grpc", "mc-contracts"):
        added = Counter(
            (target, name) for target, names in pins[feature].items() for name in names
        )
        combined += added
        expected = combined if feature == "mc-contracts" else added
        inventory = cases(run(feature, ["--list"]), r"(\S+): test")
        check(inventory, baseline + expected, feature)
        print(
            f"{feature}: {sum(expected.values())} additional tests relative to default",
            flush=True,
        )
    if not combined or any(count != 1 for count in combined.values()):
        raise SystemExit("empty or duplicate contract inventory")
    names = sorted({name for _, name in combined})
    if any(name in names for _, name in baseline):
        raise SystemExit("feature filter would repeat an ordinary test")
    log = run(
        "mc-contracts", ["--include-ignored", "--exact", "--test-threads=1", *names]
    )
    check(cases(log, r"test (\S+) \.\.\. ok"), combined, "contract results")
    print(
        f"contract-suite-complete {len(combined)} passed across {len(TARGETS)} targets"
    )


if __name__ == "__main__":
    main()
