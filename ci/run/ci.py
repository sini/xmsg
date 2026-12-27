"""Run repository checks. Only an exact, clean checkout can issue a receipt."""

import json
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


SYSTEM = platform.system()
FAST = "fmt lint clippy msrv deps docs".split()
LINUX = (
    FAST
    + (
        "package tests executor-contracts shared-client shared-client-compat "
        "pairing-acceptance pairing-mutants mc-command-mutants mc-state-mutants "
        "tailnet-mutants e2e-mutants executor executor-mutants oci"
    ).split()
)
DARWIN = ["darwin-nix", "darwin-native", "executor"]
PLATFORM = f"{platform.machine()}-{SYSTEM.lower()}"
SHA = git("rev-parse", "HEAD")
TREE = git("rev-parse", "HEAD^{tree}")


def command(name):
    if name == "lint":
        return ["bash", "ci/run/lint.sh"]
    if name in ("stage", "verify-stage", "docs", "oci", "publish-oci"):
        return ["bash", "ci/run/release.sh", name]
    if name in ("executor", "executor-mutants"):
        return ["bash", "ci/run/executor.sh", name]
    if name in ("darwin", "darwin-nix", "darwin-native", "darwin-lock-probe"):
        return ["bash", "ci/run/darwin.sh", name]
    return ["bash", "ci/run/linux.sh", name]


def verify(sha):
    if sha != SHA or git("rev-parse", "HEAD") != sha or git("status", "--porcelain"):
        raise SystemExit(f"ci: expected a clean checkout at {sha}, got {SHA}")


def run(names):
    results = {}
    for name in dict.fromkeys(names):
        print(f"==> {name}", flush=True)
        rc = subprocess.run(command(name)).returncode
        results[name] = rc
        print(f"{'FAIL' if rc else 'PASS'} {name} rc={rc}", flush=True)
        if rc in (137, -9):
            break
    return results


def main(args):
    if args[:1] == ["harness"]:
        os.execv(os.environ["XMSG_HARNESS_CI"], ["ci", *args[1:]])
    if args[:1] == ["identity"]:
        verify(os.environ.get("GITHUB_SHA", SHA))
        print(f"PASS identity commit={SHA} tree={TREE} platform={PLATFORM}", flush=True)
        if output := os.environ.get("GITHUB_OUTPUT"):
            with open(output, "a") as out:
                print(f"sha={SHA}\ntree={TREE}", file=out)
        args = args[1:]
        if not args:
            return 0
    if SYSTEM not in ("Linux", "Darwin"):
        raise SystemExit(f"unsupported platform: {SYSTEM}")
    receipt = args[:1] == ["receipt"]
    if receipt:
        if len(args) < 2:
            raise SystemExit("usage: ci receipt <full HEAD sha> [check ...]")
        verify(args[1])
        args = args[2:] or (DARWIN if SYSTEM == "Darwin" else LINUX)
    checks = []
    for arg in args or ["fmt", "lint"]:
        checks.extend(FAST if arg == "fast" else [arg])
    unknown = set(checks) - set(
        LINUX
        + [
            "darwin",
            "darwin-nix",
            "darwin-native",
            "client-build-probe",
            "darwin-lock-probe",
            "stage",
            "verify-stage",
            "publish-oci",
        ]
    )
    if unknown:
        raise SystemExit(f"unknown checks: {sorted(unknown)}")
    if SYSTEM == "Darwin" and set(checks) - set(
        DARWIN
        + ["darwin-nix", "darwin-native", "stage", "verify-stage", "darwin-lock-probe", "fmt", "lint"]
    ):
        raise SystemExit("Linux checks require a Linux host")
    if not receipt:
        return int(any(run(checks).values()))
    if not set(checks) <= set(
        DARWIN + ["fmt", "lint"] if SYSTEM == "Darwin" else LINUX
    ):
        raise SystemExit("receipt checks must be native acceptance checks")
    complete = set(checks) == set(DARWIN if SYSTEM == "Darwin" else LINUX)
    if complete:
        os.environ["DOCS_STATUS_STRICT"] = "true"
    label = "full" if complete else "fast" if checks == FAST else "selected"
    out = Path(".artifacts/ci") / f"{SHA}-{TREE}-{PLATFORM}-{label}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out = out.resolve()
    out.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix="xmsg-ci-") as tmp:
        os.umask(0o022)
        git("clone", "--quiet", "--no-hardlinks", "--no-checkout", ".", tmp)
        os.chdir(tmp)
        git("checkout", "--quiet", "--detach", SHA)
        verify(SHA)
        results = run(checks)
        verify(SHA)
        evidence = dict(
            commit=SHA,
            tree=TREE,
            platform=PLATFORM,
            complete=complete
            and len(results) == len(set(checks))
            and not any(results.values()),
            verdict="FAIL" if any(results.values()) else "PASS",
            results=results,
        )
        with tempfile.NamedTemporaryFile(mode="w", dir=out.parent, delete=False) as f:
            json.dump(evidence, f, indent=2)
            f.write("\n")
        os.replace(f.name, out)
        print(f"Receipt {out}")
    return int(any(results.values()))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
