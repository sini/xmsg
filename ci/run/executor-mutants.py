"""Run the six fake-only source-fault shards against a single daemon build."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

EXECUTOR = Path("extensions/executor")
RUNNER = EXECUTOR / "scripts/control_faults.py"
MANIFEST = EXECUTOR / "fixtures/runtime-mutants.json"
SHARDS = 6


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def check_source(head):
    if output("git", "rev-parse", "HEAD") != head or output(
        "git", "status", "--porcelain"
    ):
        raise RuntimeError("executor mutants require the clean candidate HEAD")


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def build_daemon(work, head):
    run("cargo", "fetch", "--locked")
    run("cargo", "fetch", "--locked", "--manifest-path", EXECUTOR / "Cargo.toml")
    os.environ["CARGO_NET_OFFLINE"] = "true"
    compiler = work / "daemon-build.jsonl"
    with (
        compiler.open("wb") as stdout,
        (work / "daemon-build.stderr").open("wb") as stderr,
    ):
        run(
            "cargo",
            "build",
            "--locked",
            "-j4",
            "--no-default-features",
            "--features",
            "daemon",
            "--bin",
            "xmsg",
            "--message-format=json",
            env={
                **os.environ,
                "XMSG_BUILD_REVISION": head,
                "CARGO_TARGET_DIR": str(work / "target"),
            },
            stdout=stdout,
            stderr=stderr,
        )
    rows = (
        json.loads(line)
        for line in compiler.read_bytes().splitlines()
        if line.startswith(b"{")
    )
    (artifact,) = (
        row
        for row in rows
        if row.get("reason") == "compiler-artifact"
        and row.get("executable")
        and row["target"]["kind"] == ["bin"]
        and row["target"]["name"] == "xmsg"
    )
    if (
        artifact["profile"]["test"]
        or "daemon" not in artifact["features"]
        or "test-hooks" in artifact["features"]
    ):
        raise RuntimeError("wrong executor fixture daemon")
    return {
        name: {"file": str(path), "sha256": sha256(path)}
        for name, path in (
            (
                "XMSG_EXECUTOR_FIXTURE_DAEMON",
                Path(artifact["executable"]).resolve(strict=True),
            ),
            ("XMSG_EXECUTOR_FIXTURE_PYTHON", Path(sys.executable).resolve(strict=True)),
        )
    }


def run_shard(work, receipt, metadata, shard, cases):
    check_source(metadata["head"])
    started = time.monotonic()
    receipt.mkdir()
    for filename in ("daemon-build.jsonl", "daemon-build.stderr"):
        shutil.copyfile(work / filename, receipt / filename)
    fixtures = metadata["fixture_binary_inputs"]
    with tempfile.TemporaryDirectory(prefix="xmsg-runtime-") as scratch:
        root = Path(scratch)
        (root / "home").mkdir()
        (root / "tmp").mkdir()
        shutil.copytree(work / "cargo", root / "cargo")
        env = {
            **os.environ,
            "HOME": str(root / "home"),
            "TMPDIR": str(root / "tmp"),
            "CARGO_HOME": str(root / "cargo"),
            **{name: item["file"] for name, item in fixtures.items()},
            "XMSG_EXECUTOR_FIXTURE_DAEMON_SHA256": fixtures[
                "XMSG_EXECUTOR_FIXTURE_DAEMON"
            ]["sha256"],
        }
        record = {
            **metadata,
            "shard": shard,
            "cases": cases,
            "test_environment_keys": sorted(env),
        }
        (receipt / "shard-receipt.json").write_text(json.dumps(record, indent=2) + "\n")
        print(f"executor runtime shard {shard}: {len(cases)} cases", flush=True)
        run(
            sys.executable,
            RUNNER,
            "--manifest",
            MANIFEST,
            "--evidence",
            receipt / "proof",
            *(arg for case in cases for arg in ("--case", case)),
            env=env,
        )
    check_source(metadata["head"])
    print(
        f"executor runtime shard {shard} passed in {time.monotonic() - started:.1f}s",
        flush=True,
    )


def run_shards(work, artifacts, metadata, cases):
    failed = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = {
            pool.submit(
                run_shard,
                work,
                artifacts / f"shard-{shard}",
                metadata,
                shard,
                cases[shard::SHARDS],
            ): shard
            for shard in range(SHARDS)
        }
        for job in as_completed(jobs):
            try:
                job.result()
            except subprocess.CalledProcessError:
                failed.append(jobs[job])
    check_source(metadata["head"])
    if failed:
        raise RuntimeError(f"executor runtime shard failures: {sorted(failed)}")


def complete(work, artifacts, head):
    # Compare source modes with Git's canonical checkout independently of the caller's umask.
    checkout = work / "checkout"
    checkout.mkdir()
    archive = work / "head.tar"
    run(
        "git",
        "-c",
        "tar.umask=0022",
        "archive",
        "--format=tar",
        "--output",
        archive,
        head,
    )
    run("tar", "--same-permissions", "-xf", archive, "-C", checkout)
    run(
        sys.executable,
        checkout / EXECUTOR / "scripts/runtime_faults_completion.py",
        "--artifacts",
        artifacts,
        "--head",
        head,
        "--output",
        artifacts.parent / "completion.json",
        "--refusal-controls",
        env={
            **os.environ,
            "GIT_DIR": output("git", "rev-parse", "--absolute-git-dir"),
            "GIT_WORK_TREE": str(checkout),
        },
    )


def main(head):
    started = time.monotonic()
    os.environ["GIT_OPTIONAL_LOCKS"] = "0"
    check_source(head)
    if any(
        key.startswith(("GITHUB", "ACTIONS"))
        or "TOKEN" in key
        or key.endswith("API_KEY")
        for key in os.environ
    ):
        raise RuntimeError("unexpected CI environment in executor mutants")
    run(sys.executable, RUNNER, "--validate-manifests")
    cases = [case["id"] for case in json.loads(MANIFEST.read_bytes())]
    if (
        len(cases) < SHARDS
        or len(cases) != len(set(cases))
        or not all(re.fullmatch("[a-z][a-z0-9-]*", case) for case in cases)
    ):
        raise RuntimeError("invalid runtime fault inventory")
    out = Path(".artifacts/executor-runtime").resolve()
    out.mkdir(parents=True, exist_ok=True)
    artifacts = Path(tempfile.mkdtemp(prefix="run-", dir=out)) / "shards"
    artifacts.mkdir()
    print(f"executor runtime evidence: {artifacts.parent}", flush=True)
    with tempfile.TemporaryDirectory(prefix="xmsg-executor-") as scratch:
        work = Path(scratch)
        (work / "home").mkdir()
        os.environ.update(
            HOME=str(work / "home"), TMPDIR=str(work), CARGO_HOME=str(work / "cargo")
        )
        fixtures = build_daemon(work, head)
        metadata = {
            "head": head,
            "manifest_sha256": sha256(MANIFEST),
            "runner_sha256": sha256(RUNNER),
            "daemon_compiler_json_sha256": sha256(work / "daemon-build.jsonl"),
            "fixture_binary_inputs": fixtures,
            "rust": output("rustc", "--version"),
            "cargo": output("cargo", "--version"),
            "python": sys.version,
            "evidence_class": "fake_only",
        }
        run_shards(work, artifacts, metadata, cases)
        complete(work, artifacts, head)
    print(f"executor runtime completed in {time.monotonic() - started:.1f}s")


if __name__ == "__main__":
    main(sys.argv[1])
