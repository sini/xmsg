"""Exercise read-only CA diagnostics against source faults on the native host."""
import argparse
import json
import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import time

from mutant_anchors import check_cases, rewritten_sources

ROOT = Path(__file__).resolve().parents[1]
PENDING = "enroll::protocol_tests::device_tests::diagnostic_pending_count_is_private_and_does_not_prune"
CA = "ca_health::tests::"
CASES = [
    ("expired-root", "src/ca_health.rs", "if after <= now {", "if false {", CA + "root_expiry_boundaries", "root expiry boundary"),
    ("near-root", "src/ca_health.rs", "else if remaining <= warning_window {", "else if false {", CA + "root_expiry_boundaries", "root expiry boundary"),
    ("fifo-key-read", "src/ca_health.rs", 'let key = directory.join("root.key");', 'let key = directory.join("root.key");\n    let _ = fs::read(&key);', CA + "signing_key_fifo_is_never_opened", "diagnostic opened or blocked on signing-key FIFO"),
    ("pending-prune", "src/enroll_device.rs", None, None, PENDING, "diagnostic pruned expired session store"),
    ("pending-privacy", "src/ca_health.rs", "let count = service.pending_device_approval_count();", 'report.add("pending_rows", "warn", &serde_json::to_string(&service.pending_device_requests()).unwrap());\n        let count = service.pending_device_approval_count();', PENDING, "diagnostic serialized pending identity or code canary"),
]
if platform.system() == "Linux":
    CASES.append(("regular-key-read", "src/ca_health.rs", 'let key = directory.join("root.key");', 'let key = directory.join("root.key");\n    let _ = fs::read(&key);', CA + "signing_key_regular_file_is_never_opened", "diagnostic opened or accessed regular signing key"))


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def extract_lib_test_executable(stdout):
    executable = None
    for line in stdout.splitlines():
        if not line.startswith("{"):
            continue
        msg = json.loads(line)
        if (
            msg.get("reason") == "compiler-artifact"
            and msg.get("profile", {}).get("test") is True
            and "lib" in msg.get("target", {}).get("kind", [])
            and msg.get("executable")
        ):
            executable = Path(msg["executable"])
    require(executable is not None and executable.is_file(), "lib test binary not found in cargo output")
    return executable


def run_subprocess(command, *, cwd=None, timeout=None, phase):
    try:
        return subprocess.run(
            command,
            cwd=cwd,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        raise RuntimeError(f"phase={phase} timed out after {timeout}s\n{output}") from exc


def reuse_lib_test_binary(build_log, artifacts):
    t0 = time.monotonic()
    stdout = build_log.read_text()
    (artifacts / "baseline-build.log").write_text(stdout)
    executable = extract_lib_test_executable(stdout)
    cached = artifacts / "xmsg-lib-baseline"
    shutil.copy2(executable, cached)
    print(f"baseline-build: reused {build_log} ({time.monotonic() - t0:.2f}s)", flush=True)
    return cached


def build_lib_test_binary(tree, artifacts, timeout=None):
    command = [
        "cargo",
        "test",
        "--locked",
        "--color",
        "never",
        "--lib",
        "--no-run",
        "--message-format=json",
    ]
    t0 = time.monotonic()
    result = run_subprocess(command, cwd=tree, timeout=timeout, phase="cold-build")
    (artifacts / "baseline-build.log").write_text(result.stdout)
    require(result.returncode == 0, f"phase=cold-build failed\n{result.stdout}")
    executable = extract_lib_test_executable(result.stdout)
    cached = artifacts / "xmsg-lib-baseline"
    shutil.copy2(executable, cached)
    print(f"baseline-build: {time.monotonic() - t0:.2f}s", flush=True)
    return cached


def run_binary(binary, selected, label, artifacts, timeout=600):
    command = [str(binary), selected, "--exact", "--nocapture"]
    t0 = time.monotonic()
    result = run_subprocess(command, timeout=timeout, phase=label)
    elapsed = time.monotonic() - t0
    (artifacts / (label + ".log")).write_text(result.stdout)
    return result, elapsed


def run(tree, selected, label, artifacts, timeout=600):
    command = ["cargo", "test", "--locked", "--color", "never", "--lib", selected, "--", "--exact", "--nocapture"]
    t0 = time.monotonic()
    result = run_subprocess(command, cwd=tree, timeout=timeout, phase=f"mutant:{label}")
    elapsed = time.monotonic() - t0
    (artifacts / (label + ".log")).write_text(result.stdout)
    return result, elapsed


def green_binary(binary, selected, label, artifacts, timeout=600):
    result, elapsed = run_binary(binary, selected, label, artifacts, timeout=timeout)
    require(result.returncode == 0 and "1 passed; 0 failed; 0 ignored" in result.stdout, f"{label}: baseline/restore failed\n{result.stdout}")
    print(f"{label}: GREEN 1 passed; 0 failed; 0 ignored ({elapsed:.2f}s)", flush=True)


def asset_hashes(root):
    return {str(f.relative_to(root)): hashlib.sha256(f.read_bytes()).hexdigest()
            for f in (root / "assets").rglob("*") if f.is_file()}


def source_tree_hashes(root):
    hashes = {}
    for rel in ("Cargo.toml", "Cargo.lock"):
        p = root / rel
        if p.is_file():
            hashes[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    for top in ("src", "tests", "assets"):
        base = root / top
        if base.exists():
            for f in sorted(base.rglob("*")):
                if f.is_file():
                    hashes[str(f.relative_to(root))] = hashlib.sha256(f.read_bytes()).hexdigest()
    return hashes


def case_edit(root, name, filename, old, new):
    if name == "pending-prune":
        original = (root / filename).read_text()
        begin = "    pub(crate) fn pending_device_approval_count(&self) -> usize {"
        following = "    pub(crate) fn pending_device_requests"
        if original.count(begin) != 1 or original.count(following) != 1:
            raise ValueError(f"{filename}: expected one anchor for each pending-prune boundary")
        start = original.index(begin)
        end = original.index(following, start)
        old = original[start:end] + following
        new = begin + "\n        self.pending_device_requests().len()\n    }\n\n" + following
    return filename, old, new


def run_suite(tree, artifacts, *, baseline_build_log=None, build_timeout=None, mutant_timeout=600):
    completed = []
    compile_assets = asset_hashes(ROOT)
    baseline_tree = source_tree_hashes(tree)
    require(asset_hashes(tree) == compile_assets, "compile assets differ after source copy")
    if baseline_build_log is not None:
        baseline_bin = reuse_lib_test_binary(baseline_build_log, artifacts)
    else:
        baseline_bin = build_lib_test_binary(tree, artifacts, timeout=build_timeout)
    for name, filename, old, new, selected, reason in CASES:
        source = tree / filename
        original = source.read_text()
        _, old, new = case_edit(tree, name, filename, old, new)
        green_binary(baseline_bin, selected, name + "-baseline", artifacts, timeout=mutant_timeout)
        require(original.count(old) == 1, f"{name}: source anchor is not unique")
        source.write_text(original.replace(old, new, 1))
        try:
            result, elapsed = run(tree, selected, name + "-fault", artifacts, timeout=mutant_timeout)
            require(result.returncode == 101 and f"test {selected} ... FAILED" in result.stdout and reason in result.stdout,
                    f"{name}: intended assertion did not kill source fault\n{result.stdout}")
            print(f"{name}: RED {reason} ({elapsed:.2f}s)", flush=True)
        finally:
            source.write_text(original)
        require(source_tree_hashes(tree) == baseline_tree, f"{name}: restored source tree differs from baseline")
        green_binary(baseline_bin, selected, name + "-restored", artifacts, timeout=mutant_timeout)
        require(asset_hashes(tree) == compile_assets, "compile assets changed during source gate")
        completed.append(name)
    return completed, compile_assets


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-anchors", action="store_true")
    parser.add_argument("--in-place", action="store_true", help="Mutate and restore ROOT in-place (for immutable Nix builds) to reuse buildPhase artifacts")
    parser.add_argument("--baseline-build-log", type=Path, help="Reuse prebuilt lib test binary from a `cargo test --lib --no-run --message-format=json` log")
    parser.add_argument("--build-timeout", type=int, default=None, help="Optional timeout in seconds for the cold baseline build phase")
    parser.add_argument("--mutant-timeout", type=int, default=600, help="Per-mutant timeout in seconds for incremental rebuilds and test runs")
    args = parser.parse_args()
    if args.check_anchors:
        cases = {name: (file, old, new) for name, file, old, new, _, _ in CASES}
        check_cases(cases, lambda name: rewritten_sources(ROOT, (case_edit(ROOT, name, *cases[name]),)))
        return
    artifacts = ROOT / ".artifacts" / "ca-health-mutants"
    artifacts.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("CARGO_TARGET_DIR", str(ROOT / "target"))
    os.environ.setdefault("CARGO_BUILD_JOBS", "4")
    # Each fault mutates a single file; enable incremental compilation in this script only.
    os.environ["CARGO_INCREMENTAL"] = "1"
    if args.in_place:
        completed, compile_assets = run_suite(
            ROOT,
            artifacts,
            baseline_build_log=args.baseline_build_log,
            build_timeout=args.build_timeout,
            mutant_timeout=args.mutant_timeout,
        )
    else:
        with tempfile.TemporaryDirectory(prefix="ca-health-mutants-") as temp:
            tree = Path(temp)
            for name in ("Cargo.toml", "Cargo.lock", "build.rs"):
                shutil.copyfile(ROOT / name, tree / name)
            for name in ("src", "tests", "scripts", "ci", "assets", "web", "proto/generated/rust", "proto/xmsg"):
                if (ROOT / name).exists():
                    shutil.copytree(ROOT / name, tree / name)
            completed, compile_assets = run_suite(
                tree,
                artifacts,
                baseline_build_log=args.baseline_build_log,
                build_timeout=args.build_timeout,
                mutant_timeout=args.mutant_timeout,
            )
    require(completed == [case[0] for case in CASES], "not all CA health fault cases completed")
    manifest = {"system": platform.system(), "machine": platform.machine(), "native": True, "completed": completed, "compile_assets_sha256": compile_assets}
    (artifacts / "completion.json").write_text(json.dumps(manifest, sort_keys=True) + "\n")
    print("ca-health-source-faults-complete " + json.dumps(manifest, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
