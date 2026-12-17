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


def build_lib_test_binary(tree, artifacts):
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
    result = subprocess.run(
        command,
        cwd=tree,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=600,
    )
    (artifacts / "baseline-build.log").write_text(result.stdout)
    require(result.returncode == 0, f"baseline build failed\n{result.stdout}")
    executable = None
    for line in result.stdout.splitlines():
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
    cached = artifacts / "xmsg-lib-baseline"
    shutil.copy2(executable, cached)
    print(f"baseline-build: {time.monotonic() - t0:.2f}s", flush=True)
    return cached


def run_binary(binary, selected, label, artifacts):
    command = [str(binary), selected, "--exact", "--nocapture"]
    t0 = time.monotonic()
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
    elapsed = time.monotonic() - t0
    (artifacts / (label + ".log")).write_text(result.stdout)
    return result, elapsed


def run(tree, selected, label, artifacts):
    command = ["cargo", "test", "--locked", "--color", "never", "--lib", selected, "--", "--exact", "--nocapture"]
    t0 = time.monotonic()
    result = subprocess.run(command, cwd=tree, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
    elapsed = time.monotonic() - t0
    (artifacts / (label + ".log")).write_text(result.stdout)
    return result, elapsed


def green_binary(binary, selected, label, artifacts):
    result, elapsed = run_binary(binary, selected, label, artifacts)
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-anchors", action="store_true")
    if parser.parse_args().check_anchors:
        cases = {name: (file, old, new) for name, file, old, new, _, _ in CASES}
        check_cases(cases, lambda name: rewritten_sources(ROOT, (case_edit(ROOT, name, *cases[name]),)))
        return
    artifacts = ROOT / ".artifacts" / "ca-health-mutants"
    artifacts.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("CARGO_TARGET_DIR", str(ROOT / "target"))
    os.environ.setdefault("CARGO_BUILD_JOBS", "4")
    # Each fault mutates a single file; enable incremental compilation in this script only.
    os.environ["CARGO_INCREMENTAL"] = "1"
    completed = []
    with tempfile.TemporaryDirectory(prefix="ca-health-mutants-") as temp:
        tree = Path(temp)
        for name in ("Cargo.toml", "Cargo.lock", "build.rs"):
            shutil.copyfile(ROOT / name, tree / name)
        for name in ("src", "tests", "scripts", "ci", "assets", "web", "proto/generated/rust", "proto/xmsg"):
            if (ROOT / name).exists():
                shutil.copytree(ROOT / name, tree / name)
        compile_assets = asset_hashes(ROOT)
        baseline_tree = source_tree_hashes(tree)
        require(asset_hashes(tree) == compile_assets, "compile assets differ after source copy")
        baseline_bin = build_lib_test_binary(tree, artifacts)
        for name, filename, old, new, selected, reason in CASES:
            source = tree / filename
            original = source.read_text()
            _, old, new = case_edit(tree, name, filename, old, new)
            green_binary(baseline_bin, selected, name + "-baseline", artifacts)
            require(original.count(old) == 1, f"{name}: source anchor is not unique")
            source.write_text(original.replace(old, new, 1))
            try:
                result, elapsed = run(tree, selected, name + "-fault", artifacts)
                require(result.returncode == 101 and f"test {selected} ... FAILED" in result.stdout and reason in result.stdout,
                        f"{name}: intended assertion did not kill source fault\n{result.stdout}")
                print(f"{name}: RED {reason} ({elapsed:.2f}s)", flush=True)
            finally:
                source.write_text(original)
            require(source_tree_hashes(tree) == baseline_tree, f"{name}: restored source tree differs from baseline")
            green_binary(baseline_bin, selected, name + "-restored", artifacts)
            require(asset_hashes(tree) == compile_assets, "compile assets changed during source gate")
            completed.append(name)
    require(completed == [case[0] for case in CASES], "not all CA health fault cases completed")
    manifest = {"system": platform.system(), "machine": platform.machine(), "native": True, "completed": completed, "compile_assets_sha256": compile_assets}
    (artifacts / "completion.json").write_text(json.dumps(manifest, sort_keys=True) + "\n")
    print("ca-health-source-faults-complete " + json.dumps(manifest, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
