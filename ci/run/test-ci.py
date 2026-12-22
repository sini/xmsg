"""Exercise scheduling and receipt integrity without pretending to run app checks."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

import ci


def load(name):
    return yaml.load(
        Path(f".github/workflows/{name}.yml").read_text(), Loader=yaml.BaseLoader
    )


def commands(job):
    prefix = "nix develop ./ci --command ci identity "
    for step in job["steps"]:
        if "run" in step:
            assert step["run"].startswith(prefix), step
            yield step["run"][len(prefix) :]


def schedule(workflow):
    jobs = workflow["jobs"]
    assert "pull_request" not in workflow["on"]
    assert "github.run_id" not in workflow["concurrency"]["group"]
    assert "push" in workflow["concurrency"]["cancel-in-progress"]
    matrix = jobs["linux"]["strategy"]["matrix"]["checks"]
    assert list(commands(jobs["linux"])) == ["${{ matrix.checks }}"]
    checks = " ".join(matrix + list(commands(jobs["artifacts"]))).split()
    assert sorted(checks) == sorted(ci.LINUX), checks
    for name in ("publish-oci", "pages"):
        job = jobs[name]
        assert set(job["needs"]) == {"linux", "darwin", "artifacts"}
        assert "needs.artifacts.outputs.sha == github.sha" in job["if"]
        assert "github.event_name == 'push'" in job["if"]
    assert sorted(list(commands(load("macos")["jobs"]["darwin"]))[0].split()) == sorted(
        ci.DARWIN
    )


def receipts():
    script = Path(__file__).with_name("ci.py").resolve()
    with tempfile.TemporaryDirectory() as tmp:

        def run(*args, success=True, **env):
            result = subprocess.run(
                args, cwd=tmp, capture_output=True, env={**os.environ, **env}
            )
            assert (result.returncode == 0) == success, (args, result.stderr)
            return result.stdout.decode().strip()

        run("git", "init", "-q")
        root = Path(tmp)
        (root / "ci/run").mkdir(parents=True)
        (root / ".gitignore").write_text("/.artifacts/\n")
        (root / "ci/run/linux.sh").write_text('test "$1" = fmt\n')
        (root / "ci/run/lint.sh").write_text("exit 23\n")
        run("git", "add", ".")
        run(
            "git",
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=ci@example.invalid",
            "commit",
            "-qm",
            "fixture",
        )
        sha = run("git", "rev-parse", "HEAD")
        cmd = (sys.executable, str(script), "receipt")
        run(*cmd, "0" * 40, "fmt", success=False)
        run(sys.executable, str(script), "identity", GITHUB_SHA="0" * 40, success=False)
        run(*cmd, sha, "lint", "fmt", success=False)
        (receipt,) = (root / ".artifacts/ci").glob("*.json")
        data = json.loads(receipt.read_text())
        assert data["results"] == {"lint": 23, "fmt": 0}, data
        assert data["tree"] == run("git", "rev-parse", "HEAD^{tree}")
        assert (
            data["commit"] == sha and not data["complete"] and data["verdict"] == "FAIL"
        )
        run(*cmd, sha, "fmt")
        data = json.loads(receipt.read_text())
        assert data["verdict"] == "PASS" and not data["complete"]
        assert data["results"] == {"fmt": 0}
        (root / "untracked").touch()
        run(*cmd, sha, "fmt", success=False)


workflow = load("ci")
schedule(workflow)
for mutation in ("missing", "duplicate", "ungated"):
    changed = load("ci")
    checks = changed["jobs"]["linux"]["strategy"]["matrix"]["checks"]
    if mutation == "missing":
        checks.pop()
    elif mutation == "duplicate":
        checks.append(checks[0])
    else:
        changed["jobs"]["pages"]["needs"].remove("darwin")
    try:
        schedule(changed)
    except AssertionError:
        continue
    raise AssertionError(f"scheduler accepted {mutation}")
receipts()
print("PASS workflow coverage, publish dependencies and receipt controls")
