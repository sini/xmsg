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


def schedule(workflow, docs, staging):
    jobs = workflow["jobs"]
    assert "pull_request" not in workflow["on"]
    assert "github.run_id" not in workflow["concurrency"]["group"]
    assert workflow["concurrency"]["cancel-in-progress"] == "false"
    assert "github.run_id" not in staging["concurrency"]["group"]
    assert staging["concurrency"]["cancel-in-progress"] == "false"
    assert "pull_request" not in docs["on"]
    assert docs["concurrency"]["group"] != workflow["concurrency"]["group"]
    assert "needs" not in docs["jobs"]["docs"]
    assert "needs" not in jobs["image"]
    assert "docs/**" in workflow["on"]["push"]["paths-ignore"]
    assert "docs/**" in docs["on"]["push"]["paths"]
    assert set(docs["jobs"]) == {"docs", "pages"}
    matrix = jobs["linux"]["strategy"]["matrix"]["include"]
    mutant_matrix = jobs["linux-mutants"]["strategy"]["matrix"]["include"]
    assert list(commands(jobs["linux"])) == ["${{ matrix.checks }}"]
    assert list(commands(jobs["linux-mutants"])) == ["${{ matrix.checks }}"]
    main_checks = [name for row in matrix for name in row["checks"].split()]
    mutant_checks = [name for row in mutant_matrix for name in row["checks"].split()]
    assert not [c for c in main_checks if c.endswith("-mutants")], main_checks
    assert "pairing-acceptance" in main_checks
    assert sorted(mutant_checks) == sorted(
        [
            "executor-mutants",
            "mc-command-mutants",
            "mc-state-mutants",
            "pairing-mutants",
            "tailnet-mutants",
            "e2e-mutants",
        ]
    )
    assert "inputs.mutants" in jobs["linux-mutants"]["if"]
    assert "0 7 * * *" in jobs["linux-mutants"]["if"]
    assert "inputs.mutants" in jobs["darwin"]["with"]["mutants"]
    assert "0 7 * * *" in jobs["darwin"]["with"]["mutants"]
    assert "mutant-summary" in jobs
    assert list(commands(jobs["image"])) == ["oci"]
    assert list(commands(docs["jobs"]["docs"])) == ["docs"]
    assert sorted(main_checks + mutant_checks + ["docs", "oci"]) == sorted(ci.LINUX)
    assert all(
        "concurrency" not in job
        for job in (jobs["linux"], jobs["linux-mutants"], jobs["image"])
    )
    assert all(
        len([c for c in row["checks"].split() if c.endswith("-mutants")]) <= 1
        for row in matrix + mutant_matrix
    )
    for job, build in ((jobs["publish-oci"], "image"), (docs["jobs"]["pages"], "docs")):
        assert job["needs"] == build
        assert f"needs.{build}.outputs.sha == github.sha" in job["if"]
        assert "github.event_name == 'push'" in job["if"]
    macos_jobs = load("macos")["jobs"]
    darwin_cmds = [
        tok
        for job_name in ("darwin", "darwin-native")
        for cmd in commands(macos_jobs[job_name])
        for tok in cmd.split()
        if tok != "darwin-lock-probe"
    ]
    assert sorted(darwin_cmds) == sorted(ci.DARWIN)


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
schedule(workflow, load("docs-pages"), load("macos-staging"))
for mutation in (
    "missing",
    "duplicate",
    "ungated",
    "blocked-pages",
    "wrong-sha",
    "ungated-mutants",
    "cancels-active-main",
    "cancels-active-staging",
):
    changed = load("ci")
    docs = load("docs-pages")
    staging = load("macos-staging")
    checks = changed["jobs"]["linux"]["strategy"]["matrix"]["include"]
    if mutation == "missing":
        checks.pop()
    elif mutation == "duplicate":
        checks.append(checks[0])
    elif mutation == "ungated":
        del changed["jobs"]["publish-oci"]["needs"]
    elif mutation == "blocked-pages":
        docs["jobs"]["pages"]["needs"] = ["docs", "darwin"]
    elif mutation == "ungated-mutants":
        changed["jobs"]["linux-mutants"]["if"] = "github.event_name != 'schedule'"
    elif mutation == "cancels-active-main":
        changed["concurrency"]["cancel-in-progress"] = "true"
    elif mutation == "cancels-active-staging":
        staging["concurrency"]["cancel-in-progress"] = "true"
    else:
        docs["jobs"]["pages"]["if"] = "github.event_name == 'push'"
    try:
        schedule(changed, docs, staging)
    except (AssertionError, KeyError):
        continue
    raise AssertionError(f"scheduler accepted {mutation}")
receipts()
summary_mod = __import__("importlib").import_module("mutant-summary")
for bad in ("skipped", "cancelled", "failure", ""):
    summary, md = summary_mod.summarize(bad, "success", "a" * 40, "schedule", "https://example.invalid/1")
    assert not summary["passed"], bad
    assert "All scheduled mutant jobs passed." not in md, bad
summary, md = summary_mod.summarize("success", "success", "a" * 40, "schedule", "https://example.invalid/1")
assert summary["passed"] and "All scheduled mutant jobs passed." in md
print("PASS workflow coverage, publish dependencies and receipt controls")
