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


PLAIN = "nix develop ./ci --command ci identity "
# On macOS only a GC root keeps the shell's tools through a collection.
ROOTED = 'nix develop ./ci --profile "$RUNNER_TEMP/ci-devshell" --command ci identity '


def commands(job, prefix=PLAIN):
    for step in job["steps"]:
        if "run" in step:
            assert step["run"].startswith(prefix), step
            yield step["run"][len(prefix) :]


def schedule(workflow, docs, staging, macos):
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
    macos_jobs = macos["jobs"]
    darwin_cmds = [
        tok
        for job_name in ("darwin", "darwin-native")
        for cmd in commands(macos_jobs[job_name], ROOTED)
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
schedule(workflow, load("docs-pages"), load("macos-staging"), load("macos"))
for mutation in (
    "missing",
    "duplicate",
    "ungated",
    "blocked-pages",
    "wrong-sha",
    "ungated-mutants",
    "cancels-active-main",
    "cancels-active-staging",
    "unrooted-darwin",
):
    changed = load("ci")
    docs = load("docs-pages")
    staging = load("macos-staging")
    macos = load("macos")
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
    elif mutation == "unrooted-darwin":
        for step in macos["jobs"]["darwin-native"]["steps"]:
            if "run" in step:
                step["run"] = step["run"].replace(ROOTED, PLAIN)
    else:
        docs["jobs"]["pages"]["if"] = "github.event_name == 'push'"
    try:
        schedule(changed, docs, staging, macos)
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


def eval_job_runs(
    job_def: dict,
    *,
    event: str,
    schedule_cron: str = "",
    ref: str = "refs/heads/main",
    repo: str = "sini/xmsg",
    needs_results: dict[str, str] | None = None,
    needs_outputs: dict[str, dict[str, str]] | None = None,
    image_sha: str = "a" * 40,
    github_sha: str = "a" * 40,
    mutants_input: bool = False,
) -> bool:
    """Evaluate GitHub Actions needs + if expression for workflow scheduling tests."""
    import re

    needs_results = needs_results or {}
    needs_outputs = needs_outputs or {}
    raw_needs = job_def.get("needs", [])
    needed = [raw_needs] if isinstance(raw_needs, str) else list(raw_needs)
    expr = str(job_def.get("if", "success()")).strip()
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2].strip()
    has_status_fn = any(fn in expr for fn in ("always()", "cancelled()", "success()", "failure()"))
    if not has_status_fn:
        for dep in needed:
            if needs_results.get(dep) != "success":
                return False

    py_expr = expr
    py_expr = re.sub(r"\balways\(\)", "True", py_expr)
    py_expr = re.sub(r"\bcancelled\(\)", "False", py_expr)
    py_expr = re.sub(
        r"\bsuccess\(\)",
        "True" if all(needs_results.get(d, "success") == "success" for d in needed) else "False",
        py_expr,
    )
    py_expr = re.sub(
        r"\bfailure\(\)",
        "True" if any(needs_results.get(d) == "failure" for d in needed) else "False",
        py_expr,
    )
    py_expr = py_expr.replace("&&", " and ").replace("||", " or ").replace("!=", " != ")
    py_expr = re.sub(r"(?<![=!<>])!(?!=)", " not ", py_expr)
    py_expr = py_expr.replace("github.event_name", repr(event))
    py_expr = py_expr.replace("github.event.schedule", repr(schedule_cron))
    py_expr = py_expr.replace("github.ref", repr(ref))
    py_expr = py_expr.replace("github.repository", repr(repo))
    py_expr = py_expr.replace("github.sha", repr(github_sha))
    py_expr = py_expr.replace("inputs.mutants", repr(mutants_input))
    py_expr = py_expr.replace("needs.image.outputs.sha", repr(image_sha))
    for dep, res in needs_results.items():
        py_expr = py_expr.replace(f"needs.{dep}.result", repr(res))
    for dep, outs in needs_outputs.items():
        for k, v in outs.items():
            py_expr = py_expr.replace(f"needs.{dep}.outputs.{k}", repr(v))
    return bool(eval(py_expr, {"__builtins__": {}}, {}))


def check_workflow_matrix(wf: dict) -> None:
    jobs = wf["jobs"]

    # 1. Nightly schedule: gate skipped, darwin and linux-mutants run, linux skipped.
    assert not eval_job_runs(jobs["gate"], event="schedule", schedule_cron="0 7 * * *")
    assert not eval_job_runs(
        jobs["linux"],
        event="schedule",
        schedule_cron="0 7 * * *",
        needs_results={"gate": "skipped"},
    )
    assert eval_job_runs(
        jobs["darwin"],
        event="schedule",
        schedule_cron="0 7 * * *",
        needs_results={"gate": "skipped"},
    )
    assert eval_job_runs(jobs["linux-mutants"], event="schedule", schedule_cron="0 7 * * *")

    # 2. Weekly schedule: weekly-audit runs; linux, darwin, linux-mutants, image skipped.
    assert eval_job_runs(jobs["weekly-audit"], event="schedule", schedule_cron="0 6 * * 1")
    assert not eval_job_runs(
        jobs["linux"],
        event="schedule",
        schedule_cron="0 6 * * 1",
        needs_results={"gate": "skipped"},
    )
    assert not eval_job_runs(
        jobs["darwin"],
        event="schedule",
        schedule_cron="0 6 * * 1",
        needs_results={"gate": "skipped"},
    )
    assert not eval_job_runs(jobs["linux-mutants"], event="schedule", schedule_cron="0 6 * * 1")
    assert not eval_job_runs(jobs["image"], event="schedule", schedule_cron="0 6 * * 1")

    # 3. Dispatch: gate, linux, darwin, image run; publish-oci skipped.
    assert eval_job_runs(jobs["gate"], event="workflow_dispatch")
    assert eval_job_runs(
        jobs["linux"],
        event="workflow_dispatch",
        needs_results={"gate": "success"},
        needs_outputs={"gate": {"publish_only": "false"}},
    )
    assert eval_job_runs(
        jobs["darwin"],
        event="workflow_dispatch",
        needs_results={"gate": "success"},
        needs_outputs={"gate": {"publish_only": "false"}},
    )
    assert eval_job_runs(jobs["image"], event="workflow_dispatch")
    assert not eval_job_runs(
        jobs["publish-oci"],
        event="workflow_dispatch",
        needs_results={"image": "success"},
    )

    # 4. Main push with gate=success, publish_only=true: linux & darwin skipped, image & publish-oci run.
    assert not eval_job_runs(
        jobs["linux"],
        event="push",
        needs_results={"gate": "success"},
        needs_outputs={"gate": {"publish_only": "true"}},
    )
    assert not eval_job_runs(
        jobs["darwin"],
        event="push",
        needs_results={"gate": "success"},
        needs_outputs={"gate": {"publish_only": "true"}},
    )
    assert eval_job_runs(jobs["image"], event="push")
    assert eval_job_runs(
        jobs["publish-oci"],
        event="push",
        needs_results={"image": "success"},
    )

    # 5. Main push with gate=success, publish_only=false: all four run.
    assert eval_job_runs(
        jobs["linux"],
        event="push",
        needs_results={"gate": "success"},
        needs_outputs={"gate": {"publish_only": "false"}},
    )
    assert eval_job_runs(
        jobs["darwin"],
        event="push",
        needs_results={"gate": "success"},
        needs_outputs={"gate": {"publish_only": "false"}},
    )
    assert eval_job_runs(jobs["image"], event="push")
    assert eval_job_runs(
        jobs["publish-oci"],
        event="push",
        needs_results={"image": "success"},
    )

    # 6. Main push with gate=failure: linux & darwin MUST run (never skip tests on gate failure).
    assert eval_job_runs(
        jobs["linux"],
        event="push",
        needs_results={"gate": "failure"},
        needs_outputs={"gate": {"publish_only": ""}},
    )
    assert eval_job_runs(
        jobs["darwin"],
        event="push",
        needs_results={"gate": "failure"},
        needs_outputs={"gate": {"publish_only": ""}},
    )
    assert eval_job_runs(jobs["image"], event="push")
    assert eval_job_runs(
        jobs["publish-oci"],
        event="push",
        needs_results={"image": "success"},
    )


check_workflow_matrix(workflow)
print("PASS workflow coverage, publish dependencies and receipt controls")
