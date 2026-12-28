#!/usr/bin/env python3
"""Decide whether a main push can skip Acceptance tests and run image+publish-oci only.

An accepted commit is one that already has a completed, successful Acceptance run
in `sini/xmsg` for the exact same full SHA, not from a fork or another workflow,
with every required job completed and successful. Any missing/skipped/partial/error
state fails closed to a full run (`publish_only=false`).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

TARGET_REPO = "sini/xmsg"
TARGET_REF = "refs/heads/main"
WORKFLOW_FILE = "ci.yml"

# Exact required jobs from .github/workflows/ci.yml (linux, darwin, image).
REQUIRED_EXACT_JOBS = (
    "linux (fmt lint clippy msrv deps, 90)",
    "linux (package shared-client shared-client-compat, 240)",
    "linux (tests, 180)",
    "linux (executor-contracts executor, 150)",
    "darwin / darwin",
    "darwin / darwin-native",
    "image",
)
REQUIRED_PAIRING_JOB_EXACT = "linux (pairing-acceptance, 90, true)"
REQUIRED_PAIRING_JOB_PREFIX = "linux (pairing-acceptance "
MUTANT_JOB_PREFIXES = (
    "linux (executor-mutants,",
    "linux (mc-command-mutants,",
    "linux (mc-state-mutants,",
    "linux (pairing-mutants,",
    "linux (pairing-acceptance pairing-mutants,",
    "linux (tailnet-mutants,",
    "linux (e2e-mutants,",
)


def _matches_pairing_job(name: str) -> bool:
    return name == REQUIRED_PAIRING_JOB_EXACT or name.startswith(REQUIRED_PAIRING_JOB_PREFIX)


def _all_required_jobs_succeeded(jobs: list[Any]) -> bool:
    if not isinstance(jobs, list):
        return False
    valid_jobs = [j for j in jobs if isinstance(j, dict)]
    by_name = {j.get("name", ""): j for j in valid_jobs}
    for req in REQUIRED_EXACT_JOBS:
        job = by_name.get(req)
        if not job or job.get("status") != "completed" or job.get("conclusion") != "success":
            return False
    pairing_jobs = [j for j in valid_jobs if _matches_pairing_job(str(j.get("name", "")))]
    if not pairing_jobs:
        return False
    return any(
        j.get("status") == "completed" and j.get("conclusion") == "success"
        for j in pairing_jobs
    )


def _mutants_included(jobs: list[Any]) -> bool:
    valid_jobs = [j for j in jobs if isinstance(j, dict)]
    expected_groups = (
        "executor-mutants",
        "mc-command-mutants",
        "mc-state-mutants",
        "pairing-mutants",
        "tailnet-mutants",
        "e2e-mutants",
    )
    for group in expected_groups:
        matches = [
            j
            for j in valid_jobs
            if group in str(j.get("name", ""))
            and j.get("status") == "completed"
            and j.get("conclusion") == "success"
        ]
        if not matches:
            return False
    return True


def _fetch_json(url: str, token: str | None) -> dict[str, Any]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "xmsg-ci-accepted-check",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _fetch_all_jobs(
    jobs_url: str,
    token: str | None,
    fetcher: Callable[[str, str | None], dict[str, Any]],
) -> list[dict[str, Any]]:
    all_jobs: list[dict[str, Any]] = []
    page = 1
    while True:
        sep = "&" if "?" in jobs_url else "?"
        data = fetcher(f"{jobs_url}{sep}per_page=100&page={page}", token)
        batch = data.get("jobs", [])
        if not isinstance(batch, list):
            raise ValueError("invalid jobs payload")
        all_jobs.extend(batch)
        total = int(data.get("total_count", len(all_jobs)))
        if len(all_jobs) >= total or not batch:
            break
        page += 1
    return all_jobs


def decide_publish_only(
    *,
    repo: str,
    sha: str,
    event: str,
    ref: str,
    workflow_file: str = WORKFLOW_FILE,
    token: str | None = None,
    fetcher: Callable[[str, str | None], dict[str, Any]] = _fetch_json,
) -> dict[str, Any]:
    if event != "push" or ref != TARGET_REF or repo != TARGET_REPO:
        return {"publish_only": False, "reason": "not a main push on sini/xmsg"}
    if not sha or len(sha) != 40:
        return {"publish_only": False, "reason": "invalid commit sha"}

    expected_path = f".github/workflows/{workflow_file}"
    runs_url = (
        f"https://api.github.com/repos/{repo}/actions/workflows/"
        f"{urllib.parse.quote(workflow_file)}/runs"
        f"?head_sha={urllib.parse.quote(sha)}&status=completed&per_page=20"
    )
    try:
        payload = fetcher(runs_url, token)
        runs = payload.get("workflow_runs", [])
        if not isinstance(runs, list):
            return {"publish_only": False, "reason": "invalid workflow_runs payload"}
        for run in runs:
            if run.get("head_sha") != sha:
                continue
            if run.get("status") != "completed" or run.get("conclusion") != "success":
                continue
            if run.get("path") != expected_path:
                continue
            if run.get("event") not in ("workflow_dispatch", "push"):
                continue
            head_repo = (run.get("head_repository") or {}).get("full_name")
            base_repo = (run.get("repository") or {}).get("full_name")
            if head_repo != repo or base_repo != repo:
                continue
            jobs_url = run.get("jobs_url")
            if not jobs_url:
                continue
            jobs = _fetch_all_jobs(jobs_url, token, fetcher)
            if _all_required_jobs_succeeded(jobs):
                return {
                    "publish_only": True,
                    "accepted_run_id": str(run["id"]),
                    "accepted_run_url": str(run.get("html_url", "")),
                    "mutants_included": _mutants_included(jobs),
                    "sha": sha,
                    "note": "non-mutant Acceptance passed; deploy still checks full mutant/pin policy",
                }
        return {"publish_only": False, "reason": "no accepted Acceptance run for exact SHA"}
    except Exception as exc:
        return {"publish_only": False, "reason": f"error: {exc}"}


def write_github_output(path: str | None, result: dict[str, Any]) -> None:
    if not path:
        return
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(f"publish_only={'true' if result['publish_only'] else 'false'}\n")
        fh.write(f"accepted_run_id={result.get('accepted_run_id', '')}\n")
        fh.write(f"accepted_run_url={result.get('accepted_run_url', '')}\n")
        fh.write(f"mutants_included={'true' if result.get('mutants_included') else 'false'}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", TARGET_REPO))
    parser.add_argument("--sha", default=os.environ.get("GITHUB_SHA", ""))
    parser.add_argument("--event", default=os.environ.get("GITHUB_EVENT_NAME", ""))
    parser.add_argument("--ref", default=os.environ.get("GITHUB_REF", ""))
    parser.add_argument("--workflow-file", default=WORKFLOW_FILE)
    parser.add_argument("--token", default=os.environ.get("GITHUB_TOKEN"))
    parser.add_argument("--github-output", default=os.environ.get("GITHUB_OUTPUT"))
    args = parser.parse_args(argv)

    result = decide_publish_only(
        repo=args.repo,
        sha=args.sha,
        event=args.event,
        ref=args.ref,
        workflow_file=args.workflow_file,
        token=args.token,
    )
    write_github_output(args.github_output, result)
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
