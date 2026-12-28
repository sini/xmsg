#!/usr/bin/env python3
"""Unit tests for ci/run/check-accepted-commit.py."""

import importlib.util
import pathlib
import unittest
import urllib.error

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "run" / "check-accepted-commit.py"
SPEC = importlib.util.spec_from_file_location("check_accepted_commit", SCRIPT)
MOD = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(MOD)

SHA = "a" * 40
OTHER_SHA = "b" * 40


def make_jobs(override: dict[str, tuple[str, str]] | None = None) -> list[dict]:
    override = override or {}
    names = list(MOD.REQUIRED_EXACT_JOBS) + [MOD.REQUIRED_PAIRING_JOB_EXACT]
    jobs = []
    for name in names:
        status, conclusion = override.get(name, ("completed", "success"))
        jobs.append({"name": name, "status": status, "conclusion": conclusion})
    return jobs


def make_run(**kwargs) -> dict:
    base = {
        "id": 999001,
        "html_url": "https://github.com/sini/xmsg/actions/runs/999001",
        "head_sha": SHA,
        "status": "completed",
        "conclusion": "success",
        "path": ".github/workflows/ci.yml",
        "event": "workflow_dispatch",
        "repository": {"full_name": "sini/xmsg"},
        "head_repository": {"full_name": "sini/xmsg"},
        "jobs_url": "https://api.github.com/repos/sini/xmsg/actions/runs/999001/jobs",
    }
    base.update(kwargs)
    return base


def make_fetcher(runs: list[dict], jobs: list[dict]):
    def fetch(url: str, _token: str | None) -> dict:
        if "/actions/workflows/" in url:
            return {"workflow_runs": runs}
        if "/jobs" in url:
            return {"total_count": len(jobs), "jobs": jobs}
        raise AssertionError(f"unexpected url: {url}")

    return fetch


class CheckAcceptedCommitTests(unittest.TestCase):
    def test_accepted_sha_gives_publish_only(self) -> None:
        res = MOD.decide_publish_only(
            repo="sini/xmsg",
            sha=SHA,
            event="push",
            ref="refs/heads/main",
            fetcher=make_fetcher([make_run()], make_jobs()),
        )
        self.assertTrue(res["publish_only"], res)
        self.assertEqual(res["accepted_run_id"], "999001")

    def test_different_sha_gives_full_run(self) -> None:
        res = MOD.decide_publish_only(
            repo="sini/xmsg",
            sha=SHA,
            event="push",
            ref="refs/heads/main",
            fetcher=make_fetcher([make_run(head_sha=OTHER_SHA)], make_jobs()),
        )
        self.assertFalse(res["publish_only"])

    def test_failed_run_gives_full_run(self) -> None:
        res = MOD.decide_publish_only(
            repo="sini/xmsg",
            sha=SHA,
            event="push",
            ref="refs/heads/main",
            fetcher=make_fetcher([make_run(conclusion="failure")], make_jobs()),
        )
        self.assertFalse(res["publish_only"])

    def test_cancelled_run_gives_full_run(self) -> None:
        res = MOD.decide_publish_only(
            repo="sini/xmsg",
            sha=SHA,
            event="push",
            ref="refs/heads/main",
            fetcher=make_fetcher([make_run(conclusion="cancelled")], make_jobs()),
        )
        self.assertFalse(res["publish_only"])

    def test_still_running_gives_full_run(self) -> None:
        res = MOD.decide_publish_only(
            repo="sini/xmsg",
            sha=SHA,
            event="push",
            ref="refs/heads/main",
            fetcher=make_fetcher([make_run(status="in_progress", conclusion=None)], make_jobs()),
        )
        self.assertFalse(res["publish_only"])

    def test_required_job_skipped_gives_full_run(self) -> None:
        jobs = make_jobs({"darwin / darwin-native": ("completed", "skipped")})
        res = MOD.decide_publish_only(
            repo="sini/xmsg",
            sha=SHA,
            event="push",
            ref="refs/heads/main",
            fetcher=make_fetcher([make_run()], jobs),
        )
        self.assertFalse(res["publish_only"])

    def test_run_from_fork_gives_full_run(self) -> None:
        res = MOD.decide_publish_only(
            repo="sini/xmsg",
            sha=SHA,
            event="push",
            ref="refs/heads/main",
            fetcher=make_fetcher(
                [make_run(head_repository={"full_name": "other/xmsg"})],
                make_jobs(),
            ),
        )
        self.assertFalse(res["publish_only"])

    def test_run_from_another_workflow_gives_full_run(self) -> None:
        res = MOD.decide_publish_only(
            repo="sini/xmsg",
            sha=SHA,
            event="push",
            ref="refs/heads/main",
            fetcher=make_fetcher(
                [make_run(path=".github/workflows/other.yml")],
                make_jobs(),
            ),
        )
        self.assertFalse(res["publish_only"])

    def test_api_error_gives_full_run(self) -> None:
        import http.client

        def failing_fetch(_url: str, _token: str | None) -> dict:
            raise http.client.IncompleteRead(b"partial")

        res = MOD.decide_publish_only(
            repo="sini/xmsg",
            sha=SHA,
            event="push",
            ref="refs/heads/main",
            fetcher=failing_fetch,
        )
        self.assertFalse(res["publish_only"])

    def test_wrong_type_job_entry_gives_full_run(self) -> None:
        res = MOD.decide_publish_only(
            repo="sini/xmsg",
            sha=SHA,
            event="push",
            ref="refs/heads/main",
            fetcher=make_fetcher([make_run()], ["not-a-dict"]),  # type: ignore[list-item]
        )
        self.assertFalse(res["publish_only"])

    def test_mutants_included_reported(self) -> None:
        res = MOD.decide_publish_only(
            repo="sini/xmsg",
            sha=SHA,
            event="push",
            ref="refs/heads/main",
            fetcher=make_fetcher([make_run()], make_jobs()),
        )
        self.assertTrue(res["publish_only"])
        self.assertFalse(res["mutants_included"])

    def test_non_main_or_dispatch_gives_full_run(self) -> None:
        res = MOD.decide_publish_only(
            repo="sini/xmsg",
            sha=SHA,
            event="workflow_dispatch",
            ref="refs/heads/main",
            fetcher=make_fetcher([make_run()], make_jobs()),
        )
        self.assertFalse(res["publish_only"])


if __name__ == "__main__":
    unittest.main()
