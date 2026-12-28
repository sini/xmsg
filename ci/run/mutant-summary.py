"""Summarize nightly or manual mutant runs without waiving skipped arms."""

import json
import os
import sys
from pathlib import Path


def summarize(linux_result, darwin_result, sha, event, run_url):
    outcomes = (("linux-mutants", linux_result), ("darwin", darwin_result))
    not_run = [name for name, res in outcomes if res in ("skipped", "cancelled", "")]
    failed = [
        name
        for name, res in outcomes
        if res not in ("success", "skipped", "cancelled", "")
    ]
    summary = {
        "commit": sha,
        "event": event,
        "run_url": run_url,
        "linux_mutants": linux_result,
        "darwin": darwin_result,
        "failed_jobs": failed,
        "not_run_jobs": not_run,
        "passed": not failed and not not_run,
    }
    lines = [
        "# Mutant Suite Summary",
        "",
        f"- Commit: `{sha}`",
        f"- Event: `{event}`",
        f"- Run: {run_url}",
        f"- `linux-mutants`: `{linux_result}`",
        f"- `darwin` (with `darwin-controls.py`): `{darwin_result}`",
        "",
    ]
    if failed or not_run:
        problems = []
        if failed:
            problems.append(f"failed: {', '.join(failed)}")
        if not_run:
            problems.append(f"not-run: {', '.join(not_run)}")
        detail = "; ".join(problems)
        lines += [
            "## Suggested Issue / Bead Input",
            "",
            f"Title: `ci: nightly mutant incomplete/failure on {sha[:12]} ({detail})`",
            "",
            f"Command: `br create --type bug --title \"ci: nightly mutant failure on {sha[:12]}\" --description \"Run {run_url} ({event}) {detail}\"`",
        ]
    else:
        lines.append("All scheduled mutant jobs passed.")
    return summary, "\n".join(lines) + "\n"


def main():
    summary, md = summarize(
        os.environ.get("LINUX_RESULT", ""),
        os.environ.get("DARWIN_RESULT", ""),
        os.environ["GITHUB_SHA"],
        os.environ["GITHUB_EVENT_NAME"],
        os.environ["RUN_URL"],
    )
    out = Path(".artifacts/mutant-summary")
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    (out / "summary.md").write_text(md)
    if step_summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(step_summary, "a") as fh:
            fh.write(md)
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
