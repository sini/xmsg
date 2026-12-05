#!/usr/bin/env python3
"""Render the owner tmux teams, sharing each executable pin across its modes."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess


def pin(command):
    found = shutil.which(command)
    if found is None:
        raise SystemExit(f"missing executable on PATH: {command}")
    path = Path(found).resolve(strict=True)
    with path.open("rb") as executable:
        return {"path": str(path), "sha256": hashlib.file_digest(executable, "sha256").hexdigest()}


def substitute(value, bindings):
    if isinstance(value, dict):
        return {key: substitute(item, bindings) for key, item in value.items()}
    if isinstance(value, list):
        return [substitute(item, bindings) for item in value]
    if isinstance(value, str) and value.startswith("@") and value.endswith("@"):
        return bindings[value[1:-1]]
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("repository", "approved-root", "runtime-dir", "state-dir", "bus-dir", "output"):
        parser.add_argument(f"--{key}", type=Path, required=True)
    for key in ("repo-id", "host", "node", "base"):
        parser.add_argument(f"--{key}", required=True)
    parser.add_argument("--revision", type=int, required=True)
    args = parser.parse_args()
    runtime = args.runtime_dir.resolve(strict=True)
    state = args.state_dir.resolve(strict=True)
    repository = args.repository.resolve(strict=True)
    approved_root = args.approved_root.resolve(strict=True)
    bus = args.bus_dir.resolve(strict=True)
    base = subprocess.check_output(
        ["git", "-C", repository, "rev-parse", "--verify", "--end-of-options", f"{args.base}^{{commit}}"],
        text=True,
    ).strip()
    bindings = {
        "account_home": pwd.getpwuid(os.getuid()).pw_dir,
        "search_path": list(dict.fromkeys(
            str(Path(part)) for part in os.environ.get("PATH", "").split(os.pathsep)
            if Path(part).is_absolute() and Path(part).is_dir()
        )),
        "host": args.host,
        "repo_id": args.repo_id,
        "repository": str(repository),
        "approved_root": str(approved_root),
        "base": base,
        "revision": args.revision,
        "tmux_socket": str(runtime / "tmux.sock"),
        "paths": {
            "journal": str(state / "journal"),
            "runtime_root": str(state / "runtime"),
            "owner_credential_file": str(state / "owner-proof"),
            "approval_credential_file": str(state / "approval-proof"),
            "lifecycle_socket": str(runtime / "lifecycle.sock"),
            "owner_socket": str(runtime / "owner.sock"),
            "approval_socket": str(runtime / "approval.sock"),
            "attribution_socket": str(runtime / "attribution.sock"),
        },
        "bus": {
            "node": args.node,
            "register_socket": str(bus / "register.sock"),
            "agent_socket": str(bus / "agent.sock"),
            "auto_input": False,
        },
    }
    bindings.update({
        key: pin(command) for key, command in {
            "codex_adapter": "codex-acp", "codex_native": "codex",
            "claude_adapter": "claude-agent-acp", "claude_native": "claude",
            "agy": "agy", "tmux": "tmux", "systemd_run": "systemd-run",
        }.items()
    })
    fixture = Path(__file__).resolve().parent.parent / "fixtures" / "owner-tmux-executor.json"
    config = substitute(json.loads(fixture.read_text()), bindings)
    with os.fdopen(os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
        json.dump(config, out, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main()
