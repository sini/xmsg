# Contributing

## Running checks

Run `nix develop ./ci --command ci` for formatting and local controls.
Use `ci fast` in that shell for the Linux change checks. See the
[CI guide](ci/README.md) for individual checks and native receipts.

Pull requests do not schedule workflows. Main pushes run `gate`
(`ci/run/check-accepted-commit.py`): if the exact SHA already passed a
completed, non-fork `Acceptance` run in `sini/xmsg` (with all required
non-mutant jobs green), `linux` and `darwin` are skipped while `image` +
`publish-oci` build and publish, and `gate` logs `accepted_run_id` /
`accepted_run_url` and `mutants_included` (deploy still requires full CI
including mutants). Otherwise—including on any gate/API failure—main pushes
run the non-mutant Linux checks (including `pairing-acceptance`), `image` +
`publish-oci`, and native Darwin checks without `darwin-controls.py` mutant
arms. An active main-push run
finishes, while queued superseded runs are replaced (`cancel-in-progress: false`). Source mutant arms (`executor-mutants`, `mc-command-mutants`,
`mc-state-mutants`, `pairing-mutants`, `tailnet-mutants`, `e2e-mutants`, and
`darwin-controls.py`) run only on the nightly schedule (`0 7 * * *` UTC) or via
manual `workflow_dispatch` with `mutants: true` (default `false`); nightly runs
upload a `mutant-summary` artifact for issue/bead triage and do not gate
landing. The Linux Nix jobs use the self-hosted pool. The pairing, Mission
Control, tailnet, e2e, and executor mutation jobs use hosted Linux. Native
Darwin checks run together on one Mac.
The separate staging proof runs on hosted Apple Silicon with Homebrew.

Require approval for workflows from all external contributors before
enabling the runner, and review workflow changes before approving a fork
run. Forks can propose changes to the workflow definitions themselves.
[GitHub Actions repository settings](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository#controlling-changes-from-forks-to-workflows-in-public-repositories)

Set the repository Actions variable `LINUX_RUNNER` to `ubuntu-latest` to
return the migrated jobs to GitHub-hosted Linux. Remove the variable to
restore event-based scheduling. The shared setup installs Nix on hosted
jobs and uses the preinstalled Nix on self-hosted jobs.

The self-hosted runner supplies Nix and Git. The jobs load their other tools
from the pinned Nix inputs and use the runner's daemon configuration for
substituters. The MSRV build selects the Rust version in `Cargo.toml` from a
pinned overlay, and the docs build uses the pnpm version in
`docs/package.json`.
