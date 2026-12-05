# Contributing

## Linux CI runners

The Nix checks, MSRV build, Linux result aggregation, and docs build use a
self-hosted runner labeled `self-hosted`, `Linux`, `X64`, and `nix` for
pushes to main, eligible same-repository pull requests, manual runs, and
scheduled runs. Pull request CI is opt-in via the repository Actions
variable `PR_CI=on`. When opted in, eligible fork pull requests use
`ubuntu-latest`. Unrecognized events or runner settings also fall back to
`ubuntu-latest`. The hosted jobs for Rustup-based tests, Pages deployment,
macOS, and OCI use their existing runners.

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
