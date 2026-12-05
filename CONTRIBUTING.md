# Contributing

## Linux CI runners

The Nix checks, MSRV build, Linux result aggregation, and docs build default
to a self-hosted runner labeled `self-hosted`, `Linux`, `X64`, and `nix`.
These jobs run for same-repository pull requests and repository events. They
skip fork pull requests. The hosted jobs for Rustup-based tests, Pages
deployment, macOS, and OCI use their existing runners.

Require approval for workflows from all external contributors before
enabling the runner, and review workflow changes before approving a fork
run. Forks can propose changes to the workflow definitions themselves.
[GitHub Actions repository settings](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository#controlling-changes-from-forks-to-workflows-in-public-repositories)

Set the repository Actions variable `LINUX_RUNNER` to `ubuntu-latest` to
return the migrated jobs to GitHub-hosted Linux. Remove the variable to
restore self-hosted scheduling. The fallback installs Nix on the hosted
runner and keeps the same pull request guard.

The self-hosted runner supplies Nix and Git. The jobs load their other tools
from the pinned Nix inputs and use the runner's daemon configuration for
substituters. The MSRV build selects the Rust version in `Cargo.toml` from a
pinned overlay, and the docs build uses the pnpm version in
`docs/package.json`.
