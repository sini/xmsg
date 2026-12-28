# Running CI

From the repository root, run `nix develop ./ci --command ci` for formatting,
workflow lint and the scheduler controls. Pass check names to narrow or extend
the run. Every check prints its exit status. A failed check fails the command.

```sh
nix develop ./ci --command ci fast
nix develop ./ci --command ci package tests
nix develop ./ci --command ci mc-state-mutants
nix develop ./ci --command ci harness module
```

The Linux `fast` set runs formatting, lint, Clippy, the minimum Rust version,
dependency checks and a documentation build. The Acceptance matrix's
`deps` group also runs `proto-rust-node`. It compiles the standalone Rust
server with its own lockfile, then runs the generated Python reader and
the frozen Directory reader against it. A new RPC without a fixture
implementation fails at compile time. Run just this check with
`nix build -L --no-link ./ci#checks.x86_64-linux.proto-rust-node`.

`tests` includes the ordinary
census, browser checks and CA health. See [the inventory](run/linux-checks.json)
for the exact Nix targets. `ci harness` passes its remaining arguments to the
original Nix suite runner.

## Exact evidence

Check out the reviewed commit in a clean tree and run the following on each
required platform. The command clones the local checkout into a temporary
directory, checks the commit and tree, runs the platform checks, and verifies
the checkout again. It never publishes an artifact.

```sh
nix develop ./ci --command ci receipt "$(git rev-parse HEAD)"
```

Read `.artifacts/ci/<commit>-<tree>-<platform>-full.json`. Require the same
commit and tree on Linux and Darwin, `complete: true`, a `PASS` verdict and a
zero result for every check. Review the receipts with the change. A receipt
is a local test record and carries no publication authority. A trailing
`fast` or a list of individual checks writes a separate partial record.
Keep the previous full receipt when collecting a partial result.

Linux needs user and network namespace support for the two-daemon pairing
test. Darwin uses the native Apple SDK and the flake toolchain. Run
`ci darwin executor` on a Mac to exercise the native suite and standalone
executor contracts. `ci darwin-lock-probe` and `ci client-build-probe` are
diagnostics. The latter runs weekly alongside the Linux dependency and advisory checks.

## Acceptance and publication

The product workflow runs the non-mutant checks on main push or manual dispatch
(`fmt`, `lint`, `clippy`, `msrv`, `deps`, `package`, `shared-client`,
`shared-client-compat`, `tests`, `executor-contracts`, `executor`,
`pairing-acceptance`, `image` + `publish-oci`, and `darwin` without
`darwin-controls.py` mutant arms). On a `push` to `main`, the `gate` job
(`ci/run/check-accepted-commit.py`) checks whether an already-completed,
successful `Acceptance` run in `sini/xmsg` exists for the exact same full SHA
with all required non-mutant jobs green; when found, `linux` and `darwin` are
skipped while `image` and `publish-oci` build and publish, and `gate` prints
the `accepted_run_id`, `accepted_run_url`, and `mutants_included` flag (where
readers and deploy checks find the green run; deploy still requires full CI
including mutants). Any missing, skipped, cancelled, partial, fork, or gate-error
state runs everything. An active main-push run always finishes;
only a queued/pending superseded run is replaced (`cancel-in-progress: false`).
Concurrency applies to workflow runs. Different Linux groups can run in parallel, and each group has its own time limit. One
native Darwin job runs the Nix, host and executor checks.

The Linux source mutant arms (`executor-mutants`, `mc-command-mutants`,
`mc-state-mutants`, `pairing-mutants`, `tailnet-mutants`, `e2e-mutants`) and
`darwin-controls.py` (`XMSG_DARWIN_MUTANTS=1`) run only on the nightly schedule
(`0 7 * * *` UTC) or via `workflow_dispatch` with `mutants: true`. Nightly runs
upload a `mutant-summary-<sha>` artifact (`summary.md` and `summary.json`) for
issue/bead triage and do not gate landing; any nightly mutant failure or
skipped/cancelled arm is a defect to fix, not a waived acceptance.

Docs and architecture pages under `docs/` have a separate build and Pages
deployment. A docs-only push skips product CI. Pages requires the strict site
build and its matching commit. GHCR requires the image build and oracle for
the same commit. Both publishers consume artifacts from their own workflow
run. Neither waits for unrelated native tests or runs the build again.
A manual docs run can opt into Pages deployment on main. Manual product
runs cannot publish an image.

The separate hosted Homebrew staging workflow retains its
own artifact provenance path, Apple tools and independent download check.

## Updating `ordinary-counts.json`

When a PR adds, removes, or moves ordinary tests (`cargo test --locked`), insert a single-line entry **above the sentinel line** (`{"tests": 0, "desc": "append above this sentinel"}`) in `baseline.additions` in `ci/ordinary-counts.json` (for example, `{"tests": 2, "desc": "my feature tests"},` or with `"platforms": ["linux"]` / `["darwin"]` if platform-specific) instead of editing a shared description string or adding a `passed` total under `platforms`. Keeping each entry on one line above the sentinel lets `merge=union` in `.gitattributes` combine parallel PRs without JSON syntax errors or merge conflicts. The checker (`ci/checks/ordinary-counts.py`) derives `platforms.<platform>.passed` from `baseline.base[platform] + sum(baseline.additions)` and compares it against the measured `cargo test` output (if an explicit `passed` field is left under `platforms.<platform>`, it must match the derived total or the check fails naming the expected value).

## Source mutant shards

Each family runs two shards at a time in its own job. Pairing, Mission
Control state and tailnet discovery build dependencies once per family,
remove the application from the seed, then give each worker a private
source tree and target. Local manifest checks still require all six, five
and four shards respectively. Executor runtime faults keep six shards. The executor controller builds
one fixture daemon and still compiles each changed source and restored
witness independently. The state cost model continues to determine assignment.

### Historical shard timing evidence

The 15 latest completed main or train runs sampled through run 49978518442
included eight that ran these jobs. The table uses elapsed job time in
minutes. p90 is the nearest rank of the observed sample.

| Runner                | Shard |   Min | Median |   p90 |   Max |
| --------------------- | ----: | ----: | -----: | ----: | ----: |
| Mission Control state |     0 | 21.45 |  24.81 | 27.92 | 27.92 |
| Mission Control state |     1 | 25.00 |  30.75 | 33.60 | 33.60 |
| Mission Control state |     2 | 23.37 |  27.66 | 31.12 | 31.12 |
| Mission Control state |     3 | 22.90 |  27.35 | 31.72 | 31.72 |
| Pairing               |     0 | 16.73 |  21.62 | 22.28 | 22.28 |
| Pairing               |     1 | 19.38 |  23.84 | 26.82 | 26.82 |
| Pairing               |     2 | 20.20 |  24.62 | 26.50 | 26.50 |
| Pairing               |     3 | 16.02 |  18.73 | 20.60 | 20.60 |

The state costs use the larger observed case duration from train runs
49978518442 and 49967754863. They sum the intervals between completion lines for
that case's three phases. Initial baseline and restored rebuilds and job setup
are charged separately. The model adds the largest observed fixed cost, 7.16
minutes, and applies a 1.05 slow-run factor based on the wider sample's largest
completed job. Balanced four projects 31.89 minutes at worst. Balanced five
projects 27.07 minutes, about 60% of the existing 45-minute limit. Pairing's
largest observed job was below 70% of its existing 40-minute limit.

The separate 49262796051 incident recorded a cancelled state shard 3 with 55
minutes of wall time. The step had no completion timestamp and its log is
missing from the retained attempt archive. That incident does not establish
a completed duration or identify a slow case.

## Executor contract logs

The standalone executor command and Nix check source the same Bash capture helper.
Both stream test output through two pipes. The census reads only stdout.
Cargo diagnostics remain in the separate stderr log. The first group
truncates the logs and subsequent groups append. The upload step uses
`always()` so it can collect partial files when the runner survives
cancellation. A lost runner cannot guarantee an artifact.

Parallel libtest reports completed cases and names tests still running after
60 seconds. A cancellation before that warning can leave the running case
unknown. Run `python3 extensions/executor/scripts/test_capture.py --cancel`
on Linux with GNU timeout and Rust 1.88 to exercise the 75-second interruption
control. Omit `--cancel` for the fast stream and exit-status checks.

Keep the four test threads and existing job budget. If future measurements
justify sharding, the supervisor library cases and their complement are a
candidate split. Run integration and doc tests once and require the disjoint
union to match the exact platform inventory.
