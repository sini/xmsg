# CI Checks

## Updating `ordinary-counts.json`

When a PR adds, removes, or moves ordinary tests (`cargo test --locked`), insert a single-line entry **above the sentinel line** (`{"tests": 0, "desc": "append above this sentinel"}`) in `baseline.additions` in `ci/ordinary-counts.json` (for example, `{"tests": 2, "desc": "my feature tests"},` or with `"platforms": ["linux"]` / `["darwin"]` if platform-specific) instead of editing a shared description string or adding a `passed` total under `platforms`. Keeping each entry on one line above the sentinel lets `merge=union` in `.gitattributes` combine parallel PRs without JSON syntax errors or merge conflicts. The checker (`ci/checks/ordinary-counts.py`) derives `platforms.<platform>.passed` from `baseline.base[platform] + sum(baseline.additions)` and compares it against the measured `cargo test` output (if an explicit `passed` field is left under `platforms.<platform>`, it must match the derived total or the check fails naming the expected value).

## Source mutant shards

Mission Control state mutants run on five GitHub-hosted Ubuntu shards. The
runner assigns the highest-cost cases to the currently lightest shard using
`ci/mission-control-state-mutant-costs.json`. A case without a measurement
uses the largest known cost. Each invocation writes named UTC start and finish
lines. A Cargo subprocess that exceeds ten minutes fails with the case name.

To measure these jobs alone, dispatch CI with `state_mutants_only=true`.
This runs the five state shards and the exact completion check. The completion
job checks the full ordered assignment, unique shard coverage, and successful
baseline, mutant, and restored outcomes. Its self-test drops one assigned case
and verifies that the completion check rejects it by name.

### Shard timing evidence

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

The standalone GitHub job and Nix check source the same Bash capture helper.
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
