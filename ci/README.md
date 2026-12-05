# CI Checks

## Updating `ordinary-counts.json`

When a PR adds, removes, or moves ordinary tests (`cargo test --locked`), append a single-line entry to `baseline.additions` in `ci/ordinary-counts.json` (for example, `{"tests": 2, "desc": "my feature tests"}`, or with `"platforms": ["linux"]` / `["darwin"]` if platform-specific) instead of editing a shared description string or adding a `passed` total under `platforms`. The checker (`ci/checks/ordinary-counts.py`) derives `platforms.<platform>.passed` from `baseline.base[platform] + sum(baseline.additions)` and compares it against the measured `cargo test` output (if an explicit `passed` field is left under `platforms.<platform>`, it must match the derived total or the check fails naming the expected value).
