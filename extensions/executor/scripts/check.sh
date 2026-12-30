#!/usr/bin/env bash
set -euo pipefail
repo_root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
cd "$repo_root"
fixture_target="$repo_root/.artifacts/executor-fixture-target"
revision=$(git rev-parse HEAD)
XMSG_BUILD_REVISION="$revision" CARGO_TARGET_DIR="$fixture_target" cargo build --locked --no-default-features --features daemon --bin xmsg -j4
export XMSG_EXECUTOR_FIXTURE_DAEMON="$fixture_target/debug/xmsg"
export XMSG_EXECUTOR_FIXTURE_DAEMON_SHA256
XMSG_EXECUTOR_FIXTURE_DAEMON_SHA256=$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$XMSG_EXECUTOR_FIXTURE_DAEMON")
export XMSG_EXECUTOR_FIXTURE_PYTHON
XMSG_EXECUTOR_FIXTURE_PYTHON=$(python3 -c 'import sys;print(sys.executable)')
printf 'fixture daemon revision=%s sha256=%s\n' "$revision" "$XMSG_EXECUTOR_FIXTURE_DAEMON_SHA256"
"$XMSG_EXECUTOR_FIXTURE_DAEMON" --version
"$XMSG_EXECUTOR_FIXTURE_PYTHON" --version
python3 extensions/executor/scripts/control_faults.py --validate-manifests
if [ "$(ulimit -n)" -lt 4096 ] 2>/dev/null; then ulimit -n 4096 2>/dev/null || true; fi
cargo test --manifest-path extensions/executor/Cargo.toml --locked -j4 --lib --bins --test contracts --test control_unavailable --test demo_program --test policy_revision_restart -- --test-threads=4
cargo test --manifest-path extensions/executor/Cargo.toml --locked -j4 --doc
cargo test --manifest-path extensions/executor/Cargo.toml --locked -j4 --test multiplexer
if command -v rustup >/dev/null 2>&1; then
    rustup run 1.88 cargo clippy --manifest-path extensions/executor/Cargo.toml --all-targets --locked -j4 -- -D warnings
else
    nix-shell ci/msrv-shell.nix --argstr rustVersion 1.88 --arg withClippy true --run \
        'cargo clippy --manifest-path extensions/executor/Cargo.toml --all-targets --locked -j4 -- -D warnings'
fi
cargo fmt --manifest-path extensions/executor/Cargo.toml -- --check
