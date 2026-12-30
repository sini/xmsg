#!/usr/bin/env bash
set -euo pipefail

case $(uname -s) in
  Linux)
    platform=linux
    # shellcheck disable=SC2016 # Evaluate inside the pinned toolchain shell.
    EXECUTOR_RUST_BIN=$(nix-shell ci/msrv-shell.nix --argstr rustVersion 1.88 --arg withClippy true --run 'dirname "$(command -v rustc)"')
    export PATH="${EXECUTOR_RUST_BIN:?Linux executor checks require the pinned Rust 1.88 toolchain}:$PATH"
    if [[ $(rustc --version) != "rustc 1.88.0 "* || $(cargo --version) != "cargo 1.88.0 "* ]]; then
      echo 'Executor checks require Rust and Cargo 1.88.0 on Linux' >&2
      exit 1
    fi
    ;;
  Darwin) platform=darwin ;;
  *)
    echo 'Executor checks require Linux or Darwin' >&2; exit 2
    ;;
esac

head=$(git rev-parse HEAD)
case ${1:-} in
  executor-mutants)
    if [[ $platform != linux ]]; then
      echo 'Executor source mutants require Linux' >&2
      exit 2
    fi
    umask 077
    exec env -i PATH="$PATH" CI=true CARGO_BUILD_JOBS=8 \
      "RUNNER_TRACKING_ID=${RUNNER_TRACKING_ID:-}" \
      python3 ci/run/executor-mutants.py "$head"
    ;;
  executor) ;;
  *)
    echo 'usage: bash ci/run/executor.sh executor|executor-mutants' >&2; exit 2
    ;;
esac

export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$PWD/target"}
export XMSG_EXECUTOR_REQUIRE_TMUX=1
export XMSG_EXECUTOR_REQUIRE_HERDR=1
out=.artifacts/executor
mkdir -p "$out"
XMSG_BUILD_REVISION="$head" cargo build --locked --no-default-features --features daemon --bin xmsg
export XMSG_EXECUTOR_FIXTURE_DAEMON="$CARGO_TARGET_DIR/debug/xmsg"
export XMSG_EXECUTOR_FIXTURE_DAEMON_SHA256 XMSG_EXECUTOR_FIXTURE_PYTHON
XMSG_EXECUTOR_FIXTURE_DAEMON_SHA256=$(python3 -c 'import hashlib,sys;print(hashlib.file_digest(open(sys.argv[1],"rb"),"sha256").hexdigest())' "$XMSG_EXECUTOR_FIXTURE_DAEMON")
XMSG_EXECUTOR_FIXTURE_PYTHON=$(python3 -c 'import sys;print(sys.executable)')
"$XMSG_EXECUTOR_FIXTURE_DAEMON" --version
"$XMSG_EXECUTOR_FIXTURE_PYTHON" --version
scripts=extensions/executor/scripts
manifest=extensions/executor/Cargo.toml
# shellcheck source=extensions/executor/scripts/capture.sh
source "$scripts/capture.sh"
python3 "$scripts/test_capture.py"
if [ "$(ulimit -n)" -lt 4096 ] 2>/dev/null; then ulimit -n 4096 2>/dev/null || true; fi
test_cmd=(cargo test --manifest-path "$manifest" --locked)
run_captured "$out/list" "${test_cmd[@]}" -- --list
run_captured "$out/tests" "${test_cmd[@]}" --lib --bins --test contracts --test control_unavailable --test demo_program --test policy_revision_restart -- --test-threads=4
run_captured --append "$out/tests" "${test_cmd[@]}" --doc
run_captured --append "$out/tests" "${test_cmd[@]}" --test multiplexer -- --test-threads=4
python3 "$scripts/control_faults.py" --validate-manifests
python3 "$scripts/census.py" --self-test
python3 "$scripts/census.py" --inventory extensions/executor/fixtures/test-inventory.json \
  --listing "$out/list.log" --results "$out/tests.log" --platform "$platform" --output "$out/census.json"
cargo clippy --manifest-path "$manifest" --all-targets --locked -- -D warnings
cargo fmt --manifest-path "$manifest" -- --check
