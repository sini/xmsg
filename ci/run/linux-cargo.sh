#!/usr/bin/env bash
set -euo pipefail

check=$1
version=$2
[[ "$version" == *.*.* ]] || version+=.0
rustc --version
[[ "$(rustc --version)" == "rustc $version "* ]]
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
CARGO_TARGET_DIR=$(realpath -m "${CARGO_TARGET_DIR:-target/ci}/$version")
export CARGO_TARGET_DIR
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT

case "$check" in
    msrv)
        cargo build --locked
        cargo check --locked --features test-hooks --bin xmsg
        ;;
    pairing-acceptance)
        cargo build --locked --bin xmsg
        cargo test --locked --features test-hooks --test pairing_ceremony
        python3 scripts/pairing-two-daemon-acceptance.py "$CARGO_TARGET_DIR/debug/xmsg"
        ;;
    pairing-mutants)
        python3 ci/run/linux-shards.py pairing-pr4-mutants 6 "$scratch"
        python3 scripts/pairing-mutants-completion.py --self-test
        python3 scripts/pairing-mutants-completion.py --shards 6 "$scratch"/*.json
        ;;
    mc-command-mutants)
        python3 scripts/mission-control-wire-mutants.py
        python3 scripts/mission-control-recovery-mutants.py
        ;;
    mc-state-mutants)
        python3 ci/run/linux-shards.py mission-control-state-mutants 5 "$scratch"
        python3 scripts/mission-control-state-mutants.py --self-test-completion
        python3 scripts/mission-control-state-mutants.py --verify-shards "$scratch"/*.json
        ;;
    tailnet-mutants)
        python3 ci/run/linux-shards.py tailnet-discovery-mutants 4 "$scratch"
        python3 scripts/tailnet-discovery-mutants.py --verify-shards "$scratch"/*.json
        ;;
    e2e-mutants)
        # The enrollment runner builds its own seed and verifies per-variant binaries.
        cargo fetch --locked
        python3 tests/enroll_mutants.py --cases tests/e2e_mutants.json
        ;;
    client-build-probe)
        export CARGO_PROFILE=release
        cargo test --locked --release --no-default-features --features client --lib --test shared_client --no-run
        cargo test --locked --release --lib --no-run
        python3 ci/run/linux-client-probe.py
        ;;
    *)
        echo "unknown Cargo check: $check" >&2
        exit 2
        ;;
esac
