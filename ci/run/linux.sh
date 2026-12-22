#!/usr/bin/env bash
set -euo pipefail

build_group() {
    local checks name
    local -a refs=()
    checks=$(python3 ci/checks/check-coverage.py --print-group "$1")
    while read -r name; do
        refs+=("./ci#checks.x86_64-linux.$name")
    done <<<"$checks"
    nix build -L --keep-going --no-link --print-out-paths "${refs[@]}"
}

version=
check=$1
case "$check" in
    fmt)
        (cd ci && nix fmt -- --ci)
        python3 scripts/check-mutant-anchors.py
        ;;
    deps)
        python3 scripts/client-compat-completion-tests.py
        python3 ci/checks/check-coverage.py
        nix eval --raw ./ci#devShells.x86_64-linux.default.drvPath
        build_group deps
        python3 scripts/client-pin.py
        cargo deny check advisories bans licenses sources
        ;;
    clippy | executor-contracts | package | shared-client | tests)
        build_group "$check"
        ;;
    shared-client-compat)
        outputs=$(build_group "$check")
        mapfile -t paths <<<"$outputs"
        python3 scripts/client-compat-completion.py "${paths[@]/%//completion.json}"
        ;;
    msrv | mc-command-mutants)
        if [[ "$check" == msrv ]]; then
            python3 scripts/mission-control-command-guard.py
            python3 scripts/executor-client-guard.py
            nix build -L --no-link -f proto/default.nix check
        fi
        version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["package"]["rust-version"])')
        ;;
    pairing-acceptance | pairing-mutants | mc-state-mutants | tailnet-mutants | e2e-mutants | client-build-probe)
        version=1.95.0
        ;;
    *)
        echo "unknown Linux check: $check" >&2
        exit 2
        ;;
esac

if [[ -n "$version" ]]; then
    exec nix-shell ci/msrv-shell.nix --argstr rustVersion "$version" \
        --run "bash ci/run/linux-cargo.sh '$check' '$version'"
fi
