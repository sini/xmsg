#!/usr/bin/env bash
set -euo pipefail

case "${1:-}" in
  darwin | darwin-nix | darwin-native | darwin-lock-probe) ;;
  *) echo 'expected darwin, darwin-nix, darwin-native, or darwin-lock-probe' >&2; exit 2 ;;
esac
if [[ $(uname -s) != Darwin ]]; then
  echo 'The Darwin checks require a native macOS host.' >&2
  exit 1
fi

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
rustc --version
/usr/bin/sw_vers
/usr/bin/uname -a
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

wait_for_daemon() {
  local budget=$1
  shift
  timeout -k 2 "$budget" bash -c 'until "$@"; do sleep 0.2; done' bash "$@"
}

if [[ $1 == darwin || $1 == darwin-nix ]]; then
  if (exit 23) | tee /dev/null; then
    echo 'failed pipeline passed' >&2
    exit 1
  fi
  # A slow daemon must delay the build, and a hung probe must fail within the budget.
  ready="$scratch/ready"
  if test -e "$ready"; then exit 1; fi
  # shellcheck disable=SC2016 # The inner shell receives the path as $1.
  wait_for_daemon 5 bash -c 'test -e "$1" || { touch "$1"; exit 1; }' bash "$ready"
  test -e "$ready"
  if wait_for_daemon 1 false; then
    echo 'never-ready probe passed' >&2
    exit 1
  else
    test "$?" -eq 124
  fi
  wait_for_daemon 60 nix store ping --store daemon
  sys=$(nix eval --impure --raw --expr builtins.currentSystem)
  case "$sys" in
    aarch64-darwin | x86_64-darwin) ;;
    *) echo "unexpected Nix system: $sys" >&2; exit 1 ;;
  esac
  nix build -L --no-link --print-out-paths \
    "./ci#checks.$sys."{package,xmsg-executor,clippy,shared-client,codex-hook,pre-xl1-compat,tests,ca-health}
fi
if [[ $1 == darwin-nix ]]; then
  exit 0
fi

# Both control sets edit production source. Keep them out of the caller's checkout.
scripts=$PWD/ci/run
git ls-files -z | tar -cf - --null -T - | tar -C "$scratch" -xf -
cd "$scratch"
export CODEX_HOME="$scratch/codex-home"
mkdir -p "$CODEX_HOME"
if [[ -z "${CARGO_TARGET_DIR:-}" && "${RUNNER_ENVIRONMENT:-}" == "self-hosted" ]]; then
  export CARGO_TARGET_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/xmsg-darwin-target"
  mkdir -p "$CARGO_TARGET_DIR"
  target_kb=$(du -sk "$CARGO_TARGET_DIR" | awk '{print $1}')
  echo "CARGO_TARGET_DIR=$CARGO_TARGET_DIR size_mib=$((target_kb / 1024))"
  if (( target_kb > 40 * 1024 * 1024 )); then
    echo "CARGO_TARGET_DIR exceeded 40 GiB (${target_kb} KiB); clearing"
    rm -rf "$CARGO_TARGET_DIR"
    mkdir -p "$CARGO_TARGET_DIR"
  fi
fi
if [[ $1 == darwin || $1 == darwin-native ]]; then
  # Native TMPDIR exercises the /var symlink outside the Nix build directory.
  cargo test --locked --no-fail-fast
  if [[ "${XMSG_DARWIN_MUTANTS:-1}" == "1" ]]; then
    python3 -I "$scripts/darwin-controls.py"
  fi
else
  python3 -I "$scripts/darwin-lock-probe.py"
  cargo test --locked --test gate_ha9_codex --no-run
  failures=0
  for iteration in {1..20}; do
    echo "XF6 iteration=$iteration begin"
    if cargo test --locked --test gate_ha9_codex "${TEST_FILTER:-}" -- --nocapture; then
      echo "XF6 iteration=$iteration PASS"
    else
      failures=$((failures + 1))
      echo "XF6 iteration=$iteration FAIL"
    fi
  done
  echo "XF6 failures=$failures/20"
  test "$failures" -eq 0
fi
