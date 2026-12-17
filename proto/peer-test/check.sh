#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ $(uname -s) != Linux ]]; then
  echo "The disposable inbox fixture needs Linux /proc." >&2
  exit 77
fi
unset PYTHONOPTIMIZE
build() {
  nix build --no-link --print-out-paths -f proto/default.nix "$1"
}
protoc=$(build protobuf)
python=$(build python)
bindings=$(build generated)
export PROTOC="$protoc/bin/protoc" PYTHONPATH="$bindings/python" XMSG_READ_PYTHON="$python/bin/python"
log=$(mktemp)
trap 'rm -f "$log"' EXIT
cargo test --locked -j 3 --features mc-contracts --test gate_dtxj_command_production \
  -- --ignored --exact collector_read::peer_client::independent_peer_history --nocapture 2>&1 | tee "$log"
grep -qF 'test result: ok. 1 passed; 0 failed;' "$log"
