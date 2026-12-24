#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
build() {
  nix build --no-link --print-out-paths -f ../default.nix "$1"
}
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/../../target/history-fixture}"
protoc=$(build protobuf)
bindings=$(build generated)
python=$(build python)
export PROTOC="$protoc/bin/protoc"
cargo test --locked -j 4
cargo build --locked -j 4
legacy=$(mktemp -d)
trap 'rm -rf -- "$legacy"' EXIT
"$python/bin/python" -m grpc_tools.protoc -I../client --python_out="$legacy" labels_v1.proto
PYTHONPATH="$legacy:$bindings/python" "$python/bin/python" interop.py "$CARGO_TARGET_DIR/debug/history-node"
