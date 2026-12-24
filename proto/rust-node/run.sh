#!/usr/bin/env bash
set -euo pipefail
cargo test --locked -j 4
cargo build --locked -j 4
legacy=$(mktemp -d)
trap 'rm -rf -- "$legacy"' EXIT
"$1" -m grpc_tools.protoc -I../client --python_out="$legacy" labels_v1.proto
PYTHONPATH="$legacy:$2" "$1" interop.py "$CARGO_TARGET_DIR/debug/history-node"
