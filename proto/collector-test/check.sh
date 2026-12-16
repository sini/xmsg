#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
build() {
  nix build --no-link --print-out-paths -f proto/default.nix "$1"
}
protoc=$(build protobuf)
python=$(build python)
bindings=$(build generated)
export PROTOC="$protoc/bin/protoc" PYTHONPATH="$bindings/python" XMSG_READ_PYTHON="$python/bin/python"
cargo test --locked -j 3 --features read-grpc --test gate_dtxj_command_production collector_grpc_reads -- --ignored --nocapture
