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
exec bash run.sh "$python/bin/python" "$bindings/python"
