#!/usr/bin/env bash
# Source from Bash so the producer may also be a shell function (cargoWithProfile).
run_captured() (
  set -o pipefail
  local append=false
  if [[ $1 == --append ]]; then
    append=true
    shift
  fi
  local base=$1
  shift
  if [[ $append == false ]]; then
    : > "$base.log" || return
    : > "$base.stderr.log" || return
  fi
  printf 'executor group: %s\n' "$*" >&2
  # FD 3 carries stdout around the stderr tee. Both pipes drain before census.
  { "$@" 2>&1 >&3 3>&- | tee -a "$base.stderr.log" >&2; } 3>&1 | tee -a "$base.log"
)
