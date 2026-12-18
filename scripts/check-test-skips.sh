#!/usr/bin/env bash
# Reject silent skips without running live-service or load tests.
set -euo pipefail
cd "$(dirname "$0")/.."
if git grep -nE '^[[:space:]]*#[[:space:]]*\[[[:space:]]*ignore[[:space:]]*(=[[:space:]]*"[[:space:]]*"[[:space:]]*)?\]' -- 'crates/*.rs' 'examples/*.rs'; then
    echo 'Every ignored test needs a reason and a way to run it.' >&2
    exit 1
else
    status=$?
    [[ $status == 1 ]] || exit "$status"
fi
