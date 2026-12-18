#!/usr/bin/env bash
# Docker bridge networks support multicast even on hosts without a route.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(pwd -P)
dimpl=$(cd ../dimpl && pwd -P)
# Use the image's installed toolchain instead of downloading the host pin.
docker run --rm -e CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-false}" -v "$root:/rvoip:ro" -v "$dimpl:/dimpl:ro" \
    -v rvoip-mdns-cargo:/build -w /rvoip -e CARGO_HOME=/build/cargo \
    -e CARGO_TARGET_DIR=/build/target -e CARGO_PROFILE_TEST_DEBUG=0 \
    -e CARGO_BUILD_JOBS=4 rust:1.96-bookworm \
    sh -ec 'export RUSTUP_TOOLCHAIN="$(rustup default | cut -d " " -f 1)"
            cargo test --locked -p rvoip-rtc --test mdns_query_and_gather_interop -- --test-threads=1'
