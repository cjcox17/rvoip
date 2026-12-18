#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/check-test-skips.sh
cargo test --locked -p rvoip-sip-dialog --lib --test rfc3263_failover --test register_flow_test
cargo test --locked -p rvoip-sip --features test-hooks,perf-tests --lib \
  --test session_timer_refresh_outcomes --test session_422_retry \
  --test resiliency_invariants --test register_challenge_loopback \
  --test resilience_rfc3581_rport_nat_recovery --test glare_retry_integration \
  --no-fail-fast -- --test-threads=1
cargo test --locked -p rvoip-webrtc --test turn_relay --test turn_relay_e2e --test lossy_turn_nack -- --test-threads=1
cargo test --locked -p rvoip-rtc --test simulcast_webrtc_to_rtc_interop
if [[ $(uname -s) == Darwin ]]; then
    bash scripts/test-mdns-linux.sh
else
    cargo test --locked -p rvoip-rtc --test mdns_query_and_gather_interop -- --test-threads=1
fi
cargo test --locked -p rvoip-users-core --test security_timing_attack_tests -- --ignored --test-threads=1
