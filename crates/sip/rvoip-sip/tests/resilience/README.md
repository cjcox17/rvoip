# SIP resilience regression tests

Run `bash scripts/test-resilience.sh` from the RVoIP workspace. The script
adds tests that require the timer and ownership probes to the normal Cargo
coverage. It also checks WebRTC relay, simulcast and multicast, then runs the
three authentication timing tests serially. Use an otherwise idle machine.
macOS uses a Linux Docker bridge for the multicast cases. Mount the sibling
dimpl checkout and cache the Rust 1.96 Bookworm image before offline runs.

| Scenario | Where the assertions live |
| --- | --- |
| Lost INVITE, stale ringing, duplicate success, OPTIONS retransmit and cleanup | sip-dialog tests/rfc3263_failover.rs |
| Duplicate and older reliable 183, missing PRACK at 64 × T1 | rfc3263_failover.rs and sip-dialog src/transaction/server/reliable_invite.rs |
| NAPTR/SRV resolution, candidate failure, UDP to TCP, late fork ACK/BYE | sip-transport tests/resolver_hickory_e2e.rs and sip-dialog tests/rfc3263_failover.rs |
| UPDATE crossing re-INVITE in either direction, 491 selection, stable SDP rollback | rvoip-sip src/state_machine/executor.rs and tests/glare_retry_integration.rs |
| Source port rewrite and lost mapping after repeated refreshes | rfc3581_rport_nat_recovery.rs and tests/session_timer_refresh_outcomes.rs |
| Session expiry, 408, 481, 503 cooldown, bounded 422 retries and ownership release | tests/session_timer_refresh_outcomes.rs, tests/session_422_retry.rs and tests/resiliency_invariants.rs |
| Silent flow deadline and concurrent registration refresh admission | sip-dialog src/manager/core.rs and rvoip-sip src/adapters/session_event_handler.rs |
| Matching CANCEL, lost final INVITE response with inbound ACK watchdog disabled | tests/resiliency_invariants.rs |
| Local REGISTER digest challenge | tests/register_challenge_loopback.rs |

The DNS and candidate tests exercise separate layers. The proxy fixture
controls transport results in process. The SudoSIP release suite separately
drains a real Kamailio edge with an established dialog. These tests do not
certify a live failover between two proxy products. The Asterisk and
FreeSWITCH restart placeholder remains excluded.

The WebRTC relay tests use a local UDP TURN server. Relay-only policy fails
if no allocation succeeds. TURN over TCP or TLS is outside this driver.
The live VAPI check requires a separate account and stays manual. Exclude
live integrations, benchmarks and long soaks from blanket ignored-test runs.
