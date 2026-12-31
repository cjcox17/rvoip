# RFC compliance, rvoip media (builder B): results

Branch `feat/rfc-compliance-media` of cjcox17/rvoip, on top of `6069311d`.
Plan: sudosip `docs/plans/rfc-compliance.md`, section "B: rvoip media".

Every finding was first written as a test and run on the unchanged code. The
failing line is quoted. "Compile" means the test needs an API that did not
exist, so the unchanged code could not build it.

Build note: rtp-core has an optional path dependency `../../../../dimpl`.
The worktree has no such sibling, so a symlink
`.features/rfc-compliance-media/dimpl -> ~/Projects/SudoCast/dimpl` was made
outside the repository for the build and removed at the end.

## Status

| ID | Status | Commit |
|---|---|---|
| S3 | fixed for a peer that signals a public address; **open for NATed phones** (a privately addressed peer with no edge-observed address still latches to the first sender; the edge passes no observed address) | 7ec3f1a0, 79246ef8, 1d80332a |
| S4 | fixed | c1cdeb16 |
| S7 | fixed | 79246ef8, 1d80332a |
| S8 | fixed (needs the node to flag public legs) | 1d80332a |
| H6 | fixed | 1d80332a (ptime), 426dfa7b (re-framing) |
| H7 | fixed (legacy DTLS 1.2 provider; the hybrid one already did it) | 6dcace0c |
| H8 rvoip half | not reproduced; one gap closed | 832e3a52 |
| H9 media half | fixed (measure only; the node applies the rule) | 7985648f |
| M4 | fixed | 56a737eb |
| M5 | partly fixed | 7985648f |
| M6 | fixed | f532ffcc |
| M7 | fixed | f532ffcc |
| M8 | fixed | 0a09c0ee, 426dfa7b |
| M9 | fixed | 1d80332a |
| M14 | fixed | 7985648f |
| LOW SAVPF echo | fixed | 1d80332a |
| LOW a=mid, one stream | fixed | 1d80332a |
| LOW several fingerprints | fixed | 1d80332a |
| LOW tls-id | not fixed | |
| LOW STUN after MESSAGE-INTEGRITY, 420 | fixed | 87da40d2 |
| LOW STUN FINGERPRINT check | not reproduced | |
| LOW IPv6 and host names | fixed (refused cleanly) | 1d80332a |
| LOW unknown RTCP blocks | fixed (XR blocks; packet types not reproduced) | 6248f49b |
| LOW old senders expired | fixed with S4 | c1cdeb16 |
| LOW SSRC collisions | not fixed | |
| LOW DTMF digits at INFO | fixed | 832e3a52 |
| LOW double DTMF | not reproduced | |
| LOW comfort noise only if agreed | not reproduced on the node's path | |
| LOW Opus mono when asked | not fixed | |
| LOW relayed sequence loss | not fixed | |
| LOW conference CSRC list | not fixed | |
| LOW before video (rtcp-rsize, SR/RR, CNAME) | not fixed | |

## SECURITY

### S3: plain RTP locks on to the first sender

- Failing: `transport::symmetric::tests::s3_first_packet_from_an_unsignalled_address_does_not_latch`:
  `a stranger's first packet latched the stream left: LatchInitial right: Reject`.
  `transport::udp::tests::s3_resignalling_an_unchanged_address_keeps_the_latch`:
  `an unchanged signalled address dropped the learned destination`.
  `relay::controller::tests::tests::s3_local_rtp_ports_are_not_handed_out_in_sequence`:
  `local RTP ports advance by a fixed step: [26344, 26345, ...]`.
- Fix: the first packet latches only from the signalled IP (any port) or an
  IP the application supplied as observed. A re-offer with the same address
  keeps the latch. Each allocation in a custom port range starts at a random
  port.
- NAT fallback, so NATed desk phones are not locked out: when the signalled
  IP is not globally routable (the phone's private address) and no observed
  IP was supplied, the first packet is taken from any source, as before.
  Supplying the phone's observed IP closes that gap. SRTP-authenticated
  packets latch from any address.
- Carriers whose media relay sends from another IP than its `c=` line are now
  refused unless that IP is supplied as observed, or the application opens
  the leg to any source (`LegPeerPolicy::latch_any_source`, added after the
  verifier's review; the node's `SUDOSIP_CARRIER_MEDIA_ANY_SOURCE`). Live
  test with FlowRoute.
- What is and is not fixed: a leg whose SDP names a public address takes its
  first plain-RTP packet only from that address, so S3 is closed there. A
  NATed phone names a private address; the node has no observed address to
  give (the edge does not pass one), so the NAT fallback applies and the
  first sender still wins. S3 stays open for those legs until the edge
  passes the observed address.
- Files: `rtp-core/src/transport/{symmetric,udp,allocator,mod}.rs`,
  `media-core/src/relay/controller/{mod,rtp_management,tests}.rs`,
  `rvoip-sip/src/adapters/media_adapter.rs`.

### S4: unlimited SSRC records

- Failing: `session::tests::s4_ssrc_records_are_capped_and_need_in_order_packets`:
  `assertion left == right failed left: 3149594633 right: 2863267841` (one
  packet of another SSRC was delivered and recorded).
- Fix: `session/admission.rs`. At most 8 records per leg; a new SSRC next to
  a live stream needs 3 in-order packets within 2 s; records idle 30 s are
  dropped.
- Two choices beyond the plan: the first stream of a leg (or the first after
  every record went idle) is admitted at once, so call start is not clipped;
  at the cap the least recently active record is evicted instead of refusing
  the new stream.

### S7: DTLS from any address; one bad record ends setup

- Failing: `conn::conn_test::test_bad_epoch_zero_records_do_not_end_the_handshake`
  (vendor/dtls): `Error: Util(Io(IoError(Custom { kind: Other, error: "channel closed" })))`.
  `transport::udp::tests::s7_dtls_is_taken_only_from_the_ice_nominated_address`:
  `a stranger's ClientHello reached the handshake left: 1 right: 0`.
- Fix: with an ICE-nominated address, DTLS is taken only from it; when ICE
  governs the session and nothing is nominated yet, DTLS is dropped (the
  client retransmits). In vendor/dtls an epoch-0 record that does not parse,
  or is application data or an unknown type, is dropped. Epoch-0 alerts are
  still honoured.
- Left alone: `vendor/rtc-dtls` has the same pattern but only rvoip-rtc uses
  it, not the node.
- Live test: browser calls, including one that renegotiates ICE. A leg that
  offers ICE and DTLS but never runs connectivity checks now fails its
  handshake.

### S8: SDP address unchecked

- Failing: `s8_public_leg_refuses_private_and_loopback_connection_addresses`:
  `a public leg accepted c=10.1.2.3`.
  `s8_unspecified_connection_address_is_a_hold_not_a_destination`: the answer
  lacked `a=recvonly`.
- Fix: `LegPeerPolicy { public_leg }`. On a public leg a `c=` address that is
  not globally routable fails negotiation (`SDPNegotiationFailed`, which the
  state machine answers 488). Without ICE, `0.0.0.0` is a hold: the stream
  becomes sendonly/inactive and media keeps its previous destination. With
  ICE the `c=` line is only a default and is not checked.
- A leg with no policy behaves as before. The node must set it.

## CALLS

### H6: Opus accepts only 20 ms input

- Failing: `h6_opus_reframes_any_input_length_to_20_ms` (media-core,
  `--features opus`): `a 30 ms frame is accepted: Codec(InvalidFrameSize { expected: 1920, actual: 2880 })`.
  `h6_opus_offers_and_answers_carry_ptime_20`: `offer without ptime`.
- Fix: audio for the Opus encoder is cut into 20 ms frames on a continuous
  clock; a remainder waits for the next frame. `a=ptime:20` with Opus in
  offers and answers.

### H7: DTLS connection dropped at setup end

- Failing: `h7_a_lost_final_flight_is_resent_after_the_server_returned_its_keys`
  (`tests/dtls_srtp_transport_bridge_test.rs`, `--features dtls-webrtc`):
  `the client never got the final flight again: Elapsed(())`.
- Fix: the finished association is kept 60 s
  (`dtls_srtp::DTLS_FINAL_FLIGHT_RESEND_WINDOW`) on the RTP socket's DTLS
  demux, so a repeated client flight is answered.

### H8: failed DTLS leaves the call up (rvoip half)

- Not reproduced in rvoip: a failed committed handshake already publishes
  `rvoip_sip::Event::MediaSecurityFailed { call_id, reason, .. }` whatever
  the DTLS policy (existing test `tests/dtls_srtp_call_integration.rs`).
  The node acts on it only `if secure_media`
  (sudosip `crates/sudosip-sip/src/endpoint.rs`); that condition is the bug
  and is builder D's.
- One gap closed without a test: a handshake that failed before the transport
  recorded a cause (no usable role or profile) published nothing. It now
  publishes with reason `Setup`.
- A failed re-handshake on a kept association is deliberately not reported:
  the old keys still carry the call.

### H9: nothing ends a dead call (media half)

- Test: `h9_m5_rtp_silence_is_measured_and_dtmf_follows_the_set_payload_type`
  (compile: the API did not exist).
- Fix: the transport records when the peer's last RTP was accepted.
  rvoip does not decide; a held peer may send nothing.

## MEDIUM

- **M4** failing: `session::tests::m4_dtmf_packets_are_not_counted_as_lost`:
  `DTMF packets were counted as lost left: 4 right: 0`. Fix: telephone-event
  packets are counted as received on their stream.
- **M5** failing: `dtmf_transmitter::tests::m5_events_use_the_negotiated_payload_type`:
  got `MediaReceived { payload_type: 101, ..}`. Fix: the transport and the
  transmitter use a per-leg payload type
  (`set_telephone_event_payload_type`). **Not done:** SDP negotiation still
  accepts telephone-event only on PT 101 (about 15 places in
  `media_adapter.rs` assume it), so nothing sets another value yet. An offer
  with telephone-event on another PT is answered without it.
- **M6** failing: `m6_a_backlog_behind_a_live_source_is_dropped_to_catch_up`:
  `40 frames (800 ms) of standing delay after 4 s`. Fix: 8 or more decoded
  frames queued for 1.5 s without a break are dropped down to 2. A burst that
  drains by itself is still played in full.
- **M7** failing: `m7_a_sequence_restart_is_followed`:
  `0 of 10 packets delivered after the sender restarted at 100`. Fix: three
  in-order packets behind the expected number restart the window.
- **M8** test `m8_a_leg_that_only_listens_sends_keepalives` (compile). Fix: a
  leg that sent no RTP for 15 s sends an empty RTP packet on PT 125
  (RFC 6263 §4.6). Not on legs under ICE. The receive side steps over such a
  packet's sequence number.
- **M9** failing: `m9_a_port_zero_audio_stream_is_not_answered_as_live`:
  `a disabled audio stream was answered as live`. Fix: negotiation fails.
- **M14** failing: `m14_end_of_event_repeats_are_spaced`:
  `the three end packets left within 43.5µs`. Fix: 20 ms apart.

## LOW

- SAVPF: `low_a_savpf_offer_is_answered_with_savpf`: `the offered profile was not echoed`.
- a=mid: `sdp_sections::tests::low_a_single_section_offer_keeps_its_mid_in_the_answer`: `the answer dropped a=mid`.
- Fingerprints: `dtls_negotiator::tests::low_several_fingerprints_accept_the_supported_hash`:
  `SDPNegotiationFailed`. The SHA-256 one is used; two for one hash is still an error.
- IPv6 / host names: `low_ipv6_and_host_name_connection_addresses_are_refused_cleanly`:
  an IPv6 `c=` was accepted on an IPv4 leg. Now refused, as host names are.
- STUN: `low_attributes_after_message_integrity_are_ignored`:
  `an attribute after MESSAGE-INTEGRITY was honoured` (an unauthenticated
  USE-CANDIDATE). `low_an_unknown_required_attribute_is_answered_420`:
  `left: SuccessResponse right: ErrorResponse`. FINGERPRINT was already
  verified (`a_flipped_byte_fails_the_fingerprint_and_is_discarded`).
- XR: `low_an_unknown_xr_block_is_skipped_by_its_length`:
  `RtcpError("Unknown XR block type: 99")`. Unknown RTCP packet types were
  already skipped (`RtcpCompoundPacket::parse_tolerant`).
- DTMF digits in logs: four log lines carried the digit (three at INFO, one
  WARN). No test; changed by inspection. They log the event, not the digit.

Not fixed, and why:

- **tls-id**: sending and comparing it changes when a browser's association
  is treated as new. Without a browser to test against, the risk to calls
  that work today is higher than the gain; a peer that starts a new
  handshake is already answered (`spawn_dtls_rehandshake_watch`).
- **SSRC collisions** (RFC 3550 §8.2): needs the session to change its own
  SSRC mid-call, which conflicts with one continuous outgoing stream per leg.
- **Opus mono**, **relayed sequence loss**, **CSRC list**, **rtcp-rsize,
  SR/RR for video, one CNAME per endpoint**: not started. Each changes the
  relay or RTCP send path and needs its own change with interop tests.
- **Double DTMF**: not reproduced; the relay path has no in-band tone
  detector, so a digit cannot be reported twice.
- **Comfort noise**: not reproduced on the node's path; comfort noise is off
  unless `set_comfort_noise(true)` is called, and sudosip never calls it.
  With it on, forwarding is gated per controller, not per leg.

## For builder D

All additive. Nothing changes until the node calls it, except the S3 default
latch policy, S4, S7 and the M-level fixes.

**S8 and S3, per leg**: `rvoip_sip::adapters::media_adapter`:

```rust
pub struct LegPeerPolicy {
    pub public_leg: bool,             // default false
    pub observed_peer_ips: Vec<IpAddr>, // default empty
    pub latch_any_source: bool,       // default false (added after review)
}
pub fn set_leg_peer_policy(session_id: &SessionId, policy: LegPeerPolicy);
pub fn leg_peer_policy(session_id: &SessionId) -> Option<LegPeerPolicy>;
pub fn clear_leg_peer_policy(session_id: &SessionId);
// The entry is also dropped when its session is removed from the session
// store (`SessionStore::remove_quiesced_session_exact`, the one place every
// session lifetime ends; test `removing_a_session_forgets_its_leg_peer_policy`).
// Before the verifier's review nothing outside tests cleared it.
// An inbound leg can be given its policy by the stack itself, before the
// session exists: `Config::inbound_leg_peer_policy`.
```

Set it before the leg's SDP is negotiated: before accepting an inbound call,
right after creating an outbound one. `public_leg: true` for carrier legs
(their SDP must carry a public address). Desk-phone legs behind NAT signal
private addresses: leave `public_leg` false and put the source IP the edge
saw in `observed_peer_ips` (the edge must pass it to the node; it does not
today). A free function was used because the per-session API is in builder
A's files; a `SessionHandle` wrapper would be the natural home.

Lower level: `rvoip_rtp_core::transport::{InitialLatchPolicy, is_globally_routable_ip}`,
`SymmetricRtpPolicy::initial_latch` (default `TrustedOrNatFallback`; also
`AnySource`, `TrustedOnly`), `UdpRtpTransport::set_trusted_source_ips`,
`MediaSessionController::set_trusted_source_ips(&dialog, Vec<IpAddr>)`,
`PortAllocatorConfig::randomize_each_allocation` (on for controller port
ranges).

**S4**: `rvoip_rtp_core::session::{MAX_REMOTE_SSRCS = 8, NEW_SSRC_PROBATION_PACKETS = 3, SSRC_IDLE_EXPIRY = 30 s}`. Constants, not settings.

**H8**: `rvoip_sip::Event::MediaSecurityFailed { call_id, reason: MediaSecurityFailure, .. }`
(`Timeout | Handshake | FingerprintMismatch | Setup`). Published in every
DTLS mode. Hang the leg up on it without the `secure_media` condition.

**H9**: `SessionHandle::media_diagnostics()` now carries
`rtp_silent_for: Duration` and `rtp_ever_received: bool`
(`rvoip_sip::MediaDiagnostics`). Also
`MediaSessionController::rtp_silent_for(&dialog) -> Option<Duration>`. RTP
and telephone-events count; RTCP, STUN and DTLS do not; a peer's RFC 6263
keepalive counts. Poll it and end a leg that is not on hold after 60 s; never
on hold. The 12 h maximum length is the node's own timer.

**H7**: `rvoip_rtp_core::dtls_srtp::DTLS_FINAL_FLIGHT_RESEND_WINDOW` (60 s). Nothing to call.

**M8**: `MediaSessionController::set_rtp_keepalive_interval(Option<Duration>)`,
default `DEFAULT_RTP_KEEPALIVE_INTERVAL` (15 s), `None` is off.
`RTP_KEEPALIVE_PAYLOAD_TYPE = 125`.

**M5**: `MediaSessionController::set_telephone_event_payload_type(&dialog, u8)`,
default 101. Nothing calls it yet.

**S7**: `MediaSessionController::set_dtls_ice_only(&dialog, bool)`; the media
adapter calls it.

Needs in builder A's area: none required. Optional: a `SessionHandle` method
for `LegPeerPolicy`.

## Live tests needed

- Desk phone behind NAT, with and without the edge-observed IP: audio both ways, hold and resume.
- FlowRoute inbound and outbound: audio both ways (S3 refuses a relay that sends from another IP than its `c=` line).
- Browser call: setup time, hold/resume, network change with ICE restart (S7, H7).
- Opus browser leg bridged to a G.711 leg with 30 ms packets (H6).
- DTMF from desk phone and carrier into an IVR; digits sent to a carrier (M4, M14).
- A call left on hold for several minutes, then resumed (M8 keepalive, H9).

## Commands

Environment: `CARGO_TARGET_DIR=.features/rfc-compliance-media/.target`, Rust 1.91.0.

| Command | Exit | Result |
|---|---|---|
| `cargo fmt --all -- --check` | 0 | clean |
| `cargo clippy -p rvoip-rtp-core --all-targets -- -D warnings` | 0 | |
| `cargo clippy -p rvoip-rtp-core --all-targets --features dtls-webrtc -- -D warnings` | 0 | |
| `cargo clippy -p rvoip-media-core --all-targets -- -D warnings` | 0 | after clearing three lints that were already in a `bridge.rs` test |
| `cargo clippy -p rvoip-media-core --all-targets --features dtls-srtp,opus -- -D warnings` | 0 | |
| `cargo clippy -p rvoip-ice-core --all-targets -- -D warnings` | 0 | |
| `cargo clippy -p dtls --all-targets -- -D warnings` | 0 | |
| `cargo clippy -p rvoip-sip --all-targets --features dtls-srtp -- -D warnings` | 101 | stops in its dependency `rvoip-sip-transport` (`tls/mod.rs`, four deprecated rustls calls; builder A's crate, untouched here) before rvoip-sip is checked |
| `cargo clippy -p rvoip-sip --all-targets --features dtls-srtp,opus` (no `-D`) | 0 | no warning in `media_adapter.rs`, `sdp_sections.rs` or `dtls_negotiator.rs` |
| `timeout 3000 cargo test -p rvoip-rtp-core` | 0 | 523 passed, 0 failed. A first run had 1 failure, `api::server::tests::plain_rtp_server_starts_without_dtls`: `Failed to bind RTCP socket: Address already in use` (a port taken by another process); it passed on the re-run and in the run below |
| `timeout 3000 cargo test -p rvoip-rtp-core --features dtls-webrtc` | 0 | 531 passed, 0 failed |
| `timeout 3000 cargo test -p rvoip-media-core` | 0 | 438 passed, 0 failed |
| `timeout 3000 cargo test -p rvoip-media-core --features dtls-srtp,opus` | 0 | 456 passed, 0 failed |
| `timeout 3000 cargo test -p rvoip-ice-core` | 0 | 26 passed, 0 failed |
| `timeout 3000 cargo test -p dtls` | 0 | 71 passed, 0 failed |
| `timeout 3000 cargo test -p rvoip-sip --features dtls-srtp,opus --no-fail-fast` | 0 | 1812 passed, 0 failed, 8 ignored (none added here) |
| `timeout 3000 cargo test -p rvoip-sip --features dtls-srtp` | 101 | lib: 945 passed, 1 failed: the new `h6_opus_offers_and_answers_carry_ptime_20`, which needs Opus. It is now gated on the `opus` feature; this feature set was not run again |

Not run: `cargo test -p rvoip-sip` with default features, the workspace as a
whole, and sudosip against this branch.
