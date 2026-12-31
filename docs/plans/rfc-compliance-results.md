# rfc-compliance results: builder A (rvoip signalling)

Branch `feat/rfc-compliance` of cjcox17/rvoip, based on `6069311d`.
Plan: sudosip `docs/plans/rfc-compliance.md`, section "A: rvoip signalling".

Environment for every command below:
`PATH=/opt/homebrew/opt/rustup/bin:$PATH CARGO_HOME=<SudoCast>/.rvoip-cargo CARGO_TARGET_DIR=<SudoCast>/.features/rfc-compliance/.target-rvoip`.

Setup deviation: `crates/media/rtp-core/Cargo.toml` names the path dependency
`../../../../dimpl`, which did not exist beside this worktree, so cargo could
not load the workspace. I created the symlink
`.features/rfc-compliance/dimpl -> <SudoCast>/dimpl` (builder B's folder has
the same link). Nothing inside `dimpl` was changed.

## S1: INVITE with an unknown To tag (fixed)

- Failing test (unchanged code):
  `manager::core::outbound_flow_handler_tests::s1_unknown_to_tag_invite_is_answered_481_and_creates_nothing`
  → `assertion left == right failed: an unknown-To-tag INVITE must not create a dialog  left: 1 right: 0`.
- Fix: the transaction-event ingress (`handle_unassociated_transaction_event`,
  the path the node uses) now answers `481` when the INVITE has a To tag and
  no dialog matches, before `handle_initial_invite` runs. No dialog, no
  `IncomingCall`, no media. (The manual `handle_invite_for_owner` path already
  did this.)
- Regression tests: `s1_initial_invite_without_to_tag_still_creates_a_call`,
  `s1_reinvite_on_known_dialog_is_not_rejected` (re-INVITE reaches the app as
  `ReInvite`). Hold/resume/transfer suites are run in the final gates.
- Files: `crates/sip/sip-dialog/src/manager/core.rs`.
- Commands: `cargo test -p rvoip-sip-dialog --lib s1_` → exit 101 before
  (2 passed, 1 failed), exit 0 after (3 passed).
- Live test: a forged in-dialog INVITE sent straight to a node gets 481.

## S6: any parse error closes the stream connection (fixed)

- Failing tests (unchanged code):
  - `transport::tls::inbound_framing_tests::s6_tls_framed_but_unparseable_message_does_not_poison_the_stream`
    → `a framed but unparseable message must not close the connection: Err(failed to parse SIP message)`.
  - `transport::tcp::tests::s6_tcp_bad_message_gets_400_and_the_connection_survives`
    → `the connection was closed instead of answering 400`.
- Fix: (1) `sip-core` `framing::recover_stream_frame_after_syntax_error`
  returns the message boundary when the header block has a bad line but
  exactly one well-formed Content-Length (never when a bad line could be a
  length header, never for size/length errors). (2) TLS and TCP readers
  consume exactly that message, answer `400 Bad Request` built from the raw
  Via/From/To/Call-ID/CSeq lines (`transport/stream_reject.rs`; no answer to
  a response or an ACK), and keep the connection. Parser rejections of a
  correctly framed message get the same treatment. Unframeable input (no or
  duplicate/invalid Content-Length, over-long line, oversize) still closes.
  16 rejected messages in a row close the connection.
- Files: `crates/sip/sip-core/src/framing.rs`,
  `crates/sip/sip-transport/src/transport/{mod.rs,stream_reject.rs,tls/mod.rs,tcp/connection.rs,tcp/mod.rs}`.
- Commit: `f059f271`.
- Commands: `cargo test -p rvoip-sip-transport --lib s6_` → exit 101 before
  (0 passed, 2 failed); `cargo test -p rvoip-sip-transport` → exit 0 after
  (lib 151 passed); `cargo test -p rvoip-sip-core --lib framing` → 11 passed.
- Not verified: the TLS reader loop's 400 write is covered at the
  frame-parser level and by the shared helper, not by a TLS socket test (the
  TCP path has the socket test). WebSocket is message-framed and unchanged.
- Live test: send one request with a colon-less header line over the
  edge-to-node TLS connection; expect 400 and later calls on the same
  connection to work.

## S2 + M11: 3xx redirects followed with no checks (fixed)

- Failing test (unchanged behaviour, i.e. automatic following on):
  `redirect_not_followed_by_default::default_config_does_not_follow_302_and_reports_targets_to_the_app`
  → `assertion left == right failed: a 3xx must not be followed automatically by default  left: 1 right: 0`.
- Fix: new `Config::follow_redirects` (default `false`). With it off, a 3xx
  to an initial INVITE publishes `Event::CallRedirected` and then ends the
  attempt through the normal failure path (`CallFailed` with the 3xx status);
  no request is sent to any Contact target. `true` restores the old follow
  (max 5 hops) for plain user agents; `tests/redirect_follow.rs` opts in.
- What I treated as M11: the 3xx Contact list was used raw, in header order.
  `ordered_redirect_targets` now keeps only parseable `sip:`/`sips:` URIs,
  orders by q-value (highest first), de-duplicates and caps the list at 10
  (`MAX_REDIRECT_TARGETS`), for both the event and the opt-in follower.
- Files: `crates/sip/rvoip-sip/src/api/{events.rs,unified.rs,callback_peer.rs}`,
  `src/adapters/session_event_handler.rs` (signalling adapter),
  `tests/redirect_not_followed_by_default.rs`, `tests/redirect_follow.rs`.
- Commands: `cargo test -p rvoip-sip --test redirect_not_followed_by_default`
  → exit 101 before; `cargo test -p rvoip-sip --test redirect_not_followed_by_default --test redirect_follow`
  → exit 0 after (1 + 4 passed).
- Live test: a carrier/phone answering 302 → node gets the event, applies
  routing; nothing is dialled by rvoip itself.

## H1: hangup in OnHold, HoldPending or Resuming sends no BYE (fixed)

- Failing tests (unchanged code), `tests/hangup_while_held.rs`:
  - `h1_hangup_on_hold_sends_bye` → `hangup while OnHold sent no BYE: the peer never saw the call end`
  - `h1_hangup_while_hold_is_pending_sends_bye` → `hangup while HoldPending sent no BYE: ...`
  - `h1_hangup_while_resuming_sends_bye` → `hangup while Resuming sent no BYE: ...`
  - `h1_unhandled_hangup_is_an_error_and_does_not_poison_a_later_hangup` →
    `hangup of an unanswered inbound call has no transition and must be an error`
- Fix: `default.yaml` gains `HangupCall` rows for OnHold (SendBYE) and
  HoldPending/Resuming (ClearPendingReinvite + SendBYE) → Terminating; the
  coordinator joins the BYE confirmation for those states as it does for
  Active. `UnifiedCoordinator::hangup` now returns
  `SessionError::InvalidTransition` when the table has no hangup transition
  for the call's role/state and teardown is not already running; the check
  runs before the session's single retained hangup operation starts, so a
  refused hangup does not swallow a later valid one. "Two holds at once" rows
  are untouched.
- Files: `crates/sip/rvoip-sip/state_tables/default.yaml`,
  `src/api/unified.rs`, `src/state_machine/executor.rs`, `tests/hangup_while_held.rs`.
- Commands: `cargo test -p rvoip-sip --test hangup_while_held` → exit 101
  before (0 passed, 4 failed); with `--test signaling_only_hold_resume --test state_machine_wiring_manifest`
  → exit 0 after (4 + 1 + 13 passed).
- Live test: hold a call from the softphone and from a desk phone, hang up
  while held: the far end must drop at once.

### H2: AckTimeout never raised: fixed

- Failing test first: `crates/sip/rvoip-sip/tests/ack_timeout_sends_bye.rs`
  `h2_unacked_2xx_is_ended_with_bye_when_the_ack_wait_expires`; on unchanged
  code exit 101: `the ACK wait expired but no BYE was sent for the unacknowledged 2xx`.
- Fix: new `Config::ack_timeout_secs` (default 32 = 64*T1,
  `with_ack_timeout_secs`); the accepted-call watchdog now waits
  `min(ack_timeout_secs, setup_teardown_timeout_secs)` instead of 120 s, and
  when it fires it sends an in-dialog BYE (`Reason: SIP;cause=408;text="ACK not received"`)
  before the existing `DialogTimeout` release (`CallFailed` 408). The
  `CallHandlerDecision::Accept` path of `CallbackPeer` armed no ACK watchdog
  at all; it does now.
- Not done: `TransactionEvent::AckTimeout` in sip-dialog is still never
  emitted. The session-level watchdog is the one owner of the timeout, so a
  second emitter would race it. The variant is left as it was.
- Files: `rvoip-sip/src/api/unified.rs`, `src/api/callback_peer.rs`,
  `src/adapters/dialog_adapter.rs` (`send_ack_timeout_bye_exact`),
  `state_tables/default.yaml` (comment only), the test.
- Commands: `cargo test -p rvoip-sip --test ack_timeout_sends_bye` before: exit 101
  (0 passed, 1 failed); after: exit 0 (1 passed).
- Live test: answer a call from a client that drops the ACK; the node should
  send BYE about 32 s later.

### H3: re-INVITE ACK ignores the stored route: fixed

- Failing tests first (`sip-dialog/src/transaction/method/ack.rs`):
  `h3_ack_for_reinvite_2xx_follows_the_dialog_route_set`
  (`the ACK for a re-INVITE 2xx must carry the dialog route set left: [] right: ["sip:edge-a.example.com;lr", "sip:edge-b.example.com;lr"]`)
  and `h3_ack_for_reinvite_2xx_ignores_record_route_in_the_response`.
- Fix: the 2xx ACK template keeps the Route headers of an in-dialog INVITE
  (To tag present) and the ACK is built with exactly those, so it takes the
  same path as the re-INVITE; a Record-Route in or missing from the re-INVITE
  2xx no longer decides the route. Initial INVITEs are unchanged
  (Record-Route reversed). The next hop is still the top Route.
- Files: `sip-dialog/src/transaction/method/ack.rs`.
- Commands: `cargo test -p rvoip-sip-dialog --lib h3_` before: exit 101
  (0 passed, 2 failed); `cargo test -p rvoip-sip-dialog --lib ack` after:
  exit 0 (71 passed).
- The two tests were committed one commit early, inside the H2 commit
  (`da06f057`), by mistake; they fail there and pass from the H3 commit on.
- Live test: hold and resume a call through the edge; the ACK must reach the
  edge and the far end (no repeated 200 OK in the edge trace).

### H4: edge-node connection closed at 300 s idle or 3,600 s age: fixed for TLS, with one limit

- Failing test first: `sip-transport/src/transport/tls/mod.rs`
  `h4_aged_tls_connection_finishes_open_work_and_takes_no_new_work`; on
  unchanged code exit 101:
  `the response to a request sent before the age limit was lost with the connection`.
- Fix: at the idle or age limit a TLS connection is now *retired* instead of
  closed. Retired means: no send that looks a connection up by destination
  picks it (the next request dials a new one), but exact-flow sends and
  everything arriving on it still work. It is closed once it has carried
  nothing for `drain_quiet` (3 x handshake timeout = 30 s by default), and at
  the latest one idle timeout (300 s) after it was retired.
- Limit, stated plainly: the transport cannot see transactions or dialogs, so
  "nothing uses it" is measured as "nothing was sent or received on it for
  30 s". A transaction that stays silent longer than that on a retired
  connection (an INVITE ringing with no further provisional) gets its final
  answer on a fresh connection instead (the non-exact send path dials).
  Dialogs do not pin a connection: in-dialog requests look one up by
  destination and dial when there is none.
- Only the TLS transport was changed (it is the node-to-edge transport). The
  WS/WSS transports still close at the limit; TCP uses a separate pool.
- Files: `sip-transport/src/transport/runtime.rs` (`drain_quiet`,
  `drain_deadline`, test `h4_retired_connection_closes_only_after_a_quiet_period`),
  `sip-transport/src/transport/tls/mod.rs`.
- Commands: `cargo test -p rvoip-sip-transport --lib h4_` before: exit 101
  (0 passed, 1 failed); `cargo test -p rvoip-sip-transport --lib` after:
  exit 0 (153 passed).
- Live test: keep a call up across the one-hour age of the node-to-edge
  connection (or watch the node log for "retiring") and check hold, resume
  and hangup still work afterwards.

### H5: PRACK sent with no route: fixed

- Failing test first: `sip-dialog/src/manager/core.rs`
  `h5_prack_follows_the_record_route_of_the_reliable_provisional`; on
  unchanged code exit 101:
  `PRACK must carry the route recorded in the reliable provisional left: [] right: ["sip:127.0.0.1:5080;lr"]`.
- Fix: the provisional response that creates the early dialog (first To tag)
  now sets the dialog route set from its Record-Route (reversed, UAC side),
  so PRACK and early UPDATE carry Route and go to the recording proxy. The
  2xx still overlays it on confirmation.
  `handle_transaction_provisional_response` became `pub(crate)` for the test.
- Files: `sip-dialog/src/manager/transaction_integration.rs`, `manager/core.rs` (test).
- Commands: `cargo test -p rvoip-sip-dialog --lib h5_` before: exit 101
  (0 passed, 1 failed); `cargo test -p rvoip-sip-dialog --lib prack` after:
  exit 0 (3 passed).
- Live test: an outbound call to a carrier that sends `Require: 100rel` on
  183; the PRACK must go through the edge and be answered 200.

### H9 (signalling half): session timers: not reproduced

- RFC 4028 is already implemented in the pinned rvoip: Session-Expires and
  Min-SE negotiation, 422 with Min-SE, refresh by UPDATE or re-INVITE, and
  BYE (`Reason: SIP;cause=408`) when the refresh fails or the peer, as
  refresher, lets the session expire. It is off by default
  (`Config::session_timer_secs = None`), and sudosip leaves it off
  (`sudosip-sip/src/config.rs` default `session_timer_secs: None`), which is
  why the audit saw no timer on the wire.
- Evidence, existing tests, unchanged code, all pass:
  `cargo test -p rvoip-sip --features test-hooks --test session_timer_failure_integration --test session_timer_integration --test session_timer_refresh_outcomes --test session_timer_rfc4028_uac --test session_timer_rfc4028_uas`
  exit 0 (1 + 1 + 16 + 2 + 7 passed), and
  `cargo test -p rvoip-sip --test session_422_retry` exit 0 (8 passed).
  Named cases: `non_refresher_sends_408_bye_before_the_session_expires`,
  `in_dialog_refresh_below_the_min_se_floor_gets_422`,
  `supporting_caller_below_the_floor_gets_422_with_min_se_90`.
- No rvoip change. The node has to turn it on: see "For builder D".

### M1: requests that got no final answer: fixed

- Failing tests first: `crates/sip/rvoip-sip/tests/final_answers_m1.rs`, on
  unchanged code exit 101 (0 passed, 4 failed):
  `UPDATE with an old CSeq got no final answer`,
  `UPDATE while ringing got no final answer`,
  `an unknown method got no final answer`,
  `REFER with no Refer-To got no final answer`.
- Fix (sip-dialog): `DialogManager::answer_unprocessable_request` answers
  405 + `Allow` for a method with no handler, 500 + `Retry-After` (random
  0-10 s) for an in-dialog UPDATE/INFO/REFER/MESSAGE/OPTIONS whose CSeq is
  below the dialog's remote CSeq, and 400 for an in-dialog REFER with no
  usable Refer-To. A re-INVITE with an old CSeq gets the same 500. A UAS
  dialog now records the INVITE's CSeq as its remote sequence number (it was
  left 0, which disabled every order check until the first re-INVITE).
- Fix (rvoip-sip): four wildcard rows in `default.yaml` answer 491 to a
  re-INVITE or UPDATE that arrives in a state with no row of its own
  (ringing, answering, tearing down). The YAML loader silently dropped any
  wildcard row whose event has fields (it split its internal hand-off on
  `:`); it now uses a separator that cannot occur and refuses a table with a
  wildcard row it cannot load.
- Behaviour to know: an UPDATE *without* SDP during ringing also gets 491,
  not 200. 488 is still sent only for an unacceptable offer in an established
  call (existing code).
- Files: `sip-dialog/src/manager/core.rs`, `manager/dialog_operations.rs`,
  `protocol/invite_handler.rs`, `transaction/utils/response_builders.rs`
  (`ALLOWED_METHODS`, `allow_header`, `create_out_of_order_response`),
  `rvoip-sip/state_tables/default.yaml`, `src/state_table/yaml_loader.rs`.
- Commands after: `cargo test -p rvoip-sip --test final_answers_m1` exit 0
  (4 passed); `cargo test -p rvoip-sip-dialog --lib` exit 0 (717 passed);
  `cargo test -p rvoip-sip --test glare_retry_integration --test reinvite_target_refresh --test signaling_only_hold_resume --test state_machine_wiring_manifest --test state_table_edge_cases --test state_table_validation_tests --test teardown_rfc_state_table_tests --test update_notify_auth_retry --test final_answers_m1`
  exit 0 (1 + 2 + 1 + 13 + 11 + 12 + 13 + 9 + 4 passed).
- Live test: a desk phone or carrier that numbers BYE at or below its INVITE
  CSeq (not RFC-legal, but seen in the field) would now have that BYE
  refused; watch the first calls for a 500 on BYE.

### M2: unknown Require: fixed

- Failing tests first: `crates/sip/rvoip-sip/tests/require_m2.rs`, on
  unchanged code exit 101 (1 passed, 2 failed): INVITE and OPTIONS with
  `Require: frobnicate` were both answered 200 (`left: 200 right: 420`).
- Fix: `response_builders::unsupported_required_extensions` compares every
  `Require` tag with `SUPPORTED_EXTENSIONS` (`100rel`, `timer`); an initial
  INVITE, a re-INVITE and every non-INVITE request except BYE and CANCEL get
  420 with `Unsupported: <tags>` before anything is created.
  `Require: replaces` is refused too, because inbound Replaces is not
  implemented (see the LOW list).
- Files: `sip-dialog/src/transaction/utils/response_builders.rs`,
  `protocol/invite_handler.rs`, `manager/core.rs`, the test.
- Commands after: `cargo test -p rvoip-sip --test require_m2` exit 0 (3 passed).
- Not covered: BYE and CANCEL with an unknown Require are still processed
  (refusing a hangup helps nobody).

### M3: busy-lamp SUBSCRIBE: not fixed in rvoip (left to builder C, as the plan says)

- The edge answers it: `deploy/kamailio/kamailio.cfg.tmpl` route
  `MWI_SUBSCRIBE` in the sibling sudosip worktree already sends
  `489 Bad Event` with `Allow-Events: message-summary` for `Event: dialog`
  (builder C's change), so such a SUBSCRIBE never reaches a node.
- Checked in rvoip anyway: a probe test (SUBSCRIBE `Event: dialog` sent
  straight to a `CallbackPeer`) got `200`, not 489, because rvoip-sip ships a
  dialog event package (`api/dialog_package.rs`) and its subscription manager
  accepts the subscription. That is a library feature the application
  chooses to serve, so it was not turned off here; the probe was removed
  again and is not in the tree.
- If a node must refuse it too (defence in depth), that is a node decision
  for builder D: do not install the dialog package handler, or reject the
  subscription in the application callback.

### M10: SDP answer in the ACK ignored: fixed for re-INVITE; initial INVITE not reproduced

- Initial INVITE without SDP: already handled (`handle_ack_received_session`
  feeds the ACK body to `DialogACK`; a missing or bad answer ends the call
  with BYE). Not reproduced, no change.
- re-INVITE without SDP: failing test first,
  `crates/sip/rvoip-sip/tests/ack_answer_m10.rs`
  `m10_answer_in_the_ack_of_an_offerless_reinvite_is_applied`; on unchanged
  code exit 101: `the SDP answer in the ACK of an offerless re-INVITE was ignored`.
- Fix: answering a re-INVITE that has no SDP marks the session
  (`SessionState::reinvite_ack_answer_pending`); the ACK's SDP is then
  negotiated as the answer to the offer sent in the 200 (new `DialogACK` rows
  for `Active` and `OnHold`, no state change) and the usual
  `RemoteCallOnHold` / `RemoteCallResumed` events follow. A missing or
  unusable answer leaves the call as it was and publishes the existing
  renegotiation-failure event; it does not hang up.
- Files: `rvoip-sip/src/session_store/state.rs`, `src/state_machine/actions.rs`,
  `src/adapters/session_event_handler.rs`, `state_tables/default.yaml`, the test.
- Commands after: `cargo test -p rvoip-sip --test ack_answer_m10 --test signaling_only_hold_resume --test state_machine_wiring_manifest --test state_table_validation_tests --test state_table_edge_cases`
  exit 0 (1 + 1 + 13 + 12 + 11 passed).
- Unverified: tested with signalling-only media. Whether a changed RTP
  address in such an answer re-targets real media depends on
  `negotiate_sdp_as_uac_lane_owned` in `media_adapter.rs` (builder B's file,
  called, not changed). Live test: a hold or resume from a PBX that sends
  re-INVITE without SDP.

### M13: transfer edge cases: partly fixed

- REFER while on hold: fixed. Failing test first,
  `rvoip-sip/tests/teardown_rfc_state_table_tests.rs`
  `m13_refer_while_on_hold_is_accepted_like_on_an_active_call`
  (`REFER while OnHold has no transition`); `TransferRequested` had a row for
  `Active` only, so a REFER arriving while this side holds the call got no
  final response. New `OnHold` row in `default.yaml`, same actions, state
  stays `OnHold`. After: `cargo test -p rvoip-sip --test teardown_rfc_state_table_tests --test state_machine_wiring_manifest`
  exit 0 (14 + 13 passed). Table-level test only; no end-to-end REFER-on-hold
  call was run.
- Final NOTIFY report: not reproduced by reading, no test written. rvoip
  sends the final sipfrag with `Subscription-State: terminated;reason=noresource`
  (`dialog_adapter.rs` ~5670) from `SendTransferNotifySuccess` /
  `SendTransferNotifyFailure`. Whether the node triggers those for its own
  B2BUA transfers is a node question (builder D).
- Success before the target answers: not reproduced by reading, no test
  written. As transferor, rvoip publishes `ReferCompleted` only on a final
  2xx sipfrag and `ReferProgress` on 1xx (`session_event_handler.rs` ~6890);
  as transferee, `SendTransferNotifySuccess` is tied to the transfer leg being
  established. If the node reports success earlier, that is in sudosip.

### LOW no resends on TLS: fixed (server INVITE Timer G); the rest not reproduced

- Already correct on unchanged code (existing tests
  `reliable_transport_does_not_start_timer_a`, `..._timer_e`,
  `reliable_transport_uses_zero_timer_j`, `..._timer_k`): client INVITE and
  non-INVITE requests are not resent on TCP/TLS/WS.
- Reproduced: a non-2xx final answer to an INVITE was resent on TLS. Failing
  test first, `sip-dialog/src/transaction/server/invite.rs`
  `reliable_transport_does_not_retransmit_the_final_response`, exit 101
  (`left: 2 right: 1`).
- Fix: Timer G starts only on UDP. Timer H (wait for ACK) is unchanged.
  Timer I (how long a confirmed server INVITE transaction lingers, zero on a
  reliable transport by the RFC) was left at its configured value: making it
  zero broke two existing tests that observe the Confirmed state on TCP
  (`ingress_authorization_binds_non_2xx_ack_to_transport_peer`,
  `non_2xx_ack_at_response_write_boundary_is_transaction_owned`), and it sends
  nothing on the wire either way. The UAS core still resends a 2xx until
  the ACK on every transport, as RFC 3261 section 13.3.1.4 requires.
- After: `cargo test -p rvoip-sip-dialog --lib transaction::server` exit 0 (26 passed).

### LOW signalling (one commit; the items share files)

Failing tests first: `crates/sip/rvoip-sip/tests/low_signalling.rs` on
unchanged code, `cargo test -p rvoip-sip --test low_signalling`, exit 101,
0 passed 7 failed (the eighth test was added after and checked against the
code without its fix, see Allow). After: exit 0, 8 passed.
`cargo test -p rvoip-sip-dialog --lib` exit 0 (719 passed).

| Item | Status | Failing line on unchanged code | Fix |
|---|---|---|---|
| Max-Forwards 70 | not reproduced | (passes) `low_outgoing_invite_carries_max_forwards_70_and_allow` | every client builder already defaults to 70 |
| Allow in INVITE | fixed | `Allow in the INVITE` (run with the builder change reverted) | `InviteBuilder` adds `Allow` (`client/builders.rs`) |
| Allow in 2xx | fixed | `Allow in the 2xx to INVITE` | `response_lifecycle.rs` and `manager/unified.rs::build_response` add `Allow` to a 2xx for INVITE |
| Allow in 405 | fixed with M1 | | |
| Full OPTIONS answer | fixed | `Allow lacks NOTIFY: INVITE, BYE, CANCEL, ACK, OPTIONS, UPDATE, INFO, REFER` | answer uses `ALLOWED_METHODS`, adds `Accept: application/sdp` and `Supported: 100rel, timer` |
| 482 merged request | fixed (while the first INVITE is still being set up) | `left: 500 right: 482` | `DialogManager::refuse_initial_invite`: an INVITE without To tag with the Call-ID, From tag and CSeq of an early dialog, on another transaction, gets 482 |
| 415 | fixed | `INVITE answered` (no final answer at all) | INVITE without To tag whose body has a Content-Type other than `application/sdp` or `multipart/*` gets 415 with `Accept` |
| 416 | fixed | `left: 200 right: 416` | INVITE without To tag whose Request-URI is not sip, sips or tel gets 416 |
| One To tag for 487 | fixed | `left: Some("rvoip-<32 hex>") right: Some("<8 hex>")` | the 487 after CANCEL is stamped with the dialog's tag (the one the 180 carried) |
| Longer dialog tags | fixed | `a dialog tag needs at least 64 bits of randomness, got 8 hex characters` | `Dialog::generate_local_tag` and the subscription manager use 64 random bits (16 hex) |
| INVITE with Replaces | partly fixed | `left: 200 right: 481` | a `Replaces` header naming no dialog gets 481. One that names a live dialog is still passed up as an ordinary new call: replacing the dialog and authorising it is not implemented. `Require: replaces` gets 420 (M2) |
| Forked early dialogs | partly fixed | `sip-dialog` lib test `low_provisional_from_a_second_fork_is_acknowledged_on_that_fork`: `each fork's reliable provisional is acknowledged left: 1 right: 2` | a provisional with another To tag switches the one early dialog to that fork as a whole (tag, route set, target, RSeq space), so PRACK and early media belong to the same fork. Parallel early dialogs (one per fork) are not implemented |
| Privacy header | not fixed in rvoip (node work) | no test | rvoip never forwards identity headers by itself; the application reads them from the incoming call and decides what goes on the other leg. Honouring `Privacy: id` is in sudosip (builder D) |
| "Call completed elsewhere" | not reproduced in rvoip (node work) | no test | the API exists: `coordinator.cancel(&call_id).with_reason(..).send()` (`api/send/cancel.rs`). The node has to pass the Reason when it cancels the losing ring-group legs (builder D) |

Limits, not verified beyond the tests above:
- 482 is detected only while the first INVITE's dialog is early; a merged
  copy that arrives after the call was answered is still a new call.
- 415/416/481/482 are checked on INVITEs without a To tag only.
- A body with no Content-Type is passed on as before.

## Commits

| ID | Commit |
|---|---|
| S1 | `8f3b109a` |
| S6 | `f059f271` |
| S2 + M11 | `d7dd63fa` |
| H1 | `30fa5ec1` |
| H2 | `da06f057` |
| H3 | `d7a4bcad` |
| H4 | `51901de2` |
| H5 | `6955c3da` |
| H9 | `9c1f4beb` (docs) |
| M1 | `bdcda82a` |
| M2 | `dfe0b011` |
| M3 | `4c9cb157` (docs) |
| M10 | `dbad24ed` |
| M13 | `0100d28e` |
| LOW no resends on TLS | `2e57666a`, `0f8cede9` |
| LOW signalling | `029d8fb4` |


## Final gates (at the commit before this entry)

| Gate | Exit | Result |
|---|---|---|
| `cargo fmt --all -- --check` | 0 | clean (after `cargo fmt --all`) |
| `cargo clippy -p rvoip-sip-core -p rvoip-sip-transport -p rvoip-sip-dialog -p rvoip-sip --all-targets -- -D warnings` | 101 | 4 errors, all `deprecated` rustls calls in `sip-transport/src/transport/tls/mod.rs` lines 2495, 2524, 2552, 2713. Those lines are from before this branch (`git blame`: upstream commits) and `Cargo.lock` is unchanged, so the base fails the same way. Not fixed: it means choosing a TLS crypto provider |
| the same with `--keep-going ... -D warnings -A deprecated` | 101 | 1 error, `rvoip-sip/tests/register_challenge_loopback.rs:40` (needless borrow), a file last changed at the base commit `6069311d`. Nothing else, so the code of this branch is clippy-clean |
| `timeout 3000 cargo test -p rvoip-sip-core --no-fail-fast` | 0 | 3560 passed, 0 failed, 3 ignored |
| `timeout 3000 cargo test -p rvoip-sip-transport --no-fail-fast` | 0 | 193 passed, 0 failed |
| `timeout 3000 cargo test -p rvoip-sip-dialog --no-fail-fast` | 0 | 1100 passed, 0 failed, 1 ignored |
| `timeout 3000 cargo test -p rvoip-sip --no-fail-fast` | 0 | 1795 passed, 0 failed, 8 ignored |
| `bash scripts/check-test-skips.sh` | 0 | |
| `scripts/test-resilience.sh`, its `rvoip-sip-dialog` command | 0 | 719 + 6 + 32 passed |
| `scripts/test-resilience.sh`, its `rvoip-sip` command (`--features test-hooks,perf-tests`, one thread) | 0 | 925 + 1 + 1 + 1 + 3 + 8 + 17 passed |

Not run: the rest of `scripts/test-resilience.sh` (`rvoip-webrtc`, `rvoip-rtc`,
the mDNS script, `rvoip-users-core`): media and other crates, not touched by
this builder. The ignored tests were ignored before this branch; none was
added.

## For builder D

### S2: redirect event and switch

- `rvoip_sip::api::unified::Config::follow_redirects: bool`, default `false`.
  Builder: `Config::with_follow_redirects(bool)`. Leave it `false` on the node.
- New variant on `rvoip_sip::Event` (`rvoip_sip::api::events::Event`):

  ```rust
  Event::CallRedirected {
      call_id: CallId,        // the outgoing leg that got the 3xx
      status_code: u16,       // 300..=399
      targets: Vec<String>,   // sip:/sips: URIs, highest q first, deduped, <= 10
  }
  ```

  `rvoip_sip::api::events::MAX_REDIRECT_TARGETS: usize = 10`.
- Ordering: `CallRedirected` is published first; `CallFailedDetailed` and a
  terminal `CallFailed { call_id, status_code: <same 3xx>, reason: "Redirected" }`
  always follow for the same `call_id`. A 3xx with no usable Contact gives no
  `CallRedirected`, only `CallFailed(3xx)`.
- `Event` gained a variant: an exhaustive `match` on `rvoip_sip::Event` in
  sudosip (`crates/sudosip-sip/src/events.rs` `map_rvoip_event`) needs an arm.
- `targets` are untrusted peer input. Apply the caller's normal routing and
  permission rules to a target as if the caller had dialled it; rvoip sends
  nothing to it.

### H1: hangup can now fail

- `UnifiedCoordinator::hangup(&SessionId)` returns
  `Err(SessionError::InvalidTransition(..))` when there is no hangup
  transition for the leg's state. The one reachable case found: an inbound
  leg that has not been answered (UAS `Ringing`/`EarlyMedia`), where hangup
  used to return `Ok` and do nothing. Use `reject` for those legs
  (`crates/sudosip-sip/src/control.rs` `hangup` currently maps the error with `?`).
  Hangup while teardown is already running still returns the running result.

### H2: ACK wait

- `rvoip_sip::Config::ack_timeout_secs: u64`, default `32`
  (`Config::DEFAULT_ACK_TIMEOUT_SECS`), builder `with_ack_timeout_secs`.
  Nothing to set for the default. An un-ACKed answered call ends with
  `Event::CallFailed { status_code: 408, reason: "UAS accepted call did not receive ACK" }`
  after 32 s (was 120 s), and the peer is sent BYE.

### H9: session timers are a node setting

- `rvoip_sip::Config::session_timer_secs: Option<u32>` (default `None` = no
  timer) and `session_timer_min_se: u32` (default 90). Setting
  `session_timer_secs = Some(1800)` makes every call negotiate RFC 4028; a
  dead peer is then ended with BYE cause 408 and the node sees
  `Event::SessionRefreshFailed` / a normal call end. sudosip already carries
  both fields in `sudosip-sip/src/config.rs` (`timers.session_timer_secs`);
  only the default needs to change. Values below 90 are refused.

### M1, M2, LOW: new refusals the node will see from its own stack

No API change. An rvoip endpoint now answers by itself, before the
application sees anything:
- 420 + `Unsupported` for a `Require` other than `100rel` or `timer`
  (`response_builders::SUPPORTED_EXTENSIONS`). `Require: replaces` is refused.
- 405 + `Allow` for a method outside `response_builders::ALLOWED_METHODS`
  (INVITE, ACK, BYE, CANCEL, OPTIONS, UPDATE, INFO, REFER, NOTIFY, MESSAGE,
  PRACK); REGISTER and SUBSCRIBE keep their handlers.
- 500 + `Retry-After` for an in-dialog request with an old CSeq; 400 for an
  in-dialog REFER without `Refer-To`; 491 for a re-INVITE or UPDATE that
  arrives while the call is still being set up.
- INVITE without To tag: 416 (URI scheme not sip, sips, tel), 415 + `Accept`
  (body type not `application/sdp` or `multipart/*`), 481 (`Replaces` names
  no dialog), 482 (merged request).
Node tests that send such requests on purpose need the new status codes.

### M10: no API change

`RemoteCallOnHold` / `RemoteCallResumed` now also follow an SDP answer that
arrives in the ACK of a re-INVITE without SDP.

### M3: busy lamp

rvoip itself accepts `SUBSCRIBE Event: dialog` when the dialog package is in
use (`api/dialog_package.rs`). The edge answers 489 first. If the node must
refuse as well, it has to do so in its own handler.

### LOW: Reason on a ring-group CANCEL

`coordinator.cancel(&call_id).with_reason("SIP;cause=200;text=\"Call completed elsewhere\"").send().await`
(`rvoip_sip::api::send::CancelBuilder::with_reason(impl Into<String>)`).
The plain cancel sends no Reason.

### LOW: Privacy

Nothing in rvoip forwards `P-Asserted-Identity` or `Remote-Party-ID`; the
node copies caller identity between legs and must drop or anonymise it when
the inbound INVITE carries `Privacy: id` (or `user` / `header`).

### LOW: INVITE with Replaces

A `Replaces` header naming a live dialog still reaches the node as an
ordinary incoming call; rvoip does not replace the dialog.
