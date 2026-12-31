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
