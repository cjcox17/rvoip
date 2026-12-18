# Local dependency patches

These snapshots come from the crates.io releases below. The package versions
identify the upstream sources. Each directory retains its upstream manifest
and VCS metadata with local edits to the dependency declarations.

| Directory | Upstream release | Local changes |
| --- | --- | --- |
| console-subscriber | tokio-rs/console 0.4.1 | Parse profiling durations with awhile 0.9 until upstream replaces humantime |
| dtls | webrtc-rs/webrtc dtls 0.17.4 | X25519 3, P-256 and P-384 0.14, OS random generation and uncompressed SEC1 encoding |
| rtc-dtls | webrtc-rs/rtc rtc-dtls 0.20.0-alpha.1 | Same key API updates, direct SEC1 parsing and direct subtle import, explicit P-256 certificate defaults |
| rtc-signal | webrtc-rs/rtc 0.20.0-rc.4 | Enable HTTP/1 only for local WebRTC example signaling |
| serde_with | jonasbb/serde_with 3.21.0 | Resolve the optional chrono adapter against sad-chrono |
| rtc-shared | webrtc-rs/rtc rtc-shared 0.20.0-alpha.1 | Use the same P-256 types as rtc-dtls and enable only the nix network APIs |
| sqlx-sqlite | launchbadge/sqlx 0.8.6 | Use libsqlite3-sys 0.40.0 with bundled SQLite 3.54.1 for RUSTSEC-2026-0459 |

The console-subscriber snapshot retains the upstream library and license
(crates.io SHA-256 `6539aa9c6a4cd31f4b1c040f860a1eac9aa80e7df6b05d506a6e7179936d6a01`).
Its profiling duration parser uses `awhile::Duration`. Recheck the upstream
dependency when upgrading Tokio Console. The fixture examples and test
projects are omitted.

The rtc-signal snapshot (crates.io SHA-256
`7e38c0ceb0a10dc24b65472fb0ad89dd9c957ede1e6d7d85d47151fd283318d4`)
uses the same WebRTC.rs licenses as rtc-shared. Remove this patch when the
example helper drops Hyper 0.14's HTTP/2 dependency (RUSTSEC-2026-0258).

The serde_with library (crates.io SHA-256
`76a5c54c7310e7b8b9577c286d7e399ddd876c3e12b3ed917a8aabc4b96e9e8c`)
keeps its upstream source and licenses. WebAuthn enables its std feature,
which resolves chrono in Cargo.lock even with the adapter disabled. Remove
the manifest patch when upstream stops resolving the unmaintained crate.
The snapshot omits upstream test targets and dev dependencies.

The SQLx driver source is unchanged. Its published 0.8.6 manifest restricts
the binding to 0.30.x. Keep the patch until the supported SQLx release can
resolve a fixed binding on the workspace Rust toolchain. The users-core
migration tests verify the SQLite version loaded at runtime.

Cargo reads patches only from the root workspace. Every consumer must repeat
the relevant entries from the RVoIP root manifest. Check its lockfile as well
as this one. Remove each patch when the corresponding published release
supports the upgraded dependencies and passes the interop tests.

The supported dependency graph must contain no vulnerable copies of
crypto-bigint or curve25519-dalek. Run cargo deny with the locked graph and
test auth-core, rtp-core with dtls-webrtc, and rvoip-rtc including its WebRTC
interoperability tests. The multicast discovery tests require multicast UDP.
