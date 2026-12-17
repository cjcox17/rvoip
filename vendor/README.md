# Local DTLS dependency patches

These snapshots come from the crates.io releases below. The package versions
identify the upstream sources. Each directory retains its upstream manifest
and VCS metadata with local edits to the dependency declarations.

| Directory | Upstream release | Local changes |
| --- | --- | --- |
| dtls | webrtc-rs/webrtc dtls 0.17.4 | X25519 3, P-256 and P-384 0.14, OS random generation and uncompressed SEC1 encoding |
| rtc-dtls | webrtc-rs/rtc rtc-dtls 0.20.0-alpha.1 | Same key API updates, direct SEC1 parsing and direct subtle import, explicit P-256 certificate defaults |
| rtc-shared | webrtc-rs/rtc rtc-shared 0.20.0-alpha.1 | Use the same P-256 types as rtc-dtls |

Cargo reads patches only from the root workspace. Every consumer must repeat
the relevant entries from the RVoIP root manifest. Check its lockfile as well
as this one. Remove each patch when the corresponding published release
supports the upgraded dependencies and passes the interop tests.

The supported dependency graph must contain no vulnerable copies of
crypto-bigint or curve25519-dalek. Run cargo deny with the locked graph and
test auth-core, rtp-core with dtls-webrtc, and rvoip-rtc including its WebRTC
interoperability tests. The multicast discovery tests require multicast UDP.
