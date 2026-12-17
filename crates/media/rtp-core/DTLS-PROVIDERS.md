# DTLS-SRTP providers in RVoIP

The SIP media controller supports an opt-in hybrid provider. The default
remains DTLS 1.2. No browser, phone or carrier is switched automatically.

## Local build

Keep the patched dimpl checkout at `../dimpl` relative to the RVoIP repository
root. This build uses commit `8c656f2` on `fix/212-flight-recovery`. Cargo
resolves the optional path when loading the workspace, so the checkout must
exist even for a legacy build. Cargo.lock does not pin the contents of a path
dependency. Replace the path with a reviewed revision before distribution.

Enable `dtls-hybrid` on `rvoip-sip` or the `rvoip` facade. Each coordinator
must also opt in at runtime. Both peers need compatible DTLS and SRTP
policies. For a local test endpoint using the SIP crate, configure it as follows.

```rust
use rvoip_sip::{Config, DtlsProvider, SrtpKeyingMode};

let mut config = Config::local("alice", 5060)
    .with_srtp_keying(SrtpKeyingMode::DtlsSrtp)
    .with_dtls_provider(DtlsProvider::DimplHybrid);
config.offer_srtp = true;
config.srtp_required = true;
config.validate().unwrap();
```

The offered suite list must include AES_CM_128_HMAC_SHA1_80. Hybrid mode
offers only this SRTP profile and requires DTLS 1.3 with X25519MLKEM768.
It has no retry with classical key exchange, SDES or plaintext. The SIP
configuration rejects `accept_plain_rtp_offers` on hybrid endpoints. A
per-call `with_plain_rtp(true)` request fails before the INVITE is sent. Selecting
`DtlsProvider::Legacy` explicitly or removing the provider selection restores
the existing provider for new coordinators.

## Security boundary

Both roles authenticate the certificate against the SHA-256 fingerprint
from SDP before returning keys to the SIP media controller. Signaling must
protect SDP integrity. A direct RTP caller should bind the expected fingerprint
with `identity.with_provider(provider, peer_sha256)` for each handshake.
The unpinned legacy API still requires the caller to check the returned
fingerprint. Hybrid key agreement leaves certificate signatures and the SRTP
media cipher unchanged.

Use the shared RTP transport's DTLS adapter for calls. It routes only DTLS
datagrams to the handshake. The hybrid driver handles final flight retries
on that adapter for up to ten seconds. A standalone connected socket is
released to its caller once the handshake completes.

## Regressions

Run from the RVoIP workspace with loopback sockets available.

```sh
cargo test --locked -p rvoip-rtp-core --features dtls-webrtc
cargo test --locked -p rvoip-rtp-core -p rvoip-media-core --features dtls-hybrid
cargo test --locked -p rvoip-sip -p rvoip --tests --features dtls-hybrid
```

The SIP integration test checks installation of both SRTP contexts.
A mixed-provider call can complete signaling before both peers report
`MediaSecurityFailed`. Treat that event as a failed media connection.
The shared-socket suite reverses ClientHello fragments and drops a reply.
The sibling SudoSIP workspace exercises browser media and call lifecycle
under its opt-in `sudosip-node/dtls-hybrid` test feature.
