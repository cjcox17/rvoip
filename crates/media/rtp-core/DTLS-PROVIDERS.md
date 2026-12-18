# DTLS-SRTP providers in RVoIP

The SIP media controller supports an opt-in hybrid provider. The default
remains DTLS 1.2. No browser, phone or carrier is switched automatically.

## Local build

Keep the patched dimpl checkout at `../dimpl` relative to the RVoIP repository
root. This build uses commit `96a11a4` on `feat/stage-4d`. Cargo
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
    .with_dtls_provider(DtlsProvider::HybridPreferred);
config.offer_srtp = true;
config.srtp_required = true;
config.validate().unwrap();
```

| Provider | Negotiated media key exchange |
| --- | --- |
| `Legacy` (default) | Existing DTLS 1.2 stack |
| `HybridPreferred` | Offers X25519MLKEM768, allows classical DTLS 1.3 and DTLS 1.2 |
| `DimplHybrid` | Requires DTLS 1.3 with X25519MLKEM768 |

Both opt-in providers require AES_CM_128_HMAC_SHA1_80 and offer only that
SRTP profile. Both reject `accept_plain_rtp_offers` and per-call plaintext
overrides before sending an INVITE. Preferred negotiates in one handshake.
A failed handshake, invalid pin or timeout never starts a weaker attempt.
A peer may select a classical group. Use the strict provider wherever
hybrid key agreement is mandatory.

The auto server marks its DTLS 1.2 ServerHello when it also supports 1.3.
An auto client rejects either downgrade sentinel even after a cookie challenge.
A 1.2-only peer remains interoperable. See [RFC 9147 §5.3](https://www.rfc-editor.org/rfc/rfc9147.html#section-5.3)
and [RFC 8446 §4.1.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1.3).

Read `DtlsSrtpHandshakeResult.negotiation` after success. The process-local
`dtls_counters()` snapshot counts completed handshake attempts by result.
`downgrade_rejections` is a subset of `failed`. Counters are read independently,
exclude cancelled futures and reset on restart. No export is configured.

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
A strict-to-legacy call can complete signaling before both peers report
`MediaSecurityFailed`. Treat that event as a failed media connection.
The shared-socket suite reverses ClientHello fragments and drops a reply.
The sibling SudoSIP workspace exercises browser media and call lifecycle
under its opt-in `sudosip-node/dtls-hybrid` test feature.

## Per-dialog SIP policy

With `dtls-srtp`, setting `rvoip_sip::Config::inbound_leg_media` enables
per-leg selection. The callback receives the initial transaction's signaling
transport context and request. Return `None` for the mandatory configured
DTLS provider, or select `LegMedia::Dtls(provider)` or `LegMedia::Plain`
from authenticated routing data. Never grant plaintext based on SDP.
Use `with_leg_media` on outbound calls with a trusted destination class.
Enable mandatory DTLS-SRTP and AES_CM_128_HMAC_SHA1_80, and disable
`accept_plain_rtp_offers`. Hybrid providers require `dtls-hybrid`.
Unclassified plaintext overrides and custom initial outbound SDP are
rejected in this mode. The selection stays with the dialog through
renegotiation. A provider failure never initiates a plaintext retry.
