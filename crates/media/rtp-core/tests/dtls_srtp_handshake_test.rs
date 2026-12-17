//! Proves a real DTLS-SRTP handshake completes between two independent
//! parties over actual UDP sockets, and that they derive identical SRTP
//! keys and see each other's real certificate fingerprint.
//!
//! This is exactly the property the in-house `rtp_core::dtls` handshake
//! never demonstrated: its `HandshakeState` has a `force_verification_buffer`
//! escape hatch whose own doc comment admits independent `Finished`-message
//! verification "for the current verification issues" was never solved, and
//! a saved log of its own examples shows every attempt timing out on
//! loopback. This test drives `client` and `server` as two separate async
//! tasks that only communicate over real sockets, no shared state, no
//! forced buffer syncing.

#![cfg(feature = "dtls-webrtc")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rvoip_rtp_core::dtls_srtp::{
    default_srtp_profiles, generate_identity, handshake_client, handshake_server,
};
use tokio::net::UdpSocket;

async fn connected_socket_pair() -> (Arc<UdpSocket>, Arc<UdpSocket>) {
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a_addr: SocketAddr = a.local_addr().unwrap();
    let b_addr: SocketAddr = b.local_addr().unwrap();
    a.connect(b_addr).await.unwrap();
    b.connect(a_addr).await.unwrap();
    (Arc::new(a), Arc::new(b))
}

#[tokio::test]
async fn independent_client_and_server_complete_a_real_handshake_with_matching_keys() {
    let (client_socket, server_socket) = connected_socket_pair().await;
    let client_identity = generate_identity().unwrap();
    let server_identity = generate_identity().unwrap();

    let client_task = tokio::spawn(handshake_client(
        client_socket,
        client_identity,
        default_srtp_profiles(),
    ));
    let server_task = tokio::spawn(handshake_server(
        server_socket,
        server_identity,
        default_srtp_profiles(),
    ));

    let (client_result, server_result) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(client_task, server_task)
    })
    .await
    .expect(
        "handshake must complete within 10s, not time out like the in-house implementation did",
    );

    let client_result = client_result
        .expect("client task panicked")
        .expect("client handshake failed");
    let server_result = server_result
        .expect("server task panicked")
        .expect("server handshake failed");

    // Both sides must agree on the negotiated SRTP profile.
    assert_eq!(client_result.profile, server_result.profile);

    // The whole point: two independent parties deriving the SAME keys from
    // a real, unforced handshake, not a shared buffer forced to match.
    assert_eq!(
        client_result.client_write_key.key(),
        server_result.client_write_key.key()
    );
    assert_eq!(
        client_result.client_write_key.salt(),
        server_result.client_write_key.salt()
    );
    assert_eq!(
        client_result.server_write_key.key(),
        server_result.server_write_key.key()
    );
    assert_eq!(
        client_result.server_write_key.salt(),
        server_result.server_write_key.salt()
    );

    // Client and server keys must differ from each other (distinct
    // directions), or the split step silently produced the same bytes
    // twice instead of genuinely dividing the exported keying material.
    assert_ne!(
        client_result.client_write_key.key(),
        client_result.server_write_key.key()
    );

    // Each side's view of the other's certificate must match what the
    // other side reports as its own certificate: this is exactly the
    // binding a real `a=fingerprint` check in a SIP/SDP caller would rely
    // on to prevent an on-path attacker from swapping in your own
    // certificate.
    assert_eq!(
        client_result.remote_fingerprint_sha256,
        server_result.local_fingerprint_sha256
    );
    assert_eq!(
        server_result.remote_fingerprint_sha256,
        client_result.local_fingerprint_sha256
    );

    // Sanity: client and server used different self-signed certificates.
    assert_ne!(
        client_result.local_fingerprint_sha256,
        server_result.local_fingerprint_sha256
    );
}

#[tokio::test]
async fn each_handshake_uses_a_fresh_certificate() {
    // Two back-to-back handshakes should not reuse the same self-signed
    // certificate (each call to handshake_client/handshake_server generates
    // its own), so repeated calls must produce different fingerprints.
    let (client_socket_1, server_socket_1) = connected_socket_pair().await;
    let (client_socket_2, server_socket_2) = connected_socket_pair().await;

    let run = |client_socket: Arc<UdpSocket>, server_socket: Arc<UdpSocket>| async move {
        let client_identity = generate_identity().unwrap();
        let server_identity = generate_identity().unwrap();
        let client_task = tokio::spawn(handshake_client(
            client_socket,
            client_identity,
            default_srtp_profiles(),
        ));
        let server_task = tokio::spawn(handshake_server(
            server_socket,
            server_identity,
            default_srtp_profiles(),
        ));
        let (c, s) = tokio::join!(client_task, server_task);
        (c.unwrap().unwrap(), s.unwrap().unwrap())
    };

    let (first_client, _first_server) = tokio::time::timeout(
        Duration::from_secs(10),
        run(client_socket_1, server_socket_1),
    )
    .await
    .expect("first handshake timed out");

    let (second_client, _second_server) = tokio::time::timeout(
        Duration::from_secs(10),
        run(client_socket_2, server_socket_2),
    )
    .await
    .expect("second handshake timed out");

    assert_ne!(
        first_client.local_fingerprint_sha256,
        second_client.local_fingerprint_sha256
    );
}

#[test]
fn generating_an_identity_preserves_the_legacy_default() {
    assert_eq!(
        generate_identity().unwrap().provider(),
        rvoip_rtp_core::dtls_srtp::DtlsProvider::Legacy
    );
}

#[cfg(feature = "dtls-hybrid")]
mod hybrid {
    use super::*;
    use rvoip_rtp_core::{
        dtls_srtp::{DtlsProvider::DimplHybrid, SrtpProtectionProfile},
        Error,
    };

    #[tokio::test]
    async fn each_role_rejects_an_incorrect_sdp_pin() {
        use rvoip_rtp_core::dtls_srtp::DtlsProvider::{HybridPreferred, Legacy};
        for (client_provider, server_provider, bad_client_pin) in [
            (DimplHybrid, DimplHybrid, true),
            (DimplHybrid, DimplHybrid, false),
            (HybridPreferred, HybridPreferred, true),
            (HybridPreferred, HybridPreferred, false),
            (HybridPreferred, Legacy, true),
            (Legacy, HybridPreferred, false),
        ] {
            let (a, b) = connected_socket_pair().await;
            let alice = generate_identity().unwrap();
            let bob = generate_identity().unwrap();
            let alice_pin = if bad_client_pin {
                [0; 32]
            } else {
                bob.fingerprint_sha256
            };
            let bob_pin = if bad_client_pin {
                alice.fingerprint_sha256
            } else {
                [0; 32]
            };
            let client = handshake_client(
                a,
                alice.with_provider(client_provider, alice_pin),
                default_srtp_profiles(),
            );
            let server = handshake_server(
                b,
                bob.with_provider(server_provider, bob_pin),
                default_srtp_profiles(),
            );
            let rejected = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::pin!(client, server);
                tokio::select! {
                    result = &mut client => if bad_client_pin { result } else { server.await },
                    result = &mut server => if bad_client_pin { client.await } else { result },
                }
            });
            assert!(matches!(
                rejected.await.unwrap(),
                Err(Error::CertificateValidationError(_))
            ));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn preferred_timeout_only_retransmits_the_original_offer() {
        use rvoip_rtp_core::dtls_srtp::DtlsProvider::HybridPreferred;
        let (a, b) = connected_socket_pair().await;
        let id = generate_identity()
            .unwrap()
            .with_provider(HybridPreferred, [0; 32]);
        let start = tokio::time::Instant::now();
        let result = handshake_client(a, id, default_srtp_profiles()).await;
        assert!(matches!(result, Err(Error::DtlsHandshakeError(_))));
        assert_eq!(start.elapsed(), Duration::from_secs(10));
        let mut buf = [0; 1500];
        let mut offers = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), b.readable())
            .await
            .unwrap()
            .unwrap();
        while let Ok(n) = b.try_recv(&mut buf) {
            // Strip the DTLS record header (its sequence number can change).
            assert_eq!(buf[0], 22);
            assert_eq!(buf[13], 1);
            offers.push(buf[13..n].to_vec());
        }
        assert!(offers.len() > 1);
        assert!(offers.iter().all(|offer| offer == &offers[0]));
    }

    #[tokio::test]
    async fn no_common_profile_fails_before_sending() {
        let (a, b) = connected_socket_pair().await;
        let id = generate_identity()
            .unwrap()
            .with_provider(DimplHybrid, [0; 32]);
        let result = handshake_client(
            a,
            id,
            vec![SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_32],
        )
        .await;
        assert!(matches!(result, Err(Error::UnsupportedFeature(_))));
        assert_eq!(
            b.try_recv(&mut [0; 1]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test(start_paused = true)]
    async fn silent_peer_times_out() {
        let (a, _b) = connected_socket_pair().await;
        let id = generate_identity()
            .unwrap()
            .with_provider(DimplHybrid, [0; 32]);
        let start = tokio::time::Instant::now();
        assert!(handshake_server(a, id, default_srtp_profiles())
            .await
            .is_err());
        assert_eq!(start.elapsed(), Duration::from_secs(10));
    }

    #[tokio::test]
    async fn hybrid_cannot_complete_with_legacy_peer() {
        let (a, b) = connected_socket_pair().await;
        let bob = generate_identity().unwrap();
        let alice = generate_identity()
            .unwrap()
            .with_provider(DimplHybrid, bob.fingerprint_sha256);
        let (left, right) = tokio::join!(
            handshake_client(a, alice, default_srtp_profiles()),
            tokio::time::timeout(
                Duration::from_secs(11),
                handshake_server(b, bob, default_srtp_profiles())
            )
        );
        assert!(left.is_err());
        assert!(!matches!(right, Ok(Ok(_))));
    }
}

#[cfg(feature = "dtls-hybrid")]
#[tokio::test]
async fn preferred_uses_strongest_shared_policy_in_both_roles() {
    use rvoip_rtp_core::dtls_srtp::{dtls_counters, DtlsNegotiation::*, DtlsProvider::*};
    let before = dtls_counters();
    for (client, server, want) in [
        (HybridPreferred, HybridPreferred, X25519MlKem768),
        (HybridPreferred, DimplHybrid, X25519MlKem768),
        (DimplHybrid, HybridPreferred, X25519MlKem768),
        (HybridPreferred, Legacy, Dtls12),
        (Legacy, HybridPreferred, Dtls12),
    ] {
        let (left, right) = connected_socket_pair().await;
        let a = generate_identity().unwrap();
        let b = generate_identity().unwrap();
        let a = a.with_provider(client, b.fingerprint_sha256);
        let b = b.with_provider(server, a.fingerprint_sha256);
        let (x, y) = tokio::time::timeout(Duration::from_secs(12), async {
            tokio::try_join!(
                handshake_client(left, a, default_srtp_profiles()),
                handshake_server(right, b, default_srtp_profiles())
            )
        })
        .await
        .unwrap()
        .unwrap_or_else(|e| panic!("{client:?} to {server:?}: {e}"));
        assert_eq!((x.negotiation, y.negotiation), (want, want));
        assert!(x.client_write_key.key() == y.client_write_key.key());
        assert!(x.server_write_key.salt() == y.server_write_key.salt());
    }
    let after = dtls_counters();
    assert!(after.hybrid13 >= before.hybrid13 + 6);
    assert!(after.dtls12 >= before.dtls12 + 4);
}
