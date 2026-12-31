//! Proves the DTLS-SRTP handshake also completes when driven through the
//! demux bridge over a real `UdpRtpTransport` — not just over a directly
//! `connect()`-ed socket, which is all `dtls_srtp_handshake_test.rs` covers.
//!
//! A `UdpRtpTransport`'s socket is shared and *not* `connect()`-ed (it
//! receives from whatever peer sent a datagram, same as any real call's RTP
//! socket has to). `classify_rtp_mux_packet` already sorts DTLS bytes out
//! from RTP/RTCP on that shared socket; this test proves those bytes
//! actually reach a real handshake through `dtls_conn_adapter()` and that
//! two independent transports still derive matching keys end to end.

#![cfg(feature = "dtls-webrtc")]

use std::time::Duration;

use rvoip_rtp_core::dtls_srtp::{
    default_srtp_profiles, generate_identity, handshake_client, handshake_server, DtlsProvider,
};
use rvoip_rtp_core::transport::{RtpTransport, RtpTransportConfig, UdpRtpTransport};

#[tokio::test]
async fn handshake_completes_through_the_shared_socket_demux_bridge() {
    check_bridge(DtlsProvider::Legacy).await;
}

#[cfg(feature = "dtls-hybrid")]
#[tokio::test]
async fn hybrid_handshake_through_shared_socket() {
    check_bridge(DtlsProvider::DimplHybrid).await;
}

async fn check_bridge(provider: DtlsProvider) {
    // Bind to an address that is valid as a peer destination. The transport
    // default intentionally binds the wildcard address, whose `local_addr()`
    // is not a portable send target (notably on macOS).
    let config = || RtpTransportConfig {
        local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
        ..RtpTransportConfig::default()
    };
    let transport_a = UdpRtpTransport::new(config()).await.expect("transport A");
    let transport_b = UdpRtpTransport::new(config()).await.expect("transport B");

    let addr_a = transport_a
        .local_rtp_addr()
        .expect("transport A local addr");
    let addr_b = transport_b
        .local_rtp_addr()
        .expect("transport B local addr");

    // Same as a real call: each side learns its peer's RTP address from
    // SDP, then the shared socket is used for RTP, RTCP, *and* DTLS,
    // demultiplexed by the first byte of each datagram.
    transport_a.set_remote_rtp_addr(addr_b).await;
    transport_b.set_remote_rtp_addr(addr_a).await;

    let conn_a = transport_a
        .dtls_conn_adapter()
        .expect("transport A dtls conn adapter");
    let conn_b = transport_b
        .dtls_conn_adapter()
        .expect("transport B dtls conn adapter");

    let identity_a = generate_identity().unwrap();
    let identity_b = generate_identity().unwrap();

    let identity_a = identity_a.with_provider(provider, identity_b.fingerprint_sha256);
    let identity_b = identity_b.with_provider(provider, identity_a.fingerprint_sha256);
    let client_task = tokio::spawn(handshake_client(
        conn_a,
        identity_a,
        default_srtp_profiles(),
    ));
    let server_task = tokio::spawn(handshake_server(
        conn_b,
        identity_b,
        default_srtp_profiles(),
    ));

    let (client_result, server_result) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(client_task, server_task)
    })
    .await
    .expect("handshake over the demux bridge must complete within 10s");

    let client_result = client_result
        .expect("client task panicked")
        .expect("client handshake failed");
    let server_result = server_result
        .expect("server task panicked")
        .expect("server handshake failed");

    assert_eq!(
        client_result.client_write_key.salt(),
        server_result.client_write_key.salt()
    );
    assert_eq!(
        client_result.server_write_key.salt(),
        server_result.server_write_key.salt()
    );
    assert_ne!(
        client_result.client_write_key.key(),
        client_result.server_write_key.key()
    );
    assert_eq!(client_result.profile, server_result.profile);
    assert_eq!(
        client_result.client_write_key.key(),
        server_result.client_write_key.key()
    );
    assert_eq!(
        client_result.server_write_key.key(),
        server_result.server_write_key.key()
    );
    assert_eq!(
        client_result.remote_fingerprint_sha256,
        server_result.local_fingerprint_sha256
    );
    assert_eq!(
        server_result.remote_fingerprint_sha256,
        client_result.local_fingerprint_sha256
    );
}

#[cfg(feature = "dtls-hybrid")]
#[tokio::test]
async fn hybrid_recovers_from_reordering_and_loss_on_shared_sockets() {
    use tokio::net::UdpSocket;
    let bind = || RtpTransportConfig {
        local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
        ..RtpTransportConfig::default()
    };
    let a = UdpRtpTransport::new(bind()).await.unwrap();
    let b = UdpRtpTransport::new(bind()).await.unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let left = a.local_rtp_addr().unwrap();
    let right = b.local_rtp_addr().unwrap();
    for endpoint in [&a, &b] {
        endpoint
            .set_remote_rtp_addr(relay.local_addr().unwrap())
            .await;
    }
    let alice = generate_identity().unwrap();
    let bob = generate_identity().unwrap();
    let alice = alice.with_provider(DtlsProvider::DimplHybrid, bob.fingerprint_sha256);
    let bob = bob.with_provider(DtlsProvider::DimplHybrid, alice.fingerprint_sha256);
    let mut reordered = false;
    let mut dropped = false;
    let mut held = None;
    let mut buf = [0; 65536];
    let exchange = async {
        tokio::try_join!(
            handshake_client(
                a.dtls_conn_adapter().unwrap(),
                alice,
                default_srtp_profiles()
            ),
            handshake_server(b.dtls_conn_adapter().unwrap(), bob, default_srtp_profiles())
        )
    };
    tokio::pin!(exchange);
    let (client, server) = tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            tokio::select! {
                result = &mut exchange => break result.unwrap(),
                packet = relay.recv_from(&mut buf) => {
                    let (n,from) = packet.unwrap();
                    assert!(n <= 1200, "DTLS exceeded its configured MTU");
                    if from == left {
                        // Reverse the first two ClientHello fragments.
                        if !reordered && held.is_none() {
                            held = Some(buf[..n].to_vec());
                            continue;
                        }
                        relay.send_to(&buf[..n],right).await.unwrap();
                        if let Some(first) = held.take() {
                            assert_eq!((first[13],buf[13]),(1,1));
                            assert_ne!(&first[19..22], &buf[19..22]);
                            relay.send_to(&first,right).await.unwrap();
                            reordered = true;
                        }
                    } else {
                        assert_eq!(from,right);
                        if !dropped {
                            dropped = true;
                            continue;
                        }
                        relay.send_to(&buf[..n],left).await.unwrap();
                    }
                }
            }
        }
    })
    .await
    .unwrap();
    assert!(reordered && dropped);
    assert!(client.client_write_key.key() == server.client_write_key.key());
    assert!(client.server_write_key.key() == server.server_write_key.key());
}

/// A connected UDP socket that loses the first datagram it receives that
/// starts with a ChangeCipherSpec record: the DTLS server's final flight.
struct LosesFirstFinalFlight {
    socket: tokio::net::UdpSocket,
    lost: std::sync::atomic::AtomicBool,
}

#[async_trait::async_trait]
impl webrtc_util::conn::Conn for LosesFirstFinalFlight {
    async fn connect(&self, addr: std::net::SocketAddr) -> webrtc_util::Result<()> {
        Ok(self.socket.connect(addr).await?)
    }
    async fn recv(&self, buf: &mut [u8]) -> webrtc_util::Result<usize> {
        const CHANGE_CIPHER_SPEC: u8 = 20;
        loop {
            let read = self.socket.recv(buf).await?;
            if buf.first() == Some(&CHANGE_CIPHER_SPEC)
                && !self.lost.swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                continue;
            }
            return Ok(read);
        }
    }
    async fn recv_from(
        &self,
        buf: &mut [u8],
    ) -> webrtc_util::Result<(usize, std::net::SocketAddr)> {
        let read = self.recv(buf).await?;
        Ok((read, self.socket.peer_addr()?))
    }
    async fn send(&self, buf: &[u8]) -> webrtc_util::Result<usize> {
        Ok(self.socket.send(buf).await?)
    }
    async fn send_to(
        &self,
        buf: &[u8],
        target: std::net::SocketAddr,
    ) -> webrtc_util::Result<usize> {
        Ok(self.socket.send_to(buf, target).await?)
    }
    fn local_addr(&self) -> webrtc_util::Result<std::net::SocketAddr> {
        Ok(self.socket.local_addr()?)
    }
    fn remote_addr(&self) -> Option<std::net::SocketAddr> {
        self.socket.peer_addr().ok()
    }
    async fn close(&self) -> webrtc_util::Result<()> {
        Ok(())
    }
    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }
}

/// H7: the server's final flight (ChangeCipherSpec, Finished) can be lost
/// on the way. The client then repeats its own last flight, and the server,
/// whose handshake already returned its keys, must still be there to resend
/// (RFC 6347 §4.2.4).
#[tokio::test]
async fn h7_a_lost_final_flight_is_resent_after_the_server_returned_its_keys() {
    let server_transport = UdpRtpTransport::new(RtpTransportConfig {
        local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
        ..RtpTransportConfig::default()
    })
    .await
    .expect("server transport");
    let server_addr = server_transport.local_rtp_addr().expect("server addr");
    let client_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client_socket.connect(server_addr).await.unwrap();
    server_transport
        .set_remote_rtp_addr(client_socket.local_addr().unwrap())
        .await;
    let lossy = std::sync::Arc::new(LosesFirstFinalFlight {
        socket: client_socket,
        lost: std::sync::atomic::AtomicBool::new(false),
    });

    let server = tokio::spawn(handshake_server(
        server_transport.dtls_conn_adapter().expect("adapter"),
        generate_identity().unwrap(),
        default_srtp_profiles(),
    ));
    let client = tokio::spawn(handshake_client(
        lossy.clone(),
        generate_identity().unwrap(),
        default_srtp_profiles(),
    ));

    let server_keys = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("the server finishes on the client's Finished")
        .unwrap()
        .expect("server handshake");
    let client_keys = tokio::time::timeout(Duration::from_secs(15), client)
        .await
        .expect("the client never got the final flight again")
        .unwrap()
        .expect("client handshake");
    assert!(lossy.lost.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(
        client_keys.server_write_key.key(),
        server_keys.server_write_key.key()
    );
}
