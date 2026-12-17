//! Tokio driver for dimpl's datagram and timer interface.
use std::sync::Arc;
use std::time::Duration;

use dimpl::{Config, Dtls, DtlsCertificate, NamedGroup, Output, ProtocolVersion, SrtpProfile};
use tokio::time::{timeout, timeout_at, Instant};

use super::{
    convert_profile, sha256_fingerprint, split_exporter, verify_pin, DtlsIdentity, DtlsNegotiation,
    DtlsProvider, DtlsSrtpHandshakeResult, Error, Result, SrtpProtectionProfile, UtilConn,
};

type Socket = Arc<dyn UtilConn + Send + Sync>;
const PROFILE: SrtpProtectionProfile = SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80;
const LIMIT: Duration = Duration::from_secs(10);

fn failed(reason: impl std::fmt::Display) -> Error {
    Error::DtlsHandshakeError(format!("hybrid DTLS: {reason}"))
}

fn hybrid_config(preferred: bool) -> Result<Config> {
    let builder = Config::builder()
        .mtu(1200)
        .require_client_certificate(true)
        .srtp_profiles(&[SrtpProfile::AES128_CM_SHA1_80])
        .handshake_timeout(LIMIT);
    let builder = if preferred {
        builder.kx_groups(&[
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::Secp256r1,
            NamedGroup::Secp384r1,
        ])
    } else {
        builder
            .dtls12_cipher_suites(&[])
            .kx_groups(&[NamedGroup::X25519MLKEM768])
    };
    builder.build().map_err(failed)
}

pub(super) async fn run(
    conn: Socket,
    identity: DtlsIdentity,
    profiles: Vec<SrtpProtectionProfile>,
    client: bool,
) -> Result<DtlsSrtpHandshakeResult> {
    if !profiles.contains(&PROFILE) {
        return Err(Error::UnsupportedFeature(
            "no common hybrid SRTP profile".into(),
        ));
    }
    let pin = identity
        .peer_pin
        .ok_or_else(|| failed("missing peer fingerprint"))?;
    let preferred = identity.provider() == DtlsProvider::HybridPreferred;
    let cfg = hybrid_config(preferred)?;
    let cert = DtlsCertificate {
        certificate: identity.certificate.certificate[0].as_ref().to_vec(),
        private_key: identity.certificate.private_key.serialized_der,
    };
    let constructor = if preferred {
        Dtls::new_auto
    } else {
        Dtls::new_13
    };
    let mut dtls = constructor(Arc::new(cfg), cert, Instant::now().into_std());
    dtls.set_active(client);
    timeout(
        LIMIT,
        drive(conn, dtls, identity.fingerprint_sha256, pin, preferred),
    )
    .await
    .map_err(|_| failed("handshake timeout"))?
}

async fn drive(
    conn: Socket,
    mut dtls: Dtls,
    local: [u8; 32],
    pin: [u8; 32],
    preferred: bool,
) -> Result<DtlsSrtpHandshakeResult> {
    let peer = conn.remote_addr();
    let mut connected = false;
    let mut verified = false;
    let mut material = None;
    let mut buf = vec![0; 2048];
    let mut input = Input::default();
    dtls.handle_timeout(Instant::now().into_std())
        .map_err(failed)?;
    loop {
        // Drain through Timeout, including our final flight, before returning keys.
        let wake = loop {
            let capacity = buf.len();
            match dtls.poll_output(&mut buf) {
                Output::Timeout(t) => break Instant::from_std(t),
                Output::Packet(p) => send(&conn, p).await?,
                Output::PeerCert(der) => {
                    verify_pin(sha256_fingerprint(der), Some(pin))?;
                    verified = true;
                }
                Output::Connected => connected = true,
                Output::KeyingMaterial(k, SrtpProfile::AES128_CM_SHA1_80) => material = Some(k),
                Output::KeyingMaterial(_, _) => return Err(failed("unexpected SRTP profile")),
                Output::CloseNotify => return Err(failed("peer closed during handshake")),
                Output::BufferTooSmall { needed } if needed > capacity && needed <= 65536 => {
                    buf.resize(needed, 0)
                }
                Output::BufferTooSmall { .. } => return Err(failed("oversized DTLS output")),
                _ => return Err(failed("unexpected handshake event")),
            }
        };
        if connected {
            let negotiation = match (dtls.protocol_version(), dtls.selected_dtls13_group()) {
                (Some(ProtocolVersion::DTLS1_3), Some(NamedGroup::X25519MLKEM768)) => {
                    DtlsNegotiation::X25519MlKem768
                }
                (
                    Some(ProtocolVersion::DTLS1_3),
                    Some(NamedGroup::X25519 | NamedGroup::Secp256r1 | NamedGroup::Secp384r1),
                ) if preferred => DtlsNegotiation::Classical13,
                (Some(ProtocolVersion::DTLS1_2), None) if preferred => DtlsNegotiation::Dtls12,
                _ => return Err(failed("negotiation outside configured DTLS policy")),
            };
            if !verified {
                return Err(failed("missing peer certificate"));
            }
            let keys = material.ok_or_else(|| failed("missing SRTP exporter"))?;
            let result = split_exporter(negotiation, convert_profile(PROFILE)?, &keys, local, pin)?;
            // Connected can precede the final ACK. Keep serving retries on this
            // generation's demux receiver only, bounded even on a silent peer.
            if conn
                .as_any()
                .is::<crate::transport::dtls_bridge::DtlsUdpConnAdapter>()
            {
                tokio::spawn(async move {
                    let _ = timeout(LIMIT, finish_flight(conn, dtls, wake, buf, input, peer)).await;
                });
            }
            return Ok(result);
        }
        input.advance(&conn, &mut dtls, wake).await?;
    }
}

async fn send(conn: &Socket, packet: &[u8]) -> Result<()> {
    if conn.send(packet).await.map_err(failed)? != packet.len() {
        return Err(failed("short datagram write"));
    }
    Ok(())
}

#[derive(Default)]
struct Input {
    packet: Vec<u8>,
    pending: Option<usize>,
}

impl Input {
    async fn advance(&mut self, conn: &Socket, dtls: &mut Dtls, wake: Instant) -> Result<()> {
        // Drain timer output before feeding the datagram, as required by dimpl.
        if let Some(n) = self.pending.take() {
            let result = dtls.handle_packet(&self.packet[..n]);
            if matches!(
                result,
                Err(dimpl::Error::SecurityError(
                    dimpl::SecurityError::DowngradeDetected
                ))
            ) {
                super::DOWNGRADES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                // Only the fatal illegal_parameter alert remains after abort.
                let mut buf = [0; 1200];
                while let Output::Packet(p) = dtls.poll_output(&mut buf) {
                    let _ = send(conn, p).await;
                }
            }
            return result.map_err(failed);
        }
        self.packet.resize(65536, 0);
        self.pending = timeout_at(wake, conn.recv(&mut self.packet))
            .await
            .ok()
            .transpose()
            .map_err(failed)?;
        dtls.handle_timeout(Instant::now().into_std())
            .map_err(failed)
    }
}

async fn finish_flight(
    conn: Socket,
    mut dtls: Dtls,
    mut wake: Instant,
    mut buf: Vec<u8>,
    mut input: Input,
    peer: Option<std::net::SocketAddr>,
) -> Result<()> {
    loop {
        input.advance(&conn, &mut dtls, wake).await?;
        if conn.remote_addr() != peer {
            return Ok(());
        }
        loop {
            match dtls.poll_output(&mut buf) {
                Output::Packet(p) => send(&conn, p).await?,
                Output::Timeout(t) => {
                    wake = Instant::from_std(t);
                    break;
                }
                _ => return Ok(()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_policy_does_not_offer_classical_alternatives() {
        let config = hybrid_config(false).unwrap();
        assert_eq!(
            config.kx_groups().map(|g| g.name()).collect::<Vec<_>>(),
            [NamedGroup::X25519MLKEM768]
        );
        assert_eq!(config.dtls12_cipher_suites().count(), 0);
        assert!(config.require_client_certificate());
        assert_eq!(
            config.srtp_profiles().unwrap(),
            &[SrtpProfile::AES128_CM_SHA1_80]
        );
    }

    #[tokio::test]
    async fn preferred_accepts_classical_dtls13_without_forcing_dtls12() {
        use tokio::net::UdpSocket;
        for active in [true, false] {
            let a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            a.connect(b.local_addr().unwrap()).await.unwrap();
            b.connect(a.local_addr().unwrap()).await.unwrap();
            let peer = super::super::generate_identity().unwrap();
            let our = super::super::generate_identity()
                .unwrap()
                .with_provider(DtlsProvider::HybridPreferred, peer.fingerprint_sha256);
            let pin = our.fingerprint_sha256;
            let cert = DtlsCertificate {
                certificate: peer.certificate.certificate[0].as_ref().to_vec(),
                private_key: peer.certificate.private_key.serialized_der,
            };
            let cfg = Config::builder()
                .require_client_certificate(true)
                .kx_groups(&[NamedGroup::X25519])
                .srtp_profiles(&[SrtpProfile::AES128_CM_SHA1_80])
                .build()
                .unwrap();
            let mut other = Dtls::new_13(Arc::new(cfg), cert, Instant::now().into_std());
            other.set_active(!active);
            let (left, right) = timeout(LIMIT, async {
                tokio::try_join!(
                    run(a, our, vec![PROFILE], active),
                    drive(b, other, peer.fingerprint_sha256, pin, true)
                )
            })
            .await
            .unwrap()
            .unwrap();
            assert_eq!(left.negotiation, DtlsNegotiation::Classical13);
            assert_eq!(right.negotiation, left.negotiation);
            assert!(left.client_write_key.key() == right.client_write_key.key());
        }
    }
}
