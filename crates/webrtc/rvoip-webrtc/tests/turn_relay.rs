//! Check fail-closed relay policy separately from the live UDP relay tests.
use std::time::Duration;

use rvoip_webrtc::config::IceTransportPolicy;
use rvoip_webrtc::peer::{PeerRole, RvoipPeerConnection};
use rvoip_webrtc::{IceServerConfig, WebRtcConfig};

#[tokio::test]
async fn relay_policy_requires_a_working_udp_allocation() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for servers in [
        vec![],
        vec![IceServerConfig::turn(
            "turn:127.0.0.1:3478?transport=tcp",
            "unused",
            "unused",
        )],
    ] {
        let mut config = WebRtcConfig::loopback();
        config.ice_transport_policy = IceTransportPolicy::Relay;
        config.ice_servers = servers;
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            RvoipPeerConnection::new(&config, PeerRole::Offerer),
        )
        .await
        .unwrap();
        assert!(
            result.is_err(),
            "a missing or unsupported TURN server must never select host ICE"
        );
    }
}

#[tokio::test]
async fn all_policy_default_still_produces_host_candidates() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let config = WebRtcConfig::loopback();
    assert_eq!(config.ice_transport_policy, IceTransportPolicy::All);

    let peer = std::sync::Arc::new(
        RvoipPeerConnection::new(&config, PeerRole::Offerer)
            .await
            .expect("offerer"),
    );
    peer.add_local_audio_track().await.expect("audio");
    let sdp = peer.create_offer_and_gather().await.expect("offer");

    let host = sdp
        .lines()
        .any(|l| l.contains("a=candidate:") && l.contains("typ host"));
    assert!(
        host,
        "default All policy must yield host candidates on loopback. SDP:\n{sdp}"
    );
}

#[tokio::test]
async fn turn_url_passes_through_config_to_webrtc_rs() {
    // Verify the IceServerConfig with TURN credentials is preserved through
    // round-trip into the peer connection. We can't easily inspect webrtc-rs's
    // internal config, but we can assert the config retains the URL.
    let cfg = WebRtcConfig::loopback().with_turn("turn:turn.example.com:3478", "alice", "secret");
    assert_eq!(cfg.ice_servers.len(), 1);
    let turn = &cfg.ice_servers[0];
    assert_eq!(turn.urls[0], "turn:turn.example.com:3478");
    assert_eq!(turn.username.as_deref(), Some("alice"));
    assert_eq!(turn.credential.as_deref(), Some("secret"));

    // Also confirm IceServerConfig::turn constructor works.
    let entry = IceServerConfig::turn("turn:t.example", "u", "p");
    assert!(entry.username.is_some());
    assert!(entry.credential.is_some());
}
