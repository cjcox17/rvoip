//! Video on a SIP call, end to end over loopback.
//!
//! Two in-process coordinators place a DTLS-SRTP audio call. One of them
//! then adds video with a re-INVITE: a VP8 section bundled on the audio
//! leg's transport. The test moves video RTP both ways and a keyframe
//! request back, all through the SRTP contexts the DTLS handshake installed,
//! checks that audio packets and video packets never mix, and takes the
//! video out again.

#![cfg(feature = "dtls-srtp")]

use std::net::UdpSocket;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rvoip_rtp_core::packet::{RtpHeader, RtpPacket};
use rvoip_sip::api::events::Event;
use rvoip_sip::api::stream_peer::EventReceiver;
use rvoip_sip::api::unified::{Config, SrtpKeyingMode, UnifiedCoordinator};
use rvoip_sip::types::MediaDirection;
use rvoip_sip::{NegotiatedVideo, SessionId, VideoConfig, VideoEvent, VideoFeedback, VideoStream};

fn reserve_loopback_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .expect("reserve loopback UDP port")
        .local_addr()
        .expect("read reserved UDP port")
        .port()
}

async fn wait_for<F>(events: &mut EventReceiver, timeout: Duration, mut pred: F) -> Option<Event>
where
    F: FnMut(&Event) -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        match tokio::time::timeout(remaining, events.next()).await {
            Err(_) | Ok(None) => return None,
            Ok(Some(event)) if pred(&event) => return Some(event),
            Ok(Some(_)) => {}
        }
    }
}

fn config(name: &str, port: u16, video: Option<VideoConfig>) -> Config {
    let mut config = Config::local(name, port);
    config.offer_srtp = true;
    config.srtp_required = true;
    config.srtp_keying = SrtpKeyingMode::DtlsSrtp;
    config.offer_rtcp_mux = true;
    config.video = video;
    config
}

fn video_policy() -> Option<VideoConfig> {
    Some(VideoConfig {
        enabled_by_default: true,
        max_sections: 1,
        max_bitrate_bps: Some(1_500_000),
    })
}

struct Call {
    alice: Arc<UnifiedCoordinator>,
    bob: Arc<UnifiedCoordinator>,
    alice_session: SessionId,
    bob_session: SessionId,
    /// Where bob receives media, from his answer.
    bob_media: std::net::SocketAddr,
}

/// A DTLS-SRTP audio call from alice to bob, keyed on both ends.
async fn secure_audio_call(bob_video: Option<VideoConfig>) -> Call {
    let alice_port = reserve_loopback_port();
    let mut bob_port = reserve_loopback_port();
    while bob_port == alice_port {
        bob_port = reserve_loopback_port();
    }
    let alice = UnifiedCoordinator::new(config("alice", alice_port, video_policy()))
        .await
        .expect("alice coordinator");
    let bob = UnifiedCoordinator::new(config("bob", bob_port, bob_video))
        .await
        .expect("bob coordinator");
    let mut alice_events = alice.events().await.expect("alice events");
    let mut bob_events = bob.events().await.expect("bob events");
    tokio::time::sleep(Duration::from_millis(100)).await;

    alice
        .invite(
            Some("sip:alice@127.0.0.1".to_string()),
            format!("sip:bob@127.0.0.1:{bob_port}"),
        )
        .send()
        .await
        .expect("alice invite");
    let bob_session = match wait_for(&mut bob_events, Duration::from_secs(8), |event| {
        matches!(event, Event::IncomingCall { .. })
    })
    .await
    .expect("bob did not see the call")
    {
        Event::IncomingCall { call_id, .. } => call_id,
        _ => unreachable!(),
    };
    bob.accept_call(&bob_session).await.expect("bob accepts");
    let (alice_session, answer) =
        match wait_for(&mut alice_events, Duration::from_secs(8), |event| {
            matches!(event, Event::CallAnswered { .. } | Event::CallFailed { .. })
        })
        .await
        .expect("alice saw no answer")
        {
            Event::CallAnswered { call_id, sdp } => (call_id, sdp.expect("bob's answer SDP")),
            other => panic!("the call failed: {other:?}"),
        };
    let bob_port: u16 = answer
        .lines()
        .find_map(|line| line.strip_prefix("m=audio "))
        .and_then(|rest| rest.split_ascii_whitespace().next())
        .and_then(|port| port.parse().ok())
        .expect("bob's media port");
    let bob_media = std::net::SocketAddr::from(([127, 0, 0, 1], bob_port));
    for (name, events) in [("alice", &mut alice_events), ("bob", &mut bob_events)] {
        match wait_for(events, Duration::from_secs(12), |event| {
            matches!(event, Event::MediaSecurityNegotiated { .. })
        })
        .await
        {
            Some(Event::MediaSecurityNegotiated {
                contexts_installed, ..
            }) => assert!(contexts_installed, "{name} has no SRTP contexts"),
            _ => panic!("{name} never keyed DTLS-SRTP"),
        }
    }
    Call {
        alice,
        bob,
        alice_session,
        bob_session,
        bob_media,
    }
}

/// Wait until `coordinator` reports `wanted` negotiated video sections.
async fn negotiated(
    coordinator: &UnifiedCoordinator,
    session: &SessionId,
    wanted: usize,
) -> Vec<NegotiatedVideo> {
    for _ in 0..100 {
        let video = coordinator.negotiated_video(session);
        if video.len() == wanted {
            return video;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the session never had {wanted} video section(s)");
}

fn video_packet(
    section: &NegotiatedVideo,
    sequence: u16,
    marker: bool,
    payload: &[u8],
) -> RtpPacket {
    let mut header = RtpHeader::new(
        section.payload_type,
        sequence,
        u32::from(sequence) * 3_000,
        section
            .local_ssrc
            .expect("a sending section announces its SSRC"),
    );
    header.marker = marker;
    RtpPacket::new(header, Bytes::copy_from_slice(payload))
}

async fn next_rtp(stream: &mut VideoStream) -> RtpPacket {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match stream.recv().await.expect("video stream ended") {
                VideoEvent::Rtp(packet) => return packet,
                VideoEvent::Feedback(_) => {}
            }
        }
    })
    .await
    .expect("no video packet arrived")
}

async fn next_feedback(stream: &mut VideoStream) -> VideoFeedback {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match stream.recv().await.expect("video stream ended") {
                VideoEvent::Feedback(packet) => match VideoFeedback::parse(&packet) {
                    VideoFeedback::Other => {}
                    feedback => return feedback,
                },
                VideoEvent::Rtp(_) => {}
            }
        }
    })
    .await
    .expect("no feedback arrived")
}

async fn end(call: Call) {
    call.bob.terminate_current_session().await.ok();
    call.alice.terminate_current_session().await.ok();
    tokio::time::sleep(Duration::from_millis(200)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn video_is_added_flows_both_ways_with_keyframe_requests_and_is_removed() {
    let call = secure_audio_call(video_policy()).await;
    assert!(call.alice.negotiated_video(&call.alice_session).is_empty());
    assert!(call.bob.negotiated_video(&call.bob_session).is_empty());
    assert!(
        call.alice.video_stream(&call.alice_session).await.is_err(),
        "no video stream before video is negotiated"
    );

    call.alice
        .renegotiate_video(&call.alice_session, true)
        .await
        .expect("alice offers video");
    let alice_video = negotiated(&call.alice, &call.alice_session, 1)
        .await
        .remove(0);
    let bob_video = negotiated(&call.bob, &call.bob_session, 1).await.remove(0);
    assert_eq!(alice_video.mid, bob_video.mid);
    assert_eq!(alice_video.payload_type, 96);
    assert_eq!(bob_video.payload_type, 96);
    assert_eq!(alice_video.direction, MediaDirection::SendRecv);
    assert_eq!(bob_video.direction, MediaDirection::SendRecv);
    // Each end announced its own SSRC and learned the other's.
    let alice_ssrc = alice_video.local_ssrc.expect("alice's SSRC");
    let bob_ssrc = bob_video.local_ssrc.expect("bob's SSRC");
    assert_ne!(alice_ssrc, bob_ssrc);
    assert_eq!(bob_video.remote_ssrcs, vec![alice_ssrc]);
    assert_eq!(alice_video.remote_ssrcs, vec![bob_ssrc]);

    let mut alice_stream = call
        .alice
        .video_stream(&call.alice_session)
        .await
        .expect("alice's video");
    let mut bob_stream = call
        .bob
        .video_stream(&call.bob_session)
        .await
        .expect("bob's video");

    // alice → bob: two packets of one frame, as sent.
    alice_stream
        .send_rtp(&video_packet(
            &alice_video,
            10,
            false,
            b"alice frame, part 1",
        ))
        .await
        .expect("alice sends");
    alice_stream
        .send_rtp(&video_packet(
            &alice_video,
            11,
            true,
            b"alice frame, part 2",
        ))
        .await
        .expect("alice sends");
    let first = next_rtp(&mut bob_stream).await;
    assert_eq!(first.header.ssrc, alice_ssrc);
    assert_eq!(first.header.payload_type, 96);
    assert_eq!(first.header.sequence_number, 10);
    assert!(!first.header.marker);
    assert_eq!(&first.payload[..], b"alice frame, part 1");
    let second = next_rtp(&mut bob_stream).await;
    assert_eq!(second.header.sequence_number, 11);
    assert!(second.header.marker);
    assert_eq!(second.header.timestamp, 33_000);

    // A packet that did not come through the leg's SRTP context is never
    // delivered: the same video packet, in the clear, from another socket.
    let rogue = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let clear = video_packet(&alice_video, 12, true, b"not from alice")
        .serialize()
        .expect("serialize");
    for _ in 0..5 {
        rogue.send_to(&clear, call.bob_media).await.unwrap();
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(400), bob_stream.recv())
            .await
            .is_err(),
        "an unauthenticated video packet was delivered"
    );

    // bob → alice.
    bob_stream
        .send_rtp(&video_packet(&bob_video, 500, true, b"bob frame"))
        .await
        .expect("bob sends");
    let from_bob = next_rtp(&mut alice_stream).await;
    assert_eq!(from_bob.header.ssrc, bob_ssrc);
    assert_eq!(&from_bob.payload[..], b"bob frame");

    // bob asks alice for a keyframe and caps her bitrate.
    bob_stream
        .send_rtcp(&VideoFeedback::pli(bob_ssrc, alice_ssrc))
        .await
        .expect("bob sends a PLI");
    assert_eq!(
        next_feedback(&mut alice_stream).await,
        VideoFeedback::Pli {
            media_ssrc: alice_ssrc
        }
    );
    bob_stream
        .send_rtcp(&VideoFeedback::remb(bob_ssrc, 600_000, &[alice_ssrc]))
        .await
        .expect("bob sends a REMB");
    assert_eq!(
        next_feedback(&mut alice_stream).await,
        VideoFeedback::Remb {
            bitrate_bps: 600_000
        }
    );

    // Taking the video out leaves an audio call.
    drop(alice_stream);
    drop(bob_stream);
    call.alice
        .renegotiate_video(&call.alice_session, false)
        .await
        .expect("alice removes video");
    negotiated(&call.alice, &call.alice_session, 0).await;
    negotiated(&call.bob, &call.bob_session, 0).await;
    assert!(call.bob.video_stream(&call.bob_session).await.is_err());
    end(call).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_without_video_declines_it_and_the_call_stays_audio() {
    // bob has no video policy.
    let call = secure_audio_call(None).await;
    call.alice
        .renegotiate_video(&call.alice_session, true)
        .await
        .expect("alice offers video");
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(call.alice.negotiated_video(&call.alice_session).is_empty());
    assert!(call.bob.negotiated_video(&call.bob_session).is_empty());
    assert!(call.alice.video_stream(&call.alice_session).await.is_err());
    // The call is still up: a second renegotiation is accepted.
    call.alice
        .renegotiate_video(&call.alice_session, false)
        .await
        .expect("the call survives a declined video offer");
    end(call).await;
}
