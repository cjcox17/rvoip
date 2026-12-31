//! M5 and the double-DTMF checks: RFC 4733 telephone-events follow each
//! leg's negotiated payload type and clock rate, a digit moved between an
//! 8 kHz and a 48 kHz leg keeps its length, and one key press is delivered
//! once.

use super::{DtmfNotification, MediaConfig, MediaSessionController};
use crate::types::DialogId;
use bytes::Bytes;
use rvoip_rtp_core::packet::rtp::RtpPacket;
use rvoip_rtp_core::transport::TelephoneEventFormat;
use rvoip_rtp_core::RtpHeader;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const NARROW: TelephoneEventFormat = TelephoneEventFormat {
    payload_type: 101,
    clock_rate: 8_000,
};
/// What a browser maps next to Opus.
const WIDE: TelephoneEventFormat = TelephoneEventFormat {
    payload_type: 110,
    clock_rate: 48_000,
};

struct Leg {
    id: DialogId,
    peer: Arc<UdpSocket>,
    port: u16,
    digits: mpsc::Receiver<DtmfNotification>,
}

async fn leg(
    controller: &MediaSessionController,
    name: &str,
    format: Option<TelephoneEventFormat>,
) -> Leg {
    leg_with_codec(controller, name, format, "PCMU").await
}

async fn leg_with_codec(
    controller: &MediaSessionController,
    name: &str,
    format: Option<TelephoneEventFormat>,
    codec: &str,
) -> Leg {
    let peer = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let id = DialogId::new(name);
    controller
        .start_media(
            id.clone(),
            MediaConfig {
                local_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                remote_addr: Some(peer.local_addr().unwrap()),
                preferred_codec: Some(codec.to_string()),
                parameters: Default::default(),
            },
        )
        .await
        .unwrap();
    controller.set_telephone_event(&id, format).await.unwrap();
    let (tx, digits) = mpsc::channel(8);
    controller.set_dtmf_callback(id.clone(), tx).await.unwrap();
    let port = controller
        .get_session_info(&id)
        .await
        .unwrap()
        .rtp_port
        .unwrap();
    Leg {
        id,
        peer,
        port,
        digits,
    }
}

/// One key press as a phone sends it: a start packet, continuations every
/// 20 ms and three end packets, all with the event's start timestamp.
async fn press(leg: &Leg, format: TelephoneEventFormat, event: u8, duration_ms: u32, seq: u16) {
    let per_tick = (format.clock_rate / 50) as u16;
    let ticks = (duration_ms / 20) as u16;
    let mut sequence = seq;
    let timestamp = 40_000 + u32::from(seq) * 960;
    let mut send = |duration: u16, end: bool, marker: bool| {
        let mut header = RtpHeader::new(format.payload_type, sequence, timestamp, 0x0D7F_0001);
        header.marker = marker;
        sequence = sequence.wrapping_add(1);
        let [high, low] = duration.to_be_bytes();
        let packet = RtpPacket::new(
            header,
            Bytes::copy_from_slice(&[event, if end { 0x8A } else { 0x0A }, high, low]),
        );
        packet.serialize().unwrap()
    };
    for tick in 1..ticks {
        let bytes = send(per_tick * tick, false, tick == 1);
        leg.peer
            .send_to(&bytes, ("127.0.0.1", leg.port))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for _ in 0..3 {
        let bytes = send(per_tick * ticks, true, false);
        leg.peer
            .send_to(&bytes, ("127.0.0.1", leg.port))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Every digit notification a leg delivers until it has been quiet 300 ms.
async fn delivered(leg: &mut Leg) -> Vec<DtmfNotification> {
    let mut out = Vec::new();
    while let Ok(Some(digit)) =
        tokio::time::timeout(Duration::from_millis(300), leg.digits.recv()).await
    {
        out.push(digit);
    }
    out
}

/// The telephone-event packets a leg's peer receives until quiet 300 ms.
async fn sent_to_peer(leg: &Leg) -> Vec<RtpPacket> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 2048];
    while let Ok(Ok((len, _))) =
        tokio::time::timeout(Duration::from_millis(300), leg.peer.recv_from(&mut buf)).await
    {
        if let Ok(packet) = RtpPacket::parse(&buf[..len]) {
            if packet.payload.len() == 4 && packet.header.payload_type >= 96 {
                out.push(packet);
            }
        }
    }
    out
}

fn duration_of(packet: &RtpPacket) -> u16 {
    u16::from_be_bytes([packet.payload[2], packet.payload[3]])
}

fn is_end(packet: &RtpPacket) -> bool {
    packet.payload[1] & 0x80 != 0
}

/// The packets of one digit as the stack sent it on `format`'s leg.
fn assert_sent_digit(packets: &[RtpPacket], format: TelephoneEventFormat, event: u8, ms: u32) {
    assert!(!packets.is_empty(), "no telephone-event was sent");
    assert!(
        packets
            .iter()
            .all(|p| p.header.payload_type == format.payload_type),
        "events left on another payload type than {}: {:?}",
        format.payload_type,
        packets
            .iter()
            .map(|p| p.header.payload_type)
            .collect::<Vec<_>>()
    );
    assert!(packets.iter().all(|p| p.payload[0] == event));
    assert!(
        packets
            .iter()
            .all(|p| p.header.timestamp == packets[0].header.timestamp),
        "one timestamp per event"
    );
    assert!(packets[0].header.marker && !is_end(&packets[0]));
    assert_eq!(
        duration_of(&packets[0]),
        (format.clock_rate / 50) as u16,
        "the first packet covers one 20 ms tick of the leg's event clock"
    );
    let ends: Vec<&RtpPacket> = packets.iter().filter(|p| is_end(p)).collect();
    assert_eq!(ends.len(), 3, "three end packets (RFC 4733 2.5.1.4)");
    assert!(packets[packets.len() - 3..].iter().all(is_end));
    for end in ends {
        assert_eq!(
            duration_of(end),
            format.duration_units(ms),
            "the end packets carry the whole duration in the leg's clock"
        );
    }
}

/// A digit pressed on an 8 kHz leg is delivered once with its real length,
/// sent on the 48 kHz leg with that leg's payload type and clock, and the
/// same holds the other way round.
#[tokio::test]
async fn m5_a_digit_keeps_its_length_between_8k_and_48k_legs() {
    let controller = MediaSessionController::new();
    let mut phone = leg(&controller, "m5-phone", Some(NARROW)).await;
    let mut browser = leg(&controller, "m5-browser", Some(WIDE)).await;

    // Phone → browser.
    press(&phone, NARROW, 5, 100, 10).await;
    let digits = delivered(&mut phone).await;
    assert_eq!(digits.len(), 1, "one key press, one digit: {digits:?}");
    assert_eq!((digits[0].digit, digits[0].duration_ms), ('5', 100));
    controller
        .send_dtmf_packet(&browser.id, digits[0].digit, digits[0].duration_ms)
        .await
        .unwrap();
    assert_sent_digit(&sent_to_peer(&browser).await, WIDE, 5, 100);

    // Browser → phone: 4800 ticks of the 48 kHz clock are 100 ms.
    press(&browser, WIDE, 9, 100, 300).await;
    let digits = delivered(&mut browser).await;
    assert_eq!(digits.len(), 1, "one key press, one digit: {digits:?}");
    assert_eq!(
        (digits[0].digit, digits[0].duration_ms),
        ('9', 100),
        "a 48 kHz duration was read on the 8 kHz clock"
    );
    controller
        .send_dtmf_packet(&phone.id, digits[0].digit, digits[0].duration_ms)
        .await
        .unwrap();
    assert_sent_digit(&sent_to_peer(&phone).await, NARROW, 9, 100);

    // Nothing was delivered twice, and the relay produced no echo.
    assert!(delivered(&mut phone).await.is_empty());
    assert!(delivered(&mut browser).await.is_empty());
}

/// A leg whose SDP agreed no telephone-event says so, sends no event and
/// reads none, so the application can use SIP INFO.
#[tokio::test]
async fn m5_a_leg_without_telephone_event_reports_it_and_sends_none() {
    let controller = MediaSessionController::new();
    let mut plain = leg(&controller, "m5-no-events", None).await;

    assert_eq!(controller.telephone_event(&plain.id).await, Some(None));
    assert_eq!(
        controller
            .media_diagnostics(&plain.id)
            .await
            .unwrap()
            .telephone_event,
        None
    );
    assert!(
        controller
            .send_dtmf_packet(&plain.id, '1', 100)
            .await
            .is_err(),
        "a digit was accepted for a leg that negotiated no telephone-event"
    );
    assert!(controller
        .send_dtmf_sequence_packets(&plain.id, "12", 100, 70)
        .await
        .is_err());
    assert!(sent_to_peer(&plain).await.is_empty());

    // The peer sends events anyway: they are not digits on this leg.
    press(&plain, NARROW, 3, 100, 10).await;
    assert!(delivered(&mut plain).await.is_empty());

    // A leg with the mapping reports it.
    let with = leg(&controller, "m5-events", Some(WIDE)).await;
    assert_eq!(controller.telephone_event(&with.id).await, Some(Some(WIDE)));
    assert_eq!(
        controller
            .media_diagnostics(&with.id)
            .await
            .unwrap()
            .telephone_event,
        Some(WIDE)
    );
    assert_eq!(
        controller
            .telephone_event(&DialogId::new("m5-unknown"))
            .await,
        None
    );
}

/// Events on a payload type the leg did not map to telephone-event are not
/// digits, whatever number the peer picks: only the negotiated one counts.
#[tokio::test]
async fn m5_events_are_recognised_only_on_the_negotiated_payload_type() {
    let controller = MediaSessionController::new();
    for payload_type in [96u8, 100, 126] {
        let format = TelephoneEventFormat {
            payload_type,
            clock_rate: 8_000,
        };
        let mut leg = leg(&controller, &format!("m5-pt-{payload_type}"), Some(format)).await;
        press(&leg, NARROW, 1, 60, 10).await;
        assert!(
            delivered(&mut leg).await.is_empty(),
            "payload type 101 was read as an event on a leg that mapped {payload_type}"
        );
        press(&leg, format, 2, 60, 100).await;
        let digits = delivered(&mut leg).await;
        assert_eq!(digits.len(), 1, "{digits:?}");
        assert_eq!((digits[0].digit, digits[0].duration_ms), ('2', 60));
        controller.send_dtmf_packet(&leg.id, '8', 60).await.unwrap();
        assert_sent_digit(&sent_to_peer(&leg).await, format, 8, 60);
    }
}

/// 20 ms of G.711 mu-law carrying the in-band tone pair of the digit 5
/// (770 Hz + 1336 Hz), as a gateway that sends both the tone and the
/// RFC 4733 event does.
fn tone_frame(sequence: u16, timestamp: u32) -> Vec<u8> {
    let samples: Vec<i16> = (0..160u32)
        .map(|index| {
            let t = (timestamp.wrapping_add(index)) as f32 / 8_000.0;
            let low = (2.0 * std::f32::consts::PI * 770.0 * t).sin();
            let high = (2.0 * std::f32::consts::PI * 1_336.0 * t).sin();
            (8_000.0 * (low + high)) as i16
        })
        .collect();
    let payload: Vec<u8> = samples
        .iter()
        .map(|sample| codec_core::codecs::g711::ulaw_compress(*sample))
        .collect();
    RtpPacket::new(
        RtpHeader::new(0, sequence, timestamp, 0x0D7F_0001),
        Bytes::from(payload),
    )
    .serialize()
    .unwrap()
    .to_vec()
}

/// Item 8b: on a bridged call one key press is one digit, whether the
/// bridge relays or transcodes and although the phone sends the tone
/// in-band as well as the RFC 4733 event with its three end packets:
/// - the application is told once;
/// - the bridge relays none of the phone's event packets, so the event the
///   application sends on the other leg is the only one there;
/// - the in-band tone is audio and stays audio (nothing detects it and
///   raises a second digit).
#[tokio::test]
async fn low8b_one_press_is_one_digit_on_a_bridged_call() {
    use super::bridge::BridgeMode;
    for (index, (codec, mode)) in [("PCMU", BridgeMode::Relay), ("PCMA", BridgeMode::Transcode)]
        .into_iter()
        .enumerate()
    {
        let controller = MediaSessionController::new();
        let mut phone = leg(&controller, &format!("low8b-phone-{index}"), Some(NARROW)).await;
        let mut other = leg_with_codec(
            &controller,
            &format!("low8b-other-{index}"),
            Some(NARROW),
            codec,
        )
        .await;
        let bridge = controller
            .bridge_sessions_with_mode(phone.id.clone(), other.id.clone(), mode)
            .await
            .unwrap();

        // The tone in-band for 200 ms ...
        for frame in 0..10u16 {
            let bytes = tone_frame(100 + frame, 16_000 + u32::from(frame) * 160);
            phone
                .peer
                .send_to(&bytes, ("127.0.0.1", phone.port))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // ... and the same press as an event.
        press(&phone, NARROW, 5, 100, 110).await;

        let digits = delivered(&mut phone).await;
        assert_eq!(digits.len(), 1, "{codec}: one press, one digit: {digits:?}");
        assert!(
            delivered(&mut other).await.is_empty(),
            "{codec}: the press was reported on the other leg too"
        );
        // Nothing of the phone's event crossed the bridge.
        let mut audio = 0;
        let mut events = 0;
        let mut buf = vec![0u8; 2048];
        while let Ok(Ok((len, _))) =
            tokio::time::timeout(Duration::from_millis(300), other.peer.recv_from(&mut buf)).await
        {
            let Ok(packet) = RtpPacket::parse(&buf[..len]) else {
                continue;
            };
            if packet.header.payload_type == NARROW.payload_type {
                events += 1;
            } else {
                audio += 1;
            }
        }
        assert_eq!(
            events, 0,
            "{codec}: the bridge relayed the phone's event packets"
        );
        assert!(
            audio >= 8,
            "{codec}: the tone's audio was not bridged ({audio})"
        );

        // The application sends the digit on: one event, three end packets.
        controller
            .send_dtmf_packet(&other.id, digits[0].digit, digits[0].duration_ms)
            .await
            .unwrap();
        assert_sent_digit(&sent_to_peer(&other).await, NARROW, 5, 100);
        assert!(delivered(&mut phone).await.is_empty());
        drop(bridge);
    }
}
