//! SIP_API_DESIGN_2 §10 verification #18 — inbound 1xx provisional
//! responses fire `Event::CallProgressDetailed(IncomingResponse)` so
//! B2BUA / SBC code can inspect the upstream's `Contact:`, `Allow:`,
//! `Supported:`, `Server:` headers before mirroring them to the
//! downstream 1xx.
//!
//! Alice INVITEs Bob (auto-accepting CallbackPeer). Bob's stack
//! sends a 180 Ringing automatically. Alice waits for
//! `CallProgressDetailed`; the carried `IncomingResponse` must
//! expose the status code and the response's typed headers.

use std::time::Duration;

use rvoip_sip::api::callback_peer::{CallHandler, CallHandlerDecision, CallbackPeer};
use rvoip_sip::api::events::Event;
use rvoip_sip::api::incoming::IncomingCall;
use rvoip_sip::api::unified::{Config, UnifiedCoordinator};

const PAIR: (u16, u16) = (18100, 18101);

fn cfg(name: &str, port: u16) -> Config {
    Config::local(name, port).with_signaling_only_media(9)
}

struct AutoAccept;
#[async_trait::async_trait]
impl CallHandler for AutoAccept {
    async fn on_incoming_call(&self, call: IncomingCall) -> CallHandlerDecision {
        let _ = call.accept().await;
        CallHandlerDecision::Accept
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inbound_provisional_fires_call_progress_detailed_with_response() {
    let _ = tracing_subscriber::fmt::try_init();
    let (alice_port, bob_port) = PAIR;

    let bob = CallbackPeer::new(AutoAccept, cfg("bob-pcd", bob_port))
        .await
        .expect("bob");
    let bob_shutdown = bob.shutdown_handle();
    let bob_task = tokio::spawn(async move {
        let _ = bob.run().await;
    });
    tokio::time::sleep(Duration::from_millis(200)).await;

    let alice = UnifiedCoordinator::new(cfg("alice-pcd", alice_port))
        .await
        .expect("alice");
    let mut alice_events = alice.events().await.expect("alice events");
    tokio::time::sleep(Duration::from_millis(150)).await;

    let target = format!("sip:bob@127.0.0.1:{bob_port}");
    let id = alice
        .invite(Some("sip:alice@127.0.0.1".to_string()), target)
        .send()
        .await
        .expect("invite.send()");

    // Wait for the first CallProgressDetailed.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut detailed = None;
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), alice_events.next()).await {
            Ok(Some(Event::CallProgressDetailed(resp))) => {
                detailed = Some(resp);
                break;
            }
            Ok(Some(_)) | Ok(None) | Err(_) => continue,
        }
    }
    let detailed = detailed.expect("Event::CallProgressDetailed must fire on the first 1xx");

    // The carried IncomingResponse must surface a status code in the
    // 1xx range. The exact value (100, 180, 183) is implementation-
    // defined; what matters for B2BUA carry-through is that the
    // detailed form fires AT ALL with a typed inspection surface.
    let status = detailed.status_code;
    assert!(
        (100..200).contains(&status),
        "CallProgressDetailed must carry a 1xx status; got {status}"
    );
    assert!(
        detailed.is_provisional(),
        "IncomingResponse::is_provisional() must return true"
    );

    alice
        .session(&id)
        .hangup_and_wait(Some(Duration::from_secs(5)))
        .await
        .expect("finish provisional call");
    alice
        .shutdown_gracefully(Some(Duration::from_secs(2)))
        .await
        .unwrap();
    bob_shutdown.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(2), bob_task).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
}

/// The answering device's `Contact` on the 200 OK of an outbound call,
/// feature tags included (RFC 3840 `;video`), is readable on
/// `Event::CallEstablishedDetailed`: an application that rang a device can
/// tell whether the device that answered takes video.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answering_devices_contact_is_on_call_established_detailed() {
    use rvoip_sip::{HeaderName, SipHeaderView};
    use tokio::net::UdpSocket;

    let alice_port = 18_102;
    let device = UdpSocket::bind("127.0.0.1:0").await.expect("device");
    let device_port = device.local_addr().expect("device address").port();
    let alice = UnifiedCoordinator::new(cfg("alice-contact", alice_port))
        .await
        .expect("alice");
    let mut alice_events = alice.events().await.expect("alice events");
    tokio::time::sleep(Duration::from_millis(150)).await;
    let call = alice
        .invite(
            Some(format!("sip:alice@127.0.0.1:{alice_port}")),
            format!("sip:bob@127.0.0.1:{device_port}"),
        )
        .send()
        .await
        .expect("invite.send()");

    // The device answers the INVITE with a Contact that carries `video`.
    let mut buffer = vec![0_u8; 65_535];
    let (size, from) = tokio::time::timeout(Duration::from_secs(5), device.recv_from(&mut buffer))
        .await
        .expect("an INVITE")
        .expect("recv");
    let invite = String::from_utf8_lossy(&buffer[..size]).to_string();
    assert!(invite.starts_with("INVITE "), "{invite}");
    let header = |name: &str| {
        invite
            .split("\r\n")
            .take_while(|line| !line.is_empty())
            .find(|line| {
                line.split_once(':')
                    .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case(name))
            })
            .unwrap_or_else(|| panic!("no {name} in {invite}"))
            .to_string()
    };
    let sdp = "v=0\r\no=bob 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
               m=audio 40002 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";
    let ok = format!(
        "SIP/2.0 200 OK\r\n{}\r\n{}\r\n{};tag=device-1\r\n{}\r\n{}\r\n\
         Contact: <sip:bob@127.0.0.1:{device_port};transport=udp>;+sip.instance=\"<urn:uuid:1>\";video\r\n\
         Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{sdp}",
        header("via"),
        header("from"),
        header("to"),
        header("call-id"),
        header("cseq"),
        sdp.len()
    );
    device.send_to(ok.as_bytes(), from).await.expect("send 200");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut detailed = None;
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), alice_events.next()).await {
            Ok(Some(Event::CallEstablishedDetailed(response))) => {
                detailed = Some(response);
                break;
            }
            Ok(Some(_)) | Ok(None) | Err(_) => continue,
        }
    }
    let detailed = detailed.expect("Event::CallEstablishedDetailed must fire on the 200 OK");
    assert_eq!(detailed.call_id, call);
    assert_eq!(detailed.status_code, 200);
    let contacts: Vec<String> = detailed
        .headers_named(&HeaderName::Contact)
        .map(ToString::to_string)
        .collect();
    assert_eq!(contacts.len(), 1, "{contacts:?}");
    assert!(
        contacts[0].contains(&format!("sip:bob@127.0.0.1:{device_port}")),
        "{contacts:?}"
    );
    assert!(
        contacts[0]
            .split(';')
            .any(|param| param.trim().eq_ignore_ascii_case("video")),
        "the video feature tag is kept: {contacts:?}"
    );
    // Complete the wire teardown while the simulated device is still
    // receiving requests so the test cannot strand a live client timer.
    let answer_bye = async {
        use rvoip_sip_core::{Message, Method, StatusCode};
        use rvoip_sip_dialog::transaction::utils::response_builders::create_response;
        loop {
            let (len, peer) = device.recv_from(&mut buffer).await.unwrap();
            let Message::Request(request) =
                rvoip_sip_core::parser::parse_message(&buffer[..len]).unwrap()
            else {
                continue;
            };
            if request.method() == Method::Bye {
                let response = Message::Response(create_response(&request, StatusCode::Ok));
                device.send_to(&response.to_bytes(), peer).await.unwrap();
                break;
            }
        }
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(alice.hangup(&call), answer_bye)
    })
    .await
    .expect("complete BYE exchange");
    result.expect("confirmed BYE");
    alice
        .shutdown_gracefully(Some(Duration::from_secs(2)))
        .await
        .unwrap();
}
