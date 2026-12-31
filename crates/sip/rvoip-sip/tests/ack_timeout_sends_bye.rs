//! H2: a 2xx to an INVITE that is never ACKed ends the call with BYE
//! (RFC 3261 section 13.3.1.4) when the ACK wait runs out.

use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use rvoip_sip::api::unified::Config;
use rvoip_sip::{CallHandlerDecision, CallbackPeer};

use rvoip_sip_core::builder::SimpleRequestBuilder;
use rvoip_sip_core::parser::parse_message;
use rvoip_sip_core::prelude::*;

async fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("reserve port")
        .local_addr()
        .expect("local addr")
        .port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_unacked_2xx_is_ended_with_bye_when_the_ack_wait_expires() {
    let uas_port = free_port().await;
    // One second stands in for the 32 s default so the test stays short.
    let config = Config::local("h2-uas", uas_port)
        .with_signaling_only_media(9)
        .with_setup_teardown_timeout_secs(1);
    let peer = CallbackPeer::builder(config)
        .on_incoming(|_call| async move { CallHandlerDecision::Accept })
        .build()
        .await
        .expect("uas");
    let stop = peer.shutdown_handle();
    let run_task = tokio::spawn(async move { peer.run().await });

    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("uac bind");
    let source = socket.local_addr().expect("uac addr");
    let target = format!("sip:h2-uas@127.0.0.1:{uas_port}");
    let invite = SimpleRequestBuilder::new(Method::Invite, &target)
        .unwrap()
        .from(
            "Caller",
            "sip:caller@example.invalid",
            Some("h2-caller-tag"),
        )
        .to("Callee", &target, None)
        .call_id("h2-never-acked")
        .cseq(1)
        .via(&source.to_string(), "UDP", Some("z9hG4bK-h2-never-acked"))
        .max_forwards(70)
        .contact(&format!("sip:caller@{source}"), None)
        .header(TypedHeader::ContentLength(ContentLength::new(0)))
        .build();
    socket
        .send_to(
            &Message::Request(invite).to_bytes(),
            format!("127.0.0.1:{uas_port}"),
        )
        .await
        .expect("send INVITE");

    // Never ACK. Record what the UAS sends until a BYE arrives or time is up.
    let mut saw_200 = false;
    let mut saw_bye = false;
    let mut buf = vec![0u8; 8192];
    let _ = timeout(Duration::from_secs(6), async {
        loop {
            let Ok((len, from)) = socket.recv_from(&mut buf).await else {
                return;
            };
            match parse_message(&buf[..len]) {
                Ok(Message::Response(response)) if response.status_code() == 200 => saw_200 = true,
                Ok(Message::Request(request)) if request.method() == Method::Bye => {
                    saw_bye = true;
                    let ok =
                        rvoip_sip_dialog::transaction::utils::response_builders::create_response(
                            &request,
                            StatusCode::Ok,
                        );
                    let _ = socket
                        .send_to(&Message::Response(ok).to_bytes(), from)
                        .await;
                    return;
                }
                _ => {}
            }
        }
    })
    .await;

    assert!(saw_200, "the UAS answered the INVITE");
    assert!(
        saw_bye,
        "the ACK wait expired but no BYE was sent for the unacknowledged 2xx"
    );

    stop.shutdown();
    let _ = timeout(Duration::from_secs(3), run_task).await;
}
