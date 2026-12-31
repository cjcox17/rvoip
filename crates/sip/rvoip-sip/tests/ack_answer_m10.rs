//! M10: a re-INVITE without SDP is answered with an offer in the 200, and
//! the answer arrives in the ACK (RFC 3261 section 14.2). That answer must
//! be applied, not dropped.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use rvoip_sip::api::unified::Config;
use rvoip_sip::{CallHandlerDecision, CallbackPeer, Event};

use rvoip_sip_core::builder::SimpleRequestBuilder;
use rvoip_sip_core::parser::parse_message;
use rvoip_sip_core::prelude::*;

fn sdp(port: u16, direction: &str) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na={direction}\r\n"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m10_answer_in_the_ack_of_an_offerless_reinvite_is_applied() {
    let uas_port = UdpSocket::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let held = Arc::new(AtomicBool::new(false));
    let held_seen = held.clone();
    let config = Config::local("m10-uas", uas_port).with_signaling_only_media(9);
    let peer = CallbackPeer::builder(config)
        .on_incoming(|_call| async move { CallHandlerDecision::Accept })
        .on_event(move |event| {
            let held_seen = held_seen.clone();
            async move {
                if matches!(event, Event::RemoteCallOnHold { .. }) {
                    held_seen.store(true, Ordering::SeqCst);
                }
                Ok(())
            }
        })
        .build()
        .await
        .expect("uas");
    let stop = peer.shutdown_handle();
    let run_task = tokio::spawn(async move { peer.run().await });

    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("uac bind");
    let local = socket.local_addr().expect("uac addr");
    let uas = format!("127.0.0.1:{uas_port}");
    let target = format!("sip:m10-uas@{uas}");
    let request = |method: Method, cseq: u32, to_tag: Option<&str>, body: Option<String>| {
        let branch = format!("z9hG4bK-m10-{}", rand::random::<u64>());
        let mut builder = SimpleRequestBuilder::new(method, &target)
            .unwrap()
            .from(
                "Caller",
                "sip:caller@example.invalid",
                Some("m10-caller-tag"),
            )
            .to("Callee", &target, to_tag)
            .call_id("m10-ack-answer")
            .cseq(cseq)
            .via(&local.to_string(), "UDP", Some(&branch))
            .max_forwards(70)
            .contact(&format!("sip:caller@{local}"), None);
        builder = match body {
            Some(body) => builder.content_type("application/sdp").body(body),
            None => builder.header(TypedHeader::ContentLength(ContentLength::new(0))),
        };
        Message::Request(builder.build())
    };
    let ok_for = |cseq: u32| {
        let socket = &socket;
        async move {
            let mut buf = vec![0u8; 8192];
            timeout(Duration::from_secs(3), async {
                loop {
                    let (len, _) = socket.recv_from(&mut buf).await.ok()?;
                    if let Ok(Message::Response(response)) = parse_message(&buf[..len]) {
                        let matches = response
                            .cseq()
                            .is_some_and(|c| c.seq == cseq && c.method == Method::Invite);
                        if matches && response.status_code() == 200 {
                            return Some(response);
                        }
                    }
                }
            })
            .await
            .ok()
            .flatten()
        }
    };

    // Ordinary call: offer in the INVITE, answer in the 200.
    socket
        .send_to(
            &request(Method::Invite, 1, None, Some(sdp(40000, "sendrecv"))).to_bytes(),
            &uas,
        )
        .await
        .unwrap();
    let ok = ok_for(1).await.expect("INVITE answered 200");
    let to_tag = ok.to().and_then(|to| to.tag()).expect("To tag").to_string();
    socket
        .send_to(
            &request(Method::Ack, 1, Some(&to_tag), None).to_bytes(),
            &uas,
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    // re-INVITE with no SDP: the 200 carries the offer.
    socket
        .send_to(
            &request(Method::Invite, 2, Some(&to_tag), None).to_bytes(),
            &uas,
        )
        .await
        .unwrap();
    let reinvite_ok = ok_for(2).await.expect("offerless re-INVITE answered 200");
    assert!(
        !reinvite_ok.body().is_empty(),
        "the 200 to an offerless re-INVITE carries an SDP offer"
    );

    // The answer comes in the ACK and puts the call on hold.
    socket
        .send_to(
            &request(Method::Ack, 2, Some(&to_tag), Some(sdp(40000, "sendonly"))).to_bytes(),
            &uas,
        )
        .await
        .unwrap();

    let applied = timeout(Duration::from_secs(3), async {
        while !held.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok();
    assert!(
        applied,
        "the SDP answer in the ACK of an offerless re-INVITE was ignored"
    );

    stop.shutdown();
    let _ = timeout(Duration::from_secs(3), run_task).await;
}
