//! M2: a request that requires an extension this stack does not implement
//! is answered 420 with the extension named in `Unsupported`
//! (RFC 3261 section 8.2.2.3).

use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use rvoip_sip::api::unified::Config;
use rvoip_sip::{CallHandlerDecision, CallbackPeer};

use rvoip_sip_core::builder::SimpleRequestBuilder;
use rvoip_sip_core::parser::parse_message;
use rvoip_sip_core::prelude::*;
use rvoip_sip_core::types::Require;

async fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("reserve port")
        .local_addr()
        .expect("local addr")
        .port()
}

async fn start_uas(name: &str) -> (SocketAddr, impl FnOnce()) {
    let port = free_port().await;
    let config = Config::local(name, port).with_signaling_only_media(9);
    let peer = CallbackPeer::builder(config)
        .on_incoming(|_call| async move { CallHandlerDecision::Accept })
        .build()
        .await
        .expect("uas");
    let stop = peer.shutdown_handle();
    let task = tokio::spawn(async move { peer.run().await });
    (format!("127.0.0.1:{port}").parse().unwrap(), move || {
        stop.shutdown();
        task.abort();
    })
}

/// Send `method` with the given `Require` tags; return the final response.
async fn final_answer(uas: SocketAddr, method: Method, require: &[&str]) -> Option<Response> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("uac bind");
    let local = socket.local_addr().expect("uac addr");
    let target = format!("sip:m2-uas@{uas}");
    let branch = format!("z9hG4bK-m2-{}", rand::random::<u64>());
    let mut request = SimpleRequestBuilder::new(method.clone(), &target)
        .unwrap()
        .from(
            "Caller",
            "sip:caller@example.invalid",
            Some("m2-caller-tag"),
        )
        .to("Callee", &target, None)
        .call_id(&format!("m2-{}", rand::random::<u64>()))
        .cseq(1)
        .via(&local.to_string(), "UDP", Some(&branch))
        .max_forwards(70)
        .contact(&format!("sip:caller@{local}"), None)
        .header(TypedHeader::ContentLength(ContentLength::new(0)))
        .build();
    for tag in require {
        request
            .headers
            .push(TypedHeader::Require(Require::with_tag(*tag)));
    }
    socket
        .send_to(&Message::Request(request).to_bytes(), uas)
        .await
        .expect("send");
    let mut buf = vec![0u8; 8192];
    timeout(Duration::from_secs(3), async {
        loop {
            let (len, _) = socket.recv_from(&mut buf).await.ok()?;
            if let Ok(Message::Response(response)) = parse_message(&buf[..len]) {
                if response.status_code() >= 200 {
                    return Some(response);
                }
            }
        }
    })
    .await
    .ok()
    .flatten()
}

fn unsupported_tags(response: &Response) -> Vec<String> {
    response
        .headers
        .iter()
        .filter_map(|header| match header {
            TypedHeader::Unsupported(unsupported) => Some(unsupported.option_tags().to_vec()),
            _ => None,
        })
        .flatten()
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m2_invite_requiring_an_unknown_extension_gets_420_with_unsupported() {
    let (uas, stop) = start_uas("m2-invite").await;
    let response = final_answer(uas, Method::Invite, &["frobnicate", "timer"])
        .await
        .expect("INVITE answered");
    assert_eq!(response.status_code(), 420);
    assert_eq!(unsupported_tags(&response), vec!["frobnicate".to_string()]);
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m2_options_requiring_an_unknown_extension_gets_420_with_unsupported() {
    let (uas, stop) = start_uas("m2-options").await;
    let response = final_answer(uas, Method::Options, &["frobnicate"])
        .await
        .expect("OPTIONS answered");
    assert_eq!(response.status_code(), 420);
    assert_eq!(unsupported_tags(&response), vec!["frobnicate".to_string()]);
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m2_invite_requiring_only_known_extensions_is_still_answered_200() {
    let (uas, stop) = start_uas("m2-known").await;
    let response = final_answer(uas, Method::Invite, &[])
        .await
        .expect("INVITE answered");
    assert_eq!(response.status_code(), 200);
    stop();
}
