//! M1: every request gets a final answer, including the ones the stack
//! cannot act on: an out-of-order CSeq (500 + Retry-After), a session change
//! while the call is still ringing (491), an unknown method (405 + Allow) and
//! a REFER with no Refer-To (400).

use std::net::SocketAddr;
use std::str::FromStr;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use rvoip_sip::api::unified::Config;
use rvoip_sip::{CallHandlerDecision, CallbackPeer};

use rvoip_sip_core::builder::SimpleRequestBuilder;
use rvoip_sip_core::parser::parse_message;
use rvoip_sip_core::prelude::*;

struct Uac {
    socket: UdpSocket,
    local: SocketAddr,
    uas: SocketAddr,
    call_id: String,
}

impl Uac {
    async fn new(uas_port: u16, call_id: &str) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("uac bind");
        let local = socket.local_addr().expect("uac addr");
        Self {
            socket,
            local,
            uas: format!("127.0.0.1:{uas_port}").parse().unwrap(),
            call_id: call_id.to_string(),
        }
    }

    fn target(&self) -> String {
        format!("sip:m1-uas@{}", self.uas)
    }

    fn request(&self, method: Method, cseq: u32, to_tag: Option<&str>) -> Request {
        let branch = format!("z9hG4bK-m1-{}", rand::random::<u64>());
        SimpleRequestBuilder::new(method, &self.target())
            .unwrap()
            .from(
                "Caller",
                "sip:caller@example.invalid",
                Some("m1-caller-tag"),
            )
            .to("Callee", &self.target(), to_tag)
            .call_id(&self.call_id)
            .cseq(cseq)
            .via(&self.local.to_string(), "UDP", Some(&branch))
            .max_forwards(70)
            .contact(&format!("sip:caller@{}", self.local), None)
            .header(TypedHeader::ContentLength(ContentLength::new(0)))
            .build()
    }

    async fn send(&self, request: Request) {
        self.socket
            .send_to(&Message::Request(request).to_bytes(), self.uas)
            .await
            .expect("send");
    }

    /// The first response to `method`/`cseq` with a status in `wanted`.
    async fn response(
        &self,
        method: Method,
        cseq: u32,
        wanted: std::ops::RangeInclusive<u16>,
    ) -> Option<Response> {
        let mut buf = vec![0u8; 8192];
        timeout(Duration::from_secs(3), async {
            loop {
                let (len, _) = self.socket.recv_from(&mut buf).await.ok()?;
                let Ok(Message::Response(response)) = parse_message(&buf[..len]) else {
                    continue;
                };
                let matches = response
                    .cseq()
                    .is_some_and(|c| c.seq == cseq && c.method == method);
                if matches && wanted.contains(&response.status_code()) {
                    return Some(response);
                }
            }
        })
        .await
        .ok()
        .flatten()
    }

    /// INVITE, wait for 200, ACK. Returns the dialog's To tag.
    async fn establish(&self) -> String {
        self.send(self.request(Method::Invite, 10, None)).await;
        let ok = self
            .response(Method::Invite, 10, 200..=299)
            .await
            .expect("INVITE answered");
        let to_tag = ok.to().and_then(|to| to.tag()).expect("To tag").to_string();
        let mut ack = self.request(Method::Ack, 10, Some(&to_tag));
        ack.headers.retain(|h| !matches!(h, TypedHeader::CSeq(_)));
        ack.headers
            .push(TypedHeader::CSeq(CSeq::new(10, Method::Ack)));
        self.send(ack).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        to_tag
    }
}

async fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("reserve port")
        .local_addr()
        .expect("local addr")
        .port()
}

/// Start a UAS that accepts after `answer_delay`. Returns its port and a
/// guard that stops it.
async fn uas(name: &str, answer_delay: Duration) -> (u16, impl FnOnce()) {
    let port = free_port().await;
    let config = Config::local(name, port).with_signaling_only_media(9);
    let peer = CallbackPeer::builder(config)
        .on_incoming(move |_call| async move {
            tokio::time::sleep(answer_delay).await;
            CallHandlerDecision::Accept
        })
        .build()
        .await
        .expect("uas");
    let stop = peer.shutdown_handle();
    let task = tokio::spawn(async move { peer.run().await });
    (port, move || {
        stop.shutdown();
        task.abort();
    })
}

fn has_header(response: &Response, name: HeaderName) -> bool {
    response.header(&name).is_some()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m1_out_of_order_cseq_in_a_dialog_gets_500_with_retry_after() {
    let (port, stop) = uas("m1-cseq", Duration::ZERO).await;
    let uac = Uac::new(port, "m1-old-cseq").await;
    let to_tag = uac.establish().await;

    // The dialog's remote CSeq is 10. An UPDATE and an INFO numbered 5 are
    // out of order (RFC 3261 section 12.2.2).
    for method in [Method::Update, Method::Info, Method::Invite] {
        uac.send(uac.request(method.clone(), 5, Some(&to_tag)))
            .await;
        let response = uac.response(method.clone(), 5, 200..=699).await;
        let response =
            response.unwrap_or_else(|| panic!("{method} with an old CSeq got no final answer"));
        assert_eq!(response.status_code(), 500, "{method} with an old CSeq");
        assert!(
            has_header(&response, HeaderName::RetryAfter),
            "500 for an old CSeq carries Retry-After"
        );
    }
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m1_session_change_while_ringing_gets_491() {
    let (port, stop) = uas("m1-ringing", Duration::from_secs(5)).await;
    let uac = Uac::new(port, "m1-mid-ring").await;
    uac.send(uac.request(Method::Invite, 10, None)).await;
    let ringing = uac
        .response(Method::Invite, 10, 180..=180)
        .await
        .expect("180 Ringing");
    let to_tag = ringing
        .to()
        .and_then(|to| to.tag())
        .expect("To tag on 180")
        .to_string();

    uac.send(uac.request(Method::Update, 11, Some(&to_tag)))
        .await;
    let response = uac
        .response(Method::Update, 11, 200..=699)
        .await
        .expect("UPDATE while ringing got no final answer");
    assert_eq!(response.status_code(), 491, "UPDATE while ringing");

    // A second INVITE on the dialog before the first is answered.
    uac.send(uac.request(Method::Invite, 12, Some(&to_tag)))
        .await;
    let response = uac
        .response(Method::Invite, 12, 300..=699)
        .await
        .expect("re-INVITE while ringing got no final answer");
    assert!(
        matches!(response.status_code(), 491 | 500),
        "re-INVITE while ringing: got {}",
        response.status_code()
    );
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m1_unknown_method_gets_405_with_allow() {
    let (port, stop) = uas("m1-method", Duration::ZERO).await;
    let uac = Uac::new(port, "m1-unknown-method").await;
    let method = Method::from_str("FROBNICATE").expect("extension method");
    uac.send(uac.request(method.clone(), 1, None)).await;
    let response = uac
        .response(method, 1, 200..=699)
        .await
        .expect("an unknown method got no final answer");
    assert_eq!(response.status_code(), 405);
    assert!(
        has_header(&response, HeaderName::Allow),
        "405 carries Allow"
    );
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn m1_refer_without_refer_to_gets_400() {
    let (port, stop) = uas("m1-refer", Duration::ZERO).await;
    let uac = Uac::new(port, "m1-refer-no-target").await;
    let to_tag = uac.establish().await;
    uac.send(uac.request(Method::Refer, 11, Some(&to_tag)))
        .await;
    let response = uac
        .response(Method::Refer, 11, 200..=699)
        .await
        .expect("REFER with no Refer-To got no final answer");
    assert_eq!(response.status_code(), 400);
    stop();
}
