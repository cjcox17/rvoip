//! RFC 3261 section 8.2.2.2, merged requests: a request without a To tag
//! whose From tag, Call-ID and CSeq match an ongoing transaction, but which
//! is not that transaction (another branch), is answered 482 for as long as
//! the first transaction lives, not only while its INVITE is still ringing.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use rvoip_sip::api::unified::Config;
use rvoip_sip::{CallHandlerDecision, CallbackPeer};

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

#[derive(Clone, Copy)]
enum Answer {
    Accept,
    Ring,
    Busy,
}

async fn start_uas(name: &str, answer: Answer) -> (SocketAddr, Arc<AtomicUsize>, impl FnOnce()) {
    let port = free_port().await;
    let config = Config::local(name, port).with_signaling_only_media(9);
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let peer = CallbackPeer::builder(config)
        .on_incoming(move |call| {
            seen.fetch_add(1, Ordering::SeqCst);
            async move {
                match answer {
                    Answer::Accept => CallHandlerDecision::Accept,
                    Answer::Ring => CallHandlerDecision::Defer(call.defer(Duration::from_secs(20))),
                    Answer::Busy => CallHandlerDecision::Reject {
                        status: 486,
                        reason: "Busy Here".to_string(),
                    },
                }
            }
        })
        .build()
        .await
        .expect("uas");
    let stop = peer.shutdown_handle();
    let task = tokio::spawn(async move { peer.run().await });
    (
        format!("127.0.0.1:{port}").parse().unwrap(),
        calls,
        move || {
            stop.shutdown();
            task.abort();
        },
    )
}

struct Probe {
    socket: UdpSocket,
    local: SocketAddr,
    uas: SocketAddr,
}

struct Req<'a> {
    method: &'a str,
    uri: Option<&'a str>,
    call_id: &'a str,
    cseq: u32,
    branch: &'a str,
    to_tag: Option<&'a str>,
    extra: &'a [&'a str],
    content_type: Option<&'a str>,
    body: &'a str,
}

impl<'a> Req<'a> {
    fn new(method: &'a str, call_id: &'a str, branch: &'a str) -> Self {
        Self {
            method,
            uri: None,
            call_id,
            cseq: 1,
            branch,
            to_tag: None,
            extra: &[],
            content_type: None,
            body: "",
        }
    }
}

impl Probe {
    async fn new(uas: SocketAddr) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("probe bind");
        let local = socket.local_addr().expect("probe addr");
        Self { socket, local, uas }
    }

    async fn send(&self, req: &Req<'_>) {
        let target = format!("sip:low-uas@{}", self.uas);
        let uri = req.uri.unwrap_or(&target);
        let to_tag = req.to_tag.map(|t| format!(";tag={t}")).unwrap_or_default();
        let cseq_method = req.method;
        let mut text = format!(
            "{} {} SIP/2.0\r\nVia: SIP/2.0/UDP {};branch={}\r\nMax-Forwards: 70\r\n\
             From: <sip:caller@example.invalid>;tag=low-caller-tag\r\nTo: <{}>{}\r\n\
             Call-ID: {}\r\nCSeq: {} {}\r\nContact: <sip:caller@{}>\r\n",
            req.method,
            uri,
            self.local,
            req.branch,
            target,
            to_tag,
            req.call_id,
            req.cseq,
            cseq_method,
            self.local
        );
        for header in req.extra {
            text.push_str(header);
            text.push_str("\r\n");
        }
        if let Some(content_type) = req.content_type {
            text.push_str(&format!("Content-Type: {content_type}\r\n"));
        }
        text.push_str(&format!(
            "Content-Length: {}\r\n\r\n{}",
            req.body.len(),
            req.body
        ));
        self.socket
            .send_to(text.as_bytes(), self.uas)
            .await
            .expect("send");
    }

    /// The next response to `method` with a status in `range`.
    async fn response(&self, method: Method, min: u16, max: u16) -> Option<Response> {
        let mut buf = vec![0u8; 8192];
        timeout(Duration::from_secs(3), async {
            loop {
                let (len, _) = self.socket.recv_from(&mut buf).await.ok()?;
                if let Ok(Message::Response(response)) = parse_message(&buf[..len]) {
                    let same_method = response.cseq().is_some_and(|c| c.method == method);
                    let status = response.status_code();
                    if same_method && status >= min && status <= max {
                        return Some(response);
                    }
                }
            }
        })
        .await
        .ok()
        .flatten()
    }
}

fn header_text(response: &Response, name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(&Message::Response(response.clone()).to_bytes()).to_string();
    let prefix = format!("{}:", name.to_ascii_lowercase());
    text.split("\r\n")
        .find(|line| line.to_ascii_lowercase().starts_with(&prefix))
        .map(|line| line[prefix.len()..].trim().to_string())
}

fn to_tag(response: &Response) -> Option<String> {
    response.to().and_then(|to| to.tag()).map(str::to_string)
}

const SDP: &str = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
                   m=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";

fn invite<'a>(call_id: &'a str, branch: &'a str) -> Req<'a> {
    let mut invite = Req::new("INVITE", call_id, branch);
    invite.content_type = Some("application/sdp");
    invite.body = SDP;
    invite
}

async fn ack(probe: &Probe, call_id: &str, branch: &str, tag: &str) {
    let mut ack = Req::new("ACK", call_id, branch);
    ack.to_tag = Some(tag);
    probe.send(&ack).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn merged_invite_after_the_first_was_answered_gets_482_and_makes_no_second_call() {
    let (uas, calls, stop) = start_uas("r2-482-answered", Answer::Accept).await;
    let probe = Probe::new(uas).await;
    probe
        .send(&invite("r2-merged-1", "z9hG4bK-r2-merged-a"))
        .await;
    let ok = probe
        .response(Method::Invite, 200, 699)
        .await
        .expect("first INVITE answered");
    assert_eq!(ok.status_code(), 200);
    let tag = to_tag(&ok).expect("To tag");
    ack(&probe, "r2-merged-1", "z9hG4bK-r2-merged-ack", &tag).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    // The copy that took the other path arrives after the call was set up.
    probe
        .send(&invite("r2-merged-1", "z9hG4bK-r2-merged-b"))
        .await;
    let answer = probe
        .response(Method::Invite, 200, 699)
        .await
        .expect("merged INVITE gets a final answer");
    assert_eq!(
        answer.status_code(),
        482,
        "a merged INVITE that arrives after the 2xx must not become a second call"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1, "one call reached the app");
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn merged_invite_after_the_first_was_refused_gets_482() {
    let (uas, calls, stop) = start_uas("r2-482-refused", Answer::Busy).await;
    let probe = Probe::new(uas).await;
    probe
        .send(&invite("r2-merged-2", "z9hG4bK-r2-merged-c"))
        .await;
    let busy = probe
        .response(Method::Invite, 300, 699)
        .await
        .expect("first INVITE refused");
    assert_eq!(busy.status_code(), 486);
    // No ACK yet: the server transaction is in Completed.
    probe
        .send(&invite("r2-merged-2", "z9hG4bK-r2-merged-d"))
        .await;
    let mut answer = probe
        .response(Method::Invite, 300, 699)
        .await
        .expect("merged INVITE gets a final answer");
    // The 486 is retransmitted until the ACK; skip those copies.
    while answer.status_code() == 486 {
        answer = probe
            .response(Method::Invite, 300, 699)
            .await
            .expect("merged INVITE gets a final answer");
    }
    assert_eq!(answer.status_code(), 482);
    assert_eq!(calls.load(Ordering::SeqCst), 1, "one call reached the app");
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn merged_invite_while_ringing_still_gets_482() {
    let (uas, calls, stop) = start_uas("r2-482-ringing", Answer::Ring).await;
    let probe = Probe::new(uas).await;
    probe
        .send(&invite("r2-merged-3", "z9hG4bK-r2-merged-e"))
        .await;
    probe
        .response(Method::Invite, 180, 199)
        .await
        .expect("first INVITE rings");
    probe
        .send(&invite("r2-merged-3", "z9hG4bK-r2-merged-f"))
        .await;
    let answer = probe
        .response(Method::Invite, 300, 699)
        .await
        .expect("merged INVITE gets a final answer");
    assert_eq!(answer.status_code(), 482);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    stop();
}

/// Not a merged request: the same Call-ID and From tag with a higher CSeq is
/// a new attempt (as after a 401/407 or a 422) and must be processed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_attempt_with_a_higher_cseq_is_not_a_merged_request() {
    let (uas, calls, stop) = start_uas("r2-482-retry", Answer::Busy).await;
    let probe = Probe::new(uas).await;
    probe
        .send(&invite("r2-merged-4", "z9hG4bK-r2-merged-g"))
        .await;
    let busy = probe
        .response(Method::Invite, 300, 699)
        .await
        .expect("first INVITE refused");
    assert_eq!(busy.status_code(), 486);
    let tag = to_tag(&busy).expect("To tag");
    ack(&probe, "r2-merged-4", "z9hG4bK-r2-merged-g", &tag).await;

    let mut retry = invite("r2-merged-4", "z9hG4bK-r2-merged-h");
    retry.cseq = 2;
    probe.send(&retry).await;
    let mut answer = probe
        .response(Method::Invite, 300, 699)
        .await
        .expect("second attempt answered");
    while answer.cseq().is_some_and(|cseq| cseq.seq == 1) {
        answer = probe
            .response(Method::Invite, 300, 699)
            .await
            .expect("second attempt answered");
    }
    assert_eq!(answer.status_code(), 486, "a new CSeq is a new request");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    stop();
}

/// Not a merged request: a retransmission (same branch) is absorbed by the
/// transaction and answered with the same final response.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retransmitted_invite_is_not_answered_482() {
    let (uas, calls, stop) = start_uas("r2-482-retransmit", Answer::Ring).await;
    let probe = Probe::new(uas).await;
    probe
        .send(&invite("r2-merged-5", "z9hG4bK-r2-merged-i"))
        .await;
    probe
        .response(Method::Invite, 180, 199)
        .await
        .expect("first INVITE rings");
    probe
        .send(&invite("r2-merged-5", "z9hG4bK-r2-merged-i"))
        .await;
    assert!(
        probe.response(Method::Invite, 300, 699).await.is_none(),
        "a retransmission must not get a final refusal"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    stop();
}
