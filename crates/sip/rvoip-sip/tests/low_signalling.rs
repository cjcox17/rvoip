//! LOW signalling findings of the RFC audit, checked on the wire against a
//! `CallbackPeer`: what OPTIONS and 2xx answers advertise, tag length,
//! merged requests (482), unsupported bodies (415) and URI schemes (416),
//! the To tag of a 487, and INVITE with Replaces.

use std::net::SocketAddr;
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

async fn start_uas(name: &str, ring_only: bool) -> (SocketAddr, impl FnOnce()) {
    let port = free_port().await;
    let config = Config::local(name, port).with_signaling_only_media(9);
    let peer = CallbackPeer::builder(config)
        .on_incoming(move |call| async move {
            if ring_only {
                CallHandlerDecision::Defer(call.defer(Duration::from_secs(20)))
            } else {
                CallHandlerDecision::Accept
            }
        })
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn low_options_answer_lists_allow_accept_and_supported() {
    let (uas, stop) = start_uas("low-options", false).await;
    let probe = Probe::new(uas).await;
    probe
        .send(&Req::new(
            "OPTIONS",
            "low-options-1",
            "z9hG4bK-low-options-1",
        ))
        .await;
    let response = probe
        .response(Method::Options, 200, 699)
        .await
        .expect("OPTIONS answered");
    assert_eq!(response.status_code(), 200);
    let allow = header_text(&response, "Allow").expect("Allow in the OPTIONS answer");
    for method in [
        "INVITE", "ACK", "BYE", "CANCEL", "OPTIONS", "UPDATE", "INFO", "REFER", "NOTIFY",
        "MESSAGE", "PRACK",
    ] {
        assert!(allow.contains(method), "Allow lacks {method}: {allow}");
    }
    let accept = header_text(&response, "Accept").expect("Accept in the OPTIONS answer");
    assert!(accept.contains("application/sdp"), "Accept: {accept}");
    let supported = header_text(&response, "Supported").expect("Supported in the OPTIONS answer");
    assert!(
        supported.contains("100rel") && supported.contains("timer"),
        "Supported: {supported}"
    );
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn low_invite_2xx_carries_allow_and_a_tag_of_at_least_64_bits() {
    let (uas, stop) = start_uas("low-2xx", false).await;
    let probe = Probe::new(uas).await;
    let mut invite = Req::new("INVITE", "low-2xx-1", "z9hG4bK-low-2xx-1");
    invite.content_type = Some("application/sdp");
    invite.body = SDP;
    probe.send(&invite).await;
    let ok = probe
        .response(Method::Invite, 200, 699)
        .await
        .expect("INVITE answered");
    assert_eq!(ok.status_code(), 200);
    let allow = header_text(&ok, "Allow").expect("Allow in the 2xx to INVITE");
    assert!(
        allow.contains("INVITE") && allow.contains("BYE"),
        "Allow: {allow}"
    );
    let tag = to_tag(&ok).expect("To tag");
    assert!(
        tag.len() >= 16,
        "a dialog tag needs at least 64 bits of randomness, got {} hex characters",
        tag.len()
    );
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn low_merged_invite_gets_482() {
    let (uas, stop) = start_uas("low-482", true).await;
    let probe = Probe::new(uas).await;
    let mut first = Req::new("INVITE", "low-merged-1", "z9hG4bK-low-merged-a");
    first.content_type = Some("application/sdp");
    first.body = SDP;
    probe.send(&first).await;
    probe
        .response(Method::Invite, 180, 199)
        .await
        .expect("first INVITE rings");
    // Same Call-ID, From tag and CSeq over another path (new branch).
    let mut second = Req::new("INVITE", "low-merged-1", "z9hG4bK-low-merged-b");
    second.content_type = Some("application/sdp");
    second.body = SDP;
    probe.send(&second).await;
    let answer = probe
        .response(Method::Invite, 300, 699)
        .await
        .expect("merged INVITE gets a final answer");
    assert_eq!(answer.status_code(), 482);
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn low_invite_with_an_unsupported_body_type_gets_415() {
    let (uas, stop) = start_uas("low-415", false).await;
    let probe = Probe::new(uas).await;
    let mut invite = Req::new("INVITE", "low-415-1", "z9hG4bK-low-415-1");
    invite.content_type = Some("text/plain");
    invite.body = "not a session description";
    probe.send(&invite).await;
    let answer = probe
        .response(Method::Invite, 200, 699)
        .await
        .expect("INVITE answered");
    assert_eq!(answer.status_code(), 415);
    let accept = header_text(&answer, "Accept").expect("Accept in the 415");
    assert!(accept.contains("application/sdp"), "Accept: {accept}");
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn low_invite_to_an_unsupported_uri_scheme_gets_416() {
    let (uas, stop) = start_uas("low-416", false).await;
    let probe = Probe::new(uas).await;
    let mut invite = Req::new("INVITE", "low-416-1", "z9hG4bK-low-416-1");
    invite.uri = Some("http://example.invalid/somewhere");
    probe.send(&invite).await;
    let answer = probe
        .response(Method::Invite, 200, 699)
        .await
        .expect("INVITE answered");
    assert_eq!(answer.status_code(), 416);
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn low_487_carries_the_to_tag_of_the_ringing_answer() {
    let (uas, stop) = start_uas("low-487", true).await;
    let probe = Probe::new(uas).await;
    let mut invite = Req::new("INVITE", "low-487-1", "z9hG4bK-low-487-1");
    invite.content_type = Some("application/sdp");
    invite.body = SDP;
    probe.send(&invite).await;
    let ringing = probe
        .response(Method::Invite, 180, 199)
        .await
        .expect("INVITE rings");
    let ringing_tag = to_tag(&ringing).expect("To tag in the 180");
    probe
        .send(&Req::new("CANCEL", "low-487-1", "z9hG4bK-low-487-1"))
        .await;
    let terminated = probe
        .response(Method::Invite, 300, 699)
        .await
        .expect("cancelled INVITE gets a final answer");
    assert_eq!(terminated.status_code(), 487);
    assert_eq!(to_tag(&terminated).as_deref(), Some(ringing_tag.as_str()));
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn low_invite_with_replaces_naming_no_dialog_gets_481() {
    let (uas, stop) = start_uas("low-replaces", false).await;
    let probe = Probe::new(uas).await;
    let mut invite = Req::new("INVITE", "low-replaces-1", "z9hG4bK-low-replaces-1");
    invite.extra = &["Replaces: no-such-call;to-tag=aaaa;from-tag=bbbb"];
    invite.content_type = Some("application/sdp");
    invite.body = SDP;
    probe.send(&invite).await;
    let answer = probe
        .response(Method::Invite, 200, 699)
        .await
        .expect("INVITE answered");
    assert_eq!(answer.status_code(), 481);
    stop();
}

/// An INVITE this stack creates carries Max-Forwards 70 and an Allow list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn low_outgoing_invite_carries_max_forwards_70_and_allow() {
    let far_end = UdpSocket::bind("127.0.0.1:0").await.expect("far end");
    let far_port = far_end.local_addr().unwrap().port();
    let config = Config::local("low-uac", free_port().await).with_signaling_only_media(9);
    let peer = rvoip_sip::StreamPeer::with_config(config)
        .await
        .expect("uac");
    let dial = tokio::spawn(async move {
        let _ = peer
            .invite(format!("sip:far@127.0.0.1:{far_port}"))
            .send()
            .await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let mut buf = vec![0u8; 8192];
    let invite = timeout(Duration::from_secs(3), async {
        loop {
            let (len, _) = far_end.recv_from(&mut buf).await.ok()?;
            let text = String::from_utf8_lossy(&buf[..len]).to_string();
            if text.starts_with("INVITE ") {
                return Some(text);
            }
        }
    })
    .await
    .ok()
    .flatten()
    .expect("INVITE on the wire");
    dial.abort();
    let header = |name: &str| {
        let prefix = format!("{}:", name.to_ascii_lowercase());
        invite
            .split("\r\n")
            .find(|line| line.to_ascii_lowercase().starts_with(&prefix))
            .map(|line| line[prefix.len()..].trim().to_string())
    };
    assert_eq!(header("Max-Forwards").as_deref(), Some("70"));
    let allow = header("Allow").expect("Allow in the INVITE");
    assert!(
        allow.contains("INVITE") && allow.contains("BYE"),
        "Allow: {allow}"
    );
}
