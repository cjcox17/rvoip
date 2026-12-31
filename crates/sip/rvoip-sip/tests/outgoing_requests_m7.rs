//! What this stack puts on the wire as a client, read by a raw far end:
//!
//! - every request it originates carries exactly one `Max-Forwards: 70`
//!   (RFC 3261 section 8.1.1.6), in and out of a dialog, CANCEL, both kinds
//!   of ACK and PRACK included;
//! - a 6xx answer is reported to the application with its own status code
//!   and the call is not tried again (RFC 3261 section 21.6).

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;

use rvoip_sip::api::unified::Config;
use rvoip_sip::{Event, StreamPeer};

const SDP: &str = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
                   m=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";

async fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("reserve port")
        .local_addr()
        .expect("local addr")
        .port()
}

fn headers(message: &str, name: &str) -> Vec<String> {
    let prefix = format!("{}:", name.to_ascii_lowercase());
    message
        .split("\r\n")
        .take_while(|line| !line.is_empty())
        .filter(|line| line.to_ascii_lowercase().starts_with(&prefix))
        .map(|line| line[prefix.len()..].trim().to_string())
        .collect()
}

fn header(message: &str, name: &str) -> Option<String> {
    headers(message, name).into_iter().next()
}

fn method(message: &str) -> &str {
    message.split(' ').next().unwrap_or_default()
}

fn branch(message: &str) -> String {
    header(message, "Via")
        .and_then(|via| {
            via.split(';')
                .find_map(|part| part.trim().strip_prefix("branch=").map(str::to_string))
        })
        .unwrap_or_default()
}

#[derive(Clone, Copy)]
enum Answer {
    /// Reliable 183, then 200.
    Accept,
    /// 180 and nothing more; a CANCEL gets 200 and the INVITE 487.
    Ring,
    /// This final status.
    Refuse(u16),
}

/// A raw far end. Records every request and answers by `answer`.
struct FarEnd {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
}

fn response(
    request: &str,
    status_line: &str,
    addr: SocketAddr,
    extra: &[&str],
    sdp: bool,
) -> String {
    let mut text = format!("SIP/2.0 {status_line}\r\n");
    for via in headers(request, "Via") {
        text.push_str(&format!("Via: {via}\r\n"));
    }
    let to = header(request, "To").unwrap_or_default();
    let to = if to.contains("tag=") || status_line.starts_with("100") {
        to
    } else {
        format!("{to};tag=far-tag")
    };
    text.push_str(&format!(
        "From: {}\r\nTo: {to}\r\nCall-ID: {}\r\nCSeq: {}\r\nContact: <sip:far@{addr}>\r\n",
        header(request, "From").unwrap_or_default(),
        header(request, "Call-ID").unwrap_or_default(),
        header(request, "CSeq").unwrap_or_default(),
    ));
    for line in extra {
        text.push_str(line);
        text.push_str("\r\n");
    }
    if sdp {
        text.push_str(&format!(
            "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{SDP}",
            SDP.len()
        ));
    } else {
        text.push_str("Content-Length: 0\r\n\r\n");
    }
    text
}

impl FarEnd {
    async fn new(answer: Answer) -> Self {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("far end"));
        let addr = socket.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = requests.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            let mut ringing: Option<(String, SocketAddr)> = None;
            loop {
                let Ok((len, from)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                let text = String::from_utf8_lossy(&buf[..len]).to_string();
                if text.starts_with("SIP/2.0") {
                    continue;
                }
                log.lock().unwrap().push(text.clone());
                let send = |reply: String| {
                    let socket = socket.clone();
                    async move {
                        let _ = socket.send_to(reply.as_bytes(), from).await;
                    }
                };
                let in_dialog = header(&text, "To").is_some_and(|to| to.contains("tag="));
                match method(&text) {
                    "ACK" => {}
                    "INVITE" if in_dialog => send(response(&text, "200 OK", addr, &[], true)).await,
                    "INVITE" => match answer {
                        Answer::Accept => {
                            send(response(
                                &text,
                                "183 Session Progress",
                                addr,
                                &["Require: 100rel", "RSeq: 1"],
                                true,
                            ))
                            .await;
                            tokio::time::sleep(Duration::from_millis(300)).await;
                            send(response(&text, "200 OK", addr, &[], true)).await;
                        }
                        Answer::Ring => {
                            send(response(&text, "180 Ringing", addr, &[], false)).await;
                            ringing = Some((text.clone(), from));
                        }
                        Answer::Refuse(code) => {
                            send(response(
                                &text,
                                &format!("{code} Refused"),
                                addr,
                                &[],
                                false,
                            ))
                            .await;
                        }
                    },
                    "CANCEL" => {
                        send(response(&text, "200 OK", addr, &[], false)).await;
                        if let Some((invite, to)) = ringing.take() {
                            let reply =
                                response(&invite, "487 Request Terminated", addr, &[], false);
                            let _ = socket.send_to(reply.as_bytes(), to).await;
                        }
                    }
                    _ => send(response(&text, "200 OK", addr, &[], false)).await,
                }
            }
        });
        Self { addr, requests }
    }

    fn seen(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    async fn wait_for(&self, wanted: &str, count: usize) {
        for _ in 0..80 {
            if self
                .seen()
                .iter()
                .filter(|request| method(request) == wanted)
                .count()
                >= count
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "{wanted} #{count} was not sent; saw {:?}",
            self.seen()
                .iter()
                .map(|r| method(r).to_string())
                .collect::<Vec<_>>()
        );
    }
}

fn assert_max_forwards_70(requests: &[String]) {
    for request in requests {
        assert_eq!(
            headers(request, "Max-Forwards"),
            vec!["70".to_string()],
            "Max-Forwards on {}: {request}",
            method(request)
        );
    }
}

async fn uac(name: &str) -> StreamPeer {
    let config = Config::local(name, free_port().await).with_signaling_only_media(9);
    StreamPeer::with_config(config).await.expect("uac")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_request_of_an_answered_call_carries_max_forwards_70() {
    let far = FarEnd::new(Answer::Accept).await;
    let peer = uac("m7-uac").await;
    let target = format!("sip:far@{}", far.addr);
    let call = peer.invite(target.clone()).send().await.expect("INVITE");
    far.wait_for("PRACK", 1).await;
    far.wait_for("ACK", 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let handle = peer.session(&call);
    handle
        .send_info("application/dtmf-relay", b"Signal=1\r\nDuration=160\r\n")
        .await
        .expect("INFO");
    far.wait_for("INFO", 1).await;
    handle
        .send_notify("dialog", None, Some("active;expires=60".to_string()))
        .await
        .expect("NOTIFY");
    far.wait_for("NOTIFY", 1).await;
    handle.hold().await.expect("hold");
    far.wait_for("INVITE", 2).await;
    far.wait_for("ACK", 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    handle.resume().await.expect("resume");
    far.wait_for("INVITE", 3).await;
    far.wait_for("ACK", 3).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    handle
        .refer("sip:elsewhere@127.0.0.1:9")
        .send()
        .await
        .expect("REFER");
    far.wait_for("REFER", 1).await;
    let _ = peer.coordinator().options(target.clone()).send().await;
    far.wait_for("OPTIONS", 1).await;
    let _ = peer
        .coordinator()
        .message(target)
        .with_body("hello")
        .send()
        .await;
    far.wait_for("MESSAGE", 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = peer.coordinator().hangup(&call).await;
    far.wait_for("BYE", 1).await;

    let seen = far.seen();
    let methods: HashSet<&str> = seen.iter().map(|request| method(request)).collect();
    for wanted in [
        "INVITE", "PRACK", "ACK", "INFO", "NOTIFY", "REFER", "OPTIONS", "MESSAGE", "BYE",
    ] {
        assert!(
            methods.contains(wanted),
            "{wanted} missing from {methods:?}"
        );
    }
    assert_max_forwards_70(&seen);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn update_and_register_carry_max_forwards_70() {
    let far = FarEnd::new(Answer::Accept).await;
    let peer = uac("m7-update").await;
    let target = format!("sip:far@{}", far.addr);
    let call = peer.invite(target.clone()).send().await.expect("INVITE");
    far.wait_for("ACK", 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    peer.session(&call).update().send().await.expect("UPDATE");
    far.wait_for("UPDATE", 1).await;
    let _ = peer
        .register(target, "user", "not-a-real-password")
        .send()
        .await;
    far.wait_for("REGISTER", 1).await;
    assert_max_forwards_70(&far.seen());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancel_and_the_ack_of_a_refused_invite_carry_max_forwards_70() {
    let far = FarEnd::new(Answer::Ring).await;
    let peer = uac("m7-cancel").await;
    let call = peer
        .invite(format!("sip:far@{}", far.addr))
        .send()
        .await
        .expect("INVITE");
    far.wait_for("INVITE", 1).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let _ = peer.coordinator().hangup(&call).await;
    far.wait_for("CANCEL", 1).await;
    far.wait_for("ACK", 1).await;
    assert_max_forwards_70(&far.seen());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bye_sent_as_the_called_side_carries_max_forwards_70() {
    let config = Config::local("m7-uas", free_port().await).with_signaling_only_media(9);
    let uas_addr = format!("127.0.0.1:{}", config.sip_port);
    let mut peer = StreamPeer::with_config(config).await.expect("uas");
    let far = FarEnd::new(Answer::Accept).await;
    // The far end's socket is owned by its task; call in from another one
    // that names the far end as Contact, so in-dialog requests go there.
    let caller = UdpSocket::bind("127.0.0.1:0").await.expect("caller");
    let invite = |method: &str, to_tag: &str| {
        format!(
            "{method} sip:m7-uas@{uas_addr} SIP/2.0\r\nVia: SIP/2.0/UDP {via};branch=z9hG4bK-m7-{method}\r\n\
             Max-Forwards: 70\r\nFrom: <sip:caller@example.invalid>;tag=caller-tag\r\n\
             To: <sip:m7-uas@{uas_addr}>{to_tag}\r\nCall-ID: m7-uas-call\r\nCSeq: 1 {method}\r\n\
             Contact: <sip:caller@{contact}>\r\n{body}",
            via = caller.local_addr().unwrap(),
            contact = far.addr,
            body = if method == "INVITE" {
                format!(
                    "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{SDP}",
                    SDP.len()
                )
            } else {
                "Content-Length: 0\r\n\r\n".to_string()
            }
        )
    };
    caller
        .send_to(invite("INVITE", "").as_bytes(), &uas_addr)
        .await
        .unwrap();
    let incoming = tokio::time::timeout(Duration::from_secs(3), peer.wait_for_incoming())
        .await
        .expect("incoming call in time")
        .expect("incoming call");
    let call = incoming.call_id.clone();
    peer.control().accept(&call).await.expect("accept");
    let mut buf = vec![0u8; 8192];
    let to_tag = loop {
        let (len, _) = tokio::time::timeout(Duration::from_secs(3), caller.recv_from(&mut buf))
            .await
            .expect("200 in time")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..len]).to_string();
        if text.starts_with("SIP/2.0 200") {
            let to = header(&text, "To").unwrap();
            break to[to.find(";tag=").expect("To tag")..].to_string();
        }
    };
    caller
        .send_to(invite("ACK", &to_tag).as_bytes(), &uas_addr)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    let _ = peer.coordinator().hangup(&call).await;
    far.wait_for("BYE", 1).await;
    assert_max_forwards_70(&far.seen());
}

/// The signalling half of M15: a 6xx reaches the application with its own
/// status code, and nothing in the stack sends the INVITE again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_6xx_is_reported_with_its_status_and_the_call_is_not_retried() {
    for code in [600u16, 603, 604, 606] {
        let far = FarEnd::new(Answer::Refuse(code)).await;
        let mut peer = uac(&format!("m7-refused-{code}")).await;
        let call = peer
            .invite(format!("sip:far@{}", far.addr))
            .send()
            .await
            .expect("INVITE");
        let reported = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match peer.next_event().await {
                    Some(Event::CallFailed {
                        call_id,
                        status_code,
                        ..
                    }) if call_id == call => break Some(status_code),
                    Some(_) => {}
                    None => break None,
                }
            }
        })
        .await
        .expect("the failure is reported in time");
        assert_eq!(reported, Some(code), "status reported for a {code}");

        tokio::time::sleep(Duration::from_millis(1500)).await;
        let seen = far.seen();
        let attempts: HashSet<String> = seen
            .iter()
            .filter(|request| method(request) == "INVITE")
            .map(|request| branch(request))
            .collect();
        assert_eq!(attempts.len(), 1, "INVITE was sent again after {code}");
        assert_max_forwards_70(&seen);
    }
}

/// A held call can still be transferred and can still send NOTIFY: hold,
/// then REFER, is the ordinary way to transfer a call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refer_and_notify_are_sent_from_a_held_call() {
    let far = FarEnd::new(Answer::Accept).await;
    let peer = uac("m7-held").await;
    let call = peer
        .invite(format!("sip:far@{}", far.addr))
        .send()
        .await
        .expect("INVITE");
    far.wait_for("ACK", 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let handle = peer.session(&call);
    handle.hold().await.expect("hold");
    far.wait_for("ACK", 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let notify = handle
        .send_notify("dialog", None, Some("active;expires=60".to_string()))
        .await;
    assert!(notify.is_ok(), "NOTIFY on a held call: {notify:?}");
    far.wait_for("NOTIFY", 1).await;
    let refer = handle.refer("sip:elsewhere@127.0.0.1:9").send().await;
    assert!(refer.is_ok(), "REFER on a held call: {refer:?}");
    far.wait_for("REFER", 1).await;
    assert_max_forwards_70(&far.seen());
}

/// A held call can be ended with the BYE builder (the one that carries a
/// `Reason` header), not only with the plain hangup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bye_builder_ends_a_held_call() {
    let far = FarEnd::new(Answer::Accept).await;
    let peer = uac("m7-held-bye").await;
    let call = peer
        .invite(format!("sip:far@{}", far.addr))
        .send()
        .await
        .expect("INVITE");
    far.wait_for("ACK", 1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let handle = peer.session(&call);
    handle.hold().await.expect("hold");
    far.wait_for("ACK", 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let bye = handle
        .bye()
        .with_sip_reason(rvoip_sip::SipReason::sip(480, "Temporarily Unavailable"))
        .send()
        .await;
    assert!(bye.is_ok(), "BYE builder on a held call: {bye:?}");
    far.wait_for("BYE", 1).await;
    let seen = far.seen();
    let bye = seen
        .iter()
        .find(|request| request.starts_with("BYE "))
        .expect("BYE");
    assert!(
        bye.to_ascii_lowercase()
            .replace(' ', "")
            .contains("reason:sip;cause=480"),
        "{bye}"
    );
    assert_max_forwards_70(&seen);
}
