//! M13: the REFER recipient's side of a transfer on the wire (RFC 3515,
//! RFC 4488). A raw transferor sends REFER on an answered call; the
//! application dials the target as a transfer leg; a raw target answers.
//! The tests read the NOTIFY requests the transferor receives.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;

use rvoip_sip::api::unified::Config;
use rvoip_sip::{CallHandlerDecision, CallId, CallbackPeer, UnifiedCoordinator};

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

fn body(message: &str) -> &str {
    message.split_once("\r\n\r\n").map_or("", |(_, body)| body)
}

fn status(message: &str) -> Option<u16> {
    message.strip_prefix("SIP/2.0 ")?.get(..3)?.parse().ok()
}

fn tag_of(value: &str) -> Option<String> {
    value
        .split(';')
        .find_map(|part| part.trim().strip_prefix("tag=").map(str::to_string))
}

/// A raw UDP endpoint that records everything it receives and answers every
/// request except INVITE with 200.
struct Wire {
    socket: Arc<UdpSocket>,
    addr: SocketAddr,
    received: Arc<Mutex<Vec<(String, SocketAddr)>>>,
}

impl Wire {
    async fn new() -> Self {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("wire"));
        let addr = socket.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let (reader, log) = (socket.clone(), received.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            loop {
                let Ok((len, from)) = reader.recv_from(&mut buf).await else {
                    break;
                };
                let text = String::from_utf8_lossy(&buf[..len]).to_string();
                let is_request = !text.starts_with("SIP/2.0");
                if is_request && !text.starts_with("INVITE ") && !text.starts_with("ACK ") {
                    let mut ok = String::from("SIP/2.0 200 OK\r\n");
                    for name in ["Via", "From", "To", "Call-ID", "CSeq"] {
                        for value in headers(&text, name) {
                            ok.push_str(&format!("{name}: {value}\r\n"));
                        }
                    }
                    ok.push_str("Content-Length: 0\r\n\r\n");
                    let _ = reader.send_to(ok.as_bytes(), from).await;
                }
                log.lock().unwrap().push((text, from));
            }
        });
        Self {
            socket,
            addr,
            received,
        }
    }

    async fn send(&self, text: &str, to: SocketAddr) {
        self.socket
            .send_to(text.as_bytes(), to)
            .await
            .expect("send");
    }

    fn all(&self, pick: impl Fn(&str) -> bool) -> Vec<(String, SocketAddr)> {
        self.received
            .lock()
            .unwrap()
            .iter()
            .filter(|(text, _)| pick(text))
            .cloned()
            .collect()
    }

    /// Wait until `pick` matches a received message.
    async fn wait(&self, what: &str, pick: impl Fn(&str) -> bool) -> (String, SocketAddr) {
        for _ in 0..80 {
            if let Some(found) = self.all(&pick).into_iter().next() {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{what} did not arrive");
    }

    fn notifies(&self) -> Vec<String> {
        self.all(|text| text.starts_with("NOTIFY "))
            .into_iter()
            .map(|(text, _)| text)
            .collect()
    }

    /// Answer `request` (an INVITE this endpoint received) as the UAS.
    async fn answer(&self, request: &str, to: SocketAddr, status_line: &str, with_sdp: bool) {
        let mut text = format!("SIP/2.0 {status_line}\r\n");
        for via in headers(request, "Via") {
            text.push_str(&format!("Via: {via}\r\n"));
        }
        text.push_str(&format!("From: {}\r\n", header(request, "From").unwrap()));
        text.push_str(&format!(
            "To: {};tag=target-tag\r\n",
            header(request, "To").unwrap()
        ));
        text.push_str(&format!(
            "Call-ID: {}\r\n",
            header(request, "Call-ID").unwrap()
        ));
        text.push_str(&format!("CSeq: {}\r\n", header(request, "CSeq").unwrap()));
        text.push_str(&format!("Contact: <sip:target@{}>\r\n", self.addr));
        if with_sdp {
            text.push_str(&format!(
                "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{SDP}",
                SDP.len()
            ));
        } else {
            text.push_str("Content-Length: 0\r\n\r\n");
        }
        self.send(&text, to).await;
    }
}

/// The peer under test, with an answered call from a raw transferor.
struct Scene {
    transferor: Wire,
    uas: SocketAddr,
    local_uri: String,
    coordinator: Arc<UnifiedCoordinator>,
    call: Option<CallId>,
    call_id_header: String,
    to_tag: String,
    cseq: u32,
    stop: Box<dyn FnOnce() + Send>,
}

impl Scene {
    async fn start(name: &str) -> Self {
        let port = free_port().await;
        let config = Config::local(name, port).with_signaling_only_media(9);
        let calls: Arc<Mutex<Vec<CallId>>> = Arc::new(Mutex::new(Vec::new()));
        let record = calls.clone();
        let peer = CallbackPeer::builder(config)
            .on_incoming(move |call| {
                record.lock().unwrap().push(call.call_id.clone());
                async move { CallHandlerDecision::Accept }
            })
            .build()
            .await
            .expect("peer");
        let coordinator: Arc<UnifiedCoordinator> = peer.coordinator().clone();
        let shutdown = peer.shutdown_handle();
        let task = tokio::spawn(async move { peer.run().await });
        let uas: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

        let transferor = Wire::new().await;
        let call_id_header = format!("m13-{name}");
        let mut scene = Self {
            transferor,
            uas,
            local_uri: format!("sip:{name}@127.0.0.1:{port}"),
            coordinator,
            call: None,
            call_id_header,
            to_tag: String::new(),
            cseq: 1,
            stop: Box::new(move || {
                shutdown.shutdown();
                task.abort();
            }),
        };
        scene
            .request(
                "INVITE",
                &["Content-Type: application/sdp"],
                SDP,
                "z9hG4bK-m13-invite",
            )
            .await;
        let (ok, _) = scene
            .transferor
            .wait("200 to INVITE", |text| {
                status(text) == Some(200)
                    && header(text, "CSeq").is_some_and(|cseq| cseq.ends_with("INVITE"))
            })
            .await;
        scene.to_tag = tag_of(&header(&ok, "To").unwrap()).expect("To tag");
        scene.request("ACK", &[], "", "z9hG4bK-m13-ack").await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        scene.call = Some(calls.lock().unwrap().first().cloned().expect("call seen"));
        scene
    }

    /// Send a request on the call from the transferor. ACK reuses the
    /// INVITE's CSeq; everything else takes the next one. Returns its CSeq.
    async fn request(&mut self, method: &str, extra: &[&str], body: &str, branch: &str) -> u32 {
        if !matches!(method, "INVITE" | "ACK") {
            self.cseq += 1;
        }
        let to_tag = if self.to_tag.is_empty() {
            String::new()
        } else {
            format!(";tag={}", self.to_tag)
        };
        let mut text = format!(
            "{method} sip:peer@{uas} SIP/2.0\r\nVia: SIP/2.0/UDP {local};branch={branch}\r\n\
             Max-Forwards: 70\r\nFrom: <sip:transferor@example.invalid>;tag=transferor-tag\r\n\
             To: <sip:peer@{uas}>{to_tag}\r\nCall-ID: {call_id}\r\nCSeq: {cseq} {method}\r\n\
             Contact: <sip:transferor@{local}>\r\n",
            uas = self.uas,
            local = self.transferor.addr,
            call_id = self.call_id_header,
            cseq = self.cseq,
        );
        for line in extra {
            text.push_str(line);
            text.push_str("\r\n");
        }
        text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
        self.transferor.send(&text, self.uas).await;
        self.cseq
    }

    /// The final answer to the request with CSeq number `cseq`.
    async fn final_answer(&self, cseq: u32, method: &str) -> String {
        let want = format!("{cseq} {method}");
        self.transferor
            .wait(&format!("final answer to {method}"), |text| {
                status(text).is_some_and(|code| code >= 200)
                    && header(text, "CSeq").as_deref() == Some(want.as_str())
            })
            .await
            .0
    }

    /// REFER to `target`, accepted, and the application dials the target as
    /// a transfer leg. Returns the REFER's CSeq and the INVITE the target got.
    async fn refer_and_dial(&mut self, target: &Wire, branch: &str) -> (u32, String, SocketAddr) {
        let already = target.all(|text| text.starts_with("INVITE ")).len();
        let refer_to = format!("Refer-To: <sip:target@{}>", target.addr);
        let cseq = self.request("REFER", &[&refer_to], "", branch).await;
        let answer = self.final_answer(cseq, "REFER").await;
        assert_eq!(status(&answer), Some(202), "REFER answer: {answer}");
        self.coordinator
            .make_transfer_leg(
                &self.local_uri,
                &format!("sip:target@{}", target.addr),
                self.call.as_ref().expect("answered call"),
            )
            .await
            .expect("transfer leg dialled");
        for _ in 0..80 {
            let invites = target.all(|text| text.starts_with("INVITE "));
            if let Some((invite, from)) = invites.get(already) {
                return (cseq, invite.clone(), *from);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the transfer target got no INVITE");
    }
}

fn sipfrag_status(notify: &str) -> Option<u16> {
    status(body(notify).trim_start())
}

/// (a) and (b): progress NOTIFYs never claim success; the final NOTIFY comes
/// once, after the target's final answer, and ends the subscription.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_final_notify_is_sent_once_and_only_after_the_targets_final_answer() {
    let mut scene = Scene::start("m13-ok").await;
    let target = Wire::new().await;
    let (_, invite, from) = scene.refer_and_dial(&target, "z9hG4bK-m13-refer-1").await;

    target.answer(&invite, from, "180 Ringing", false).await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    target
        .answer(&invite, from, "183 Session Progress", true)
        .await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    let early = scene.transferor.notifies();
    assert!(
        early
            .iter()
            .any(|notify| sipfrag_status(notify) == Some(180)),
        "no 180 progress NOTIFY: {early:#?}"
    );
    for notify in &early {
        assert!(
            sipfrag_status(notify).is_some_and(|code| code < 200),
            "a final sipfrag before the target answered: {notify}"
        );
        assert!(
            header(notify, "Subscription-State").is_some_and(|state| state.starts_with("active")),
            "progress NOTIFY ended the subscription: {notify}"
        );
        assert_eq!(
            header(notify, "Content-Type").as_deref(),
            Some("message/sipfrag")
        );
        assert!(header(notify, "Event").is_some_and(|event| event.starts_with("refer")));
    }

    target.answer(&invite, from, "200 OK", true).await;
    // Retransmit the 2xx as a real target does until it sees the ACK.
    tokio::time::sleep(Duration::from_millis(500)).await;
    target.answer(&invite, from, "200 OK", true).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let all = scene.transferor.notifies();
    let finals: Vec<_> = all
        .iter()
        .filter(|notify| sipfrag_status(notify).is_some_and(|code| code >= 200))
        .collect();
    assert_eq!(finals.len(), 1, "final NOTIFY count: {all:#?}");
    assert!(body(finals[0]).starts_with("SIP/2.0 200 OK"));
    assert_eq!(
        header(finals[0], "Subscription-State").as_deref(),
        Some("terminated;reason=noresource")
    );
    assert_eq!(
        sipfrag_status(all.last().unwrap()),
        Some(200),
        "a NOTIFY followed the one that ended the subscription"
    );
    (scene.stop)();
}

/// (a), failure: a target that refuses gives one final NOTIFY with its
/// status, never a 200.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_transfer_gives_one_final_notify_with_the_targets_status() {
    let mut scene = Scene::start("m13-busy").await;
    let target = Wire::new().await;
    let (_, invite, from) = scene.refer_and_dial(&target, "z9hG4bK-m13-refer-1").await;

    target.answer(&invite, from, "180 Ringing", false).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    target.answer(&invite, from, "486 Busy Here", false).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    target.answer(&invite, from, "486 Busy Here", false).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let all = scene.transferor.notifies();
    let finals: Vec<_> = all
        .iter()
        .filter(|notify| sipfrag_status(notify).is_some_and(|code| code >= 200))
        .collect();
    assert_eq!(finals.len(), 1, "final NOTIFY count: {all:#?}");
    assert_eq!(sipfrag_status(finals[0]), Some(486));
    assert_eq!(
        header(finals[0], "Subscription-State").as_deref(),
        Some("terminated;reason=noresource")
    );
    (scene.stop)();
}

/// (c) RFC 3515 section 2.4.6: the NOTIFYs of a second REFER in the same
/// dialog carry `id` = that REFER's CSeq in the Event header.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn notifies_of_a_second_refer_carry_its_cseq_as_the_event_id() {
    let mut scene = Scene::start("m13-two").await;
    let target = Wire::new().await;
    let (_, invite, from) = scene.refer_and_dial(&target, "z9hG4bK-m13-refer-1").await;
    target.answer(&invite, from, "486 Busy Here", false).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let first = scene.transferor.notifies().len();
    assert!(first >= 1, "the first REFER was never notified");

    let (cseq, invite, from) = scene.refer_and_dial(&target, "z9hG4bK-m13-refer-2").await;
    target.answer(&invite, from, "180 Ringing", false).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    target.answer(&invite, from, "486 Busy Here", false).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let all = scene.transferor.notifies();
    let second = &all[first..];
    assert!(
        second
            .iter()
            .any(|notify| sipfrag_status(notify) == Some(486)),
        "the second REFER got no final NOTIFY: {second:#?}"
    );
    let want = format!("id={cseq}");
    for notify in second {
        let event = header(notify, "Event").unwrap_or_default();
        assert!(
            event.split(';').skip(1).any(|param| param.trim() == want),
            "NOTIFY for the second REFER has Event: {event} (want refer;{want})"
        );
    }
    (scene.stop)();
}

/// (d) RFC 3515 section 2.4.2: zero or several Refer-To headers get 400.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refer_without_refer_to_or_with_two_gets_400() {
    let mut scene = Scene::start("m13-400").await;
    let cseq = scene.request("REFER", &[], "", "z9hG4bK-m13-none").await;
    let answer = scene.final_answer(cseq, "REFER").await;
    assert_eq!(status(&answer), Some(400), "no Refer-To: {answer}");

    let cseq = scene
        .request(
            "REFER",
            &[
                "Refer-To: <sip:one@example.invalid>",
                "Refer-To: <sip:two@example.invalid>",
            ],
            "",
            "z9hG4bK-m13-two",
        )
        .await;
    let answer = scene.final_answer(cseq, "REFER").await;
    assert_eq!(status(&answer), Some(400), "two Refer-To: {answer}");
    assert!(
        scene.transferor.notifies().is_empty(),
        "a refused REFER created a subscription"
    );
    (scene.stop)();
}

/// (d): a Refer-To this stack cannot place a call to is refused (400 when
/// the URI does not parse as a call target, 416 when its scheme cannot be
/// dialled), not accepted and then never dialled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refer_to_a_scheme_that_cannot_be_dialled_is_refused() {
    let mut scene = Scene::start("m13-416").await;
    for (index, refer_to) in [
        "Refer-To: <http://example.invalid/transfer>",
        "Refer-To: <mailto:someone@example.invalid>",
    ]
    .iter()
    .enumerate()
    {
        let branch = format!("z9hG4bK-m13-scheme-{index}");
        let cseq = scene.request("REFER", &[refer_to], "", &branch).await;
        let answer = scene.final_answer(cseq, "REFER").await;
        assert!(
            matches!(status(&answer), Some(400 | 416)),
            "{refer_to}: {answer}"
        );
    }
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        scene.transferor.notifies().is_empty(),
        "a refused REFER created a subscription"
    );
    (scene.stop)();
}

/// (e) RFC 4488: `norefersub` is not implemented and not advertised.
/// `Refer-Sub: false` is ignored (the subscription and its NOTIFYs still
/// exist, and the 202 does not claim otherwise); `Require: norefersub`
/// gets 420.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refer_sub_false_is_not_honoured_and_norefersub_is_not_advertised() {
    let mut scene = Scene::start("m13-refersub").await;
    let cseq = scene
        .request("OPTIONS", &[], "", "z9hG4bK-m13-options")
        .await;
    let options = scene.final_answer(cseq, "OPTIONS").await;
    assert!(
        !headers(&options, "Supported")
            .iter()
            .any(|value| value.to_ascii_lowercase().contains("norefersub")),
        "norefersub is advertised: {options}"
    );

    let cseq = scene
        .request(
            "REFER",
            &[
                "Refer-To: <sip:target@127.0.0.1:9>",
                "Require: norefersub",
                "Refer-Sub: false",
            ],
            "",
            "z9hG4bK-m13-require",
        )
        .await;
    let answer = scene.final_answer(cseq, "REFER").await;
    assert_eq!(status(&answer), Some(420), "Require: norefersub: {answer}");
    assert!(headers(&answer, "Unsupported")
        .iter()
        .any(|value| value.contains("norefersub")));

    let cseq = scene
        .request(
            "REFER",
            &[
                "Refer-To: <sip:target@127.0.0.1:9>",
                "Supported: norefersub",
                "Refer-Sub: false",
            ],
            "",
            "z9hG4bK-m13-supported",
        )
        .await;
    let answer = scene.final_answer(cseq, "REFER").await;
    assert_eq!(status(&answer), Some(202), "Refer-Sub: false: {answer}");
    assert!(
        header(&answer, "Refer-Sub").is_none(),
        "the 202 claims the subscription was suppressed: {answer}"
    );
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        !scene.transferor.notifies().is_empty(),
        "no NOTIFY although the subscription was not suppressed"
    );
    (scene.stop)();
}
