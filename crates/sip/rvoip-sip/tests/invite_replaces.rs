//! INVITE with Replaces (RFC 3891 section 3) at a UAS: the automatic
//! refusals (400, 481, 486, 603), what the application is told, and that
//! nothing is replaced unless the application does it.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use rvoip_sip::api::unified::Config;
use rvoip_sip::{CallHandlerDecision, CallId, CallbackPeer, ReplacesRequest, UnifiedCoordinator};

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

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Accept every call and ignore Replaces (an application that does
    /// nothing about it).
    Ignore,
    /// Accept, and end the call the INVITE replaces.
    Authorise,
    /// Leave every call ringing.
    Ring,
}

/// What the application saw: per incoming call, its id and Replaces info.
type Seen = Arc<Mutex<Vec<(CallId, Option<ReplacesRequest>)>>>;

async fn start_uas(name: &str, mode: Mode) -> (SocketAddr, Seen, impl FnOnce()) {
    let port = free_port().await;
    let config = Config::local(name, port).with_signaling_only_media(9);
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    let coordinator: Arc<OnceLock<Arc<UnifiedCoordinator>>> = Arc::new(OnceLock::new());
    let handler_coordinator = coordinator.clone();
    let peer = CallbackPeer::builder(config)
        .on_incoming(move |call| {
            let record = record.clone();
            let coordinator = handler_coordinator.clone();
            async move {
                let replaces = call.replaces().await;
                record
                    .lock()
                    .unwrap()
                    .push((call.call_id.clone(), replaces.clone()));
                match mode {
                    Mode::Ring => CallHandlerDecision::Defer(call.defer(Duration::from_secs(20))),
                    Mode::Ignore => CallHandlerDecision::Accept,
                    Mode::Authorise => {
                        if let (Some(replaces), Some(coordinator)) =
                            (replaces, coordinator.get().cloned())
                        {
                            tokio::spawn(async move {
                                let _ = coordinator.hangup(&replaces.replaced_call).await;
                            });
                        }
                        CallHandlerDecision::Accept
                    }
                }
            }
        })
        .build()
        .await
        .expect("uas");
    let _ = coordinator.set(peer.coordinator().clone());
    let stop = peer.shutdown_handle();
    let task = tokio::spawn(async move { peer.run().await });
    (
        format!("127.0.0.1:{port}").parse().unwrap(),
        seen,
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
             From: <sip:caller@example.invalid>;tag=caller-tag\r\nTo: <{}>{}\r\n\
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

impl Probe {
    /// The next request with `method` this probe receives, answered 200.
    async fn request(&self, method: Method, wait: Duration) -> Option<Request> {
        let mut buf = vec![0u8; 8192];
        timeout(wait, async {
            loop {
                let (len, from) = self.socket.recv_from(&mut buf).await.ok()?;
                if let Ok(Message::Request(request)) = parse_message(&buf[..len]) {
                    if request.method() == method {
                        let ok =
                            rvoip_sip_core::builder::SimpleResponseBuilder::response_from_request(
                                &request,
                                StatusCode::Ok,
                                Some("OK"),
                            )
                            .build();
                        let _ = self
                            .socket
                            .send_to(&Message::Response(ok).to_bytes(), from)
                            .await;
                        return Some(request);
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

/// Set up one answered call and return the UAS tag of its dialog.
async fn answered_call(probe: &Probe, call_id: &str) -> String {
    let branch = format!("z9hG4bK-{call_id}");
    probe.send(&invite(call_id, &branch)).await;
    let ok = probe
        .response(Method::Invite, 200, 699)
        .await
        .expect("first INVITE answered");
    assert_eq!(ok.status_code(), 200);
    let tag = to_tag(&ok).expect("To tag");
    let ack_branch = format!("z9hG4bK-{call_id}-ack");
    let mut ack = Req::new("ACK", call_id, &ack_branch);
    ack.to_tag = Some(&tag);
    probe.send(&ack).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    tag
}

async fn final_answer(probe: &Probe, invite: &Req<'_>) -> Response {
    probe.send(invite).await;
    probe
        .response(Method::Invite, 200, 699)
        .await
        .expect("INVITE with Replaces gets a final answer")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaces_naming_a_live_dialog_is_shown_to_the_app_and_replaces_nothing_by_itself() {
    let (uas, seen, stop) = start_uas("replaces-ignore", Mode::Ignore).await;
    let probe = Probe::new(uas).await;
    let tag = answered_call(&probe, "replaces-old-1").await;

    let header = format!("Replaces: replaces-old-1;to-tag={tag};from-tag=caller-tag");
    let extra = [header.as_str()];
    let mut second = invite("replaces-new-1", "z9hG4bK-replaces-new-1");
    second.extra = &extra;
    let answer = final_answer(&probe, &second).await;
    assert_eq!(answer.status_code(), 200);

    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "both INVITEs reached the application");
    assert!(seen[0].1.is_none(), "the first call replaces nothing");
    let replaces = seen[1]
        .1
        .clone()
        .expect("the application is told which call the INVITE wants to replace");
    assert_eq!(replaces.replaced_call, seen[0].0);
    assert!(!replaces.early_only);
    assert!(!replaces.replaced_is_early);

    // The application did nothing about it: the named dialog must stay up.
    assert!(
        probe
            .request(Method::Bye, Duration::from_millis(1_500))
            .await
            .is_none(),
        "a dialog was ended although the application never authorised the replacement"
    );
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaces_authorised_by_the_app_ends_the_replaced_dialog_with_bye() {
    let (uas, _seen, stop) = start_uas("replaces-authorise", Mode::Authorise).await;
    let probe = Probe::new(uas).await;
    let tag = answered_call(&probe, "replaces-old-2").await;

    let header = format!("Replaces: replaces-old-2;to-tag={tag};from-tag=caller-tag");
    let extra = [header.as_str()];
    let mut second = invite("replaces-new-2", "z9hG4bK-replaces-new-2");
    second.extra = &extra;
    probe.send(&second).await;
    let bye = probe
        .request(Method::Bye, Duration::from_secs(3))
        .await
        .expect("the replaced dialog is ended with BYE");
    assert_eq!(
        bye.call_id().map(|id| id.to_string()).as_deref(),
        Some("replaces-old-2")
    );
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaces_early_only_naming_a_confirmed_dialog_gets_486() {
    let (uas, seen, stop) = start_uas("replaces-early-only", Mode::Ignore).await;
    let probe = Probe::new(uas).await;
    let tag = answered_call(&probe, "replaces-old-3").await;

    let header = format!("Replaces: replaces-old-3;to-tag={tag};from-tag=caller-tag;early-only");
    let extra = [header.as_str()];
    let mut second = invite("replaces-new-3", "z9hG4bK-replaces-new-3");
    second.extra = &extra;
    let answer = final_answer(&probe, &second).await;
    assert_eq!(answer.status_code(), 486);
    assert_eq!(seen.lock().unwrap().len(), 1, "no second call was created");
    stop();
}

/// RFC 3891 section 3: an early dialog can be replaced only at the UA that
/// initiated it. Here the named early dialog was started by the peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaces_naming_an_early_dialog_this_side_did_not_start_gets_481() {
    let (uas, seen, stop) = start_uas("replaces-early-uas", Mode::Ring).await;
    let probe = Probe::new(uas).await;
    probe
        .send(&invite("replaces-old-4", "z9hG4bK-replaces-old-4"))
        .await;
    let ringing = probe
        .response(Method::Invite, 180, 199)
        .await
        .expect("first INVITE rings");
    let tag = to_tag(&ringing).expect("To tag in the 180");

    let header = format!("Replaces: replaces-old-4;to-tag={tag};from-tag=caller-tag");
    let extra = [header.as_str()];
    let mut second = invite("replaces-new-4", "z9hG4bK-replaces-new-4");
    second.extra = &extra;
    let answer = final_answer(&probe, &second).await;
    assert_eq!(answer.status_code(), 481);
    assert_eq!(seen.lock().unwrap().len(), 1, "no second call was created");
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaces_with_the_tags_the_wrong_way_round_matches_nothing() {
    let (uas, _seen, stop) = start_uas("replaces-reversed", Mode::Ignore).await;
    let probe = Probe::new(uas).await;
    let tag = answered_call(&probe, "replaces-old-5").await;

    // to-tag must be the tag of the UA that receives the INVITE.
    let header = format!("Replaces: replaces-old-5;to-tag=caller-tag;from-tag={tag}");
    let extra = [header.as_str()];
    let mut second = invite("replaces-new-5", "z9hG4bK-replaces-new-5");
    second.extra = &extra;
    let answer = final_answer(&probe, &second).await;
    assert_eq!(answer.status_code(), 481);
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn malformed_or_repeated_replaces_gets_400() {
    let (uas, seen, stop) = start_uas("replaces-malformed", Mode::Ignore).await;
    let probe = Probe::new(uas).await;
    let tag = answered_call(&probe, "replaces-old-6").await;

    let header = format!("Replaces: replaces-old-6;to-tag={tag};from-tag=caller-tag");
    let twice = [header.as_str(), header.as_str()];
    let mut second = invite("replaces-new-6a", "z9hG4bK-replaces-new-6a");
    second.extra = &twice;
    assert_eq!(final_answer(&probe, &second).await.status_code(), 400);

    let no_from_tag = format!("Replaces: replaces-old-6;to-tag={tag}");
    let extra = [no_from_tag.as_str()];
    let mut third = invite("replaces-new-6b", "z9hG4bK-replaces-new-6b");
    third.extra = &extra;
    assert_eq!(final_answer(&probe, &third).await.status_code(), 400);
    assert_eq!(seen.lock().unwrap().len(), 1, "no further call was created");
    stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaces_naming_a_dialog_that_has_ended_gets_603() {
    let (uas, seen, stop) = start_uas("replaces-ended", Mode::Ignore).await;
    let probe = Probe::new(uas).await;
    let tag = answered_call(&probe, "replaces-old-7").await;
    let mut bye = Req::new("BYE", "replaces-old-7", "z9hG4bK-replaces-old-7-bye");
    bye.cseq = 2;
    bye.to_tag = Some(&tag);
    probe.send(&bye).await;
    probe
        .response(Method::Bye, 200, 299)
        .await
        .expect("BYE answered");
    tokio::time::sleep(Duration::from_millis(200)).await;

    let header = format!("Replaces: replaces-old-7;to-tag={tag};from-tag=caller-tag");
    let extra = [header.as_str()];
    let mut second = invite("replaces-new-7", "z9hG4bK-replaces-new-7");
    second.extra = &extra;
    let answer = final_answer(&probe, &second).await;
    assert_eq!(answer.status_code(), 603);
    assert_eq!(seen.lock().unwrap().len(), 1, "no second call was created");
    stop();
}

/// The extension is not advertised and cannot be required of this stack:
/// it validates a Replaces header and reports it, the application replaces.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replaces_is_not_advertised_and_require_replaces_gets_420() {
    let (uas, _seen, stop) = start_uas("replaces-require", Mode::Ignore).await;
    let probe = Probe::new(uas).await;
    probe
        .send(&Req::new(
            "OPTIONS",
            "replaces-options",
            "z9hG4bK-replaces-options",
        ))
        .await;
    let options = probe
        .response(Method::Options, 200, 699)
        .await
        .expect("OPTIONS answered");
    let supported = header_text(&options, "Supported").unwrap_or_default();
    assert!(
        !supported.to_ascii_lowercase().contains("replaces"),
        "Supported: {supported}"
    );

    let tag = answered_call(&probe, "replaces-old-8").await;
    let header = format!("Replaces: replaces-old-8;to-tag={tag};from-tag=caller-tag");
    let extra = [header.as_str(), "Require: replaces"];
    let mut second = invite("replaces-new-8", "z9hG4bK-replaces-new-8");
    second.extra = &extra;
    let answer = final_answer(&probe, &second).await;
    assert_eq!(answer.status_code(), 420);
    assert!(header_text(&answer, "Unsupported")
        .unwrap_or_default()
        .contains("replaces"));
    stop();
}
