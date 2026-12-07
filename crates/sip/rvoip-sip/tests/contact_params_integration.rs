//! `Config::contact_params` and `AcceptBuilder::with_contact_params` put
//! header parameters (RFC 3840 feature tags such as `;video`) after the `>`
//! of the Contact on the wire.
//!
//! - UAC: a raw UDP peer captures the INVITE, re-INVITE and UPDATE an rvoip
//!   UA sends, and a raw registrar captures its REGISTER.
//! - UAS: a raw UAC sends an INVITE; the 200 OK the rvoip UA answers with is
//!   checked with the configured set, a per-call override and the default
//!   (no parameters).
//!
//! Every socket binds a port picked at run time, so the tests can run
//! beside other network tests.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::time::Duration;

use async_trait::async_trait;
use rvoip_sip::api::unified::{Config, UnifiedCoordinator};
use rvoip_sip::{CallHandler, CallHandlerDecision, CallState, CallbackPeer, IncomingCall};
use rvoip_sip_core::parser::parse_message;
use rvoip_sip_core::prelude::{Message, Method, StatusCode};
use rvoip_sip_core::types::header::HeaderName;
use rvoip_sip_core::types::headers::{HeaderValue, TypedHeader};
use rvoip_sip_dialog::transaction::utils::response_builders::create_response;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const INSTANCE: &str = "<urn:uuid:00000000-0000-0000-0000-00000000c0de>";

fn reserve_udp_port() -> u16 {
    let socket = StdUdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve UDP port");
    socket.local_addr().expect("reserved UDP address").port()
}

fn sdp(port: u16) -> String {
    format!(
        "v=0\r\no=raw 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n"
    )
}

/// The value of the first `Contact` header line on the wire.
fn wire_contact(datagram: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(datagram);
    let head = text.split("\r\n\r\n").next().unwrap_or_default();
    head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        let name = name.trim();
        (name.eq_ignore_ascii_case("contact") || name.eq_ignore_ascii_case("m"))
            .then(|| value.trim().to_string())
    })
}

/// Build an rvoip UA on a reserved port, retrying when another process took
/// the port between the reservation and the bind.
async fn coordinator(
    name: &str,
    contact_params: Vec<(String, Option<String>)>,
) -> (std::sync::Arc<UnifiedCoordinator>, u16) {
    let mut last_error = None;
    for _ in 0..5 {
        let port = reserve_udp_port();
        let mut config = Config::local(name, port);
        config.contact_params = contact_params.clone();
        match UnifiedCoordinator::new(config).await {
            Ok(coordinator) => return (coordinator, port),
            Err(error) => last_error = Some(error),
        }
    }
    panic!("build {name}: {last_error:?}");
}

/// A raw peer that answers every request with 200 OK (SDP on INVITE) and
/// reports `(method, Contact)` for each INVITE, UPDATE and REGISTER.
fn spawn_raw_peer(socket: UdpSocket) -> mpsc::UnboundedReceiver<(Method, Option<String>)> {
    let (tx, rx) = mpsc::unbounded_channel();
    let port = socket.local_addr().expect("raw peer address").port();
    tokio::spawn(async move {
        let mut packet = vec![0u8; 16_384];
        loop {
            let Ok((bytes, peer)) = socket.recv_from(&mut packet).await else {
                return;
            };
            let datagram = &packet[..bytes];
            let Ok(Message::Request(request)) = parse_message(datagram) else {
                continue;
            };
            let method = request.method();
            if matches!(method, Method::Invite | Method::Update | Method::Register) {
                let _ = tx.send((method.clone(), wire_contact(datagram)));
            }
            if method == Method::Ack {
                continue;
            }
            let mut response = create_response(&request, StatusCode::Ok);
            if let Some(TypedHeader::To(to)) = response
                .headers
                .iter_mut()
                .find(|header| matches!(header, TypedHeader::To(_)))
            {
                if to.tag().is_none() {
                    to.set_tag("raw-peer");
                }
            }
            if matches!(method, Method::Invite | Method::Update | Method::Register) {
                response.headers.push(TypedHeader::Other(
                    HeaderName::Contact,
                    HeaderValue::Raw(format!("<sip:raw@127.0.0.1:{port}>").into_bytes()),
                ));
            }
            if method == Method::Register {
                response.headers.push(TypedHeader::Other(
                    HeaderName::Expires,
                    HeaderValue::Raw(b"3600".to_vec()),
                ));
            }
            if method == Method::Invite {
                response.body = sdp(port + 2).into_bytes().into();
                response
                    .headers
                    .retain(|header| !matches!(header, TypedHeader::ContentLength(_)));
                response.headers.push(TypedHeader::ContentLength(
                    rvoip_sip_core::types::ContentLength::new(response.body.len() as u32),
                ));
                response.headers.push(TypedHeader::ContentType(
                    rvoip_sip_core::types::ContentType::sdp(),
                ));
            }
            let _ = socket
                .send_to(&Message::Response(response).to_bytes(), peer)
                .await;
        }
    });
    rx
}

async fn next_contact(
    rx: &mut mpsc::UnboundedReceiver<(Method, Option<String>)>,
    method: Method,
) -> String {
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let (seen, contact) = rx.recv().await.expect("raw peer ended");
            if seen == method {
                return contact.unwrap_or_else(|| panic!("{method} without Contact"));
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {method} reached the raw peer"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uac_requests_carry_configured_contact_params() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("raw peer bind");
    let peer_port = peer.local_addr().unwrap().port();
    let mut seen = spawn_raw_peer(peer);

    let (alice, _) = coordinator(
        "alice",
        vec![
            ("video".to_string(), None),
            ("+sip.instance".to_string(), Some(INSTANCE.to_string())),
        ],
    )
    .await;
    let expected_tail = format!(r#">;video;+sip.instance="{INSTANCE}""#);

    let session_id = alice
        .invite(
            Some("sip:alice@127.0.0.1".to_string()),
            format!("sip:raw@127.0.0.1:{peer_port}"),
        )
        .send()
        .await
        .expect("invite");
    let contact = next_contact(&mut seen, Method::Invite).await;
    assert!(
        contact.ends_with(&expected_tail),
        "INVITE Contact: {contact}"
    );

    tokio::time::timeout(Duration::from_secs(8), async {
        while !matches!(alice.get_state(&session_id).await, Ok(CallState::Active)) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("alice never reached Active");

    let call = alice.session(&session_id);
    call.reinvite()
        .with_sdp(sdp(peer_port + 4))
        .send()
        .await
        .expect("re-INVITE");
    let contact = next_contact(&mut seen, Method::Invite).await;
    assert!(
        contact.ends_with(&expected_tail),
        "re-INVITE Contact: {contact}"
    );

    // Let the re-INVITE transaction finish before the UPDATE.
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if call.update().send().await.is_ok() {
                return;
            }
        }
    })
    .await
    .expect("UPDATE was never accepted");
    let contact = next_contact(&mut seen, Method::Update).await;
    assert!(
        contact.ends_with(&expected_tail),
        "UPDATE Contact: {contact}"
    );

    let _ = alice.hangup(&session_id).await;
    alice
        .shutdown_gracefully(Some(Duration::from_secs(1)))
        .await
        .expect("alice shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn register_carries_configured_contact_params() {
    let registrar = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("registrar bind");
    let registrar_port = registrar.local_addr().unwrap().port();
    let mut seen = spawn_raw_peer(registrar);

    let (alice, _) = coordinator("alice", vec![("video".to_string(), None)]).await;
    let _registration = alice
        .register(format!("sip:127.0.0.1:{registrar_port}"), "alice", "secret")
        .send()
        .await;
    let contact = next_contact(&mut seen, Method::Register).await;
    assert!(contact.ends_with(">;video"), "REGISTER Contact: {contact}");

    alice
        .shutdown_gracefully(Some(Duration::from_secs(1)))
        .await
        .expect("alice shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uac_default_sends_no_contact_params() {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("raw peer bind");
    let peer_port = peer.local_addr().unwrap().port();
    let mut seen = spawn_raw_peer(peer);

    let (alice, _) = coordinator("alice", Vec::new()).await;
    let session_id = alice
        .invite(
            Some("sip:alice@127.0.0.1".to_string()),
            format!("sip:raw@127.0.0.1:{peer_port}"),
        )
        .send()
        .await
        .expect("invite");
    let contact = next_contact(&mut seen, Method::Invite).await;
    assert!(contact.ends_with('>'), "INVITE Contact: {contact}");

    let _ = alice.hangup(&session_id).await;
    alice
        .shutdown_gracefully(Some(Duration::from_secs(1)))
        .await
        .expect("alice shutdown");
}

/// How the UAS under test answers.
#[derive(Clone)]
enum Answer {
    Accept,
    AcceptWith(Vec<(String, Option<String>)>),
}

struct Answerer(Answer);

#[async_trait]
impl CallHandler for Answerer {
    async fn on_incoming_call(&self, call: IncomingCall) -> CallHandlerDecision {
        match &self.0 {
            Answer::Accept => {
                let _ = call.accept().await;
            }
            Answer::AcceptWith(params) => {
                let _ = call
                    .accept_builder()
                    .with_contact_params(params.clone())
                    .send()
                    .await;
            }
        }
        CallHandlerDecision::Accept
    }
}

/// Run a raw UAC INVITE against an rvoip UAS and return the Contact of the
/// 200 OK it answers with.
async fn answered_contact(contact_params: Vec<(String, Option<String>)>, answer: Answer) -> String {
    let mut built = None;
    for _ in 0..5 {
        let port = reserve_udp_port();
        let mut config = Config::local("bob", port);
        config.contact_params = contact_params.clone();
        if let Ok(peer) = CallbackPeer::new(Answerer(answer.clone()), config).await {
            built = Some((peer, port));
            break;
        }
    }
    let (bob, bob_port) = built.expect("build UAS");
    let stop = bob.shutdown_handle();
    let bob_task = tokio::spawn(async move {
        let _ = bob.run().await;
    });

    let uac = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("raw UAC bind");
    let uac_port = uac.local_addr().unwrap().port();
    let bob_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, bob_port));
    let call_id = format!("contact-params-{uac_port}@127.0.0.1");
    let body = sdp(uac_port + 2);
    let invite = format!(
        "INVITE sip:bob@127.0.0.1:{bob_port} SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:{uac_port};branch=z9hG4bK-cp-{uac_port};rport\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:uac@127.0.0.1:{uac_port}>;tag=uac-{uac_port}\r\n\
         To: <sip:bob@127.0.0.1:{bob_port}>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:uac@127.0.0.1:{uac_port}>\r\n\
         Content-Type: application/sdp\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );

    let mut packet = vec![0u8; 16_384];
    let (contact, to_header) = tokio::time::timeout(Duration::from_secs(10), async {
        // The UAS may still be starting its listener: resend until it answers.
        loop {
            uac.send_to(invite.as_bytes(), bob_addr)
                .await
                .expect("send INVITE");
            let Ok(Ok((bytes, _))) =
                tokio::time::timeout(Duration::from_millis(500), uac.recv_from(&mut packet)).await
            else {
                continue;
            };
            let mut datagram = packet[..bytes].to_vec();
            loop {
                if let Ok(Message::Response(response)) = parse_message(&datagram) {
                    let status = response.status_code();
                    if status >= 200 {
                        assert_eq!(status, 200, "UAS did not accept");
                        let to = String::from_utf8_lossy(&datagram)
                            .lines()
                            .find(|line| line.to_ascii_lowercase().starts_with("to:"))
                            .map(str::to_string)
                            .expect("200 OK To");
                        return (wire_contact(&datagram).expect("200 OK Contact"), to);
                    }
                }
                let (bytes, _) = uac.recv_from(&mut packet).await.expect("receive response");
                datagram = packet[..bytes].to_vec();
            }
        }
    })
    .await
    .expect("no 200 OK from the UAS");

    let ack = format!(
        "ACK sip:bob@127.0.0.1:{bob_port} SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:{uac_port};branch=z9hG4bK-cp-ack-{uac_port};rport\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:uac@127.0.0.1:{uac_port}>;tag=uac-{uac_port}\r\n\
         {to_header}\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 ACK\r\n\
         Content-Length: 0\r\n\r\n"
    );
    uac.send_to(ack.as_bytes(), bob_addr)
        .await
        .expect("send ACK");
    let bye = format!(
        "BYE sip:bob@127.0.0.1:{bob_port} SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:{uac_port};branch=z9hG4bK-cp-bye-{uac_port};rport\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:uac@127.0.0.1:{uac_port}>;tag=uac-{uac_port}\r\n\
         {to_header}\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 2 BYE\r\n\
         Content-Length: 0\r\n\r\n"
    );
    uac.send_to(bye.as_bytes(), bob_addr)
        .await
        .expect("send BYE");
    let _ = tokio::time::timeout(Duration::from_secs(2), uac.recv_from(&mut packet)).await;

    stop.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(2), bob_task).await;
    contact
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answer_200_ok_carries_configured_contact_params() {
    let contact = answered_contact(vec![("video".to_string(), None)], Answer::Accept).await;
    assert!(contact.ends_with(">;video"), "200 OK Contact: {contact}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answer_200_ok_carries_per_call_contact_params() {
    // The per-call set replaces the configured one.
    let contact = answered_contact(
        vec![("audio".to_string(), None)],
        Answer::AcceptWith(vec![
            ("video".to_string(), None),
            (
                "+sip.label".to_string(),
                Some("lab phone \"1\"".to_string()),
            ),
        ]),
    )
    .await;
    assert!(
        contact.ends_with(r#">;video;+sip.label="lab phone \"1\"""#),
        "200 OK Contact: {contact}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answer_200_ok_default_has_no_contact_params() {
    let contact = answered_contact(Vec::new(), Answer::Accept).await;
    assert!(contact.ends_with('>'), "200 OK Contact: {contact}");
}

#[test]
fn invalid_contact_params_fail_validation() {
    for params in [
        vec![("vi deo".to_string(), None)],
        vec![("expires".to_string(), Some("60".to_string()))],
        vec![("x".to_string(), Some("a\r\nVia: evil".to_string()))],
    ] {
        let mut config = Config::local("alice", 5060);
        config.contact_params = params;
        assert!(config.validate().is_err());
    }
}
