//! `UnifiedCoordinator::send_ringing`: with `Config::auto_180_ringing` off,
//! an inbound INVITE gets no 180 until the application sends one, so a
//! refusal or a redirect goes out before any 18x. The application's 180 is
//! plain (no body, no `Require: 100rel`), sent once, and refused once the
//! call has a final response.

use std::sync::Arc;
use std::time::Duration;

use rvoip_sip::api::events::{CallId, Event};
use rvoip_sip::api::stream_peer::EventReceiver;
use rvoip_sip::api::unified::{Config, UnifiedCoordinator};
use rvoip_sip::state_table::{Action, EventType, Role, StateKey, YamlTableLoader};
use rvoip_sip::types::CallState;
use serial_test::serial;
use tokio::net::UdpSocket;

/// One response as the INVITE's sender saw it.
#[derive(Debug)]
struct Seen {
    status: u16,
    to_tag: Option<String>,
    has_body: bool,
    requires_100rel: bool,
}

struct Uas {
    coordinator: Arc<UnifiedCoordinator>,
    events: EventReceiver,
    port: u16,
}

async fn uas(name: &str, port: u16, auto_180: bool) -> Uas {
    let coordinator =
        UnifiedCoordinator::new(Config::local(name, port).with_auto_180_ringing(auto_180))
            .await
            .expect("UAS");
    let events = coordinator.events().await.expect("events");
    tokio::time::sleep(Duration::from_millis(150)).await;
    Uas {
        coordinator,
        events,
        port,
    }
}

/// Send one INVITE from a raw socket and wait for the application to see it.
async fn invite(uas: &mut Uas, tag: &str) -> (UdpSocket, CallId) {
    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
    let client_port = client.local_addr().expect("client address").port();
    let port = uas.port;
    let sdp = "v=0\r\no=client 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\n\
               t=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n";
    let message = format!(
        "INVITE sip:bob@127.0.0.1:{port} SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:{client_port};branch=z9hG4bK-ring-{tag};rport\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@127.0.0.1:{client_port}>;tag=ring-{tag}\r\n\
         To: <sip:bob@127.0.0.1:{port}>\r\n\
         Call-ID: ring-{tag}@127.0.0.1\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:alice@127.0.0.1:{client_port}>\r\n\
         Content-Type: application/sdp\r\n\
         Content-Length: {}\r\n\r\n{sdp}",
        sdp.len()
    );
    client
        .send_to(message.as_bytes(), ("127.0.0.1", port))
        .await
        .expect("send INVITE");
    let call = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match uas.events.next().await {
                Some(Event::IncomingCall { call_id, .. }) => return call_id,
                Some(_) => continue,
                None => panic!("event stream closed"),
            }
        }
    })
    .await
    .expect("the INVITE reaches the application");
    (client, call)
}

fn header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.split("\r\n")
        .take_while(|line| !line.is_empty())
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then_some(value.trim())
        })
}

/// Every response received for `wait` (or up to the first final one), in
/// arrival order; an identical retransmission is kept once.
async fn responses(client: &UdpSocket, wait: Duration, stop_at_final: bool) -> Vec<Seen> {
    let mut seen: Vec<Seen> = Vec::new();
    let mut buffer = vec![0_u8; 65_535];
    let _ = tokio::time::timeout(wait, async {
        loop {
            let (size, _) = client.recv_from(&mut buffer).await.expect("recv");
            let text = String::from_utf8_lossy(&buffer[..size]).to_string();
            let Some(status) = text
                .strip_prefix("SIP/2.0 ")
                .and_then(|rest| rest.get(..3))
                .and_then(|code| code.parse::<u16>().ok())
            else {
                continue;
            };
            let to_tag = header(&text, "to")
                .or_else(|| header(&text, "t"))
                .and_then(|to| to.split(";tag=").nth(1))
                .map(|tag| tag.split(';').next().unwrap_or(tag).to_string());
            let has_body = header(&text, "content-length")
                .or_else(|| header(&text, "l"))
                .and_then(|length| length.parse::<usize>().ok())
                .is_some_and(|length| length > 0);
            let requires_100rel =
                header(&text, "require").is_some_and(|value| value.contains("100rel"));
            if status >= 200 {
                // A final response is retransmitted until the ACK; keep one.
                if seen.last().is_none_or(|last| last.status != status) {
                    seen.push(Seen {
                        status,
                        to_tag,
                        has_body,
                        requires_100rel,
                    });
                }
                if stop_at_final {
                    return;
                }
                continue;
            }
            seen.push(Seen {
                status,
                to_tag,
                has_body,
                requires_100rel,
            });
        }
    })
    .await;
    seen
}

fn statuses(seen: &[Seen]) -> Vec<u16> {
    seen.iter().map(|response| response.status).collect()
}

#[test]
fn the_default_table_has_a_send_ringing_row_that_stays_ringing() {
    let table = YamlTableLoader::load_embedded_default().expect("default state table loads");
    let transition = table
        .get_transition(&StateKey {
            role: Role::UAS,
            state: CallState::Ringing,
            event: EventType::SendRinging,
        })
        .expect("Ringing + SendRinging");
    assert_eq!(transition.next_state, Some(CallState::Ringing));
    assert_eq!(
        transition.actions,
        vec![Action::SendSIPResponse(180, "Ringing".to_string())]
    );
    for state in [
        CallState::EarlyMedia,
        CallState::Active,
        CallState::Terminated,
    ] {
        assert!(
            table
                .get_transition(&StateKey {
                    role: Role::UAS,
                    state,
                    event: EventType::SendRinging,
                })
                .is_none(),
            "{state:?}"
        );
    }
}

/// Automatic 180 off: a refusal is the first response after 100 Trying.
#[tokio::test]
#[serial]
async fn with_automatic_ringing_off_a_refusal_has_no_18x_before_it() {
    let mut bob = uas("ring-refuse", 18_301, false).await;
    let (client, call) = invite(&mut bob, "refuse").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    bob.coordinator
        .reject(&call)
        .with_status(503)
        .with_reason("draining")
        .send()
        .await
        .expect("reject");
    let seen = responses(&client, Duration::from_secs(5), true).await;
    let codes = statuses(&seen);
    assert_eq!(codes.last(), Some(&503), "{codes:?}");
    assert!(
        codes.iter().all(|code| *code == 100 || *code >= 200),
        "no 18x before the refusal: {codes:?}"
    );
    // Once final, ringing is refused and sends nothing.
    assert!(bob.coordinator.send_ringing(&call).await.is_err());
    let after = responses(&client, Duration::from_millis(500), false).await;
    assert!(
        after.iter().all(|response| response.status >= 200),
        "{:?}",
        statuses(&after)
    );
    bob.coordinator.shutdown();
}

/// Automatic 180 off: a redirect is the first response after 100 Trying.
#[tokio::test]
#[serial]
async fn with_automatic_ringing_off_a_redirect_has_no_18x_before_it() {
    let mut bob = uas("ring-redirect", 18_303, false).await;
    let (client, call) = invite(&mut bob, "redirect").await;
    bob.coordinator
        .redirect(&call)
        .with_status(302)
        .with_contact("sip:carol@127.0.0.1:5099")
        .send()
        .await
        .expect("redirect");
    let codes = statuses(&responses(&client, Duration::from_secs(5), true).await);
    assert_eq!(codes.last(), Some(&302), "{codes:?}");
    assert!(
        codes.iter().all(|code| *code == 100 || *code >= 200),
        "{codes:?}"
    );
    bob.coordinator.shutdown();
}

/// The application's 180: plain, sent once however often it is asked for,
/// on the dialog's To-tag; the call then answers normally.
#[tokio::test]
#[serial]
async fn send_ringing_sends_one_plain_180_on_the_dialogs_tag() {
    let mut bob = uas("ring-send", 18_305, false).await;
    let (client, call) = invite(&mut bob, "send").await;
    // Nothing rings by itself.
    let before = responses(&client, Duration::from_millis(400), false).await;
    assert!(
        before.iter().all(|response| response.status == 100),
        "{:?}",
        statuses(&before)
    );
    bob.coordinator.send_ringing(&call).await.expect("ring");
    bob.coordinator
        .send_ringing(&call)
        .await
        .expect("a second ring is a no-op");
    let rang = responses(&client, Duration::from_millis(600), false).await;
    let ringing: Vec<&Seen> = rang.iter().filter(|seen| seen.status == 180).collect();
    assert_eq!(ringing.len(), 1, "{:?}", statuses(&rang));
    assert!(!ringing[0].has_body, "a plain 180");
    assert!(!ringing[0].requires_100rel, "not reliable");
    let tag = ringing[0].to_tag.clone().expect("a 180 carries the To-tag");

    bob.coordinator.accept_call(&call).await.expect("accept");
    let answered = responses(&client, Duration::from_secs(5), true).await;
    let ok = answered
        .iter()
        .find(|seen| seen.status == 200)
        .unwrap_or_else(|| panic!("{:?}", statuses(&answered)));
    assert_eq!(ok.to_tag.as_deref(), Some(tag.as_str()), "one dialog");
    assert!(
        answered.iter().all(|seen| seen.status != 180),
        "{:?}",
        statuses(&answered)
    );
    bob.coordinator.shutdown();
}

/// With the automatic 180 on, `send_ringing` adds nothing.
#[tokio::test]
#[serial]
async fn send_ringing_after_the_automatic_180_sends_nothing() {
    let mut bob = uas("ring-auto", 18_307, true).await;
    let (client, call) = invite(&mut bob, "auto").await;
    bob.coordinator.send_ringing(&call).await.expect("no-op");
    let seen = responses(&client, Duration::from_millis(800), false).await;
    assert_eq!(
        seen.iter()
            .filter(|response| response.status == 180)
            .count(),
        1,
        "{:?}",
        statuses(&seen)
    );
    bob.coordinator
        .reject(&call)
        .with_status(486)
        .send()
        .await
        .expect("reject");
    bob.coordinator.shutdown();
}
