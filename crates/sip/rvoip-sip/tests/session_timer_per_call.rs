//! RFC 4028 session timer chosen per call: an outgoing call through
//! `OutboundCallBuilder::with_session_timer`, an incoming call through
//! `IncomingCall::set_session_timer` before it is answered. Both replace
//! `Config::session_timer_secs` for that call only.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;

use rvoip_sip::api::unified::Config;
use rvoip_sip::{CallHandlerDecision, CallbackPeer, SessionTimerOverride, StreamPeer};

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

fn lists(message: &str, name: &str, tag: &str) -> bool {
    headers(message, name)
        .iter()
        .flat_map(|value| value.split(','))
        .any(|value| value.trim().eq_ignore_ascii_case(tag))
}

/// The first INVITE `peer` sends for a call made by `dial`, read by a raw
/// far end that refuses it so no call stays behind.
async fn first_invite(config: Config, session_timer: Option<SessionTimerOverride>) -> String {
    let far = UdpSocket::bind("127.0.0.1:0").await.expect("far end");
    let peer = StreamPeer::with_config(config).await.expect("uac");
    let mut call = peer.invite(format!("sip:far@{}", far.local_addr().unwrap()));
    if let Some(session_timer) = session_timer {
        call = call.with_session_timer(session_timer);
    }
    call.send().await.expect("INVITE");
    let mut buf = vec![0u8; 8192];
    let (len, from) = tokio::time::timeout(Duration::from_secs(3), far.recv_from(&mut buf))
        .await
        .expect("INVITE in time")
        .unwrap();
    let invite = String::from_utf8_lossy(&buf[..len]).to_string();
    assert!(invite.starts_with("INVITE "), "{invite}");
    let mut busy = String::from("SIP/2.0 486 Busy Here\r\n");
    for name in ["Via", "From", "Call-ID", "CSeq"] {
        for value in headers(&invite, name) {
            busy.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    busy.push_str(&format!(
        "To: {};tag=far\r\nContent-Length: 0\r\n\r\n",
        header(&invite, "To").unwrap()
    ));
    let _ = far.send_to(busy.as_bytes(), from).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    invite
}

async fn uac_config(name: &str, session_timer_secs: Option<u32>) -> Config {
    let mut config = Config::local(name, free_port().await).with_signaling_only_media(9);
    config.session_timer_secs = session_timer_secs;
    config
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outgoing_call_with_the_timer_disabled_offers_no_session_timer() {
    let configured = first_invite(uac_config("pc-uac-a", Some(1800)).await, None).await;
    assert!(
        header(&configured, "Session-Expires").is_some_and(|value| value.starts_with("1800")),
        "the endpoint setting is not on an ordinary call: {configured}"
    );

    let disabled = first_invite(
        uac_config("pc-uac-b", Some(1800)).await,
        Some(SessionTimerOverride::Disabled),
    )
    .await;
    assert!(
        header(&disabled, "Session-Expires").is_none(),
        "Session-Expires on a call with the timer disabled: {disabled}"
    );
    assert!(header(&disabled, "Min-SE").is_none(), "{disabled}");
    assert!(
        !lists(&disabled, "Supported", "timer") && !lists(&disabled, "Require", "timer"),
        "the timer extension is offered on a call with the timer disabled: {disabled}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outgoing_call_with_its_own_interval_offers_that_interval() {
    let off = first_invite(uac_config("pc-uac-c", None).await, None).await;
    assert!(header(&off, "Session-Expires").is_none(), "{off}");

    let own = first_invite(
        uac_config("pc-uac-d", None).await,
        Some(SessionTimerOverride::Interval(600)),
    )
    .await;
    assert!(
        header(&own, "Session-Expires").is_some_and(|value| value.starts_with("600")),
        "the call's own interval is not offered: {own}"
    );
    assert!(lists(&own, "Supported", "timer"), "{own}");

    let other = first_invite(
        uac_config("pc-uac-e", Some(1800)).await,
        Some(SessionTimerOverride::Interval(600)),
    )
    .await;
    assert!(
        header(&other, "Session-Expires").is_some_and(|value| value.starts_with("600")),
        "the call's own interval does not replace the endpoint's: {other}"
    );
}

/// The 200 a UAS with `session_timer_secs` sends to an INVITE with `extra`
/// headers when the application applies `choice` before answering. Also
/// returns what `set_session_timer` returned.
async fn answer_with(
    name: &str,
    session_timer_secs: Option<u32>,
    choice: Option<SessionTimerOverride>,
    extra: &str,
) -> (String, Option<bool>) {
    let port = free_port().await;
    let mut config = Config::local(name, port).with_signaling_only_media(9);
    config.session_timer_secs = session_timer_secs;
    let outcome: Arc<Mutex<Option<bool>>> = Arc::new(Mutex::new(None));
    let record = outcome.clone();
    let peer = CallbackPeer::builder(config)
        .on_incoming(move |call| {
            if let Some(choice) = choice {
                *record.lock().unwrap() = Some(call.set_session_timer(choice).is_ok());
            }
            async move { CallHandlerDecision::Accept }
        })
        .build()
        .await
        .expect("uas");
    let stop = peer.shutdown_handle();
    let task = tokio::spawn(async move { peer.run().await });
    let uas: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();

    let probe = UdpSocket::bind("127.0.0.1:0").await.expect("probe");
    let local = probe.local_addr().unwrap();
    let invite = format!(
        "INVITE sip:{name}@{uas} SIP/2.0\r\nVia: SIP/2.0/UDP {local};branch=z9hG4bK-{name}\r\n\
         Max-Forwards: 70\r\nFrom: <sip:caller@example.invalid>;tag=caller-tag\r\n\
         To: <sip:{name}@{uas}>\r\nCall-ID: {name}-call\r\nCSeq: 1 INVITE\r\n\
         Contact: <sip:caller@{local}>\r\n{extra}Content-Type: application/sdp\r\n\
         Content-Length: {}\r\n\r\n{SDP}",
        SDP.len()
    );
    probe.send_to(invite.as_bytes(), uas).await.unwrap();
    let mut buf = vec![0u8; 8192];
    let answer = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let (len, _) = probe.recv_from(&mut buf).await.unwrap();
            let text = String::from_utf8_lossy(&buf[..len]).to_string();
            if text.starts_with("SIP/2.0 2") {
                break text;
            }
        }
    })
    .await
    .expect("the call is answered");
    stop.shutdown();
    task.abort();
    let outcome = *outcome.lock().unwrap();
    (answer, outcome)
}

const TIMER_OFFER: &str = "Supported: timer\r\nSession-Expires: 1800\r\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn incoming_call_with_the_timer_disabled_is_answered_without_session_expires() {
    let (configured, _) = answer_with("pc-uas-a", Some(1800), None, TIMER_OFFER).await;
    assert!(
        header(&configured, "Session-Expires").is_some(),
        "the endpoint setting is not on an ordinary call: {configured}"
    );

    let (disabled, applied) = answer_with(
        "pc-uas-b",
        Some(1800),
        Some(SessionTimerOverride::Disabled),
        TIMER_OFFER,
    )
    .await;
    assert_eq!(applied, Some(true), "set_session_timer failed");
    assert!(
        header(&disabled, "Session-Expires").is_none(),
        "Session-Expires in the answer of a call with the timer disabled: {disabled}"
    );
    assert!(!lists(&disabled, "Require", "timer"), "{disabled}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn incoming_call_with_its_own_interval_is_answered_with_that_interval() {
    let (off, _) = answer_with("pc-uas-c", None, None, "Supported: timer\r\n").await;
    assert!(header(&off, "Session-Expires").is_none(), "{off}");

    let (own, applied) = answer_with(
        "pc-uas-d",
        None,
        Some(SessionTimerOverride::Interval(600)),
        "Supported: timer\r\n",
    )
    .await;
    assert_eq!(applied, Some(true), "set_session_timer failed");
    let session_expires = header(&own, "Session-Expires").unwrap_or_default();
    assert!(
        session_expires.starts_with("600") && session_expires.contains("refresher=uas"),
        "answer of a call with its own interval: {own}"
    );

    // The caller's shorter proposal still wins over the call's own interval.
    let (shorter, _) = answer_with(
        "pc-uas-e",
        None,
        Some(SessionTimerOverride::Interval(3600)),
        TIMER_OFFER,
    )
    .await;
    assert!(
        header(&shorter, "Session-Expires").is_some_and(|value| value.starts_with("1800")),
        "{shorter}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interval_below_90_seconds_is_refused_and_changes_nothing() {
    let (answer, applied) = answer_with(
        "pc-uas-f",
        Some(1800),
        Some(SessionTimerOverride::Interval(30)),
        TIMER_OFFER,
    )
    .await;
    assert_eq!(applied, Some(false), "an interval of 30 s was accepted");
    assert!(
        header(&answer, "Session-Expires").is_some_and(|value| value.starts_with("1800")),
        "{answer}"
    );
}
