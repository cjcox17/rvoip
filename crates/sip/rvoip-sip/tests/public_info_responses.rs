//! `Config::public_info_responses`: an inbound INFO read on the ordinary
//! `events()` stream (no control owner) can be answered by the application
//! on its exact server transaction. An INFO nobody answers still gets the
//! stack's fallback, and the dialog takes the next INFO as soon as the
//! first is answered.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rvoip_sip::api::events::Event;
use rvoip_sip::api::stream_peer::EventReceiver;
use rvoip_sip::{CallId, SessionError, SipTraceDirection, UnifiedCoordinator};
use rvoip_sip_core::Method;

mod support;

use support::{boot_unified_caller, receiver_config, wait_for_call_answered};

const PAIR_ANSWERED: (u16, u16) = (16800, 16810);
const PAIR_UNANSWERED: (u16, u16) = (16820, 16830);
const PAIR_SECOND: (u16, u16) = (16840, 16850);
const PAIR_DTMF: (u16, u16) = (16860, 16870);
const PAIR_OWNER: (u16, u16) = (16880, 16890);
const PAIR_HELD: (u16, u16) = (16900, 16910);
const PAIR_PENDING: (u16, u16) = (16920, 16930);

const VIDEO: &str = "application/vnd.sudocast.video+json";

/// The final response status the caller got for an INFO, from its trace,
/// and how long after `since` it arrived.
async fn info_response(events: &mut EventReceiver, since: Instant) -> (u16, Duration) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match events.next().await {
                Some(Event::SipTrace(trace))
                    if trace.direction == SipTraceDirection::Inbound
                        && trace.start_line.starts_with("SIP/2.0 ")
                        && trace
                            .raw_message
                            .lines()
                            .any(|line| line.starts_with("CSeq:") && line.ends_with(" INFO")) =>
                {
                    let status = trace.start_line[8..11].parse().expect("status");
                    if status >= 200 {
                        break (status, since.elapsed());
                    }
                }
                Some(_) => continue,
                None => panic!("event stream closed before the INFO response"),
            }
        }
    })
    .await
    .expect("the INFO got no final response")
}

struct Pair {
    alice: Arc<UnifiedCoordinator>,
    alice_events: EventReceiver,
    bob: Arc<UnifiedCoordinator>,
    bob_events: EventReceiver,
    call_id: CallId,
}

/// Bob has the setting on and reads `events()`; Alice calls him.
async fn pair((alice_port, bob_port): (u16, u16), name: &str) -> Pair {
    pair_with(alice_port, bob_port, name, false).await.0
}

/// As [`pair`]; with `owner`, Bob also holds a control owner (an
/// incoming-call loop, as an application that reads the exact INVITE
/// does), returned so it lives as long as the test.
async fn pair_with(
    alice_port: u16,
    bob_port: u16,
    name: &str,
    owner: bool,
) -> (Pair, Option<tokio::task::JoinHandle<()>>) {
    let bob = UnifiedCoordinator::new(
        receiver_config(&format!("bob-{name}"), bob_port)
            .with_fast_auto_accept_incoming_calls(true)
            .with_public_info_responses(true),
    )
    .await
    .expect("Bob");
    let bob_events = bob.events().await.expect("Bob events");
    let owner_task = owner.then(|| {
        let bob = Arc::clone(&bob);
        tokio::spawn(async move {
            let mut stream = bob.events().await.expect("owner stream");
            while let Ok(Some(_incoming)) = bob.next_incoming_call(&mut stream).await {}
        })
    });
    let alice = boot_unified_caller(alice_port, &format!("alice-{name}")).await;
    let mut alice_events = alice.events().await.expect("Alice events");
    let call_id = alice
        .invite(
            Some(format!("sip:alice@127.0.0.1:{alice_port}")),
            format!("sip:bob@127.0.0.1:{bob_port}"),
        )
        .send()
        .await
        .expect("INVITE");
    assert!(
        wait_for_call_answered(&mut alice_events, &call_id, Duration::from_secs(10)).await,
        "the call was not answered"
    );
    (
        Pair {
            alice,
            alice_events,
            bob,
            bob_events,
            call_id,
        },
        owner_task,
    )
}

impl Pair {
    async fn send_info(&self, content_type: &str, body: &str) {
        self.alice
            .info(&self.call_id, content_type)
            .with_body(body.to_string())
            .send()
            .await
            .expect("send INFO");
    }

    /// Bob's next INFO, as the application reads it.
    async fn bob_info(&mut self) -> rvoip_sip::IncomingRequest {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(Event::InfoReceived { request, .. }) = self.bob_events.next().await {
                    break request;
                }
            }
        })
        .await
        .expect("Bob saw no INFO")
    }

    async fn end(self) {
        let _ = self.alice.bye(&self.call_id).send().await;
        let _ = self.bob.shutdown_gracefully(Some(Duration::ZERO)).await;
    }
}

async fn answer(request: &rvoip_sip::IncomingRequest, status: u16) {
    request
        .respond(status)
        .expect("the public INFO keeps its response capability")
        .send()
        .await
        .expect("answer the INFO");
}

/// The application answers an INFO it read on `events()` with 200: the
/// caller gets 200 at once, and only once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_info_read_on_events_is_answered_200_at_once() {
    let _ = tracing_subscriber::fmt::try_init();
    let mut pair = pair(PAIR_ANSWERED, "answered").await;
    let sent = Instant::now();
    pair.send_info(
        VIDEO,
        r#"{"type":"view","video":true,"speaker":"f","tiles":3}"#,
    )
    .await;
    let request = pair.bob_info().await;
    assert_eq!(
        request.raw_request().expect("the request").body(),
        &br#"{"type":"view","video":true,"speaker":"f","tiles":3}"#[..]
    );
    answer(&request, 200).await;
    let (status, after) = info_response(&mut pair.alice_events, sent).await;
    assert_eq!(status, 200);
    assert!(
        after < Duration::from_secs(2),
        "answered at once: {after:?}"
    );
    // A second answer is refused: the first wins.
    assert!(request.respond(400).expect("builder").send().await.is_err());
    pair.end().await;
}

/// An INFO the application does not answer gets the stack's fallback (501)
/// after the exact-response deadline, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unanswered_info_falls_back_as_before() {
    let _ = tracing_subscriber::fmt::try_init();
    let mut pair = pair(PAIR_UNANSWERED, "unanswered").await;
    let sent = Instant::now();
    pair.send_info(
        VIDEO,
        r#"{"type":"state","epoch":1,"peer":"1","state":"connected"}"#,
    )
    .await;
    let _request = pair.bob_info().await;
    let (status, after) = info_response(&mut pair.alice_events, sent).await;
    assert_eq!(status, 501);
    assert!(
        after >= Duration::from_secs(4),
        "after the deadline: {after:?}"
    );
    pair.end().await;
}

/// Once the first INFO is answered the dialog takes the next one: the
/// caller's second INFO is sent without a conflict and answered too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_info_is_accepted_once_the_first_is_answered() {
    let _ = tracing_subscriber::fmt::try_init();
    let mut pair = pair(PAIR_SECOND, "second").await;
    let sent = Instant::now();
    pair.send_info(
        VIDEO,
        r#"{"type":"view","video":false,"speaker":"q","tiles":0}"#,
    )
    .await;
    let first = pair.bob_info().await;
    answer(&first, 200).await;
    assert_eq!(info_response(&mut pair.alice_events, sent).await.0, 200);

    let second_sent = Instant::now();
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match pair
            .alice
            .info(&pair.call_id, VIDEO)
            .with_body(r#"{"type":"view","video":true,"speaker":"f","tiles":1}"#.to_string())
            .send()
            .await
        {
            Ok(()) => break,
            Err(SessionError::Conflict {
                method: Method::Info,
            }) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(error) => panic!("the second INFO was refused: {error}"),
        }
    }
    let second = pair.bob_info().await;
    answer(&second, 400).await;
    let (status, after) = info_response(&mut pair.alice_events, second_sent).await;
    assert_eq!(status, 400);
    assert!(after < Duration::from_secs(2), "{after:?}");
    pair.end().await;
}

/// A DTMF INFO read on `events()` is answered 200 by the application.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtmf_info_is_answered_200() {
    let _ = tracing_subscriber::fmt::try_init();
    let mut pair = pair(PAIR_DTMF, "dtmf").await;
    let sent = Instant::now();
    pair.send_info("application/dtmf-relay", "Signal=5\r\nDuration=160\r\n")
        .await;
    let request = pair.bob_info().await;
    answer(&request, 200).await;
    let (status, after) = info_response(&mut pair.alice_events, sent).await;
    assert_eq!(status, 200);
    assert!(after < Duration::from_secs(2), "{after:?}");
    pair.end().await;
}

/// A control owner exists (an incoming-call loop): with the setting on the
/// INFO still reaches the ordinary stream with its response capability and
/// is answered from there; the owner never sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_info_is_answered_from_events_while_a_control_owner_exists() {
    let _ = tracing_subscriber::fmt::try_init();
    let (mut pair, owner) = pair_with(PAIR_OWNER.0, PAIR_OWNER.1, "owner", true).await;
    let sent = Instant::now();
    pair.send_info(
        VIDEO,
        r#"{"type":"view","video":true,"speaker":"q","tiles":2}"#,
    )
    .await;
    let request = pair.bob_info().await;
    answer(&request, 200).await;
    let (status, after) = info_response(&mut pair.alice_events, sent).await;
    assert_eq!(status, 200);
    assert!(after < Duration::from_secs(2), "{after:?}");
    pair.end().await;
    if let Some(owner) = owner {
        owner.abort();
    }
}

/// INFO is no part of the offer/answer: a party that put the call on hold
/// can still send one, and it is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_info_is_sent_and_answered_while_the_sender_holds_the_call() {
    let _ = tracing_subscriber::fmt::try_init();
    let mut pair = pair(PAIR_HELD, "held").await;
    pair.alice.hold(&pair.call_id).await.expect("Alice holds");
    let deadline = Instant::now() + Duration::from_secs(5);
    while pair.alice.get_state(&pair.call_id).await.expect("state") != rvoip_sip::CallState::OnHold
    {
        assert!(Instant::now() < deadline, "the hold did not complete");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let sent = Instant::now();
    pair.send_info(
        VIDEO,
        r#"{"type":"view","video":false,"speaker":"q","tiles":0}"#,
    )
    .await;
    let request = pair.bob_info().await;
    answer(&request, 200).await;
    let (status, after) = info_response(&mut pair.alice_events, sent).await;
    assert_eq!(status, 200);
    assert!(after < Duration::from_secs(2), "{after:?}");
    pair.end().await;
}

/// An outbound INFO while the sender's own re-INVITE is pending: the stack
/// refuses it at once (`InvalidTransition`, nothing on the wire) until the
/// re-INVITE completes, and takes it again right after; an application
/// that retries the refusal (as SudoSIP's video control does) gets its
/// INFO through and answered. The re-INVITE is unaffected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_info_refused_while_a_re_invite_is_pending_goes_through_after_it() {
    let _ = tracing_subscriber::fmt::try_init();
    let mut pair = pair(PAIR_PENDING, "pending").await;
    let alice = Arc::clone(&pair.alice);
    let call_id = pair.call_id.clone();
    let hold = tokio::spawn(async move { alice.hold(&call_id).await });
    // Once the re-INVITE is on the wire, before its answer is read.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match pair.alice_events.next().await {
                Some(Event::SipTrace(trace))
                    if trace.direction == SipTraceDirection::Outbound
                        && trace.start_line.starts_with("INVITE ") =>
                {
                    break;
                }
                Some(_) => continue,
                None => panic!("event stream closed before the re-INVITE"),
            }
        }
    })
    .await
    .expect("Alice sent no re-INVITE");
    let deadline = Instant::now() + Duration::from_secs(5);
    let sent = loop {
        let attempt = Instant::now();
        match pair
            .alice
            .info(&pair.call_id, VIDEO)
            .with_body(r#"{"type":"view","video":true,"speaker":"f","tiles":2}"#.to_string())
            .send()
            .await
        {
            Ok(_) => break attempt,
            Err(SessionError::InvalidTransition(_)) => {
                assert!(Instant::now() < deadline, "the INFO was refused for 5 s");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(other) => panic!("the INFO failed otherwise: {other:?}"),
        }
    };
    let request = pair.bob_info().await;
    answer(&request, 200).await;
    let (status, after) = info_response(&mut pair.alice_events, sent).await;
    assert_eq!(status, 200);
    assert!(after < Duration::from_secs(2), "{after:?}");
    hold.await.expect("hold task").expect("Alice holds");
    let deadline = Instant::now() + Duration::from_secs(5);
    while pair.alice.get_state(&pair.call_id).await.expect("state") != rvoip_sip::CallState::OnHold
    {
        assert!(Instant::now() < deadline, "the hold did not complete");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    pair.end().await;
}
