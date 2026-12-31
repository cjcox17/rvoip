//! H1: hanging up a call that is on hold, or whose hold/resume re-INVITE is
//! still in flight, must send BYE. An unhandled hangup is an error, never a
//! silent no-op.

use std::net::UdpSocket;
use std::time::Duration;

use rvoip_sip::{CallState, Config, Event, SessionHandle, StreamPeer};

fn reserve_loopback_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .expect("reserve loopback port")
        .local_addr()
        .expect("reserved loopback address")
        .port()
}

async fn wait_for_state(call: &SessionHandle, expected: CallState) {
    let wait = tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            if matches!(call.state().await, Ok(state) if state == expected) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    if wait.is_err() {
        panic!(
            "call did not reach {expected:?}; last state: {:?}",
            call.state().await
        );
    }
}

#[derive(Clone, Copy, Debug)]
enum HangupPoint {
    /// Hold confirmed by the peer.
    OnHold,
    /// Hold re-INVITE sent, hang up without waiting for its answer.
    RightAfterHoldRequest,
    /// Resume re-INVITE sent, hang up without waiting for its answer.
    RightAfterResumeRequest,
}

/// Returns whether the answering peer saw the call end (a BYE reached it)
/// within the wait.
async fn peer_sees_call_end_after_hangup(point: HangupPoint) -> bool {
    let server_port = reserve_loopback_port();
    let mut client_port = reserve_loopback_port();
    while client_port == server_port {
        client_port = reserve_loopback_port();
    }

    let mut server = StreamPeer::with_config(
        Config::local("h1-server", server_port).with_signaling_only_media(9),
    )
    .await
    .expect("start server");
    let server_task = tokio::spawn(async move {
        let incoming = tokio::time::timeout(Duration::from_secs(8), server.wait_for_incoming())
            .await
            .expect("incoming call")
            .expect("incoming call result");
        let call = incoming.accept().await.expect("accept");
        let mut events = call.events().await.expect("events");
        let ended = tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(event) = events.next().await {
                if matches!(event, Event::CallEnded { .. }) {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        let _ = server.shutdown().await;
        ended
    });

    let client = StreamPeer::with_config(
        Config::local("h1-client", client_port).with_signaling_only_media(9),
    )
    .await
    .expect("start client");
    let call_id = client
        .invite(format!("sip:server@127.0.0.1:{server_port}"))
        .send()
        .await
        .expect("send INVITE");
    let call = client.coordinator().session(&call_id);
    call.wait_for_answered(Some(Duration::from_secs(8)))
        .await
        .expect("call answered");

    match point {
        HangupPoint::OnHold => {
            call.hold().await.expect("hold");
            wait_for_state(&call, CallState::OnHold).await;
        }
        HangupPoint::RightAfterHoldRequest => {
            call.hold().await.expect("hold");
        }
        HangupPoint::RightAfterResumeRequest => {
            call.hold().await.expect("hold");
            wait_for_state(&call, CallState::OnHold).await;
            call.resume().await.expect("resume");
        }
    }
    // The result of the local call is not the assertion: what matters is
    // that the peer is told. (A hangup racing a re-INVITE may report the
    // re-INVITE's fate.)
    let _ = call.hangup().await;

    let ended = server_task.await.expect("join server task");
    let _ = client.shutdown().await;
    ended
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h1_hangup_on_hold_sends_bye() {
    assert!(
        peer_sees_call_end_after_hangup(HangupPoint::OnHold).await,
        "hangup while OnHold sent no BYE: the peer never saw the call end"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h1_hangup_while_hold_is_pending_sends_bye() {
    assert!(
        peer_sees_call_end_after_hangup(HangupPoint::RightAfterHoldRequest).await,
        "hangup while HoldPending sent no BYE: the peer never saw the call end"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h1_hangup_while_resuming_sends_bye() {
    assert!(
        peer_sees_call_end_after_hangup(HangupPoint::RightAfterResumeRequest).await,
        "hangup while Resuming sent no BYE: the peer never saw the call end"
    );
}

/// A hangup the state table cannot act on (here: an inbound call that has
/// not been answered, which must be rejected instead) is reported as an
/// error, and it does not use up the call's one hangup operation: a later
/// legitimate hangup still tears the call down.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h1_unhandled_hangup_is_an_error_and_does_not_poison_a_later_hangup() {
    let server_port = reserve_loopback_port();
    let mut client_port = reserve_loopback_port();
    while client_port == server_port {
        client_port = reserve_loopback_port();
    }
    let mut server =
        StreamPeer::with_config(Config::local("h1-uas", server_port).with_signaling_only_media(9))
            .await
            .expect("start server");
    let mut client =
        StreamPeer::with_config(Config::local("h1-uac", client_port).with_signaling_only_media(9))
            .await
            .expect("start client");
    let client_call = client
        .invite(format!("sip:server@127.0.0.1:{server_port}"))
        .send()
        .await
        .expect("send INVITE");

    let incoming = tokio::time::timeout(Duration::from_secs(8), server.wait_for_incoming())
        .await
        .expect("incoming call")
        .expect("incoming call result");
    let ringing_id = incoming.call_id.clone();
    let unhandled = server.coordinator().hangup(&ringing_id).await;
    assert!(
        unhandled.is_err(),
        "hangup of an unanswered inbound call has no transition and must be an error"
    );

    let call = incoming
        .accept()
        .await
        .expect("accept after the refused hangup");
    client
        .coordinator()
        .session(&client_call)
        .wait_for_answered(Some(Duration::from_secs(8)))
        .await
        .expect("call answered");
    wait_for_state(&call, CallState::Active).await;
    call.hangup().await.expect("hangup of the active call");

    let ended = tokio::time::timeout(Duration::from_secs(8), async {
        while let Some(event) = client.next_event().await {
            if matches!(event, Event::CallEnded { .. }) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(ended, "the later hangup must still send BYE");
    let _ = client.shutdown().await;
    let _ = server.shutdown().await;
}
