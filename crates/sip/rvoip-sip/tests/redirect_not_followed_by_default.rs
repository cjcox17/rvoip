//! S2 / M11: by default the UAC must not follow a 3xx on its own. The
//! redirect and its Contact targets are surfaced to the application
//! (`Event::CallRedirected`), which applies its own routing rules, and the
//! call attempt ends with the 3xx as its failure status.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};

use rvoip_sip::api::unified::Config;
use rvoip_sip::{Event, StreamPeer};

use rvoip_sip_core::parser::parse_message;
use rvoip_sip_core::prelude::*;
use rvoip_sip_core::types::header::HeaderName;
use rvoip_sip_core::types::headers::HeaderValue;

use rvoip_sip_dialog::transaction::utils::response_builders::create_response;

/// Answers every INVITE with `status`; a 3xx carries `contacts` verbatim.
fn spawn_uas(
    socket: Arc<UdpSocket>,
    invites: Arc<AtomicU32>,
    status: StatusCode,
    contacts: Vec<String>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        loop {
            let (n, from) = match socket.recv_from(&mut buf).await {
                Ok(pair) => pair,
                Err(_) => return,
            };
            let request = match parse_message(&buf[..n]) {
                Ok(Message::Request(request)) => request,
                _ => continue,
            };
            if request.method() != Method::Invite {
                continue;
            }
            invites.fetch_add(1, Ordering::SeqCst);
            let mut response = create_response(&request, status);
            for contact in &contacts {
                response.headers.push(TypedHeader::Other(
                    HeaderName::Contact,
                    HeaderValue::Raw(contact.clone().into_bytes()),
                ));
            }
            let _ = socket
                .send_to(&Message::Response(response).to_bytes(), from)
                .await;
        }
    })
}

async fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("reserve port")
        .local_addr()
        .expect("local addr")
        .port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn default_config_does_not_follow_302_and_reports_targets_to_the_app() {
    let redirector = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("redirector"));
    let acceptor = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("acceptor"));
    let redirector_port = redirector.local_addr().unwrap().port();
    let acceptor_port = acceptor.local_addr().unwrap().port();
    let redirector_invites = Arc::new(AtomicU32::new(0));
    let acceptor_invites = Arc::new(AtomicU32::new(0));
    let first_target = format!("sip:bob@127.0.0.1:{acceptor_port}");
    let second_target = "sip:fallback@redirect-two.invalid".to_string();
    let redirector_task = spawn_uas(
        redirector,
        redirector_invites.clone(),
        StatusCode::MovedTemporarily,
        vec![
            format!("<{second_target}>;q=0.2"),
            format!("<{first_target}>;q=0.9"),
        ],
    );
    let acceptor_task = spawn_uas(
        acceptor,
        acceptor_invites.clone(),
        StatusCode::BusyHere,
        Vec::new(),
    );

    let config = Config::local("alice", free_port().await).with_signaling_only_media(9);
    let mut peer = StreamPeer::with_config(config).await.expect("peer");
    let call_id = peer
        .invite(format!("sip:bob@127.0.0.1:{redirector_port}"))
        .send()
        .await
        .expect("invite.send()");

    let mut redirected: Option<(u16, Vec<String>)> = None;
    let mut failed_status: Option<u16> = None;
    let _ = timeout(Duration::from_secs(8), async {
        while let Some(event) = peer.next_event().await {
            match event {
                Event::CallRedirected {
                    call_id: seen,
                    status_code,
                    targets,
                } if seen == call_id => redirected = Some((status_code, targets)),
                Event::CallFailed {
                    call_id: seen,
                    status_code,
                    ..
                } if seen == call_id => {
                    failed_status = Some(status_code);
                    break;
                }
                _ => {}
            }
        }
    })
    .await;
    // Give a (wrong) automatic follow-up time to reach the acceptor.
    sleep(Duration::from_millis(500)).await;

    assert_eq!(
        acceptor_invites.load(Ordering::SeqCst),
        0,
        "a 3xx must not be followed automatically by default"
    );
    assert_eq!(redirector_invites.load(Ordering::SeqCst), 1);
    let (status, targets) = redirected.expect("Event::CallRedirected before CallFailed");
    assert_eq!(status, 302);
    assert_eq!(
        targets,
        vec![first_target, second_target],
        "targets are the 3xx Contact URIs, highest q first"
    );
    assert_eq!(failed_status, Some(302), "the attempt ends with the 3xx");

    redirector_task.abort();
    acceptor_task.abort();
    peer.shutdown().await.expect("shutdown");
}
