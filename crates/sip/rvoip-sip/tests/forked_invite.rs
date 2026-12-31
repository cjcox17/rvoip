//! A forked INVITE as the caller sees it (RFC 3261 sections 12.1.2 and
//! 13.2.2.4): provisional responses and 2xx answers with different To tags
//! are different dialogs. The fork that answers first wins as a whole (tag,
//! remote target and route set); a later 2xx from another fork is
//! acknowledged and ended with BYE without touching the call.

use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use rvoip_sip::api::unified::Config;
use rvoip_sip::StreamPeer;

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

fn header(message: &str, name: &str) -> Option<String> {
    let prefix = format!("{}:", name.to_ascii_lowercase());
    message
        .split("\r\n")
        .take_while(|line| !line.is_empty())
        .find(|line| line.to_ascii_lowercase().starts_with(&prefix))
        .map(|line| line[prefix.len()..].trim().to_string())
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

/// The far end of the call: one socket that plays every fork.
struct FarEnd {
    socket: UdpSocket,
    port: u16,
}

impl FarEnd {
    async fn new() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("far end");
        let port = socket.local_addr().unwrap().port();
        Self { socket, port }
    }

    /// The next request whose start line begins with `method`.
    async fn request(&self, method: &str, wait: Duration) -> Option<(String, SocketAddr)> {
        let mut buf = vec![0u8; 8192];
        timeout(wait, async {
            loop {
                let (len, from) = self.socket.recv_from(&mut buf).await.ok()?;
                let text = String::from_utf8_lossy(&buf[..len]).to_string();
                if text.starts_with(&format!("{method} ")) {
                    return Some((text, from));
                }
            }
        })
        .await
        .ok()
        .flatten()
    }

    /// Answer `request` as the fork with To tag `tag`.
    async fn respond(
        &self,
        request: &str,
        to: SocketAddr,
        status: &str,
        tag: &str,
        record_route: Option<&str>,
        with_sdp: bool,
    ) {
        let mut text = format!("SIP/2.0 {status}\r\n");
        for via in headers(request, "Via") {
            text.push_str(&format!("Via: {via}\r\n"));
        }
        text.push_str(&format!("From: {}\r\n", header(request, "From").unwrap()));
        text.push_str(&format!(
            "To: {};tag={tag}\r\n",
            header(request, "To").unwrap()
        ));
        text.push_str(&format!(
            "Call-ID: {}\r\n",
            header(request, "Call-ID").unwrap()
        ));
        text.push_str(&format!("CSeq: {}\r\n", header(request, "CSeq").unwrap()));
        text.push_str(&format!("Contact: <sip:{tag}@127.0.0.1:{}>\r\n", self.port));
        if let Some(record_route) = record_route {
            text.push_str(&format!("Record-Route: {record_route}\r\n"));
        }
        if with_sdp {
            text.push_str(&format!(
                "Content-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{SDP}",
                SDP.len()
            ));
        } else {
            text.push_str("Content-Length: 0\r\n\r\n");
        }
        self.socket
            .send_to(text.as_bytes(), to)
            .await
            .expect("send response");
    }

    /// Answer a non-INVITE request 200 with its own To header.
    async fn ok(&self, request: &str, to: SocketAddr) {
        let mut text = String::from("SIP/2.0 200 OK\r\n");
        for name in ["Via", "From", "To", "Call-ID", "CSeq"] {
            for value in headers(request, name) {
                text.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        text.push_str("Content-Length: 0\r\n\r\n");
        self.socket
            .send_to(text.as_bytes(), to)
            .await
            .expect("send 200");
    }
}

fn to_tag(message: &str) -> Option<String> {
    header(message, "To")?
        .split(';')
        .find_map(|part| part.trim().strip_prefix("tag=").map(str::to_string))
}

fn request_uri(message: &str) -> String {
    message.split(' ').nth(1).unwrap_or_default().to_string()
}

/// The 180 comes from fork A (with a Record-Route), the 200 from fork B
/// (without one). The dialog is B's: ACK and BYE carry B's tag, go to B's
/// Contact, and do not carry the route fork A recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_fork_that_answers_wins_with_its_own_tag_target_and_route_set() {
    let far = FarEnd::new().await;
    let config = Config::local("fork-uac-1", free_port().await).with_signaling_only_media(9);
    let peer = StreamPeer::with_config(config).await.expect("uac");
    let call = peer
        .invite(format!("sip:far@127.0.0.1:{}", far.port))
        .send()
        .await
        .expect("INVITE sent");

    let (invite, from) = far
        .request("INVITE", Duration::from_secs(3))
        .await
        .expect("INVITE on the wire");
    let route_a = format!("<sip:127.0.0.1:{};lr;fork=a>", far.port);
    far.respond(
        &invite,
        from,
        "180 Ringing",
        "fork-a",
        Some(&route_a),
        false,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    far.respond(&invite, from, "200 OK", "fork-b", None, true)
        .await;

    let (ack, _) = far
        .request("ACK", Duration::from_secs(3))
        .await
        .expect("ACK for the 2xx");
    assert_eq!(to_tag(&ack).as_deref(), Some("fork-b"));
    assert!(request_uri(&ack).contains("fork-b@"), "ACK target: {ack}");
    assert!(
        headers(&ack, "Route").is_empty(),
        "the ACK carries a route the answering fork never recorded: {ack}"
    );

    tokio::time::sleep(Duration::from_millis(300)).await;
    let coordinator = peer.coordinator().clone();
    let hangup = tokio::spawn(async move { coordinator.hangup(&call).await });
    let (bye, bye_from) = far
        .request("BYE", Duration::from_secs(3))
        .await
        .expect("BYE on hangup");
    far.ok(&bye, bye_from).await;
    let _ = hangup.await;
    assert_eq!(to_tag(&bye).as_deref(), Some("fork-b"));
    assert!(request_uri(&bye).contains("fork-b@"), "BYE target: {bye}");
    assert!(
        headers(&bye, "Route").is_empty(),
        "the BYE follows the route of a fork that did not answer: {bye}"
    );
}

/// RFC 3261 section 13.2.2.4: a 2xx from a second fork arrives after the
/// call was answered. It is acknowledged and that fork is ended with BYE;
/// the call with the first fork stays up with its own identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_2xx_from_another_fork_is_acked_and_ended_and_the_call_stays() {
    let far = FarEnd::new().await;
    let config = Config::local("fork-uac-2", free_port().await).with_signaling_only_media(9);
    let peer = StreamPeer::with_config(config).await.expect("uac");
    let call = peer
        .invite(format!("sip:far@127.0.0.1:{}", far.port))
        .send()
        .await
        .expect("INVITE sent");

    let (invite, from) = far
        .request("INVITE", Duration::from_secs(3))
        .await
        .expect("INVITE on the wire");
    far.respond(&invite, from, "200 OK", "fork-b", None, true)
        .await;
    let (ack, _) = far
        .request("ACK", Duration::from_secs(3))
        .await
        .expect("ACK for the first 2xx");
    assert_eq!(to_tag(&ack).as_deref(), Some("fork-b"));

    far.respond(&invite, from, "200 OK", "fork-c", None, true)
        .await;
    // The late fork gets its own ACK and a BYE, in either order.
    let mut acked = false;
    let mut ended = false;
    let mut buf = vec![0u8; 8192];
    let _ = timeout(Duration::from_secs(4), async {
        while !(acked && ended) {
            let Ok((len, source)) = far.socket.recv_from(&mut buf).await else {
                break;
            };
            let text = String::from_utf8_lossy(&buf[..len]).to_string();
            let tag = to_tag(&text);
            if text.starts_with("ACK ") && tag.as_deref() == Some("fork-c") {
                acked = true;
            } else if text.starts_with("BYE ") {
                assert_eq!(
                    tag.as_deref(),
                    Some("fork-c"),
                    "the answered call was ended instead of the late fork: {text}"
                );
                assert!(request_uri(&text).contains("fork-c@"), "BYE target: {text}");
                far.ok(&text, source).await;
                ended = true;
            }
        }
    })
    .await;
    assert!(acked, "the late 2xx was not acknowledged");
    assert!(ended, "the late fork was not ended with BYE");

    // The call is still the one with fork B.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let coordinator = peer.coordinator().clone();
    let hangup = tokio::spawn(async move { coordinator.hangup(&call).await });
    let (bye, bye_from) = far
        .request("BYE", Duration::from_secs(3))
        .await
        .expect("BYE on hangup");
    far.ok(&bye, bye_from).await;
    let _ = hangup.await;
    assert_eq!(to_tag(&bye).as_deref(), Some("fork-b"));
    assert!(request_uri(&bye).contains("fork-b@"), "BYE target: {bye}");
}
