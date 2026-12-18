//! UDP TURN transport for relay-only ICE. Both checks and application
//! datagrams travel through the allocation. There is no host fallback.
use super::RTCIceGatherOptions;
use crate::runtime::{AsyncUdpSocket, Runtime};
use rtc::ice::url::{ProtoType, SchemeType, Url};
use rtc::peer_connection::configuration::RTCIceTransportPolicy;
use rtc::shared::error::{Error, Result};
use std::{
    fmt,
    future::Future,
    io,
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use turn::client::{Client, ClientConfig};
use webrtc_util::Conn;

impl RTCIceGatherOptions {
    pub(super) fn relay_only(&self) -> bool {
        self.ice_gather_policy == RTCIceTransportPolicy::Relay
    }
}

// Release the listener even if allocation failed or the caller cancelled.
struct Allocation {
    client: Arc<Client>,
    conn: Option<Arc<dyn Conn + Send + Sync>>,
}

impl Drop for Allocation {
    fn drop(&mut self) {
        let client = self.client.clone();
        let conn = self.conn.take();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                if let Some(conn) = conn {
                    let _ = tokio::time::timeout(Duration::from_secs(2), conn.close()).await;
                }
                let _ = client.close().await;
            });
        }
    }
}

impl fmt::Debug for Allocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UDP TURN allocation")
    }
}

impl AsyncUdpSocket for Allocation {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.conn
            .as_ref()
            .unwrap()
            .local_addr()
            .map_err(io::Error::other)
    }
    fn send_to<'a>(
        &'a self,
        buf: &'a [u8],
        target: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move {
            self.conn
                .as_ref()
                .unwrap()
                .send_to(buf, target)
                .await
                .map_err(io::Error::other)
        })
    }
    fn recv_from<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a>> {
        Box::pin(async move {
            self.conn
                .as_ref()
                .unwrap()
                .recv_from(buf)
                .await
                .map_err(io::Error::other)
        })
    }
}

pub(super) async fn wrap(
    socket: UdpSocket,
    opts: &RTCIceGatherOptions,
    runtime: &Arc<dyn Runtime>,
) -> Result<Arc<dyn AsyncUdpSocket>> {
    if !opts.relay_only() {
        return Ok(runtime.wrap_udp_socket(socket)?);
    }
    let socket = Arc::new(tokio::net::UdpSocket::from_std(socket)?);
    for server in &opts.ice_servers {
        for raw in &server.urls {
            let Ok(url) = Url::parse_url(raw) else {
                continue;
            };
            if url.scheme != SchemeType::Turn || url.proto != ProtoType::Udp {
                continue;
            }
            let host = if url.host.contains(':') {
                format!("[{}]", url.host)
            } else {
                url.host
            };
            let config = ClientConfig {
                stun_serv_addr: String::new(),
                turn_serv_addr: format!("{}:{}", host, url.port),
                username: server.username.clone(),
                password: server.credential.clone(),
                realm: String::new(),
                software: String::new(),
                rto_in_ms: 200,
                conn: socket.clone(),
                vnet: None,
            };
            let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
            let Ok(Ok(client)) = tokio::time::timeout_at(deadline, Client::new(config)).await
            else {
                continue;
            };
            let mut allocation = Allocation {
                client: Arc::new(client),
                conn: None,
            };
            let attempt = async {
                allocation.client.listen().await.ok()?;
                allocation.client.allocate().await.ok()
            };
            if let Ok(Some(conn)) = tokio::time::timeout_at(deadline, attempt).await {
                allocation.conn = Some(Arc::new(conn));
                return Ok(Arc::new(allocation));
            }
            // Cancel this reader before a fallback server uses the same socket.
            let _ = allocation.client.close().await;
        }
    }
    Err(Error::OtherPeerConnectionErr(
        "relay-only ICE requires a successful UDP TURN allocation".into(),
    ))
}
