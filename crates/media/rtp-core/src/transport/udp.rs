//! UDP transport for RTP/RTCP
//!
//! This module provides a UDP-based implementation of the RTP transport.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use tokio::net::UdpSocket;
#[cfg(feature = "dtls-webrtc")]
use tokio::sync::mpsc;
use tokio::sync::{broadcast, Mutex};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, trace, warn};

/// RFC 4733 §2.5.1.3 — the sender emits up to three identical
/// end-of-event frames for loss resilience. Each shares
/// `(peer_addr, ssrc, rtp_timestamp)` with the first. A `DashMap`
/// keyed on that triple lets the UDP receive loop suppress the two
/// retransmits at the socket layer so downstream consumers (media-core,
/// session-core) see one logical digit per tone.
///
/// 500 ms covers the worst-case spacing between the three retransmits
/// while keeping the seen-set bounded under sustained DTMF traffic.
const DTMF_DEDUP_TTL: Duration = Duration::from_millis(500);

/// Extra-media packets buffered per subscriber before the oldest is dropped:
/// about four seconds of one 1.2 Mbps video stream.
const EXTRA_MEDIA_CHANNEL_CAPACITY: usize = 512;

/// One packet of an extra payload type (see
/// [`UdpRtpTransport::set_extra_payload_types`]).
#[derive(Debug, Clone)]
pub struct ExtraMediaPacket {
    /// The packet as received, header extensions included.
    pub packet: RtpPacket,
    /// Where it came from.
    pub source: SocketAddr,
}

fn is_extra_payload_type(words: &[AtomicU64; 2], payload_type: u8) -> bool {
    payload_type < 128
        && words[usize::from(payload_type / 64)].load(Ordering::Acquire)
            & (1 << (payload_type % 64))
            != 0
}
const RTP_DROP_LOG_INITIAL: u64 = 5;
const RTP_DROP_LOG_EVERY: u64 = 1_000;
const RTP_MALFORMED_WARN_EVERY: u64 = 10_000;

static SRTP_DIAGNOSTICS_ENABLED: AtomicBool = AtomicBool::new(false);
static RTP_DIAGNOSTICS_ENABLED: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "memory-diagnostics")]
fn spawn_memory_tracked<F>(kind: &'static str, future: F) -> JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let guard = rvoip_infra_common::memory_diagnostics::ObjectGuard::new(kind, 0);
    crate::task_runtime::spawn_media_task(async move {
        let _guard = guard;
        future.await
    })
}

#[cfg(not(feature = "memory-diagnostics"))]
fn spawn_memory_tracked<F>(_: &'static str, future: F) -> JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    crate::task_runtime::spawn_media_task(future)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RtpMuxPacketClass {
    Rtp,
    Rtcp,
    Stun,
    Dtls,
    Zrtp,
    TurnChannelData,
    TooSmall,
    UnknownReserved,
}

impl RtpMuxPacketClass {
    fn as_str(self) -> &'static str {
        match self {
            Self::Rtp => "rtp",
            Self::Rtcp => "rtcp",
            Self::Stun => "stun",
            Self::Dtls => "dtls",
            Self::Zrtp => "zrtp",
            Self::TurnChannelData => "turn_channel_data",
            Self::TooSmall => "too_small",
            Self::UnknownReserved => "unknown_reserved",
        }
    }

    fn is_media(self) -> bool {
        matches!(self, Self::Rtp | Self::Rtcp)
    }
}

pub fn set_diagnostics(srtp_enabled: bool, rtp_enabled: bool) {
    SRTP_DIAGNOSTICS_ENABLED.store(srtp_enabled, Ordering::Relaxed);
    RTP_DIAGNOSTICS_ENABLED.store(rtp_enabled, Ordering::Relaxed);
}

fn srtp_diagnostics_enabled() -> bool {
    SRTP_DIAGNOSTICS_ENABLED.load(Ordering::Relaxed)
}

fn rtp_diagnostics_enabled() -> bool {
    RTP_DIAGNOSTICS_ENABLED.load(Ordering::Relaxed)
}

/// An epoch-0 DTLS handshake record carrying a ClientHello (RFC 6347
/// §4.1: content type 22, epoch at bytes 3-4, handshake type at byte 13).
#[cfg(feature = "dtls-webrtc")]
fn is_dtls_client_hello(datagram: &[u8]) -> bool {
    datagram.len() > 13
        && datagram[0] == 22
        && datagram[3] == 0
        && datagram[4] == 0
        && datagram[13] == 1
}

/// The `random` of an epoch-0 ClientHello (RFC 6347 §4.2.2: 13-byte record
/// header, 12-byte handshake header, 2-byte client_version, then 32 bytes).
/// Retransmissions and the cookie retry of one handshake repeat it.
#[cfg(feature = "dtls-webrtc")]
fn dtls_client_hello_random(datagram: &[u8]) -> Option<[u8; 32]> {
    if !is_dtls_client_hello(datagram) {
        return None;
    }
    datagram.get(27..59)?.try_into().ok()
}

fn classify_rtp_mux_packet(buffer: &[u8]) -> RtpMuxPacketClass {
    if buffer.len() < 2 {
        return RtpMuxPacketClass::TooSmall;
    }

    match buffer[0] {
        // RFC 7983 demux ranges for packets sharing an RTP port.
        0..=3 => RtpMuxPacketClass::Stun,
        16..=19 => RtpMuxPacketClass::Zrtp,
        20..=63 => RtpMuxPacketClass::Dtls,
        64..=79 => RtpMuxPacketClass::TurnChannelData,
        128..=191 => {
            if is_rtcp_packet(buffer) {
                RtpMuxPacketClass::Rtcp
            } else if buffer.len() < crate::packet::header::RTP_MIN_HEADER_SIZE {
                RtpMuxPacketClass::TooSmall
            } else {
                RtpMuxPacketClass::Rtp
            }
        }
        _ => RtpMuxPacketClass::UnknownReserved,
    }
}

fn should_log_packet_drop(count: u64, diagnostics: bool) -> bool {
    diagnostics && (count <= RTP_DROP_LOG_INITIAL || count % RTP_DROP_LOG_EVERY == 0)
}

fn should_log_malformed_rtp(count: u64, diagnostics: bool) -> bool {
    if diagnostics {
        count <= RTP_DROP_LOG_INITIAL || count % RTP_DROP_LOG_EVERY == 0
    } else {
        count == 1 || count % RTP_MALFORMED_WARN_EVERY == 0
    }
}

fn packet_preview(buffer: &[u8]) -> String {
    const PREVIEW_BYTES: usize = 16;

    let visible = &buffer[..buffer.len().min(PREVIEW_BYTES)];
    let mut hex = String::new();
    for (idx, byte) in visible.iter().enumerate() {
        if idx > 0 {
            hex.push(' ');
        }
        let _ = write!(&mut hex, "{:02x}", byte);
    }

    let ascii: String = visible
        .iter()
        .map(|byte| {
            if (*byte).is_ascii_graphic() || *byte == b' ' {
                *byte as char
            } else {
                '.'
            }
        })
        .collect();

    format!(
        "first_bytes_hex=\"{}\" first_bytes_ascii=\"{}\"",
        hex, ascii
    )
}

fn log_dropped_non_rtp_packet(
    diagnostics: bool,
    drop_count: u64,
    local_addr: Option<SocketAddr>,
    source: SocketAddr,
    size: usize,
    class: RtpMuxPacketClass,
    buffer: &[u8],
) {
    if should_log_packet_drop(drop_count, diagnostics) {
        let line = format!(
            "RTP_DIAG dropped_non_rtp local={:?} source={} size={} class={} drops={} {}",
            local_addr,
            source,
            size,
            class.as_str(),
            drop_count,
            packet_preview(buffer)
        );
        eprintln!("{}", line);
        info!("{}", line);
    } else {
        trace!(
            "Dropped non-RTP datagram from {}: class={} size={}",
            source,
            class.as_str(),
            size
        );
    }
}

fn log_malformed_rtp_packet(
    diagnostics: bool,
    drop_count: u64,
    local_addr: Option<SocketAddr>,
    source: SocketAddr,
    size: usize,
    error: &Error,
    buffer: Option<&[u8]>,
) {
    if should_log_malformed_rtp(drop_count, diagnostics) {
        let preview = buffer
            .map(packet_preview)
            .unwrap_or_else(|| "first_bytes_unavailable=true".to_string());
        warn!(
            "Dropped malformed RTP packet local={:?} source={} size={} class=rtp drops={} error={} {}",
            local_addr,
            source,
            size,
            drop_count,
            error,
            preview
        );
    } else {
        debug!(
            "Dropped malformed RTP packet from {}: size={} error={}",
            source, size, error
        );
    }
}

use super::allocator::{GlobalPortAllocator, PairingStrategy, PortAllocator};
use super::symmetric::{SymmetricRtpDecision, SymmetricRtpLearner};
use super::validation::PlatformSocketStrategy;
use super::{RtpTransport, RtpTransportConfig, SymmetricRtpDiagnostics, SymmetricRtpPolicy};
use crate::error::Error;
use crate::packet::rtcp::RtcpPacket;
use crate::packet::RtpPacket;
use crate::traits::RtpEvent;
use crate::Result;

/// What the RTP receive loop did with the datagrams it read, for diagnosing
/// a leg that carries no audio. Aggregate counts only: no addresses, SSRCs
/// or payload.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TransportReceiveDiagnostics {
    /// Datagrams read from the RTP socket.
    pub datagrams: u64,
    /// Datagrams read from the separate RTCP socket (non-mux legs only).
    pub rtcp_socket_datagrams: u64,
    /// RTP packets delivered to the session (after SRTP and symmetric-RTP).
    pub rtp_delivered: u64,
    /// STUN datagrams handed to the ICE agent.
    pub stun: u64,
    /// DTLS datagrams handed to a handshake.
    pub dtls_forwarded: u64,
    /// DTLS datagrams dropped because no handshake was listening.
    pub dtls_dropped: u64,
    /// SRTP packets that failed authentication or decryption.
    pub srtp_unprotect_failures: u64,
    /// RTP dropped because SRTP is required and no context is installed yet.
    pub secure_drops_without_context: u64,
    /// Datagrams that were not RTP, RTCP, STUN or DTLS.
    pub non_media_drops: u64,
    /// Datagrams that looked like RTP but did not parse.
    pub malformed_rtp: u64,
}

/// Payload type RFC 4733 telephone-events use unless the SDP mapped another.
pub const DEFAULT_TELEPHONE_EVENT_PAYLOAD_TYPE: u8 = 101;

/// Clock rate of `telephone-event/8000`, the mapping a leg has until its SDP
/// says otherwise.
pub const DEFAULT_TELEPHONE_EVENT_CLOCK_RATE: u32 = 8_000;

/// Stored payload type meaning "no telephone-event on this leg" (payload
/// types are 7 bits, so 0xFF is never one).
const NO_TELEPHONE_EVENT: u8 = 0xFF;

/// The RFC 4733 `telephone-event` mapping one leg negotiated: the payload
/// type its SDP gave the events and the clock their duration field counts
/// in. RFC 4733 §2.1 ties that clock to the audio codec's RTP clock, so an
/// Opus leg uses `telephone-event/48000` and a G.711 leg
/// `telephone-event/8000`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TelephoneEventFormat {
    /// RTP payload type (0..=127) carrying the events on this leg.
    pub payload_type: u8,
    /// Clock rate of the rtpmap, in Hz. The duration field of an event is
    /// in these units.
    pub clock_rate: u32,
}

impl Default for TelephoneEventFormat {
    fn default() -> Self {
        Self {
            payload_type: DEFAULT_TELEPHONE_EVENT_PAYLOAD_TYPE,
            clock_rate: DEFAULT_TELEPHONE_EVENT_CLOCK_RATE,
        }
    }
}

impl TelephoneEventFormat {
    /// Milliseconds an event's duration field stands for on this leg.
    pub fn duration_ms(&self, duration: u16) -> u32 {
        let rate = u64::from(self.clock_rate.max(1));
        ((u64::from(duration) * 1000 + rate / 2) / rate) as u32
    }

    /// The duration field for `duration_ms` on this leg. The field is 16
    /// bits (RFC 4733 §2.3.5), so a longer event saturates at 0xFFFF:
    /// 8.19 s at 8 kHz, 1.36 s at 48 kHz.
    pub fn duration_units(&self, duration_ms: u32) -> u16 {
        let units = u64::from(duration_ms) * u64::from(self.clock_rate) / 1000;
        u16::try_from(units).unwrap_or(u16::MAX)
    }

    /// Re-express a duration field counted on this leg's clock in
    /// `other`'s clock (a digit relayed between an 8 kHz and a 48 kHz leg).
    pub fn rescale_duration(&self, duration: u16, other: &TelephoneEventFormat) -> u16 {
        let from = u64::from(self.clock_rate.max(1));
        let units = (u64::from(duration) * u64::from(other.clock_rate) + from / 2) / from;
        u16::try_from(units).unwrap_or(u16::MAX)
    }
}

#[derive(Debug, Default)]
struct ReceiveCounters {
    datagrams: AtomicU64,
    rtcp_socket_datagrams: AtomicU64,
    rtp_delivered: AtomicU64,
    stun: AtomicU64,
    dtls_forwarded: AtomicU64,
    dtls_dropped: AtomicU64,
    srtp_unprotect_failures: AtomicU64,
    secure_drops_without_context: AtomicU64,
    non_media_drops: AtomicU64,
    malformed_rtp: AtomicU64,
}

impl ReceiveCounters {
    fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> TransportReceiveDiagnostics {
        TransportReceiveDiagnostics {
            datagrams: self.datagrams.load(Ordering::Relaxed),
            rtcp_socket_datagrams: self.rtcp_socket_datagrams.load(Ordering::Relaxed),
            rtp_delivered: self.rtp_delivered.load(Ordering::Relaxed),
            stun: self.stun.load(Ordering::Relaxed),
            dtls_forwarded: self.dtls_forwarded.load(Ordering::Relaxed),
            dtls_dropped: self.dtls_dropped.load(Ordering::Relaxed),
            srtp_unprotect_failures: self.srtp_unprotect_failures.load(Ordering::Relaxed),
            secure_drops_without_context: self.secure_drops_without_context.load(Ordering::Relaxed),
            non_media_drops: self.non_media_drops.load(Ordering::Relaxed),
            malformed_rtp: self.malformed_rtp.load(Ordering::Relaxed),
        }
    }
}

/// UDP transport for RTP/RTCP
///
/// This implementation supports RTCP multiplexing as defined in RFC 5761,
/// allowing RTP and RTCP packets to be sent and received on the same port.
///
/// When RTCP multiplexing is enabled (via the `rtcp_mux` field in `RtpTransportConfig`),
/// both RTP and RTCP packets are sent and received on the RTP socket. The transport
/// automatically distinguishes between RTP and RTCP packets based on the payload type:
///
/// * RTCP packets have payload types 200-204 (as defined in RFC 5761)
/// * RTP packets use payload types 0-127
///
/// RTCP multiplexing is recommended for WebRTC and modern VoIP applications
/// as it simplifies NAT traversal and reduces the number of ports required.
#[derive(Default)]
struct SymmetricRtpCounters {
    destination_learned: AtomicBool,
    accepted_rebindings: AtomicU64,
    probation_packets: AtomicU64,
    rejected_packets: AtomicU64,
}

impl SymmetricRtpCounters {
    fn snapshot(&self) -> SymmetricRtpDiagnostics {
        SymmetricRtpDiagnostics {
            destination_learned: self.destination_learned.load(Ordering::Relaxed),
            accepted_rebindings: self.accepted_rebindings.load(Ordering::Relaxed),
            probation_packets: self.probation_packets.load(Ordering::Relaxed),
            rejected_packets: self.rejected_packets.load(Ordering::Relaxed),
        }
    }
}

/// Cancellation guard for the narrow interval between reserving allocator
/// state and handing ownership to a live transport. Tokio cancellation drops
/// the constructor future; spawning the idempotent release here prevents an
/// abandoned reservation from shrinking the bounded RTP pool forever.
struct PortAllocationCancellationGuard {
    allocator: Arc<PortAllocator>,
    session_id: Option<String>,
}

impl PortAllocationCancellationGuard {
    fn new(allocator: Arc<PortAllocator>, session_id: String) -> Self {
        Self {
            allocator,
            session_id: Some(session_id),
        }
    }

    fn disarm(&mut self) {
        self.session_id = None;
    }
}

impl Drop for PortAllocationCancellationGuard {
    fn drop(&mut self) {
        let Some(session_id) = self.session_id.take() else {
            return;
        };
        let allocator = self.allocator.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = allocator.release_session(&session_id).await;
            });
        }
    }
}

/// Move-only authority to restore the exact SRTP state replaced by one
/// successful context installation. Dropping it commits the replacement.
pub struct SrtpContextRollback {
    previous_send: Option<crate::srtp::SrtpContext>,
    previous_recv: Option<crate::srtp::SrtpContext>,
    previous_secure_media_required: bool,
    installed_generation: u64,
}

/// `latched_rtp_ssrc` value before any RTP stream has latched. Outside the
/// 32-bit SSRC space, so it never equals a real sender.
const NO_LATCHED_SSRC: u64 = u64::MAX;

pub struct UdpRtpTransport {
    /// RTP socket
    rtp_socket: Arc<UdpSocket>,

    /// RTCP socket (if separate from RTP). Swappable so a session that
    /// negotiates RTP/RTCP multiplexing after creation can close it and hand
    /// its port back; see [`Self::release_rtcp_socket`].
    rtcp_socket: ArcSwapOption<UdpSocket>,

    /// Whether RTCP shares the RTP socket. Starts as `config.rtcp_mux`; a
    /// transport with a separate RTCP socket switches to the RTP socket when
    /// [`Self::set_rtcp_mux`] reports negotiated multiplexing.
    rtcp_mux: Arc<AtomicBool>,

    /// Receive task of the separate RTCP socket, kept apart from
    /// `receiver_tasks` so the socket can be closed on its own.
    rtcp_receiver_task: parking_lot::Mutex<Option<JoinHandle<()>>>,

    /// SSRC of the RTP stream from the latched source, or
    /// [`NO_LATCHED_SSRC`]. The separate RTCP socket learns its peer's RTCP
    /// source only from reports sent by that stream.
    latched_rtp_ssrc: Arc<AtomicU64>,

    /// Transport configuration
    config: RtpTransportConfig,

    /// Bounded source-learning policy. Kept outside `RtpTransportConfig` so
    /// existing public struct literals remain source-compatible.
    symmetric_rtp_policy: SymmetricRtpPolicy,

    /// Aggregate-only symmetric-RTP diagnostics.
    symmetric_rtp_counters: Arc<SymmetricRtpCounters>,

    /// Set before the receive task publishes an inbound-learned destination.
    /// Outbound sends may seed the destination before that first packet, but
    /// must never overwrite an established inbound latch.
    symmetric_rtp_latched: Arc<AtomicBool>,

    /// Incremented by explicit signaling-driven destination changes so the
    /// receive task starts a fresh latch for a re-INVITE or ICE-less endpoint
    /// update.
    symmetric_rtp_generation: Arc<AtomicU64>,

    /// Remote RTP address. `ArcSwapOption` so per-packet `send_rtp_bytes`
    /// can update the cached symmetric-RTP target with a single atomic
    /// store instead of an awaited `Mutex` guard.
    remote_rtp_addr: Arc<ArcSwapOption<SocketAddr>>,

    /// The peer's signalled RTP address (SDP or ICE), as last given to
    /// [`Self::set_remote_rtp_addr`]. Unlike [`Self::remote_rtp_addr`] it is
    /// never overwritten by symmetric-RTP learning; the receive loop lets a
    /// packet from it outrank a learned source (see `symmetric.rs`).
    signalled_rtp_addr: Arc<ArcSwapOption<(SocketAddr, Instant)>>,

    /// IP addresses the signalling edge observed the peer at
    /// ([`Self::set_trusted_source_ips`]).
    trusted_source_ips: Arc<arc_swap::ArcSwap<Vec<std::net::IpAddr>>>,

    /// The initial latch is open to any source
    /// ([`Self::set_initial_latch_any_source`]).
    initial_latch_any_source: Arc<std::sync::atomic::AtomicBool>,

    /// The peer address ICE nominated, while the session's ICE agent is
    /// active ([`Self::set_ice_selected_rtp_addr`]). While it is set, an SDP
    /// commit ([`Self::set_remote_rtp_addr`]) only records the SDP address
    /// and leaves the destination on the nominated pair.
    ice_selected_rtp_addr: Arc<ArcSwapOption<SocketAddr>>,

    /// ICE governs this session: DTLS is taken only from the nominated
    /// address, and from nobody before a nomination
    /// ([`Self::set_dtls_ice_only`]).
    #[cfg(feature = "dtls-webrtc")]
    dtls_ice_only: Arc<AtomicBool>,

    /// Payload type of RFC 4733 telephone-event packets on this leg
    /// ([`Self::set_telephone_event_payload_type`]).
    telephone_event_pt: Arc<std::sync::atomic::AtomicU8>,
    /// Clock rate of this leg's telephone-event mapping.
    telephone_event_clock_rate: Arc<std::sync::atomic::AtomicU32>,

    /// When the transport was made, and how long after that the last RTP
    /// packet from the peer was accepted, in milliseconds
    /// ([`Self::rtp_silent_for`]). `u64::MAX` until the first one.
    created_at: Instant,
    last_rtp_received_ms: Arc<AtomicU64>,

    /// The peer's SDP default address, as last given to
    /// [`Self::set_remote_rtp_addr`], whether or not it is the destination.
    sdp_rtp_addr: ArcSwapOption<SocketAddr>,

    /// Serializes the SDP and ICE destination writers so a commit racing a
    /// nomination cannot interleave their stores.
    destination_writer: parking_lot::Mutex<()>,

    /// DTLS datagrams dropped before the first handshake listened
    /// ([`Self::dtls_datagrams_before_handshake`]); `u64::MAX` until then.
    dtls_before_handshake: AtomicU64,

    /// Receive-loop outcome counters ([`Self::receive_diagnostics`]).
    receive_counters: Arc<ReceiveCounters>,

    /// Remote RTCP address — same lock-free swap discipline as
    /// [`Self::remote_rtp_addr`].
    remote_rtcp_addr: Arc<ArcSwapOption<SocketAddr>>,

    /// Event broadcaster
    event_tx: broadcast::Sender<RtpEvent>,

    /// Receiver task. Only touched on lifecycle (start/stop) so a
    /// `tokio::Mutex` is fine — never on the per-packet path.
    receiver_tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,

    /// Whether the transport is active. Polled once per recv-loop
    /// iteration, so an `AtomicBool` keeps that check off the
    /// scheduler.
    active: Arc<AtomicBool>,

    /// Irreversible secure-media policy latch. Once set, every RTP and RTCP
    /// operation must pass through an installed SRTP/SRTCP context.
    secure_media_required: Arc<AtomicBool>,

    /// Fences the move-only rollback token returned by a prepared context
    /// replacement so it cannot overwrite a later re-key.
    srtp_context_generation: Arc<AtomicU64>,

    /// Serializes SRTP context replacement and rollback. The guard protects
    /// only CPU-local validation and pointer swaps and is never held across
    /// network I/O or an `.await` point.
    srtp_context_update: Arc<parking_lot::Mutex<()>>,

    /// Makes allocator release idempotent across explicit close and Drop.
    allocator_release_started: AtomicBool,

    /// Payload types (bit `n` of word `n / 64`) carried on this transport
    /// beside the session's own stream: a bundled video section. Their
    /// packets are delivered whole on [`Self::subscribe_extra_media`] and
    /// never reach the session's stream, statistics or jitter state.
    extra_payload_types: Arc<[AtomicU64; 2]>,
    extra_media_tx: broadcast::Sender<ExtraMediaPacket>,

    /// Outbound SRTP context (RFC 4568 / RFC 3711). When `Some`, every
    /// outbound RTP packet is wrapped with `SrtpContext::protect`
    /// before being sent on the wire. When `None`, plain RTP — keeps
    /// the existing UDP path unchanged. `parking_lot::Mutex` because
    /// `protect()` is `&mut self` + CPU-only (AES/HMAC); the lock is
    /// never held across `.await`, so the tokio scheduler overhead
    /// would be pure tax.
    srtp_send: Arc<parking_lot::Mutex<Option<crate::srtp::SrtpContext>>>,

    /// Inbound SRTP context. When `Some`, every received RTP datagram
    /// (non-RTCP) is fed through `SrtpContext::unprotect`; auth
    /// failures are silently dropped per RFC 3711 §3.4. Same
    /// `parking_lot::Mutex` rationale as [`Self::srtp_send`].
    srtp_recv: Arc<parking_lot::Mutex<Option<crate::srtp::SrtpContext>>>,

    /// RFC 4733 §2.5.1.3 retransmit dedup state, keyed on
    /// `(peer_addr, ssrc, rtp_timestamp)`. The first end-of-event
    /// frame per tone is forwarded; the two retransmits collide on
    /// this key and are suppressed before they reach `event_tx`. See
    /// [`DTMF_DEDUP_TTL`] for the per-entry lifetime. `peer_addr` is
    /// part of the key because rtp-core has no dialog scope at the
    /// socket layer — two simultaneous DTMF streams from different
    /// peers must each fire independently.
    dtmf_seen: Arc<DashMap<(SocketAddr, u32, u32), Instant>>,

    /// Sender half of the channel a DTLS-SRTP handshake reads from, when
    /// one is in progress. `None` means datagrams classified as DTLS by
    /// [`classify_rtp_mux_packet`] are just dropped (the pre-DTLS-SRTP
    /// behavior). Set by [`Self::dtls_conn_adapter`].
    #[cfg(feature = "dtls-webrtc")]
    dtls_tx: Arc<parking_lot::Mutex<Option<mpsc::Sender<Bytes>>>>,

    /// Set once a handshake on this transport completed
    /// ([`Self::mark_dtls_established`]); cleared when a new one starts.
    #[cfg(feature = "dtls-webrtc")]
    dtls_established: Arc<AtomicBool>,

    /// Counts ClientHellos that arrived after the association was
    /// established: the peer started a new handshake on the same transport
    /// (RFC 8842 §5 lets a peer do that after an address change). The
    /// datagram is not handed to the finished handshake; the owner of the
    /// association decides whether to answer it with a new handshake.
    #[cfg(feature = "dtls-webrtc")]
    dtls_client_hello: Arc<tokio::sync::watch::Sender<u64>>,

    /// While set, DTLS is handed to the handshake only from the current
    /// remote RTP address: a handshake on an established association
    /// (a re-handshake, or a new association replacing it) must not take
    /// datagrams from anyone else.
    #[cfg(feature = "dtls-webrtc")]
    dtls_peer_only: Arc<AtomicBool>,

    /// The `random` of the last ClientHello handed to a handshake or
    /// reported as a new one: a late duplicate of it is not a new handshake.
    #[cfg(feature = "dtls-webrtc")]
    dtls_last_client_hello: Arc<parking_lot::Mutex<Option<[u8; 32]>>>,

    #[cfg(feature = "memory-diagnostics")]
    _memory_guard: rvoip_infra_common::memory_diagnostics::ObjectGuard,
    #[cfg(feature = "memory-diagnostics")]
    _event_channel_guard: rvoip_infra_common::memory_diagnostics::ObjectGuard,
}

impl UdpRtpTransport {
    /// Create a new UDP transport for RTP
    pub async fn new(config: RtpTransportConfig) -> Result<Self> {
        let policy = if config.symmetric_rtp {
            SymmetricRtpPolicy::default()
        } else {
            SymmetricRtpPolicy::disabled()
        };
        Self::new_with_symmetric_rtp_policy(config, policy).await
    }

    /// Create a UDP transport with an explicit symmetric-RTP policy.
    ///
    /// This additive constructor leaves [`RtpTransportConfig`] unchanged for
    /// callers that construct it with a public struct literal.
    pub async fn new_with_symmetric_rtp_policy(
        mut config: RtpTransportConfig,
        mut policy: SymmetricRtpPolicy,
    ) -> Result<Self> {
        if !config.symmetric_rtp {
            policy = SymmetricRtpPolicy::disabled();
        }
        policy
            .validate()
            .map_err(|detail| Error::Transport(detail.to_string()))?;
        let buffer_config = config.buffer_config;

        // Use platform-specific socket strategy
        let socket_strategy = PlatformSocketStrategy::for_current_platform();

        // Determine how to create the sockets based on config
        let (socket_rtp, socket_rtcp, _local_rtp_addr, _local_rtcp_addr) = if config
            .use_port_allocator
        {
            // Generate a session ID if not provided
            let session_id = config.session_id.clone().unwrap_or_else(|| {
                use rand::Rng;
                let random_suffix: u32 = rand::thread_rng().gen();
                format!("rtp-session-{}", random_suffix)
            });
            // Persist generated ownership so `close()` releases the exact
            // reservation made here.
            config.session_id = Some(session_id.clone());

            // Get the global port allocator
            let allocator = GlobalPortAllocator::instance().await;

            // Configure the pairing strategy based on rtcp_mux
            let pairing_strategy = if config.rtcp_mux {
                PairingStrategy::Muxed
            } else {
                PairingStrategy::Adjacent
            };

            // Determine IP from the provided address (keep the same IP, ignore port)
            let ip = config.local_rtp_addr.ip();

            // Allocate port(s)
            debug!("Allocating port(s) with strategy: {:?}", pairing_strategy);
            let (rtp_addr, rtcp_addr_opt) =
                allocator.allocate_port_pair(&session_id, Some(ip)).await?;
            let mut allocation_guard =
                PortAllocationCancellationGuard::new(allocator.clone(), session_id);

            debug!("Allocated RTP port: {}", rtp_addr);
            if let Some(rtcp_addr) = rtcp_addr_opt {
                debug!("Allocated RTCP port: {}", rtcp_addr);
            }

            // Create sockets with the allocated ports
            let socket_rtp = allocator.create_validated_socket(rtp_addr).await?;

            let socket_rtcp = if let Some(rtcp_addr) = rtcp_addr_opt {
                Some(allocator.create_validated_socket(rtcp_addr).await?)
            } else {
                None
            };

            // The live transport now owns release through `config.session_id`.
            allocation_guard.disarm();

            (socket_rtp, socket_rtcp, rtp_addr, rtcp_addr_opt)
        } else {
            // Traditional socket binding without the allocator
            // Create RTP socket
            let socket_rtp = UdpSocket::bind(config.local_rtp_addr)
                .await
                .map_err(|e| Error::Transport(format!("Failed to bind RTP socket: {}", e)))?;

            // Apply platform-specific settings to the socket
            socket_strategy
                .apply_to_socket(&socket_rtp)
                .await
                .map_err(|e| Error::Transport(format!("Failed to configure RTP socket: {}", e)))?;

            // Get bound address
            let local_rtp_addr = socket_rtp
                .local_addr()
                .map_err(|e| Error::Transport(format!("Failed to get local RTP address: {}", e)))?;

            debug!("Bound RTP socket to {}", local_rtp_addr);

            // Create RTCP socket if not using RTCP-MUX
            let (socket_rtcp, local_rtcp_addr) = if !config.rtcp_mux {
                // Use the next port for RTCP (per convention)
                let local_rtcp_addr = match config.local_rtcp_addr {
                    Some(addr) => addr,
                    None => {
                        let rtcp_port = local_rtp_addr.port() + 1;
                        SocketAddr::new(local_rtp_addr.ip(), rtcp_port)
                    }
                };

                // Create RTCP socket
                let socket_rtcp = UdpSocket::bind(local_rtcp_addr)
                    .await
                    .map_err(|e| Error::Transport(format!("Failed to bind RTCP socket: {}", e)))?;

                // Apply platform-specific settings to the socket
                socket_strategy
                    .apply_to_socket(&socket_rtcp)
                    .await
                    .map_err(|e| {
                        Error::Transport(format!("Failed to configure RTCP socket: {}", e))
                    })?;

                // Get bound address
                let local_rtcp_addr = socket_rtcp.local_addr().map_err(|e| {
                    Error::Transport(format!("Failed to get local RTCP address: {}", e))
                })?;

                debug!("Bound RTCP socket to {}", local_rtcp_addr);

                (Some(socket_rtcp), Some(local_rtcp_addr))
            } else {
                debug!("Using RTCP-MUX - no separate RTCP socket");
                (None, None)
            };

            (socket_rtp, socket_rtcp, local_rtp_addr, local_rtcp_addr)
        };

        // Create broadcaster
        let (event_tx, _) = broadcast::channel(buffer_config.event_channel_capacity.max(1));

        let transport = Self {
            rtp_socket: Arc::new(socket_rtp),
            rtcp_socket: ArcSwapOption::from(socket_rtcp.map(Arc::new)),
            rtcp_mux: Arc::new(AtomicBool::new(config.rtcp_mux)),
            rtcp_receiver_task: parking_lot::Mutex::new(None),
            latched_rtp_ssrc: Arc::new(AtomicU64::new(NO_LATCHED_SSRC)),
            config,
            symmetric_rtp_policy: policy,
            symmetric_rtp_counters: Arc::new(SymmetricRtpCounters::default()),
            symmetric_rtp_latched: Arc::new(AtomicBool::new(false)),
            symmetric_rtp_generation: Arc::new(AtomicU64::new(0)),
            remote_rtp_addr: Arc::new(ArcSwapOption::from(None)),
            signalled_rtp_addr: Arc::new(ArcSwapOption::from(None)),
            trusted_source_ips: Arc::new(arc_swap::ArcSwap::from_pointee(Vec::new())),
            initial_latch_any_source: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            ice_selected_rtp_addr: Arc::new(ArcSwapOption::from(None)),
            #[cfg(feature = "dtls-webrtc")]
            dtls_ice_only: Arc::new(AtomicBool::new(false)),
            telephone_event_pt: Arc::new(std::sync::atomic::AtomicU8::new(
                DEFAULT_TELEPHONE_EVENT_PAYLOAD_TYPE,
            )),
            telephone_event_clock_rate: Arc::new(std::sync::atomic::AtomicU32::new(
                DEFAULT_TELEPHONE_EVENT_CLOCK_RATE,
            )),
            created_at: Instant::now(),
            last_rtp_received_ms: Arc::new(AtomicU64::new(u64::MAX)),
            sdp_rtp_addr: ArcSwapOption::from(None),
            destination_writer: parking_lot::Mutex::new(()),
            dtls_before_handshake: AtomicU64::new(u64::MAX),
            receive_counters: Arc::new(ReceiveCounters::default()),
            remote_rtcp_addr: Arc::new(ArcSwapOption::from(None)),
            event_tx,
            receiver_tasks: Arc::new(Mutex::new(Vec::with_capacity(2))),
            active: Arc::new(AtomicBool::new(false)),
            secure_media_required: Arc::new(AtomicBool::new(false)),
            srtp_context_generation: Arc::new(AtomicU64::new(0)),
            srtp_context_update: Arc::new(parking_lot::Mutex::new(())),
            allocator_release_started: AtomicBool::new(false),
            extra_payload_types: Arc::new([AtomicU64::new(0), AtomicU64::new(0)]),
            extra_media_tx: broadcast::channel(EXTRA_MEDIA_CHANNEL_CAPACITY).0,
            srtp_send: Arc::new(parking_lot::Mutex::new(None)),
            srtp_recv: Arc::new(parking_lot::Mutex::new(None)),
            dtmf_seen: Arc::new(DashMap::new()),
            #[cfg(feature = "dtls-webrtc")]
            dtls_tx: Arc::new(parking_lot::Mutex::new(None)),
            #[cfg(feature = "dtls-webrtc")]
            dtls_established: Arc::new(AtomicBool::new(false)),
            #[cfg(feature = "dtls-webrtc")]
            dtls_client_hello: Arc::new(tokio::sync::watch::channel(0).0),
            #[cfg(feature = "dtls-webrtc")]
            dtls_peer_only: Arc::new(AtomicBool::new(false)),
            #[cfg(feature = "dtls-webrtc")]
            dtls_last_client_hello: Arc::new(parking_lot::Mutex::new(None)),
            #[cfg(feature = "memory-diagnostics")]
            _memory_guard: rvoip_infra_common::memory_diagnostics::ObjectGuard::new(
                "rtp_core.udp_transport",
                std::mem::size_of::<Self>(),
            ),
            #[cfg(feature = "memory-diagnostics")]
            _event_channel_guard: rvoip_infra_common::memory_diagnostics::ObjectGuard::new(
                "rtp_core.udp_transport.event_broadcast_capacity",
                buffer_config.event_channel_capacity * std::mem::size_of::<RtpEvent>(),
            ),
        };

        // Start the receiver task
        transport.start_receiver().await?;

        Ok(transport)
    }

    /// Start the packet receiver task
    async fn start_receiver(&self) -> Result<()> {
        // Single CAS guards both the early-return and the activation —
        // if another caller already set `active`, we return without
        // spawning a second receiver pair.
        if self
            .active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(());
        }

        // Start RTP receiver
        let rtp_socket = self.rtp_socket.clone();
        let event_tx = self.event_tx.clone();
        let active_state = self.active.clone();
        let srtp_recv = self.srtp_recv.clone();
        let secure_media_required = self.secure_media_required.clone();
        let dtmf_seen = self.dtmf_seen.clone();
        let extra_payload_types = self.extra_payload_types.clone();
        let extra_media_tx = self.extra_media_tx.clone();
        let symmetric_rtp_policy = self.symmetric_rtp_policy;
        let symmetric_rtp_counters = self.symmetric_rtp_counters.clone();
        let symmetric_rtp_latched = self.symmetric_rtp_latched.clone();
        let symmetric_rtp_generation = self.symmetric_rtp_generation.clone();
        let remote_rtp_addr = self.remote_rtp_addr.clone();
        let signalled_rtp_addr = self.signalled_rtp_addr.clone();
        let trusted_source_ips = self.trusted_source_ips.clone();
        let initial_latch_any_source = self.initial_latch_any_source.clone();
        let counters = self.receive_counters.clone();
        let remote_rtcp_addr = self.remote_rtcp_addr.clone();
        let rtcp_mux = self.rtcp_mux.clone();
        let latched_rtp_ssrc = self.latched_rtp_ssrc.clone();
        #[cfg(feature = "dtls-webrtc")]
        let dtls_tx = self.dtls_tx.clone();
        #[cfg(feature = "dtls-webrtc")]
        let dtls_established = self.dtls_established.clone();
        #[cfg(feature = "dtls-webrtc")]
        let dtls_client_hello = self.dtls_client_hello.clone();
        #[cfg(feature = "dtls-webrtc")]
        let dtls_peer_only = self.dtls_peer_only.clone();
        let telephone_event_pt = self.telephone_event_pt.clone();
        let last_rtp_received_ms = self.last_rtp_received_ms.clone();
        let created_at = self.created_at;
        #[cfg(feature = "dtls-webrtc")]
        let dtls_ice_only = self.dtls_ice_only.clone();
        #[cfg(feature = "dtls-webrtc")]
        let ice_selected_rtp_addr = self.ice_selected_rtp_addr.clone();
        #[cfg(feature = "dtls-webrtc")]
        let dtls_last_client_hello = self.dtls_last_client_hello.clone();
        let srtp_diagnostics = srtp_diagnostics_enabled();
        let rtp_diagnostics = rtp_diagnostics_enabled();
        let local_rtp_addr = rtp_socket.local_addr().ok();
        let recv_buffer_size = self.config.buffer_config.recv_buffer_size;

        let rtp_receiver = spawn_memory_tracked(
            "rtp_core.udp_transport.rtp_receiver_task",
            async move {
                let mut first_inbound_rtp_logged = false;
                let mut srtp_unprotect_failures = 0_u64;
                let mut non_rtp_drop_count = 0_u64;
                let mut malformed_rtp_drop_count = 0_u64;
                let mut symmetric_rtp = SymmetricRtpLearner::new(symmetric_rtp_policy);
                symmetric_rtp.set_signalled(signalled_rtp_addr.load().as_deref().copied());
                let mut observed_symmetric_generation =
                    symmetric_rtp_generation.load(Ordering::Acquire);
                debug!("UDP receive loop started on {:?}", rtp_socket.local_addr());

                loop {
                    // Check if we should continue running
                    if !active_state.load(Ordering::Acquire) {
                        break;
                    }

                    let mut buffer = vec![0u8; recv_buffer_size];

                    // Receive packet
                    match rtp_socket.recv_from(&mut buffer).await {
                        Ok((size, addr)) => {
                            trace!("UDP recv_from returned {} bytes from {}", size, addr);
                            ReceiveCounters::bump(&counters.datagrams);

                            let packet_class = classify_rtp_mux_packet(&buffer[..size]);
                            if packet_class == RtpMuxPacketClass::Stun {
                                ReceiveCounters::bump(&counters.stun);
                                // ICE connectivity checks share the media
                                // port by design. Forward them to whoever
                                // subscribed (the ICE agent's pump); with no
                                // subscriber this send fails silently, which
                                // is exactly the old drop behavior.
                                let Some(local) = local_rtp_addr else {
                                    continue;
                                };
                                let _ = event_tx.send(RtpEvent::StunPacket {
                                    local,
                                    source: addr,
                                    payload: Bytes::copy_from_slice(&buffer[..size]),
                                });
                                continue;
                            }

                            #[cfg(feature = "dtls-webrtc")]
                            let from_peer = packet_class == RtpMuxPacketClass::Dtls
                                && remote_rtp_addr.load().as_deref() == Some(&addr);

                            // S7: with ICE, the nominated address is the
                            // only one that passed a connectivity check;
                            // DTLS from anywhere else (or before any
                            // nomination, when ICE is known to govern the
                            // session) is dropped. A DTLS client
                            // retransmits its flight.
                            #[cfg(feature = "dtls-webrtc")]
                            if packet_class == RtpMuxPacketClass::Dtls {
                                let nominated = ice_selected_rtp_addr.load();
                                let refused = match nominated.as_deref() {
                                    Some(nominated) => *nominated != addr,
                                    None => dtls_ice_only.load(Ordering::Acquire),
                                };
                                if refused {
                                    ReceiveCounters::bump(&counters.dtls_dropped);
                                    continue;
                                }
                            }

                            #[cfg(feature = "dtls-webrtc")]
                            if packet_class == RtpMuxPacketClass::Dtls
                                && dtls_established.load(Ordering::Acquire)
                                && is_dtls_client_hello(&buffer[..size])
                            {
                                // A ClientHello on an established
                                // association never reaches the finished
                                // handshake. It is a new handshake only
                                // when it comes from the peer media is
                                // sent to and is not a late copy of the
                                // one already answered; its owner is then
                                // told (the peer retransmits it).
                                // Anything else is dropped.
                                ReceiveCounters::bump(&counters.dtls_dropped);
                                let random = dtls_client_hello_random(&buffer[..size]);
                                if from_peer {
                                    let mut last = dtls_last_client_hello.lock();
                                    if random.is_some() && *last != random {
                                        *last = random;
                                        drop(last);
                                        dtls_client_hello.send_modify(|count| *count += 1);
                                    }
                                }
                                continue;
                            }

                            #[cfg(feature = "dtls-webrtc")]
                            if packet_class == RtpMuxPacketClass::Dtls
                                && dtls_peer_only.load(Ordering::Acquire)
                                && !from_peer
                            {
                                ReceiveCounters::bump(&counters.dtls_dropped);
                                continue;
                            }

                            #[cfg(feature = "dtls-webrtc")]
                            if packet_class == RtpMuxPacketClass::Dtls {
                                if let Some(random) = dtls_client_hello_random(&buffer[..size]) {
                                    *dtls_last_client_hello.lock() = Some(random);
                                }
                                let forwarded = dtls_tx
                                    .lock()
                                    .as_ref()
                                    .map(|tx| {
                                        tx.try_send(Bytes::copy_from_slice(&buffer[..size])).is_ok()
                                    })
                                    .unwrap_or(false);
                                ReceiveCounters::bump(if forwarded {
                                    &counters.dtls_forwarded
                                } else {
                                    &counters.dtls_dropped
                                });
                                if !forwarded {
                                    // No handshake in flight (or its
                                    // receiver is backed up) to hand this
                                    // to; nothing else can use it either.
                                    non_rtp_drop_count = non_rtp_drop_count.saturating_add(1);
                                    log_dropped_non_rtp_packet(
                                        rtp_diagnostics,
                                        non_rtp_drop_count,
                                        local_rtp_addr,
                                        addr,
                                        size,
                                        packet_class,
                                        &buffer[..size],
                                    );
                                }
                                continue;
                            }

                            if !packet_class.is_media() {
                                ReceiveCounters::bump(&counters.non_media_drops);
                                non_rtp_drop_count = non_rtp_drop_count.saturating_add(1);
                                log_dropped_non_rtp_packet(
                                    rtp_diagnostics,
                                    non_rtp_drop_count,
                                    local_rtp_addr,
                                    addr,
                                    size,
                                    packet_class,
                                    &buffer[..size],
                                );
                                continue;
                            }

                            // Check if it's RTCP according to RFC 5761
                            if packet_class == RtpMuxPacketClass::Rtcp {
                                // Once an RTP tuple is latched, multiplexed
                                // RTCP must arrive on that tuple too. A new
                                // tuple earns trust through RTP probation,
                                // never through a single unauthenticated RTCP
                                // packet.
                                if rtcp_mux.load(Ordering::Acquire)
                                    && symmetric_rtp_policy.enabled
                                    && symmetric_rtp_latched.load(Ordering::Acquire)
                                    && remote_rtp_addr
                                        .load()
                                        .as_deref()
                                        .is_some_and(|expected| *expected != addr)
                                {
                                    symmetric_rtp_counters
                                        .rejected_packets
                                        .fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                debug!("Received RTCP packet, type: {}", buffer[1] & 0x7F);
                                let rtcp_data = if secure_media_required.load(Ordering::Acquire) {
                                    let mut guard = srtp_recv.lock();
                                    let Some(context) = guard.as_mut() else {
                                        trace!("SRTCP is required but no receive context is installed; dropping packet");
                                        continue;
                                    };
                                    match context.unprotect_rtcp(&buffer[..size]) {
                                        Ok(plaintext) => plaintext,
                                        Err(error) => {
                                            trace!(
                                                "SRTCP unprotect failed; dropping packet: {error}"
                                            );
                                            continue;
                                        }
                                    }
                                } else {
                                    Bytes::copy_from_slice(&buffer[..size])
                                };
                                let event = RtpEvent::RtcpReceived {
                                    data: rtcp_data,
                                    source: addr,
                                };

                                // Only log errors if there are receivers
                                if event_tx.receiver_count() > 0 {
                                    if let Err(e) = event_tx.send(event) {
                                        warn!("Failed to send RTCP event: {}", e);
                                    }
                                } else {
                                    // Still send the event but ignore errors if no one is listening
                                    let _ = event_tx.send(event);
                                }
                            } else {
                                // SRTP unprotect (RFC 3711 §3.4) when an
                                // inbound SrtpContext is configured. Auth
                                // failures MUST be silently dropped — no
                                // event, no warn-level log — to avoid
                                // leaking timing or distinguishing failure
                                // modes to a network attacker.
                                let mut srtp_guard = srtp_recv.lock();
                                if srtp_diagnostics && !first_inbound_rtp_logged {
                                    info!(
                                    "SRTP_DIAG inbound_rtp_first local={:?} source={} size={} srtp_context={}",
                                    local_rtp_addr,
                                    addr,
                                    size,
                                    srtp_guard.is_some()
                                );
                                    first_inbound_rtp_logged = true;
                                }
                                // Whether the packet is authenticated: it
                                // came through an SRTP receive context.
                                let authenticated = srtp_guard.is_some();
                                let parse_result: Result<RtpPacket> = if let Some(ctx) =
                                    srtp_guard.as_mut()
                                {
                                    match ctx.unprotect(&buffer[0..size]) {
                                        Ok(packet) => Ok(packet),
                                        Err(_) => {
                                            ReceiveCounters::bump(
                                                &counters.srtp_unprotect_failures,
                                            );
                                            srtp_unprotect_failures += 1;
                                            if srtp_diagnostics
                                                && (srtp_unprotect_failures <= 5
                                                    || srtp_unprotect_failures % 50 == 0)
                                            {
                                                info!(
                                                    "SRTP_DIAG unprotect_failed local={:?} source={} size={} failures={}",
                                                    local_rtp_addr,
                                                    addr,
                                                    size,
                                                    srtp_unprotect_failures
                                                );
                                            }
                                            trace!("SRTP unprotect failed; dropping packet");
                                            drop(srtp_guard);
                                            continue;
                                        }
                                    }
                                } else if secure_media_required.load(Ordering::Acquire) {
                                    ReceiveCounters::bump(&counters.secure_drops_without_context);
                                    trace!("SRTP is required but no receive context is installed; dropping packet");
                                    drop(srtp_guard);
                                    continue;
                                } else {
                                    RtpPacket::parse(&buffer[..size])
                                };
                                drop(srtp_guard);
                                match parse_result {
                                    Ok(packet) => {
                                        let generation =
                                            symmetric_rtp_generation.load(Ordering::Acquire);
                                        if generation != observed_symmetric_generation {
                                            symmetric_rtp.reset();
                                            symmetric_rtp.set_signalled(
                                                signalled_rtp_addr.load().as_deref().copied(),
                                            );
                                            observed_symmetric_generation = generation;
                                        }
                                        // A payload type registered as extra media
                                        // (a bundled video section) is handed over
                                        // whole, header extensions included, and
                                        // kept away from the session's own stream.
                                        // It is checked before anything reads the
                                        // payload type (telephone-event below), and:
                                        // - only an authenticated packet is
                                        //   delivered, so nothing in the clear gets
                                        //   through before the leg is keyed;
                                        // - it never moves the symmetric-RTP latch,
                                        //   which follows the session's own stream
                                        //   alone: a second SSRC on the tuple cannot
                                        //   break or steal the latch. It is taken
                                        //   only from the latched source.
                                        if is_extra_payload_type(
                                            &extra_payload_types,
                                            packet.header.payload_type,
                                        ) {
                                            // Before the session's stream has latched
                                            // a source, only the address signalling
                                            // (or ICE) named is the peer.
                                            let from_peer = !symmetric_rtp_policy.enabled
                                                || match symmetric_rtp.latched_address() {
                                                    Some(latched) => latched == addr,
                                                    None => remote_rtp_addr
                                                        .load()
                                                        .as_deref()
                                                        .is_some_and(|peer| *peer == addr),
                                                };
                                            if authenticated && from_peer {
                                                let _ = extra_media_tx.send(ExtraMediaPacket {
                                                    packet,
                                                    source: addr,
                                                });
                                            }
                                            continue;
                                        }
                                        if symmetric_rtp.latched_address().is_none() {
                                            symmetric_rtp
                                                .set_trusted_ips(trusted_source_ips.load_full());
                                            symmetric_rtp.set_any_source(
                                                initial_latch_any_source
                                                    .load(std::sync::atomic::Ordering::Relaxed),
                                            );
                                        }
                                        let decision = symmetric_rtp.observe_packet(
                                            addr,
                                            packet.header.ssrc,
                                            packet.header.sequence_number,
                                            Instant::now(),
                                            authenticated,
                                        );
                                        if matches!(
                                            decision,
                                            SymmetricRtpDecision::Accept
                                                | SymmetricRtpDecision::LatchInitial
                                                | SymmetricRtpDecision::Rebind
                                        ) && latched_rtp_ssrc.load(Ordering::Relaxed)
                                            != u64::from(packet.header.ssrc)
                                        {
                                            latched_rtp_ssrc.store(
                                                u64::from(packet.header.ssrc),
                                                Ordering::Release,
                                            );
                                        }
                                        match decision {
                                            SymmetricRtpDecision::Accept => {}
                                            SymmetricRtpDecision::LatchInitial => {
                                                // Publish the guard first so an
                                                // overlapping outbound send
                                                // cannot restore its stale SDP
                                                // destination after this store.
                                                symmetric_rtp_latched
                                                    .store(true, Ordering::Release);
                                                remote_rtp_addr.store(Some(Arc::new(addr)));
                                                if rtcp_mux.load(Ordering::Acquire) {
                                                    remote_rtcp_addr.store(Some(Arc::new(addr)));
                                                }
                                                symmetric_rtp_counters
                                                    .destination_learned
                                                    .store(true, Ordering::Relaxed);
                                            }
                                            SymmetricRtpDecision::Rebind => {
                                                remote_rtp_addr.store(Some(Arc::new(addr)));
                                                if rtcp_mux.load(Ordering::Acquire) {
                                                    remote_rtcp_addr.store(Some(Arc::new(addr)));
                                                }
                                                symmetric_rtp_counters
                                                    .accepted_rebindings
                                                    .fetch_add(1, Ordering::Relaxed);
                                            }
                                            SymmetricRtpDecision::Probation => {
                                                symmetric_rtp_counters
                                                    .probation_packets
                                                    .fetch_add(1, Ordering::Relaxed);
                                                continue;
                                            }
                                            SymmetricRtpDecision::Reject => {
                                                symmetric_rtp_counters
                                                    .rejected_packets
                                                    .fetch_add(1, Ordering::Relaxed);
                                                continue;
                                            }
                                        }

                                        // H9: this leg's peer is sending.
                                        last_rtp_received_ms.store(
                                            created_at.elapsed().as_millis() as u64,
                                            Ordering::Relaxed,
                                        );

                                        // Log packet reception at transport level (debug only)
                                        debug!(
                                        "Transport received packet with SSRC={:08x}, seq={}, ts={}",
                                        packet.header.ssrc,
                                        packet.header.sequence_number,
                                        packet.header.timestamp
                                    );

                                        // Debug: Log SSRC demultiplexing info
                                        debug!("SSRC demultiplexing: Forwarding packet with SSRC={:08x}, seq={}, payload size={} bytes",
                                           packet.header.ssrc, packet.header.sequence_number, packet.payload.len());

                                        // RFC 4733: PT 101 (by default) is `telephone-event` —
                                        // DTMF tones carried as RTP events rather than audio
                                        // samples. Decode the 4-byte body inline and emit a
                                        // typed `DtmfEvent` instead of a generic
                                        // `MediaReceived`, so the media layer doesn't have
                                        // to re-parse and doesn't try to feed the bytes to
                                        // a PCMU/PCMA/Opus decoder. Oversized payloads are
                                        // tolerated per RFC 4733's forward-compat clause
                                        // (read only first 4 bytes).
                                        if packet.header.payload_type
                                            == telephone_event_pt.load(Ordering::Relaxed)
                                            && packet.payload.len() >= 4
                                        {
                                            let p = &packet.payload[..4];
                                            let event = p[0];
                                            let byte1 = p[1];
                                            let end_of_event = (byte1 & 0b1000_0000) != 0;
                                            let volume = byte1 & 0b0011_1111;
                                            let duration = u16::from_be_bytes([p[2], p[3]]);

                                            // RFC 4733 §2.5.1.3 retransmit dedup. The
                                            // sender emits up to three identical E=1
                                            // frames sharing `(ssrc, rtp_timestamp)`.
                                            // Keyed by `(peer_addr, ssrc, ts)` so two
                                            // simultaneous DTMF streams from
                                            // different peers fire independently.
                                            // Inline retain prunes stale entries on
                                            // every fire — at one PT 101 frame per
                                            // ~20 ms per active tone, this stays
                                            // bounded.
                                            if end_of_event {
                                                let key = (
                                                    addr,
                                                    packet.header.ssrc,
                                                    packet.header.timestamp,
                                                );
                                                let now = Instant::now();
                                                dtmf_seen.retain(|_, seen_at| {
                                                    now.duration_since(*seen_at) < DTMF_DEDUP_TTL
                                                });
                                                if dtmf_seen.insert(key, now).is_some() {
                                                    // Retransmit: no new tone, but the
                                                    // packet still used a sequence number
                                                    // on the audio stream.
                                                    let _ =
                                                        event_tx.send(RtpEvent::DtmfRetransmit {
                                                            sequence_number: packet
                                                                .header
                                                                .sequence_number,
                                                            timestamp: packet.header.timestamp,
                                                            source: addr,
                                                            ssrc: packet.header.ssrc,
                                                        });
                                                    continue;
                                                }
                                            }

                                            let dtmf = RtpEvent::DtmfEvent {
                                                event,
                                                end_of_event,
                                                volume,
                                                duration,
                                                timestamp: packet.header.timestamp,
                                                source: addr,
                                                ssrc: packet.header.ssrc,
                                                sequence_number: packet.header.sequence_number,
                                            };
                                            if event_tx.receiver_count() > 0 {
                                                if let Err(e) = event_tx.send(dtmf) {
                                                    warn!("Failed to send DTMF event: {}", e);
                                                }
                                            } else {
                                                let _ = event_tx.send(dtmf);
                                            }
                                            continue;
                                        }

                                        ReceiveCounters::bump(&counters.rtp_delivered);
                                        // Create RTP event
                                        let event = RtpEvent::MediaReceived {
                                            payload_type: packet.header.payload_type,
                                            sequence_number: packet.header.sequence_number,
                                            timestamp: packet.header.timestamp,
                                            marker: packet.header.marker,
                                            payload: packet.payload.clone(), // Use the parsed payload
                                            padding_size: packet.padding_size,
                                            source: addr,
                                            ssrc: packet.header.ssrc, // Include the SSRC from the parsed packet
                                        };

                                        // Only log errors if there are receivers
                                        if event_tx.receiver_count() > 0 {
                                            if let Err(e) = event_tx.send(event) {
                                                warn!("Failed to send RTP event: {}", e);
                                            }
                                        } else {
                                            // Still send the event but ignore errors if no one is listening
                                            let _ = event_tx.send(event);
                                        }
                                    }
                                    Err(e) => {
                                        ReceiveCounters::bump(&counters.malformed_rtp);
                                        malformed_rtp_drop_count =
                                            malformed_rtp_drop_count.saturating_add(1);
                                        log_malformed_rtp_packet(
                                            rtp_diagnostics,
                                            malformed_rtp_drop_count,
                                            local_rtp_addr,
                                            addr,
                                            size,
                                            &e,
                                            Some(&buffer[..size]),
                                        );
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            error!("Error receiving packet: {}", e);

                            // Send error event
                            let err_event =
                                RtpEvent::Error(Error::Transport(format!("Socket error: {}", e)));
                            if event_tx.receiver_count() > 0 {
                                let _ = event_tx.send(err_event);
                            }

                            // Short delay before retrying
                            tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
                        }
                    }
                }
            },
        );

        // Store task handle
        let mut receiver_tasks = self.receiver_tasks.lock().await;
        receiver_tasks.push(rtp_receiver);

        drop(receiver_tasks);

        // If we have a separate RTCP socket, start that receiver too
        if let Some(rtcp_socket) = self.rtcp_socket.load_full() {
            let task = self.spawn_rtcp_receiver(rtcp_socket);
            *self.rtcp_receiver_task.lock() = Some(task);
        }

        info!("Started UDP transport receiver tasks");
        Ok(())
    }

    /// Receive loop for the separate RTCP socket.
    ///
    /// Symmetric RTCP (the RTCP counterpart of symmetric RTP): once inbound
    /// RTP has latched a source, a report from that stream's SSRC arriving
    /// from the same IP address (any IP when the policy allows IP changes)
    /// moves the RTCP destination to the report's source. A peer behind NAT
    /// whose RTCP leaves from a mapped port therefore gets its reports back
    /// through the mapping. The destination never moves onto the peer's RTP
    /// address, moves at most `1 + max_rebindings` times per signalled
    /// destination, and does not move at all with the policy disabled.
    /// Every datagram still goes to the session, which drops reports that
    /// are not from its peer.
    fn spawn_rtcp_receiver(&self, rtcp_socket: Arc<UdpSocket>) -> JoinHandle<()> {
        let event_tx = self.event_tx.clone();
        let active_state = self.active.clone();
        let srtp_recv = self.srtp_recv.clone();
        let secure_media_required = self.secure_media_required.clone();
        let rtcp_recv_buffer_size = self.config.buffer_config.rtcp_recv_buffer_size;
        let policy = self.symmetric_rtp_policy;
        let symmetric_rtp_latched = self.symmetric_rtp_latched.clone();
        let symmetric_rtp_generation = self.symmetric_rtp_generation.clone();
        let remote_rtp_addr = self.remote_rtp_addr.clone();
        let remote_rtcp_addr = self.remote_rtcp_addr.clone();
        let latched_rtp_ssrc = self.latched_rtp_ssrc.clone();
        let counters = self.receive_counters.clone();

        spawn_memory_tracked("rtp_core.udp_transport.rtcp_receiver_task", async move {
            let mut observed_generation = symmetric_rtp_generation.load(Ordering::Acquire);
            let mut rtcp_moves = 0_u8;
            loop {
                // Check if we should continue running
                if !active_state.load(Ordering::Acquire) {
                    break;
                }

                let mut buffer = vec![0u8; rtcp_recv_buffer_size];

                // Receive packet
                match rtcp_socket.recv_from(&mut buffer).await {
                    Ok((size, addr)) => {
                        ReceiveCounters::bump(&counters.rtcp_socket_datagrams);
                        let rtcp_data = if secure_media_required.load(Ordering::Acquire) {
                            let mut guard = srtp_recv.lock();
                            let Some(context) = guard.as_mut() else {
                                trace!("SRTCP is required but no receive context is installed; dropping packet");
                                continue;
                            };
                            match context.unprotect_rtcp(&buffer[..size]) {
                                Ok(plaintext) => plaintext,
                                Err(error) => {
                                    trace!("SRTCP unprotect failed; dropping packet: {error}");
                                    continue;
                                }
                            }
                        } else {
                            Bytes::copy_from_slice(&buffer[..size])
                        };

                        if policy.enabled {
                            let generation = symmetric_rtp_generation.load(Ordering::Acquire);
                            if generation != observed_generation {
                                observed_generation = generation;
                                rtcp_moves = 0;
                            }
                            let rtp_peer = remote_rtp_addr.load().as_deref().copied();
                            let sender_ssrc = rtcp_data
                                .get(4..8)
                                .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
                                .map(|bytes| u64::from(u32::from_be_bytes(bytes)));
                            let learn = remote_rtcp_addr.load().as_deref().copied() != Some(addr)
                                && symmetric_rtp_latched.load(Ordering::Acquire)
                                && sender_ssrc.is_some_and(|ssrc| {
                                    ssrc == latched_rtp_ssrc.load(Ordering::Acquire)
                                })
                                && rtp_peer.is_some_and(|peer| {
                                    peer != addr
                                        && (policy.allow_ip_change || peer.ip() == addr.ip())
                                })
                                && rtcp_moves <= policy.max_rebindings;
                            if learn {
                                rtcp_moves = rtcp_moves.saturating_add(1);
                                remote_rtcp_addr.store(Some(Arc::new(addr)));
                                debug!("Symmetric RTCP learned the peer's RTCP source");
                            }
                        }

                        let event = RtpEvent::RtcpReceived {
                            data: rtcp_data,
                            source: addr,
                        };
                        let _ = event_tx.send(event);
                    }
                    Err(e) => {
                        error!("Error receiving RTCP packet: {}", e);

                        // Send error event
                        let err_event =
                            RtpEvent::Error(Error::Transport(format!("RTCP socket error: {}", e)));
                        if event_tx.receiver_count() > 0 {
                            let _ = event_tx.send(err_event);
                        }

                        // Short delay before retrying
                        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;
                    }
                }
            }
        })
    }

    /// Whether RTCP currently travels on the RTP socket: the transport was
    /// built for RTP/RTCP multiplexing, multiplexing was negotiated later, or
    /// the separate RTCP socket was released.
    pub fn rtcp_mux(&self) -> bool {
        self.rtcp_mux.load(Ordering::Acquire)
    }

    /// Report whether RTP/RTCP multiplexing (RFC 5761) is negotiated.
    ///
    /// Only a transport that owns a separate RTCP socket changes behaviour:
    /// with `true` it sends and accepts RTCP on the RTP socket, with `false`
    /// it sends RTCP from the RTCP socket. A transport built for
    /// multiplexing ignores the call.
    pub fn set_rtcp_mux(&self, negotiated: bool) {
        if self.rtcp_socket.load().is_some() {
            self.rtcp_mux.store(negotiated, Ordering::Release);
        }
    }

    /// Close the separate RTCP socket and stop its receive task, switching
    /// RTCP to the RTP socket for good. Returns the address the socket was
    /// bound to, so a caller that reserved the port can hand it back; `None`
    /// when there was no separate socket. The socket is closed when this
    /// returns.
    pub async fn release_rtcp_socket(&self) -> Option<SocketAddr> {
        self.rtcp_mux.store(true, Ordering::Release);
        let socket = self.rtcp_socket.swap(None)?;
        let task = self.rtcp_receiver_task.lock().take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
        let local = socket.local_addr().ok();
        drop(socket);
        local
    }

    /// Local address of the separate RTCP socket, if one is open.
    pub fn local_rtcp_socket_addr(&self) -> Option<SocketAddr> {
        self.rtcp_socket
            .load()
            .as_deref()
            .and_then(|socket| socket.local_addr().ok())
    }

    /// Stop the receiver task
    pub async fn stop_receiver(&self) -> Result<()> {
        // Set inactive state
        self.active.store(false, Ordering::Release);

        let rtcp_task = self.rtcp_receiver_task.lock().take();
        if let Some(task) = rtcp_task {
            task.abort();
            let _ = task.await;
        }

        // Wait for receiver task to complete
        let mut receiver_tasks = self.receiver_tasks.lock().await;
        for task in receiver_tasks.drain(..) {
            task.abort();
            let _ = task.await;
        }

        Ok(())
    }

    /// Set the remote RTP address from signalling (the SDP default).
    ///
    /// While an ICE-nominated address is set
    /// ([`Self::set_ice_selected_rtp_addr`]) this only records `addr` as the
    /// SDP address: the nominated pair is the one connectivity checks
    /// proved, and the SDP default may be an address this endpoint cannot
    /// reach (a peer's private host address behind a NAT).
    pub async fn set_remote_rtp_addr(&self, addr: SocketAddr) {
        let _writer = self.destination_writer.lock();
        self.sdp_rtp_addr.store(Some(Arc::new(addr)));
        if self.ice_selected_rtp_addr.load().is_none() {
            // An unchanged signalled address (a re-INVITE that did not move
            // media) keeps the latch: reopening it would let the next
            // sender, whoever it is, take the stream over.
            if self.signalled_rtp_addr() == Some(addr)
                && self.symmetric_rtp_latched.load(Ordering::Acquire)
            {
                return;
            }
            self.retarget(addr);
        }
    }

    /// Name the IP addresses the signalling edge observed this peer at (the
    /// public address of its NAT, as seen on its REGISTER or INVITE). With
    /// the default [`InitialLatchPolicy`](super::symmetric::InitialLatchPolicy)
    /// a plain-RTP stream latches only to the signalled address or one of
    /// these; without them a privately-addressed peer falls back to
    /// first-sender latching. Takes effect for the next initial latch.
    pub fn set_trusted_source_ips(&self, ips: Vec<std::net::IpAddr>) {
        self.trusted_source_ips.store(Arc::new(ips));
    }

    /// Open this transport's initial plain-RTP latch to any source,
    /// whatever the [`InitialLatchPolicy`](super::symmetric::InitialLatchPolicy)
    /// says: for a peer that sends media from an address other than the
    /// one it signals. Takes effect for the next initial latch.
    pub fn set_initial_latch_any_source(&self, any_source: bool) {
        self.initial_latch_any_source
            .store(any_source, std::sync::atomic::Ordering::Relaxed);
    }

    /// The addresses given to [`Self::set_trusted_source_ips`].
    pub fn trusted_source_ips(&self) -> Vec<std::net::IpAddr> {
        self.trusted_source_ips.load().as_ref().clone()
    }

    /// Point RTP (and anything sharing its socket, such as DTLS) at the
    /// address ICE nominated, and keep it there across later SDP commits
    /// until [`Self::clear_ice_selected_rtp_addr`]. A later nomination
    /// replaces it.
    pub fn set_ice_selected_rtp_addr(&self, addr: SocketAddr) {
        let _writer = self.destination_writer.lock();
        self.ice_selected_rtp_addr.store(Some(Arc::new(addr)));
        self.retarget(addr);
        self.retarget_muxed_rtcp(addr);
    }

    /// Multiplexed RTCP shares the RTP destination (RFC 5761): keep it on
    /// the address media now goes to. RTCP on a separate socket keeps its
    /// own (signalled) destination.
    fn retarget_muxed_rtcp(&self, addr: SocketAddr) {
        let separate = !self.rtcp_mux.load(Ordering::Acquire) && self.rtcp_socket.load().is_some();
        if !separate {
            self.remote_rtcp_addr.store(Some(Arc::new(addr)));
        }
    }

    /// Forget the ICE-nominated address (the session's ICE agent stopped:
    /// the peer declined ICE or the answer was ice-mismatched) and return
    /// to the SDP address, if one was signalled.
    pub fn clear_ice_selected_rtp_addr(&self) {
        let _writer = self.destination_writer.lock();
        if self.ice_selected_rtp_addr.swap(None).is_none() {
            return;
        }
        if let Some(sdp) = self.sdp_rtp_addr.load().as_deref().copied() {
            self.retarget(sdp);
            self.retarget_muxed_rtcp(sdp);
        }
    }

    /// Say whether ICE governs this session. While it does, DTLS datagrams
    /// are taken only from the ICE-nominated address, and dropped until one
    /// is nominated. (With a nominated address set they are taken only from
    /// it whether or not this is set.)
    #[cfg(feature = "dtls-webrtc")]
    pub fn set_dtls_ice_only(&self, ice_only: bool) {
        self.dtls_ice_only.store(ice_only, Ordering::Release);
    }

    /// Set the payload type the peer sends RFC 4733 telephone-events with
    /// (the one its SDP mapped to `telephone-event`). Default
    /// [`DEFAULT_TELEPHONE_EVENT_PAYLOAD_TYPE`].
    pub fn set_telephone_event_payload_type(&self, payload_type: u8) {
        self.telephone_event_pt
            .store(payload_type, Ordering::Relaxed);
    }

    /// The payload type treated as RFC 4733 telephone-event on this leg.
    /// When the leg negotiated none ([`Self::telephone_event`] is `None`)
    /// this is a value no RTP packet carries.
    pub fn telephone_event_payload_type(&self) -> u8 {
        self.telephone_event_pt.load(Ordering::Relaxed)
    }

    /// M5: set the telephone-event mapping this leg negotiated, or `None`
    /// when its SDP agreed none. With `None` no received packet is read as
    /// a telephone-event (the payload type is then just an unnegotiated
    /// one) and the sender has nothing to send events on.
    pub fn set_telephone_event(&self, format: Option<TelephoneEventFormat>) {
        match format {
            Some(format) => {
                self.telephone_event_clock_rate
                    .store(format.clock_rate.max(1), Ordering::Relaxed);
                self.telephone_event_pt
                    .store(format.payload_type & 0x7F, Ordering::Relaxed);
            }
            None => self
                .telephone_event_pt
                .store(NO_TELEPHONE_EVENT, Ordering::Relaxed),
        }
    }

    /// M5: the telephone-event mapping of this leg; `None` when its SDP
    /// agreed none. A leg nobody configured has the default
    /// (`101 telephone-event/8000`).
    pub fn telephone_event(&self) -> Option<TelephoneEventFormat> {
        let payload_type = self.telephone_event_pt.load(Ordering::Relaxed);
        (payload_type != NO_TELEPHONE_EVENT).then(|| TelephoneEventFormat {
            payload_type,
            clock_rate: self.telephone_event_clock_rate.load(Ordering::Relaxed),
        })
    }

    /// H9: how long the peer has sent no RTP: the time since the last RTP
    /// packet accepted from it (audio or telephone-event; RTCP, STUN and
    /// DTLS do not count), or since the transport was made when none ever
    /// arrived. A peer on hold may legitimately send nothing, so the caller
    /// decides whether silence means the call is dead.
    pub fn rtp_silent_for(&self) -> Duration {
        let since_start = self.created_at.elapsed();
        match self.last_rtp_received_ms.load(Ordering::Relaxed) {
            u64::MAX => since_start,
            last => since_start.saturating_sub(Duration::from_millis(last)),
        }
    }

    /// Whether any RTP packet from the peer was accepted yet.
    pub fn rtp_ever_received(&self) -> bool {
        self.last_rtp_received_ms.load(Ordering::Relaxed) != u64::MAX
    }

    /// The address ICE nominated, while it governs the destination.
    pub fn ice_selected_rtp_addr(&self) -> Option<SocketAddr> {
        self.ice_selected_rtp_addr.load().as_deref().copied()
    }

    /// The peer's SDP default address, as last signalled, whether or not
    /// media is sent there.
    pub fn sdp_rtp_addr(&self) -> Option<SocketAddr> {
        self.sdp_rtp_addr.load().as_deref().copied()
    }

    /// DTLS datagrams that arrived before the first DTLS handshake started
    /// listening on this transport (they are dropped; a DTLS client
    /// retransmits). `None` until a handshake has started.
    pub fn dtls_datagrams_before_handshake(&self) -> Option<u64> {
        match self.dtls_before_handshake.load(Ordering::Relaxed) {
            u64::MAX => None,
            count => Some(count),
        }
    }

    fn retarget(&self, addr: SocketAddr) {
        self.symmetric_rtp_latched.store(false, Ordering::Release);
        self.signalled_rtp_addr
            .store(Some(Arc::new((addr, Instant::now()))));
        self.remote_rtp_addr.store(Some(Arc::new(addr)));
        self.symmetric_rtp_generation.fetch_add(1, Ordering::AcqRel);
    }

    /// Set the remote RTCP address
    pub async fn set_remote_rtcp_addr(&self, addr: SocketAddr) {
        self.remote_rtcp_addr.store(Some(Arc::new(addr)));
    }

    /// The current (signalled or latched) remote RTP address, without
    /// awaiting; the load is atomic.
    pub(crate) fn current_remote_rtp_addr(&self) -> Option<SocketAddr> {
        self.remote_rtp_addr.load().as_deref().copied()
    }

    /// Set the remote RTCP address without awaiting; the store is atomic.
    pub(crate) fn store_remote_rtcp_addr(&self, addr: SocketAddr) {
        self.remote_rtcp_addr.store(Some(Arc::new(addr)));
    }

    /// Get the remote RTP address
    pub async fn remote_rtp_addr(&self) -> Option<SocketAddr> {
        self.remote_rtp_addr.load().as_deref().copied()
    }

    /// Build a [`Conn`](webrtc_util::conn::Conn) adapter for running a
    /// DTLS-SRTP handshake over this transport's RTP socket, sharing the
    /// port with RTP/RTCP. [`Self::set_remote_rtp_addr`] must be called
    /// first — the adapter needs a fixed peer to send handshake bytes to.
    ///
    /// From this point on, incoming datagrams the receive loop classifies
    /// as DTLS (RFC 7983) are routed to the returned adapter instead of
    /// being dropped. Only one handshake can be in flight at a time per
    /// transport; calling this again replaces the previous channel.
    #[cfg(feature = "dtls-webrtc")]
    pub fn dtls_conn_adapter(
        &self,
    ) -> Result<Arc<crate::transport::dtls_bridge::DtlsUdpConnAdapter>> {
        let _remote = self
            .remote_rtp_addr
            .load()
            .as_deref()
            .copied()
            .ok_or_else(|| {
                crate::error::Error::Transport(
                    "remote RTP address must be set before starting a DTLS handshake".to_string(),
                )
            })?;

        let (tx, rx) = mpsc::channel(64);
        *self.dtls_tx.lock() = Some(tx);
        // A handshake that replaces an established association (the peer
        // re-handshakes, or a re-offer changed the certificate) takes DTLS
        // only from the peer media is sent to.
        let replacing = self.dtls_established.swap(false, Ordering::AcqRel);
        self.dtls_peer_only.store(replacing, Ordering::Release);
        let _ = self.dtls_before_handshake.compare_exchange(
            u64::MAX,
            self.receive_counters.dtls_dropped.load(Ordering::Relaxed),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );

        Ok(Arc::new(
            crate::transport::dtls_bridge::DtlsUdpConnAdapter::new(
                self.rtp_socket.clone(),
                Arc::clone(&self.remote_rtp_addr),
                rx,
            ),
        ))
    }

    /// Record that the handshake started by [`Self::dtls_conn_adapter`]
    /// completed. From now on a ClientHello is a new handshake by the peer
    /// and is reported through [`Self::subscribe_dtls_client_hello`].
    #[cfg(feature = "dtls-webrtc")]
    pub fn mark_dtls_established(&self) {
        self.dtls_established.store(true, Ordering::Release);
    }

    /// Watch the count of ClientHellos received on an established
    /// association. The receiver errors once the transport is gone.
    #[cfg(feature = "dtls-webrtc")]
    pub fn subscribe_dtls_client_hello(&self) -> tokio::sync::watch::Receiver<u64> {
        self.dtls_client_hello.subscribe()
    }

    /// Get the remote RTCP address
    pub async fn remote_rtcp_addr(&self) -> Option<SocketAddr> {
        self.remote_rtcp_addr.load().as_deref().copied()
    }

    /// Aggregate-only symmetric-RTP diagnostics. Peer addresses and SSRCs are
    /// intentionally omitted.
    pub fn symmetric_rtp_diagnostics(&self) -> SymmetricRtpDiagnostics {
        self.symmetric_rtp_counters.snapshot()
    }

    /// What the receive loop did with every datagram it read so far.
    pub fn receive_diagnostics(&self) -> TransportReceiveDiagnostics {
        self.receive_counters.snapshot()
    }

    /// The peer's signalled RTP address (SDP or ICE), never a learned one.
    pub fn signalled_rtp_addr(&self) -> Option<SocketAddr> {
        self.signalled_rtp_addr
            .load()
            .as_deref()
            .map(|(addr, _)| *addr)
    }

    /// Whether this transport only accepts and sends SRTP.
    pub fn is_secure_media_required(&self) -> bool {
        self.secure_media_required.load(Ordering::Acquire)
    }

    /// Whether the receive loop is still running.
    pub fn is_receiving(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    /// Deliver packets of these payload types on
    /// [`Self::subscribe_extra_media`] instead of to the session. Replaces
    /// the previous set; an empty slice ends the diversion. Payload types
    /// above 127 do not exist and are ignored.
    pub fn set_extra_payload_types(&self, payload_types: &[u8]) {
        let mut words = [0_u64; 2];
        for payload_type in payload_types.iter().copied().filter(|pt| *pt < 128) {
            words[usize::from(payload_type / 64)] |= 1 << (payload_type % 64);
        }
        for (slot, word) in self.extra_payload_types.iter().zip(words) {
            slot.store(word, Ordering::Release);
        }
    }

    /// Packets of the payload types set with
    /// [`Self::set_extra_payload_types`], exactly as received. Only packets
    /// that came through the SRTP receive context, from the source the
    /// session's own stream is latched to (before it has latched: from the
    /// signalled or ICE-selected address), are delivered; the rest are
    /// dropped. Extra media never moves that latch. A subscriber that falls behind loses the
    /// oldest packets (`RecvError::Lagged`).
    pub fn subscribe_extra_media(&self) -> broadcast::Receiver<ExtraMediaPacket> {
        self.extra_media_tx.subscribe()
    }

    /// Subscribe to transport events
    pub fn subscribe(&self) -> broadcast::Receiver<RtpEvent> {
        self.event_tx.subscribe()
    }

    /// Get a clone of the raw RTP socket.
    ///
    /// This low-level interoperability escape is not security-aware: direct
    /// `UdpSocket` reads and writes bypass this transport's SRTP policy,
    /// authentication, replay handling, and event pipeline. Possession of this
    /// handle must never be treated as evidence of a secure media path.
    pub fn get_socket(&self) -> Arc<UdpSocket> {
        self.rtp_socket.clone()
    }

    /// Get the separate raw RTCP socket, when RTCP mux is disabled.
    pub(crate) fn get_rtcp_socket(&self) -> Option<Arc<UdpSocket>> {
        self.rtcp_socket.load_full()
    }

    /// Install per-direction SRTP contexts (RFC 4568 §6.1, RFC 3711).
    ///
    /// `send` protects outbound RTP and RTCP. `recv` authenticates and
    /// unprotects inbound RTP and RTCP. The latch is set before validation so
    /// a rejected installation can never leave a plaintext fallback open.
    ///
    /// Calling this method irreversibly requires secure media, even when
    /// validation fails, so ignoring its error cannot downgrade subsequent
    /// traffic to plaintext. Only enabled contexts using one of the four exact
    /// reviewed AES-CM/HMAC suites are installed. A successful second call
    /// replaces the contexts (used today only in tests; mid-call rekeying is
    /// out of scope for this step).
    pub async fn set_srtp_contexts(
        &self,
        send: crate::srtp::SrtpContext,
        recv: crate::srtp::SrtpContext,
    ) -> Result<()> {
        let _rollback = self.replace_srtp_contexts(send, recv).await?;
        Ok(())
    }

    /// Install a validated directional pair and return move-only authority to
    /// restore the immediately preceding pair. This is used across a SIP
    /// zero-wire commit boundary; dropping the token commits the replacement.
    pub async fn replace_srtp_contexts(
        &self,
        send: crate::srtp::SrtpContext,
        recv: crate::srtp::SrtpContext,
    ) -> Result<SrtpContextRollback> {
        let _update_guard = self.srtp_context_update.lock();
        // Latch before inspecting caller-provided contexts. A rejected
        // installation must fail closed even when its error is ignored; the
        // exact rollback token may restore the previous policy only after a
        // fully validated pair has actually been installed.
        let previous_secure_media_required =
            self.secure_media_required.swap(true, Ordering::AcqRel);
        if let Err(error) = send
            .validate_for_secure_transport()
            .and_then(|()| recv.validate_for_secure_transport())
        {
            // A rejected secure-media installation is itself a newer policy
            // decision. Retire any earlier rollback token so it cannot later
            // reopen the plaintext path by restoring an older latch value.
            let current_generation = self.srtp_context_generation.load(Ordering::Acquire);
            self.srtp_context_generation
                .store(current_generation.saturating_add(1), Ordering::Release);
            return Err(error);
        }
        let (previous_send, previous_recv, installed_generation) = {
            let mut send_guard = self.srtp_send.lock();
            let mut recv_guard = self.srtp_recv.lock();
            let current_generation = self.srtp_context_generation.load(Ordering::Acquire);
            if current_generation.checked_add(2).is_none() {
                // As with validation failure, an exhausted replacement must
                // invalidate older rollback authority while remaining
                // permanently fail closed.
                self.srtp_context_generation
                    .store(current_generation.saturating_add(1), Ordering::Release);
                return Err(Error::InvalidState(
                    "SRTP context generation exhausted".to_string(),
                ));
            }
            let installed_generation = current_generation + 1;
            let previous_send = std::mem::replace(&mut *send_guard, Some(send));
            let previous_recv = std::mem::replace(&mut *recv_guard, Some(recv));
            self.srtp_context_generation
                .store(installed_generation, Ordering::Release);
            (previous_send, previous_recv, installed_generation)
        };
        if srtp_diagnostics_enabled() {
            info!(
                "SRTP_DIAG contexts_installed local={:?}",
                self.rtp_socket.local_addr().ok()
            );
        }
        Ok(SrtpContextRollback {
            previous_send,
            previous_recv,
            previous_secure_media_required,
            installed_generation,
        })
    }

    /// Consume an exact replacement token and restore its former contexts.
    /// A later replacement invalidates the token instead of allowing stale
    /// rollback to overwrite newer keys.
    pub async fn rollback_srtp_contexts(&self, rollback: SrtpContextRollback) -> Result<()> {
        let _update_guard = self.srtp_context_update.lock();
        let mut send_guard = self.srtp_send.lock();
        let mut recv_guard = self.srtp_recv.lock();
        if self.srtp_context_generation.load(Ordering::Acquire) != rollback.installed_generation {
            return Err(Error::InvalidState(
                "SRTP rollback token was superseded by a later context replacement".to_string(),
            ));
        }
        let retired_generation = rollback
            .installed_generation
            .checked_add(1)
            .ok_or_else(|| Error::InvalidState("SRTP context generation exhausted".to_string()))?;
        *send_guard = rollback.previous_send;
        *recv_guard = rollback.previous_recv;
        self.srtp_context_generation
            .store(retired_generation, Ordering::Release);
        self.secure_media_required
            .store(rollback.previous_secure_media_required, Ordering::Release);
        Ok(())
    }

    /// Whether valid, enabled SRTP contexts are installed in both directions.
    /// This remains false for a secure-media policy latch without ready
    /// contexts, including after a rejected installation attempt.
    pub async fn srtp_enabled(&self) -> bool {
        if !self.secure_media_required.load(Ordering::Acquire) {
            return false;
        }
        self.srtp_send
            .lock()
            .as_ref()
            .is_some_and(|context| context.validate_for_secure_transport().is_ok())
            && self
                .srtp_recv
                .lock()
                .as_ref()
                .is_some_and(|context| context.validate_for_secure_transport().is_ok())
    }

    /// Irreversibly require authenticated RTP and RTCP on this transport.
    ///
    /// DTLS-SRTP callers use this before starting the handshake so media
    /// cannot leak as plaintext while key agreement is still in flight.
    pub fn require_secure_media(&self) {
        self.secure_media_required.store(true, Ordering::Release);
    }

    pub(crate) fn require_srtp(&self) {
        self.require_secure_media();
    }

    /// Send one STUN datagram on the RTP socket.
    ///
    /// ICE checks share the media port and sit *below* SRTP, so this is the
    /// one legitimate plaintext send on a secured transport. The payload
    /// must actually classify as STUN — the check is what keeps the
    /// irreversible secure-media latch meaningful: this door only fits
    /// packets SRTP was never going to cover.
    ///
    /// # Errors
    ///
    /// Refuses payloads that do not classify as STUN, and surfaces socket
    /// errors.
    pub async fn send_stun_bytes(&self, payload: &[u8], destination: SocketAddr) -> Result<()> {
        if classify_rtp_mux_packet(payload) != RtpMuxPacketClass::Stun {
            return Err(Error::InvalidPacket(
                "send_stun_bytes only accepts STUN datagrams".to_string(),
            ));
        }
        self.rtp_socket
            .send_to(payload, destination)
            .await
            .map_err(|error| Error::Transport(format!("stun send failed: {error}")))?;
        Ok(())
    }

    /// Send bytes that have already passed the transport's SRTP protection
    /// path. This is crate-internal so public raw-byte callers cannot bypass
    /// the irreversible secure-media requirement.
    pub(crate) async fn send_protected_rtp_bytes(
        &self,
        bytes: &[u8],
        dest: SocketAddr,
    ) -> Result<()> {
        if !self.secure_media_required.load(Ordering::Acquire) {
            return Err(Error::InvalidState(
                "protected RTP wire send requires secure media mode".to_string(),
            ));
        }
        self.send_rtp_wire_bytes_unchecked(bytes, dest).await
    }

    /// Send an already protected SRTCP datagram from a crate-owned security
    /// wrapper. Public raw-byte callers cannot reach this bypass.
    pub(crate) async fn send_protected_rtcp_bytes(
        &self,
        bytes: &[u8],
        dest: SocketAddr,
    ) -> Result<()> {
        if !self.secure_media_required.load(Ordering::Acquire) {
            return Err(Error::InvalidState(
                "protected SRTCP wire send requires secure media mode".to_string(),
            ));
        }
        self.send_rtcp_wire_bytes_unchecked(bytes, dest).await
    }

    /// Lowest-level RTP datagram write. All public and crate-internal callers
    /// must enforce their security policy before reaching this helper.
    async fn send_rtp_wire_bytes_unchecked(&self, bytes: &[u8], dest: SocketAddr) -> Result<()> {
        if self.config.symmetric_rtp && !self.symmetric_rtp_latched.load(Ordering::Acquire) {
            // Seed the pre-latch target for callers that send before media is
            // received. Once a validated inbound tuple is latched, outbound
            // calls must not restore a stale SDP destination.
            self.remote_rtp_addr.store(Some(Arc::new(dest)));
        }

        let sent_bytes = self
            .rtp_socket
            .send_to(bytes, dest)
            .await
            .map_err(|e| Error::Transport(format!("Failed to send RTP packet: {}", e)))?;

        debug!("UDP send_to sent {} bytes to {}", sent_bytes, dest);
        Ok(())
    }

    async fn send_rtcp_wire_bytes_unchecked(&self, bytes: &[u8], dest: SocketAddr) -> Result<()> {
        if self.config.symmetric_rtp && !self.symmetric_rtp_latched.load(Ordering::Acquire) {
            self.remote_rtcp_addr.store(Some(Arc::new(dest)));
        }
        let rtcp_socket = if self.rtcp_mux.load(Ordering::Acquire) {
            None
        } else {
            self.rtcp_socket.load_full()
        };
        rtcp_socket
            .as_deref()
            .unwrap_or(&self.rtp_socket)
            .send_to(bytes, dest)
            .await
            .map_err(|e| Error::Transport(format!("Failed to send RTCP packet: {}", e)))?;
        Ok(())
    }

    /// Send an RTP packet using caller-provided scratch storage for
    /// serialization. Plain RTP writes directly into the scratch buffer;
    /// SRTP keeps crypto-owned output semantics but combines protected
    /// packet bytes and auth tag in one reusable buffer.
    pub async fn send_rtp_with_buffer(
        &self,
        packet: &RtpPacket,
        dest: SocketAddr,
        buffer: &mut BytesMut,
    ) -> Result<()> {
        let protected = {
            let mut srtp_guard = self.srtp_send.lock();
            if let Some(ctx) = srtp_guard.as_mut() {
                Some(ctx.protect(packet)?)
            } else {
                None
            }
        };

        if let Some(protected) = protected {
            let data = protected.serialize_into(buffer)?;
            self.send_rtp_wire_bytes_unchecked(&data, dest).await
        } else if self.secure_media_required.load(Ordering::Acquire) {
            Err(Error::InvalidState(
                "SRTP is required but no send context is installed".to_string(),
            ))
        } else {
            buffer.clear();
            let data = packet.serialize_into(buffer)?;
            self.send_rtp_wire_bytes_unchecked(&data, dest).await
        }
    }
}

#[async_trait]
impl RtpTransport for UdpRtpTransport {
    async fn send_stun_bytes(&self, payload: &[u8], destination: SocketAddr) -> Result<()> {
        UdpRtpTransport::send_stun_bytes(self, payload, destination).await
    }

    fn local_rtp_addr(&self) -> Result<SocketAddr> {
        self.rtp_socket
            .local_addr()
            .map_err(|e| Error::Transport(format!("Failed to get local RTP address: {}", e)))
    }

    /// Get the local RTCP address
    /// The bound RTCP socket's address while one is open; otherwise the
    /// configured `local_rtcp_addr`, as before separate sockets could close.
    fn local_rtcp_addr(&self) -> Result<Option<SocketAddr>> {
        Ok(self
            .local_rtcp_socket_addr()
            .or(self.config.local_rtcp_addr))
    }

    async fn send_rtp(&self, packet: &RtpPacket, dest: SocketAddr) -> Result<()> {
        let mut buffer = BytesMut::with_capacity(packet.size() + 16);
        self.send_rtp_with_buffer(packet, dest, &mut buffer).await
    }

    async fn send_rtp_bytes(&self, bytes: &[u8], dest: SocketAddr) -> Result<()> {
        if self.secure_media_required.load(Ordering::Acquire) {
            return Err(Error::InvalidState(
                "raw RTP bytes cannot bypass a secure-media transport".to_string(),
            ));
        }
        self.send_rtp_wire_bytes_unchecked(bytes, dest).await
    }

    async fn send_rtcp(&self, packet: &RtcpPacket, dest: SocketAddr) -> Result<()> {
        // Serialize the packet
        let data = packet.serialize()?;

        // Send the serialized bytes
        self.send_rtcp_bytes(&data, dest).await
    }

    async fn send_rtcp_bytes(&self, bytes: &[u8], dest: SocketAddr) -> Result<()> {
        if self.secure_media_required.load(Ordering::Acquire) {
            let protected = {
                let mut guard = self.srtp_send.lock();
                let context = guard.as_mut().ok_or_else(|| {
                    Error::InvalidState(
                        "SRTCP is required but no send context is installed".to_string(),
                    )
                })?;
                context.protect_rtcp(bytes)?
            };
            return self.send_rtcp_wire_bytes_unchecked(&protected, dest).await;
        }
        self.send_rtcp_wire_bytes_unchecked(bytes, dest).await
    }

    async fn receive_packet(&self, buffer: &mut [u8]) -> Result<(usize, SocketAddr)> {
        // Receive data from the RTP socket
        let (size, addr) = self
            .rtp_socket
            .recv_from(buffer)
            .await
            .map_err(|e| Error::Transport(format!("Failed to receive packet: {}", e)))?;

        if !self.secure_media_required.load(Ordering::Acquire) {
            return Ok((size, addr));
        }

        let plaintext = {
            let mut guard = self.srtp_recv.lock();
            let context = guard.as_mut().ok_or_else(|| {
                Error::InvalidState(
                    "secure media is required but no receive context is installed".to_string(),
                )
            })?;
            match classify_rtp_mux_packet(&buffer[..size]) {
                RtpMuxPacketClass::Rtcp => context.unprotect_rtcp(&buffer[..size])?,
                RtpMuxPacketClass::Rtp => context.unprotect(&buffer[..size])?.serialize()?,
                RtpMuxPacketClass::Stun => {
                    // ICE sits below SRTP: connectivity checks are never
                    // SRTP-wrapped, so a STUN datagram on a secured socket
                    // is forwarded to the agent, not treated as an attack.
                    drop(guard);
                    let _ = self.event_tx.send(RtpEvent::StunPacket {
                        local: self.local_rtp_addr()?,
                        source: addr,
                        payload: Bytes::copy_from_slice(&buffer[..size]),
                    });
                    return Err(Error::InvalidState(
                        "stun datagram forwarded; no media packet".to_string(),
                    ));
                }
                class => {
                    return Err(Error::InvalidPacket(format!(
                        "secure media receive rejected {} datagram",
                        class.as_str()
                    )))
                }
            }
        };
        if plaintext.len() > buffer.len() {
            return Err(Error::BufferTooSmall {
                required: plaintext.len(),
                available: buffer.len(),
            });
        }
        buffer[..plaintext.len()].copy_from_slice(&plaintext);
        Ok((plaintext.len(), addr))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn subscribe(&self) -> broadcast::Receiver<RtpEvent> {
        self.event_tx.subscribe()
    }

    async fn close(&self) -> Result<()> {
        // Stop the receiver task
        self.stop_receiver().await?;

        // If we used the port allocator, release the ports
        if self.config.use_port_allocator
            && self
                .allocator_release_started
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            if let Some(session_id) = &self.config.session_id {
                // Get the global allocator
                let allocator = GlobalPortAllocator::instance().await;

                // Release all ports associated with this session
                if let Err(e) = allocator.release_session(session_id).await {
                    warn!("Failed to release ports for session {}: {}", session_id, e);
                } else {
                    debug!("Released all ports for session {}", session_id);
                }
            }
        }

        // UDP sockets don't need explicit closing
        Ok(())
    }
}

impl Drop for UdpRtpTransport {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
        if let Ok(mut tasks) = self.receiver_tasks.try_lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }
        if let Some(task) = self.rtcp_receiver_task.get_mut().take() {
            task.abort();
        }

        if self.config.use_port_allocator
            && self
                .allocator_release_started
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            if let (Some(session_id), Ok(runtime)) = (
                self.config.session_id.clone(),
                tokio::runtime::Handle::try_current(),
            ) {
                runtime.spawn(async move {
                    let allocator = GlobalPortAllocator::instance().await;
                    let _ = allocator.release_session(&session_id).await;
                });
            }
        }
    }
}

/// Determine if a packet is RTCP according to RFC 5761
///
/// RFC 5761 specifies that RTP/RTCP multiplexing uses the following rules to
/// distinguish RTCP from RTP packets:
///
/// 1. Packets with payload types in the range 64-95 could be either RTP or RTCP.
/// 2. The complete RTCP packet-type range 192-223 is reserved from RTP
///    payload-type assignment on a muxed session, including packet types this
///    crate does not interpret yet.
/// 3. All other packets in the range 64-95 are RTP.
/// 4. All packets with payload types in the range 0-63 and 96-127 are RTP.
///
/// See RFC 5761 section 4 for more details.
pub(crate) fn is_rtcp_packet(buffer: &[u8]) -> bool {
    if buffer.len() < 2 {
        return false;
    }

    let first_byte = buffer[0];
    let second_byte = buffer[1];

    let version = (first_byte >> 6) & 0x03;
    // For RTP, payload type is in the lower 7 bits of the second byte
    // For RTCP, packet type is the full second byte value

    // RFC 5761 section 4 reserves the full 192-223 range for RTCP demux.
    if version == 2 && (192..=223).contains(&second_byte) {
        debug!(
            "Identified RTCP packet: version={}, PT={}",
            version, second_byte
        );
        return true;
    }

    // Second check: For ambiguous range (64-95), we need to do additional checks
    let rtp_payload_type = second_byte & 0x7F; // Strip marker bit
    if version == 2 && (rtp_payload_type >= 64 && rtp_payload_type <= 95) {
        // Additional checks could be implemented here
        // For example, checking packet structure specific to RTCP

        // For now, we'll conservatively treat this as RTP
        debug!(
            "Ambiguous packet in PT range 64-95: {}, treating as RTP",
            rtp_payload_type
        );
        return false;
    }

    // If neither condition is met, it's an RTP packet
    debug!(
        "Identified as RTP packet: version={}, PT={}",
        version, rtp_payload_type
    );
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::RtpHeader;
    use bytes::Bytes;

    #[test]
    fn classify_rtp_mux_packet_demuxes_known_ranges() {
        let rtp = RtpPacket::new(
            RtpHeader::new(0, 1, 160, 0x1122_3344),
            Bytes::from_static(b"payload"),
        )
        .serialize()
        .expect("rtp serializes");
        assert_eq!(classify_rtp_mux_packet(&rtp), RtpMuxPacketClass::Rtp);

        let rtcp_sr = [
            0x80, 200, 0x00, 0x06, 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(classify_rtp_mux_packet(&rtcp_sr), RtpMuxPacketClass::Rtcp);

        let rtcp_rr = [0x80, 201, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44];
        assert_eq!(classify_rtp_mux_packet(&rtcp_rr), RtpMuxPacketClass::Rtcp);

        let stun_binding = [
            0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(
            classify_rtp_mux_packet(&stun_binding),
            RtpMuxPacketClass::Stun
        );

        assert_eq!(
            classify_rtp_mux_packet(&[22, 0xfe, 0xfd, 0, 0]),
            RtpMuxPacketClass::Dtls
        );
        assert_eq!(
            classify_rtp_mux_packet(&[0x10, 0, 0, 0]),
            RtpMuxPacketClass::Zrtp
        );
        assert_eq!(
            classify_rtp_mux_packet(&[0x40, 0, 0, 0]),
            RtpMuxPacketClass::TurnChannelData
        );
        assert_eq!(
            classify_rtp_mux_packet(&[0x80]),
            RtpMuxPacketClass::TooSmall
        );
        assert_eq!(
            classify_rtp_mux_packet(&[0x50, 0]),
            RtpMuxPacketClass::UnknownReserved
        );
    }

    #[test]
    fn classify_ascii_sip_methods_as_non_rtp() {
        for method in [
            b"INVITE sip:bob@example.com SIP/2.0\r\n".as_slice(),
            b"ACK sip:bob@example.com SIP/2.0\r\n".as_slice(),
            b"BYE sip:bob@example.com SIP/2.0\r\n".as_slice(),
        ] {
            assert_eq!(
                classify_rtp_mux_packet(method),
                RtpMuxPacketClass::TurnChannelData,
                "ASCII SIP methods begin in the RFC 7983 TURN ChannelData range and must not be parsed as RTP"
            );
        }
    }

    #[tokio::test]
    async fn test_udp_transport_creation() {
        let config = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: Some("127.0.0.1:0".parse().unwrap()),
            symmetric_rtp: true,
            rtcp_mux: false, // Disable RTCP-MUX for this test
            session_id: Some("test_creation".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };

        let transport = UdpRtpTransport::new(config).await;
        assert!(transport.is_ok());

        let transport = transport.unwrap();
        let rtp_addr = transport.local_rtp_addr().unwrap();

        // For non-muxed connections, we should get assigned a real RTCP socket
        assert_ne!(rtp_addr.port(), 0);
        assert!(
            transport.rtcp_socket.load().is_some(),
            "RTCP socket should exist when rtcp_mux is false"
        );

        // Check the actual RTCP socket address, not just the config value
        if let Some(rtcp_socket) = transport.rtcp_socket.load_full() {
            let rtcp_addr = rtcp_socket.local_addr().unwrap();
            assert_ne!(rtcp_addr.port(), 0);
            assert_ne!(rtp_addr.port(), rtcp_addr.port());
        }
    }

    #[tokio::test]
    async fn test_udp_transport_with_rtcp_mux() {
        let config = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: Some("127.0.0.1:0".parse().unwrap()), // This should be ignored
            symmetric_rtp: true,
            rtcp_mux: true, // Enable RTCP-MUX
            session_id: Some("test_rtcp_mux".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };

        let transport = UdpRtpTransport::new(config).await;
        assert!(transport.is_ok());

        let transport = transport.unwrap();
        let rtp_addr = transport.local_rtp_addr().unwrap();

        assert_ne!(rtp_addr.port(), 0, "RTP port should not be 0");

        // With RTCP-MUX, no separate RTCP socket should be created
        assert!(
            transport.rtcp_socket.load().is_none(),
            "RTCP socket should be None with rtcp_mux enabled"
        );

        // The config should retain the original RTCP address - it doesn't matter
        // what this is with RTCP-MUX as it's not used
        let rtcp_addr_option = transport.local_rtcp_addr().unwrap();
        assert!(
            rtcp_addr_option.is_some(),
            "RTCP address should be available in the config"
        );
    }

    #[tokio::test]
    async fn test_rtcp_packet_detection() {
        // Test RTCP detection with SR packet (PT=200)
        let mut sr_packet = vec![0x80, 200, 0, 0]; // Version=2, PT=200 (SR)
        sr_packet.extend_from_slice(&[0; 24]); // Add some dummy data
        assert!(is_rtcp_packet(&sr_packet));

        // Test RTCP detection with RR packet (PT=201)
        let mut rr_packet = vec![0x80, 201, 0, 0]; // Version=2, PT=201 (RR)
        rr_packet.extend_from_slice(&[0; 24]); // Add some dummy data
        assert!(is_rtcp_packet(&rr_packet));

        // Test RTCP detection with SDES packet (PT=202)
        let mut sdes_packet = vec![0x80, 202, 0, 0]; // Version=2, PT=202 (SDES)
        sdes_packet.extend_from_slice(&[0; 24]); // Add some dummy data
        assert!(is_rtcp_packet(&sdes_packet));

        // Test RTCP detection with BYE packet (PT=203)
        let mut bye_packet = vec![0x80, 203, 0, 0]; // Version=2, PT=203 (BYE)
        bye_packet.extend_from_slice(&[0; 24]); // Add some dummy data
        assert!(is_rtcp_packet(&bye_packet));

        // Test RTCP detection with APP packet (PT=204)
        let mut app_packet = vec![0x80, 204, 0, 0]; // Version=2, PT=204 (APP)
        app_packet.extend_from_slice(&[0; 24]); // Add some dummy data
        assert!(is_rtcp_packet(&app_packet));

        // Unknown RTCP types in the RFC 5761 reserved range must still route
        // through the tolerant RTCP/SRTCP parser.
        assert!(is_rtcp_packet(&[0x80, 192, 0, 1, 0, 0, 0, 1]));
        assert!(is_rtcp_packet(&[0x80, 208, 0, 1, 0, 0, 0, 1]));
        assert!(is_rtcp_packet(&[0x80, 223, 0, 1, 0, 0, 0, 1]));

        // Test regular RTP packet (PT=0)
        let mut rtp_packet = vec![0x80, 0, 0, 0]; // Version=2, PT=0 (PCMU)
        rtp_packet.extend_from_slice(&[0; 24]); // Add some dummy data
        assert!(!is_rtcp_packet(&rtp_packet));

        // Test regular RTP packet with marker bit (PT=0, M=1)
        let mut rtp_packet_with_marker = vec![0x80, 0x80, 0, 0]; // Version=2, PT=0, M=1
        rtp_packet_with_marker.extend_from_slice(&[0; 24]); // Add some dummy data
        assert!(!is_rtcp_packet(&rtp_packet_with_marker));

        // Test regular RTP packet (PT=96, common for dynamic codecs)
        let mut rtp_dynamic_packet = vec![0x80, 96, 0, 0]; // Version=2, PT=96
        rtp_dynamic_packet.extend_from_slice(&[0; 24]); // Add some dummy data
        assert!(!is_rtcp_packet(&rtp_dynamic_packet));
        assert!(!is_rtcp_packet(&[0x80, 224, 0, 1, 0, 0, 0, 1]));
    }

    #[tokio::test]
    async fn test_udp_transport_packet_send() {
        // Create two transport instances
        let config1 = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("test_send1".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };

        let config2 = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("test_send2".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };

        let transport1 = UdpRtpTransport::new(config1).await.unwrap();
        let transport2 = UdpRtpTransport::new(config2).await.unwrap();

        // Create a test packet
        let header = RtpHeader::new(96, 1000, 12345, 0xabcdef01);
        let payload = Bytes::from_static(b"test payload");
        let packet = RtpPacket::new(header, payload);

        // Send from transport1 to transport2
        let addr2 = transport2.local_rtp_addr().unwrap();
        let result = transport1.send_rtp(&packet, addr2).await;
        assert!(result.is_ok());

        // Check if remote address was updated in transport1
        let remote_addr = transport1.remote_rtp_addr().await;
        assert_eq!(remote_addr, Some(addr2));
    }

    #[tokio::test]
    async fn symmetric_rtp_latches_valid_source_and_bounds_rebinding() {
        async fn send_packet(socket: &UdpSocket, destination: SocketAddr, seq: u16, ssrc: u32) {
            let packet = RtpPacket::new(
                RtpHeader::new(0, seq, u32::from(seq) * 160, ssrc),
                Bytes::from_static(b"audio"),
            )
            .serialize()
            .expect("serialize RTP");
            socket
                .send_to(&packet, destination)
                .await
                .expect("send RTP");
        }

        let config = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("symmetric-rebind".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let policy = SymmetricRtpPolicy {
            probation_packets: 3,
            max_rebindings: 1,
            ..SymmetricRtpPolicy::default()
        };
        let transport = UdpRtpTransport::new_with_symmetric_rtp_policy(config, policy)
            .await
            .unwrap();
        let destination = transport.local_rtp_addr().unwrap();
        let original = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rebound = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rejected = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let original_addr = original.local_addr().unwrap();
        let rebound_addr = rebound.local_addr().unwrap();
        let mut events = transport.subscribe();

        // SDP seeds an address, but the first parsed RTP packet is the
        // authoritative symmetric tuple.
        transport.set_remote_rtp_addr(original_addr).await;
        send_packet(&original, destination, 100, 0x1020_3040).await;
        tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .expect("initial RTP timeout")
            .expect("initial RTP event");
        assert_eq!(transport.remote_rtp_addr().await, Some(original_addr));

        // Two packets cannot redirect the call; they remain in probation and
        // are not delivered as media.
        send_packet(&rebound, destination, 101, 0x1020_3040).await;
        send_packet(&rebound, destination, 102, 0x1020_3040).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(80), events.recv())
                .await
                .is_err()
        );
        assert_eq!(transport.remote_rtp_addr().await, Some(original_addr));

        // The third consecutive, sequence-plausible packet completes the
        // bounded same-IP rebind.
        send_packet(&rebound, destination, 103, 0x1020_3040).await;
        tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .expect("rebound RTP timeout")
            .expect("rebound RTP event");
        assert_eq!(transport.remote_rtp_addr().await, Some(rebound_addr));

        // max_rebindings=1: a later source cannot move the established tuple.
        send_packet(&rejected, destination, 104, 0x1020_3040).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(80), events.recv())
                .await
                .is_err()
        );
        assert_eq!(transport.remote_rtp_addr().await, Some(rebound_addr));

        let diagnostics = transport.symmetric_rtp_diagnostics();
        assert!(diagnostics.destination_learned);
        assert_eq!(diagnostics.accepted_rebindings, 1);
        assert_eq!(diagnostics.probation_packets, 2);
        assert_eq!(diagnostics.rejected_packets, 1);
        let rendered = format!("{diagnostics:?}");
        assert!(!rendered.contains("127.0.0.1"));
        assert!(!rendered.contains("10203040"));
    }

    /// RFC 3550 §8.2, third-party collision: a second source that sends
    /// with an SSRC the leg's peer already uses is not a second stream. The
    /// first source keeps the SSRC and the second's packets are dropped, for
    /// as long as the first keeps sending (the default policy: a source has
    /// to send alone, in sequence, to take the leg over).
    #[tokio::test]
    async fn low3_a_second_source_with_the_peers_ssrc_is_dropped() {
        let transport = UdpRtpTransport::new(RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("ssrc-third-party".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        })
        .await
        .unwrap();
        let destination = transport.local_rtp_addr().unwrap();
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first_addr = first.local_addr().unwrap();
        transport.set_remote_rtp_addr(first_addr).await;
        let mut events = transport.subscribe();

        let ssrc = 0x5A5A_0003;
        for round in 0..12u16 {
            for (socket, sequence, fill) in [
                (&first, 100 + round, 0xA1u8),
                (&second, 9_000 + round, 0xB2u8),
            ] {
                let packet = RtpPacket::new(
                    RtpHeader::new(0, sequence, u32::from(sequence) * 160, ssrc),
                    Bytes::from(vec![fill; 160]),
                )
                .serialize()
                .unwrap();
                socket.send_to(&packet, destination).await.unwrap();
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }

        let mut delivered = Vec::new();
        while let Ok(Ok(event)) =
            tokio::time::timeout(Duration::from_millis(150), events.recv()).await
        {
            if let RtpEvent::MediaReceived {
                source, payload, ..
            } = event
            {
                delivered.push((source, payload[0]));
            }
        }
        assert_eq!(delivered.len(), 12, "{delivered:?}");
        assert!(
            delivered
                .iter()
                .all(|(source, fill)| *source == first_addr && *fill == 0xA1),
            "the second source's packets were delivered: {delivered:?}"
        );
        assert_eq!(transport.remote_rtp_addr().await, Some(first_addr));
    }

    /// S3: signalling the same address again (a hold/resume re-INVITE whose
    /// SDP did not move) must not reopen the latch for the next sender.
    #[tokio::test]
    async fn s3_resignalling_an_unchanged_address_keeps_the_latch() {
        let config = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("s3-keep-latch".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let transport = UdpRtpTransport::new(config).await.unwrap();
        let destination = transport.local_rtp_addr().unwrap();
        let signalled_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let signalled = signalled_socket.local_addr().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let mut events = transport.subscribe();

        transport.set_remote_rtp_addr(signalled).await;
        let packet = RtpPacket::new(
            RtpHeader::new(0, 1, 160, 0x0102_0304),
            Bytes::from_static(b"audio"),
        )
        .serialize()
        .unwrap();
        peer.send_to(&packet, destination).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("first packet delivered")
            .unwrap();
        assert_eq!(transport.remote_rtp_addr().await, Some(peer_addr));

        transport.set_remote_rtp_addr(signalled).await;
        assert_eq!(
            transport.remote_rtp_addr().await,
            Some(peer_addr),
            "an unchanged signalled address dropped the learned destination"
        );
        assert!(transport.symmetric_rtp_latched.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn an_ice_selected_destination_outlives_later_sdp_commits() {
        let config = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("ice-selected".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let transport = UdpRtpTransport::new(config).await.unwrap();
        let nominated: SocketAddr = "203.0.113.20:40000".parse().unwrap();
        let sdp_default: SocketAddr = "10.0.0.5:50000".parse().unwrap();

        // Without ICE the SDP address is the destination, as before.
        transport.set_remote_rtp_addr(sdp_default).await;
        assert_eq!(transport.remote_rtp_addr().await, Some(sdp_default));
        assert_eq!(transport.signalled_rtp_addr(), Some(sdp_default));
        assert_eq!(transport.ice_selected_rtp_addr(), None);

        // A nomination moves media; a later SDP commit is only recorded.
        transport.set_ice_selected_rtp_addr(nominated);
        assert_eq!(transport.remote_rtp_addr().await, Some(nominated));
        let renegotiated: SocketAddr = "10.0.0.5:50002".parse().unwrap();
        transport.set_remote_rtp_addr(renegotiated).await;
        assert_eq!(transport.remote_rtp_addr().await, Some(nominated));
        assert_eq!(transport.signalled_rtp_addr(), Some(nominated));
        assert_eq!(transport.sdp_rtp_addr(), Some(renegotiated));

        // A new nomination (ICE restart, or the peer switching pairs) wins,
        // IPv6 included.
        let nominated_v6: SocketAddr = "[2001:db8::7]:40002".parse().unwrap();
        transport.set_ice_selected_rtp_addr(nominated_v6);
        assert_eq!(transport.remote_rtp_addr().await, Some(nominated_v6));

        // When ICE stops, media returns to the SDP address and SDP commits
        // apply directly again.
        transport.clear_ice_selected_rtp_addr();
        assert_eq!(transport.remote_rtp_addr().await, Some(renegotiated));
        assert_eq!(transport.ice_selected_rtp_addr(), None);
        transport.set_remote_rtp_addr(sdp_default).await;
        assert_eq!(transport.remote_rtp_addr().await, Some(sdp_default));
        // Clearing again is a no-op.
        transport.clear_ice_selected_rtp_addr();
        assert_eq!(transport.remote_rtp_addr().await, Some(sdp_default));
        assert_eq!(transport.dtls_datagrams_before_handshake(), None);
    }

    /// Multiplexed RTCP shares the RTP destination (RFC 5761), so it must
    /// follow every ICE retarget: a nomination after the SDP commit (an
    /// ICE restart after the peer changed networks) used to leave RTCP on
    /// the old address.
    #[tokio::test]
    async fn muxed_rtcp_follows_an_ice_retarget() {
        let config = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("ice-rtcp-mux".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let transport = UdpRtpTransport::new(config).await.unwrap();
        let sdp_default: SocketAddr = "198.51.100.5:50000".parse().unwrap();
        let first: SocketAddr = "203.0.113.20:40000".parse().unwrap();
        let moved: SocketAddr = "203.0.113.77:51000".parse().unwrap();

        transport.set_remote_rtp_addr(sdp_default).await;
        transport.store_remote_rtcp_addr(sdp_default);
        transport.set_ice_selected_rtp_addr(first);
        assert_eq!(transport.remote_rtcp_addr().await, Some(first));
        transport.set_ice_selected_rtp_addr(moved);
        assert_eq!(
            transport.remote_rtcp_addr().await,
            Some(moved),
            "muxed RTCP must follow the new nomination"
        );
        transport.clear_ice_selected_rtp_addr();
        assert_eq!(transport.remote_rtcp_addr().await, Some(sdp_default));
    }

    /// A ClientHello-shaped datagram: record type 22, epoch 0, handshake
    /// type 1, `random` filled with `random`.
    #[cfg(feature = "dtls-webrtc")]
    fn client_hello(random: u8) -> Vec<u8> {
        let mut datagram = vec![0_u8; 60];
        datagram[0] = 22;
        datagram[1] = 0xFE;
        datagram[2] = 0xFD;
        datagram[12] = 47;
        datagram[13] = 1;
        datagram[25] = 0xFE;
        datagram[26] = 0xFD;
        datagram[27..59].fill(random);
        datagram
    }

    /// On an established association only the peer media is sent to can
    /// start a new handshake, and a late copy of the ClientHello already
    /// answered does not; a handshake replacing the association then takes
    /// DTLS only from that peer.
    #[cfg(feature = "dtls-webrtc")]
    #[tokio::test]
    async fn only_the_peer_starts_a_new_dtls_handshake_on_an_established_association() {
        let config = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: false,
            rtcp_mux: true,
            session_id: Some("dtls-rehandshake".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let transport = UdpRtpTransport::new(config).await.unwrap();
        let ours = transport.local_rtp_addr().unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        transport
            .set_remote_rtp_addr(peer.local_addr().unwrap())
            .await;
        let mut hellos = transport.subscribe_dtls_client_hello();
        let settle = || tokio::time::sleep(Duration::from_millis(100));

        // The first handshake sees the peer's ClientHello, then completes.
        let _first = transport.dtls_conn_adapter().unwrap();
        peer.send_to(&client_hello(1), ours).await.unwrap();
        settle().await;
        assert_eq!(transport.receive_diagnostics().dtls_forwarded, 1);
        transport.mark_dtls_established();

        // A late copy of that ClientHello, and a stranger's, start nothing.
        peer.send_to(&client_hello(1), ours).await.unwrap();
        stranger.send_to(&client_hello(2), ours).await.unwrap();
        settle().await;
        assert!(!hellos.has_changed().unwrap(), "no new handshake reported");

        // A new ClientHello from the peer is reported once (its
        // retransmission is not).
        peer.send_to(&client_hello(3), ours).await.unwrap();
        peer.send_to(&client_hello(3), ours).await.unwrap();
        settle().await;
        assert!(hellos.has_changed().unwrap());
        assert_eq!(*hellos.borrow_and_update(), 1);

        // The handshake answering it takes DTLS from the peer only.
        let _second = transport.dtls_conn_adapter().unwrap();
        let forwarded = transport.receive_diagnostics().dtls_forwarded;
        stranger.send_to(&client_hello(4), ours).await.unwrap();
        settle().await;
        assert_eq!(transport.receive_diagnostics().dtls_forwarded, forwarded);
        peer.send_to(&client_hello(3), ours).await.unwrap();
        settle().await;
        assert_eq!(
            transport.receive_diagnostics().dtls_forwarded,
            forwarded + 1
        );
    }

    /// RTCP on its own socket (no mux) keeps its signalled destination:
    /// ICE only steers the RTP port.
    #[tokio::test]
    async fn separate_rtcp_ignores_an_ice_retarget() {
        let config = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: Some("127.0.0.1:0".parse().unwrap()),
            symmetric_rtp: true,
            rtcp_mux: false,
            session_id: Some("ice-rtcp-separate".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let transport = UdpRtpTransport::new(config).await.unwrap();
        let rtcp: SocketAddr = "198.51.100.5:50001".parse().unwrap();
        transport
            .set_remote_rtp_addr("198.51.100.5:50000".parse().unwrap())
            .await;
        transport.store_remote_rtcp_addr(rtcp);
        transport.set_ice_selected_rtp_addr("203.0.113.20:40000".parse().unwrap());
        assert_eq!(transport.remote_rtcp_addr().await, Some(rtcp));
    }

    /// S7: once ICE nominated a peer address, DTLS is taken from that
    /// address only, the first handshake included.
    #[cfg(feature = "dtls-webrtc")]
    #[tokio::test]
    async fn s7_dtls_is_taken_only_from_the_ice_nominated_address() {
        let config = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: false,
            rtcp_mux: true,
            session_id: Some("s7-dtls-source".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let transport = UdpRtpTransport::new(config).await.unwrap();
        let ours = transport.local_rtp_addr().unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        transport.set_ice_selected_rtp_addr(peer.local_addr().unwrap());
        let _handshake = transport.dtls_conn_adapter().unwrap();
        let settle = || tokio::time::sleep(Duration::from_millis(100));

        stranger.send_to(&client_hello(9), ours).await.unwrap();
        settle().await;
        assert_eq!(
            transport.receive_diagnostics().dtls_forwarded,
            0,
            "a stranger's ClientHello reached the handshake"
        );
        peer.send_to(&client_hello(1), ours).await.unwrap();
        settle().await;
        assert_eq!(transport.receive_diagnostics().dtls_forwarded, 1);
    }

    /// S7: when ICE governs the session, nothing is taken before a
    /// nomination; without ICE the first handshake is unchanged.
    #[cfg(feature = "dtls-webrtc")]
    #[tokio::test]
    async fn s7_dtls_waits_for_a_nomination_when_ice_governs() {
        let config = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: false,
            rtcp_mux: true,
            session_id: Some("s7-dtls-ice-only".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let transport = UdpRtpTransport::new(config).await.unwrap();
        let ours = transport.local_rtp_addr().unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sdp_default: SocketAddr = "127.0.0.1:9".parse().unwrap();
        transport.set_remote_rtp_addr(sdp_default).await;
        let _handshake = transport.dtls_conn_adapter().unwrap();
        let settle = || tokio::time::sleep(Duration::from_millis(100));

        transport.set_dtls_ice_only(true);
        peer.send_to(&client_hello(1), ours).await.unwrap();
        settle().await;
        assert_eq!(transport.receive_diagnostics().dtls_forwarded, 0);

        transport.set_ice_selected_rtp_addr(peer.local_addr().unwrap());
        peer.send_to(&client_hello(1), ours).await.unwrap();
        settle().await;
        assert_eq!(transport.receive_diagnostics().dtls_forwarded, 1);

        // No ICE: the first handshake takes the peer's DTLS from wherever
        // its NAT sends it, as before.
        transport.clear_ice_selected_rtp_addr();
        transport.set_dtls_ice_only(false);
        let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        stranger.send_to(&client_hello(2), ours).await.unwrap();
        settle().await;
        assert_eq!(transport.receive_diagnostics().dtls_forwarded, 2);
    }

    /// H9 and M5: the time since the peer's last RTP is measured, and a
    /// telephone-event is recognised on the payload type that was set.
    #[tokio::test]
    async fn h9_m5_rtp_silence_is_measured_and_dtmf_follows_the_set_payload_type() {
        let config = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: false,
            rtcp_mux: true,
            session_id: Some("h9-m5".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let transport = UdpRtpTransport::new(config).await.unwrap();
        let ours = transport.local_rtp_addr().unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut events = transport.subscribe();

        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(!transport.rtp_ever_received());
        assert!(transport.rtp_silent_for() >= Duration::from_millis(120));

        transport.set_telephone_event_payload_type(96);
        let digit = RtpPacket::new(
            RtpHeader::new(96, 1, 160, 0x5151_5151),
            Bytes::from_static(&[7, 0x0A, 0x00, 0xA0]),
        );
        peer.send_to(&digit.serialize().unwrap(), ours)
            .await
            .unwrap();
        let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(event, RtpEvent::DtmfEvent { event: 7, .. }),
            "{event:?}"
        );
        assert!(transport.rtp_ever_received());
        assert!(transport.rtp_silent_for() < Duration::from_millis(100));
    }

    /// M5: a leg that negotiated no telephone-event reads no packet as one
    /// (not even payload type 101), and a leg that negotiated
    /// `telephone-event/48000` on another payload type reads that one.
    #[tokio::test]
    async fn m5_telephone_event_follows_the_negotiated_mapping_or_none() {
        let config = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: false,
            rtcp_mux: true,
            session_id: Some("m5-none".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let transport = UdpRtpTransport::new(config).await.unwrap();
        assert_eq!(
            transport.telephone_event(),
            Some(TelephoneEventFormat {
                payload_type: 101,
                clock_rate: 8_000
            }),
            "an unconfigured leg keeps the default mapping"
        );
        let ours = transport.local_rtp_addr().unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut events = transport.subscribe();

        transport.set_telephone_event(None);
        assert_eq!(transport.telephone_event(), None);
        let stray = RtpPacket::new(
            RtpHeader::new(101, 1, 160, 0x5151_5151),
            Bytes::from_static(&[7, 0x8A, 0x03, 0x20]),
        );
        peer.send_to(&stray.serialize().unwrap(), ours)
            .await
            .unwrap();
        let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                event,
                RtpEvent::MediaReceived {
                    payload_type: 101,
                    ..
                }
            ),
            "payload type 101 was read as a telephone-event on a leg without one: {event:?}"
        );

        let browser = TelephoneEventFormat {
            payload_type: 110,
            clock_rate: 48_000,
        };
        transport.set_telephone_event(Some(browser));
        assert_eq!(transport.telephone_event(), Some(browser));
        let digit = RtpPacket::new(
            RtpHeader::new(110, 2, 960, 0x5151_5151),
            Bytes::from_static(&[5, 0x8A, 0x12, 0xC0]),
        );
        peer.send_to(&digit.serialize().unwrap(), ours)
            .await
            .unwrap();
        let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .unwrap()
            .unwrap();
        match event {
            RtpEvent::DtmfEvent {
                event: 5,
                end_of_event: true,
                duration,
                ..
            } => assert_eq!(browser.duration_ms(duration), 100),
            other => panic!("expected the event on payload type 110, got {other:?}"),
        }
    }

    /// M5: durations move between the 8 kHz and 48 kHz event clocks without
    /// changing the time they stand for.
    #[test]
    fn m5_event_durations_rescale_between_clock_rates() {
        let narrow = TelephoneEventFormat::default();
        let wide = TelephoneEventFormat {
            payload_type: 110,
            clock_rate: 48_000,
        };
        assert_eq!(narrow.duration_ms(800), 100);
        assert_eq!(wide.duration_ms(4_800), 100);
        assert_eq!(narrow.rescale_duration(800, &wide), 4_800);
        assert_eq!(wide.rescale_duration(4_800, &narrow), 800);
        assert_eq!(narrow.duration_units(100), 800);
        assert_eq!(wide.duration_units(100), 4_800);
        // The field is 16 bits: a long event saturates, it does not wrap.
        assert_eq!(wide.duration_units(2_000), u16::MAX);
        assert_eq!(narrow.rescale_duration(40_000, &wide), u16::MAX);
    }

    #[tokio::test]
    async fn close_aborts_both_rtp_and_separate_rtcp_receivers() {
        let config = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: Some("127.0.0.1:0".parse().unwrap()),
            symmetric_rtp: true,
            rtcp_mux: false,
            session_id: Some("receiver-drain".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let transport = UdpRtpTransport::new(config).await.unwrap();
        assert_eq!(transport.receiver_tasks.lock().await.len(), 1);
        assert!(transport.rtcp_receiver_task.lock().is_some());

        transport.close().await.unwrap();

        assert!(transport.receiver_tasks.lock().await.is_empty());
        assert!(transport.rtcp_receiver_task.lock().is_none());
        assert!(!transport.active.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn test_udp_transport_event_subscription() {
        // Create two transport instances
        let config1 = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("test_event1".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };

        let config2 = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("test_event2".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };

        let transport1 = UdpRtpTransport::new(config1).await.unwrap();
        let transport2 = UdpRtpTransport::new(config2).await.unwrap();

        // Subscribe to events on transport2
        let mut events = transport2.subscribe();

        // Create a test packet
        let header = RtpHeader::new(96, 1000, 12345, 0xabcdef01);
        let payload = Bytes::from_static(b"test payload");
        let mut packet = RtpPacket::new(header, payload.clone());
        packet.set_padding(4);

        // Send from transport1 to transport2
        let addr2 = transport2.local_rtp_addr().unwrap();
        transport1.send_rtp(&packet, addr2).await.unwrap();

        // Give some time for the packet to be processed
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // Try to receive the event
        match tokio::time::timeout(tokio::time::Duration::from_millis(500), events.recv()).await {
            Ok(Ok(event)) => match event {
                RtpEvent::MediaReceived {
                    payload_type,
                    timestamp,
                    marker,
                    payload: received_payload,
                    source,
                    ..
                } => {
                    assert_eq!(payload_type, 96);
                    assert_eq!(timestamp, 12345);
                    assert_eq!(marker, false);
                    assert_eq!(&received_payload[..], &payload[..]);
                    assert_eq!(source, transport1.local_rtp_addr().unwrap());
                }
                _ => panic!("Unexpected event type: {:?}", event),
            },
            Ok(Err(e)) => panic!("Failed to receive event: {}", e),
            Err(_) => panic!("Timeout waiting for event"),
        }
    }

    #[tokio::test]
    async fn udp_transport_drops_non_rtp_and_malformed_rtp_without_media_event() {
        let config1 = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("drop_sender".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };

        let config2 = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("drop_receiver".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };

        let transport1 = UdpRtpTransport::new(config1).await.unwrap();
        let transport2 = UdpRtpTransport::new(config2).await.unwrap();
        let receiver_addr = transport2.local_rtp_addr().unwrap();
        let mut events = transport2.subscribe();

        let raw_sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        raw_sender
            .send_to(b"INVITE sip:bob@example.com SIP/2.0\r\n", receiver_addr)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(tokio::time::Duration::from_millis(150), events.recv())
                .await
                .is_err(),
            "ASCII SIP datagrams on an RTP socket must be dropped, not emitted as media"
        );

        let malformed_rtp = [0x8f, 0x00, 0x00, 0x01, 0, 0, 0, 1, 0x12, 0x34, 0x56, 0x78];
        raw_sender
            .send_to(&malformed_rtp, receiver_addr)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(tokio::time::Duration::from_millis(150), events.recv())
                .await
                .is_err(),
            "RTP-looking malformed datagrams must be dropped, not emitted as fallback media"
        );

        let header = RtpHeader::new(0, 1000, 12345, 0xabcdef01);
        let payload = Bytes::from_static(b"valid payload");
        let packet = RtpPacket::new(header, payload.clone());
        transport1.send_rtp(&packet, receiver_addr).await.unwrap();

        match tokio::time::timeout(tokio::time::Duration::from_millis(500), events.recv()).await {
            Ok(Ok(RtpEvent::MediaReceived {
                payload_type,
                timestamp,
                payload: received_payload,
                ..
            })) => {
                assert_eq!(payload_type, 0);
                assert_eq!(timestamp, 12345);
                assert_eq!(&received_payload[..], &payload[..]);
            }
            other => panic!("expected valid RTP after drops, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn test_pt101_dispatch_as_dtmf_event() {
        // RFC 4733: payload-type 101 should surface as `RtpEvent::DtmfEvent`
        // rather than a generic `MediaReceived`, so media-core doesn't
        // try to feed DTMF bytes through a PCMU/Opus decoder.
        let config1 = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("dtmf_sender".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let config2 = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("dtmf_receiver".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let sender = UdpRtpTransport::new(config1).await.unwrap();
        let receiver = UdpRtpTransport::new(config2).await.unwrap();

        let mut events = receiver.subscribe();

        // Build a 4-byte RFC 4733 telephone-event payload encoding
        // digit '5' (event=5), end-of-event=true, volume=10, duration=800.
        let payload = Bytes::from_static(&[
            0x05,        // event=5 ('5')
            0x80 | 0x0A, // E=1 | volume=10 (R bit = 0)
            0x03,
            0x20, // duration=800
        ]);
        let header = RtpHeader::new(101, 1000, 0xAABBCCDD, 0x12345678);
        let packet = RtpPacket::new(header, payload);

        let recv_addr = receiver.local_rtp_addr().unwrap();
        sender.send_rtp(&packet, recv_addr).await.unwrap();

        // Expect DtmfEvent, not MediaReceived.
        let evt = tokio::time::timeout(tokio::time::Duration::from_millis(500), events.recv())
            .await
            .expect("event must arrive")
            .expect("broadcast channel open");

        match evt {
            RtpEvent::DtmfEvent {
                event,
                end_of_event,
                volume,
                duration,
                timestamp,
                ssrc,
                sequence_number,
                ..
            } => {
                assert_eq!(event, 5);
                assert!(end_of_event, "E bit set");
                assert_eq!(volume, 10);
                assert_eq!(duration, 800);
                assert_eq!(timestamp, 0xAABBCCDD);
                assert_eq!(ssrc, 0x12345678);
                assert_eq!(sequence_number, 1000);
            }
            other => panic!("expected DtmfEvent, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_separate_rtcp_socket_creation() {
        let config = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: Some("127.0.0.1:0".parse().unwrap()),
            symmetric_rtp: true,
            rtcp_mux: false,
            session_id: Some("test1".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };

        let transport = UdpRtpTransport::new(config).await.unwrap();

        let rtp_addr = transport.local_rtp_addr().unwrap();
        assert_ne!(rtp_addr.port(), 0, "RTP port should not be 0");

        // Check that a separate RTCP socket was created
        assert!(
            transport.rtcp_socket.load().is_some(),
            "RTCP socket should be created"
        );

        // Check the actual RTCP socket address, not just the config value
        if let Some(rtcp_socket) = transport.rtcp_socket.load_full() {
            let rtcp_addr = rtcp_socket.local_addr().unwrap();
            assert_ne!(rtcp_addr.port(), 0, "RTCP port should not be 0");
            assert_ne!(
                rtp_addr.port(),
                rtcp_addr.port(),
                "RTP and RTCP ports should be different"
            );
        }
    }

    #[tokio::test]
    async fn separate_rtcp_socket_receive_emits_pooled_bytes_event() {
        let config = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: Some("127.0.0.1:0".parse().unwrap()),
            symmetric_rtp: true,
            rtcp_mux: false,
            session_id: Some("test_rtcp_receive".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };

        let transport = UdpRtpTransport::new(config).await.unwrap();
        let rtcp_addr = transport
            .rtcp_socket
            .load_full()
            .expect("separate RTCP socket")
            .local_addr()
            .unwrap();
        let mut events = transport.subscribe();
        transport.start_receiver().await.unwrap();

        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let packet = Bytes::from_static(&[0x80, 201, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44]);
        sender.send_to(&packet, rtcp_addr).await.unwrap();

        let event = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .expect("rtcp event timeout")
            .expect("rtcp event");

        match event {
            RtpEvent::RtcpReceived { data, source } => {
                assert_eq!(data, packet);
                assert_eq!(source, sender.local_addr().unwrap());
            }
            other => panic!("expected RtcpReceived, got {other:?}"),
        }

        transport.stop_receiver().await.unwrap();
    }

    #[tokio::test]
    async fn test_rtcp_mux_socket_creation() {
        let config = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None, // Should be ignored with mux
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("test2".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };

        let transport = UdpRtpTransport::new(config).await.unwrap();

        let rtp_addr = transport.local_rtp_addr().unwrap();
        assert_ne!(rtp_addr.port(), 0, "RTP port should not be 0");

        // With RTCP mux, no separate RTCP socket should be created
        assert!(
            transport.rtcp_socket.load().is_none(),
            "No RTCP socket should be created with rtcp_mux"
        );

        // For RTCP mux, the config does not need to have an RTCP address since it uses the RTP address
        // As long as this doesn't panic, this is sufficient
        let _rtcp_addr_option = transport.local_rtcp_addr();
    }

    #[tokio::test]
    async fn test_separate_socket_bind_conflicts() {
        // First transport
        let config1 = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: Some("127.0.0.1:0".parse().unwrap()),
            symmetric_rtp: true,
            rtcp_mux: false,
            session_id: Some("test_conflict1".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };

        let transport1 = UdpRtpTransport::new(config1).await.unwrap();
        let rtp_addr1 = transport1.local_rtp_addr().unwrap();
        let rtcp_addr1 = transport1
            .local_rtcp_addr()
            .unwrap()
            .expect("RTCP address should be available");

        // Second transport with specific ports
        let config2 = RtpTransportConfig {
            // Try to bind to the same ports as the first transport
            local_rtp_addr: SocketAddr::new(rtp_addr1.ip(), rtp_addr1.port()),
            local_rtcp_addr: Some(SocketAddr::new(rtcp_addr1.ip(), rtcp_addr1.port())),
            symmetric_rtp: true,
            rtcp_mux: false,
            session_id: Some("test_conflict2".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };

        // This should fail because the ports are already in use
        let result = UdpRtpTransport::new(config2).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_muxed_socket_bind_conflicts() {
        // First transport with RTCP mux
        let config1 = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("test_mux_conflict1".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };

        let transport1 = UdpRtpTransport::new(config1).await.unwrap();
        let rtp_addr1 = transport1.local_rtp_addr().unwrap();

        // Second transport trying to use the same port
        let config2 = RtpTransportConfig {
            local_rtp_addr: rtp_addr1,
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("test_mux_conflict2".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };

        // This should fail because the port is already in use
        let result = UdpRtpTransport::new(config2).await;
        assert!(result.is_err());
    }

    // -------- SRTP wrapping (Step 2B.2) ---------------------------------

    /// Build a matched pair of `SrtpContext`s from a single shared
    /// master key. Each side has its own context (mutates per-packet
    /// state independently) but they derive identical keystreams from
    /// the same master + per-packet inputs (RFC 3711 §4.3) so what
    /// one encrypts the other can decrypt.
    fn make_srtp_ctx_pair() -> (crate::srtp::SrtpContext, crate::srtp::SrtpContext) {
        use crate::srtp::{SrtpCryptoKey, SRTP_AES128_CM_SHA1_80};
        let key = vec![1u8; 16];
        let salt = vec![2u8; 14];
        let a = crate::srtp::SrtpContext::new(
            SRTP_AES128_CM_SHA1_80,
            SrtpCryptoKey::new(key.clone(), salt.clone()),
        )
        .expect("ctx A");
        let b =
            crate::srtp::SrtpContext::new(SRTP_AES128_CM_SHA1_80, SrtpCryptoKey::new(key, salt))
                .expect("ctx B");
        (a, b)
    }

    fn make_aes256_srtp_ctx_pair() -> (crate::srtp::SrtpContext, crate::srtp::SrtpContext) {
        use crate::srtp::{SrtpCryptoKey, SRTP_AES256_CM_SHA1_80};
        let key = vec![3u8; 32];
        let salt = vec![4u8; 14];
        let a = crate::srtp::SrtpContext::new(
            SRTP_AES256_CM_SHA1_80,
            SrtpCryptoKey::new(key.clone(), salt.clone()),
        )
        .expect("AES-256 ctx A");
        let b =
            crate::srtp::SrtpContext::new(SRTP_AES256_CM_SHA1_80, SrtpCryptoKey::new(key, salt))
                .expect("AES-256 ctx B");
        (a, b)
    }

    fn test_receiver_report(ssrc: u32) -> RtcpPacket {
        RtcpPacket::ReceiverReport(crate::packet::rtcp::RtcpReceiverReport::new(ssrc))
    }

    async fn make_srtp_rollback_transport(session_id: &str) -> UdpRtpTransport {
        UdpRtpTransport::new(RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: false,
            rtcp_mux: true,
            session_id: Some(session_id.to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn exact_srtp_replacement_token_restores_plaintext_state() {
        let transport = make_srtp_rollback_transport("srtp-exact-rollback").await;
        assert!(!transport.srtp_enabled().await);

        let (send, recv) = make_srtp_ctx_pair();
        let rollback = transport.replace_srtp_contexts(send, recv).await.unwrap();
        assert!(transport.srtp_enabled().await);

        transport.rollback_srtp_contexts(rollback).await.unwrap();
        assert!(!transport.srtp_enabled().await);
    }

    #[tokio::test]
    async fn stale_srtp_replacement_token_cannot_overwrite_newer_keys() {
        let transport = make_srtp_rollback_transport("srtp-stale-rollback").await;
        let (send_a, recv_a) = make_srtp_ctx_pair();
        let stale = transport
            .replace_srtp_contexts(send_a, recv_a)
            .await
            .unwrap();
        let (send_b, recv_b) = make_aes256_srtp_ctx_pair();
        let current = transport
            .replace_srtp_contexts(send_b, recv_b)
            .await
            .unwrap();

        let error = transport
            .rollback_srtp_contexts(stale)
            .await
            .expect_err("a superseded rollback token must be rejected");
        assert!(matches!(error, Error::InvalidState(_)));
        assert!(transport.srtp_enabled().await);

        transport.rollback_srtp_contexts(current).await.unwrap();
        assert!(transport.srtp_enabled().await);
    }

    #[tokio::test]
    async fn rejected_srtp_replacement_retires_earlier_plaintext_rollback_authority() {
        let transport = make_srtp_rollback_transport("srtp-rejected-replacement").await;
        let (send, recv) = make_srtp_ctx_pair();
        let plaintext_rollback = transport.replace_srtp_contexts(send, recv).await.unwrap();

        let (mut disabled_send, mut disabled_recv) = make_srtp_ctx_pair();
        disabled_send.set_enabled(false);
        disabled_recv.set_enabled(false);
        let error = match transport
            .replace_srtp_contexts(disabled_send, disabled_recv)
            .await
        {
            Ok(_) => panic!("disabled contexts must be rejected"),
            Err(error) => error,
        };
        assert!(matches!(error, Error::InvalidState(_)));

        let rollback_error = transport
            .rollback_srtp_contexts(plaintext_rollback)
            .await
            .expect_err("a rejected replacement must retire older rollback authority");
        assert!(matches!(rollback_error, Error::InvalidState(_)));
        assert!(transport.secure_media_required.load(Ordering::Acquire));
        assert!(transport.srtp_enabled().await);
    }

    #[tokio::test]
    async fn exhausted_srtp_context_generation_fails_without_mutating_security_state() {
        let transport = make_srtp_rollback_transport("srtp-generation-exhaustion").await;
        transport
            .srtp_context_generation
            .store(u64::MAX - 1, Ordering::Release);
        let (send, recv) = make_srtp_ctx_pair();

        let error = match transport.replace_srtp_contexts(send, recv).await {
            Ok(_) => panic!("generation exhaustion must fail closed"),
            Err(error) => error,
        };
        assert!(matches!(error, Error::InvalidState(_)));
        assert!(!transport.srtp_enabled().await);
        assert!(transport.srtp_send.lock().is_none());
        assert!(transport.srtp_recv.lock().is_none());
    }

    #[tokio::test]
    async fn public_secure_receive_never_returns_unauthenticated_rtp() {
        let transport = UdpRtpTransport::new(RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: false,
            rtcp_mux: true,
            session_id: Some("secure-public-receive".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        })
        .await
        .unwrap();
        transport.stop_receiver().await.unwrap();

        let (transport_send, transport_recv) = make_srtp_ctx_pair();
        transport
            .set_srtp_contexts(transport_send, transport_recv)
            .await
            .unwrap();
        let destination = transport.local_rtp_addr().unwrap();
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut receive_buffer = [0_u8; 256];

        let plaintext = RtpPacket::new(
            RtpHeader::new(0, 10, 1_600, 0x1122_3344),
            Bytes::from_static(b"plaintext must fail"),
        )
        .serialize()
        .unwrap();
        sender.send_to(&plaintext, destination).await.unwrap();
        assert!(tokio::time::timeout(
            Duration::from_secs(1),
            transport.receive_packet(&mut receive_buffer)
        )
        .await
        .unwrap()
        .is_err());

        let mut wrong_key = crate::srtp::SrtpContext::new(
            crate::srtp::SRTP_AES128_CM_SHA1_80,
            crate::srtp::SrtpCryptoKey::new(vec![0xa5; 16], vec![0x5a; 14]),
        )
        .unwrap();
        let wrong_packet = RtpPacket::new(
            RtpHeader::new(0, 11, 1_760, 0x1122_3344),
            Bytes::from_static(b"wrong authentication key"),
        );
        let wrong_wire = wrong_key
            .protect(&wrong_packet)
            .unwrap()
            .serialize()
            .unwrap();
        sender.send_to(&wrong_wire, destination).await.unwrap();
        assert!(tokio::time::timeout(
            Duration::from_secs(1),
            transport.receive_packet(&mut receive_buffer)
        )
        .await
        .unwrap()
        .is_err());

        let (mut matching_sender, _) = make_srtp_ctx_pair();
        let valid_packet = RtpPacket::new(
            RtpHeader::new(0, 12, 1_920, 0x1122_3344),
            Bytes::from_static(b"authenticated plaintext"),
        );
        let valid_wire = matching_sender
            .protect(&valid_packet)
            .unwrap()
            .serialize()
            .unwrap();
        sender.send_to(&valid_wire, destination).await.unwrap();
        let (size, source) = tokio::time::timeout(
            Duration::from_secs(1),
            transport.receive_packet(&mut receive_buffer),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(source, sender.local_addr().unwrap());
        assert_ne!(&receive_buffer[..size], valid_wire.as_ref());
        let recovered = RtpPacket::parse(&receive_buffer[..size]).unwrap();
        assert_eq!(recovered.payload, valid_packet.payload);

        transport.close().await.unwrap();
    }

    #[tokio::test]
    async fn srtcp_round_trip_uses_muxed_and_separate_udp_paths() {
        for rtcp_mux in [true, false] {
            let config = |name: &str| RtpTransportConfig {
                local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
                local_rtcp_addr: (!rtcp_mux).then(|| "127.0.0.1:0".parse().unwrap()),
                symmetric_rtp: false,
                rtcp_mux,
                session_id: Some(format!("srtcp-{name}-{rtcp_mux}")),
                use_port_allocator: false,
                buffer_config: Default::default(),
            };
            let transport_a = UdpRtpTransport::new(config("a")).await.unwrap();
            let transport_b = UdpRtpTransport::new(config("b")).await.unwrap();
            let (a_send, b_recv) = make_srtp_ctx_pair();
            let (b_send, a_recv) = make_srtp_ctx_pair();
            transport_a.set_srtp_contexts(a_send, a_recv).await.unwrap();
            transport_b.set_srtp_contexts(b_send, b_recv).await.unwrap();

            let destination = if rtcp_mux {
                transport_b.local_rtp_addr().unwrap()
            } else {
                transport_b
                    .rtcp_socket
                    .load_full()
                    .unwrap()
                    .local_addr()
                    .unwrap()
            };
            let report = test_receiver_report(0x1122_3344);
            let expected = report.serialize().unwrap();
            let mut events = transport_b.subscribe();
            transport_a.send_rtcp(&report, destination).await.unwrap();

            match tokio::time::timeout(Duration::from_secs(1), events.recv()).await {
                Ok(Ok(RtpEvent::RtcpReceived { data, .. })) => assert_eq!(data, expected),
                other => {
                    panic!("expected authenticated RTCP event for mux={rtcp_mux}, got {other:?}")
                }
            }

            let unknown = [0x80, 208, 0, 1, 0x11, 0x22, 0x33, 0x44];
            transport_a
                .send_rtcp_bytes(&unknown, destination)
                .await
                .unwrap();
            match tokio::time::timeout(Duration::from_secs(1), events.recv()).await {
                Ok(Ok(RtpEvent::RtcpReceived { data, .. })) => {
                    assert_eq!(data.as_ref(), unknown)
                }
                other => panic!("expected unknown authenticated RTCP event, got {other:?}"),
            }
            transport_a.close().await.unwrap();
            transport_b.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn secure_udp_paths_drop_plaintext_rtcp_then_accept_valid_srtcp() {
        for rtcp_mux in [true, false] {
            let config = |name: &str| RtpTransportConfig {
                local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
                local_rtcp_addr: (!rtcp_mux).then(|| "127.0.0.1:0".parse().unwrap()),
                symmetric_rtp: false,
                rtcp_mux,
                session_id: Some(format!("srtcp-drop-{name}-{rtcp_mux}")),
                use_port_allocator: false,
                buffer_config: Default::default(),
            };
            let transport_a = UdpRtpTransport::new(config("a")).await.unwrap();
            let transport_b = UdpRtpTransport::new(config("b")).await.unwrap();
            let (a_send, b_recv) = make_srtp_ctx_pair();
            let (b_send, a_recv) = make_srtp_ctx_pair();
            transport_a.set_srtp_contexts(a_send, a_recv).await.unwrap();
            transport_b.set_srtp_contexts(b_send, b_recv).await.unwrap();

            let destination = if rtcp_mux {
                transport_b.local_rtp_addr().unwrap()
            } else {
                transport_b
                    .rtcp_socket
                    .load_full()
                    .unwrap()
                    .local_addr()
                    .unwrap()
            };
            let report = test_receiver_report(0x5566_7788);
            let plaintext = report.serialize().unwrap();
            let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut events = transport_b.subscribe();
            attacker.send_to(&plaintext, destination).await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(100), events.recv())
                    .await
                    .is_err()
            );

            transport_a.send_rtcp(&report, destination).await.unwrap();
            match tokio::time::timeout(Duration::from_secs(1), events.recv()).await {
                Ok(Ok(RtpEvent::RtcpReceived { data, .. })) => assert_eq!(data, plaintext),
                other => panic!("expected valid SRTCP after plaintext drop, got {other:?}"),
            }
            transport_a.close().await.unwrap();
            transport_b.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn srtp_round_trip_through_real_udp_sockets() {
        // Two transports, both with SRTP enabled (matched key pair).
        // A sends an RTP packet; B receives it. The wire bytes are
        // encrypted; B's `MediaReceived` event must surface the
        // original payload after `unprotect()`.
        let cfg_a = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("srtp-a".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let cfg_b = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("srtp-b".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let transport_a = UdpRtpTransport::new(cfg_a).await.unwrap();
        let transport_b = UdpRtpTransport::new(cfg_b).await.unwrap();

        // Two pairs needed: A.send/B.recv (A→B direction) plus
        // A.recv/B.send (B→A direction). For this one-shot test we
        // only need A→B; we still install a matched receive context
        // on the other side.
        let (a_send, b_recv) = make_srtp_ctx_pair();
        let (b_send, a_recv) = make_srtp_ctx_pair();
        transport_a.set_srtp_contexts(a_send, a_recv).await.unwrap();
        transport_b.set_srtp_contexts(b_send, b_recv).await.unwrap();
        assert!(transport_a.srtp_enabled().await);
        assert!(transport_b.srtp_enabled().await);

        let mut events = transport_b.subscribe();

        // RTP payload type 0 (PCMU) so the test mirrors the real
        // call-path; SRTP is codec-agnostic.
        let header = RtpHeader::new(0, 1, 12345, 0xdead_beef);
        let payload = Bytes::from_static(b"hello srtp wire");
        let packet = RtpPacket::new(header, payload.clone());

        let addr_b = transport_b.local_rtp_addr().unwrap();
        transport_a.send_rtp(&packet, addr_b).await.unwrap();

        match tokio::time::timeout(tokio::time::Duration::from_millis(500), events.recv()).await {
            Ok(Ok(RtpEvent::MediaReceived {
                payload: received_payload,
                payload_type,
                timestamp,
                ..
            })) => {
                assert_eq!(payload_type, 0);
                assert_eq!(timestamp, 12345);
                assert_eq!(
                    &received_payload[..],
                    &payload[..],
                    "B should see the decrypted plaintext payload"
                );
            }
            other => panic!("expected MediaReceived, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn srtp_aes256_round_trip_through_real_udp_sockets() {
        let cfg_a = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("srtp-aes256-a".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let cfg_b = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("srtp-aes256-b".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let transport_a = UdpRtpTransport::new(cfg_a).await.unwrap();
        let transport_b = UdpRtpTransport::new(cfg_b).await.unwrap();

        let (a_send, b_recv) = make_aes256_srtp_ctx_pair();
        let (b_send, a_recv) = make_aes256_srtp_ctx_pair();
        transport_a.set_srtp_contexts(a_send, a_recv).await.unwrap();
        transport_b.set_srtp_contexts(b_send, b_recv).await.unwrap();

        let mut events = transport_b.subscribe();
        let header = RtpHeader::new(0, 1, 12345, 0xdead_beef);
        let payload = Bytes::from_static(b"hello aes-256 srtp wire");
        let packet = RtpPacket::new(header, payload.clone());

        let addr_b = transport_b.local_rtp_addr().unwrap();
        transport_a.send_rtp(&packet, addr_b).await.unwrap();

        match tokio::time::timeout(tokio::time::Duration::from_millis(500), events.recv()).await {
            Ok(Ok(RtpEvent::MediaReceived {
                payload: received_payload,
                payload_type,
                timestamp,
                ..
            })) => {
                assert_eq!(payload_type, 0);
                assert_eq!(timestamp, 12345);
                assert_eq!(&received_payload[..], &payload[..]);
            }
            other => panic!("expected MediaReceived, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn srtp_silent_drop_on_auth_failure() {
        // RFC 3711 §3.4 — auth failures MUST be silently dropped.
        // A sends with one key, B is configured with a different
        // (mismatched) recv key — `unprotect` will fail. B's event
        // stream must produce nothing, and the receive task must keep
        // running (so subsequent valid packets would still be
        // processed).
        let cfg_a = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("srtp-drop-a".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let cfg_b = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("srtp-drop-b".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let transport_a = UdpRtpTransport::new(cfg_a).await.unwrap();
        let transport_b = UdpRtpTransport::new(cfg_b).await.unwrap();

        // A: matched pair with itself (key 1).
        let (a_send, _a_unused) = make_srtp_ctx_pair();
        let (_a2, a_recv) = make_srtp_ctx_pair();
        transport_a.set_srtp_contexts(a_send, a_recv).await.unwrap();

        // B: DIFFERENT key — set up a separate pair so unprotect
        // can't authenticate A's packets.
        use crate::srtp::{SrtpCryptoKey, SRTP_AES128_CM_SHA1_80};
        let mismatch_key = vec![0xffu8; 16];
        let mismatch_salt = vec![0xeeu8; 14];
        let b_recv_mismatch = crate::srtp::SrtpContext::new(
            SRTP_AES128_CM_SHA1_80,
            SrtpCryptoKey::new(mismatch_key.clone(), mismatch_salt.clone()),
        )
        .unwrap();
        let b_send_mismatch = crate::srtp::SrtpContext::new(
            SRTP_AES128_CM_SHA1_80,
            SrtpCryptoKey::new(mismatch_key, mismatch_salt),
        )
        .unwrap();
        transport_b
            .set_srtp_contexts(b_send_mismatch, b_recv_mismatch)
            .await
            .unwrap();

        let mut events = transport_b.subscribe();

        let header = RtpHeader::new(0, 1, 12345, 0xdead_beef);
        let payload = Bytes::from_static(b"this should be dropped");
        let packet = RtpPacket::new(header, payload);

        let addr_b = transport_b.local_rtp_addr().unwrap();
        transport_a.send_rtp(&packet, addr_b).await.unwrap();

        // Wait long enough that any forwarded event would have
        // arrived; assert nothing came through.
        let waited =
            tokio::time::timeout(tokio::time::Duration::from_millis(200), events.recv()).await;
        assert!(
            waited.is_err(),
            "auth-failed packet must be silently dropped (got event {:?})",
            waited
        );
    }

    fn audio_again() -> RtpPacket {
        static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(2);
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        RtpPacket::new(
            RtpHeader::new(0, sequence, u32::from(sequence) * 160, 0x000a_0d10),
            Bytes::from_static(&[0xff; 160]),
        )
    }

    /// Extra media is never delivered in the clear: without an SRTP receive
    /// context the packet is dropped, whatever the transport's policy.
    #[tokio::test]
    async fn extra_media_in_the_clear_is_dropped() {
        let config = |name: &str| RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some(name.to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let sender = UdpRtpTransport::new(config("clear-sender")).await.unwrap();
        let receiver = UdpRtpTransport::new(config("clear-receiver"))
            .await
            .unwrap();
        receiver.set_extra_payload_types(&[96]);
        let mut events = receiver.subscribe();
        let mut extra = receiver.subscribe_extra_media();
        let receiver_addr = receiver.local_rtp_addr().unwrap();
        let audio = RtpPacket::new(
            RtpHeader::new(0, 1, 160, 0x0102_0304),
            Bytes::from_static(&[0xff; 160]),
        );
        sender.send_rtp(&audio, receiver_addr).await.unwrap();
        let video = RtpPacket::new(
            RtpHeader::new(96, 7, 90_000, 0x0bad_cafe),
            Bytes::from_static(b"clear video"),
        );
        sender.send_rtp(&video, receiver_addr).await.unwrap();
        // The clear audio packet is delivered as it always was.
        let event = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(RtpEvent::MediaReceived { payload_type, .. }) = events.recv().await {
                    return payload_type;
                }
            }
        })
        .await
        .expect("audio packet");
        assert_eq!(event, 0);
        // The clear video packet goes nowhere: not to the consumer of extra
        // media and not to the session.
        assert!(
            tokio::time::timeout(Duration::from_millis(300), extra.recv())
                .await
                .is_err()
        );
        assert!(tokio::time::timeout(Duration::from_millis(100), async {
            loop {
                if let Ok(RtpEvent::MediaReceived {
                    payload_type: 96, ..
                }) = events.recv().await
                {
                    return;
                }
            }
        })
        .await
        .is_err());
    }

    /// A payload type registered as extra media (a bundled video section)
    /// arrives whole on its own channel, header extensions included, through
    /// SRTP, and never as a `MediaReceived` event of the session's stream.
    /// Every other payload type is delivered as before.
    #[tokio::test]
    async fn extra_payload_types_are_delivered_whole_and_kept_from_the_session() {
        let config = |name: &str| RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some(name.to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let sender = UdpRtpTransport::new(config("extra-sender")).await.unwrap();
        let receiver = UdpRtpTransport::new(config("extra-receiver"))
            .await
            .unwrap();
        let (send, recv) = make_srtp_ctx_pair();
        let (unused_send, unused_recv) = make_srtp_ctx_pair();
        sender.set_srtp_contexts(send, unused_recv).await.unwrap();
        receiver.set_srtp_contexts(unused_send, recv).await.unwrap();
        sender.require_secure_media();
        receiver.require_secure_media();

        receiver.set_extra_payload_types(&[96, 200]);
        let mut events = receiver.subscribe();
        let mut extra = receiver.subscribe_extra_media();
        let receiver_addr = receiver.local_rtp_addr().unwrap();

        // The session's own stream latches the source first; extra media
        // from anywhere else is not delivered.
        let audio = RtpPacket::new(
            RtpHeader::new(0, 1, 160, 0x000a_0d10),
            Bytes::from_static(&[0xff; 160]),
        );
        sender.send_rtp(&audio, receiver_addr).await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(RtpEvent::MediaReceived { payload_type, .. }) = events.recv().await {
                    return payload_type;
                }
            }
        })
        .await
        .expect("audio packet");
        assert_eq!(first, 0);

        let mut video_header = RtpHeader::new(96, 7, 90_000, 0x0bad_cafe);
        video_header.marker = true;
        let mut extensions = crate::packet::extension::RtpHeaderExtensions::new_one_byte();
        extensions
            .add_extension(4, Bytes::from_static(b"q"))
            .unwrap();
        video_header.extension = true;
        video_header.extensions = Some(extensions);
        let video = RtpPacket::new(video_header, Bytes::from_static(b"vp8 payload"));
        sender.send_rtp(&video, receiver_addr).await.unwrap();
        sender
            .send_rtp(&audio_again(), receiver_addr)
            .await
            .unwrap();

        let got = tokio::time::timeout(Duration::from_secs(2), extra.recv())
            .await
            .expect("extra media packet")
            .unwrap();
        assert_eq!(got.packet.header.payload_type, 96);
        assert_eq!(got.packet.header.sequence_number, 7);
        assert_eq!(got.packet.header.ssrc, 0x0bad_cafe);
        assert!(got.packet.header.marker);
        assert_eq!(&got.packet.payload[..], b"vp8 payload");
        let rid = got
            .packet
            .header
            .extensions
            .as_ref()
            .and_then(|extensions| extensions.get_extension(4))
            .expect("header extension survives");
        assert_eq!(&rid.data[..], b"q");

        // The session's event stream sees the next audio packet and no video.
        let event = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(RtpEvent::MediaReceived { payload_type, .. }) = events.recv().await {
                    return payload_type;
                }
            }
        })
        .await
        .expect("audio packet");
        assert_eq!(event, 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), extra.recv())
                .await
                .is_err(),
            "audio must not be delivered as extra media"
        );

        // A second SSRC on the extra payload type is delivered too, and the
        // session's stream stays latched: audio still arrives after it.
        let layer = RtpPacket::new(
            RtpHeader::new(96, 900, 90_000, 0x0bad_f00d),
            Bytes::from_static(b"second layer"),
        );
        sender.send_rtp(&layer, receiver_addr).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), extra.recv())
            .await
            .expect("second SSRC")
            .unwrap();
        assert_eq!(got.packet.header.ssrc, 0x0bad_f00d);
        sender
            .send_rtp(&audio_again(), receiver_addr)
            .await
            .unwrap();
        let event = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(RtpEvent::MediaReceived { payload_type, .. }) = events.recv().await {
                    return payload_type;
                }
            }
        })
        .await
        .expect("audio after a second video SSRC");
        assert_eq!(event, 0);

        // Extra media from another socket is dropped even when it is
        // correctly protected: it is not from the latched source.
        let other = UdpRtpTransport::new(config("extra-other")).await.unwrap();
        let (other_send, other_recv) = make_srtp_ctx_pair();
        other
            .set_srtp_contexts(other_send, other_recv)
            .await
            .unwrap();
        other.require_secure_media();
        let spoof = RtpPacket::new(
            RtpHeader::new(96, 901, 93_000, 0x0bad_f00d),
            Bytes::from_static(b"spoofed"),
        );
        other.send_rtp(&spoof, receiver_addr).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), extra.recv())
                .await
                .is_err(),
            "extra media from an unlatched source was delivered"
        );

        // Payload type 101 registered as extra media is video, not DTMF.
        receiver.set_extra_payload_types(&[96, 101]);
        let on_101 = RtpPacket::new(
            RtpHeader::new(101, 902, 96_000, 0x0bad_cafe),
            Bytes::from_static(&[1, 0x80, 0, 160, 9, 9]),
        );
        sender.send_rtp(&on_101, receiver_addr).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), extra.recv())
            .await
            .expect("payload type 101 as extra media")
            .unwrap();
        assert_eq!(got.packet.header.payload_type, 101);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), async {
                loop {
                    if let Ok(RtpEvent::DtmfEvent { .. }) = events.recv().await {
                        return;
                    }
                }
            })
            .await
            .is_err(),
            "extra media on payload type 101 was read as a telephone event"
        );

        // Clearing the set returns the payload type to the session.
        receiver.set_extra_payload_types(&[]);
        let mut again = RtpHeader::new(96, 903, 99_000, 0x0bad_cafe);
        again.marker = false;
        sender
            .send_rtp(
                &RtpPacket::new(again, Bytes::from_static(b"x")),
                receiver_addr,
            )
            .await
            .unwrap();
        let event = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(RtpEvent::MediaReceived { payload_type, .. }) = events.recv().await {
                    return payload_type;
                }
            }
        })
        .await
        .expect("payload type 96 back on the session");
        assert_eq!(event, 96);
    }

    /// Build a 4-byte RFC 4733 telephone-event wire payload.
    /// `event_code` is 0-15 for DTMF; `end_of_event` is the E bit;
    /// `duration` is in 8 kHz timestamp units.
    fn rfc4733_payload(event_code: u8, end_of_event: bool, volume: u8, duration: u16) -> Bytes {
        let e_bit = if end_of_event { 0b1000_0000 } else { 0 };
        let byte1 = e_bit | (volume & 0b0011_1111);
        let dur = duration.to_be_bytes();
        Bytes::copy_from_slice(&[event_code, byte1, dur[0], dur[1]])
    }

    /// RFC 4733 §2.5.1.3 retransmit dedup. Sender emits three identical
    /// E=1 frames sharing `(ssrc, rtp_timestamp)` for loss resilience.
    /// The transport must collapse them into one `RtpEvent::DtmfEvent`
    /// before downstream consumers see them.
    #[tokio::test]
    async fn test_pt101_three_end_of_event_retransmits_dedup_to_one_event() {
        let cfg1 = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("dtmf-dedup-sender".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let cfg2 = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("dtmf-dedup-receiver".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let sender = UdpRtpTransport::new(cfg1).await.unwrap();
        let receiver = UdpRtpTransport::new(cfg2).await.unwrap();

        let mut events = receiver.subscribe();
        let receiver_addr = receiver.local_rtp_addr().unwrap();

        // Three identical E=1 packets, same ssrc + ts (RFC 4733 §2.5.1.3
        // retransmit shape).
        let payload = rfc4733_payload(
            /*'1'*/ 1, /*end*/ true, /*vol*/ 10, /*dur*/ 800,
        );
        let header = RtpHeader::new(
            /*PT*/ 101,
            /*seq*/ 1,
            /*ts*/ 12345,
            /*ssrc*/ 0xdead_beef,
        );
        for _ in 0..3 {
            let packet = RtpPacket::new(header.clone(), payload.clone());
            sender.send_rtp(&packet, receiver_addr).await.unwrap();
        }

        // First packet → one DtmfEvent.
        match tokio::time::timeout(tokio::time::Duration::from_millis(500), events.recv()).await {
            Ok(Ok(RtpEvent::DtmfEvent {
                event,
                end_of_event,
                ..
            })) => {
                assert_eq!(event, 1);
                assert!(end_of_event);
            }
            other => panic!("expected first DtmfEvent, got {:?}", other),
        }

        // Subsequent retransmits fire no further tone. Each surfaces only as
        // a `DtmfRetransmit` carrying the sequence number it consumed, so a
        // receive-side reorder window can step over it.
        for _ in 0..2 {
            match tokio::time::timeout(tokio::time::Duration::from_millis(500), events.recv()).await
            {
                Ok(Ok(RtpEvent::DtmfRetransmit {
                    sequence_number,
                    timestamp,
                    ssrc,
                    ..
                })) => {
                    assert_eq!(sequence_number, 1);
                    assert_eq!(timestamp, 12345);
                    assert_eq!(ssrc, 0xdead_beef);
                }
                other => panic!("expected DtmfRetransmit, got {:?}", other),
            }
        }
        let leftover =
            tokio::time::timeout(tokio::time::Duration::from_millis(150), events.recv()).await;
        assert!(
            leftover.is_err(),
            "RFC 4733 retransmit must be deduped, got extra event {:?}",
            leftover
        );
    }

    /// Dedup keys on `(peer_addr, ssrc, ts)` because rtp-core has no
    /// dialog scope. Two simultaneous DTMF streams from different peers
    /// that happen to collide on `(ssrc, ts)` must each fire — they're
    /// not retransmits of the same tone.
    #[tokio::test]
    async fn test_pt101_dedup_scoped_by_peer_addr() {
        let mk_cfg = |session_id: &str| RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some(session_id.to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let peer_a = UdpRtpTransport::new(mk_cfg("dtmf-peer-a")).await.unwrap();
        let peer_b = UdpRtpTransport::new(mk_cfg("dtmf-peer-b")).await.unwrap();
        // This test intentionally admits two independent peers to one socket
        // so it can isolate the peer component of the DTMF dedup key. A
        // symmetric-RTP receiver is single-peer by design: after the first
        // packet latches its source, another source must pass rebinding
        // probation and an identical sequence number is rejected.
        // Peer-admission behavior is covered by the dedicated symmetric-RTP
        // tests.
        let mut receiver_config = mk_cfg("dtmf-multi-peer-rx");
        receiver_config.symmetric_rtp = false;
        let receiver = UdpRtpTransport::new(receiver_config).await.unwrap();

        let mut events = receiver.subscribe();
        let receiver_addr = receiver.local_rtp_addr().unwrap();

        // Same `(ssrc, ts)` from two distinct senders. Receiver must
        // emit two events — once per peer.
        let payload = rfc4733_payload(2, true, 10, 800);
        let header = RtpHeader::new(101, 1, 22222, 0xdead_beef);
        let pkt = RtpPacket::new(header.clone(), payload.clone());

        peer_a.send_rtp(&pkt, receiver_addr).await.unwrap();
        peer_b.send_rtp(&pkt, receiver_addr).await.unwrap();

        let first =
            tokio::time::timeout(tokio::time::Duration::from_millis(500), events.recv()).await;
        let second =
            tokio::time::timeout(tokio::time::Duration::from_millis(500), events.recv()).await;
        match (first, second) {
            (
                Ok(Ok(RtpEvent::DtmfEvent {
                    source: addr_first, ..
                })),
                Ok(Ok(RtpEvent::DtmfEvent {
                    source: addr_second,
                    ..
                })),
            ) => {
                assert_ne!(
                    addr_first, addr_second,
                    "expected two DtmfEvents from distinct peer addresses"
                );
            }
            other => panic!("expected two DtmfEvents (one per peer), got {:?}", other),
        }
    }

    #[tokio::test]
    async fn plain_rtp_path_unaffected_when_srtp_unset() {
        // Regression: verify the no-SRTP path still works after the
        // wrapping fields were added. Mirrors the existing
        // `test_udp_transport_event_subscription` shape.
        let cfg1 = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("plain1".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let cfg2 = RtpTransportConfig {
            local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
            local_rtcp_addr: None,
            symmetric_rtp: true,
            rtcp_mux: true,
            session_id: Some("plain2".to_string()),
            use_port_allocator: false,
            buffer_config: Default::default(),
        };
        let t1 = UdpRtpTransport::new(cfg1).await.unwrap();
        let t2 = UdpRtpTransport::new(cfg2).await.unwrap();
        // Neither side touches set_srtp_contexts — both must report
        // SRTP disabled.
        assert!(!t1.srtp_enabled().await);
        assert!(!t2.srtp_enabled().await);

        let mut events = t2.subscribe();
        let header = RtpHeader::new(0, 1, 12345, 0xdead_beef);
        let payload = Bytes::from_static(b"plain rtp payload");
        let packet = RtpPacket::new(header, payload.clone());
        let addr_b = t2.local_rtp_addr().unwrap();
        t1.send_rtp(&packet, addr_b).await.unwrap();
        match tokio::time::timeout(tokio::time::Duration::from_millis(500), events.recv()).await {
            Ok(Ok(RtpEvent::MediaReceived { payload: rcv, .. })) => {
                assert_eq!(&rcv[..], &payload[..]);
            }
            other => panic!("expected plaintext MediaReceived, got {:?}", other),
        }
    }
}
