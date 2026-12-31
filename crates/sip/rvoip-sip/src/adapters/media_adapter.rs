//! Simplified Media Adapter for rvoip-sip
//!
//! Thin translation layer between media-core and state machine.
//! Focuses only on essential media operations and events.

#[cfg(feature = "dtls-srtp")]
use crate::adapters::dtls_negotiator::parse_dtls_offer;
#[cfg(feature = "dtls-srtp")]
use crate::adapters::dtls_negotiator::SetupRole;
use crate::adapters::srtp_negotiator::{
    into_public_negotiation_error, SrtpDetailedResult, SrtpNegotiator, SrtpPair,
};
use crate::api::events::{Event, MediaSecurityKeying, MediaSecurityProfile, MediaSecurityState};
use crate::api::lifecycle::{LifecycleIndex, SessionEventPublisher};
use crate::api::unified::{DtlsSetupRole, MediaMode, SdesBase64Mode};
use crate::cleanup_diag::{self, CleanupStage};
use crate::errors::{Result, SessionError};
use crate::session_lifecycle::{
    ManagedResourceReleaseError, ManagedSessionResource, OwnedOperation, OwnedOperationCompletion,
    ResourceDescriptor, ResourceInstallationSink, ResourceSpec, SessionOperationKind,
};
use crate::session_registry::{SessionRegistryError, SessionRegistryHandle};
use crate::session_store::{SessionState, SessionStateSnapshot, SessionStore};
use crate::state_table::types::SessionId;
use dashmap::DashMap;
use rvoip_media_core::types::AudioFrame;
use rvoip_media_core::{
    relay::controller::{
        AudioSource, BridgeError, BridgeHandle, BridgeMode, MediaConfig, MediaSessionController,
        MediaSessionInfo,
    },
    DialogId,
};
use rvoip_sip_core::sdp::SdpBuilder;
use rvoip_sip_core::types::sdp::{CryptoAttribute, CryptoSuite, ParsedAttribute, SdpSession};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::mpsc;

const DIAG_OFF: u8 = 1;
const DIAG_ON: u8 = 2;
const AUDIO_RECEIVER_CHANNEL_FRAMES: usize = 128;
const MEDIA_CREATE_ALLOCATION_TIMEOUT: Duration = Duration::from_secs(15);
const MEDIA_CREATE_OWNED_OPERATION_TIMEOUT: Duration = Duration::from_secs(30);
const MEDIA_AUDIO_OWNED_OPERATION_TIMEOUT: Duration = Duration::from_secs(30);
const MEDIA_RESOURCE_RELEASE_TIMEOUT: Duration = Duration::from_secs(12);

/// What the application knows about one leg's peer, by session. Nothing is
/// set by default, and a leg without an entry behaves as it always did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LegPeerPolicy {
    /// The leg faces the public internet (a carrier trunk, or an endpoint
    /// that is not behind NAT). On such a leg an SDP connection address
    /// that is private, loopback, link-local or otherwise not globally
    /// routable is refused (`SDPNegotiationFailed`, answered 488). Never set
    /// it for a leg whose endpoints may sit behind NAT: they legitimately
    /// signal private addresses.
    pub public_leg: bool,
    /// IP addresses the signalling edge observed this peer at (the source
    /// of its REGISTER or INVITE). Plain RTP latches only to the signalled
    /// address or one of these.
    pub observed_peer_ips: Vec<IpAddr>,
    /// Plain RTP on this leg may latch to the first sender, whatever
    /// address was signalled: for a peer known to send media from an
    /// address other than its SDP `c=` (some carriers), when the operator
    /// accepts that. Off by default.
    pub latch_any_source: bool,
}

/// Decides an inbound leg's [`LegPeerPolicy`] from its initial INVITE, as
/// received (empty when the bytes were not kept). It is called once, on the
/// path that admits the INVITE, before the session exists: the policy is in
/// force before the application hears of the call and before any SDP is
/// negotiated or answered, so it cannot lose a race with an answer. `None`
/// leaves the leg without a policy.
pub type InboundLegPeerPolicy =
    std::sync::Arc<dyn Fn(&[u8]) -> Option<LegPeerPolicy> + Send + Sync>;

static LEG_PEER_POLICIES: std::sync::LazyLock<DashMap<SessionId, LegPeerPolicy>> =
    std::sync::LazyLock::new(DashMap::new);

/// Set the peer policy of a leg. Call it before the leg's SDP is
/// negotiated: for an inbound call before accepting it, for an outbound
/// call as soon as the session exists. The entry is dropped when the
/// session is removed from the session store (every way a session ends),
/// not with its media: a leg that is renegotiated keeps its policy.
pub fn set_leg_peer_policy(session_id: &SessionId, policy: LegPeerPolicy) {
    LEG_PEER_POLICIES.insert(session_id.clone(), policy);
}

/// The peer policy set for a leg, if any.
pub fn leg_peer_policy(session_id: &SessionId) -> Option<LegPeerPolicy> {
    LEG_PEER_POLICIES
        .get(session_id)
        .map(|entry| entry.value().clone())
}

/// Forget a leg's peer policy.
pub fn clear_leg_peer_policy(session_id: &SessionId) {
    LEG_PEER_POLICIES.remove(session_id);
}

static SRTP_DIAGNOSTICS: AtomicU8 = AtomicU8::new(DIAG_OFF);
static MEDIA_SDP_DIAGNOSTICS: AtomicU8 = AtomicU8::new(DIAG_OFF);

fn bounded_sdp_failure(stage: &'static str, class: &'static str) -> SessionError {
    SessionError::SDPNegotiationFailed(format!(
        "SDP negotiation failed (stage={stage}, class={class})"
    ))
}

#[cfg(feature = "perf-infra-memory-diagnostics")]
fn spawn_memory_tracked<F>(kind: &'static str, future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    rvoip_infra_common::memory_diagnostics::spawn_tracked(kind, future)
}

#[cfg(not(feature = "perf-infra-memory-diagnostics"))]
fn spawn_memory_tracked<F>(_: &'static str, future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(future)
}

/// NEXT_STEPS B.1 diag — process-global cleanup counter so external
/// observers (the `perf_listener` example, integration tests) can read
/// how many sessions have been fully cleaned up without subscribing to
/// the full tracing log. This is wire-light: an `AtomicU64` per
/// process, incremented once per `cleanup_session` exit. The pair to
/// `perf_listener`'s `accepted_total` lets us see at a glance whether
/// the cleanup path is keeping pace with the accept path.
///
/// The instrumentation is unconditional (no env-gate) because the cost
/// is one atomic add per call hangup. Strip the public getter after
/// the 100-CPS knee is resolved if it turns out to be only diagnostic.
pub mod cleanup_session_diag {
    use std::sync::atomic::{AtomicU64, Ordering};

    static CLEANED: AtomicU64 = AtomicU64::new(0);

    /// Increment the cleanup counter. Called from
    /// [`super::MediaAdapter::cleanup_session`].
    pub fn record_cleanup() {
        CLEANED.fetch_add(1, Ordering::Relaxed);
    }

    /// Read the cumulative count of completed cleanups.
    pub fn cleaned_total() -> u64 {
        CLEANED.load(Ordering::Relaxed)
    }
}

fn sdp_origin_session_id(raw_id: &str) -> String {
    let candidate = raw_id
        .strip_prefix("media-session-")
        .or_else(|| raw_id.strip_prefix("session-"))
        .unwrap_or(raw_id);

    if !candidate.is_empty() && candidate.bytes().all(|b| b.is_ascii_digit()) {
        return candidate.to_string();
    }

    if let Ok(uuid) = uuid::Uuid::parse_str(candidate) {
        let bytes = uuid.as_u128().to_be_bytes();
        let low = u64::from_be_bytes(bytes[8..16].try_into().expect("uuid low bytes"));
        return low.max(1).to_string();
    }

    let mut hash = 14_695_981_039_346_656_037u64;
    for byte in raw_id.bytes() {
        hash ^= byte as u64;
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    hash.max(1).to_string()
}

fn advance_sdp_origin(session: &mut SessionState) -> (String, u64) {
    if session.sdp_origin_session_id.is_empty() {
        session.sdp_origin_session_id = sdp_origin_session_id(&session.session_id.0);
    }
    session.sdp_origin_version = session.sdp_origin_version.saturating_add(1);
    (
        session.sdp_origin_session_id.clone(),
        session.sdp_origin_version,
    )
}

fn direction_attribute(direction: crate::types::MediaDirection) -> &'static str {
    match direction {
        crate::types::MediaDirection::SendRecv => "sendrecv",
        crate::types::MediaDirection::SendOnly => "sendonly",
        crate::types::MediaDirection::RecvOnly => "recvonly",
        crate::types::MediaDirection::Inactive => "inactive",
    }
}

/// The audio stream's RTCP address from `a=rtcp:<port> [IN IP4|IP6 <addr>]`
/// (RFC 3605), with `default_ip` (the stream's connection address) when the
/// attribute names no address. `None` without the attribute, for port 0, or
/// for an address that does not parse.
fn audio_rtcp_address(session: &SdpSession, default_ip: IpAddr) -> Option<SocketAddr> {
    let audio = session
        .media_descriptions
        .iter()
        .find(|m| m.media == "audio")?;
    audio.generic_attributes.iter().find_map(|attribute| {
        let ParsedAttribute::Rtcp(rtcp) = attribute else {
            return None;
        };
        if rtcp.port == 0 {
            return None;
        }
        let ip = match rtcp.connection_address.as_deref() {
            Some(address) => address.parse().ok()?,
            None => default_ip,
        };
        Some(SocketAddr::new(ip, rtcp.port))
    })
}

fn audio_rtcp_mux(session: &SdpSession) -> bool {
    session
        .media_descriptions
        .iter()
        .find(|m| m.media == "audio")
        .is_some_and(|m| {
            m.generic_attributes
                .iter()
                .any(|a| matches!(a, ParsedAttribute::RtcpMux))
        })
}

/// Whether an SDP description asks for RFC 3611 VoIP-metrics reports:
/// `a=rtcp-xr` naming `voip-metrics`, at session level or on the audio
/// media (RFC 3611 §5.1).
fn sdp_requests_voip_metrics_xr(session: &SdpSession) -> bool {
    fn names_voip_metrics(attribute: &ParsedAttribute) -> bool {
        match attribute {
            ParsedAttribute::Value(name, value) | ParsedAttribute::Other(name, Some(value)) => {
                name.eq_ignore_ascii_case("rtcp-xr")
                    && value
                        .split_ascii_whitespace()
                        .any(|format| format.eq_ignore_ascii_case("voip-metrics"))
            }
            _ => false,
        }
    }
    session.generic_attributes.iter().any(names_voip_metrics)
        || session
            .media_descriptions
            .iter()
            .find(|m| m.media == "audio")
            .is_some_and(|m| m.generic_attributes.iter().any(names_voip_metrics))
}

fn validate_rtcp_mux(session: &SdpSession, required: bool) -> SrtpDetailedResult<()> {
    if required && !audio_rtcp_mux(session) {
        return Err(bounded_sdp_failure("rtcp-mux", "required").into());
    }
    Ok(())
}

fn audio_direction(session: &SdpSession) -> Option<rvoip_sip_core::MediaDirection> {
    session
        .media_descriptions
        .iter()
        .find(|m| m.media == "audio")
        .and_then(|m| m.direction)
        .or(session.direction)
}

fn sip_direction_to_session(
    direction: rvoip_sip_core::MediaDirection,
) -> crate::types::MediaDirection {
    match direction {
        rvoip_sip_core::MediaDirection::SendRecv => crate::types::MediaDirection::SendRecv,
        rvoip_sip_core::MediaDirection::SendOnly => crate::types::MediaDirection::SendOnly,
        rvoip_sip_core::MediaDirection::RecvOnly => crate::types::MediaDirection::RecvOnly,
        rvoip_sip_core::MediaDirection::Inactive => crate::types::MediaDirection::Inactive,
    }
}

fn answer_direction_for_offer(
    offer_direction: &Option<rvoip_sip_core::MediaDirection>,
) -> crate::types::MediaDirection {
    match offer_direction.unwrap_or(rvoip_sip_core::MediaDirection::SendRecv) {
        rvoip_sip_core::MediaDirection::SendRecv => crate::types::MediaDirection::SendRecv,
        rvoip_sip_core::MediaDirection::SendOnly => crate::types::MediaDirection::RecvOnly,
        rvoip_sip_core::MediaDirection::RecvOnly => crate::types::MediaDirection::SendOnly,
        rvoip_sip_core::MediaDirection::Inactive => crate::types::MediaDirection::Inactive,
    }
}

/// Packet time this endpoint sends Opus with, in milliseconds (`a=ptime`).
const OPUS_PTIME_MS: u32 = 20;

/// RFC 3264 §8.4: an SDP without ICE whose connection address is
/// unspecified (`0.0.0.0`, `::`) puts the stream on hold whatever its
/// direction attribute says: the peer names no address to receive at.
fn held_direction(
    direction: Option<rvoip_sip_core::MediaDirection>,
) -> Option<rvoip_sip_core::MediaDirection> {
    use rvoip_sip_core::MediaDirection as Direction;
    Some(match direction.unwrap_or(Direction::SendRecv) {
        Direction::SendRecv | Direction::SendOnly => Direction::SendOnly,
        Direction::RecvOnly | Direction::Inactive => Direction::Inactive,
    })
}

fn local_direction_from_remote_answer(
    answer_direction: &Option<rvoip_sip_core::MediaDirection>,
) -> crate::types::MediaDirection {
    match answer_direction.unwrap_or(rvoip_sip_core::MediaDirection::SendRecv) {
        rvoip_sip_core::MediaDirection::SendRecv => crate::types::MediaDirection::SendRecv,
        rvoip_sip_core::MediaDirection::SendOnly => crate::types::MediaDirection::RecvOnly,
        rvoip_sip_core::MediaDirection::RecvOnly => crate::types::MediaDirection::SendOnly,
        rvoip_sip_core::MediaDirection::Inactive => crate::types::MediaDirection::Inactive,
    }
}

fn srtp_diagnostics_enabled() -> bool {
    SRTP_DIAGNOSTICS.load(Ordering::Relaxed) == DIAG_ON
}

fn media_diagnostics_enabled() -> bool {
    MEDIA_SDP_DIAGNOSTICS.load(Ordering::Relaxed) == DIAG_ON
}

fn sdp_diagnostics_enabled() -> bool {
    srtp_diagnostics_enabled() || media_diagnostics_enabled()
}

pub(crate) fn set_sdp_diagnostics(srtp_enabled: bool, media_enabled: bool) {
    SRTP_DIAGNOSTICS.store(
        if srtp_enabled { DIAG_ON } else { DIAG_OFF },
        Ordering::Relaxed,
    );
    MEDIA_SDP_DIAGNOSTICS.store(
        if media_enabled { DIAG_ON } else { DIAG_OFF },
        Ordering::Relaxed,
    );
}

#[derive(Clone, Copy)]
enum SdpDiagnostic {
    RemoteAnswer,
    RemoteOffer,
    LocalAnswer,
    LocalOffer,
    SdesAnswerAccepted,
    SdesOfferAccepted,
    SdesOfferRejected,
    SrtpContextsInstalled,
}

impl SdpDiagnostic {
    const fn label(self) -> &'static str {
        match self {
            Self::RemoteAnswer => "remote_sdp_answer",
            Self::RemoteOffer => "remote_sdp_offer",
            Self::LocalAnswer => "local_sdp_answer",
            Self::LocalOffer => "local_sdp_offer",
            Self::SdesAnswerAccepted => "sdes_answer_accepted",
            Self::SdesOfferAccepted => "sdes_offer_accepted",
            Self::SdesOfferRejected => "sdes_offer_rejected",
            Self::SrtpContextsInstalled => "srtp_contexts_installed",
        }
    }
}

fn emit_srtp_diag(event: SdpDiagnostic) {
    eprintln!("SRTP_DIAG event={}", event.label());
    tracing::info!(event = event.label(), "SRTP diagnostic milestone");
}

fn emit_media_diag(event: SdpDiagnostic) {
    eprintln!("MEDIA_DIAG event={}", event.label());
    tracing::info!(event = event.label(), "media diagnostic milestone");
}

fn emit_sdp_diag(event: SdpDiagnostic) {
    if srtp_diagnostics_enabled() {
        emit_srtp_diag(event);
    }
    if media_diagnostics_enabled() {
        emit_media_diag(event);
    }
}

fn audio_transport(session: &SdpSession) -> Option<&str> {
    session
        .media_descriptions
        .iter()
        .find(|m| m.media == "audio")
        .map(|m| m.protocol.as_str())
}

#[cfg(feature = "dtls-srtp")]
fn fingerprint_hex(fingerprint: &[u8; 32]) -> String {
    fingerprint
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(feature = "dtls-srtp")]
fn setup_role_to_dtls_role(role: SetupRole) -> Result<rvoip_media_core::DtlsRole> {
    match role {
        SetupRole::Active => Ok(rvoip_media_core::DtlsRole::Client),
        SetupRole::Passive => Ok(rvoip_media_core::DtlsRole::Server),
        SetupRole::Actpass | SetupRole::Holdconn => Err(SessionError::SDPNegotiationFailed(
            format!("cannot start a DTLS handshake with unresolved setup role {role:?}"),
        )),
    }
}

#[cfg(feature = "dtls-srtp")]
fn dtls_profile_to_crypto_suite(
    profile: &rvoip_rtp_core::srtp::SrtpCryptoSuite,
) -> Result<CryptoSuite> {
    use rvoip_rtp_core::srtp::{SrtpAuthenticationAlgorithm, SrtpEncryptionAlgorithm};

    match (
        profile.encryption,
        profile.authentication,
        profile.key_length,
        profile.tag_length,
    ) {
        (SrtpEncryptionAlgorithm::AesCm, SrtpAuthenticationAlgorithm::HmacSha1_80, 16, 10) => {
            Ok(CryptoSuite::AesCm128HmacSha1_80)
        }
        (SrtpEncryptionAlgorithm::AesCm, SrtpAuthenticationAlgorithm::HmacSha1_32, 16, 4) => {
            Ok(CryptoSuite::AesCm128HmacSha1_32)
        }
        (SrtpEncryptionAlgorithm::AesCm, SrtpAuthenticationAlgorithm::HmacSha1_80, 32, 10) => {
            Ok(CryptoSuite::AesCm256HmacSha1_80)
        }
        (SrtpEncryptionAlgorithm::AesCm, SrtpAuthenticationAlgorithm::HmacSha1_32, 32, 4) => {
            Ok(CryptoSuite::AesCm256HmacSha1_32)
        }
        _ => Err(SessionError::MediaError(
            "DTLS selected an unsupported SRTP protection profile".to_string(),
        )),
    }
}

#[cfg(feature = "dtls-srtp")]
fn dtls_protection_profiles(
    suites: &[CryptoSuite],
) -> Result<Vec<rvoip_rtp_core::dtls_srtp::SrtpProtectionProfile>> {
    use rvoip_rtp_core::dtls_srtp::SrtpProtectionProfile;

    suites
        .iter()
        .map(|suite| match suite {
            CryptoSuite::AesCm128HmacSha1_80 => {
                Ok(SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80)
            }
            CryptoSuite::AesCm128HmacSha1_32 => {
                Ok(SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_32)
            }
            unsupported => Err(SessionError::ConfigError(format!(
                "DTLS-SRTP profile {unsupported:?} is not supported"
            ))),
        })
        .collect()
}

/// NEXT_STEPS C2 — lookup helper from RTP payload type to the
/// `a=rtpmap:` value (without the PT prefix). Returns `None` for
/// payload types we don't know how to advertise; callers should
/// skip emitting an rtpmap for those (legal per RFC 4566 for
/// static PTs 0/8 etc., but a builder convention here is to emit
/// rtpmap for every PT for explicitness).
pub(crate) fn rtpmap_for_pt(pt: u8) -> Option<&'static str> {
    match pt {
        0 => Some("PCMU/8000"),
        8 => Some("PCMA/8000"),
        9 => Some("G722/8000"),
        13 => Some("CN/8000"),
        18 => Some("G729/8000"),
        TELEPHONE_EVENT_PT => Some("telephone-event/8000"),
        TELEPHONE_EVENT_48K_PT => Some("telephone-event/48000"),
        // RFC 4867 transport configurations are mutually incompatible bit
        // patterns, so each is offered as its own payload type rather than
        // negotiated down. Wideband first: it is the HD-voice codec.
        AMR_WB_BE_PT => Some("AMR-WB/16000"),
        AMR_WB_OA_PT => Some("AMR-WB/16000"),
        AMR_NB_BE_PT => Some("AMR/8000"),
        AMR_NB_OA_PT => Some("AMR/8000"),
        111 => Some("opus/48000/2"),
        _ => None,
    }
}

/// The payload type this endpoint offers `telephone-event/8000` on. In an
/// answer the offerer's number is used instead, whatever it is (M5).
pub(crate) const TELEPHONE_EVENT_PT: u8 = 101;
/// The payload type this endpoint offers `telephone-event/48000` on, next
/// to Opus: RFC 4733 §2.1 has events use the audio codec's RTP clock, and
/// Opus runs at 48 kHz (RFC 7587). Browsers use the same number.
pub(crate) const TELEPHONE_EVENT_48K_PT: u8 = 110;
/// The events this endpoint sends and reads: DTMF 0-9, `*`, `#`, A-D.
const TELEPHONE_EVENT_FMTP: &str = "0-15";

/// Payload types of this endpoint's own offers that are not a codec:
/// comfort noise and the two telephone-event mappings.
const fn is_local_auxiliary_pt(payload_type: u8) -> bool {
    matches!(
        payload_type,
        13 | TELEPHONE_EVENT_PT | TELEPHONE_EVENT_48K_PT
    )
}

/// M5: the clock rate `payload_type` has in `session`'s audio section when
/// its rtpmap is RFC 4733 `telephone-event`, whatever the number.
///
/// telephone-event is a dynamic payload: only the rtpmap says which number
/// carries it, and its clock rate follows the audio codec it sits next to
/// (8000 next to G.711, 48000 next to Opus, 16000 next to AMR-WB).
fn telephone_event_rate(session: &SdpSession, payload_type: u8) -> Option<u32> {
    let mapping = audio_rtpmap(session, payload_type)?;
    let mono = mapping
        .encoding_params
        .as_deref()
        .is_none_or(|channels| channels == "1");
    (mapping
        .encoding_name
        .eq_ignore_ascii_case("telephone-event")
        && mono
        && matches!(mapping.clock_rate, 8_000 | 16_000 | 32_000 | 48_000))
    .then_some(mapping.clock_rate)
}

/// Whether `payload_type` in `session` is not a codec: comfort noise or a
/// telephone-event mapping.
fn is_auxiliary_payload(session: &SdpSession, payload_type: u8) -> bool {
    payload_type == 13 || telephone_event_rate(session, payload_type).is_some()
}

/// M5: the telephone-event mapping to use with an audio codec at
/// `audio_clock_rate`, from the `formats` both sides kept, as `described`
/// maps them.
///
/// The mapping at the audio clock rate is the right one (RFC 4733 §2.1). A
/// peer that mapped events only at another rate (Opus with only
/// `telephone-event/8000` is common on SIP phones) still gets them, read
/// and written in the clock its rtpmap states. `None`: no telephone-event
/// on this leg, and digits need another channel such as SIP INFO.
fn select_telephone_event(
    described: &SdpSession,
    formats: &[String],
    audio_clock_rate: u32,
) -> Option<rvoip_rtp_core::transport::TelephoneEventFormat> {
    let mappings: Vec<rvoip_rtp_core::transport::TelephoneEventFormat> = formats
        .iter()
        .filter_map(|format| format.parse::<u8>().ok())
        .filter_map(|payload_type| {
            telephone_event_rate(described, payload_type).map(|clock_rate| {
                rvoip_rtp_core::transport::TelephoneEventFormat {
                    payload_type,
                    clock_rate,
                }
            })
        })
        .collect();
    mappings
        .iter()
        .find(|mapping| mapping.clock_rate == audio_clock_rate)
        .or_else(|| mappings.first())
        .copied()
}

/// M5: a re-offer on a leg whose telephone-event mapping the peer chose
/// keeps that mapping (RFC 3264 §8.3.2: a payload type keeps its meaning
/// for the session), instead of this endpoint's own numbers.
///
/// Returns the formats to offer and the mapping to describe the peer's
/// number with. When the peer's number is one this offer uses for a codec,
/// the re-offer carries no telephone-event rather than two meanings for one
/// number.
fn offer_formats_keeping_telephone_event(
    mut formats: Vec<u8>,
    negotiated: Option<rvoip_rtp_core::transport::TelephoneEventFormat>,
) -> (
    Vec<u8>,
    Option<rvoip_rtp_core::transport::TelephoneEventFormat>,
) {
    let Some(negotiated) = negotiated else {
        return (formats, None);
    };
    let ours = matches!(
        (negotiated.payload_type, negotiated.clock_rate),
        (TELEPHONE_EVENT_PT, 8_000) | (TELEPHONE_EVENT_48K_PT, 48_000)
    );
    if ours
        || !formats
            .iter()
            .any(|pt| matches!(*pt, TELEPHONE_EVENT_PT | TELEPHONE_EVENT_48K_PT))
    {
        return (formats, None);
    }
    formats.retain(|pt| !matches!(*pt, TELEPHONE_EVENT_PT | TELEPHONE_EVENT_48K_PT));
    if formats.contains(&negotiated.payload_type) {
        tracing::warn!(
            payload_type = negotiated.payload_type,
            "the peer's telephone-event payload type is a codec in this offer; \
             offering no telephone-event"
        );
        return (formats, None);
    }
    formats.push(negotiated.payload_type);
    (formats, Some(negotiated))
}

/// AMR-WB, bandwidth-efficient framing (the RFC 4867 default).
pub(crate) const AMR_WB_BE_PT: u8 = 104;
/// AMR-WB, octet-aligned framing.
pub(crate) const AMR_WB_OA_PT: u8 = 105;
/// AMR-NB, bandwidth-efficient framing.
pub(crate) const AMR_NB_BE_PT: u8 = 106;
/// AMR-NB, octet-aligned framing.
pub(crate) const AMR_NB_OA_PT: u8 = 107;

/// NEXT_STEPS C2 — `a=fmtp:` value for payload types that require
/// one. Returns `None` for codecs that work fine without an fmtp.
#[cfg(test)]
pub(crate) fn fmtp_for_pt(pt: u8) -> Option<&'static str> {
    fmtp_for_pt_with_g729_annex_b(pt, true)
}

/// The `a=rtpmap` to put in an answer for `pt`.
///
/// For a *dynamic* payload type the answer must carry an rtpmap: the number
/// alone means nothing, and RFC 3264 requires the answerer to describe what it
/// accepted. [`rtpmap_for_pt`] is keyed on the payload types this stack
/// assigns, so the moment we answer on a number the *peer* chose it returns
/// `None` and the line is silently omitted.
///
/// Asterisk exposed this immediately: it offers AMR on payload type 98, we
/// answered `m=audio ... 98` with an `a=fmtp:98` and no `a=rtpmap:98`, and it
/// tore the call down with 488 Not Acceptable Here. Two rvoip endpoints never
/// hit it, because they both use the same constants and the table always has
/// an answer.
///
/// So the offer's own rtpmap is echoed when there is one, and the local table
/// is the fallback for static types.
fn answer_rtpmap_for_pt(offer: &SdpSession, pt: u8) -> Option<String> {
    if let Some(mapping) = audio_rtpmap(offer, pt) {
        let mut rtpmap = format!("{}/{}", mapping.encoding_name, mapping.clock_rate);
        // Channels are written only when the peer wrote them: `AMR/8000/1` and
        // `AMR/8000` are equivalent, but echoing the offer's exact spelling
        // keeps the answer a mirror rather than a paraphrase.
        if let Some(params) = mapping.encoding_params.as_ref() {
            rtpmap.push('/');
            rtpmap.push_str(params);
        }
        return Some(rtpmap);
    }
    rtpmap_for_pt(pt).map(ToString::to_string)
}

/// The `a=fmtp` to put in an answer for `pt`.
///
/// For every codec but AMR this is the fixed per-payload-type string
/// [`fmtp_for_pt_with_g729_annex_b`] returns.
///
/// # Why AMR cannot use that table
///
/// RFC 4867 §8.3.1 makes the transport-format parameters — `octet-align`,
/// `crc`, `robust-sorting`, `interleaving`, `channels` — a mutually
/// incompatible set that an answerer must echo rather than renegotiate. The
/// table keys on *our* payload-type constants, which says nothing about what
/// the peer actually offered on that number:
///
/// - a peer offering `octet-align=1` on PT 104, our bandwidth-efficient
///   number, was answered with no fmtp at all — so we advertised
///   bandwidth-efficient and then transmitted octet-aligned, because the codec
///   is configured from the offer. Unparseable audio, no error;
/// - a peer using its own dynamic number gets nothing from a table keyed on
///   ours.
///
/// So the answer echoes the offer's transport parameters for that payload
/// type. `mode-set` and the rest are deliberately not echoed: they constrain
/// which modes may be used rather than how a frame is laid out, and an
/// answerer states its own.
fn answer_fmtp_for_pt(offer: &SdpSession, pt: u8, g729_annex_b: bool) -> Option<String> {
    // M5: telephone-event is whatever number the offer mapped to it, and
    // one of our own numbers is something else when the offer says so.
    if telephone_event_rate(offer, pt).is_some() {
        return Some(TELEPHONE_EVENT_FMTP.to_string());
    }
    if matches!(pt, TELEPHONE_EVENT_PT | TELEPHONE_EVENT_48K_PT)
        && audio_rtpmap(offer, pt).is_some()
    {
        return None;
    }
    if !sdp_payload_is_amr(offer, pt) {
        return fmtp_for_pt_with_g729_annex_b(pt, g729_annex_b).map(ToString::to_string);
    }

    let offered = audio_fmtp_params(offer, pt).unwrap_or_default();
    let mut echoed: Vec<&str> = Vec::new();
    for part in offered.split(';') {
        let trimmed = part.trim();
        let Some((name, value)) = trimmed.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"');
        let name = name.trim().to_ascii_lowercase();
        // Only the parameters that decide the bit layout, and only when set:
        // an explicit `octet-align=0` means the default, which is stated by
        // omission.
        let carries =
            matches!(name.as_str(), "octet-align" | "crc" | "robust-sorting") && value == "1";
        // `mode-set` is different in kind, and omitting it was a real
        // compliance gap. RFC 4867 §8.1 makes it bi-directional — one active
        // set for both directions — and §8.3.1 requires the answer to carry
        // the offered set or reject the payload type outright. Answering
        // silently reads as "no restriction", which is the opposite of what
        // a peer that named one asked for.
        //
        // Echoed verbatim rather than re-rendered, so a set we would order or
        // space differently still goes back byte-identical. Our own encoder
        // was already constrained correctly — the negotiated fmtp on the
        // answering side is read from the *offer* — so this changes what we
        // say, not what we send.
        let is_mode_set = name == "mode-set" && !value.is_empty();
        if carries || is_mode_set {
            echoed.push(trimmed);
        }
    }
    // `max-red` is not a transport parameter and is not echoed: each side
    // declares its own. Ours is always 0 — see
    // [`fmtp_for_pt_with_g729_annex_b`].
    //
    // `mode-change-period` and `-neighbor` are not echoed either, and for the
    // opposite reason to `mode-set`: they are declarative about what the
    // *sender* must do, so each side states its own and obeys the other's.
    // Ours are already applied from the peer's offer in `AmrAdapter::new`.
    echoed.push("max-red=0");
    Some(echoed.join("; "))
}

/// Whether `pt` in this offer is mapped to one of the AMR encodings.
fn sdp_payload_is_amr(offer: &SdpSession, pt: u8) -> bool {
    audio_rtpmap(offer, pt).is_some_and(|mapping| {
        mapping.encoding_name.eq_ignore_ascii_case("AMR")
            || mapping.encoding_name.eq_ignore_ascii_case("AMR-WB")
    })
}

/// Render `mode-set` for an AMR payload type, or `None` when unrestricted.
///
/// RFC 4867 §8.1: the list is ascending, comma-separated, and its members are
/// mode *indices* — 0..=7 narrowband, 0..=8 wideband. Out-of-range members are
/// dropped rather than offered, because a mode-set naming a mode the variant
/// does not have is one a conforming peer may reject the payload type over,
/// and silently trading a whole codec for a typo is a bad trade.
///
/// Sorted and deduplicated so the same set always renders the same way: this
/// string goes into an offer that a peer must echo back byte-comparably.
fn amr_mode_set_param(pt: u8, modes: &[u8]) -> Option<String> {
    let top = match pt {
        AMR_WB_OA_PT | AMR_WB_BE_PT => 8,
        AMR_NB_OA_PT | AMR_NB_BE_PT => 7,
        _ => return None,
    };
    let mut permitted: Vec<u8> = modes.iter().copied().filter(|m| *m <= top).collect();
    permitted.sort_unstable();
    permitted.dedup();
    if permitted.is_empty() {
        return None;
    }
    Some(format!(
        "mode-set={}",
        permitted
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",")
    ))
}

/// The fmtp this endpoint puts in an *offer*, including any AMR `mode-set`
/// the application asked for.
///
/// Separate from [`fmtp_for_pt_with_g729_annex_b`] because a mode-set is a
/// per-session choice rather than a property of the payload type, and because
/// the answer path must echo the offerer's set rather than assert its own.
pub(crate) fn offer_fmtp_for_pt(
    pt: u8,
    g729_annex_b: bool,
    amr_mode_set: Option<&[u8]>,
) -> Option<String> {
    let base = fmtp_for_pt_with_g729_annex_b(pt, g729_annex_b)?;
    let param = amr_mode_set.and_then(|modes| amr_mode_set_param(pt, modes));
    Some(match param {
        Some(param) => format!("{base}; {param}"),
        None => base.to_string(),
    })
}

pub(crate) fn fmtp_for_pt_with_g729_annex_b(pt: u8, g729_annex_b: bool) -> Option<&'static str> {
    match pt {
        18 if g729_annex_b => Some("annexb=yes"),
        18 => Some("annexb=no"),
        TELEPHONE_EVENT_PT | TELEPHONE_EVENT_48K_PT => Some(TELEPHONE_EVENT_FMTP),
        // `max-red=0` says this endpoint wants no redundant transmissions.
        // RFC 4867 §8.1 makes an *absent* max-red mean no limit, so a peer in
        // poor coverage may start repeating frames without asking — and this
        // stack concatenates every frame-block in a payload as if it were new
        // audio, which would turn redundancy into a stutter. Declining it is
        // honest; handling it needs the timestamp arithmetic of §4.3, which is
        // not implemented.
        //
        // `mode-set` stays absent, which is what an endpoint supporting every
        // mode should say. Bandwidth-efficient is the RFC 4867 default and is
        // stated by omitting `octet-align` rather than by setting it to 0.
        AMR_WB_OA_PT | AMR_NB_OA_PT => Some("octet-align=1; max-red=0"),
        AMR_WB_BE_PT | AMR_NB_BE_PT => Some("max-red=0"),
        // Opus (PT 111) defaults are fine for VoIP without fmtp; a
        // production deployment may want `useinbandfec=1; minptime=10`.
        _ => None,
    }
}

fn parse_annex_b_param(parameters: &str) -> Option<bool> {
    parameters.split(';').find_map(|part| {
        let (name, value) = part.trim().split_once('=')?;
        if !name.trim().eq_ignore_ascii_case("annexb") {
            return None;
        }
        match value.trim().trim_matches('"').to_ascii_lowercase().as_str() {
            "yes" | "true" | "1" => Some(true),
            "no" | "false" | "0" => Some(false),
            _ => None,
        }
    })
}

/// The raw `a=fmtp` parameter string for `payload_type` in the audio stream.
///
/// Returns `None` when the payload type has no `a=fmtp` line, which is
/// meaningful rather than missing data: for AMR it selects every RFC 4867
/// default (bandwidth-efficient framing, all modes).
fn audio_fmtp_params(session: &SdpSession, payload_type: u8) -> Option<String> {
    let format = payload_type.to_string();
    session
        .media_descriptions
        .iter()
        .find(|m| m.media.eq_ignore_ascii_case("audio"))
        .and_then(|m| m.get_fmtp(&format))
        .map(|fmtp| fmtp.parameters.clone())
}

fn audio_fmtp_annex_b(session: &SdpSession, payload_type: u8) -> Option<bool> {
    let format = payload_type.to_string();
    session
        .media_descriptions
        .iter()
        .find(|m| m.media == "audio")
        .and_then(|m| m.get_fmtp(&format))
        .and_then(|fmtp| parse_annex_b_param(&fmtp.parameters))
}

fn negotiated_g729_annex_b(session: &SdpSession, local_annex_b: bool) -> bool {
    local_annex_b && audio_fmtp_annex_b(session, 18).unwrap_or(true)
}

fn select_primary_audio_payload(described: &SdpSession, formats: &[String]) -> Option<u8> {
    formats
        .iter()
        .filter_map(|format| format.parse::<u8>().ok())
        .find(|payload_type| !is_auxiliary_payload(described, *payload_type))
}

#[cfg(test)]
fn select_primary_audio_payload_from_session(session: &SdpSession) -> Option<u8> {
    session
        .media_descriptions
        .iter()
        .find(|m| m.media == "audio")
        .and_then(|m| select_primary_audio_payload(session, &m.formats))
}

#[cfg(test)]
fn codec_name_for_payload(payload_type: u8, g729_annex_b: bool) -> String {
    match payload_type {
        0 => "PCMU",
        8 => "PCMA",
        9 => "G722",
        13 => "CN",
        18 if g729_annex_b => "G729BA",
        18 => "G729A",
        101 => "telephone-event",
        AMR_WB_BE_PT | AMR_WB_OA_PT => "AMR-WB",
        AMR_NB_BE_PT | AMR_NB_OA_PT => "AMR",
        111 => "opus",
        _ => return format!("PT{}", payload_type),
    }
    .to_string()
}

fn payload_codec_available(payload_type: u8) -> bool {
    match payload_type {
        0 | 8 | 13 | TELEPHONE_EVENT_PT => true,
        // Offered only next to Opus, whose clock it shares.
        TELEPHONE_EVENT_48K_PT => cfg!(feature = "opus"),
        18 => cfg!(feature = "g729"),
        111 => cfg!(feature = "opus"),
        AMR_WB_BE_PT | AMR_WB_OA_PT => cfg!(feature = "amr-wb"),
        AMR_NB_BE_PT | AMR_NB_OA_PT => cfg!(feature = "amr-nb"),
        // G.722 remains wire-parseable but has no encoder/decoder.
        9 => false,
        _ => false,
    }
}

fn sdp_payload_codec_available(session: &SdpSession, payload_type: u8) -> bool {
    let mapping = audio_rtpmap(session, payload_type);
    let mapping_matches = |name: &str, rate: u32, channels: &[u8]| {
        mapping.is_some_and(|mapping| {
            let mapped_channels = mapping
                .encoding_params
                .as_deref()
                .unwrap_or("1")
                .parse::<u8>()
                .ok();
            mapping.encoding_name.eq_ignore_ascii_case(name)
                && mapping.clock_rate == rate
                && mapped_channels.is_some_and(|value| channels.contains(&value))
        })
    };
    match payload_type {
        0 => mapping.is_none() || mapping_matches("PCMU", 8_000, &[1]),
        8 => mapping.is_none() || mapping_matches("PCMA", 8_000, &[1]),
        13 => mapping.is_none() || mapping_matches("CN", 8_000, &[1]),
        18 => cfg!(feature = "g729") && (mapping.is_none() || mapping_matches("G729", 8_000, &[1])),
        // Dynamic payload types carry no fixed meaning, so dispatch on the
        // encoding name the peer declared rather than assuming one codec owns
        // the whole range. This is what lets AMR and Opus coexist above 96,
        // and telephone-event sit on any number (M5): it always requires an
        // explicit RFC 4733 mapping.
        96..=127 => {
            telephone_event_rate(session, payload_type).is_some()
                || mapping_matches("opus", 48_000, &[1, 2]) && cfg!(feature = "opus")
                || mapping_matches("AMR-WB", 16_000, &[1]) && cfg!(feature = "amr-wb")
                || mapping_matches("AMR", 8_000, &[1]) && cfg!(feature = "amr-nb")
        }
        _ => false,
    }
}

fn audio_rtpmap(
    session: &SdpSession,
    payload_type: u8,
) -> Option<&rvoip_sip_core::types::sdp::RtpMapAttribute> {
    session
        .media_descriptions
        .iter()
        .find(|media| media.media.eq_ignore_ascii_case("audio"))?
        .generic_attributes
        .iter()
        .find_map(|attribute| match attribute {
            ParsedAttribute::RtpMap(mapping) if mapping.payload_type == payload_type => {
                Some(mapping)
            }
            _ => None,
        })
}

fn negotiated_audio_shape_from_sdp(
    session: &SdpSession,
    payload_type: u8,
    g729_annex_b: bool,
) -> Result<(String, u32, u8)> {
    let mapping = audio_rtpmap(session, payload_type);
    let (wire_name, clock_rate, channels) = if let Some(mapping) = mapping {
        let channels = mapping
            .encoding_params
            .as_deref()
            .unwrap_or("1")
            .parse::<u8>()
            .map_err(|_| bounded_sdp_failure("codec", "invalid-channels"))?;
        (mapping.encoding_name.as_str(), mapping.clock_rate, channels)
    } else {
        match payload_type {
            0 => ("PCMU", 8_000, 1),
            8 => ("PCMA", 8_000, 1),
            9 => ("G722", 8_000, 1),
            18 => ("G729", 8_000, 1),
            _ => return Err(bounded_sdp_failure("codec", "missing-rtpmap")),
        }
    };

    let canonical = if wire_name.eq_ignore_ascii_case("PCMU") {
        "PCMU"
    } else if wire_name.eq_ignore_ascii_case("PCMA") {
        "PCMA"
    } else if wire_name.eq_ignore_ascii_case("G729") {
        if !cfg!(feature = "g729") {
            return Err(bounded_sdp_failure("codec", "g729-disabled"));
        }
        if g729_annex_b {
            "G729BA"
        } else {
            "G729A"
        }
    } else if wire_name.eq_ignore_ascii_case("opus") {
        if !cfg!(feature = "opus") {
            return Err(bounded_sdp_failure("codec", "opus-disabled"));
        }
        "opus"
    } else if wire_name.eq_ignore_ascii_case("AMR-WB") {
        if !cfg!(feature = "amr-wb") {
            return Err(bounded_sdp_failure("codec", "amr-wb-disabled"));
        }
        "AMR-WB"
    } else if wire_name.eq_ignore_ascii_case("AMR") {
        if !cfg!(feature = "amr-nb") {
            return Err(bounded_sdp_failure("codec", "amr-nb-disabled"));
        }
        "AMR"
    } else if wire_name.eq_ignore_ascii_case("G722") {
        return Err(bounded_sdp_failure("codec", "g722-unsupported"));
    } else {
        return Err(bounded_sdp_failure("codec", "unsupported"));
    };

    let valid_shape = if canonical.eq_ignore_ascii_case("opus") {
        clock_rate == 48_000 && matches!(channels, 1 | 2)
    } else if canonical.eq_ignore_ascii_case("AMR-WB") {
        // AMR-WB is the one 16 kHz codec here. Its clock rate is what
        // distinguishes it from AMR on the wire when both are offered.
        clock_rate == 16_000 && channels == 1
    } else {
        clock_rate == 8_000 && channels == 1
    };
    if !valid_shape {
        return Err(bounded_sdp_failure("codec", "invalid-shape"));
    }
    let valid_payload_identity = match payload_type {
        0 => canonical == "PCMU",
        8 => canonical == "PCMA",
        18 => canonical.starts_with("G729"),
        // Any dynamic payload type may carry any of these; the rtpmap decided
        // which, and the shape check above already validated the clock rate.
        96..=127 => {
            canonical.eq_ignore_ascii_case("opus")
                || canonical.eq_ignore_ascii_case("AMR-WB")
                || canonical.eq_ignore_ascii_case("AMR")
        }
        _ => false,
    };
    if !valid_payload_identity {
        return Err(bounded_sdp_failure("codec", "payload-identity"));
    }

    Ok((canonical.to_string(), clock_rate, channels))
}

fn validate_uac_audio_answer(
    offer: &SdpSession,
    answer: &SdpSession,
    g729_annex_b: bool,
) -> Result<(u8, String, u32, u8)> {
    let offered_audio = offer
        .media_descriptions
        .iter()
        .find(|media| media.media.eq_ignore_ascii_case("audio"))
        .ok_or_else(|| bounded_sdp_failure("remote-answer", "missing-local-audio-offer"))?;
    let answered_audio = answer
        .media_descriptions
        .iter()
        .find(|media| media.media.eq_ignore_ascii_case("audio"))
        .ok_or_else(|| bounded_sdp_failure("remote-answer", "missing-audio"))?;

    let mut primary_payloads = Vec::new();
    for format in &answered_audio.formats {
        let payload_type = format
            .parse::<u8>()
            .map_err(|_| bounded_sdp_failure("remote-answer", "invalid-payload"))?;
        if !offered_audio
            .formats
            .iter()
            .any(|offered| offered == format)
        {
            // RFC 3264 says an answer may only repeat formats from the offer,
            // but real gateways/carriers append auxiliary formats we did not
            // offer (commonly telephone-event, sometimes CN). Ignore those
            // unknown formats instead of failing the call: the primary audio
            // format still has to come from the offer (checked below).
            tracing::debug!(payload_type, "ignoring answer format that was not offered");
            continue;
        }
        if !sdp_payload_codec_available(answer, payload_type) {
            return Err(bounded_sdp_failure("remote-answer", "unsupported-payload"));
        }
        if !is_auxiliary_payload(answer, payload_type) {
            // RFC 3264 permits an answer to retain multiple formats from the
            // offer. Validate every dynamic primary payload before choosing
            // the answerer's first (preferred) format for this media session.
            if payload_type >= 96 {
                let offer_map = audio_rtpmap(offer, payload_type)
                    .ok_or_else(|| bounded_sdp_failure("remote-answer", "missing-offer-rtpmap"))?;
                let answer_map = audio_rtpmap(answer, payload_type)
                    .ok_or_else(|| bounded_sdp_failure("remote-answer", "missing-answer-rtpmap"))?;
                if !offer_map
                    .encoding_name
                    .eq_ignore_ascii_case(&answer_map.encoding_name)
                    || offer_map.clock_rate != answer_map.clock_rate
                    || offer_map.encoding_params != answer_map.encoding_params
                {
                    return Err(bounded_sdp_failure(
                        "remote-answer",
                        "changed-dynamic-payload",
                    ));
                }
            }
            primary_payloads.push(payload_type);
        }
    }
    let payload_type = primary_payloads
        .first()
        .copied()
        .ok_or_else(|| bounded_sdp_failure("remote-answer", "missing-primary-payload"))?;
    if !sdp_payload_codec_available(answer, payload_type) {
        return Err(bounded_sdp_failure("remote-answer", "unsupported-payload"));
    }
    let negotiated_annex_b = payload_type == 18 && negotiated_g729_annex_b(answer, g729_annex_b);
    let (codec, clock_rate, channels) =
        negotiated_audio_shape_from_sdp(answer, payload_type, negotiated_annex_b)?;

    Ok((payload_type, codec, clock_rate, channels))
}

/// M5: the telephone-event mapping an answer agreed to: a format the offer
/// listed and the answer kept and maps to `telephone-event`.
fn answered_telephone_event(
    offer: &SdpSession,
    answer: &SdpSession,
    audio_clock_rate: u32,
) -> Option<rvoip_rtp_core::transport::TelephoneEventFormat> {
    let audio = |session: &SdpSession| {
        session
            .media_descriptions
            .iter()
            .find(|media| media.media.eq_ignore_ascii_case("audio"))
            .map(|media| media.formats.clone())
            .unwrap_or_default()
    };
    let offered = audio(offer);
    let kept: Vec<String> = audio(answer)
        .into_iter()
        .filter(|format| offered.contains(format))
        .collect();
    select_telephone_event(answer, &kept, audio_clock_rate)
}

/// Whether the audio section lists comfort noise: static payload type 13,
/// not remapped to something else.
fn audio_lists_comfort_noise(session: &SdpSession) -> bool {
    session
        .media_descriptions
        .iter()
        .find(|media| media.media.eq_ignore_ascii_case("audio"))
        .is_some_and(|media| media.formats.iter().any(|format| format == "13"))
        && sdp_payload_codec_available(session, 13)
}

fn exact_initial_uac_offer(session: &SessionState) -> Option<&str> {
    session
        .initial_invite_offer_sdp
        .as_deref()
        .or(session.local_sdp.as_deref())
}

/// Build the SDP answer that declines an offered audio m-line per
/// RFC 3264 §6 / RFC 4568 §7.3. Port=0 signals refusal; the proto is
/// echoed from the offer so the peer can distinguish a policy
/// rejection from a parse error. A single dummy `0` format is
/// included because some peers (and some validators) reject m-lines
/// with an empty `<fmt>` list, even though RFC 3264 allows it.
pub(crate) fn build_port_zero_rejection_sdp(
    origin_session_id: &str,
    origin_version: u64,
    local_ip: &str,
    offered_transport: &str,
) -> Result<String> {
    let version_str = origin_version.to_string();
    let session = SdpBuilder::new("Session")
        .origin("-", origin_session_id, &version_str, "IN", "IP4", local_ip)
        .connection("IN", "IP4", local_ip)
        .time("0", "0")
        .media_audio(0, offered_transport)
        .formats(&["0"])
        .done()
        .build()
        .map_err(|_| bounded_sdp_failure("answer-build", "builder"))?;
    Ok(session.to_string())
}

fn unsupported_media_facade(operation: &str) -> SessionError {
    SessionError::InvalidTransition(format!(
        "{operation} is not backed by a media-core implementation; refusing to report fabricated success"
    ))
}

/// Audio format for recording
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub enum AudioFormat {
    Wav,
    Raw,
    Mp3,
}

/// Recording configuration
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RecordingConfig {
    /// Path where the recording should be saved
    pub file_path: String,

    /// Audio format for the recording
    pub format: AudioFormat,

    /// Sample rate in Hz (e.g., 8000, 16000, 48000)
    pub sample_rate: u32,

    /// Number of channels (1 = mono, 2 = stereo)
    pub channels: u16,

    /// Include mixed audio from both legs (for conference recording)
    pub include_mixed: bool,

    /// Save separate tracks for each leg
    pub separate_tracks: bool,
}

impl Default for RecordingConfig {
    fn default() -> Self {
        Self {
            file_path: "/tmp/recording.wav".to_string(),
            format: AudioFormat::Wav,
            sample_rate: 8000,
            channels: 1,
            include_mixed: false,
            separate_tracks: false,
        }
    }
}

/// Recording status information
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RecordingStatus {
    pub is_recording: bool,
    pub is_paused: bool,
    pub duration_seconds: f64,
    pub file_size_bytes: u64,
}

/// Negotiated media configuration
const fn default_negotiated_clock_rate() -> u32 {
    8_000
}

const fn default_negotiated_channels() -> u8 {
    1
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NegotiatedConfig {
    pub local_addr: SocketAddr,
    pub remote_addr: SocketAddr,
    pub codec: String,
    #[serde(default)]
    pub payload_type: u8,
    #[serde(default = "default_negotiated_clock_rate")]
    pub clock_rate: u32,
    #[serde(default = "default_negotiated_channels")]
    pub channels: u8,
    /// Raw `a=fmtp` parameters agreed for `payload_type`, if the negotiated
    /// SDP carried any.
    ///
    /// Deliberately unparsed. Interpreting format parameters is the codec
    /// layer's job — for AMR they select the wire framing itself
    /// (`octet-align`) and the permitted bit rates (`mode-set`), and a relay
    /// that ignores them frames packets the peer cannot parse. Carrying the
    /// string keeps that knowledge out of the signalling layer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_fmtp: Option<String>,
    pub local_direction: crate::types::MediaDirection,
    pub remote_direction: crate::types::MediaDirection,
}

/// Validated offer/answer result waiting for its SIP commit boundary.
#[derive(Debug, Clone)]
struct StagedMediaNegotiation {
    config: NegotiatedConfig,
    stable_local_direction: crate::types::MediaDirection,
    srtp_negotiated: bool,
    /// `a=rtcp-mux` was both offered and answered (RFC 5761 §5.1.1). Only
    /// then may periodic RTCP share the single RTP socket and port.
    rtcp_mux: bool,
    /// The peer's SDP asked for RFC 3611 VoIP-metrics XR (`a=rtcp-xr`).
    rtcp_xr: bool,
    /// The peer's RTCP address from its `a=rtcp:` line (RFC 3605), used by
    /// a separate RTCP socket when mux was not negotiated.
    remote_rtcp_addr: Option<SocketAddr>,
    /// M5: the RFC 4733 telephone-event mapping both sides agreed, or
    /// `None` when the exchange agreed none.
    telephone_event: Option<rvoip_rtp_core::transport::TelephoneEventFormat>,
    /// Whether comfort noise (RFC 3389, payload type 13) is in both the
    /// offer and the answer. Without it no PT 13 packet is sent to the peer.
    comfort_noise: bool,
    #[cfg(feature = "dtls-srtp")]
    dtls: Option<StagedDtlsHandshake>,
    /// What the session's ICE runtime does when this exchange commits.
    ice: Option<StagedIce>,
}

#[cfg(feature = "dtls-srtp")]
#[derive(Debug, Clone)]
struct StagedDtlsHandshake {
    provider: crate::DtlsProvider,
    role: SetupRole,
    expected_remote_fingerprint_sha256: [u8; 32],
    /// The `a=tls-id` each side gave for this association (RFC 8842);
    /// `None` for a side that sent none.
    local_tls_id: Option<String>,
    remote_tls_id: Option<String>,
}

/// The DTLS association a session committed: kept across re-offers so an
/// unchanged fingerprint and setup keep it (RFC 8842 §5) instead of
/// starting a new handshake.
#[cfg(feature = "dtls-srtp")]
#[derive(Clone)]
struct EstablishedDtls {
    provider: crate::DtlsProvider,
    identity: rvoip_rtp_core::dtls_srtp::DtlsIdentity,
    /// This side's resolved role (`active` or `passive`).
    local_role: SetupRole,
    remote_fingerprint_sha256: [u8; 32],
    /// The `a=tls-id` this side announced for the association, when it
    /// announced one. A re-offer or answer that keeps the association
    /// repeats it (RFC 8842 section 5).
    local_tls_id: Option<String>,
    /// The peer's `a=tls-id` for the association, when it sent one.
    remote_tls_id: Option<String>,
}

#[cfg(feature = "dtls-srtp")]
impl EstablishedDtls {
    /// Whether the peer's `tls-id` says this is another association
    /// (RFC 8842 section 4): it sent one before, sends one now, and they
    /// differ. A peer that sent none then or sends none now is judged by
    /// its fingerprint and setup alone, as before tls-id.
    fn tls_id_changed(&self, now: Option<&str>) -> bool {
        matches!((self.remote_tls_id.as_deref(), now), (Some(before), Some(now)) if before != now)
    }

    /// Whether a re-offer keeps this association: the same peer
    /// certificate, and a setup that is `actpass` or the role the peer
    /// already has.
    fn continued_by_offer(&self, offer: &crate::adapters::dtls_negotiator::DtlsOffer) -> bool {
        let peer_role = match self.local_role {
            SetupRole::Passive => SetupRole::Active,
            SetupRole::Active => SetupRole::Passive,
            other => other,
        };
        offer.fingerprint_sha256 == self.remote_fingerprint_sha256
            && (offer.setup_role == SetupRole::Actpass || offer.setup_role == peer_role)
            && !self.tls_id_changed(offer.tls_id.as_deref())
    }

    /// Whether an answer to our re-offer (which repeated our certificate)
    /// keeps this association: the same peer certificate and the same
    /// resulting roles.
    fn continued_by_answer(&self, answer: &crate::adapters::dtls_negotiator::DtlsOffer) -> bool {
        answer.fingerprint_sha256 == self.remote_fingerprint_sha256
            && answer.setup_role.complementary() == self.local_role
            && !self.tls_id_changed(answer.tls_id.as_deref())
    }
}

/// An ICE action that waits for its offer/answer exchange to commit, and
/// is dropped with it on rollback.
#[derive(Clone)]
enum StagedIce {
    /// Hand the peer's material to the running agent.
    Apply(crate::adapters::ice_adapter::RemoteIce),
    /// RFC 8445 §9 restart on `local` with the peer's new material.
    Restart {
        local: rvoip_ice_core::Credentials,
        remote: crate::adapters::ice_adapter::RemoteIce,
    },
    /// The peer declined ICE (or its SDP is ice-mismatched): stop the agent
    /// and release the ICE hold on the media destination.
    Stop,
}

impl std::fmt::Debug for StagedIce {
    // Credentials stay out of debug output.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Apply(_) => "Apply",
            Self::Restart { .. } => "Restart",
            Self::Stop => "Stop",
        })
    }
}

/// Exact key for pre-commit media artifacts. Production always uses the
/// generation-qualified registry handle; the raw-ID variant exists only for
/// isolated unit tests that exercise lane-owned helpers without a registry.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum MediaNegotiationKey {
    Exact(SessionRegistryHandle),
    #[cfg(test)]
    Unit(SessionId),
}

/// Reversible lower-media application held across one SIP response or ACK
/// write. Dropping the embedded SRTP token commits its context replacement.
pub(crate) struct PreparedMediaNegotiation {
    session_id: SessionId,
    negotiation_key: MediaNegotiationKey,
    remote_addr: SocketAddr,
    previous_media_security: Option<MediaSecurityState>,
    lower: Option<PreparedLowerMediaNegotiation>,
    /// Mux was negotiated, so a separate RTCP port can go once this commits.
    rtcp_mux: bool,
    #[cfg(feature = "dtls-srtp")]
    dtls: Option<StagedDtlsHandshake>,
    ice: Option<StagedIce>,
}

struct PreparedLowerMediaNegotiation {
    exact_media: ExactMediaSession,
    previous_config: MediaConfig,
    /// The telephone-event mapping before this exchange, for a rollback.
    previous_telephone_event: Option<Option<rvoip_rtp_core::transport::TelephoneEventFormat>>,
    previous_comfort_noise: Option<bool>,
    srtp_rollback: Option<rvoip_rtp_core::transport::SrtpContextRollback>,
    stable_local_direction: crate::types::MediaDirection,
}

#[derive(Clone)]
struct MediaSessionBinding {
    handle: SessionRegistryHandle,
    dialog_id: DialogId,
    resource: Weak<MediaSessionResource>,
}

/// One generation-qualified live media allocation resolved from the resource
/// owner and canonical registry association. Retaining the strong resource
/// reference prevents a weak binding from disappearing during a lower-layer
/// call; callers revalidate the same exact owner after any await that can race
/// cleanup.
struct ExactMediaSession {
    handle: SessionRegistryHandle,
    dialog_id: DialogId,
    _resource: Arc<MediaSessionResource>,
}

impl MediaSessionBinding {
    fn matches(&self, handle: &SessionRegistryHandle, dialog_id: &DialogId) -> bool {
        self.handle == *handle && self.dialog_id == *dialog_id
    }
}

struct MediaCreateReservationGuard {
    reservations: Arc<DashMap<SessionId, SessionRegistryHandle>>,
    handle: SessionRegistryHandle,
}

impl MediaCreateReservationGuard {
    fn new(
        reservations: Arc<DashMap<SessionId, SessionRegistryHandle>>,
        handle: SessionRegistryHandle,
    ) -> Self {
        Self {
            reservations,
            handle,
        }
    }
}

impl Drop for MediaCreateReservationGuard {
    fn drop(&mut self) {
        self.reservations
            .remove_if(self.handle.session_id(), |_, owner| owner == &self.handle);
    }
}

/// Exact ownership of one media-core allocation and its canonical association.
///
/// The lifecycle authority retains this resource across caller cancellation.
/// Explicit state-machine cleanup and authority teardown both enter the same
/// `OnceCell`, so the lower dialog is stopped exactly once even when terminal
/// events race each other.
#[derive(Clone)]
struct MediaSessionResource {
    controller: Arc<MediaSessionController>,
    store: Weak<SessionStore>,
    handle: SessionRegistryHandle,
    dialog_id: DialogId,
    core_media_allocated: bool,
    create_reservations: Arc<DashMap<SessionId, SessionRegistryHandle>>,
    bindings: Arc<DashMap<SessionId, MediaSessionBinding>>,
    media_sessions: Arc<DashMap<SessionId, MediaSessionInfo>>,
    audio_receivers: Arc<DashMap<SessionId, mpsc::Sender<AudioFrame>>>,
    cleanup_attempt_total: Arc<AtomicU64>,
    cleanup_mapped_total: Arc<AtomicU64>,
    cleanup_media_session_removed_total: Arc<AtomicU64>,
    cleanup_audio_receiver_removed_total: Arc<AtomicU64>,
    released: Arc<tokio::sync::OnceCell<()>>,
}

impl MediaSessionResource {
    fn new(
        adapter: &MediaAdapter,
        handle: SessionRegistryHandle,
        dialog_id: DialogId,
    ) -> Arc<Self> {
        Arc::new(Self {
            controller: Arc::clone(&adapter.controller),
            store: Arc::downgrade(&adapter.store),
            handle,
            dialog_id,
            core_media_allocated: adapter.signaling_only_local_port().is_none(),
            create_reservations: Arc::clone(&adapter.media_create_reservations),
            bindings: Arc::clone(&adapter.media_resources),
            media_sessions: Arc::clone(&adapter.media_sessions),
            audio_receivers: Arc::clone(&adapter.audio_receivers),
            cleanup_attempt_total: Arc::clone(&adapter.cleanup_attempt_total),
            cleanup_mapped_total: Arc::clone(&adapter.cleanup_mapped_total),
            cleanup_media_session_removed_total: Arc::clone(
                &adapter.cleanup_media_session_removed_total,
            ),
            cleanup_audio_receiver_removed_total: Arc::clone(
                &adapter.cleanup_audio_receiver_removed_total,
            ),
            released: Arc::new(tokio::sync::OnceCell::new()),
        })
    }

    /// Release lower-layer media exactly once without publishing session state.
    ///
    /// State-machine actions call this while they own the exact session lane;
    /// their working `SessionState` remains the sole source of the subsequent
    /// canonical store commit. Retained lifecycle teardown calls
    /// [`Self::release_once`], which additionally reconciles store and registry
    /// ownership after the lower resource is gone.
    async fn release_lower_once(&self) -> std::result::Result<(), ManagedResourceReleaseError> {
        self.released
            .get_or_try_init(|| async {
                let session_id = self.handle.session_id();
                let guard = cleanup_diag::stage_guard(CleanupStage::MediaCleanup, &session_id.0);
                self.cleanup_attempt_total.fetch_add(1, Ordering::Relaxed);

                let binding_matches = self
                    .bindings
                    .get(session_id)
                    .is_some_and(|binding| binding.matches(&self.handle, &self.dialog_id));
                if self.core_media_allocated || binding_matches {
                    self.cleanup_mapped_total.fetch_add(1, Ordering::Relaxed);
                }

                if self.core_media_allocated {
                    let _ = self
                        .controller
                        .remove_audio_frame_callback(&self.dialog_id)
                        .await;
                    self.controller
                        .stop_media(&self.dialog_id)
                        .await
                        .map_err(|_| ManagedResourceReleaseError::new("media-stop-failed"))?;
                }

                if self
                    .media_sessions
                    .remove_if(session_id, |_, info| info.dialog_id == self.dialog_id)
                    .is_some()
                {
                    self.cleanup_media_session_removed_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                if binding_matches && self.audio_receivers.remove(session_id).is_some() {
                    self.cleanup_audio_receiver_removed_total
                        .fetch_add(1, Ordering::Relaxed);
                }
                self.bindings.remove_if(session_id, |_, binding| {
                    binding.matches(&self.handle, &self.dialog_id)
                });
                self.create_reservations
                    .remove_if(session_id, |_, owner| owner == &self.handle);

                cleanup_session_diag::record_cleanup();
                tracing::debug!(
                    session_id = %session_id,
                    dialog_id = %self.dialog_id,
                    "released exact media session resource"
                );
                guard.finish_success();
                Ok(())
            })
            .await
            .map(|_| ())
    }

    /// Reconcile retained state only for rollback or quiesced lifecycle
    /// teardown. This deliberately sits outside the lower-release `OnceCell`:
    /// an active lane may already have released the lower allocation and left
    /// the state mutation for its canonical executor commit.
    fn release_retained_ownership(&self) -> std::result::Result<(), ManagedResourceReleaseError> {
        let Some(store) = self.store.upgrade() else {
            return Ok(());
        };
        store
            .clear_media_session_retained_exact(&self.handle, &self.dialog_id)
            .map_err(|_| ManagedResourceReleaseError::new("media-state-release-failed"))?;
        match store
            .registry()
            .clear_media_handle_retained(&self.handle, &self.dialog_id)
        {
            Ok(_)
            | Err(SessionRegistryError::SlotMissing)
            | Err(SessionRegistryError::RevisionMismatch) => Ok(()),
            Err(_) => Err(ManagedResourceReleaseError::new(
                "media-registry-release-failed",
            )),
        }
    }

    async fn release_once(&self) -> std::result::Result<(), ManagedResourceReleaseError> {
        self.release_lower_once().await?;
        self.release_retained_ownership()
    }
}

impl ManagedSessionResource for MediaSessionResource {
    fn descriptor(&self) -> ResourceDescriptor {
        ResourceDescriptor::new("sip-media-session", self.dialog_id.to_string())
    }

    fn cancel(&self) {
        // The retained owned operation observes the lifecycle cancellation
        // signal. Async socket/controller cleanup belongs to `release`.
    }

    fn release(
        &self,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = std::result::Result<(), ManagedResourceReleaseError>>
                + Send
                + 'static,
        >,
    > {
        let resource = self.clone();
        Box::pin(async move { resource.release_once().await })
    }
}

async fn rollback_owned_media<T>(
    operation: OwnedOperation,
    value: T,
) -> OwnedOperationCompletion<T> {
    operation
        .rollback(value)
        .await
        .unwrap_or_else(|_| panic!("media allocation exact rollback failed"))
}

async fn rollback_uncommitted_media<T>(
    operation: OwnedOperation,
    installation_sink: ResourceInstallationSink,
    resource: Arc<MediaSessionResource>,
    value: T,
) -> OwnedOperationCompletion<T> {
    if resource.release_once().await.is_ok() {
        installation_sink
            .confirm_unused()
            .unwrap_or_else(|_| panic!("media allocation unused confirmation failed"));
    } else {
        installation_sink
            .capture_at_install(resource as Arc<dyn ManagedSessionResource>)
            .unwrap_or_else(|_| panic!("failed media rollback could not retain exact ownership"));
    }
    rollback_owned_media(operation, value).await
}

/// Minimal media adapter - just translates between media-core and state machine
pub struct MediaAdapter {
    /// Media-core controller
    pub(crate) controller: Arc<MediaSessionController>,

    /// Session store for updating IDs
    pub(crate) store: Arc<SessionStore>,

    /// Private admission fence for media creation. This is not a published
    /// routing map; it only prevents concurrent creates for one exact session
    /// from allocating or rolling back each other's lower dialog.
    media_create_reservations: Arc<DashMap<SessionId, SessionRegistryHandle>>,

    /// Exact lifecycle binding for the managed media resource. Values retain
    /// a weak reference because the authority is the resource owner.
    media_resources: Arc<DashMap<SessionId, MediaSessionBinding>>,

    /// Store media session info for SDP generation
    media_sessions: Arc<DashMap<SessionId, MediaSessionInfo>>,

    /// Audio frame channels for receiving decoded audio from media-core
    audio_receivers: Arc<DashMap<SessionId, mpsc::Sender<AudioFrame>>>,

    /// Perf diagnostics for media lifecycle and active audio churn.
    session_create_attempt_total: Arc<AtomicU64>,
    session_create_success_total: Arc<AtomicU64>,
    session_create_failed_total: Arc<AtomicU64>,
    cleanup_attempt_total: Arc<AtomicU64>,
    cleanup_mapped_total: Arc<AtomicU64>,
    cleanup_fallback_total: Arc<AtomicU64>,
    cleanup_media_session_removed_total: Arc<AtomicU64>,
    cleanup_audio_receiver_removed_total: Arc<AtomicU64>,
    audio_subscriber_created_total: Arc<AtomicU64>,
    audio_subscriber_disconnected_total: Arc<AtomicU64>,
    audio_send_frames_total: Arc<AtomicU64>,
    audio_send_samples_total: Arc<AtomicU64>,

    /// Local IP for SDP generation
    local_ip: IpAddr,

    /// Port range for media
    media_port_start: u16,
    media_port_end: u16,

    /// Whether to allocate media-core sessions or generate SDP only.
    media_mode: MediaMode,

    // ==== RFC 4568 SDES-SRTP state (Step 2B) ====
    /// Whether to attach `a=crypto:` lines to outgoing offers and to
    /// answer with `RTP/SAVP` when peer offers SRTP. When `false`,
    /// the adapter behaves like the pre-2B baseline (plain RTP/AVP).
    offer_srtp: bool,
    /// Offer `a=rtcp-mux` (RFC 5761) on every outgoing offer so periodic
    /// RTCP flows on the single media socket when the peer accepts it.
    /// From [`Config::offer_rtcp_mux`](crate::api::unified::Config::offer_rtcp_mux).
    offer_rtcp_mux: bool,
    /// Strict mode: offers also carry `a=rtcp-mux-only` (RFC 8858) and an
    /// offer or answer without `a=rtcp-mux` fails negotiation.
    rtcp_mux_required: bool,
    /// Reserve RTP + 1 for a separate RTCP socket when the peer may decline
    /// mux. From [`Config::rtcp_non_mux`](crate::api::unified::Config::rtcp_non_mux).
    rtcp_non_mux: bool,
    /// Send RFC 3611 VoIP-metrics XR to peers whose SDP asks for it.
    rtcp_xr_voip_metrics: bool,
    /// Allow the RFC 3550 §6.2 reduced minimum RTCP interval.
    rtcp_reduced_minimum_interval: bool,
    /// ICE posture, from [`Config::ice`](crate::api::unified::Config::ice).
    ice_policy: crate::adapters::ice_adapter::SipIcePolicy,
    /// One ICE runtime (agent + pump task) per media session.
    ice: Arc<crate::adapters::ice_adapter::IceRuntimes>,
    /// Settings new ICE runtimes start with.
    ice_tuning: crate::adapters::ice_adapter::IceTuning,

    /// When `true`, refuse to fall back to plaintext RTP. UAC: a
    /// remote SDP without acceptable `a=crypto:` causes the
    /// negotiation function to return `Err`. UAS: an offer without
    /// `a=crypto:` is rejected with the same `Err`, which the state
    /// machine surfaces as `488 Not Acceptable Here`.
    srtp_required: bool,

    /// From `Config::accept_plain_rtp_offers`: an inbound offer on `RTP/AVP`
    /// with no keying is answered with plain RTP, exempt from
    /// `srtp_required` and `rtcp_mux_required` for that call.
    accept_plain_rtp_offers: bool,

    /// Video policy, from `Config::video`. `None`: every video section is
    /// declined.
    video_config: Option<crate::adapters::video::VideoConfig>,
    /// Per-session video switch and negotiated video sections.
    video: Arc<crate::adapters::video::VideoRegistry<MediaNegotiationKey>>,

    /// AMR discontinuous transmission, from `Config::amr_dtx`. Sender-side
    /// local policy: it is stamped into the media configuration when the
    /// negotiated codec is applied, and media-core turns it into the codec's
    /// own DTX switch. Nothing negotiates it (RFC 4867 has no fmtp for DTX).
    amr_dtx: bool,

    /// Automatic AMR codec mode requests, from `Config::amr_auto_cmr`.
    /// Carried and stamped exactly like `amr_dtx`.
    amr_auto_cmr: bool,

    /// Crypto suites to offer in preference order when `offer_srtp`
    /// is set. Default: AES-CM-128 + HMAC-SHA1-80 then -32 per
    /// RFC 4568 §6.2.1 MTI plus low-bandwidth fallback.
    srtp_offered_suites: Vec<CryptoSuite>,

    /// Inbound RFC 4568 key-material Base64 validation policy. This is a
    /// compact immutable adapter setting and is read only during SDP work.
    sdes_base64_mode: SdesBase64Mode,

    /// UAC-side state held between `generate_sdp_offer` and
    /// `negotiate_sdp_as_uac`. The offerer-role `SrtpNegotiator`
    /// holds our locally-generated keys keyed by tag.
    pending_srtp_offerers: Arc<DashMap<MediaNegotiationKey, SrtpNegotiator>>,

    /// Negotiated SRTP context pairs keyed by session. Phase 2B.2
    /// will read these out and hand them to media-core's
    /// `start_secure_media`.
    negotiated_srtp: Arc<DashMap<MediaNegotiationKey, SrtpPair>>,

    /// Whether offers and answers use RFC 5763/5764 DTLS-SRTP instead of
    /// RFC 4568 SDES when SRTP policy is enabled.
    offer_dtls_srtp: bool,

    /// Role advertised in outgoing DTLS-SRTP offers.
    dtls_setup_role: DtlsSetupRole,
    #[cfg(feature = "dtls-srtp")]
    dtls_provider: crate::DtlsProvider,
    #[cfg(feature = "dtls-srtp")]
    pub(crate) inbound_leg_media: Option<crate::InboundLegMedia>,
    /// [`crate::api::unified::Config::inbound_leg_peer_policy`].
    pub(crate) inbound_leg_peer_policy: Option<InboundLegPeerPolicy>,

    /// Per-negotiation certificate identity retained until the exact SIP
    /// answer/ACK commit boundary starts the handshake.
    #[cfg(feature = "dtls-srtp")]
    pending_dtls_identities:
        Arc<DashMap<MediaNegotiationKey, rvoip_rtp_core::dtls_srtp::DtlsIdentity>>,

    /// The DTLS association each session committed, for RFC 8842 §5
    /// continuity across re-offers. Removed with the session's media.
    #[cfg(feature = "dtls-srtp")]
    established_dtls: Arc<DashMap<MediaNegotiationKey, EstablishedDtls>>,
    /// The `a=tls-id` this side announced for a DTLS association that is
    /// being negotiated and is not established yet (RFC 8842).
    #[cfg(feature = "dtls-srtp")]
    pending_dtls_tls_ids: Arc<DashMap<MediaNegotiationKey, String>>,

    /// SDP results that passed validation but have not crossed their exact
    /// SIP offer/answer commit boundary.
    staged_media_negotiations: Arc<DashMap<MediaNegotiationKey, StagedMediaNegotiation>>,

    /// Global event coordinator for publishing RFC 4733 DTMF events
    /// onto the rvoip-sip API event bus. Populated at boot via
    /// [`Self::set_global_coordinator`]; `None` in tests that bypass
    /// the full wiring.
    pub(crate) global_coordinator: Arc<
        tokio::sync::RwLock<
            Option<Arc<rvoip_infra_common::events::coordinator::GlobalEventCoordinator>>,
        >,
    >,

    /// App-level event publisher that updates lifecycle before bus delivery.
    pub(crate) app_event_publisher: Arc<tokio::sync::RwLock<Option<SessionEventPublisher>>>,

    /// Static public RTP-side address advertised in SDP `c=` / `o=` /
    /// `m=audio` lines. `None` falls back to per-session STUN discovery or
    /// the local bind address.
    public_rtp_addr: std::sync::RwLock<Option<SocketAddr>>,

    /// STUN server used to discover each live RTP socket's exact public
    /// mapping before rendering SDP.
    stun_server: Option<String>,

    /// Sprint 3 C1 — when `true`, generated offers and answers
    /// advertise PT 13 (RFC 3389 Comfort Noise) alongside the
    /// PCMU + PCMA + telephone-event format set. Set at coordinator
    /// boot from `Config::comfort_noise_enabled`.
    comfort_noise_enabled: bool,

    /// Sprint 3.5 C2 swap — when `true` (default), the answer's
    /// format list is the strict RFC 3264 §6 intersection of the
    /// offered formats and our supported set, in offerer-preference
    /// order. When `false`, the answer always advertises our full
    /// supported set (legacy pre-Sprint-3.5 behaviour). Set at
    /// coordinator boot from `Config::strict_codec_matching`.
    strict_codec_matching: bool,

    /// RTP payload types to advertise in outgoing offers and accept on inbound
    /// matching. Default `[0, 8, 101]` (PCMU + PCMA + telephone-event) is the
    /// beta full-media set. Comfort Noise (PT 13) is independently controlled
    /// by `comfort_noise_enabled` for back-compat with existing callers and is
    /// inserted into the list automatically when enabled.
    ///
    /// This low-level adapter can still render SDP metadata for additional
    /// payload types in tests, but `Config::validate` rejects codec sets that
    /// media-core cannot encode/decode for beta full-media operation.
    offered_codecs: Vec<u8>,

    /// G.729 Annex B VAD/DTX/CNG SDP policy. When PT 18 is offered, we emit
    /// `a=fmtp:18 annexb=yes` when this is true and `annexb=no` when false.
    /// Answers disable Annex B when either side advertises `annexb=no`.
    g729_annex_b: bool,

    /// The AMR modes this endpoint restricts a session to, offered as
    /// RFC 4867 `mode-set`. `None` offers no restriction, which is what an
    /// endpoint supporting every mode should say.
    amr_mode_set: Option<Vec<u8>>,

    #[cfg(test)]
    pause_media_create_after_allocation: Arc<AtomicBool>,
    #[cfg(test)]
    media_create_allocated: Arc<tokio::sync::Notify>,
    #[cfg(test)]
    resume_media_create: Arc<tokio::sync::Notify>,
    #[cfg(test)]
    fail_media_commit_after_srtp_swap: Arc<AtomicBool>,
    #[cfg(test)]
    fail_media_rollback: Arc<AtomicBool>,
    #[cfg(test)]
    fail_staged_media_commit: Arc<AtomicBool>,
    /// Every media-security failure this adapter reported, for tests that
    /// run without an event publisher.
    #[cfg(all(test, feature = "dtls-srtp"))]
    media_security_failures:
        Arc<std::sync::Mutex<Vec<(SessionId, crate::api::events::MediaSecurityFailure)>>>,
}

impl MediaAdapter {
    pub(crate) async fn allocated_port_count(&self) -> usize {
        self.controller.allocated_port_count().await
    }

    fn media_negotiation_key(session: &SessionState) -> Result<MediaNegotiationKey> {
        if let Some(handle) = session.lifecycle_handle.clone() {
            return Ok(MediaNegotiationKey::Exact(handle));
        }
        #[cfg(test)]
        let missing_exact_authority = Ok(MediaNegotiationKey::Unit(session.session_id.clone()));
        #[cfg(not(test))]
        let missing_exact_authority = Err(SessionError::InvalidTransition(
            "media negotiation requires exact session authority".to_string(),
        ));
        missing_exact_authority
    }

    fn exact_media_negotiation_key(handle: &SessionRegistryHandle) -> MediaNegotiationKey {
        MediaNegotiationKey::Exact(handle.clone())
    }

    pub(crate) fn discard_pending_srtp_offer_for_session(&self, session: &SessionState) {
        if let Ok(key) = Self::media_negotiation_key(session) {
            self.pending_srtp_offerers.remove(&key);
            #[cfg(feature = "dtls-srtp")]
            self.pending_dtls_identities.remove(&key);
        }
        // An offer that carried new ICE credentials was not accepted.
        self.ice.discard_pending_restart(&session.session_id);
    }

    /// Session teardown: drop every per-negotiation and per-association
    /// artifact.
    fn discard_pending_srtp_offer_exact(&self, handle: &SessionRegistryHandle) {
        let key = Self::exact_media_negotiation_key(handle);
        self.pending_srtp_offerers.remove(&key);
        #[cfg(feature = "dtls-srtp")]
        {
            self.pending_dtls_identities.remove(&key);
            self.pending_dtls_tls_ids.remove(&key);
            self.established_dtls.remove(&key);
        }
    }

    /// Create a new media adapter (no SRTP — equivalent to the
    /// pre-Step-2B behaviour).
    pub fn new(
        controller: Arc<MediaSessionController>,
        store: Arc<SessionStore>,
        local_ip: IpAddr,
        port_start: u16,
        port_end: u16,
    ) -> Self {
        Self {
            controller,
            store,
            media_create_reservations: Arc::new(DashMap::new()),
            media_resources: Arc::new(DashMap::new()),
            media_sessions: Arc::new(DashMap::new()),
            audio_receivers: Arc::new(DashMap::new()),
            session_create_attempt_total: Arc::new(AtomicU64::new(0)),
            session_create_success_total: Arc::new(AtomicU64::new(0)),
            session_create_failed_total: Arc::new(AtomicU64::new(0)),
            cleanup_attempt_total: Arc::new(AtomicU64::new(0)),
            cleanup_mapped_total: Arc::new(AtomicU64::new(0)),
            cleanup_fallback_total: Arc::new(AtomicU64::new(0)),
            cleanup_media_session_removed_total: Arc::new(AtomicU64::new(0)),
            cleanup_audio_receiver_removed_total: Arc::new(AtomicU64::new(0)),
            audio_subscriber_created_total: Arc::new(AtomicU64::new(0)),
            audio_subscriber_disconnected_total: Arc::new(AtomicU64::new(0)),
            audio_send_frames_total: Arc::new(AtomicU64::new(0)),
            audio_send_samples_total: Arc::new(AtomicU64::new(0)),
            local_ip,
            media_port_start: port_start,
            media_port_end: port_end,
            media_mode: MediaMode::Enabled,
            offer_srtp: false,
            offer_rtcp_mux: true,
            rtcp_mux_required: false,
            rtcp_non_mux: false,
            rtcp_xr_voip_metrics: false,
            rtcp_reduced_minimum_interval: false,
            ice_policy: crate::adapters::ice_adapter::SipIcePolicy::Disabled,
            ice: Arc::new(crate::adapters::ice_adapter::IceRuntimes::default()),
            ice_tuning: crate::adapters::ice_adapter::IceTuning::default(),
            srtp_required: false,
            accept_plain_rtp_offers: false,
            video_config: None,
            video: Arc::new(crate::adapters::video::VideoRegistry::default()),
            amr_dtx: false,
            amr_auto_cmr: false,
            srtp_offered_suites: vec![
                CryptoSuite::AesCm128HmacSha1_80,
                CryptoSuite::AesCm128HmacSha1_32,
            ],
            sdes_base64_mode: SdesBase64Mode::default(),
            pending_srtp_offerers: Arc::new(DashMap::new()),
            negotiated_srtp: Arc::new(DashMap::new()),
            offer_dtls_srtp: false,
            dtls_setup_role: DtlsSetupRole::Actpass,
            #[cfg(feature = "dtls-srtp")]
            dtls_provider: crate::DtlsProvider::default(),
            #[cfg(feature = "dtls-srtp")]
            inbound_leg_media: None,
            inbound_leg_peer_policy: None,
            #[cfg(feature = "dtls-srtp")]
            pending_dtls_identities: Arc::new(DashMap::new()),
            #[cfg(feature = "dtls-srtp")]
            established_dtls: Arc::new(DashMap::new()),
            #[cfg(feature = "dtls-srtp")]
            pending_dtls_tls_ids: Arc::new(DashMap::new()),
            staged_media_negotiations: Arc::new(DashMap::new()),
            global_coordinator: Arc::new(tokio::sync::RwLock::new(None)),
            app_event_publisher: Arc::new(tokio::sync::RwLock::new(None)),
            public_rtp_addr: std::sync::RwLock::new(None),
            stun_server: None,
            comfort_noise_enabled: false,
            strict_codec_matching: true,
            offered_codecs: vec![0, 8, 101],
            g729_annex_b: true,
            amr_mode_set: None,
            #[cfg(test)]
            pause_media_create_after_allocation: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            media_create_allocated: Arc::new(tokio::sync::Notify::new()),
            #[cfg(test)]
            resume_media_create: Arc::new(tokio::sync::Notify::new()),
            #[cfg(test)]
            fail_media_commit_after_srtp_swap: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            fail_media_rollback: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            fail_staged_media_commit: Arc::new(AtomicBool::new(false)),
            #[cfg(all(test, feature = "dtls-srtp"))]
            media_security_failures: Arc::default(),
        }
    }

    /// Sprint 3 C1 — enable RFC 3389 Comfort Noise advertisement on
    /// outgoing offers and answers. Wired from
    /// `Config::comfort_noise_enabled` at coordinator boot. Mutates
    /// in place, mirroring the `set_srtp_policy` shape.
    ///
    /// Sprint 3.6 follow-up: also propagates the toggle into the
    /// underlying `MediaSessionController` so the VAD-driven
    /// `CnGate` activates on the audio TX path. With this wired,
    /// outbound PCM frames that VAD classifies as silence stop
    /// becoming G.711 packets and are replaced by periodic CN
    /// (PT 13) packets per RFC 3389 §4.1.
    pub fn set_comfort_noise(&mut self, enabled: bool) {
        self.comfort_noise_enabled = enabled;
        self.controller.set_comfort_noise_enabled(enabled);
    }

    /// Enable AMR discontinuous transmission for sessions this adapter
    /// creates. Wired from `Config::amr_dtx` at coordinator boot, mirroring
    /// `set_comfort_noise`.
    ///
    /// Unlike comfort noise there is nothing to advertise: DTX is invisible
    /// to offer/answer, so this only affects what the encoder emits once a
    /// session negotiates AMR. It is inert for every other codec.
    pub fn set_amr_dtx(&mut self, enabled: bool) {
        self.amr_dtx = enabled;
    }

    /// Let AMR sessions ask the peer to change rate on their own. Wired from
    /// `Config::amr_auto_cmr` at coordinator boot; see that field for why it
    /// is off by default.
    pub fn set_amr_auto_cmr(&mut self, enabled: bool) {
        self.amr_auto_cmr = enabled;
    }

    /// Set media allocation behavior.
    pub fn set_media_mode(&mut self, mode: MediaMode) {
        self.media_mode = mode;
    }

    /// Resolve the live lower media allocation owned by one exact session
    /// lifetime. Both the resource binding and SessionRegistry must name the
    /// same media identifier; any partial publication or stale raw-ID entry
    /// fails closed.
    fn media_for_handle_exact(&self, handle: &SessionRegistryHandle) -> Option<ExactMediaSession> {
        let registry_media_id = self.store.registry().get_media_handle_exact(handle)?;
        let binding = self
            .media_resources
            .get(handle.session_id())
            .map(|entry| entry.value().clone())?;
        if binding.handle != *handle || binding.dialog_id != registry_media_id {
            return None;
        }
        let resource = binding.resource.upgrade()?;
        if resource.handle != *handle || resource.dialog_id != registry_media_id {
            return None;
        }
        Some(ExactMediaSession {
            handle: handle.clone(),
            dialog_id: registry_media_id,
            _resource: resource,
        })
    }

    /// Resolve only the currently admitted generation for a public raw
    /// SessionId compatibility call.
    fn current_media(&self, session_id: &SessionId) -> Option<ExactMediaSession> {
        let handle = self.store.lifecycle_handle(session_id)?;
        self.media_for_handle_exact(&handle)
    }

    /// Resolve a public raw media identifier only while it remains attached
    /// to one admitted exact session lifetime.
    fn current_media_by_dialog_id(
        &self,
        dialog_id: &crate::types::MediaSessionId,
    ) -> Option<ExactMediaSession> {
        let handle = self.media_resources.iter().find_map(|entry| {
            (&entry.value().dialog_id == dialog_id).then(|| entry.value().handle.clone())
        })?;
        self.media_for_handle_exact(&handle)
    }

    /// Resolve media while the state-machine executor owns this session's
    /// exact lane. The working state's media identity must agree with both
    /// canonical owners before any lower operation can proceed.
    fn lane_owned_media(&self, session: &SessionState) -> Result<ExactMediaSession> {
        let handle = session.lifecycle_handle.as_ref().ok_or_else(|| {
            SessionError::InvalidTransition(
                "media session has no exact lifecycle authority".to_string(),
            )
        })?;
        if handle.session_id() != &session.session_id {
            return Err(SessionError::InvalidTransition(
                "media lifecycle owner does not match its session".to_string(),
            ));
        }
        let exact = self.media_for_handle_exact(handle).ok_or_else(|| {
            SessionError::SessionNotFound(format!(
                "No exact media resource for session {}",
                session.session_id.0
            ))
        })?;
        if session
            .media_session_id
            .as_ref()
            .is_some_and(|media_id| media_id != &exact.dialog_id)
        {
            return Err(SessionError::InvalidTransition(
                "media resource no longer owns the lane state".to_string(),
            ));
        }
        Ok(exact)
    }

    fn media_is_still_exact(&self, expected: &ExactMediaSession) -> bool {
        self.media_for_handle_exact(&expected.handle)
            .is_some_and(|current| {
                current.dialog_id == expected.dialog_id
                    && Arc::ptr_eq(&current._resource, &expected._resource)
            })
    }

    /// Return the current RTP receive packet count for a SIP session, when a
    /// media-core RTP session exists for it.
    /// Media activity counter for the active-call media watchdogs: RTP
    /// packets received, plus — when `include_rtcp` — compound RTCP packets
    /// accepted from the call's peer. RTCP from any other source is dropped
    /// by the RTP session and never counts.
    pub(crate) async fn media_activity_count(
        &self,
        session_id: &SessionId,
        include_rtcp: bool,
    ) -> Option<u64> {
        let exact = self.current_media(session_id)?;
        let packets = self
            .controller
            .get_session_info(&exact.dialog_id)
            .await
            .and_then(|info| {
                info.rtp_stats.map(|stats| {
                    let rtcp = if include_rtcp {
                        stats.rtcp_packets_received
                    } else {
                        0
                    };
                    stats.packets_received.saturating_add(rtcp)
                })
            });
        self.media_is_still_exact(&exact)
            .then_some(packets)
            .flatten()
    }

    /// Current media quality for a SIP session, when it owns a live
    /// media-core RTP session. Converted through the same cross-crate
    /// representation the periodic `MediaQualityChanged` event uses, so the
    /// getter and the event agree on units and rounding.
    pub(crate) async fn media_quality(
        &self,
        session_id: &SessionId,
    ) -> Option<crate::api::events::MediaQualityStats> {
        self.media_quality_of(self.current_media(session_id)?).await
    }

    /// [`Self::media_quality`] for one exact session lifetime, so a stale
    /// handle never reads a later call that reused its Call-ID.
    pub(crate) async fn media_quality_exact(
        &self,
        handle: &SessionRegistryHandle,
    ) -> Option<crate::api::events::MediaQualityStats> {
        self.media_quality_of(self.media_for_handle_exact(handle)?)
            .await
    }

    /// The RTCP CNAME of this endpoint on the session's call: the one its
    /// audio stream reports (random per call, RFC 7022). Every SSRC the
    /// endpoint announces on the call uses it (RFC 3550 6.5.1). A session
    /// without a media session (signalling only) sends no RTCP and gets a
    /// fixed placeholder.
    async fn session_rtcp_cname(&self, session: &SessionState) -> String {
        let dialog_id = self
            .current_media(&session.session_id)
            .map(|media| media.dialog_id)
            .or_else(|| session.media_session_id.clone());
        match dialog_id {
            Some(dialog_id) => self.controller.rtcp_cname(&dialog_id).await,
            None => None,
        }
        .unwrap_or_else(|| "rvoip".to_string())
    }

    /// LOW-6: see [`UnifiedCoordinator::set_contributing_sources`](crate::api::unified::UnifiedCoordinator::set_contributing_sources).
    pub(crate) async fn set_contributing_sources(
        &self,
        session_id: &SessionId,
        sources: &[u32],
    ) -> Result<()> {
        let exact = self
            .current_media(session_id)
            .ok_or_else(|| SessionError::MediaError("the call has no media session".to_string()))?;
        self.controller
            .set_contributing_sources(&exact.dialog_id, sources)
            .await
            .map_err(|error| {
                SessionError::MediaError(format!("contributing sources not set: {error}"))
            })
    }

    pub(crate) async fn media_diagnostics(
        &self,
        session_id: &SessionId,
    ) -> Option<rvoip_media_core::relay::MediaDiagnostics> {
        self.media_diagnostics_of(self.current_media(session_id)?)
            .await
    }

    pub(crate) async fn media_diagnostics_exact(
        &self,
        handle: &SessionRegistryHandle,
    ) -> Option<rvoip_media_core::relay::MediaDiagnostics> {
        self.media_diagnostics_of(self.media_for_handle_exact(handle)?)
            .await
    }

    async fn media_diagnostics_of(
        &self,
        exact: ExactMediaSession,
    ) -> Option<rvoip_media_core::relay::MediaDiagnostics> {
        let diagnostics = self.controller.media_diagnostics(&exact.dialog_id).await;
        if !self.media_is_still_exact(&exact) {
            return None;
        }
        diagnostics
    }

    async fn media_quality_of(
        &self,
        exact: ExactMediaSession,
    ) -> Option<crate::api::events::MediaQualityStats> {
        let quality = self.controller.get_media_quality(&exact.dialog_id).await;
        if !self.media_is_still_exact(&exact) {
            return None;
        }
        quality.map(|quality| {
            crate::api::events::MediaQualityStats::from(&quality.to_session_metrics())
        })
    }

    /// Sprint 3.5 C2 swap — enable strict RFC 3264 §6 SDP-answer
    /// matching. Wired from `Config::strict_codec_matching` at
    /// coordinator boot.
    pub fn set_strict_codec_matching(&mut self, strict: bool) {
        self.strict_codec_matching = strict;
    }

    /// Set the list of RTP payload types this UA advertises in offers and
    /// accepts in answers. The adapter assumes the caller already ran
    /// `Config::validate`; tests may still use this setter directly for
    /// parser/SDP coverage outside the beta full-media contract.
    pub fn set_offered_codecs(&mut self, codecs: Vec<u8>) {
        self.offered_codecs = codecs;
    }

    /// Set local G.729 Annex B preference for PT 18 SDP offer/answer.
    pub fn set_g729_annex_b(&mut self, enabled: bool) {
        self.g729_annex_b = enabled;
    }

    /// Restrict AMR to `modes`, offered as RFC 4867 `mode-set`.
    ///
    /// Empty or `None` offers no restriction. The set is bi-directional by
    /// RFC 4867 §8.1, so this constrains what the peer sends as well as what
    /// this endpoint sends.
    pub fn set_amr_mode_set(&mut self, modes: Option<Vec<u8>>) {
        self.amr_mode_set = modes.filter(|modes| !modes.is_empty());
    }

    /// Feature-gated retained-object counts for perf leak investigations.
    #[cfg(feature = "perf-tests")]
    pub(crate) fn perf_diagnostic_counts(&self) -> serde_json::Value {
        let audio_receiver_queue_frames: usize = self
            .audio_receivers
            .iter()
            .map(|entry| {
                let sender = entry.value();
                sender.max_capacity().saturating_sub(sender.capacity())
            })
            .sum();
        let audio_receiver_capacity_frames: usize = self
            .audio_receivers
            .iter()
            .map(|entry| entry.value().max_capacity())
            .sum();
        #[cfg(feature = "perf-media-diagnostics")]
        let controller_diagnostics = self.controller.diagnostic_counts();
        #[cfg(not(feature = "perf-media-diagnostics"))]
        let controller_diagnostics = serde_json::json!({
            "enabled": false,
            "compiled": false,
            "feature": "perf-media-diagnostics",
        });

        serde_json::json!({
            // Preserve compatibility keys at zero after deleting both adapter
            // routing projections. Canonical ownership is reported separately.
            "session_to_dialog": 0,
            "dialog_to_session": 0,
            "registry_media_bindings": self.store.registry().media_mapping_count(),
            "media_create_reservations": self.media_create_reservations.len(),
            "media_resources": self.media_resources.len(),
            "media_sessions": self.media_sessions.len(),
            "audio_receivers": self.audio_receivers.len(),
            "audio_mixers": 0,
            "audio_receiver_queue_frames": audio_receiver_queue_frames,
            "audio_receiver_capacity_frames": audio_receiver_capacity_frames,
            "pending_srtp_offerers": self.pending_srtp_offerers.len(),
            "negotiated_srtp": self.negotiated_srtp.len(),
            "controller": controller_diagnostics,
            "lifecycle": {
                "session_create_attempt_total": self.session_create_attempt_total.load(Ordering::Relaxed),
                "session_create_success_total": self.session_create_success_total.load(Ordering::Relaxed),
                "session_create_failed_total": self.session_create_failed_total.load(Ordering::Relaxed),
                "cleanup_attempt_total": self.cleanup_attempt_total.load(Ordering::Relaxed),
                "cleanup_mapped_total": self.cleanup_mapped_total.load(Ordering::Relaxed),
                "cleanup_fallback_total": self.cleanup_fallback_total.load(Ordering::Relaxed),
                "cleanup_media_session_removed_total": self.cleanup_media_session_removed_total.load(Ordering::Relaxed),
                "cleanup_audio_receiver_removed_total": self.cleanup_audio_receiver_removed_total.load(Ordering::Relaxed),
                "audio_subscriber_created_total": self.audio_subscriber_created_total.load(Ordering::Relaxed),
                "audio_subscriber_disconnected_total": self.audio_subscriber_disconnected_total.load(Ordering::Relaxed),
            },
            "audio_send": {
                "frames_total": self.audio_send_frames_total.load(Ordering::Relaxed),
                "samples_total": self.audio_send_samples_total.load(Ordering::Relaxed),
            },
        })
    }

    /// Compose the effective offer-format list: configured
    /// `offered_codecs` with comfort-noise (PT 13) inserted in front
    /// of DTMF (PT 101) when enabled, preserving the legacy ordering
    /// the byte-fixture tests pin.
    fn effective_offered_formats_for(&self, requested: &[u8]) -> Vec<u8> {
        let mut offered: Vec<u8> = requested
            .iter()
            .copied()
            .filter(|payload_type| payload_codec_available(*payload_type))
            .collect();
        // M5: events use the audio codec's clock (RFC 4733 §2.1), so an
        // endpoint that offers Opus and telephone-event offers the 48 kHz
        // mapping next to the 8 kHz one. A peer that does not know it
        // ignores it.
        if offered.contains(&111)
            && !offered.contains(&TELEPHONE_EVENT_48K_PT)
            && payload_codec_available(TELEPHONE_EVENT_48K_PT)
        {
            if let Some(at) = offered.iter().position(|pt| *pt == TELEPHONE_EVENT_PT) {
                offered.insert(at + 1, TELEPHONE_EVENT_48K_PT);
            }
        }
        if !self.comfort_noise_enabled {
            return offered;
        }
        let mut out = Vec::with_capacity(offered.len() + 1);
        for pt in &offered {
            if *pt == TELEPHONE_EVENT_PT {
                out.push(13);
            }
            out.push(*pt);
        }
        if !out.contains(&13) {
            // No DTMF in the list — append CN at the end.
            out.push(13);
        }
        out
    }

    fn effective_offered_formats(&self) -> Vec<u8> {
        self.effective_offered_formats_for(&self.offered_codecs)
    }

    /// Commit one negotiated media generation to the media layer.
    ///
    /// `negotiated_fmtp` is the peer's `a=fmtp` parameter string for the
    /// primary audio payload type, carried verbatim and uninterpreted — the
    /// signalling layer has no business parsing it, but losing it is not
    /// neutral either. For AMR those parameters select the wire framing
    /// itself (RFC 4867 §8.3.1), so a relay that never sees them will forward
    /// bytes the far end cannot parse. `None` means the peer sent no usable
    /// `a=fmtp` line, and is passed through as such rather than flattened to
    /// an empty string: the configuration below is seeded from the previous
    /// generation, so `None` has to clear what a previous negotiation left.
    async fn apply_negotiated_media_config(
        &self,
        dialog_id: &DialogId,
        negotiated: &NegotiatedConfig,
        rtcp_mux: bool,
        peer_requested_rtcp_xr: bool,
        remote_rtcp_addr: Option<SocketAddr>,
    ) -> Result<()> {
        let mut config = self
            .controller
            .get_session_info(dialog_id)
            .await
            .ok_or_else(|| {
                SessionError::MediaError(format!("No media session for dialog {}", dialog_id))
            })?
            .config;
        config.remote_addr = Some(negotiated.remote_addr);
        config = config
            .with_negotiated_audio_codec(
                negotiated.codec.clone(),
                negotiated.payload_type,
                negotiated.clock_rate,
                negotiated.channels,
            )
            .with_negotiated_fmtp(negotiated.negotiated_fmtp.as_deref())
            // Sender policy rather than a negotiated value, but it belongs on
            // the same commit as the codec identity: this is the moment the
            // session learns it is AMR, and media-core reads both out of the
            // one configuration when it builds the codec.
            .with_amr_dtx(self.amr_dtx)
            .with_amr_auto_cmr(self.amr_auto_cmr)
            .with_rtcp_mux(rtcp_mux)
            // The peer's a=rtcp: matters only to a separate RTCP socket.
            .with_remote_rtcp_addr(remote_rtcp_addr.filter(|_| !rtcp_mux))
            // XR only to a peer that asked for it, and only when the
            // application opted in; the interval floor is local policy.
            .with_rtcp_xr(self.rtcp_xr_voip_metrics && peer_requested_rtcp_xr)
            .with_rtcp_reduced_minimum(self.rtcp_reduced_minimum_interval);

        self.controller
            .update_media(dialog_id.clone(), config)
            .await
            .map_err(|e| {
                SessionError::MediaError(format!("Failed to apply negotiated media config: {}", e))
            })
    }

    /// Set the static public RTP address advertised in SDP. The IP address
    /// goes into `c=`/`o=` lines and the port (when set) replaces the local
    /// RTP port in `m=audio`.
    pub fn set_public_rtp_addr(&self, addr: Option<SocketAddr>) {
        if let Ok(mut guard) = self.public_rtp_addr.write() {
            *guard = addr;
        }
    }

    /// Read the current public RTP address override (used by tests
    /// and by SDP generation).
    pub(crate) fn public_rtp_addr(&self) -> Option<SocketAddr> {
        self.public_rtp_addr.read().ok().and_then(|g| *g)
    }

    /// Configure per-session STUN discovery on the live RTP socket.
    pub fn set_stun_server(&mut self, server: Option<String>) {
        self.stun_server = server;
    }

    async fn effective_public_rtp_addr(
        &self,
        dialog_id: &rvoip_media_core::DialogId,
    ) -> Option<SocketAddr> {
        if let Some(address) = self.public_rtp_addr() {
            return Some(address);
        }
        let target = self.stun_server.as_deref()?;
        let target = if target.contains(':') {
            target.to_string()
        } else {
            format!("{target}:3478")
        };
        let server = match tokio::net::lookup_host(&target).await {
            Ok(addresses) => addresses
                .into_iter()
                .find(|address| address.is_ipv4() == self.local_ip.is_ipv4()),
            Err(error) => {
                tracing::warn!("STUN resolve '{}' failed: {}", target, error);
                return None;
            }
        };
        let Some(server) = server else {
            tracing::warn!("STUN '{}' resolved to no compatible address", target);
            return None;
        };
        let Some(transport) = self.controller.ice_transport(dialog_id).await else {
            tracing::warn!("STUN skipped for {}: RTP transport unavailable", dialog_id);
            return None;
        };
        match rvoip_rtp_core::network::stun::TransportStunClient::new(transport, server)
            .discover()
            .await
        {
            Ok(address) => {
                tracing::info!(
                    "RTP public addr: {} (STUN-discovered on media socket via {})",
                    address,
                    target
                );
                Some(address)
            }
            Err(error) => {
                tracing::warn!(
                    "STUN probe failed against '{}' on media socket: {} — falling back to local address",
                    target,
                    error
                );
                None
            }
        }
    }

    /// Local IP address bound by the adapter.
    pub fn local_ip(&self) -> IpAddr {
        self.local_ip
    }

    /// Install the global event coordinator so the adapter can publish
    /// RFC 4733 DTMF events onto the rvoip-sip API event stream.
    /// Idempotent — a later call replaces any prior coordinator.
    pub async fn set_global_coordinator(
        &self,
        coordinator: Arc<rvoip_infra_common::events::coordinator::GlobalEventCoordinator>,
    ) {
        *self.global_coordinator.write().await = Some(coordinator.clone());
        let mut publisher = self.app_event_publisher.write().await;
        if publisher.is_none() {
            *publisher = Some(SessionEventPublisher::new(
                coordinator,
                LifecycleIndex::new(),
            ));
        }
    }

    /// Install the app-level event publisher. This is preferred over direct
    /// global-coordinator publication because it updates lifecycle first.
    pub(crate) async fn set_app_event_publisher(&self, publisher: SessionEventPublisher) {
        *self.app_event_publisher.write().await = Some(publisher);
    }

    /// Acquire the exact session execution lane used by public MediaAdapter
    /// compatibility methods and reload state only after the wait. Production
    /// state-machine actions already own this lane and call the corresponding
    /// `*_lane_owned` methods instead.
    async fn lock_and_load_exact_media_session(
        &self,
        session_id: &SessionId,
    ) -> Result<(
        tokio::sync::OwnedMutexGuard<()>,
        Arc<SessionStateSnapshot>,
        SessionState,
    )> {
        let (handle, lane) = self.store.state_machine_lane(session_id).ok_or_else(|| {
            SessionError::SessionNotFound(format!("No session state for media {}", session_id.0))
        })?;
        let guard = lane.lock_owned().await;
        let snapshot = self
            .store
            .get_session_snapshot_exact(&handle)
            .map_err(|_| {
                SessionError::SessionNotFound(format!(
                    "Media session lifetime is no longer current for {}",
                    session_id.0
                ))
            })?;
        let session = snapshot.state().clone();
        Ok((guard, snapshot, session))
    }

    async fn lock_and_load_media_session_handle(
        &self,
        handle: &SessionRegistryHandle,
    ) -> Result<(
        tokio::sync::OwnedMutexGuard<()>,
        Arc<SessionStateSnapshot>,
        SessionState,
    )> {
        let lane = self.store.state_machine_lane_exact(handle).ok_or_else(|| {
            SessionError::SessionNotFound(
                "exact media session lifetime is no longer current".to_string(),
            )
        })?;
        let guard = lane.lock_owned().await;
        let snapshot = self.store.get_session_snapshot_exact(handle).map_err(|_| {
            SessionError::SessionNotFound(
                "exact media session lifetime changed while awaiting its lane".to_string(),
            )
        })?;
        let session = snapshot.state().clone();
        Ok((guard, snapshot, session))
    }

    async fn commit_media_lane_state(
        &self,
        snapshot: &SessionStateSnapshot,
        session: &SessionState,
    ) -> Result<()> {
        let session_id = session.session_id.clone();
        let origin_session_id = session.sdp_origin_session_id.clone();
        let origin_version = session.sdp_origin_version;
        let media_security = session.media_security.clone();
        let committed = self
            .store
            .update_session_snapshot_with(snapshot, move |current| {
                current.sdp_origin_session_id = origin_session_id;
                current.sdp_origin_version = origin_version;
                current.media_security = media_security;
                true
            })
            .await
            .map_err(|_| {
                SessionError::InvalidTransition(
                    "exact media session state could not be committed".to_string(),
                )
            })?;
        committed.then_some(()).ok_or_else(|| {
            SessionError::InvalidTransition(format!(
                "exact media session lifetime changed before commit for {}",
                session_id.0
            ))
        })
    }

    /// Configure the SRTP offer policy. Called by `UnifiedCoordinator`
    /// when constructing the adapter from a [`Config`](crate::api::unified::Config) that has
    /// `offer_srtp` / `srtp_required` / `srtp_offered_suites` set.
    /// Mutates in place rather than returning a new adapter so the
    /// existing constructor signature stays unchanged.
    pub fn set_srtp_policy(
        &mut self,
        offer_srtp: bool,
        srtp_required: bool,
        suites: Vec<CryptoSuite>,
    ) {
        self.offer_srtp = offer_srtp;
        self.srtp_required = srtp_required;
        if !suites.is_empty() {
            self.srtp_offered_suites = suites;
        }
    }

    /// Select DTLS-SRTP rather than SDES for secure media negotiation.
    pub fn set_dtls_srtp_policy(&mut self, enabled: bool) {
        self.offer_dtls_srtp = enabled;
    }

    #[cfg(feature = "dtls-srtp")]
    pub(crate) fn set_dtls_provider(&mut self, provider: crate::DtlsProvider) {
        self.dtls_provider = provider;
    }

    #[cfg(feature = "dtls-srtp")]
    fn leg_provider(&self, session: &SessionState) -> Result<crate::DtlsProvider> {
        match session.leg_media {
            Some(crate::LegMedia::Dtls(provider)) if self.inbound_leg_media.is_some() => {
                Ok(provider)
            }
            None => Ok(self.dtls_provider),
            _ => Err(SessionError::MediaError(
                "DTLS session conflicts with leg policy".into(),
            )),
        }
    }

    fn leg_accepts_plain(
        &self,
        offer: &SdpSession,
        crypto: bool,
        dtls: bool,
        _selected: bool,
    ) -> Result<bool> {
        #[cfg(feature = "dtls-srtp")]
        if self.inbound_leg_media.is_some() {
            if !_selected {
                if !dtls
                    || crypto
                    || !matches!(
                        audio_transport(offer),
                        Some("UDP/TLS/RTP/SAVP" | "UDP/TLS/RTP/SAVPF")
                    )
                {
                    return Err(SessionError::SDPNegotiationFailed(
                        "secure leg requires a DTLS-SRTP offer".into(),
                    ));
                }
                return Ok(false);
            }
            if crypto
                || dtls
                || audio_transport(offer).is_none_or(|t| t != "RTP/AVP")
                || crate::adapters::ice_adapter::extract_remote_ice(offer).is_some()
            {
                return Err(SessionError::SDPNegotiationFailed(
                    "expected unkeyed RTP/AVP on plain leg".into(),
                ));
            }
            return Ok(true);
        }
        Ok(self.accepts_as_plain_rtp(offer, crypto, dtls))
    }

    /// Select the role advertised in outgoing DTLS-SRTP offers.
    pub fn set_dtls_setup_role(&mut self, setup_role: DtlsSetupRole) {
        self.dtls_setup_role = setup_role;
    }

    #[cfg(feature = "dtls-srtp")]
    fn dtls_offer_identity(
        &self,
        negotiation_key: &MediaNegotiationKey,
    ) -> Result<Option<(String, String)>> {
        if !self.offer_dtls_srtp {
            return Ok(None);
        }
        // The identity must be stable for the whole negotiation. SDP can be
        // rendered more than once (offer retransmission, re-INVITE, answer
        // rebuild); generating a fresh certificate each time makes the
        // a=fingerprint line advertise a certificate the handshake no longer
        // uses, so Chrome aborts and retries ClientHello forever.
        //
        // A re-offer on a committed association repeats its certificate
        // (RFC 8842 §5): an answer that keeps the fingerprint and roles then
        // keeps the association instead of forcing a new handshake.
        let established = self
            .established_dtls
            .get(negotiation_key)
            .map(|entry| entry.value().identity.clone());
        let identity = match self.pending_dtls_identities.get(negotiation_key) {
            Some(existing) => existing.value().clone(),
            None => {
                let identity = match established {
                    Some(reused) => reused,
                    None => rvoip_rtp_core::dtls_srtp::generate_identity().map_err(|error| {
                        SessionError::MediaError(format!(
                            "failed to generate DTLS-SRTP identity: {error}"
                        ))
                    })?,
                };
                self.pending_dtls_identities
                    .insert(negotiation_key.clone(), identity.clone());
                identity
            }
        };
        let fingerprint = fingerprint_hex(&identity.fingerprint_sha256);
        Ok(Some(("sha-256".to_string(), fingerprint)))
    }

    /// The `a=tls-id` of this side for the association the negotiation is
    /// about (RFC 8842 section 5). While the association the session
    /// committed is the one on offer (`keeps` it), its value is repeated:
    /// that is how an offer or answer says "the same association". A new
    /// association gets a new value, stable while its negotiation lasts.
    #[cfg(feature = "dtls-srtp")]
    fn dtls_local_tls_id(&self, negotiation_key: &MediaNegotiationKey, keeps: bool) -> String {
        use crate::adapters::dtls_negotiator::new_tls_id;
        if keeps {
            if let Some(mut established) = self.established_dtls.get_mut(negotiation_key) {
                return established
                    .local_tls_id
                    .get_or_insert_with(new_tls_id)
                    .clone();
            }
        }
        self.pending_dtls_tls_ids
            .entry(negotiation_key.clone())
            .or_insert_with(new_tls_id)
            .clone()
    }

    /// Whether the identity pending for this negotiation is the committed
    /// association's: an offer that repeats its certificate.
    #[cfg(feature = "dtls-srtp")]
    fn dtls_offer_repeats_established(&self, negotiation_key: &MediaNegotiationKey) -> bool {
        let pending = self
            .pending_dtls_identities
            .get(negotiation_key)
            .map(|entry| entry.value().fingerprint_sha256);
        let established = self
            .established_dtls
            .get(negotiation_key)
            .map(|entry| entry.value().identity.fingerprint_sha256);
        pending.is_some() && pending == established
    }

    #[cfg(not(feature = "dtls-srtp"))]
    fn dtls_offer_identity(
        &self,
        _negotiation_key: &MediaNegotiationKey,
    ) -> Result<Option<(String, String)>> {
        if self.offer_dtls_srtp {
            return Err(SessionError::ConfigError(
                "DTLS-SRTP requires the rvoip-sip dtls-srtp Cargo feature".to_string(),
            ));
        }
        Ok(None)
    }

    /// Configure the ICE posture. Called by `UnifiedCoordinator` from
    /// [`Config::ice`](crate::api::unified::Config::ice), mirroring
    /// [`Self::set_srtp_policy`].
    pub fn set_ice_policy(&mut self, policy: crate::adapters::ice_adapter::SipIcePolicy) {
        self.ice_policy = policy;
    }

    /// RFC 7675 consent expiry for new ICE runtimes: how long a peer may
    /// go without checks (lite) or answers (full) before
    /// [`Event::MediaPathLost`] is published. From
    /// [`Config::ice_consent_timeout`](crate::api::unified::Config::ice_consent_timeout).
    pub fn set_ice_consent_timeout(&mut self, timeout: Duration) {
        self.ice_tuning.consent_expiry = timeout;
    }

    /// Offerer-side ICE restart: the session's next offer carries new local
    /// credentials, and the answer that commits it restarts the agent.
    /// `None` when the session has no ICE runtime.
    pub(crate) fn restart_ice_local(&self, session_id: &SessionId) -> Option<()> {
        self.ice.restart_local(session_id).map(|_| ())
    }

    /// Forget an offerer-side restart whose re-INVITE could not be sent.
    pub(crate) fn discard_ice_restart(&self, session_id: &SessionId) {
        self.ice.discard_pending_restart(session_id);
    }

    /// The observer a session's ICE pump reports path events through:
    /// published as [`Event::MediaPathLost`], [`Event::MediaPathRestored`]
    /// and [`Event::IceRestarted`].
    fn ice_observer(
        &self,
        session: &SessionState,
    ) -> Option<crate::adapters::ice_adapter::IceObserver> {
        let handle = session.lifecycle_handle.clone()?;
        let publisher = Arc::clone(&self.app_event_publisher);
        let coordinator = Arc::clone(&self.global_coordinator);
        Some(Arc::new(
            move |event: crate::adapters::ice_adapter::IcePathEvent| {
                use crate::adapters::ice_adapter::IcePathEvent;
                let call_id = handle.session_id().clone();
                let event = match event {
                    IcePathEvent::Lost => Event::MediaPathLost { call_id },
                    IcePathEvent::Restored { silent } => Event::MediaPathRestored {
                        call_id,
                        silent_ms: u64::try_from(silent.as_millis()).unwrap_or(u64::MAX),
                    },
                    IcePathEvent::Restarted => Event::IceRestarted { call_id },
                };
                let handle = handle.clone();
                let publisher = Arc::clone(&publisher);
                let coordinator = Arc::clone(&coordinator);
                spawn_memory_tracked("sip.media_adapter.ice_path_event", async move {
                    if let Some(publisher) = publisher.read().await.clone() {
                        publisher.publish_exact(&handle, event);
                    } else if let Some(coordinator) = coordinator.read().await.clone() {
                        let public = crate::adapters::SessionApiCrossCrateEvent::new(
                            crate::adapters::sanitize_session_api_observation(&event),
                        );
                        if let Err(error) = coordinator.publish_observational(public).await {
                            tracing::warn!("Failed to publish an ICE path event: {}", error);
                        }
                    }
                });
            },
        ))
    }

    /// Run a committed exchange's ICE action.
    async fn apply_staged_ice(&self, session_id: &SessionId, ice: StagedIce) {
        match ice {
            StagedIce::Apply(remote) => {
                if !self.ice.apply_remote(session_id, remote).await {
                    tracing::warn!(
                        session = %session_id.0,
                        "ICE runtime disappeared before the peer's material applied"
                    );
                }
            }
            StagedIce::Restart { local, remote } => {
                if !self.ice.restart(session_id, local, remote).await {
                    tracing::warn!(
                        session = %session_id.0,
                        "ICE runtime disappeared before the restart applied"
                    );
                }
            }
            StagedIce::Stop => self.ice.stop(session_id),
        }
    }

    /// Whether the session's committed DTLS association may be continued by
    /// a re-offer.
    #[cfg(feature = "dtls-srtp")]
    async fn established_dtls_usable(&self, session: &SessionState) -> bool {
        use rvoip_media_core::relay::DtlsState;
        let Some(dialog_id) = session.media_session_id.as_ref() else {
            return false;
        };
        // Connected, or still handshaking: a committed handshake in flight
        // must not be replaced by a second one on the same socket. No status
        // (nothing ran) or Failed never continues.
        self.controller
            .media_diagnostics(dialog_id)
            .await
            .and_then(|diagnostics| diagnostics.dtls)
            .is_some_and(|status| {
                matches!(status.state, DtlsState::Connected | DtlsState::Handshaking)
            })
    }

    /// Configure how inbound SDES inline keys handle trailing Base64 padding.
    pub fn set_sdes_base64_mode(&mut self, mode: SdesBase64Mode) {
        self.sdes_base64_mode = mode;
    }

    // ===== Outbound Actions (from state machine) =====

    /// Start a media session
    pub async fn start_session(&self, session_id: &SessionId) -> Result<()> {
        if let Some(exact) = self.current_media(session_id) {
            if self.signaling_only_local_port().is_some() {
                tracing::debug!("Media session already started for session {}", session_id.0);
                return Ok(());
            }
            let started = self
                .controller
                .get_session_info(&exact.dialog_id)
                .await
                .is_some();
            if !self.media_is_still_exact(&exact) {
                return Err(SessionError::SessionNotFound(format!(
                    "Media session lifetime changed for {}",
                    session_id.0
                )));
            }
            if started {
                tracing::debug!("Media session already started for session {}", session_id.0);
                return Ok(());
            }
            return Err(SessionError::MediaError(
                "Exact media resource has no lower media-core allocation".to_string(),
            ));
        }
        if self.media_resources.contains_key(session_id) {
            return Err(SessionError::InvalidTransition(
                "A stale or partially published media resource blocks creation".to_string(),
            ));
        }

        let _media_id = self.create_session(session_id).await?;
        Ok(())
    }

    /// Generate SDP offer (for UAC).
    ///
    /// Built via `sip-core`'s typed `SdpBuilder` (RFC 8866). The
    /// previous format-string implementation produced byte-identical
    /// output to this version when the `offer_srtp` knob is not set —
    /// Extract the `a=crypto:` attributes from the audio m-section of
    /// a parsed SDP. Empty result means the peer offered no SRTP.
    fn extract_audio_crypto(session: &SdpSession) -> Vec<CryptoAttribute> {
        session
            .media_descriptions
            .iter()
            .find(|m| m.media == "audio")
            .map(|m| {
                m.generic_attributes
                    .iter()
                    .filter_map(|a| match a {
                        ParsedAttribute::Crypto(c) => Some(c.clone()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn set_rtcp_mux_required(&mut self, required: bool) {
        self.rtcp_mux_required = required;
    }

    /// Wired from `Config::video`.
    pub(crate) fn set_video_config(&mut self, config: Option<crate::adapters::video::VideoConfig>) {
        self.video_config = config;
    }

    /// Take or decline offered video on one session, overriding
    /// `VideoConfig::enabled_by_default`. Applies to the next offer the
    /// session answers.
    pub(crate) fn set_video_enabled(&self, session_id: &SessionId, enabled: bool) {
        if !self.session_is_known(session_id) {
            return;
        }
        self.video.set_enabled(session_id, enabled);
    }

    /// Whether the session has a current generation. The per-session video
    /// switches are dropped with its last generation; one set for a session
    /// that has none (unknown, or already gone) would never be, so it is
    /// ignored.
    fn session_is_known(&self, session_id: &SessionId) -> bool {
        self.store.lifecycle_handle(session_id).is_some()
    }

    /// Switch offered sections with `a=content` `content` on or off for one
    /// session. While off, an offered section with it is declined and this
    /// endpoint's own offers decline a live one; every other section is
    /// untouched.
    pub(crate) fn set_video_content_enabled(
        &self,
        session_id: &SessionId,
        content: &str,
        enabled: bool,
    ) {
        if !self.session_is_known(session_id) {
            return;
        }
        self.video.set_content_enabled(session_id, content, enabled);
    }

    /// Whether the session's committed video has a live section whose
    /// `a=content` names `content`.
    pub(crate) fn has_video_content(&self, session_id: &SessionId, content: &str) -> bool {
        // Only a section the peer sends on: one this endpoint only sends on
        // (the peer's slot for someone else's share) is not taken out.
        self.negotiated_video(session_id).iter().any(|video| {
            crate::adapters::video::receives(video.direction)
                && video
                    .content
                    .as_deref()
                    .is_some_and(|value| crate::adapters::video::content_names(value, content))
        })
    }

    /// Whether this endpoint's next offers on the session carry a video
    /// section. `false` takes a live one out.
    pub(crate) fn set_video_offered(&self, session_id: &SessionId, offered: bool) {
        if !self.session_is_known(session_id) {
            return;
        }
        self.video.set_offered(session_id, offered);
        if offered {
            self.video.set_enabled(session_id, true);
        }
    }

    /// The video sections the session's last answer agreed to.
    pub(crate) fn negotiated_video(
        &self,
        session_id: &SessionId,
    ) -> Vec<crate::adapters::video::NegotiatedVideo> {
        self.current_video_key(session_id)
            .map(|key| self.video.negotiated(&key))
            .unwrap_or_default()
    }

    /// The video key of the session's current generation. A read by
    /// `SessionId` answers for it alone, never for a stale generation that
    /// still has video state.
    fn current_video_key(&self, session_id: &SessionId) -> Option<MediaNegotiationKey> {
        self.store
            .lifecycle_handle(session_id)
            .map(|handle| Self::exact_media_negotiation_key(&handle))
    }

    /// Open the session's video: delivery of what arrives on its negotiated
    /// sections, and sending on them.
    pub(crate) async fn video_stream(
        &self,
        session_id: &SessionId,
    ) -> Result<crate::adapters::video::VideoStream> {
        let media = self.current_media(session_id).ok_or_else(|| {
            SessionError::SessionNotFound(format!("No media session for {}", session_id.0))
        })?;
        let transport = self
            .controller
            .ice_transport(&media.dialog_id)
            .await
            .ok_or_else(|| {
                SessionError::MediaError(format!("No media transport for {}", session_id.0))
            })?;
        let key = self.current_video_key(session_id);
        let (negotiated, diverted) = key.as_ref().map_or_else(Default::default, |key| {
            (
                self.video.negotiated(key),
                self.video.diverted_payload_types(key),
            )
        });
        crate::adapters::video::VideoStream::open(transport, negotiated, &diverted)
    }

    /// Wired from `Config::accept_plain_rtp_offers`.
    pub(crate) fn set_accept_plain_rtp_offers(&mut self, accept: bool) {
        self.accept_plain_rtp_offers = accept;
    }

    /// Whether `offer` is a plain-RTP offer this endpoint has been told to
    /// answer in kind: `RTP/AVP` audio with no `a=crypto:` line and no DTLS
    /// fingerprint, with `accept_plain_rtp_offers` set. Any keying in the
    /// offer disqualifies it, so a secure offer is never treated as plain.
    fn accepts_as_plain_rtp(&self, offer: &SdpSession, has_crypto: bool, has_dtls: bool) -> bool {
        self.accept_plain_rtp_offers
            && !has_crypto
            && !has_dtls
            && audio_transport(offer).is_some_and(|transport| transport == "RTP/AVP")
    }

    /// RTCP reporting policy, wired from `Config::rtcp_xr_voip_metrics` and
    /// `Config::rtcp_reduced_minimum_interval` at coordinator boot.
    pub(crate) fn set_rtcp_reporting_policy(
        &mut self,
        xr_voip_metrics: bool,
        reduced_minimum: bool,
    ) {
        self.rtcp_xr_voip_metrics = xr_voip_metrics;
        self.rtcp_reduced_minimum_interval = reduced_minimum;
    }

    pub(crate) fn set_offer_rtcp_mux(&mut self, offer: bool) {
        self.offer_rtcp_mux = offer;
    }

    /// Separate-port RTCP for peers that decline mux, wired from
    /// `Config::rtcp_non_mux` at coordinator boot.
    pub(crate) fn set_rtcp_non_mux(&mut self, enabled: bool) {
        self.rtcp_non_mux = enabled;
    }

    /// Whether a new media session should reserve RTP + 1 for a separate
    /// RTCP socket.
    ///
    /// `remote_offer` is the peer's offer when this side will answer, or
    /// `None` when this side makes the offer. `plain_rtp_offer` is the
    /// session's per-call plain-RTP flag
    /// ([`OutboundCallBuilder::with_plain_rtp`](crate::api::send::OutboundCallBuilder::with_plain_rtp)).
    ///
    /// The decision is per session. A plain-RTP session (a UAC plain-RTP
    /// offer, or a UAS answering an offer it accepts as plain RTP, see
    /// `Config::accept_plain_rtp_offers`) uses neither ICE, DTLS-SRTP nor
    /// mandatory mux, so it reserves whenever the peer may not multiplex:
    /// always as offerer (a plain offer carries no `a=rtcp-mux`), and as
    /// answerer for an offer without `a=rtcp-mux`. This holds even when the
    /// endpoint offers ICE, DTLS-SRTP or strict mux to its other sessions.
    ///
    /// Any other session follows the endpoint profile: an offerer cannot
    /// know whether the answer will decline mux, so it reserves; an answerer
    /// reserves only for an offer without `a=rtcp-mux`. Never with ICE
    /// (component 1 only), DTLS-SRTP (RFC 5764 §4.1 would need a second DTLS
    /// association on the RTCP port) or strict mux. Signalling-only media
    /// never reserves.
    fn wants_separate_rtcp_port(&self, remote_offer: Option<&str>, plain_rtp_offer: bool) -> bool {
        if !self.rtcp_non_mux || self.signaling_only_local_port().is_some() {
            return false;
        }
        let parsed_offer = remote_offer.map(SdpSession::from_str);
        let plain_session = plain_rtp_offer
            || matches!(&parsed_offer, Some(Ok(offer)) if self.answers_as_plain_rtp_without_ice(offer));
        if plain_session {
            return match &parsed_offer {
                Some(Ok(offer)) => !audio_rtcp_mux(offer),
                Some(Err(_)) | None => true,
            };
        }
        if self.rtcp_mux_required
            || self.offer_dtls_srtp
            || self.ice_policy != crate::adapters::ice_adapter::SipIcePolicy::Disabled
        {
            return false;
        }
        match parsed_offer {
            None => true,
            Some(Ok(offer)) => {
                !audio_rtcp_mux(&offer)
                    && !audio_transport(&offer)
                        .is_some_and(|transport| transport.to_ascii_uppercase().contains("TLS"))
            }
            Some(Err(_)) => true,
        }
    }

    /// Whether this endpoint will answer `offer` as a plain-RTP call
    /// ([`Self::accepts_as_plain_rtp`]) without running ICE on it. An offer
    /// that carries ICE material this endpoint would answer with ICE stays on
    /// component 1 only, so it gets no separate RTCP port.
    fn answers_as_plain_rtp_without_ice(&self, offer: &SdpSession) -> bool {
        let has_crypto = !Self::extract_audio_crypto(offer).is_empty();
        // A DTLS fingerprint, even a malformed one, is keying: not plain.
        #[cfg(feature = "dtls-srtp")]
        let has_dtls = !matches!(parse_dtls_offer(offer), Ok(None));
        #[cfg(not(feature = "dtls-srtp"))]
        let has_dtls = false;
        let answers_with_ice = self.ice_policy
            != crate::adapters::ice_adapter::SipIcePolicy::Disabled
            && crate::adapters::ice_adapter::extract_remote_ice(offer).is_some();
        self.accepts_as_plain_rtp(offer, has_crypto, has_dtls) && !answers_with_ice
    }

    /// Add the RTP/RTCP multiplexing attributes every local offer carries.
    ///
    /// `a=rtcp-mux` is offered by default (RFC 5761 §5.1.1) and whenever
    /// mux is required. Strict mode adds `a=rtcp-mux-only` (RFC 8858 §4.2).
    /// `a=rtcp:<port>` (RFC 3605) is added only when a separate RTCP socket
    /// is bound on `rtcp_port` (see `Config::rtcp_non_mux`), so a peer that
    /// declines mux sends its RTCP there, and never in strict mode: RFC 8858
    /// §5.3 forbids a fallback `a=rtcp:` alongside `a=rtcp-mux-only`.
    /// Without that socket no `a=rtcp:` is emitted, since it would name a
    /// port nothing listens on, or steer a non-mux peer's RTCP onto the RTP
    /// port, which RFC 5761 §5.1.1 forbids once the answer declines mux.
    fn with_offer_rtcp_mux_attributes<P>(
        &self,
        media_builder: rvoip_sip_core::sdp::builder::MediaBuilder<P>,
        rtcp_port: Option<u16>,
    ) -> rvoip_sip_core::sdp::builder::MediaBuilder<P> {
        if self.rtcp_mux_required {
            return media_builder
                .rtcp_mux()
                .attribute("rtcp-mux-only", None::<String>);
        }
        let media_builder = if self.offer_rtcp_mux {
            media_builder.rtcp_mux()
        } else {
            media_builder
        };
        match rtcp_port {
            Some(port) => media_builder.attribute("rtcp", Some(port.to_string())),
            None => media_builder,
        }
    }

    /// Process SDP answer and negotiate (for UAC)
    pub async fn negotiate_sdp_as_uac(
        &self,
        session_id: &SessionId,
        remote_sdp: &str,
    ) -> Result<NegotiatedConfig> {
        // Preserve bounded syntax/connection diagnostics before resolving the
        // session, then serialize every state mutation with the exact lane.
        self.parse_sdp_connection(remote_sdp)?;
        let (lane, snapshot, mut session) =
            self.lock_and_load_exact_media_session(session_id).await?;
        let previous_security = session.media_security.clone();
        let result = match self
            .negotiate_sdp_as_uac_lane_owned(&mut session, remote_sdp)
            .await
        {
            Ok(config) => self
                .commit_staged_media_negotiation_lane_owned(&mut session)
                .await
                .map(|()| config),
            Err(error) => Err(into_public_negotiation_error(error)),
        };
        if result.is_err() {
            self.discard_staged_media_negotiation_for_session(&session);
        }
        let security_changed = result.is_ok() && session.media_security != previous_security;
        let security_observation = security_changed
            .then(|| {
                session
                    .lifecycle_handle
                    .clone()
                    .zip(session.media_security.clone())
            })
            .flatten();
        if security_changed {
            // The public compatibility commit acquires the same non-reentrant
            // lane and revision-checks this snapshot. Release our exact guard
            // first; any intervening signaling event makes the commit fail
            // stale instead of merging two writers.
            drop(lane);
            self.commit_media_lane_state(&snapshot, &session).await?;
            if let Some((lifecycle_handle, state)) = security_observation {
                self.publish_media_security_observation(lifecycle_handle, state);
            }
        }
        // ICE: the answer's material was applied (or the runtime retired)
        // by the commit above, on this path and the state machine's alike.
        result
    }

    pub(crate) async fn negotiate_sdp_as_uac_lane_owned(
        &self,
        session: &mut SessionState,
        remote_sdp: &str,
    ) -> SrtpDetailedResult<NegotiatedConfig> {
        let config = self
            .negotiate_audio_section_as_uac_lane_owned(session, remote_sdp)
            .await?;
        // The video this endpoint offered and the answer took.
        if self.video_config.is_some() {
            // A section with a content switched off on the session is not
            // taken, also when only the answer labels it.
            let disabled = self.video.disabled_contents(&session.session_id);
            let mut video = session
                .local_sdp
                .as_deref()
                .map(|offer| crate::adapters::video::answered_video(offer, remote_sdp, &disabled))
                .unwrap_or_default();
            // A section the peer first offered keeps what that offer agreed
            // (simulcast layers, header extensions) through this endpoint's
            // own re-offers, which repeat the section unchanged.
            let owner = Self::media_negotiation_key(session)?;
            let previous = self.video.negotiated(&owner);
            for section in &mut video {
                if let Some(earlier) = previous.iter().find(|earlier| earlier.mid == section.mid) {
                    section.rids.clone_from(&earlier.rids);
                    section.rid_extension_id = earlier.rid_extension_id;
                    section.mid_extension_id = earlier.mid_extension_id;
                }
            }
            self.video.stage(&owner, video);
            self.divert_video_payload_types(session).await;
        }
        Ok(config)
    }

    async fn negotiate_audio_section_as_uac_lane_owned(
        &self,
        session: &mut SessionState,
        remote_sdp: &str,
    ) -> SrtpDetailedResult<NegotiatedConfig> {
        let session_id = session.session_id.clone();
        let negotiation_key = Self::media_negotiation_key(session)?;
        // Parse remote SDP to extract IP and port
        let (remote_ip, remote_port) = self.parse_sdp_connection(remote_sdp)?;
        let parsed_answer = SdpSession::from_str(remote_sdp)
            .map_err(|_| bounded_sdp_failure("remote-answer", "syntax"))?;
        let remote_hold_placeholder =
            self.check_remote_connection(&session_id, &parsed_answer, remote_ip, remote_port)?;
        let negotiated_remote_addr = self
            .negotiated_remote_addr(&session_id, remote_ip, remote_port, remote_hold_placeholder)
            .await;
        #[cfg(feature = "dtls-srtp")]
        if self.inbound_leg_media.is_some() {
            self.leg_accepts_plain(
                &parsed_answer,
                !Self::extract_audio_crypto(&parsed_answer).is_empty(),
                parse_dtls_offer(&parsed_answer)?.is_some(),
                session.plain_rtp_offer,
            )?;
        }
        // Plain-RTP calls (carrier trunks/legacy peers) do not negotiate RTCP
        // mux; the requirement belongs to the secure/WebRTC profile.
        if !session.plain_rtp_offer {
            validate_rtcp_mux(&parsed_answer, self.rtcp_mux_required)?;
        }
        let parsed_offer = exact_initial_uac_offer(session)
            .ok_or_else(|| bounded_sdp_failure("remote-answer", "missing-local-offer"))
            .and_then(|offer| {
                SdpSession::from_str(offer)
                    .map_err(|_| bounded_sdp_failure("remote-answer", "invalid-local-offer"))
            })?;
        // A plain-RTP call deliberately does not emit a=rtcp-mux on either
        // side, so the secure-profile requirement must not be applied to our
        // own offer either.
        if !session.plain_rtp_offer {
            validate_rtcp_mux(&parsed_offer, self.rtcp_mux_required)?;
        }
        let (payload_type, negotiated_codec, clock_rate, channels) =
            validate_uac_audio_answer(&parsed_offer, &parsed_answer, self.g729_annex_b)?;
        let answer_direction = if remote_hold_placeholder {
            held_direction(audio_direction(&parsed_answer))
        } else {
            audio_direction(&parsed_answer)
        };
        let srtp_diagnostics = srtp_diagnostics_enabled();
        if sdp_diagnostics_enabled() {
            emit_sdp_diag(SdpDiagnostic::RemoteAnswer);
        }

        // Validate the exact lower owner while leaving address, codec,
        // direction and SRTP contexts at their last stable values. The answer
        // has not crossed its ACK/response commit boundary yet.
        let signaling_only_port = self.signaling_only_local_port();
        if signaling_only_port.is_none() {
            let exact_media = self.lane_owned_media(session)?;
            if self
                .controller
                .get_session_info(&exact_media.dialog_id)
                .await
                .is_none()
                || !self.media_is_still_exact(&exact_media)
            {
                return Err(SessionError::InvalidTransition(
                    "media resource changed during UAC negotiation validation".to_string(),
                )
                .into());
            }
        }

        // SDES answer-side handling (RFC 4568 §7.5). Keep the offerer's
        // generated key state available until the SIP/media commit boundary:
        // malformed answers and lower-media races must be retryable without
        // silently falling back to plaintext.
        let offered_crypto = Self::extract_audio_crypto(&parsed_offer);
        let answer_crypto = Self::extract_audio_crypto(&parsed_answer);
        #[cfg(feature = "dtls-srtp")]
        let offered_dtls = parse_dtls_offer(&parsed_offer)?;
        #[cfg(feature = "dtls-srtp")]
        let answer_dtls = parse_dtls_offer(&parsed_answer)?;
        #[cfg(feature = "dtls-srtp")]
        let mut dtls_continued = false;
        #[cfg(feature = "dtls-srtp")]
        let staged_dtls = match (offered_dtls.as_ref(), answer_dtls) {
            (Some(_), Some(answer)) => {
                if !answer_crypto.is_empty() {
                    return Err(SessionError::SDPNegotiationFailed(
                        "the SDP answer mixed DTLS-SRTP and SDES keying".to_string(),
                    )
                    .into());
                }
                if !matches!(answer.setup_role, SetupRole::Active | SetupRole::Passive) {
                    return Err(SessionError::SDPNegotiationFailed(
                        "a DTLS-SRTP answer must select active or passive setup".to_string(),
                    )
                    .into());
                }
                let Some(offered_identity) = self
                    .pending_dtls_identities
                    .get(&negotiation_key)
                    .map(|entry| entry.value().fingerprint_sha256)
                else {
                    return Err(SessionError::SDPNegotiationFailed(
                        "the local DTLS-SRTP offer identity is unavailable".to_string(),
                    )
                    .into());
                };
                // RFC 8842 §5: our re-offer repeated the committed
                // certificate; an answer with the same peer certificate and
                // roles keeps the association and its SRTP keys.
                let established = self
                    .established_dtls
                    .get(&negotiation_key)
                    .map(|entry| entry.value().clone())
                    .filter(|established| {
                        established.identity.fingerprint_sha256 == offered_identity
                            && established.continued_by_answer(&answer)
                    });
                if established.is_some() && self.established_dtls_usable(session).await {
                    self.pending_dtls_identities.remove(&negotiation_key);
                    // A peer that names its side of the kept association
                    // for the first time is remembered by that name.
                    if let (Some(tls_id), Some(mut kept)) = (
                        answer.tls_id.clone(),
                        self.established_dtls.get_mut(&negotiation_key),
                    ) {
                        kept.remote_tls_id.get_or_insert(tls_id);
                    }
                    dtls_continued = true;
                    None
                } else {
                    // The tls-id our offer carried: the committed
                    // association's when the offer repeated its
                    // certificate, a new one otherwise.
                    let repeated = self.dtls_offer_repeats_established(&negotiation_key);
                    Some(StagedDtlsHandshake {
                        provider: self.leg_provider(session)?,
                        role: answer.setup_role.complementary(),
                        expected_remote_fingerprint_sha256: answer.fingerprint_sha256,
                        local_tls_id: Some(self.dtls_local_tls_id(&negotiation_key, repeated)),
                        remote_tls_id: answer.tls_id.clone(),
                    })
                }
            }
            (Some(_), None) if self.srtp_required => {
                return Err(SessionError::SDPNegotiationFailed(
                    "srtp_required is set but the answer declined DTLS-SRTP".to_string(),
                )
                .into());
            }
            (Some(_), None) => {
                self.pending_dtls_identities.remove(&negotiation_key);
                None
            }
            (None, Some(_)) => {
                return Err(SessionError::SDPNegotiationFailed(
                    "the SDP answer selected DTLS-SRTP that was not offered".to_string(),
                )
                .into());
            }
            (None, None) => None,
        };
        #[cfg(feature = "dtls-srtp")]
        let dtls_was_offered = offered_dtls.is_some();
        #[cfg(not(feature = "dtls-srtp"))]
        let dtls_was_offered = false;
        let negotiated_srtp_pair = {
            let offerer_state = self.pending_srtp_offerers.get(&negotiation_key);
            if dtls_was_offered {
                if offerer_state.is_some() || !offered_crypto.is_empty() {
                    return Err(SessionError::SDPNegotiationFailed(
                        "the local SDP mixed DTLS-SRTP and SDES keying state".to_string(),
                    )
                    .into());
                }
                None
            } else {
                match (offered_crypto.is_empty(), offerer_state.as_ref()) {
                    (false, None) => {
                        return Err(SessionError::SDPNegotiationFailed(
                        "the local SDP offered SRTP but its pending SDES key state is unavailable"
                            .into(),
                    )
                    .into());
                    }
                    (true, Some(_)) => {
                        return Err(SessionError::SDPNegotiationFailed(
                            "pending SDES key state does not match the local SDP offer".into(),
                        )
                        .into());
                    }
                    (true, None) => {
                        if !answer_crypto.is_empty() {
                            return Err(SessionError::SDPNegotiationFailed(
                                "the SDP answer selected SRTP that was not offered".into(),
                            )
                            .into());
                        }
                        if self.srtp_required && !session.plain_rtp_offer {
                            return Err(SessionError::SDPNegotiationFailed(
                                "srtp_required is set but the local SDP did not offer SRTP".into(),
                            )
                            .into());
                        }
                        None
                    }
                    (false, Some(offerer_state)) => {
                        if answer_crypto.len() > 1 {
                            return Err(SessionError::SDPNegotiationFailed(
                                "the SDP answer selected more than one a=crypto attribute".into(),
                            )
                            .into());
                        }
                        if let Some(chosen) = answer_crypto.first() {
                            let pair = offerer_state.accept_answer_detailed(chosen)?;
                            tracing::info!(
                                "SDES answer accepted for session {}: tag {} suite {:?}",
                                session_id.0,
                                chosen.tag,
                                chosen.suite
                            );
                            if srtp_diagnostics {
                                emit_srtp_diag(SdpDiagnostic::SdesAnswerAccepted);
                            }
                            Some(pair)
                        } else if self.srtp_required {
                            return Err(SessionError::SDPNegotiationFailed(
                                "srtp_required is set but the SDP answer carries no a=crypto: line"
                                    .into(),
                            )
                            .into());
                        } else {
                            tracing::warn!(
                                "Session {} offered SRTP but the answer didn't accept it; \
                             proceeding plaintext (Config::srtp_required = false)",
                                session_id.0
                            );
                            None
                        }
                    }
                }
            }
        };

        let local_port = match signaling_only_port {
            Some(port) => port,
            None => self.get_local_port(&session_id)?,
        };
        let config = NegotiatedConfig {
            local_addr: SocketAddr::new(self.local_ip, local_port),
            remote_addr: negotiated_remote_addr,
            codec: negotiated_codec,
            payload_type,
            clock_rate,
            channels,
            negotiated_fmtp: audio_fmtp_params(&parsed_answer, payload_type),
            local_direction: local_direction_from_remote_answer(&answer_direction),
            remote_direction: answer_direction
                .map(sip_direction_to_session)
                .unwrap_or(crate::types::MediaDirection::SendRecv),
        };

        let srtp_negotiated = negotiated_srtp_pair.is_some() || {
            #[cfg(feature = "dtls-srtp")]
            {
                staged_dtls.is_some() || dtls_continued
            }
            #[cfg(not(feature = "dtls-srtp"))]
            {
                false
            }
        };
        if let Some(pair) = negotiated_srtp_pair {
            self.negotiated_srtp.insert(negotiation_key.clone(), pair);
        }
        // ICE: the answer's material goes to the runtime our offer created,
        // at the commit. A peer that declined (no attributes) or whose
        // answer is ice-mismatched retires the runtime; the call proceeds on
        // the SDP path. New local credentials in our offer make it a
        // restart.
        let staged_ice = if self.ice.is_active(&session_id) {
            match crate::adapters::ice_adapter::extract_remote_ice(&parsed_answer) {
                Some(remote) if !remote.mismatch => {
                    Some(match self.ice.pending_local(&session_id) {
                        Some(local) => StagedIce::Restart { local, remote },
                        None => StagedIce::Apply(remote),
                    })
                }
                // A renegotiation's mismatched answer leaves the running
                // agent and its nominated pair alone, as a mismatched
                // re-offer does; only the first answer retires it.
                Some(_) if self.ice.has_remote(&session_id) => {
                    tracing::warn!(
                        session = %session_id.0,
                        "re-answer is ice-mismatched; keeping the running ICE agent"
                    );
                    None
                }
                Some(_) => {
                    tracing::warn!(
                        session = %session_id.0,
                        "answer is ice-mismatched; continuing without ICE"
                    );
                    Some(StagedIce::Stop)
                }
                None => {
                    tracing::info!(
                        session = %session_id.0,
                        "peer declined ICE; continuing on the SDP path"
                    );
                    Some(StagedIce::Stop)
                }
            }
        } else {
            None
        };
        self.staged_media_negotiations.insert(
            negotiation_key,
            StagedMediaNegotiation {
                config: config.clone(),
                stable_local_direction: session.local_media_direction,
                srtp_negotiated,
                rtcp_mux: audio_rtcp_mux(&parsed_offer) && audio_rtcp_mux(&parsed_answer),
                rtcp_xr: sdp_requests_voip_metrics_xr(&parsed_answer),
                remote_rtcp_addr: audio_rtcp_address(&parsed_answer, remote_ip),
                telephone_event: answered_telephone_event(
                    &parsed_offer,
                    &parsed_answer,
                    clock_rate,
                ),
                comfort_noise: audio_lists_comfort_noise(&parsed_offer)
                    && audio_lists_comfort_noise(&parsed_answer),
                #[cfg(feature = "dtls-srtp")]
                dtls: staged_dtls,
                ice: staged_ice,
            },
        );

        // Event publishing will be handled by SessionCrossCrateEventHandler

        Ok(config)
    }

    /// Validate a locally supplied offer before an in-dialog request reaches
    /// the wire. Codec agreement is still determined by the remote answer.
    pub(crate) fn validate_local_sdp_offer(&self, local_sdp: &str, _plain_leg: bool) -> Result<()> {
        let parsed_offer = SdpSession::from_str(local_sdp)
            .map_err(|_| bounded_sdp_failure("local-offer", "syntax"))?;
        self.parse_sdp_connection(local_sdp)?;
        #[cfg(feature = "dtls-srtp")]
        if self.inbound_leg_media.is_some() {
            self.leg_accepts_plain(
                &parsed_offer,
                !Self::extract_audio_crypto(&parsed_offer).is_empty(),
                parse_dtls_offer(&parsed_offer)?.is_some(),
                _plain_leg,
            )?;
        }
        if !parsed_offer
            .media_descriptions
            .iter()
            .any(|media| media.media == "audio" && !media.formats.is_empty())
        {
            return Err(SessionError::SDPNegotiationFailed(
                "local SDP offer has no usable audio media description".to_string(),
            ));
        }
        Ok(())
    }

    /// Validate an inbound re-INVITE/UPDATE offer without mutating media or
    /// session state, allowing malformed offers to receive an exact 488.
    pub(crate) fn validate_inbound_sdp_offer(
        &self,
        remote_sdp: &str,
        plain_leg: bool,
    ) -> SrtpDetailedResult<()> {
        let parsed_offer = SdpSession::from_str(remote_sdp)
            .map_err(|_| bounded_sdp_failure("remote-offer", "syntax"))?;
        self.parse_sdp_connection(remote_sdp)?;

        let offered_crypto = Self::extract_audio_crypto(&parsed_offer);
        #[cfg(feature = "dtls-srtp")]
        let offered_dtls = parse_dtls_offer(&parsed_offer)?;
        #[cfg(feature = "dtls-srtp")]
        let has_dtls = offered_dtls.is_some();
        #[cfg(not(feature = "dtls-srtp"))]
        let has_dtls = false;
        // A plain-RTP offer we were configured to accept is exempt from the
        // secure-media and RTCP-mux requirements for this call.
        let plain = self.leg_accepts_plain(
            &parsed_offer,
            !offered_crypto.is_empty(),
            has_dtls,
            plain_leg,
        )?;
        validate_rtcp_mux(&parsed_offer, self.rtcp_mux_required && !plain)?;
        if plain {
            compute_answer_formats(
                &parsed_offer,
                &self.effective_offered_formats(),
                self.strict_codec_matching,
                false,
                false,
            )?;
            return Ok(());
        }
        #[cfg(feature = "dtls-srtp")]
        let dtls_acceptable = self.offer_dtls_srtp && offered_dtls.is_some();
        #[cfg(not(feature = "dtls-srtp"))]
        let dtls_acceptable = false;
        if offered_crypto.is_empty() && !dtls_acceptable && self.srtp_required {
            return Err(SessionError::SDPNegotiationFailed(
                "srtp_required is set but the SDP offer carries no acceptable keying".to_string(),
            )
            .into());
        }
        if !offered_crypto.is_empty() && (!self.offer_srtp || self.offer_dtls_srtp) {
            return Ok(());
        }
        if !offered_crypto.is_empty() && !dtls_acceptable {
            SrtpNegotiator::new_answerer_with_base64_mode(self.sdes_base64_mode)
                .validate_offer_detailed(&offered_crypto)?;
        }
        compute_answer_formats(
            &parsed_offer,
            &self.effective_offered_formats(),
            self.strict_codec_matching,
            self.offer_srtp,
            self.srtp_required,
        )?;
        Ok(())
    }

    /// Generate SDP answer and negotiate (for UAS)
    pub async fn negotiate_sdp_as_uas(
        &self,
        session_id: &SessionId,
        remote_sdp: &str,
    ) -> Result<(String, NegotiatedConfig)> {
        // Keep malformed-offer failures independent of session lookup, as the
        // historical public facade did, then enter the exact execution lane.
        SdpSession::from_str(remote_sdp)
            .map_err(|_| bounded_sdp_failure("remote-offer", "syntax"))?;
        let (lane, snapshot, mut session) =
            self.lock_and_load_exact_media_session(session_id).await?;
        let previous_origin = (
            session.sdp_origin_session_id.clone(),
            session.sdp_origin_version,
        );
        let previous_security = session.media_security.clone();
        let result = match self
            .negotiate_sdp_as_uas_lane_owned(&mut session, remote_sdp)
            .await
        {
            Ok((answer, config)) => self
                .commit_staged_media_negotiation_lane_owned(&mut session)
                .await
                .map(|()| (answer, config)),
            Err(error) => Err(into_public_negotiation_error(error)),
        };
        if result.is_err() {
            self.discard_staged_media_negotiation_for_session(&session);
        }
        let state_changed = result.is_ok()
            && (previous_origin
                != (
                    session.sdp_origin_session_id.clone(),
                    session.sdp_origin_version,
                )
                || session.media_security != previous_security);
        let security_observation = (result.is_ok() && session.media_security != previous_security)
            .then(|| {
                session
                    .lifecycle_handle
                    .clone()
                    .zip(session.media_security.clone())
            })
            .flatten();
        if state_changed {
            drop(lane);
            self.commit_media_lane_state(&snapshot, &session).await?;
            if let Some((lifecycle_handle, state)) = security_observation {
                self.publish_media_security_observation(lifecycle_handle, state);
            }
        }
        result
    }

    pub(crate) async fn negotiate_sdp_as_uas_lane_owned(
        &self,
        session: &mut SessionState,
        remote_sdp: &str,
    ) -> SrtpDetailedResult<(String, NegotiatedConfig)> {
        let (answer, config) = self
            .negotiate_audio_section_as_uas_lane_owned(session, remote_sdp)
            .await?;
        // RFC 3264 §6: one answer section per offered section. A video
        // section this session may take is bundled on the audio transport;
        // every other section is declined with port 0.
        let session_id = session.session_id.clone();
        let video_config = self
            .video_config
            .as_ref()
            .filter(|config| self.video.enabled(&session_id, Some(config)));
        let mut video = Vec::new();
        let previous = match Self::media_negotiation_key(session) {
            Ok(owner) => self.video.negotiated(&owner),
            Err(_) => Vec::new(),
        };
        let offered_audio = crate::adapters::video::audio_payload_types(remote_sdp);
        let disabled_contents = self.video.disabled_contents(&session_id);
        let rtcp_cname = self.session_rtcp_cname(session).await;
        let answer = match video_config {
            None => {
                crate::adapters::sdp_sections::answer_every_offered_section(remote_sdp, &answer)
            }
            Some(video_config) => {
                let audio_mid = crate::adapters::sdp_sections::audio_mid(remote_sdp);
                crate::adapters::sdp_sections::answer_sections(
                    remote_sdp,
                    &answer,
                    |offer_session, offered, built_audio| {
                        let context = crate::adapters::video::VideoAnswerContext {
                            config: video_config,
                            audio_mid: audio_mid.as_deref()?,
                            accepted: video.len(),
                            offered_audio: &offered_audio,
                            previous: &previous,
                            fresh_ssrc: rand::random::<u32>() | 1,
                            cname: &rtcp_cname,
                            disabled_contents: &disabled_contents,
                        };
                        let (lines, negotiated) = crate::adapters::video::answer_video_section(
                            &context,
                            offer_session,
                            offered,
                            built_audio,
                        )?;
                        video.push(negotiated);
                        Some(lines)
                    },
                )
            }
        };
        // A bundled video section can negotiate MID while our audio RTP
        // packets have no MID extension. Identify audio by its actual wire
        // SSRC so the browser can demultiplex both streams on this transport.
        let mut answer = answer;
        if !video.is_empty() {
            let media = self.lane_owned_media(session)?;
            if let Some(rtp) = self.controller.get_rtp_session(&media.dialog_id).await {
                let ssrc = rtp.lock().await.get_ssrc();
                answer = crate::adapters::sdp_sections::announce_audio_ssrc(&answer, ssrc);
            }
        }
        // The negotiation is only staged here: the video becomes the
        // session's when it commits, and is dropped when it is discarded.
        if self.video_config.is_some() {
            let owner = Self::media_negotiation_key(session)?;
            self.video.stage(&owner, video);
            self.divert_video_payload_types(session).await;
        }
        Ok((answer, config))
    }

    /// Negotiate the offer's first audio section and build the answer for
    /// that section alone.
    async fn negotiate_audio_section_as_uas_lane_owned(
        &self,
        session: &mut SessionState,
        remote_sdp: &str,
    ) -> SrtpDetailedResult<(String, NegotiatedConfig)> {
        let session_id = session.session_id.clone();
        let negotiation_key = Self::media_negotiation_key(session)?;
        let stable_local_direction = session.local_media_direction;
        // Parse remote SDP — typed parse for both connection extraction
        // and SDES handling.
        let parsed_offer = SdpSession::from_str(remote_sdp)
            .map_err(|_| bounded_sdp_failure("remote-offer", "syntax"))?;
        let (remote_ip, remote_port) = self.parse_sdp_connection(remote_sdp)?;
        let remote_hold_placeholder =
            self.check_remote_connection(&session_id, &parsed_offer, remote_ip, remote_port)?;
        let negotiated_remote_addr = self
            .negotiated_remote_addr(&session_id, remote_ip, remote_port, remote_hold_placeholder)
            .await;
        // ICE (RFC 8839): honor the peer's offer when policy allows. A
        // detected mismatch means a middlebox rewrote the SDP after the
        // peer built it; ICE stands down for this call rather than fighting
        // the box that owns the path.
        // Whether the offer carries ICE attributes at all: only an offer
        // without them stops a running agent. A mismatched offer is answered
        // without ICE but leaves a running agent (and its nominated pair)
        // alone, as it always did.
        let offer_has_ice =
            crate::adapters::ice_adapter::extract_remote_ice(&parsed_offer).is_some();
        let remote_ice = if self.ice_policy != crate::adapters::ice_adapter::SipIcePolicy::Disabled
        {
            match crate::adapters::ice_adapter::extract_remote_ice(&parsed_offer) {
                Some(remote) if remote.mismatch => {
                    tracing::warn!(
                        session = %session_id.0,
                        "peer offered ICE but its SDP default is not among its candidates (ice-mismatch); continuing without ICE"
                    );
                    None
                }
                other => other,
            }
        } else {
            None
        };
        let srtp_diagnostics = srtp_diagnostics_enabled();
        if sdp_diagnostics_enabled() {
            emit_sdp_diag(SdpDiagnostic::RemoteOffer);
        }

        // SDES UAS-side handling. Per RFC 4568 §7.3, if we require
        // SRTP and the offer doesn't include any `a=crypto:` lines we
        // must reject — the state-machine path turns the
        // `SDPNegotiationFailed` into a `488 Not Acceptable Here`
        // (decision D10).
        let offered_crypto = Self::extract_audio_crypto(&parsed_offer);
        let offered_transport = audio_transport(&parsed_offer)
            .unwrap_or("RTP/AVP")
            .to_string();
        #[cfg(feature = "dtls-srtp")]
        let offered_dtls = parse_dtls_offer(&parsed_offer)?;
        #[cfg(feature = "dtls-srtp")]
        let offer_has_dtls = offered_dtls.is_some();
        #[cfg(not(feature = "dtls-srtp"))]
        let offer_has_dtls = false;
        // A plain-RTP offer (carrier trunk, desk phone) that this endpoint was
        // configured to accept is answered with plain RTP: the secure-media and
        // RTCP-mux requirements are lifted for this call only. The decision is
        // made by the offer itself, so an offer carrying any keying still goes
        // through the unchanged secure path below.
        let plain_rtp_answer = self.leg_accepts_plain(
            &parsed_offer,
            !offered_crypto.is_empty(),
            offer_has_dtls,
            session.plain_rtp_offer,
        )?;
        let srtp_required = self.srtp_required && !plain_rtp_answer;
        validate_rtcp_mux(&parsed_offer, self.rtcp_mux_required && !plain_rtp_answer)?;
        if plain_rtp_answer {
            tracing::info!(
                session = %session_id.0,
                "answering a plain-RTP offer with RTP/AVP (accept_plain_rtp_offers)"
            );
            // Offers this side generates later on the dialog (hold, resume)
            // must stay plain too.
            session.plain_rtp_offer = true;
        }
        #[cfg(feature = "dtls-srtp")]
        let mut dtls_answer_tls_id: Option<String> = None;
        #[cfg(feature = "dtls-srtp")]
        let (dtls_answer_attrs, staged_dtls, dtls_rejected) =
            match (self.offer_dtls_srtp, offered_dtls) {
                (true, Some(offer)) => {
                    if !offered_crypto.is_empty() {
                        return Err(SessionError::SDPNegotiationFailed(
                            "the SDP offer mixed DTLS-SRTP and SDES keying".to_string(),
                        )
                        .into());
                    }
                    // RFC 8842 §5: a re-offer with the committed peer
                    // certificate and a compatible setup (a hold, or an ICE
                    // restart after a network change) keeps the
                    // association: same certificate, same role, no new
                    // handshake, the SRTP keys stay.
                    let established = self
                        .established_dtls
                        .get(&negotiation_key)
                        .map(|entry| entry.value().clone())
                        .filter(|established| established.continued_by_offer(&offer));
                    let established = match established {
                        Some(established) if self.established_dtls_usable(session).await => {
                            Some(established)
                        }
                        _ => None,
                    };
                    if let Some(established) = established {
                        tracing::debug!(
                            session = %session_id.0,
                            "re-offer keeps the DTLS association"
                        );
                        // RFC 8842 5.3: an answer carries tls-id only when
                        // the offer did; a kept association repeats ours.
                        dtls_answer_tls_id = offer.tls_id.as_ref().map(|theirs| {
                            if let Some(mut kept) = self.established_dtls.get_mut(&negotiation_key)
                            {
                                kept.remote_tls_id.get_or_insert_with(|| theirs.clone());
                            }
                            self.dtls_local_tls_id(&negotiation_key, true)
                        });
                        (
                            Some((
                                "sha-256".to_string(),
                                fingerprint_hex(&established.identity.fingerprint_sha256),
                                established.local_role,
                            )),
                            None,
                            false,
                        )
                    } else {
                        let role = offer.setup_role.complementary();
                        // Reuse the identity created for this negotiation when the
                        // answer SDP is rebuilt; otherwise the advertised
                        // fingerprint and the certificate used by the handshake
                        // diverge and Chrome retries ClientHello indefinitely.
                        let identity = match self.pending_dtls_identities.get(&negotiation_key) {
                            Some(existing) => existing.value().clone(),
                            None => {
                                let generated = rvoip_rtp_core::dtls_srtp::generate_identity()
                                    .map_err(|error| {
                                        SessionError::MediaError(format!(
                                            "failed to generate DTLS-SRTP answer identity: {error}"
                                        ))
                                    })?;
                                self.pending_dtls_identities
                                    .insert(negotiation_key.clone(), generated.clone());
                                generated
                            }
                        };
                        let fingerprint = fingerprint_hex(&identity.fingerprint_sha256);
                        // A new association: a new tls-id of ours, when
                        // the peer uses tls-id at all (RFC 8842 5.3).
                        dtls_answer_tls_id = offer
                            .tls_id
                            .as_ref()
                            .map(|_| self.dtls_local_tls_id(&negotiation_key, false));
                        (
                            Some(("sha-256".to_string(), fingerprint, role)),
                            Some(StagedDtlsHandshake {
                                provider: self.leg_provider(session)?,
                                role,
                                expected_remote_fingerprint_sha256: offer.fingerprint_sha256,
                                local_tls_id: dtls_answer_tls_id.clone(),
                                remote_tls_id: offer.tls_id.clone(),
                            }),
                            false,
                        )
                    }
                }
                (true, None) if srtp_required => {
                    return Err(SessionError::SDPNegotiationFailed(
                        "srtp_required is set but the SDP offer carries no DTLS-SRTP fingerprint"
                            .to_string(),
                    )
                    .into());
                }
                (true, None) => (None, None, !offered_crypto.is_empty()),
                (false, Some(_)) => (None, None, true),
                (false, None) => (None, None, false),
            };
        // An answer with a fingerprint is DTLS-SRTP, whether it starts a new
        // association or keeps the committed one.
        #[cfg(feature = "dtls-srtp")]
        let dtls_in_play = dtls_answer_attrs.is_some();
        #[cfg(not(feature = "dtls-srtp"))]
        let dtls_in_play = false;
        #[cfg(not(feature = "dtls-srtp"))]
        let dtls_rejected = false;

        let (answer_attr, negotiated_srtp_pair, reject_with_port_zero) = if dtls_in_play {
            (None, None, false)
        } else if dtls_rejected {
            (None, None, true)
        } else if !offered_crypto.is_empty() && self.offer_srtp && !self.offer_dtls_srtp {
            // Both sides want SRTP — negotiate.
            let answerer = SrtpNegotiator::new_answerer_with_base64_mode(self.sdes_base64_mode);
            let (chosen, pair) = answerer.process_offer_detailed(&offered_crypto)?;
            tracing::info!(
                "SDES offer provisionally accepted for session {}: tag {} suite {:?}",
                session_id.0,
                chosen.tag,
                chosen.suite
            );
            if srtp_diagnostics {
                emit_srtp_diag(SdpDiagnostic::SdesOfferAccepted);
            }
            (Some(chosen), Some(pair), false)
        } else if offered_crypto.is_empty() && srtp_required {
            return Err(SessionError::SDPNegotiationFailed(
                "srtp_required is set but the SDP offer carries no a=crypto: line".into(),
            )
            .into());
        } else if !offered_crypto.is_empty() && (!self.offer_srtp || self.offer_dtls_srtp) {
            // RFC 3264 §6 + RFC 4568 §7.3: peer offered SRTP but our
            // policy is plaintext. Reject the m-line by setting port=0
            // in the answer, preserving the offered proto so the peer
            // can distinguish a rejection from a parse error.
            tracing::info!(
                "Session {} received SRTP offer but local policy is offer_srtp=false; \
                 rejecting m-line with port=0 per RFC 3264 §6",
                session_id.0
            );
            if srtp_diagnostics {
                emit_srtp_diag(SdpDiagnostic::SdesOfferRejected);
            }
            (None, None, true)
        } else {
            (None, None, false)
        };

        // Port-zero rejection short-circuit: build a minimal RFC 3264
        // §6 declined m-line answer and return without setting up any
        // media flow. The peer is responsible for either re-offering
        // (with plaintext) or terminating the dialog.
        if reject_with_port_zero {
            let (origin_session_id, origin_version) = advance_sdp_origin(session);
            let advertised_ip = self
                .public_rtp_addr()
                .map(|sa| sa.ip())
                .unwrap_or(self.local_ip);
            let sdp_answer = build_port_zero_rejection_sdp(
                &origin_session_id,
                origin_version,
                &advertised_ip.to_string(),
                offered_transport.as_str(),
            )?;
            let config = NegotiatedConfig {
                local_addr: SocketAddr::new(advertised_ip, 0),
                remote_addr: negotiated_remote_addr,
                codec: "PCMU".to_string(),
                payload_type: 0,
                clock_rate: 8_000,
                channels: 1,
                // A port-zero rejection carries no media, so no format
                // parameters apply.
                negotiated_fmtp: None,
                local_direction: crate::types::MediaDirection::Inactive,
                remote_direction: crate::types::MediaDirection::Inactive,
            };
            self.staged_media_negotiations.insert(
                negotiation_key,
                StagedMediaNegotiation {
                    config: config.clone(),
                    stable_local_direction,
                    srtp_negotiated: false,
                    rtcp_mux: false,
                    rtcp_xr: false,
                    remote_rtcp_addr: None,
                    telephone_event: None,
                    comfort_noise: false,
                    #[cfg(feature = "dtls-srtp")]
                    dtls: None,
                    ice: None,
                },
            );
            return Ok((sdp_answer, config));
        }

        let signaling_only_port = self.signaling_only_local_port();
        let local_port = match signaling_only_port {
            Some(port) => port,
            None => self.get_local_port(&session_id)?,
        };

        let formats = compute_answer_formats_with_policy(
            &parsed_offer,
            &self.effective_offered_formats(),
            self.strict_codec_matching,
            self.offer_srtp && !plain_rtp_answer,
            srtp_required,
            session.inbound_audio_codecs.as_deref(),
        )?;
        let negotiated_payload_type = select_primary_audio_payload(&parsed_offer, &formats)
            .ok_or_else(|| bounded_sdp_failure("remote-offer", "missing-primary-payload"))?;
        let negotiated_annex_b = if negotiated_payload_type == 18 {
            negotiated_g729_annex_b(&parsed_offer, self.g729_annex_b)
        } else {
            false
        };
        let (negotiated_codec, clock_rate, channels) = negotiated_audio_shape_from_sdp(
            &parsed_offer,
            negotiated_payload_type,
            negotiated_annex_b,
        )?;
        let offered_direction = if remote_hold_placeholder {
            held_direction(audio_direction(&parsed_offer))
        } else {
            audio_direction(&parsed_offer)
        };
        let answer_direction = answer_direction_for_offer(&offered_direction);

        // Validate the exact lower owner without mutating it. The generated
        // answer is still pre-wire state and must be retryable after a
        // definite zero-wire response failure.
        let exact_media = if signaling_only_port.is_some() {
            None
        } else {
            Some(self.lane_owned_media(session)?)
        };
        let ice_dialog_id = exact_media.as_ref().map(|media| media.dialog_id.clone());
        let mut local_rtcp_port = None;
        if let Some(exact_media) = exact_media {
            let info = self
                .controller
                .get_session_info(&exact_media.dialog_id)
                .await;
            if info.is_none() || !self.media_is_still_exact(&exact_media) {
                return Err(SessionError::InvalidTransition(
                    "media resource changed during UAS negotiation validation".to_string(),
                )
                .into());
            }
            local_rtcp_port = info.and_then(|info| info.rtcp_port);
        }

        // Generate the SDP answer.
        //
        // Sprint 3.5 — `negotiate_sdp_as_uas` now consumes the
        // generic RFC 3264 §6 matcher in
        // `rvoip_sip_dialog::sdp::match_offer`. The strict path
        // (default) additionally applies transport policy; both modes
        // intersect the offer with our implemented codecs and retain one
        // primary codec plus auxiliary CN/telephone-event payloads.
        let (origin_session_id, origin_version) = advance_sdp_origin(session);
        let origin_version = origin_version.to_string();
        // Sprint 3 A6 — same public-address override as the offer
        // path, so answers carry the discovered/configured public
        // mapping when one is set.
        let public = match ice_dialog_id.as_ref() {
            Some(dialog_id) => self.effective_public_rtp_addr(dialog_id).await,
            None => self.public_rtp_addr(),
        };
        let advertised_ip = public.map(|sa| sa.ip()).unwrap_or(self.local_ip);
        let local_ip_str = advertised_ip.to_string();
        let advertised_port = public
            .filter(|sa| sa.port() != 0)
            .map(|sa| sa.port())
            .unwrap_or(local_port);
        let answer_transport = if dtls_in_play {
            // RFC 3264 §6.1: the answer carries the offered profile.
            if offered_transport.eq_ignore_ascii_case("UDP/TLS/RTP/SAVPF") {
                "UDP/TLS/RTP/SAVPF"
            } else {
                "UDP/TLS/RTP/SAVP"
            }
        } else if answer_attr.is_some() {
            "RTP/SAVP"
        } else {
            "RTP/AVP"
        };
        // RFC 8839 §4.4.1.1.1: new remote credentials on a running agent
        // are an ICE restart. The answer carries new local credentials
        // (§4.4.1.1.2: the answerer changes both); the agent restarts when
        // the answer commits, and keeps answering the old credentials until
        // then (a rollback leaves it untouched).
        let restart = remote_ice
            .as_ref()
            .filter(|remote| self.ice.is_restart(&session_id, &remote.credentials))
            .cloned();
        let mut staged_ice = None;
        let ice_material = match (&remote_ice, &ice_dialog_id, restart) {
            (Some(_), Some(_), Some(remote)) => {
                // A rebuilt answer for the same exchange repeats the
                // credentials it already advertised.
                let local = self
                    .staged_media_negotiations
                    .get(&negotiation_key)
                    .and_then(|staged| match &staged.ice {
                        Some(StagedIce::Restart {
                            local,
                            remote: staged_remote,
                        }) if staged_remote.credentials == remote.credentials => {
                            Some(local.clone())
                        }
                        _ => None,
                    })
                    .unwrap_or_else(rvoip_ice_core::Credentials::generate);
                tracing::info!(
                    session = %session_id.0,
                    "peer restarted ICE; answering with new local credentials"
                );
                let material = self.ice.local_material(&session_id).map(|mut material| {
                    material.ufrag.clone_from(&local.ufrag);
                    material.pwd.clone_from(&local.pwd);
                    material
                });
                staged_ice = Some(StagedIce::Restart { local, remote });
                material
            }
            (Some(_), Some(dialog_id), None) => {
                let host_addr = SocketAddr::new(self.local_ip, local_port);
                let public_sock = public.map(|sa| {
                    SocketAddr::new(
                        sa.ip(),
                        if sa.port() != 0 {
                            sa.port()
                        } else {
                            local_port
                        },
                    )
                });
                self.ice
                    .ensure_local(
                        &session_id,
                        dialog_id,
                        &self.controller,
                        self.ice_policy,
                        false,
                        host_addr,
                        public_sock,
                        self.ice_tuning,
                        self.ice_observer(session),
                    )
                    .await
            }
            _ => None,
        };
        if staged_ice.is_none() {
            if let (Some(remote), Some(_)) = (remote_ice.clone(), &ice_material) {
                if !self.ice.apply_remote(&session_id, remote).await {
                    tracing::warn!(
                        session = %session_id.0,
                        "ICE runtime disappeared before the peer's material applied"
                    );
                }
            }
        }
        // A re-offer without any ICE attributes on a running agent: the peer
        // stopped doing ICE. Stop the agent at the commit, which releases the
        // ICE hold on the media destination.
        if !offer_has_ice && self.ice.is_active(&session_id) {
            staged_ice = Some(StagedIce::Stop);
        }

        if sdp_diagnostics_enabled() {
            emit_sdp_diag(SdpDiagnostic::LocalAnswer);
        }

        let formats_str: Vec<&str> = formats.iter().map(|s| s.as_str()).collect();
        let mut sdp_builder = SdpBuilder::new("Session")
            .origin(
                "-",
                &origin_session_id,
                &origin_version,
                "IN",
                "IP4",
                &local_ip_str,
            )
            .connection("IN", "IP4", &local_ip_str)
            .time("0", "0");
        if let Some(material) = &ice_material {
            if material.lite {
                sdp_builder = sdp_builder.ice_lite();
            }
            sdp_builder = sdp_builder.ice_options(vec!["ice2"]);
        }
        #[cfg(feature = "dtls-srtp")]
        if let Some((hash, fingerprint, _)) = &dtls_answer_attrs {
            sdp_builder = sdp_builder.fingerprint(hash.as_str(), fingerprint.as_str());
        }
        let mut media_builder = sdp_builder
            .media_audio(advertised_port, answer_transport)
            .formats(&formats_str);
        // Agree to multiplexing whenever it is offered. A non-mux offer gets
        // our separate RTCP port named with a=rtcp: (RFC 3605), when one is
        // bound and reachable at the advertised RTP port + 1.
        if audio_rtcp_mux(&parsed_offer) {
            media_builder = media_builder.rtcp_mux();
        } else if let Some(rtcp_port) = local_rtcp_port.filter(|_| advertised_port == local_port) {
            media_builder = media_builder.attribute("rtcp", Some(rtcp_port.to_string()));
        }
        #[cfg(feature = "dtls-srtp")]
        if let Some((_, _, role)) = &dtls_answer_attrs {
            media_builder = media_builder.setup(role.as_str());
            if let Some(tls_id) = &dtls_answer_tls_id {
                media_builder = media_builder.attribute("tls-id", Some(tls_id.clone()));
            }
        }
        if let Some(material) = &ice_material {
            media_builder = media_builder
                .ice_ufrag(&material.ufrag)
                .ice_pwd(&material.pwd);
            for candidate in &material.candidates {
                media_builder = media_builder
                    .ice_candidate(crate::adapters::ice_adapter::format_candidate(candidate));
            }
        }
        // Emit rtpmap/fmtp ONLY for the one primary and any auxiliary
        // formats retained by the validated intersection.
        // NEXT_STEPS C2 — routed through `rtpmap_for_pt` so adding a
        // new codec only requires extending the helper.
        for fmt in &formats {
            let Ok(pt) = fmt.parse::<u8>() else {
                continue;
            };
            if pt == negotiated_payload_type && negotiated_codec.eq_ignore_ascii_case("opus") {
                let rtpmap = format!("opus/{clock_rate}/{channels}");
                media_builder = media_builder.rtpmap(fmt.as_str(), rtpmap.as_str());
            } else if let Some(rtpmap) = answer_rtpmap_for_pt(&parsed_offer, pt) {
                media_builder = media_builder.rtpmap(fmt.as_str(), rtpmap.as_str());
            }
            if let Some(fmtp) = answer_fmtp_for_pt(&parsed_offer, pt, negotiated_annex_b) {
                media_builder = media_builder.fmtp(fmt.as_str(), fmtp.as_str());
            }
        }
        if let Some(attr) = answer_attr {
            media_builder = media_builder.crypto_attribute(attr);
        }
        // H6: Opus is sent in 20 ms packets, and input of any legal frame
        // length is re-framed to that; say so (RFC 7587 §6.1).
        if negotiated_codec.eq_ignore_ascii_case("opus") {
            media_builder = media_builder.attribute("ptime", Some(OPUS_PTIME_MS.to_string()));
        }
        let session = media_builder
            .attribute(direction_attribute(answer_direction), None::<String>)
            .done()
            .build()
            .map_err(|_| bounded_sdp_failure("answer-build", "builder"))?;
        let sdp_answer = session.to_string();
        let rtcp_mux = audio_rtcp_mux(&parsed_offer) && audio_rtcp_mux(&session);

        let config = NegotiatedConfig {
            local_addr: SocketAddr::new(self.local_ip, local_port),
            remote_addr: negotiated_remote_addr,
            codec: negotiated_codec,
            payload_type: negotiated_payload_type,
            clock_rate,
            channels,
            // RFC 4867 §8.3.1 requires the answerer to echo the transport
            // parameters unmodified, so the offer is the authority here.
            // Reading back our own answer would be circular.
            negotiated_fmtp: audio_fmtp_params(&parsed_offer, negotiated_payload_type),
            local_direction: answer_direction,
            remote_direction: offered_direction
                .map(sip_direction_to_session)
                .unwrap_or(crate::types::MediaDirection::SendRecv),
        };

        let srtp_negotiated = negotiated_srtp_pair.is_some() || dtls_in_play;
        if let Some(pair) = negotiated_srtp_pair {
            self.negotiated_srtp.insert(negotiation_key.clone(), pair);
        }
        self.staged_media_negotiations.insert(
            negotiation_key,
            StagedMediaNegotiation {
                config: config.clone(),
                stable_local_direction,
                srtp_negotiated,
                rtcp_mux,
                rtcp_xr: sdp_requests_voip_metrics_xr(&parsed_offer),
                remote_rtcp_addr: audio_rtcp_address(&parsed_offer, remote_ip),
                telephone_event: select_telephone_event(&parsed_offer, &formats, clock_rate),
                comfort_noise: audio_lists_comfort_noise(&parsed_offer)
                    && formats.iter().any(|format| format == "13"),
                #[cfg(feature = "dtls-srtp")]
                dtls: staged_dtls,
                ice: staged_ice,
            },
        );

        // Event publishing will be handled by SessionCrossCrateEventHandler

        // Media flow is already represented by MediaStreamStarted above

        Ok((sdp_answer, config))
    }

    /// Drop every pre-commit media artifact for an offer/answer exchange.
    pub(crate) fn discard_staged_media_negotiation_for_session(&self, session: &SessionState) {
        if let Ok(key) = Self::media_negotiation_key(session) {
            self.video.discard_staged(&key);
            self.staged_media_negotiations.remove(&key);
            self.negotiated_srtp.remove(&key);
            #[cfg(feature = "dtls-srtp")]
            self.pending_dtls_identities.remove(&key);
        }
    }

    fn discard_staged_media_negotiation_exact(&self, handle: &SessionRegistryHandle) {
        let key = Self::exact_media_negotiation_key(handle);
        self.video.discard_staged(&key);
        self.staged_media_negotiations.remove(&key);
        self.negotiated_srtp.remove(&key);
        #[cfg(feature = "dtls-srtp")]
        self.pending_dtls_identities.remove(&key);
    }

    pub(crate) fn has_staged_media_negotiation(&self, session: &SessionState) -> bool {
        Self::media_negotiation_key(session)
            .is_ok_and(|key| self.staged_media_negotiations.contains_key(&key))
    }

    #[cfg(test)]
    pub(crate) fn fail_next_staged_media_commit_for_test(&self) {
        self.fail_staged_media_commit.store(true, Ordering::Release);
    }

    #[cfg(feature = "dtls-srtp")]
    fn spawn_committed_dtls_handshake(
        &self,
        handle: SessionRegistryHandle,
        dialog_id: DialogId,
        remote_addr: SocketAddr,
        identity: rvoip_rtp_core::dtls_srtp::DtlsIdentity,
        plan: StagedDtlsHandshake,
    ) {
        let adapter = self.clone();
        spawn_memory_tracked("sip.media_adapter.dtls_srtp_handshake", async move {
            let result = adapter
                .run_committed_dtls_handshake(
                    &handle,
                    &dialog_id,
                    remote_addr,
                    identity,
                    plan,
                    false,
                )
                .await;
            if let Err(error) = result {
                tracing::error!(
                    session = %handle.session_id().0,
                    "DTLS-SRTP handshake failed after signaling commit: {error}"
                );
                adapter
                    .publish_media_security_failure(&handle, &dialog_id, false)
                    .await;
            }
        });
    }

    /// As the DTLS server of an association that is kept across re-offers,
    /// answer a peer that starts a new handshake anyway (some endpoints do
    /// after an address change): a ClientHello on the established
    /// association runs a new server handshake with the same certificate,
    /// checked against the peer's signalled fingerprint. Ends with the
    /// association (a new one arms its own watch), the media session or the
    /// transport.
    #[cfg(feature = "dtls-srtp")]
    async fn spawn_dtls_rehandshake_watch(
        &self,
        handle: SessionRegistryHandle,
        dialog_id: DialogId,
        key: MediaNegotiationKey,
        remote_addr: SocketAddr,
        local_fingerprint: [u8; 32],
    ) {
        let Some(mut client_hellos) = self.controller.dtls_client_hello_watch(&dialog_id).await
        else {
            return;
        };
        client_hellos.borrow_and_update();
        let adapter = self.clone();
        spawn_memory_tracked("sip.media_adapter.dtls_rehandshake_watch", async move {
            let current = |adapter: &MediaAdapter| {
                adapter
                    .established_dtls
                    .get(&key)
                    .map(|entry| entry.value().clone())
                    .filter(|established| {
                        established.identity.fingerprint_sha256 == local_fingerprint
                            && established.local_role == SetupRole::Passive
                    })
                    .filter(|_| {
                        adapter
                            .media_resources
                            .get(handle.session_id())
                            .is_some_and(|binding| binding.matches(&handle, &dialog_id))
                    })
            };
            loop {
                tokio::select! {
                    changed = client_hellos.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                    () = tokio::time::sleep(Duration::from_secs(30)) => {
                        if current(&adapter).is_none() {
                            return;
                        }
                        continue;
                    }
                }
                let Some(established) = current(&adapter) else {
                    return;
                };
                tracing::info!(
                    session = %handle.session_id().0,
                    "peer started a new DTLS handshake on a kept association; answering it"
                );
                let plan = StagedDtlsHandshake {
                    provider: established.provider,
                    role: SetupRole::Passive,
                    expected_remote_fingerprint_sha256: established.remote_fingerprint_sha256,
                    local_tls_id: established.local_tls_id.clone(),
                    remote_tls_id: established.remote_tls_id.clone(),
                };
                // A failed re-handshake changes nothing on this side: the
                // keys of the kept association still carry the call. The
                // peer may have dropped them when it started over, so the
                // application is told (H8), with a reason that says the
                // call was keyed before.
                if let Err(error) = adapter
                    .run_committed_dtls_handshake(
                        &handle,
                        &dialog_id,
                        remote_addr,
                        established.identity,
                        plan,
                        true,
                    )
                    .await
                {
                    tracing::warn!(
                        session = %handle.session_id().0,
                        "the peer's new DTLS handshake did not complete; the call keeps its keys: {error}"
                    );
                    adapter
                        .publish_media_security_failure(&handle, &dialog_id, true)
                        .await;
                }
                client_hellos.borrow_and_update();
            }
        });
    }

    /// Tell the application that DTLS-SRTP keying failed after the commit,
    /// with the transport's view of why (counts and booleans only).
    #[cfg(feature = "dtls-srtp")]
    async fn publish_media_security_failure(
        &self,
        handle: &SessionRegistryHandle,
        dialog_id: &DialogId,
        rehandshake: bool,
    ) {
        let Some(diagnostics) = self.controller.media_diagnostics(dialog_id).await else {
            return;
        };
        use crate::api::events::MediaSecurityFailure;
        // H8: a handshake that failed before the transport recorded why
        // (no usable role or profile) still left the call without keys, so
        // it is reported too.
        let reason = match diagnostics.dtls.and_then(|dtls| dtls.failure) {
            _ if rehandshake => MediaSecurityFailure::Rehandshake,
            Some(rvoip_media_core::relay::DtlsFailure::Timeout) => MediaSecurityFailure::Timeout,
            Some(rvoip_media_core::relay::DtlsFailure::Handshake) => {
                MediaSecurityFailure::Handshake
            }
            Some(rvoip_media_core::relay::DtlsFailure::FingerprintMismatch) => {
                MediaSecurityFailure::FingerprintMismatch
            }
            Some(rvoip_media_core::relay::DtlsFailure::Setup) | None => MediaSecurityFailure::Setup,
        };
        tracing::warn!(
            session = %handle.session_id().0,
            reason = reason.as_str(),
            ice_selected = diagnostics.ice_selected,
            remote_matches_signalled = diagnostics.remote_matches_signalled,
            remote_kind = diagnostics
                .current_remote_addr
                .map_or("none", crate::adapters::ice_adapter::address_kind),
            signalled_kind = diagnostics
                .signalled_remote_addr
                .map_or("none", crate::adapters::ice_adapter::address_kind),
            dtls_before_handshake = diagnostics.dtls_datagrams_before_handshake.unwrap_or(0),
            dtls_forwarded = diagnostics.receive.dtls_forwarded,
            "DTLS-SRTP keying failed after the offer/answer committed"
        );
        #[cfg(all(test, feature = "dtls-srtp"))]
        self.media_security_failures
            .lock()
            .expect("media security failure log")
            .push((handle.session_id().clone(), reason));
        let event = Event::MediaSecurityFailed {
            call_id: handle.session_id().clone(),
            reason,
            ice_selected: diagnostics.ice_selected,
            remote_matches_signalled: diagnostics.remote_matches_signalled,
            dtls_datagrams_before_handshake: diagnostics
                .dtls_datagrams_before_handshake
                .unwrap_or(0),
            dtls_datagrams_forwarded: diagnostics.receive.dtls_forwarded,
        };
        if let Some(publisher) = self.app_event_publisher.read().await.clone() {
            publisher.publish_exact(handle, event);
        } else if let Some(coordinator) = self.global_coordinator.read().await.clone() {
            let public = crate::adapters::SessionApiCrossCrateEvent::new(
                crate::adapters::sanitize_session_api_observation(&event),
            );
            if let Err(error) = coordinator.publish_observational(public).await {
                tracing::warn!("Failed to publish MediaSecurityFailed event: {}", error);
            }
        }
    }

    #[cfg(feature = "dtls-srtp")]
    async fn run_committed_dtls_handshake(
        &self,
        handle: &SessionRegistryHandle,
        dialog_id: &DialogId,
        remote_addr: SocketAddr,
        identity: rvoip_rtp_core::dtls_srtp::DtlsIdentity,
        plan: StagedDtlsHandshake,
        rehandshake: bool,
    ) -> Result<()> {
        let role = setup_role_to_dtls_role(plan.role)?;
        let profiles = dtls_protection_profiles(&self.srtp_offered_suites)?;
        let identity =
            identity.with_provider(plan.provider, plan.expected_remote_fingerprint_sha256);
        let timeout = Duration::from_secs(10);
        // S7: with ICE in play DTLS is taken only from the nominated address.
        if let Err(error) = self
            .controller
            .set_dtls_ice_only(dialog_id, self.ice.is_active(handle.session_id()))
            .await
        {
            tracing::debug!("DTLS source restriction not applied: {error}");
        }
        let result = if rehandshake {
            self.controller
                .run_dtls_rehandshake_and_install(
                    dialog_id,
                    identity,
                    role,
                    remote_addr,
                    plan.expected_remote_fingerprint_sha256,
                    profiles,
                    timeout,
                )
                .await
        } else {
            self.controller
                .run_dtls_handshake_and_install(
                    dialog_id,
                    identity,
                    role,
                    remote_addr,
                    plan.expected_remote_fingerprint_sha256,
                    profiles,
                    timeout,
                )
                .await
        }
        .map_err(|error| {
            SessionError::MediaError(format!("DTLS-SRTP handshake failed: {error}"))
        })?;

        if !self
            .media_resources
            .get(handle.session_id())
            .is_some_and(|binding| binding.matches(handle, dialog_id))
        {
            return Err(SessionError::InvalidTransition(
                "DTLS-SRTP handshake completed for a retired media lifetime".to_string(),
            ));
        }
        let lane = self.store.state_machine_lane_exact(handle).ok_or_else(|| {
            SessionError::InvalidTransition(
                "DTLS-SRTP handshake completed for a retired session lifetime".to_string(),
            )
        })?;
        let guard = lane.lock_owned().await;
        let suite = dtls_profile_to_crypto_suite(&result.profile)?;
        let state = MediaSecurityState {
            keying: MediaSecurityKeying::DtlsSrtp,
            suite,
            profile: MediaSecurityProfile::UdpTlsRtpSavp,
            contexts_installed: true,
        };
        self.store
            .update_session_exact_now(handle, |session| {
                session.media_security = Some(state.clone());
            })
            .map_err(|_| {
                SessionError::InvalidTransition(
                    "DTLS-SRTP result could not commit to its exact session lifetime".to_string(),
                )
            })?;
        drop(guard);
        self.publish_media_security_observation(handle.clone(), state);
        Ok(())
    }

    /// Apply one validated negotiation while retaining exact rollback
    /// authority until its SIP response or ACK crosses the wire boundary.
    pub(crate) async fn prepare_staged_media_negotiation_lane_owned(
        &self,
        session: &mut SessionState,
    ) -> Result<PreparedMediaNegotiation> {
        let session_id = session.session_id.clone();
        let negotiation_key = Self::media_negotiation_key(session)?;
        let staged = self
            .staged_media_negotiations
            .get(&negotiation_key)
            .map(|entry| entry.value().clone())
            .ok_or_else(|| {
                SessionError::InvalidTransition(
                    "no validated media negotiation is staged for commit".to_string(),
                )
            })?;
        let previous_media_security = session.media_security.clone();

        #[cfg(feature = "dtls-srtp")]
        if staged.dtls.is_some() && !self.pending_dtls_identities.contains_key(&negotiation_key) {
            return Err(SessionError::SDPNegotiationFailed(
                "DTLS-SRTP identity disappeared before the SIP commit boundary".to_string(),
            ));
        }

        if previous_media_security.is_some() && !staged.srtp_negotiated {
            return Err(SessionError::SDPNegotiationFailed(
                "an established secure media session cannot be downgraded to plaintext".to_string(),
            ));
        }

        if self.signaling_only_local_port().is_some() {
            if let Some((_, pair)) = self.negotiated_srtp.remove(&negotiation_key) {
                Self::record_media_security_negotiated_lane_owned(session, pair.suite, false);
            }
            return Ok(PreparedMediaNegotiation {
                session_id,
                negotiation_key,
                remote_addr: staged.config.remote_addr,
                previous_media_security,
                lower: None,
                rtcp_mux: staged.rtcp_mux,
                #[cfg(feature = "dtls-srtp")]
                dtls: staged.dtls.clone(),
                ice: staged.ice.clone(),
            });
        }

        let exact_media = self.lane_owned_media(session)?;
        let dialog_id = exact_media.dialog_id.clone();
        let previous_config = self
            .controller
            .get_session_info(&dialog_id)
            .await
            .ok_or_else(|| {
                SessionError::MediaError(format!("No media session for dialog {dialog_id}"))
            })?
            .config;
        if !self.media_is_still_exact(&exact_media) {
            return Err(SessionError::InvalidTransition(
                "media resource changed before negotiated media commit".to_string(),
            ));
        }

        let remote_addr = staged.config.remote_addr;
        let mut lower = PreparedLowerMediaNegotiation {
            exact_media,
            previous_config,
            previous_telephone_event: self.controller.telephone_event(&dialog_id).await,
            previous_comfort_noise: self.controller.comfort_noise_negotiated(&dialog_id),
            srtp_rollback: None,
            stable_local_direction: staged.stable_local_direction,
        };
        let apply_result = async {
            #[cfg(feature = "dtls-srtp")]
            if staged.dtls.is_some() {
                self.controller
                    .require_secure_media(&dialog_id)
                    .await
                    .map_err(|error| {
                        SessionError::MediaError(format!(
                            "Failed to latch DTLS-SRTP secure media: {error}"
                        ))
                    })?;
            }
            self.apply_negotiated_media_config(
                &dialog_id,
                &staged.config,
                staged.rtcp_mux,
                staged.rtcp_xr,
                staged.remote_rtcp_addr,
            )
            .await?;
            // M5: events are read and sent on the mapping this exchange
            // agreed, or not at all when it agreed none.
            self.controller
                .set_telephone_event(&dialog_id, staged.telephone_event)
                .await
                .map_err(|error| {
                    SessionError::MediaError(format!(
                        "Failed to apply the negotiated telephone-event mapping: {error}"
                    ))
                })?;
            // Comfort noise goes only to a peer that listed it.
            self.controller
                .set_comfort_noise_negotiated(&dialog_id, staged.comfort_noise);

            if let Some((_, pair)) = self.negotiated_srtp.remove(&negotiation_key) {
                let suite = pair.suite;
                lower.srtp_rollback = Some(
                    self.controller
                        .prepare_srtp_context_swap(&dialog_id, pair.send_ctx, pair.recv_ctx)
                        .await
                        .map_err(|error| {
                            SessionError::MediaError(format!(
                                "Failed to install SRTP contexts: {error}"
                            ))
                        })?,
                );
                Self::record_media_security_negotiated_lane_owned(session, suite, true);
                if srtp_diagnostics_enabled() {
                    emit_srtp_diag(SdpDiagnostic::SrtpContextsInstalled);
                }
            }

            #[cfg(test)]
            if lower.srtp_rollback.is_some()
                && self
                    .fail_media_commit_after_srtp_swap
                    .swap(false, Ordering::AcqRel)
            {
                return Err(SessionError::MediaError(
                    "injected failure after SRTP context replacement".to_string(),
                ));
            }

            // S3: the addresses the edge observed this peer at may win the
            // plain-RTP latch next to the signalled one.
            if let Some(policy) = leg_peer_policy(&session_id) {
                if let Err(error) = self
                    .controller
                    .set_trusted_source_ips(&dialog_id, policy.observed_peer_ips)
                    .await
                {
                    tracing::debug!(
                        session = %session_id.0,
                        "observed peer addresses not applied: {error}"
                    );
                }
                if policy.latch_any_source {
                    if let Err(error) = self
                        .controller
                        .set_initial_latch_any_source(&dialog_id, true)
                        .await
                    {
                        tracing::debug!(
                            session = %session_id.0,
                            "any-source latch not applied: {error}"
                        );
                    }
                }
            }
            self.controller
                .establish_media_flow(&dialog_id, remote_addr)
                .await
                .map_err(|error| {
                    SessionError::MediaError(format!(
                        "Failed to establish negotiated media flow: {error}"
                    ))
                })?;
            let media_direction = match staged.config.local_direction {
                crate::types::MediaDirection::SendRecv => {
                    rvoip_media_core::types::MediaDirection::SendRecv
                }
                crate::types::MediaDirection::SendOnly => {
                    rvoip_media_core::types::MediaDirection::SendOnly
                }
                crate::types::MediaDirection::RecvOnly => {
                    rvoip_media_core::types::MediaDirection::RecvOnly
                }
                crate::types::MediaDirection::Inactive => {
                    rvoip_media_core::types::MediaDirection::Inactive
                }
            };
            self.controller
                .set_media_direction(&dialog_id, media_direction)
                .await
                .map_err(|error| {
                    SessionError::MediaError(format!(
                        "Failed to apply negotiated media direction: {error}"
                    ))
                })?;
            if !self.media_is_still_exact(&lower.exact_media) {
                return Err(SessionError::InvalidTransition(
                    "media resource changed during negotiated media commit".to_string(),
                ));
            }
            Ok(())
        }
        .await;

        let prepared = PreparedMediaNegotiation {
            session_id,
            negotiation_key,
            remote_addr,
            previous_media_security,
            lower: Some(lower),
            rtcp_mux: staged.rtcp_mux,
            #[cfg(feature = "dtls-srtp")]
            dtls: staged.dtls.clone(),
            ice: staged.ice.clone(),
        };
        if let Err(error) = apply_result {
            return match self
                .rollback_prepared_media_negotiation_lane_owned(session, prepared)
                .await
            {
                Ok(()) => Err(error),
                Err(rollback_error) => Err(rollback_error),
            };
        }
        Ok(prepared)
    }

    pub(crate) async fn finalize_prepared_media_negotiation_lane_owned(
        &self,
        session: &mut SessionState,
        prepared: PreparedMediaNegotiation,
    ) -> Result<()> {
        // The staged video follows the negotiation it was staged with: the
        // prepared negotiation's own generation, which a stale one does not
        // share with the session's current generation.
        let owner = prepared.negotiation_key.clone();
        let finalized = self
            .finalize_prepared_audio_negotiation_lane_owned(session, prepared)
            .await;
        match &finalized {
            Ok(()) => {
                self.video.commit_staged(&owner);
            }
            Err(_) => self.video.discard_staged(&owner),
        }
        finalized
    }

    async fn finalize_prepared_audio_negotiation_lane_owned(
        &self,
        session: &mut SessionState,
        prepared: PreparedMediaNegotiation,
    ) -> Result<()> {
        let mut prepared = prepared;
        if prepared.session_id != session.session_id {
            return Err(SessionError::InvalidTransition(
                "prepared media negotiation belongs to another session".to_string(),
            ));
        }
        let current_key = Self::media_negotiation_key(session)?;
        if current_key != prepared.negotiation_key {
            self.staged_media_negotiations
                .remove(&prepared.negotiation_key);
            self.negotiated_srtp.remove(&prepared.negotiation_key);
            self.pending_srtp_offerers.remove(&prepared.negotiation_key);
            #[cfg(feature = "dtls-srtp")]
            self.pending_dtls_identities
                .remove(&prepared.negotiation_key);
            if let Some(lower) = prepared.lower.as_ref() {
                let _ = lower.exact_media._resource.release_lower_once().await;
            }
            return Err(SessionError::InvalidTransition(
                "prepared media negotiation belongs to a stale session generation".to_string(),
            ));
        }
        if prepared
            .lower
            .as_ref()
            .is_some_and(|lower| !self.media_is_still_exact(&lower.exact_media))
        {
            if let Some(lower) = prepared.lower.as_ref() {
                let _ = lower.exact_media._resource.release_lower_once().await;
            }
            session.media_session_id = None;
            session.media_session_ready = false;
            session.media_security = None;
            self.staged_media_negotiations
                .remove(&prepared.negotiation_key);
            self.negotiated_srtp.remove(&prepared.negotiation_key);
            #[cfg(feature = "dtls-srtp")]
            self.pending_dtls_identities
                .remove(&prepared.negotiation_key);
            return Err(SessionError::InvalidTransition(
                "media resource changed before negotiated media finalization".to_string(),
            ));
        }
        self.staged_media_negotiations
            .remove(&prepared.negotiation_key);
        self.negotiated_srtp.remove(&prepared.negotiation_key);
        self.pending_srtp_offerers.remove(&prepared.negotiation_key);
        // Mux is committed: a separate RTCP port reserved in case the peer
        // declined it is no longer needed. Before the commit a rollback to a
        // non-mux generation could still need it.
        if prepared.rtcp_mux {
            if let Some(lower) = prepared.lower.as_ref() {
                if let Err(error) = self
                    .controller
                    .release_rtcp_port(&lower.exact_media.dialog_id)
                    .await
                {
                    tracing::warn!("Failed to release the unused RTCP port: {error}");
                }
            }
        }
        // The exchange is on the wire: its ICE action applies now (a
        // rollback before this point dropped it with the staged state).
        if let Some(ice) = prepared.ice.take() {
            self.apply_staged_ice(&prepared.session_id, ice).await;
        }
        #[cfg(feature = "dtls-srtp")]
        if let Some(plan) = prepared.dtls.take() {
            let handle = match &prepared.negotiation_key {
                MediaNegotiationKey::Exact(handle) => handle.clone(),
                #[cfg(test)]
                MediaNegotiationKey::Unit(_) => {
                    return Err(SessionError::InvalidTransition(
                        "DTLS-SRTP requires an exact session lifetime".to_string(),
                    ));
                }
            };
            let dialog_id = prepared
                .lower
                .as_ref()
                .map(|lower| lower.exact_media.dialog_id.clone())
                .ok_or_else(|| {
                    SessionError::ConfigError(
                        "DTLS-SRTP cannot run without an owned media transport".to_string(),
                    )
                })?;
            let identity = self
                .pending_dtls_identities
                .remove(&prepared.negotiation_key)
                .map(|(_, identity)| identity)
                .ok_or_else(|| {
                    SessionError::InvalidTransition(
                        "DTLS-SRTP identity disappeared at the SIP commit boundary".to_string(),
                    )
                })?;
            self.established_dtls.insert(
                prepared.negotiation_key.clone(),
                EstablishedDtls {
                    provider: plan.provider,
                    identity: identity.clone(),
                    local_role: plan.role,
                    remote_fingerprint_sha256: plan.expected_remote_fingerprint_sha256,
                    local_tls_id: plan.local_tls_id.clone(),
                    remote_tls_id: plan.remote_tls_id.clone(),
                },
            );
            self.pending_dtls_tls_ids.remove(&prepared.negotiation_key);
            if plan.role == SetupRole::Passive {
                self.spawn_dtls_rehandshake_watch(
                    handle.clone(),
                    dialog_id.clone(),
                    prepared.negotiation_key.clone(),
                    prepared.remote_addr,
                    identity.fingerprint_sha256,
                )
                .await;
            }
            self.spawn_committed_dtls_handshake(
                handle,
                dialog_id,
                prepared.remote_addr,
                identity,
                plan,
            );
        }
        tracing::info!(
            "Committed negotiated media for session {} at {}",
            session.session_id.0,
            prepared.remote_addr
        );
        Ok(())
    }

    pub(crate) async fn rollback_prepared_media_negotiation_lane_owned(
        &self,
        session: &mut SessionState,
        mut prepared: PreparedMediaNegotiation,
    ) -> Result<()> {
        if prepared.session_id != session.session_id {
            return Err(SessionError::InvalidTransition(
                "prepared media rollback belongs to another session".to_string(),
            ));
        }
        let same_generation = Self::media_negotiation_key(session)? == prepared.negotiation_key;
        self.staged_media_negotiations
            .remove(&prepared.negotiation_key);
        self.negotiated_srtp.remove(&prepared.negotiation_key);

        let Some(mut lower) = prepared.lower.take() else {
            if same_generation {
                session.media_security = prepared.previous_media_security;
                return Ok(());
            }
            return Err(SessionError::InvalidTransition(
                "prepared media rollback retired a stale session generation".to_string(),
            ));
        };
        let dialog_id = lower.exact_media.dialog_id.clone();
        let mut rollback_failures = Vec::new();
        if let Some(rollback) = lower.srtp_rollback.take() {
            if self
                .controller
                .rollback_srtp_context_swap(&dialog_id, rollback)
                .await
                .is_err()
            {
                rollback_failures.push("srtp");
            }
        }
        if self
            .controller
            .update_media(dialog_id.clone(), lower.previous_config)
            .await
            .is_err()
        {
            rollback_failures.push("configuration");
        }
        if let Some(previous) = lower.previous_telephone_event {
            if self
                .controller
                .set_telephone_event(&dialog_id, previous)
                .await
                .is_err()
            {
                rollback_failures.push("telephone-event");
            }
        }
        if let Some(previous) = lower.previous_comfort_noise {
            self.controller
                .set_comfort_noise_negotiated(&dialog_id, previous);
        }
        let stable_direction = match lower.stable_local_direction {
            crate::types::MediaDirection::SendRecv => {
                rvoip_media_core::types::MediaDirection::SendRecv
            }
            crate::types::MediaDirection::SendOnly => {
                rvoip_media_core::types::MediaDirection::SendOnly
            }
            crate::types::MediaDirection::RecvOnly => {
                rvoip_media_core::types::MediaDirection::RecvOnly
            }
            crate::types::MediaDirection::Inactive => {
                rvoip_media_core::types::MediaDirection::Inactive
            }
        };
        if self
            .controller
            .set_media_direction(&dialog_id, stable_direction)
            .await
            .is_err()
        {
            rollback_failures.push("direction");
        }
        if !self.media_is_still_exact(&lower.exact_media) {
            rollback_failures.push("ownership");
        }
        #[cfg(test)]
        if self.fail_media_rollback.swap(false, Ordering::AcqRel) {
            rollback_failures.push("injected");
        }

        if rollback_failures.is_empty() {
            if same_generation {
                session.media_security = prepared.previous_media_security;
                return Ok(());
            }
            return Err(SessionError::InvalidTransition(
                "prepared media rollback retired a stale session generation".to_string(),
            ));
        }
        let _ = lower.exact_media._resource.release_lower_once().await;
        if same_generation {
            session.media_session_id = None;
            session.media_session_ready = false;
            session.media_security = None;
        }
        Err(SessionError::MediaError(format!(
            "negotiated media rollback failed at {}; media was quarantined",
            rollback_failures.join(",")
        )))
    }

    pub(crate) async fn commit_staged_media_negotiation_lane_owned(
        &self,
        session: &mut SessionState,
    ) -> Result<()> {
        #[cfg(test)]
        if self.fail_staged_media_commit.swap(false, Ordering::AcqRel) {
            if let Ok(owner) = Self::media_negotiation_key(session) {
                self.video.discard_staged(&owner);
            }
            return Err(SessionError::MediaError(
                "injected staged media commit failure".to_string(),
            ));
        }
        let prepared = match self
            .prepare_staged_media_negotiation_lane_owned(session)
            .await
        {
            Ok(prepared) => prepared,
            Err(error) => {
                // A negotiation that cannot be prepared never commits: its
                // staged video goes with it.
                if let Ok(owner) = Self::media_negotiation_key(session) {
                    self.video.discard_staged(&owner);
                }
                return Err(error);
            }
        };
        self.finalize_prepared_media_negotiation_lane_owned(session, prepared)
            .await
    }

    fn record_media_security_negotiated_lane_owned(
        session: &mut SessionState,
        suite: CryptoSuite,
        contexts_installed: bool,
    ) {
        let state = MediaSecurityState {
            keying: MediaSecurityKeying::Sdes,
            suite,
            profile: MediaSecurityProfile::RtpSavp,
            contexts_installed,
        };
        session.media_security = Some(state);
    }

    /// Queue the application observation only after the lane owner has
    /// committed the negotiated security state. The task is observational:
    /// event pressure cannot delay signaling or change media correctness.
    pub(crate) fn publish_media_security_observation(
        &self,
        lifecycle_handle: SessionRegistryHandle,
        state: MediaSecurityState,
    ) {
        let adapter = self.clone();
        spawn_memory_tracked(
            "sip.media_adapter.media_security_publish_task",
            async move {
                adapter
                    .publish_media_security_observation_inner(lifecycle_handle, state)
                    .await;
            },
        );
    }

    async fn publish_media_security_observation_inner(
        &self,
        lifecycle_handle: SessionRegistryHandle,
        state: MediaSecurityState,
    ) {
        let session_id = lifecycle_handle.session_id().clone();
        let api_event = Event::MediaSecurityNegotiated {
            call_id: session_id.clone(),
            keying: state.keying,
            suite: state.suite,
            profile: state.profile,
            contexts_installed: state.contexts_installed,
        };

        if let Some(publisher) = self.app_event_publisher.read().await.clone() {
            publisher.publish_exact(&lifecycle_handle, api_event);
        } else if let Some(coordinator) = self.global_coordinator.read().await.clone() {
            let public = crate::adapters::SessionApiCrossCrateEvent::new(
                crate::adapters::sanitize_session_api_observation(&api_event),
            );
            if let Err(e) = coordinator.publish_observational(public).await {
                tracing::warn!("Failed to publish MediaSecurityNegotiated event: {}", e);
            }
        } else {
            tracing::debug!(
                "MediaSecurityNegotiated publish skipped for session {}: no event publisher yet",
                session_id.0
            );
        }
    }

    /// Play an audio file to the remote party
    pub async fn play_audio_file(&self, session_id: &SessionId, _file_path: &str) -> Result<()> {
        self.current_media(session_id).ok_or_else(|| {
            SessionError::MediaError(format!("No media session for {}", session_id.0))
        })?;
        Err(unsupported_media_facade("play_audio_file"))
    }

    /// Start recording the media session
    pub async fn start_recording_old(&self, session_id: &SessionId) -> Result<String> {
        self.current_media(session_id).ok_or_else(|| {
            SessionError::MediaError(format!("No media session for {}", session_id.0))
        })?;
        Err(unsupported_media_facade("start_recording_old"))
    }

    /// Create a media bridge between two sessions (for peer-to-peer conferencing)
    pub async fn create_bridge(&self, _session1: &SessionId, _session2: &SessionId) -> Result<()> {
        Err(SessionError::InvalidTransition(
            "create_bridge cannot own an RTP bridge lifetime; use bridge_rtp_sessions and retain its BridgeHandle"
                .to_string(),
        ))
    }

    /// Swap the audio source on the running transmitter for a session.
    /// Used by early-media flows to replace silence with a ringback tone,
    /// hold announcement, or custom samples during `EarlyMedia`.
    ///
    /// The media session must already have an active transmitter — callers
    /// typically invoke this right after `send_early_media` (which has
    /// `PrepareEarlyMediaSDP` + `establish_media_flow` set one up).
    pub async fn set_audio_source(
        &self,
        session_id: &SessionId,
        source: AudioSource,
    ) -> Result<()> {
        let exact = self.current_media(session_id).ok_or_else(|| {
            SessionError::MediaError(format!("No media session for {}", session_id.0))
        })?;

        let result = self
            .controller
            .set_audio_source(&exact.dialog_id, source)
            .await
            .map_err(|e| SessionError::MediaError(format!("Failed to set audio source: {}", e)));
        if !self.media_is_still_exact(&exact) {
            return Err(SessionError::InvalidTransition(
                "media resource changed while setting its audio source".to_string(),
            ));
        }
        result
    }

    /// Set a transmitter source only for the exact session lifetime captured
    /// by the caller. The retained operation prevents teardown or raw-ID reuse
    /// while media-core is applying the change.
    pub(crate) async fn set_audio_source_exact(
        &self,
        handle: &SessionRegistryHandle,
        source: AudioSource,
    ) -> Result<()> {
        let adapter = self.clone();
        let operation_key = handle.key().clone();
        let exact_handle = handle.clone();
        let waiter = self
            .store
            .authority()
            .spawn_owned_exact(
                &operation_key,
                SessionOperationKind::Media,
                MEDIA_AUDIO_OWNED_OPERATION_TIMEOUT,
                move |operation| async move {
                    let Some(exact) = adapter.media_for_handle_exact(&exact_handle) else {
                        return rollback_owned_media(
                            operation,
                            Err(SessionError::SessionNotFound(format!(
                                "No exact media resource for session {}",
                                exact_handle.session_id().0
                            ))),
                        )
                        .await;
                    };
                    let committed = match operation.commit() {
                        Ok(committed) => committed,
                        Err(failure) => {
                            return rollback_owned_media(
                                failure.into_operation(),
                                Err(SessionError::InvalidTransition(format!(
                                    "Session {} retired before audio-source dispatch",
                                    exact_handle.session_id().0
                                ))),
                            )
                            .await;
                        }
                    };
                    let result = adapter
                        .controller
                        .set_audio_source(&exact.dialog_id, source)
                        .await
                        .map_err(|error| {
                            SessionError::MediaError(format!("Failed to set audio source: {error}"))
                        });
                    committed.complete(result)
                },
            )
            .map_err(|error| {
                SessionError::SessionNotFound(format!(
                    "Exact audio-source operation was not admitted: {error}"
                ))
            })?;
        waiter.await.map_err(|error| {
            SessionError::MediaError(format!(
                "Exact audio-source operation did not complete: {error}"
            ))
        })?
    }

    /// Bridge the RTP streams of two sessions at the media-core layer.
    ///
    /// Resolves each `SessionId` to its underlying `DialogId` and delegates
    /// to `MediaSessionController::bridge_sessions`. Transparent packet-level
    /// relay — both legs must have negotiated the same codec and reached the
    /// `Active` state (remote RTP address known).
    ///
    /// Dropping the returned [`BridgeHandle`] tears the bridge down.
    pub async fn bridge_rtp_sessions(
        &self,
        session_a: &SessionId,
        session_b: &SessionId,
    ) -> std::result::Result<BridgeHandle, BridgeError> {
        self.bridge_rtp_sessions_with_mode(session_a, session_b, BridgeMode::Relay)
            .await
    }

    /// Bridge two sessions, choosing relay vs per-direction transcoding.
    ///
    /// [`BridgeMode::Relay`] forwards payloads byte-for-byte and fails with
    /// [`BridgeError::CodecMismatch`] when the legs negotiated different
    /// payload types. [`BridgeMode::Transcode`] decodes each direction with the
    /// source leg's negotiated codec and re-encodes with the destination leg's
    /// codec, so legs that agreed different codecs with their peers can still
    /// exchange audio.
    pub async fn bridge_rtp_sessions_with_mode(
        &self,
        session_a: &SessionId,
        session_b: &SessionId,
        mode: BridgeMode,
    ) -> std::result::Result<BridgeHandle, BridgeError> {
        let exact_a = self
            .current_media(session_a)
            .ok_or_else(|| BridgeError::SessionNotFound(session_a.0.clone()))?;
        let exact_b = self
            .current_media(session_b)
            .ok_or_else(|| BridgeError::SessionNotFound(session_b.0.clone()))?;

        let handle = self
            .controller
            .bridge_sessions_with_mode(exact_a.dialog_id.clone(), exact_b.dialog_id.clone(), mode)
            .await?;
        if !self.media_is_still_exact(&exact_a) || !self.media_is_still_exact(&exact_b) {
            drop(handle);
            return Err(BridgeError::SessionNotFound(
                "media lifetime changed during bridge creation".to_string(),
            ));
        }

        Ok(handle)
    }

    /// Ask the peer of `session` to change the codec mode it sends (AMR CMR).
    /// `Ok(false)` when the session has no active media.
    pub async fn request_peer_codec_mode(
        &self,
        session: &SessionId,
        mode_index: u8,
    ) -> std::result::Result<bool, SessionError> {
        let Some(exact) = self.current_media(session) else {
            return Ok(false);
        };
        Ok(self
            .controller
            .request_peer_codec_mode(&exact.dialog_id, mode_index)
            .await)
    }

    /// The codec mode of the last speech frame decoded from `session`'s peer.
    /// `None` when there is no media or the codec tracks no mode.
    pub async fn peer_codec_mode(&self, session: &SessionId) -> Option<u8> {
        let exact = self.current_media(session)?;
        self.controller.peer_codec_mode(&exact.dialog_id).await
    }

    /// Compatibility facade retained for source stability. RTP bridge
    /// lifetime belongs to the [`BridgeHandle`] returned by
    /// [`Self::bridge_rtp_sessions`]; dropping that handle is the only exact
    /// destroy operation.
    pub async fn destroy_bridge(&self, _session_id: &SessionId) -> Result<()> {
        Err(SessionError::InvalidTransition(
            "destroy_bridge has no exact BridgeHandle owner; drop the handle returned by bridge_rtp_sessions"
                .to_string(),
        ))
    }

    /// Stop recording the media session
    pub async fn stop_recording_old(&self, session_id: &SessionId) -> Result<()> {
        self.current_media(session_id).ok_or_else(|| {
            SessionError::MediaError(format!("No media session for {}", session_id.0))
        })?;
        Err(unsupported_media_facade("stop_recording_old"))
    }

    // ===== AUDIO FRAME API - The Missing Core Functionality =====

    /// Send an audio frame for encoding and transmission
    /// This is the equivalent of the legacy MediaControl::send_audio_frame() API.
    pub async fn send_audio_frame(
        &self,
        session_id: &SessionId,
        audio_frame: AudioFrame,
    ) -> Result<()> {
        let exact = self.current_media(session_id).ok_or_else(|| {
            SessionError::MediaError(format!("No media session for {}", session_id.0))
        })?;

        tracing::trace!(
            "📤 Sending audio frame for session {} ({} samples) via RTP",
            session_id.0,
            audio_frame.samples.len()
        );

        self.audio_send_frames_total.fetch_add(1, Ordering::Relaxed);
        self.audio_send_samples_total
            .fetch_add(audio_frame.samples.len() as u64, Ordering::Relaxed);

        self.controller
            .encode_and_send_audio(&exact.dialog_id, audio_frame)
            .await
            .map_err(|e| {
                SessionError::MediaError(format!("Failed to send audio frame via RTP: {}", e))
            })?;

        if !self.media_is_still_exact(&exact) {
            return Err(SessionError::InvalidTransition(
                "media resource changed during audio dispatch".to_string(),
            ));
        }

        tracing::trace!(
            "✅ Audio frame sent successfully via RTP for session {}",
            session_id.0
        );
        Ok(())
    }

    /// The RTP timestamp the session's next audio would be sent with if it
    /// started now; see [`UnifiedCoordinator::next_rtp_timestamp`].
    ///
    /// [`UnifiedCoordinator::next_rtp_timestamp`]: crate::api::unified::UnifiedCoordinator::next_rtp_timestamp
    pub async fn next_rtp_timestamp(&self, session_id: &SessionId) -> Result<Option<u32>> {
        let exact = self.current_media(session_id).ok_or_else(|| {
            SessionError::MediaError(format!("No media session for {}", session_id.0))
        })?;
        Ok(self.controller.next_rtp_timestamp(&exact.dialog_id).await)
    }

    /// Send one frame through the exact media lifetime retained by a
    /// `SessionHandle`. No raw SessionId lookup or post-await TOCTOU check is
    /// involved.
    pub(crate) async fn send_audio_frame_exact(
        &self,
        handle: &SessionRegistryHandle,
        audio_frame: AudioFrame,
    ) -> Result<()> {
        let exact = self.media_for_handle_exact(handle).ok_or_else(|| {
            SessionError::SessionNotFound(format!(
                "No exact media resource for session {}",
                handle.session_id().0
            ))
        })?;
        self.audio_send_frames_total.fetch_add(1, Ordering::Relaxed);
        self.audio_send_samples_total
            .fetch_add(audio_frame.samples.len() as u64, Ordering::Relaxed);

        // `dialog_id` is generation-qualified and the retained resource is a
        // strong exact-lifetime binding. Teardown may make this A operation
        // fail, but it can never redirect it to a later B allocation. Keeping
        // this hot path allocation-free avoids one supervisor task per 20 ms
        // audio frame.
        self.controller
            .encode_and_send_audio(&exact.dialog_id, audio_frame)
            .await
            .map_err(|error| {
                SessionError::MediaError(format!("Failed to send audio frame via RTP: {error}"))
            })
    }

    /// Create a new media session.
    ///
    /// With [`Config::rtcp_non_mux`](crate::api::unified::Config::rtcp_non_mux)
    /// on, the session reserves a separate RTCP port as an offerer would; an
    /// answerer instead decides from the peer's offer (see the crate-internal
    /// `create_session_for_offer`).
    pub async fn create_session(
        &self,
        session_id: &SessionId,
    ) -> Result<crate::types::MediaSessionId> {
        self.create_session_reserving(session_id, self.wants_separate_rtcp_port(None, false))
            .await
    }

    /// Create a new media session for a call that answers `remote_offer`,
    /// or makes the offer when it is `None`; `plain_rtp_offer` is the
    /// session's per-call plain-RTP flag. Reserves a separate RTCP port
    /// only when the peer may decline rtcp-mux; see
    /// [`Config::rtcp_non_mux`](crate::api::unified::Config::rtcp_non_mux).
    pub(crate) async fn create_session_for_offer(
        &self,
        session_id: &SessionId,
        remote_offer: Option<&str>,
        plain_rtp_offer: bool,
    ) -> Result<crate::types::MediaSessionId> {
        self.create_session_reserving(
            session_id,
            self.wants_separate_rtcp_port(remote_offer, plain_rtp_offer),
        )
        .await
    }

    async fn create_session_reserving(
        &self,
        session_id: &SessionId,
        separate_rtcp_port: bool,
    ) -> Result<crate::types::MediaSessionId> {
        self.session_create_attempt_total
            .fetch_add(1, Ordering::Relaxed);
        let handle = self.store.lifecycle_handle(session_id).ok_or_else(|| {
            SessionError::SessionNotFound(format!("Session {} is not live", session_id.0))
        })?;
        if let Some(existing) = self.media_for_handle_exact(&handle) {
            self.session_create_success_total
                .fetch_add(1, Ordering::Relaxed);
            return Ok(existing.dialog_id);
        }
        if self.media_resources.contains_key(session_id)
            || self
                .store
                .registry()
                .get_media_handle_exact(&handle)
                .is_some()
        {
            self.session_create_failed_total
                .fetch_add(1, Ordering::Relaxed);
            return Err(SessionError::InvalidTransition(
                "A stale or partially published media owner blocks creation".to_string(),
            ));
        }
        match self.media_create_reservations.entry(session_id.clone()) {
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                entry.insert(handle.clone());
            }
            dashmap::mapref::entry::Entry::Occupied(_) => {
                self.session_create_failed_total
                    .fetch_add(1, Ordering::Relaxed);
                return Err(SessionError::InternalError(
                    "Media creation is already in progress for this session".to_string(),
                ));
            }
        }
        // The lower-layer identity is generation-qualified. A delayed cleanup
        // can therefore stop only the allocation it created, even after the
        // application reuses the raw SessionId beyond its anti-reuse horizon.
        let dialog_id = DialogId::new(format!(
            "media-{}-{}",
            session_id.0,
            handle.key().resource_generation_suffix()
        ));
        let resource = MediaSessionResource::new(self, handle.clone(), dialog_id.clone());
        let authority = Arc::clone(self.store.authority());
        let adapter = self.clone();
        let operation_key = handle.key().clone();
        let admission_reservations = Arc::clone(&self.media_create_reservations);
        let admission_handle = handle.clone();
        let owned_reservation_guard = MediaCreateReservationGuard::new(
            Arc::clone(&self.media_create_reservations),
            handle.clone(),
        );

        tracing::info!(
            "🚀 Creating media session for session {} with dialog ID {}",
            session_id.0,
            dialog_id
        );

        let waiter = authority
            .spawn_owned_exact(
                &operation_key,
                SessionOperationKind::Media,
                MEDIA_CREATE_OWNED_OPERATION_TIMEOUT,
                move |mut operation| async move {
                    // Constructed before supervisor admission so even a task
                    // that is dropped before its first poll owns cleanup of
                    // the private raw-id creation fence.
                    let _reservation_guard = owned_reservation_guard;
                    let spec = match ResourceSpec::new(
                        resource.descriptor(),
                        Vec::new(),
                        MEDIA_RESOURCE_RELEASE_TIMEOUT,
                    ) {
                        Ok(spec) => spec,
                        Err(_) => {
                            return rollback_owned_media(
                                operation,
                                Err(SessionError::InternalError(
                                    "Media resource specification failed (class=lifecycle)"
                                        .to_string(),
                                )),
                            )
                            .await;
                        }
                    };
                    let install_attempt = match operation.reserve_resource(spec) {
                        Ok(attempt) => attempt,
                        Err(_) => {
                            return rollback_owned_media(
                                operation,
                                Err(SessionError::InternalError(
                                    "Media resource admission failed (class=lifecycle)"
                                        .to_string(),
                                )),
                            )
                            .await;
                        }
                    };
                    let installation_sink = match install_attempt.dispatch() {
                        Ok(permit) => permit.into_installation_sink(),
                        Err(_) => {
                            return rollback_owned_media(
                                operation,
                                Err(SessionError::InternalError(
                                    "Media resource dispatch failed (class=lifecycle)"
                                        .to_string(),
                                )),
                            )
                            .await;
                        }
                    };

                    let info = if resource.core_media_allocated {
                        let media_config = MediaConfig {
                            local_addr: SocketAddr::new(adapter.local_ip, 0),
                            remote_addr: None,
                            preferred_codec: Some("PCMU".to_string()),
                            parameters: std::collections::HashMap::new(),
                        }
                        .with_rtcp_separate_port(separate_rtcp_port);
                        let allocation = tokio::time::timeout(
                            MEDIA_CREATE_ALLOCATION_TIMEOUT,
                            async {
                                adapter
                                    .controller
                                    .start_media(dialog_id.clone(), media_config)
                                    .await
                                    .map_err(|_| {
                                        SessionError::MediaError(
                                            "Failed to start media session (class=media-core)"
                                                .to_string(),
                                        )
                                    })?;

                                #[cfg(test)]
                                if adapter
                                    .pause_media_create_after_allocation
                                    .load(Ordering::Acquire)
                                {
                                    adapter.media_create_allocated.notify_one();
                                    adapter.resume_media_create.notified().await;
                                }

                                adapter
                                    .controller
                                    .get_session_info(&dialog_id)
                                    .await
                                    .ok_or_else(|| {
                                        SessionError::MediaError(
                                            "Media session disappeared during allocation"
                                                .to_string(),
                                        )
                                    })
                            },
                        );
                        tokio::pin!(allocation);
                        let mut cancellation = operation.cancellation();
                        let allocation_result = if let Some(cancel) = cancellation.as_mut() {
                            let cancelled = async {
                                if *cancel.borrow() {
                                    return;
                                }
                                let _ = cancel.changed().await;
                            };
                            tokio::pin!(cancelled);
                            tokio::select! {
                                result = &mut allocation => Some(result),
                                () = &mut cancelled => None,
                            }
                        } else {
                            Some(allocation.await)
                        };

                        match allocation_result {
                            Some(Ok(Ok(info))) => Some(info),
                            Some(Ok(Err(error))) => {
                                return rollback_uncommitted_media(
                                    operation,
                                    installation_sink,
                                    resource,
                                    Err(error),
                                )
                                .await;
                            }
                            Some(Err(_)) => {
                                return rollback_uncommitted_media(
                                    operation,
                                    installation_sink,
                                    resource,
                                    Err(SessionError::MediaError(
                                        "Media allocation timed out".to_string(),
                                    )),
                                )
                                .await;
                            }
                            None => {
                                return rollback_uncommitted_media(
                                    operation,
                                    installation_sink,
                                    resource,
                                    Err(SessionError::SessionNotFound(format!(
                                        "Session {} retired during media allocation",
                                        handle.session_id().0
                                    ))),
                                )
                                .await;
                            }
                        }
                    } else {
                        tracing::info!(
                            "signaling-only media mode: skipped media-core allocation for session {}",
                            handle.session_id().0
                        );
                        None
                    };

                    if installation_sink
                        .capture_at_install(
                            Arc::clone(&resource) as Arc<dyn ManagedSessionResource>
                        )
                        .is_err()
                    {
                        let _ = resource.release_once().await;
                        return rollback_owned_media(
                            operation,
                            Err(SessionError::InternalError(
                                "Media lifecycle capture failed (class=lifecycle)".to_string(),
                            )),
                        )
                        .await;
                    }

                    if adapter
                        .store
                        .registry()
                        .install_media_handle(&handle, dialog_id.clone())
                        .is_err()
                    {
                        return rollback_owned_media(
                            operation,
                            Err(SessionError::InternalError(
                                "Media registry installation failed (class=lifecycle)".to_string(),
                            )),
                        )
                        .await;
                    }

                    let committed = match operation.commit() {
                        Ok(committed) => committed,
                        Err(failure) => {
                            return rollback_owned_media(
                                failure.into_operation(),
                                Err(SessionError::SessionNotFound(format!(
                                    "Session {} retired before media commit",
                                    handle.session_id().0
                                ))),
                            )
                            .await;
                        }
                    };

                    // Publish resource views only after the exact operation and
                    // canonical registry association have committed. The owned
                    // operation remains registered until this block completes,
                    // so teardown cannot release halfway through publication.
                    if let Some(info) = info {
                        adapter
                            .media_sessions
                            .insert(handle.session_id().clone(), info);
                        adapter.controller.store_session_mapping(
                            handle.session_id().0.clone(),
                            rvoip_media_core::MediaSessionId::from_dialog(&dialog_id),
                        );
                    }
                    match adapter.media_resources.entry(handle.session_id().clone()) {
                        dashmap::mapref::entry::Entry::Vacant(entry) => {
                            entry.insert(MediaSessionBinding {
                                handle: handle.clone(),
                                dialog_id: dialog_id.clone(),
                                resource: Arc::downgrade(&resource),
                            });
                        }
                        dashmap::mapref::entry::Entry::Occupied(_) => {
                            let _ = resource.release_once().await;
                            return committed.complete(Err(SessionError::InternalError(
                                "Media resource publication collided (class=lifecycle)"
                                    .to_string(),
                            )));
                        }
                    }

                    if resource.core_media_allocated {
                        adapter
                            .install_dtmf_callback(handle.clone(), dialog_id.clone())
                            .await;
                    }

                    tracing::info!(
                        "✅ Media session created successfully for dialog {}",
                        dialog_id
                    );
                    committed.complete(Ok(dialog_id))
                },
            )
            .map_err(|_| {
                admission_reservations.remove_if(admission_handle.session_id(), |_, owner| {
                    owner == &admission_handle
                });
                self.session_create_failed_total
                    .fetch_add(1, Ordering::Relaxed);
                SessionError::InternalError(
                    "Media owned operation admission failed (class=lifecycle)".to_string(),
                )
            })?;

        let result = waiter.await.map_err(|_| {
            // `DeadlineExceeded` deliberately does not cancel retained owned
            // work. Removing the fence here would let a second creator race
            // that still-running operation. The closure-owned reservation
            // guard clears it on every actual completion, panic, or abort;
            // the managed resource also clears it on rollback/release.
            self.session_create_failed_total
                .fetch_add(1, Ordering::Relaxed);
            SessionError::InternalError(
                "Media owned operation failed (class=lifecycle)".to_string(),
            )
        })?;
        match result {
            Ok(media_id) => {
                self.session_create_success_total
                    .fetch_add(1, Ordering::Relaxed);
                Ok(media_id)
            }
            Err(error) => {
                self.session_create_failed_total
                    .fetch_add(1, Ordering::Relaxed);
                Err(error)
            }
        }
    }

    /// Generate the local SDP offer. **Sole** SDP-offer generator — this
    /// is the only entry point used by the state-machine's
    /// `Action::GenerateLocalSDP`. Always uses `SdpBuilder`, always
    /// advertises PCMU + PCMA + RFC 4733 telephone-event, and conditionally
    /// attaches `a=crypto:` lines when [`Config::offer_srtp`](crate::api::unified::Config) is set.
    ///
    /// Profile selection per RFC 4568 §3.1.4: `RTP/SAVP` when offering
    /// SDES, `RTP/AVP` otherwise. SRTP master keys are generated via
    /// [`SrtpNegotiator::new_offerer`] and stashed in
    /// `pending_srtp_offerers` keyed by `session_id` so
    /// [`Self::negotiate_sdp_as_uac`] can drive `accept_answer` against
    /// the matching answer.
    ///
    /// **DTMF advertisement (P2 fix).** Pre-Sprint 2.5 the non-SRTP path
    /// silently omitted PT 101 / `a=fmtp:101 0-15`, leaving plaintext
    /// callers unable to negotiate DTMF. The unified path always emits
    /// the telephone-event rtpmap + fmtp regardless of profile —
    /// `offer_advertises_telephone_event_on_plaintext` in the test
    /// module locks this in.
    pub async fn generate_local_sdp(&self, session_id: &SessionId) -> Result<String> {
        self.generate_local_sdp_offer(session_id, crate::types::MediaDirection::SendRecv)
            .await
    }

    pub(crate) async fn generate_local_sdp_lane_owned(
        &self,
        session: &mut SessionState,
    ) -> Result<String> {
        self.generate_local_sdp_offer_lane_owned(session, crate::types::MediaDirection::SendRecv)
            .await
    }

    /// Generate a local SDP offer for the requested media direction.
    pub async fn generate_local_sdp_offer(
        &self,
        session_id: &SessionId,
        direction: crate::types::MediaDirection,
    ) -> Result<String> {
        let (lane, snapshot, mut session) =
            self.lock_and_load_exact_media_session(session_id).await?;
        let previous_origin = (
            session.sdp_origin_session_id.clone(),
            session.sdp_origin_version,
        );
        let result = self
            .generate_local_sdp_offer_lane_owned_with_formats(&mut session, direction, None)
            .await;
        if previous_origin
            != (
                session.sdp_origin_session_id.clone(),
                session.sdp_origin_version,
            )
        {
            drop(lane);
            self.commit_media_lane_state(&snapshot, &session).await?;
        }
        result
    }

    /// Generate an offer for one exact session with a one-shot codec list.
    ///
    /// The override is carried only through this render operation: it never
    /// mutates the adapter-wide codec policy and therefore cannot bleed into a
    /// concurrent call. A rejected re-INVITE leaves the previously negotiated
    /// media generation untouched because this method only creates the offer.
    #[cfg(test)]
    pub(crate) async fn generate_local_sdp_offer_for_codecs(
        &self,
        session_id: &SessionId,
        direction: crate::types::MediaDirection,
        offered_codecs: &[u8],
    ) -> Result<String> {
        if !self
            .effective_offered_formats_for(offered_codecs)
            .into_iter()
            .any(|payload_type| !is_local_auxiliary_pt(payload_type))
        {
            return Err(SessionError::SDPNegotiationFailed(
                "per-session offer contains no available audio codec".to_string(),
            ));
        }
        self.generate_local_sdp_offer_with_formats(session_id, direction, Some(offered_codecs))
            .await
    }

    pub(crate) async fn generate_local_sdp_offer_for_codecs_exact(
        &self,
        handle: &SessionRegistryHandle,
        direction: crate::types::MediaDirection,
        offered_codecs: &[u8],
    ) -> Result<String> {
        if !self
            .effective_offered_formats_for(offered_codecs)
            .into_iter()
            .any(|payload_type| !is_local_auxiliary_pt(payload_type))
        {
            return Err(SessionError::SDPNegotiationFailed(
                "per-session offer contains no available audio codec".to_string(),
            ));
        }
        let (lane, snapshot, mut session) = self.lock_and_load_media_session_handle(handle).await?;
        let previous_origin = (
            session.sdp_origin_session_id.clone(),
            session.sdp_origin_version,
        );
        let result = self
            .generate_local_sdp_offer_lane_owned_with_formats(
                &mut session,
                direction,
                Some(offered_codecs),
            )
            .await;
        if previous_origin
            != (
                session.sdp_origin_session_id.clone(),
                session.sdp_origin_version,
            )
        {
            drop(lane);
            self.commit_media_lane_state(&snapshot, &session).await?;
        }
        result
    }

    #[cfg(test)]
    async fn generate_local_sdp_offer_with_formats(
        &self,
        session_id: &SessionId,
        direction: crate::types::MediaDirection,
        offered_codecs: Option<&[u8]>,
    ) -> Result<String> {
        let (lane, snapshot, mut session) =
            self.lock_and_load_exact_media_session(session_id).await?;
        let previous_origin = (
            session.sdp_origin_session_id.clone(),
            session.sdp_origin_version,
        );
        let result = self
            .generate_local_sdp_offer_lane_owned_with_formats(
                &mut session,
                direction,
                offered_codecs,
            )
            .await;
        if previous_origin
            != (
                session.sdp_origin_session_id.clone(),
                session.sdp_origin_version,
            )
        {
            drop(lane);
            self.commit_media_lane_state(&snapshot, &session).await?;
        }
        result
    }

    pub(crate) async fn generate_local_sdp_offer_lane_owned(
        &self,
        session: &mut SessionState,
        direction: crate::types::MediaDirection,
    ) -> Result<String> {
        self.generate_local_sdp_offer_lane_owned_with_formats(session, direction, None)
            .await
    }

    async fn generate_local_sdp_offer_lane_owned_with_formats(
        &self,
        session: &mut SessionState,
        direction: crate::types::MediaDirection,
        offered_codecs: Option<&[u8]>,
    ) -> Result<String> {
        // RFC 3264 §8: a re-offer keeps every section the session has. The
        // ones this endpoint declined stay in place with port 0.
        let stable_local = session.local_sdp.clone();
        let offer = self
            .generate_audio_section_offer_lane_owned(session, direction, offered_codecs)
            .await?;
        let offer = crate::adapters::sdp_sections::offer_keeps_session_sections(
            stable_local.as_deref(),
            &offer,
        );
        // This endpoint's own video section, when the application asked for
        // one on this session (or asked for it to be taken out). A section
        // without a name is given the one the peer knows it by (its own
        // `a=mid`, or its index), never a new one.
        let offer = match (
            self.video_config.as_ref(),
            self.video.offered(&session.session_id),
        ) {
            (Some(config), Some(want)) => crate::adapters::video::offer_video(
                &offer,
                session.remote_sdp.as_deref(),
                want,
                config,
                rand::random::<u32>() | 1,
                &self.session_rtcp_cname(session).await,
            ),
            _ => offer,
        };
        // A live section whose `a=content` the application switched off is
        // declined in this endpoint's own offers too.
        let offer = if self.video_config.is_some() {
            crate::adapters::video::decline_video_content(
                &offer,
                &self.video.disabled_contents(&session.session_id),
            )
        } else {
            offer
        };
        // A payload type this endpoint offers for video is kept away from
        // the audio stream from now on, whatever the answer says.
        if self.video_config.is_some() {
            let offered = crate::adapters::video::video_payload_types(&offer);
            if !offered.is_empty() {
                let owner = Self::media_negotiation_key(session)?;
                self.video.note_payload_types(&owner, offered);
                self.divert_video_payload_types(session).await;
            }
        }
        Ok(offer)
    }

    /// Keep every payload type the session used for video away from its
    /// audio stream. Packets of a section that is not (or no longer)
    /// negotiated are dropped by the video stream.
    async fn divert_video_payload_types(&self, session: &SessionState) {
        let Ok(owner) = Self::media_negotiation_key(session) else {
            return;
        };
        let payload_types = self.video.diverted_payload_types(&owner);
        if payload_types.is_empty() {
            return;
        }
        if let Ok(media) = self.lane_owned_media(session) {
            if let Some(transport) = self.controller.ice_transport(&media.dialog_id).await {
                crate::adapters::video::divert(&transport, &payload_types);
            }
        }
    }

    async fn generate_audio_section_offer_lane_owned(
        &self,
        session: &mut SessionState,
        direction: crate::types::MediaDirection,
        offered_codecs: Option<&[u8]>,
    ) -> Result<String> {
        let session_id = session.session_id.clone();
        let negotiation_key = Self::media_negotiation_key(session)?;
        if self.signaling_only_local_port().is_some() {
            return self
                .generate_signaling_only_sdp_offer_lane_owned(session, direction, offered_codecs)
                .await;
        }
        // Resolve the exact managed resource once and prime the cached session
        // info. Both SRTP and plaintext paths share this canonical owner.
        let exact_media = self.lane_owned_media(session)?;
        let dialog_id = &exact_media.dialog_id;
        let info = self
            .controller
            .get_session_info(dialog_id)
            .await
            .ok_or_else(|| {
                SessionError::MediaError(format!(
                    "Failed to get session info for dialog {}",
                    dialog_id
                ))
            })?;
        self.media_sessions.insert(session_id.clone(), info.clone());
        if !self.media_is_still_exact(&exact_media) {
            return Err(SessionError::InvalidTransition(
                "media resource changed during SDP offer generation".to_string(),
            ));
        }

        // Advertise a configured static address or the exact mapping STUN
        // observed on this session's RTP socket. With neither, use the local
        // bind address and allocated RTP port.
        let public = self.effective_public_rtp_addr(dialog_id).await;
        let port = public
            .filter(|sa| sa.port() != 0)
            .map(|sa| sa.port())
            .unwrap_or_else(|| info.rtp_port.unwrap_or(info.config.local_addr.port()));
        let (origin_session_id, origin_version) = advance_sdp_origin(session);
        let origin_version = origin_version.to_string();
        let advertised_ip = public.map(|sa| sa.ip()).unwrap_or(self.local_ip);
        let local_ip_str = advertised_ip.to_string();
        // ICE (RFC 8839): offer our material when the policy asks for it.
        // The classic advertise logic above stays authoritative for the
        // default `c=`/`m=` destination, so a peer without ICE lands on
        // exactly the address it always did.
        // A per-call plain-RTP offer (carrier trunks, legacy peers) must not
        // advertise ICE/DTLS-SRTP/SDES even when the endpoint is configured for
        // WebRTC; the answer is validated against this offer.
        let plain_rtp = session.plain_rtp_offer;
        #[cfg(feature = "dtls-srtp")]
        if self.inbound_leg_media.is_some() {
            if plain_rtp != (session.leg_media == Some(crate::LegMedia::Plain)) {
                return Err(SessionError::MediaError(
                    "unapproved plain RTP override".into(),
                ));
            }
        } else if session.leg_media.is_some()
            || (plain_rtp && self.dtls_provider != crate::DtlsProvider::Legacy)
        {
            return Err(SessionError::MediaError(
                "Hybrid DTLS forbids per-call plain RTP offers".into(),
            ));
        }
        let ice_material = if !plain_rtp
            && self.ice_policy != crate::adapters::ice_adapter::SipIcePolicy::Disabled
        {
            let local_port = info.rtp_port.unwrap_or(info.config.local_addr.port());
            let host_addr = SocketAddr::new(self.local_ip, local_port);
            let public_sock = public.map(|sa| {
                SocketAddr::new(
                    sa.ip(),
                    if sa.port() != 0 {
                        sa.port()
                    } else {
                        local_port
                    },
                )
            });
            self.ice
                .ensure_local(
                    &session_id,
                    dialog_id,
                    &self.controller,
                    self.ice_policy,
                    true,
                    host_addr,
                    public_sock,
                    self.ice_tuning,
                    self.ice_observer(session),
                )
                .await
        } else {
            None
        };

        // Profile + keying. DTLS-SRTP carries a certificate fingerprint and
        // setup role; SDES carries a=crypto key material. They are mutually
        // exclusive on the wire.
        let dtls_offer_attrs = if plain_rtp {
            None
        } else {
            self.dtls_offer_identity(&negotiation_key)?
        };
        let (transport, crypto_attrs) = if plain_rtp {
            ("RTP/AVP", Vec::new())
        } else if dtls_offer_attrs.is_some() {
            ("UDP/TLS/RTP/SAVP", Vec::new())
        } else if self.offer_srtp {
            let (negotiator, attrs) = SrtpNegotiator::new_offerer_with_base64_mode(
                &self.srtp_offered_suites,
                self.sdes_base64_mode,
            )?;
            self.pending_srtp_offerers
                .insert(negotiation_key.clone(), negotiator);
            ("RTP/SAVP", attrs)
        } else {
            ("RTP/AVP", Vec::new())
        };
        if sdp_diagnostics_enabled() {
            emit_sdp_diag(SdpDiagnostic::LocalOffer);
        }

        // NEXT_STEPS C2 — iterate the configured `offered_codecs` and
        // emit one rtpmap (+ fmtp where required) per PT, instead of
        // hard-coding PCMU/PCMA/DTMF. Comfort Noise (PT 13) is folded
        // in by `effective_offered_formats` so existing callers that
        // only flip the `comfort_noise_enabled` switch keep working.
        // Crypto attrs follow rtpmap/fmtp so ordering matches what
        // carriers expect; sendrecv goes last so the byte-fixture
        // tests stay stable.
        let format_pts = offered_codecs.map_or_else(
            || self.effective_offered_formats(),
            |requested| self.effective_offered_formats_for(requested),
        );
        let format_pts =
            apply_inbound_offer_policy(format_pts, session.inbound_audio_codecs.as_deref())?;
        // M5: a re-offer keeps the telephone-event number the peer chose.
        let (format_pts, peer_telephone_event) = offer_formats_keeping_telephone_event(
            format_pts,
            self.controller.telephone_event(dialog_id).await.flatten(),
        );
        let format_strings: Vec<String> = format_pts.iter().map(|pt| pt.to_string()).collect();
        let formats_ref: Vec<&str> = format_strings.iter().map(|s| s.as_str()).collect();
        let mut sdp_builder = SdpBuilder::new("Session")
            .origin(
                "-",
                &origin_session_id,
                &origin_version,
                "IN",
                "IP4",
                &local_ip_str,
            )
            .connection("IN", "IP4", &local_ip_str)
            .time("0", "0");
        if let Some(material) = &ice_material {
            if material.lite {
                sdp_builder = sdp_builder.ice_lite();
            }
            sdp_builder = sdp_builder.ice_options(vec!["ice2"]);
        }
        if let Some((hash, fingerprint)) = &dtls_offer_attrs {
            sdp_builder = sdp_builder.fingerprint(hash.as_str(), fingerprint.as_str());
        }
        let mut media_builder = sdp_builder
            .media_audio(port, transport)
            .formats(&formats_ref);
        // a=rtcp: names our local RTCP port, which is only reachable when
        // the advertised RTP port is the local one (no port translation).
        let local_rtp_port = info.rtp_port.unwrap_or(info.config.local_addr.port());
        let offer_rtcp_port = info.rtcp_port.filter(|_| port == local_rtp_port);
        if plain_rtp {
            // A plain-RTP offer never offers mux. When a separate RTCP socket
            // is bound and reachable, name it (RFC 3605) so the peer sends
            // its RTCP there.
            if let Some(rtcp_port) = offer_rtcp_port {
                media_builder = media_builder.attribute("rtcp", Some(rtcp_port.to_string()));
            }
        } else {
            media_builder = self.with_offer_rtcp_mux_attributes(media_builder, offer_rtcp_port);
        }
        if dtls_offer_attrs.is_some() {
            media_builder = media_builder.setup(self.dtls_setup_role.as_str());
            // RFC 8842 5.2: every DTLS offer names this side of the
            // association; a re-offer that keeps it repeats the name.
            #[cfg(feature = "dtls-srtp")]
            {
                let repeated = self.dtls_offer_repeats_established(&negotiation_key);
                media_builder = media_builder.attribute(
                    "tls-id",
                    Some(self.dtls_local_tls_id(&negotiation_key, repeated)),
                );
            }
        }
        if let Some(material) = &ice_material {
            media_builder = media_builder
                .ice_ufrag(&material.ufrag)
                .ice_pwd(&material.pwd);
            for candidate in &material.candidates {
                media_builder = media_builder
                    .ice_candidate(crate::adapters::ice_adapter::format_candidate(candidate));
            }
        }
        for (pt, pt_str) in format_pts.iter().zip(format_strings.iter()) {
            if let Some(event) = peer_telephone_event.filter(|event| event.payload_type == *pt) {
                media_builder = media_builder
                    .rtpmap(
                        pt_str.as_str(),
                        format!("telephone-event/{}", event.clock_rate),
                    )
                    .fmtp(pt_str.as_str(), TELEPHONE_EVENT_FMTP);
                continue;
            }
            if let Some(rtpmap) = rtpmap_for_pt(*pt) {
                media_builder = media_builder.rtpmap(pt_str.as_str(), rtpmap);
            }
            if let Some(fmtp) =
                offer_fmtp_for_pt(*pt, self.g729_annex_b, self.amr_mode_set.as_deref())
            {
                media_builder = media_builder.fmtp(pt_str.as_str(), fmtp);
            }
        }
        for attr in crypto_attrs {
            media_builder = media_builder.crypto_attribute(attr);
        }
        if format_pts
            .iter()
            .any(|pt| rtpmap_for_pt(*pt).is_some_and(|rtpmap| rtpmap.starts_with("opus/")))
        {
            media_builder = media_builder.attribute("ptime", Some(OPUS_PTIME_MS.to_string()));
        }
        let session = media_builder
            .attribute(direction_attribute(direction), None::<String>)
            .done()
            .build()
            .map_err(|_| bounded_sdp_failure("offer-build", "builder"))?;

        let sdp = session.to_string();
        tracing::info!(
            "✅ Generated SDP for session {} with local port {} direction {}",
            session_id.0,
            port,
            direction_attribute(direction)
        );
        Ok(sdp)
    }

    /// Install the RFC 4733 DTMF bridge: registers a callback with
    /// media-core so PT 101 packets (already deduped to one-per-digit
    /// on the first end-of-event frame) are published as
    /// `Event::DtmfReceived { call_id, digit }` on the rvoip-sip
    /// public API event stream. No-op if the app event publisher/global
    /// coordinator has not been installed yet (e.g. isolated unit tests).
    async fn install_dtmf_callback(
        &self,
        lifecycle_handle: SessionRegistryHandle,
        dialog_id: DialogId,
    ) {
        let session_id = lifecycle_handle.session_id().clone();
        let publisher = self.app_event_publisher.read().await.clone();
        let coordinator = self.global_coordinator.read().await.clone();
        if publisher.is_none() && coordinator.is_none() {
            tracing::debug!(
                "DTMF callback install skipped for session {}: no event publisher yet",
                session_id.0
            );
            return;
        };

        let (tx, mut rx) = mpsc::channel::<rvoip_media_core::DtmfNotification>(32);
        if let Err(e) = self
            .controller
            .set_dtmf_callback(dialog_id.clone(), tx)
            .await
        {
            tracing::warn!(
                "Failed to register DTMF callback for session {} (dialog {}): {}",
                session_id.0,
                dialog_id,
                e
            );
            return;
        }

        // Consumer task: forwards each DTMF notification from media-core
        // onto the session-core API event bus. Exits cleanly when the
        // sender end of the channel is dropped (media session stopped).
        let sid = session_id.clone();
        let did = dialog_id.clone();
        spawn_memory_tracked("sip.media_adapter.dtmf_bridge_task", async move {
            while let Some(notification) = rx.recv().await {
                let api_event = crate::api::events::Event::DtmfReceived {
                    call_id: sid.clone(),
                    digit: notification.digit,
                };
                if let Some(publisher) = publisher.as_ref() {
                    publisher.publish_exact(&lifecycle_handle, api_event);
                } else if let Some(coordinator) = coordinator.as_ref() {
                    let public = crate::adapters::SessionApiCrossCrateEvent::new(
                        crate::adapters::sanitize_session_api_observation(&api_event),
                    );
                    if let Err(e) = coordinator.publish_observational(public).await {
                        tracing::warn!(
                            "Failed to publish DtmfReceived for session {}: {}",
                            sid.0,
                            e
                        );
                    }
                }
                // The digit itself is never logged: digits are PINs and
                // card numbers.
                tracing::debug!("Published DtmfReceived for session {}", sid.0);
            }
            tracing::debug!(
                "DTMF bridge task exited for session {} (dialog {})",
                sid.0,
                did
            );
        });
    }

    /// Subscribe to receive decoded audio frames from RTP
    /// This is the equivalent of the legacy MediaControl::subscribe_to_audio_frames() API.
    pub async fn subscribe_to_audio_frames(
        &self,
        session_id: &SessionId,
    ) -> Result<crate::types::AudioFrameSubscriber> {
        let (_lane, _snapshot, session) =
            self.lock_and_load_exact_media_session(session_id).await?;
        let exact = self.lane_owned_media(&session)?;
        let dialog_id = &exact.dialog_id;

        tracing::info!(
            "🎧 Setting up audio subscription for session {} (dialog: {})",
            session_id.0,
            dialog_id
        );

        // Keep decoded-audio buffering bounded for real-time media. At 50 fps,
        // 128 frames is ~2.5 seconds; the old 1000-frame buffer retained up to
        // 20 seconds of stale audio per active call.
        let (tx, rx) = mpsc::channel(AUDIO_RECEIVER_CHANNEL_FRAMES);

        // Register the callback with MediaSessionController to receive audio frames
        self.controller
            .set_audio_frame_callback(dialog_id.clone(), tx.clone())
            .await
            .map_err(|e| {
                SessionError::MediaError(format!("Failed to set audio callback: {}", e))
            })?;

        if !self.media_is_still_exact(&exact) {
            let _ = self.controller.remove_audio_frame_callback(dialog_id).await;
            return Err(SessionError::InvalidTransition(
                "media resource changed during audio subscription".to_string(),
            ));
        }

        // Store the sender for this session for cleanup
        self.audio_receivers.insert(session_id.clone(), tx);
        self.audio_subscriber_created_total
            .fetch_add(1, Ordering::Relaxed);

        tracing::info!(
            "🎧 Created audio frame subscriber for session {} with dialog {}",
            session_id.0,
            dialog_id
        );

        // Return our types::AudioFrameSubscriber
        Ok(crate::types::AudioFrameSubscriber::new(
            session_id.clone(),
            rx,
        ))
    }

    /// Install an audio callback for one exact registry lifetime. The owned
    /// operation retains that lifetime until callback publication completes.
    pub(crate) async fn subscribe_to_audio_frames_exact(
        &self,
        handle: &SessionRegistryHandle,
    ) -> Result<crate::types::AudioFrameSubscriber> {
        let adapter = self.clone();
        let operation_key = handle.key().clone();
        let exact_handle = handle.clone();
        let waiter = self
            .store
            .authority()
            .spawn_owned_exact(
                &operation_key,
                SessionOperationKind::Media,
                MEDIA_AUDIO_OWNED_OPERATION_TIMEOUT,
                move |operation| async move {
                    let Some(exact) = adapter.media_for_handle_exact(&exact_handle) else {
                        return rollback_owned_media(
                            operation,
                            Err(SessionError::SessionNotFound(format!(
                                "No exact media resource for session {}",
                                exact_handle.session_id().0
                            ))),
                        )
                        .await;
                    };
                    let (tx, rx) = mpsc::channel(AUDIO_RECEIVER_CHANNEL_FRAMES);
                    let committed = match operation.commit() {
                        Ok(committed) => committed,
                        Err(failure) => {
                            return rollback_owned_media(
                                failure.into_operation(),
                                Err(SessionError::InvalidTransition(format!(
                                    "Session {} retired before audio subscription",
                                    exact_handle.session_id().0
                                ))),
                            )
                            .await;
                        }
                    };
                    let result = match adapter
                        .controller
                        .set_audio_frame_callback(exact.dialog_id.clone(), tx.clone())
                        .await
                    {
                        Ok(()) => {
                            adapter
                                .audio_receivers
                                .insert(exact_handle.session_id().clone(), tx);
                            adapter
                                .audio_subscriber_created_total
                                .fetch_add(1, Ordering::Relaxed);
                            Ok(crate::types::AudioFrameSubscriber::new(
                                exact_handle.session_id().clone(),
                                rx,
                            ))
                        }
                        Err(error) => Err(SessionError::MediaError(format!(
                            "Failed to set audio callback: {error}"
                        ))),
                    };
                    committed.complete(result)
                },
            )
            .map_err(|error| {
                SessionError::SessionNotFound(format!(
                    "Exact audio subscription was not admitted: {error}"
                ))
            })?;
        waiter.await.map_err(|error| {
            SessionError::MediaError(format!(
                "Exact audio subscription did not complete: {error}"
            ))
        })?
    }

    // ===== New Methods for CallController and ConferenceManager =====

    /// Create a media session
    pub async fn create_media_session(&self) -> Result<crate::types::MediaSessionId> {
        Err(unsupported_media_facade("create_media_session"))
    }

    /// Stop a media session
    pub async fn stop_media_session(&self, _media_id: crate::types::MediaSessionId) -> Result<()> {
        Err(unsupported_media_facade("stop_media_session"))
    }

    /// Set media direction (for hold/resume)
    pub async fn set_media_direction(
        &self,
        media_id: crate::types::MediaSessionId,
        direction: crate::types::MediaDirection,
    ) -> Result<()> {
        let exact = self.current_media_by_dialog_id(&media_id).ok_or_else(|| {
            SessionError::SessionNotFound(format!(
                "No exact session owns media allocation {}",
                media_id
            ))
        })?;
        if !exact._resource.core_media_allocated {
            return Ok(());
        }
        let media_direction = match direction {
            crate::types::MediaDirection::SendRecv => {
                rvoip_media_core::types::MediaDirection::SendRecv
            }
            crate::types::MediaDirection::SendOnly => {
                rvoip_media_core::types::MediaDirection::SendOnly
            }
            crate::types::MediaDirection::RecvOnly => {
                rvoip_media_core::types::MediaDirection::RecvOnly
            }
            crate::types::MediaDirection::Inactive => {
                rvoip_media_core::types::MediaDirection::Inactive
            }
        };
        self.controller
            .set_media_direction(&exact.dialog_id, media_direction)
            .await
            .map_err(|_| SessionError::MediaError("failed to set media direction".to_string()))?;
        if !self.media_is_still_exact(&exact) {
            return Err(SessionError::InvalidTransition(
                "media resource changed while updating its direction".to_string(),
            ));
        }
        Ok(())
    }

    /// Create hold SDP for an established session.
    pub async fn create_hold_sdp_for_session(&self, session_id: &SessionId) -> Result<String> {
        self.generate_local_sdp_offer(session_id, crate::types::MediaDirection::SendOnly)
            .await
    }

    pub(crate) async fn create_hold_sdp_for_session_lane_owned(
        &self,
        session: &mut SessionState,
    ) -> Result<String> {
        self.generate_local_sdp_offer_lane_owned(session, crate::types::MediaDirection::SendOnly)
            .await
    }

    /// Create active SDP for an established session.
    pub async fn create_active_sdp_for_session(&self, session_id: &SessionId) -> Result<String> {
        self.generate_local_sdp_offer(session_id, crate::types::MediaDirection::SendRecv)
            .await
    }

    pub(crate) async fn create_active_sdp_for_session_lane_owned(
        &self,
        session: &mut SessionState,
    ) -> Result<String> {
        self.generate_local_sdp_offer_lane_owned(session, crate::types::MediaDirection::SendRecv)
            .await
    }

    /// Create hold SDP without a session context.
    ///
    /// Prefer [`Self::create_hold_sdp_for_session`]. This fallback exists for
    /// older internal call sites and tests; it advertises the configured media
    /// start port rather than disabling the m-line.
    pub async fn create_hold_sdp(&self) -> Result<String> {
        self.create_directional_fallback_sdp(crate::types::MediaDirection::SendOnly)
    }

    /// Create active SDP without a session context.
    ///
    /// Prefer [`Self::create_active_sdp_for_session`].
    pub async fn create_active_sdp(&self) -> Result<String> {
        self.create_directional_fallback_sdp(crate::types::MediaDirection::SendRecv)
    }

    fn create_directional_fallback_sdp(
        &self,
        direction: crate::types::MediaDirection,
    ) -> Result<String> {
        let local_ip = self.local_ip.to_string();
        let formats: &[&str] = if self.comfort_noise_enabled {
            &["0", "8", "13", "101"]
        } else {
            &["0", "8", "101"]
        };
        let media_builder = SdpBuilder::new("Session")
            .origin("-", "0", "0", "IN", "IP4", &local_ip)
            .connection("IN", "IP4", &local_ip)
            .time("0", "0")
            .media_audio(self.media_port_start, "RTP/AVP")
            .formats(formats);
        let mut media_builder = self
            .with_offer_rtcp_mux_attributes(media_builder, None)
            .rtpmap("0", "PCMU/8000")
            .rtpmap("8", "PCMA/8000");
        if self.comfort_noise_enabled {
            media_builder = media_builder.rtpmap("13", "CN/8000");
        }
        let session = media_builder
            .rtpmap("101", "telephone-event/8000")
            .fmtp("101", "0-15")
            .attribute(direction_attribute(direction), None::<String>)
            .done()
            .build()
            .map_err(|_| bounded_sdp_failure("directional-build", "builder"))?;
        Ok(session.to_string())
    }

    /// Send DTMF digit (legacy `media_id` signature used by the state
    /// machine's CallController path). Delegates to
    /// [`Self::send_dtmf_rfc4733`] with a 100 ms duration.
    pub async fn send_dtmf(
        &self,
        media_id: crate::types::MediaSessionId,
        digit: char,
    ) -> Result<()> {
        // `MediaSessionId` is now a type alias for media-core's
        // `DialogId` (P5), so the value passed in IS the dialog id we
        // need — no reconstruction.
        let dialog_id = media_id;
        self.controller
            .send_dtmf_packet(&dialog_id, digit, 100)
            .await
            .map_err(|e| SessionError::MediaError(format!("DTMF send failed: {}", e)))?;
        tracing::debug!("☎️  Queued DTMF '{}' for media_id {:?}", digit, dialog_id);
        Ok(())
    }

    /// Send RFC 4733 DTMF by session id — preferred public API, used
    /// by [`UnifiedCoordinator::send_dtmf`](crate::api::unified::UnifiedCoordinator::send_dtmf).
    pub async fn send_dtmf_rfc4733(
        &self,
        session_id: &SessionId,
        digit: char,
        duration_ms: u32,
    ) -> Result<()> {
        let handle = self.store.lifecycle_handle(session_id).ok_or_else(|| {
            SessionError::SessionNotFound(format!("No media session for {}", session_id.0))
        })?;
        self.send_dtmf_rfc4733_exact(&handle, digit, duration_ms)
            .await
    }

    /// Send RFC 4733 only through media owned by the captured lifetime.
    pub(crate) async fn send_dtmf_rfc4733_exact(
        &self,
        handle: &SessionRegistryHandle,
        digit: char,
        duration_ms: u32,
    ) -> Result<()> {
        let exact = self.media_for_handle_exact(handle).ok_or_else(|| {
            SessionError::SessionNotFound(format!(
                "No exact media session for {}",
                handle.session_id().0
            ))
        })?;

        self.controller
            .send_dtmf_packet(&exact.dialog_id, digit, duration_ms)
            .await
            .map_err(|e| SessionError::MediaError(format!("DTMF send failed: {}", e)))?;
        if !self.media_is_still_exact(&exact) {
            return Err(SessionError::InvalidTransition(
                "media resource changed during DTMF dispatch".to_string(),
            ));
        }

        tracing::debug!(
            "Queued a DTMF digit for session {} (dialog {}, duration={}ms)",
            handle.session_id().0,
            exact.dialog_id,
            duration_ms
        );
        Ok(())
    }

    /// Send a fully validated RFC 4733 digit sequence with explicit timing.
    ///
    /// The media controller validates every digit, the duration, the sequence
    /// count, and the total schedule before emitting the first RTP packet.
    pub async fn send_dtmf_sequence_rfc4733(
        &self,
        session_id: &SessionId,
        digits: &str,
        duration_ms: u32,
        inter_digit_ms: u32,
    ) -> Result<()> {
        let exact = self.current_media(session_id).ok_or_else(|| {
            SessionError::SessionNotFound(format!("No media session for {}", session_id.0))
        })?;

        self.controller
            .send_dtmf_sequence_packets(&exact.dialog_id, digits, duration_ms, inter_digit_ms)
            .await
            .map_err(|_error| {
                SessionError::MediaError("RFC 4733 DTMF sequence dispatch failed".to_string())
            })?;
        if !self.media_is_still_exact(&exact) {
            return Err(SessionError::InvalidTransition(
                "media resource changed during DTMF sequence dispatch".to_string(),
            ));
        }

        tracing::info!(
            digit_count = digits.chars().count(),
            duration_ms,
            inter_digit_ms,
            "Queued bounded RFC 4733 DTMF sequence"
        );
        Ok(())
    }

    /// Set mute state
    pub async fn set_mute(
        &self,
        media_id: crate::types::MediaSessionId,
        muted: bool,
    ) -> Result<()> {
        let exact = self.current_media_by_dialog_id(&media_id).ok_or_else(|| {
            SessionError::SessionNotFound(format!(
                "No exact session owns media allocation {}",
                media_id
            ))
        })?;
        self.controller
            .set_audio_muted(&exact.dialog_id, muted)
            .await
            .map_err(|_| SessionError::MediaError("failed to update media mute state".into()))?;
        if !self.media_is_still_exact(&exact) {
            return Err(SessionError::InvalidTransition(
                "media resource changed while updating mute state".to_string(),
            ));
        }
        Ok(())
    }

    /// Start recording for media session
    pub async fn start_recording_media(
        &self,
        _media_id: crate::types::MediaSessionId,
    ) -> Result<()> {
        Err(unsupported_media_facade("start_recording_media"))
    }

    /// Stop recording for media session
    pub async fn stop_recording_media(
        &self,
        _media_id: crate::types::MediaSessionId,
    ) -> Result<()> {
        Err(unsupported_media_facade("stop_recording_media"))
    }

    // ===== Conference Methods =====

    /// Create an audio mixer for a conference
    pub async fn create_audio_mixer(&self) -> Result<crate::types::MediaSessionId> {
        Err(unsupported_media_facade("create_audio_mixer"))
    }

    /// Redirect audio to a mixer
    pub async fn redirect_to_mixer(
        &self,
        _media_id: crate::types::MediaSessionId,
        _mixer_id: crate::types::MediaSessionId,
    ) -> Result<()> {
        Err(unsupported_media_facade("redirect_to_mixer"))
    }

    /// Remove audio from a mixer
    pub async fn remove_from_mixer(
        &self,
        _media_id: crate::types::MediaSessionId,
        _mixer_id: crate::types::MediaSessionId,
    ) -> Result<()> {
        Err(unsupported_media_facade("remove_from_mixer"))
    }

    /// Destroy an audio mixer
    pub async fn destroy_mixer(&self, _mixer_id: crate::types::MediaSessionId) -> Result<()> {
        Err(unsupported_media_facade("destroy_mixer"))
    }

    /// Clean up lower media while the state-machine executor owns the exact
    /// session lane.
    ///
    /// This path must not publish `SessionStore`: the caller is holding the
    /// event-local working state and will commit it once after the complete
    /// ordered action list. The exact registry association is retired here so
    /// a later action in the same transition can create replacement media.
    pub(crate) async fn cleanup_session_lane_owned(&self, session: &SessionState) -> Result<()> {
        // The ICE pump must not outlive the media session it steers.
        self.ice.stop(&session.session_id);
        let handle = session.lifecycle_handle.as_ref().ok_or_else(|| {
            SessionError::InvalidTransition(
                "media cleanup requires exact session authority".to_string(),
            )
        })?;
        if handle.session_id() != &session.session_id {
            return Err(SessionError::InvalidTransition(
                "media cleanup lifecycle owner does not match its session".to_string(),
            ));
        }

        let session_id = handle.session_id();
        self.discard_pending_srtp_offer_exact(handle);
        self.discard_staged_media_negotiation_exact(handle);
        let retained_binding = self
            .media_resources
            .get(session_id)
            .filter(|binding| binding.handle == *handle)
            .map(|binding| binding.value().clone());
        let managed_resource = retained_binding
            .as_ref()
            .and_then(|binding| binding.resource.upgrade());
        let registry_media = self.store.registry().get_media_handle_exact(handle);
        let binding_media = retained_binding
            .as_ref()
            .map(|binding| binding.dialog_id.clone());
        let mut exact_media = None;
        for candidate in [
            registry_media,
            session.media_session_id.clone(),
            binding_media,
        ]
        .into_iter()
        .flatten()
        {
            if exact_media
                .as_ref()
                .is_some_and(|existing| existing != &candidate)
            {
                return Err(SessionError::InvalidTransition(
                    "lane-owned media owners disagree during cleanup".to_string(),
                ));
            }
            exact_media = Some(candidate);
        }

        let Some(dialog_id) = exact_media else {
            self.media_resources
                .remove_if(session_id, |_, binding| binding.handle == *handle);
            self.media_create_reservations
                .remove_if(session_id, |_, owner| owner == handle);
            tracing::debug!(
                session_id = %session_id,
                "lane-owned media cleanup was already complete"
            );
            return Ok(());
        };

        if let Some(resource) = managed_resource {
            resource.release_lower_once().await.map_err(|_| {
                SessionError::MediaError(
                    "Failed to release lane-owned media resource (class=media-core)".to_string(),
                )
            })?;
        } else {
            let guard = cleanup_diag::stage_guard(CleanupStage::MediaCleanup, &session_id.0);
            self.cleanup_attempt_total.fetch_add(1, Ordering::Relaxed);
            self.cleanup_fallback_total.fetch_add(1, Ordering::Relaxed);
            self.cleanup_mapped_total.fetch_add(1, Ordering::Relaxed);
            if self.signaling_only_local_port().is_none() {
                let _ = self
                    .controller
                    .remove_audio_frame_callback(&dialog_id)
                    .await;
                // media-core may already have released this exact allocation.
                let _ = self.controller.stop_media(&dialog_id).await;
            }
            if self
                .media_sessions
                .remove_if(session_id, |_, info| info.dialog_id == dialog_id)
                .is_some()
            {
                self.cleanup_media_session_removed_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            if retained_binding.is_some() && self.audio_receivers.remove(session_id).is_some() {
                self.cleanup_audio_receiver_removed_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            self.media_resources
                .remove_if(session_id, |_, binding| binding.handle == *handle);
            self.media_create_reservations
                .remove_if(session_id, |_, owner| owner == handle);
            cleanup_session_diag::record_cleanup();
            guard.finish_success();
        }

        match self
            .store
            .registry()
            .clear_media_handle_retained(handle, &dialog_id)
        {
            Ok(_)
            | Err(SessionRegistryError::SlotMissing)
            | Err(SessionRegistryError::RevisionMismatch) => {}
            Err(_) => {
                return Err(SessionError::MediaError(
                    "Failed to clear lane-owned media registry owner".to_string(),
                ));
            }
        }

        tracing::debug!(
            session_id = %session_id,
            %dialog_id,
            "cleaned lane-owned media without publishing session state"
        );
        Ok(())
    }

    /// Clean up all mappings and resources for a session.
    ///
    /// Idempotent — safe to call multiple times. Always removes the audio
    /// frame callback from media-core (so subscriber `rx.recv()` calls can
    /// return `None` and exit their loops) as long as the dialog mapping is
    /// still present.
    pub async fn cleanup_session(&self, session_id: &SessionId) -> Result<()> {
        let handle = self.store.lifecycle_handle(session_id).ok_or_else(|| {
            SessionError::SessionNotFound(format!(
                "Session {} has no current lifecycle handle",
                session_id.0
            ))
        })?;
        self.cleanup_session_exact(&handle).await
    }

    /// Clean up only media owned by one retained session lifetime. This path
    /// never synthesizes a deterministic raw-ID fallback; it reconciles only
    /// exact retained registry, state, and resource ownership for this
    /// generation.
    pub(crate) async fn cleanup_session_exact(&self, handle: &SessionRegistryHandle) -> Result<()> {
        let retained = self
            .store
            .get_session_retained_exact(handle)
            .await
            .map_err(|_| {
                SessionError::SessionNotFound(format!(
                    "Session {} exact lifetime is unavailable",
                    handle.session_id().0
                ))
            })?;
        let session_id = handle.session_id();
        // Only this generation's video goes. The per-session switches go
        // with it unless the session's current generation is another one:
        // they are that one's, whether or not it has media bound yet.
        let last = self
            .store
            .lifecycle_handle(session_id)
            .is_none_or(|current| current == *handle);
        self.video
            .forget(&Self::exact_media_negotiation_key(handle), session_id, last);
        // The ICE pump must not outlive the media session it steers.
        self.ice.stop(session_id);
        self.discard_pending_srtp_offer_exact(handle);
        self.discard_staged_media_negotiation_exact(handle);
        let managed_resource = self
            .media_resources
            .get(session_id)
            .filter(|binding| binding.handle == *handle)
            .and_then(|binding| binding.resource.upgrade());
        if let Some(resource) = managed_resource {
            resource.release_once().await.map_err(|_| {
                SessionError::MediaError(
                    "Failed to release exact media resource (class=media-core)".to_string(),
                )
            })?;
            return Ok(());
        }
        let retained_binding = self
            .media_resources
            .get(session_id)
            .filter(|binding| binding.handle == *handle)
            .map(|binding| binding.value().clone());
        let registry_media = self.store.registry().get_media_retained_exact(handle);
        let state_media = retained.media_session_id.clone();
        let binding_media = retained_binding
            .as_ref()
            .map(|binding| binding.dialog_id.clone());
        let mut exact_media = None;
        for candidate in [registry_media, state_media, binding_media]
            .into_iter()
            .flatten()
        {
            if exact_media
                .as_ref()
                .is_some_and(|existing| existing != &candidate)
            {
                return Err(SessionError::InvalidTransition(
                    "retained media owners disagree during exact cleanup".to_string(),
                ));
            }
            exact_media = Some(candidate);
        }

        if exact_media.is_none() {
            self.media_resources
                .remove_if(session_id, |_, binding| binding.handle == *handle);
            tracing::debug!(
                session_id = %session_id,
                "exact media cleanup was already completed for this session lifetime"
            );
            return Ok(());
        }
        let guard = cleanup_diag::stage_guard(CleanupStage::MediaCleanup, &session_id.0);
        self.cleanup_attempt_total.fetch_add(1, Ordering::Relaxed);
        self.cleanup_fallback_total.fetch_add(1, Ordering::Relaxed);
        self.cleanup_mapped_total.fetch_add(1, Ordering::Relaxed);
        let dialog_id = exact_media.expect("exact retained media was checked above");
        if self.signaling_only_local_port().is_none() {
            let _ = self
                .controller
                .remove_audio_frame_callback(&dialog_id)
                .await;
            // media-core may already have released this exact allocation.
            let _ = self.controller.stop_media(&dialog_id).await;
        }

        self.store
            .clear_media_session_retained_exact(handle, &dialog_id)
            .map_err(|_| {
                SessionError::MediaError("Failed to clear exact retained media state".to_string())
            })?;
        match self
            .store
            .registry()
            .clear_media_handle_retained(handle, &dialog_id)
        {
            Ok(_)
            | Err(SessionRegistryError::SlotMissing)
            | Err(SessionRegistryError::RevisionMismatch) => {}
            Err(_) => {
                return Err(SessionError::MediaError(
                    "Failed to clear exact retained media registry owner".to_string(),
                ));
            }
        }

        if self
            .media_sessions
            .remove_if(session_id, |_, info| info.dialog_id == dialog_id)
            .is_some()
        {
            self.cleanup_media_session_removed_total
                .fetch_add(1, Ordering::Relaxed);
        }

        if retained_binding.is_some() && self.audio_receivers.remove(session_id).is_some() {
            self.cleanup_audio_receiver_removed_total
                .fetch_add(1, Ordering::Relaxed);
        }
        self.media_resources
            .remove_if(session_id, |_, binding| binding.handle == *handle);

        // NEXT_STEPS B diag — bump a process-global counter so the
        // perf_listener example can poll cleanup throughput without
        // grepping logs at 100+ msg/sec. Cleared & checked in the
        // dockerized sipp comparison harness.
        cleanup_session_diag::record_cleanup();

        tracing::debug!(
            "Cleaned up media adapter resources for session {}",
            session_id.0
        );
        guard.finish_success();
        Ok(())
    }

    // ===== Helper Methods =====

    /// Get local RTP port for a session
    fn get_local_port(&self, session_id: &SessionId) -> Result<u16> {
        self.media_sessions
            .get(session_id)
            .and_then(|info| info.rtp_port)
            .ok_or_else(|| {
                SessionError::SessionNotFound(format!("No local port for session {}", session_id.0))
            })
    }

    async fn generate_signaling_only_sdp_offer_lane_owned(
        &self,
        session: &mut SessionState,
        direction: crate::types::MediaDirection,
        offered_codecs: Option<&[u8]>,
    ) -> Result<String> {
        let session_id = session.session_id.clone();
        let negotiation_key = Self::media_negotiation_key(session)?;
        if self.offer_dtls_srtp {
            return Err(SessionError::ConfigError(
                "DTLS-SRTP is unavailable in signaling-only media mode".to_string(),
            ));
        }
        let (origin_session_id, origin_version) = advance_sdp_origin(session);
        let origin_version = origin_version.to_string();
        let advertised_ip = self
            .public_rtp_addr()
            .map(|sa| sa.ip())
            .unwrap_or(self.local_ip);
        let local_ip_str = advertised_ip.to_string();
        let port = self.signaling_only_local_port().ok_or_else(|| {
            SessionError::MediaError(
                "signaling-only SDP requested while media mode is enabled".to_string(),
            )
        })?;
        let (transport, crypto_attrs) = if self.offer_srtp {
            let (negotiator, attrs) = SrtpNegotiator::new_offerer_with_base64_mode(
                &self.srtp_offered_suites,
                self.sdes_base64_mode,
            )?;
            self.pending_srtp_offerers
                .insert(negotiation_key, negotiator);
            ("RTP/SAVP", attrs)
        } else {
            ("RTP/AVP", Vec::new())
        };

        let format_pts = offered_codecs.map_or_else(
            || self.effective_offered_formats(),
            |requested| self.effective_offered_formats_for(requested),
        );
        let format_pts =
            apply_inbound_offer_policy(format_pts, session.inbound_audio_codecs.as_deref())?;
        let format_strings: Vec<String> = format_pts.iter().map(|pt| pt.to_string()).collect();
        let formats_ref: Vec<&str> = format_strings.iter().map(|s| s.as_str()).collect();
        let mut media_builder = SdpBuilder::new("Session")
            .origin(
                "-",
                &origin_session_id,
                &origin_version,
                "IN",
                "IP4",
                &local_ip_str,
            )
            .connection("IN", "IP4", &local_ip_str)
            .time("0", "0")
            .media_audio(port, transport)
            .formats(&formats_ref);
        media_builder = self.with_offer_rtcp_mux_attributes(media_builder, None);
        for (pt, pt_str) in format_pts.iter().zip(format_strings.iter()) {
            if let Some(rtpmap) = rtpmap_for_pt(*pt) {
                media_builder = media_builder.rtpmap(pt_str.as_str(), rtpmap);
            }
            if let Some(fmtp) =
                offer_fmtp_for_pt(*pt, self.g729_annex_b, self.amr_mode_set.as_deref())
            {
                media_builder = media_builder.fmtp(pt_str.as_str(), fmtp);
            }
        }
        for attr in crypto_attrs {
            media_builder = media_builder.crypto_attribute(attr);
        }
        let session = media_builder
            .attribute(direction_attribute(direction), None::<String>)
            .done()
            .build()
            .map_err(|_| bounded_sdp_failure("signaling-offer-build", "builder"))?;

        tracing::info!(
            "signaling-only media mode: generated SDP for session {} with advertised port {}",
            session_id.0,
            port
        );
        Ok(session.to_string())
    }

    fn signaling_only_local_port(&self) -> Option<u16> {
        match self.media_mode {
            MediaMode::Enabled => None,
            MediaMode::SignalingOnly { sdp_rtp_port } => Some(
                self.public_rtp_addr()
                    .filter(|addr| addr.port() != 0)
                    .map(|addr| addr.port())
                    .unwrap_or(sdp_rtp_port),
            ),
        }
    }

    /// Parse SDP to extract connection info from the audio m= section.
    ///
    /// Uses sip-core's typed `SdpSession::from_str` parser instead of
    /// the previous bespoke line-scanner so that future SDP work
    /// (`a=crypto:` for SDES, `a=fingerprint:`/`a=setup:` for
    /// DTLS-SRTP, video m= sections, RFC 8866 conformance) gets
    /// validation for free.
    ///
    /// Per RFC 8866 §5.7 the m-section's own `c=` line (if present)
    /// overrides the session-level `c=`. We honour that.
    /// Decide whether the peer's audio connection address can be used.
    /// Returns `true` when it is the hold placeholder (see
    /// [`held_direction`]): the stream is then on hold and media must not be
    /// pointed at it.
    ///
    /// - `m=audio 0` is a disabled stream (RFC 3264 §5.1, §6) and is never
    ///   negotiated as live.
    /// - With ICE the `c=` line is only a default (often the RFC 8840
    ///   placeholder); connectivity checks decide, so nothing below applies.
    /// - An address of a family this leg cannot send to is refused.
    /// - On a leg flagged public ([`LegPeerPolicy::public_leg`]) an address
    ///   that is not globally routable is refused.
    fn check_remote_connection(
        &self,
        session_id: &SessionId,
        remote: &SdpSession,
        ip: IpAddr,
        port: u16,
    ) -> Result<bool> {
        if port == 0 {
            return Err(SessionError::SDPNegotiationFailed(
                "the peer's audio stream is disabled (port 0)".to_string(),
            ));
        }
        if crate::adapters::ice_adapter::extract_remote_ice(remote).is_some() {
            return Ok(false);
        }
        if ip.is_unspecified() {
            return Ok(true);
        }
        if ip.is_ipv4() != self.local_ip.is_ipv4() {
            return Err(SessionError::SDPNegotiationFailed(
                "the peer's connection address family is not usable on this leg".to_string(),
            ));
        }
        if leg_peer_policy(session_id).is_some_and(|policy| policy.public_leg)
            && !rvoip_rtp_core::transport::is_globally_routable_ip(ip)
        {
            return Err(SessionError::SDPNegotiationFailed(
                "the peer's connection address is not routable on a public leg".to_string(),
            ));
        }
        Ok(false)
    }

    /// The address media goes to for a peer whose SDP named `ip:port`. A
    /// hold placeholder keeps the address the leg already sends to, if any.
    async fn negotiated_remote_addr(
        &self,
        session_id: &SessionId,
        ip: IpAddr,
        port: u16,
        placeholder: bool,
    ) -> SocketAddr {
        if placeholder {
            if let Some(media) = self.current_media(session_id) {
                if let Some(previous) = self
                    .controller
                    .get_session_info(&media.dialog_id)
                    .await
                    .and_then(|info| info.config.remote_addr)
                    .filter(|previous| !previous.ip().is_unspecified())
                {
                    return previous;
                }
            }
        }
        SocketAddr::new(ip, port)
    }

    fn parse_sdp_connection(&self, sdp: &str) -> Result<(IpAddr, u16)> {
        let session = SdpSession::from_str(sdp)
            .map_err(|_| bounded_sdp_failure("connection-extract", "syntax"))?;

        let media = session
            .media_descriptions
            .iter()
            .find(|m| m.media == "audio")
            .ok_or_else(|| {
                SessionError::SDPNegotiationFailed("SDP has no audio m= section".into())
            })?;

        let port = media.port;

        // Prefer the per-media c= line; fall back to session-level.
        let conn = media
            .connection_info
            .as_ref()
            .or(session.connection_info.as_ref())
            .ok_or_else(|| {
                SessionError::SDPNegotiationFailed(
                    "SDP has no c= line at session or audio level".into(),
                )
            })?;

        let ip = conn
            .connection_address
            .parse::<IpAddr>()
            .map_err(|_| bounded_sdp_failure("connection-extract", "address"))?;

        Ok((ip, port))
    }

    // ===== Event handling removed - now centralized in SessionCrossCrateEventHandler ====="

    // ===== Recording Management =====

    /// Start recording for a session (simple version for backward compatibility)
    pub async fn start_recording(&self, session_id: &SessionId) -> Result<String> {
        // Use default config for backward compatibility
        let config = RecordingConfig::default();
        self.start_recording_with_config(session_id, config).await
    }

    /// Start recording for a session with specific config
    pub async fn start_recording_with_config(
        &self,
        session_id: &SessionId,
        _config: RecordingConfig,
    ) -> Result<String> {
        self.current_media(session_id).ok_or_else(|| {
            SessionError::MediaError(format!("No dialog for session {}", session_id.0))
        })?;
        Err(unsupported_media_facade("start_recording_with_config"))
    }

    /// Stop recording for a session (simple version for backward compatibility)
    pub async fn stop_recording(&self, session_id: &SessionId) -> Result<()> {
        self.current_media(session_id).ok_or_else(|| {
            SessionError::MediaError(format!("No dialog for session {}", session_id.0))
        })?;
        Err(unsupported_media_facade("stop_recording"))
    }

    /// Stop recording for a session with specific recording ID
    pub async fn stop_recording_with_id(
        &self,
        session_id: &SessionId,
        _recording_id: &str,
    ) -> Result<()> {
        self.current_media(session_id).ok_or_else(|| {
            SessionError::MediaError(format!("No dialog for session {}", session_id.0))
        })?;
        Err(unsupported_media_facade("stop_recording_with_id"))
    }

    /// Pause recording for a session
    pub async fn pause_recording(&self, session_id: &SessionId, _recording_id: &str) -> Result<()> {
        self.current_media(session_id).ok_or_else(|| {
            SessionError::MediaError(format!("No dialog for session {}", session_id.0))
        })?;
        Err(unsupported_media_facade("pause_recording"))
    }

    /// Resume a paused recording
    pub async fn resume_recording(
        &self,
        session_id: &SessionId,
        _recording_id: &str,
    ) -> Result<()> {
        self.current_media(session_id).ok_or_else(|| {
            SessionError::MediaError(format!("No dialog for session {}", session_id.0))
        })?;
        Err(unsupported_media_facade("resume_recording"))
    }

    /// Get recording status
    pub async fn get_recording_status(
        &self,
        session_id: &SessionId,
        _recording_id: &str,
    ) -> Result<RecordingStatus> {
        self.current_media(session_id).ok_or_else(|| {
            SessionError::MediaError(format!("No dialog for session {}", session_id.0))
        })?;
        Err(unsupported_media_facade("get_recording_status"))
    }

    /// Start recording for a bridged session pair
    pub async fn start_bridge_recording(
        &self,
        session1: &SessionId,
        _session2: &SessionId,
        _config: RecordingConfig,
    ) -> Result<String> {
        self.current_media(session1).ok_or_else(|| {
            SessionError::MediaError(format!("No dialog for session {}", session1.0))
        })?;
        Err(unsupported_media_facade("start_bridge_recording"))
    }

    /// Enable/disable recording for all conference sessions
    pub async fn set_conference_recording_enabled(&self, _enabled: bool) -> Result<()> {
        Err(unsupported_media_facade("set_conference_recording_enabled"))
    }
}

impl Clone for MediaAdapter {
    fn clone(&self) -> Self {
        Self {
            controller: self.controller.clone(),
            store: self.store.clone(),
            media_create_reservations: self.media_create_reservations.clone(),
            media_resources: self.media_resources.clone(),
            media_sessions: self.media_sessions.clone(),
            audio_receivers: self.audio_receivers.clone(),
            session_create_attempt_total: self.session_create_attempt_total.clone(),
            session_create_success_total: self.session_create_success_total.clone(),
            session_create_failed_total: self.session_create_failed_total.clone(),
            cleanup_attempt_total: self.cleanup_attempt_total.clone(),
            cleanup_mapped_total: self.cleanup_mapped_total.clone(),
            cleanup_fallback_total: self.cleanup_fallback_total.clone(),
            cleanup_media_session_removed_total: self.cleanup_media_session_removed_total.clone(),
            cleanup_audio_receiver_removed_total: self.cleanup_audio_receiver_removed_total.clone(),
            audio_subscriber_created_total: self.audio_subscriber_created_total.clone(),
            audio_subscriber_disconnected_total: self.audio_subscriber_disconnected_total.clone(),
            audio_send_frames_total: self.audio_send_frames_total.clone(),
            audio_send_samples_total: self.audio_send_samples_total.clone(),
            local_ip: self.local_ip,
            media_port_start: self.media_port_start,
            media_port_end: self.media_port_end,
            media_mode: self.media_mode,
            offer_srtp: self.offer_srtp,
            offer_rtcp_mux: self.offer_rtcp_mux,
            rtcp_mux_required: self.rtcp_mux_required,
            rtcp_non_mux: self.rtcp_non_mux,
            rtcp_xr_voip_metrics: self.rtcp_xr_voip_metrics,
            rtcp_reduced_minimum_interval: self.rtcp_reduced_minimum_interval,
            ice_policy: self.ice_policy,
            ice: Arc::clone(&self.ice),
            ice_tuning: self.ice_tuning,
            srtp_required: self.srtp_required,
            accept_plain_rtp_offers: self.accept_plain_rtp_offers,
            video_config: self.video_config.clone(),
            video: Arc::clone(&self.video),
            amr_dtx: self.amr_dtx,
            amr_auto_cmr: self.amr_auto_cmr,
            amr_mode_set: self.amr_mode_set.clone(),
            srtp_offered_suites: self.srtp_offered_suites.clone(),
            sdes_base64_mode: self.sdes_base64_mode,
            pending_srtp_offerers: self.pending_srtp_offerers.clone(),
            negotiated_srtp: self.negotiated_srtp.clone(),
            offer_dtls_srtp: self.offer_dtls_srtp,
            dtls_setup_role: self.dtls_setup_role,
            #[cfg(feature = "dtls-srtp")]
            dtls_provider: self.dtls_provider,
            #[cfg(feature = "dtls-srtp")]
            inbound_leg_media: self.inbound_leg_media.clone(),
            inbound_leg_peer_policy: self.inbound_leg_peer_policy.clone(),
            #[cfg(feature = "dtls-srtp")]
            pending_dtls_identities: self.pending_dtls_identities.clone(),
            #[cfg(feature = "dtls-srtp")]
            established_dtls: self.established_dtls.clone(),
            #[cfg(feature = "dtls-srtp")]
            pending_dtls_tls_ids: self.pending_dtls_tls_ids.clone(),
            staged_media_negotiations: self.staged_media_negotiations.clone(),
            global_coordinator: self.global_coordinator.clone(),
            app_event_publisher: self.app_event_publisher.clone(),
            public_rtp_addr: std::sync::RwLock::new(self.public_rtp_addr()),
            stun_server: self.stun_server.clone(),
            comfort_noise_enabled: self.comfort_noise_enabled,
            strict_codec_matching: self.strict_codec_matching,
            offered_codecs: self.offered_codecs.clone(),
            g729_annex_b: self.g729_annex_b,
            #[cfg(test)]
            pause_media_create_after_allocation: self.pause_media_create_after_allocation.clone(),
            #[cfg(test)]
            media_create_allocated: self.media_create_allocated.clone(),
            #[cfg(test)]
            resume_media_create: self.resume_media_create.clone(),
            #[cfg(test)]
            fail_media_commit_after_srtp_swap: self.fail_media_commit_after_srtp_swap.clone(),
            #[cfg(test)]
            fail_media_rollback: self.fail_media_rollback.clone(),
            #[cfg(test)]
            fail_staged_media_commit: self.fail_staged_media_commit.clone(),
            #[cfg(all(test, feature = "dtls-srtp"))]
            media_security_failures: self.media_security_failures.clone(),
        }
    }
}

/// Keep local re-offers inside the inbound call's pinned codec policy.
fn apply_inbound_offer_policy(formats: Vec<u8>, policy: Option<&[String]>) -> Result<Vec<u8>> {
    let Some(policy) = policy else {
        return Ok(formats);
    };
    let mut selected = Vec::new();
    for codec in policy {
        let payloads: &[u8] = match codec.as_str() {
            "PCMU" => &[0],
            "PCMA" => &[8],
            "opus" => &[111],
            "AMR-WB" => &[AMR_WB_BE_PT, AMR_WB_OA_PT],
            _ => return Err(bounded_sdp_failure("local-offer", "unknown-policy-codec")),
        };
        selected.extend(payloads.iter().copied().filter(|pt| formats.contains(pt)));
    }
    if selected.is_empty() {
        return Err(bounded_sdp_failure("local-offer", "no-policy-overlap"));
    }
    // The 48 kHz telephone-event mapping goes with Opus only.
    let opus = selected.contains(&111);
    selected.extend(formats.into_iter().filter(|pt| {
        matches!(*pt, 13 | TELEPHONE_EVENT_PT) || (*pt == TELEPHONE_EVENT_48K_PT && opus)
    }));
    Ok(selected)
}

/// Compute the answer's offered intersection, retaining the existing peer
/// preference order when no per-connection policy was installed. The caller
/// emits matching rtpmap/fmtp attributes. No overlap or an incompatible SRTP
/// policy fails negotiation instead of inventing an unoffered payload.
pub(crate) fn compute_answer_formats(
    offer: &SdpSession,
    offered_codecs: &[u8],
    strict: bool,
    offer_srtp: bool,
    srtp_required: bool,
) -> Result<Vec<String>> {
    compute_answer_formats_with_policy(
        offer,
        offered_codecs,
        strict,
        offer_srtp,
        srtp_required,
        None,
    )
}

fn compute_answer_formats_with_policy(
    offer: &SdpSession,
    offered_codecs: &[u8],
    strict: bool,
    offer_srtp: bool,
    srtp_required: bool,
    policy: Option<&[String]>,
) -> Result<Vec<String>> {
    // M5: telephone-event is matched by its rtpmap, never by number: the
    // offer may put it on any dynamic payload type, and may use one of our
    // own numbers for a codec.
    let telephone_event_enabled = offered_codecs
        .iter()
        .any(|pt| matches!(*pt, TELEPHONE_EVENT_PT | TELEPHONE_EVENT_48K_PT));
    let mut supported: Vec<String> = offered_codecs
        .iter()
        .filter(|pt| !matches!(**pt, TELEPHONE_EVENT_PT | TELEPHONE_EVENT_48K_PT))
        .map(|pt| pt.to_string())
        .collect();
    if telephone_event_enabled {
        if let Some(audio) = offer
            .media_descriptions
            .iter()
            .find(|media| media.media.eq_ignore_ascii_case("audio"))
        {
            for format in &audio.formats {
                let Ok(payload_type) = format.parse::<u8>() else {
                    continue;
                };
                if (96..=127).contains(&payload_type)
                    && telephone_event_rate(offer, payload_type).is_some()
                    && !supported.contains(format)
                {
                    supported.push(format.clone());
                }
            }
        }
    }

    // Dynamic payload numbers belong to the offer, not to a codec. Our
    // capability list uses fixed numbers to *represent* support; when the peer
    // maps the same codec to a different dynamic PT, match and answer using
    // that exact number.
    //
    // AMR needs this at least as much as Opus does: both its variants are
    // dynamic, and Asterisk and most handsets pick their own numbers. Without
    // it a peer offering AMR-WB on 96 got a 488 for a codec we support.
    let amr_wb_offered =
        offered_codecs.contains(&AMR_WB_BE_PT) || offered_codecs.contains(&AMR_WB_OA_PT);
    let amr_nb_offered =
        offered_codecs.contains(&AMR_NB_BE_PT) || offered_codecs.contains(&AMR_NB_OA_PT);
    if (cfg!(feature = "amr-wb") && amr_wb_offered) || (cfg!(feature = "amr-nb") && amr_nb_offered)
    {
        if let Some(audio) = offer
            .media_descriptions
            .iter()
            .find(|media| media.media.eq_ignore_ascii_case("audio"))
        {
            for format in &audio.formats {
                let Ok(payload_type) = format.parse::<u8>() else {
                    continue;
                };
                if !(96..=127).contains(&payload_type) {
                    continue;
                }
                let Some(mapping) = audio_rtpmap(offer, payload_type) else {
                    continue;
                };
                let wanted = (mapping.encoding_name.eq_ignore_ascii_case("AMR-WB")
                    && cfg!(feature = "amr-wb")
                    && amr_wb_offered)
                    || (mapping.encoding_name.eq_ignore_ascii_case("AMR")
                        && cfg!(feature = "amr-nb")
                        && amr_nb_offered);
                if wanted && !supported.contains(format) {
                    supported.push(format.clone());
                }
            }
        }
    }

    if cfg!(feature = "opus") && offered_codecs.contains(&111) {
        if let Some(audio) = offer
            .media_descriptions
            .iter()
            .find(|media| media.media.eq_ignore_ascii_case("audio"))
        {
            for format in &audio.formats {
                let Ok(payload_type) = format.parse::<u8>() else {
                    continue;
                };
                if (96..=127).contains(&payload_type)
                    && audio_rtpmap(offer, payload_type)
                        .is_some_and(|mapping| mapping.encoding_name.eq_ignore_ascii_case("opus"))
                    && !supported.contains(format)
                {
                    supported.push(format.clone());
                }
            }
        }
    }

    let candidates = if strict {
        let caps = rvoip_sip_dialog::sdp::AnswerCapabilities {
            supported_formats: supported.clone(),
            accept_srtp: offer_srtp,
            require_srtp: srtp_required,
        };
        let matched = rvoip_sip_dialog::sdp::match_offer(offer, &caps)
            .map_err(|_| bounded_sdp_failure("format-match", "policy"))?;
        let line = matched
            .media_lines
            .iter()
            .find(|line| line.media == "audio")
            .ok_or_else(|| {
                SessionError::SDPNegotiationFailed("matcher returned no audio media line".into())
            })?;
        if !line.accepted {
            return Err(SessionError::SDPNegotiationFailed(
                "no codec overlap with offer".into(),
            ));
        }
        line.negotiated_formats.clone()
    } else {
        // Even compatibility mode must obey RFC 3264: an answer cannot add
        // payloads the offer did not contain. It only bypasses the stricter
        // transport-policy matcher.
        let audio = offer
            .media_descriptions
            .iter()
            .find(|media| media.media.eq_ignore_ascii_case("audio"))
            .ok_or_else(|| bounded_sdp_failure("format-match", "missing-audio"))?;
        audio
            .formats
            .iter()
            .filter(|format| supported.contains(format))
            .cloned()
            .collect()
    };

    let mut primary = None;
    let mut primary_rank = usize::MAX;
    let mut auxiliary = Vec::new();
    for format in candidates {
        let payload_type = format
            .parse::<u8>()
            .map_err(|_| bounded_sdp_failure("format-match", "invalid-payload"))?;
        if !sdp_payload_codec_available(offer, payload_type) {
            continue;
        }
        if is_auxiliary_payload(offer, payload_type) {
            auxiliary.push(format);
        } else {
            let rank = match policy {
                Some(policy) => {
                    let Ok((codec, _, _)) =
                        negotiated_audio_shape_from_sdp(offer, payload_type, false)
                    else {
                        continue;
                    };
                    let Some(rank) = policy.iter().position(|allowed| allowed == &codec) else {
                        continue;
                    };
                    rank
                }
                None => 0,
            };
            if primary.is_none() || rank < primary_rank {
                primary = Some(format);
                primary_rank = rank;
            }
        }
    }

    let primary = primary.ok_or_else(|| bounded_sdp_failure("format-match", "no-primary"))?;
    // M5: one telephone-event mapping is answered: the one at the chosen
    // codec's clock rate (a browser offers 48000 and 8000 next to Opus and
    // G.711), or the offer's first when none matches.
    let audio_clock_rate = primary
        .parse::<u8>()
        .ok()
        .and_then(|pt| negotiated_audio_shape_from_sdp(offer, pt, false).ok())
        .map_or(8_000, |(_, clock_rate, _)| clock_rate);
    let telephone_event =
        select_telephone_event(offer, &auxiliary, audio_clock_rate).map(|te| te.payload_type);
    auxiliary.retain(|format| {
        format.parse::<u8>().is_ok_and(|pt| {
            telephone_event_rate(offer, pt).is_none() || Some(pt) == telephone_event
        })
    });
    let mut answer = Vec::with_capacity(1 + auxiliary.len());
    answer.push(primary);
    answer.extend(auxiliary);
    Ok(answer)
}

#[cfg(test)]
mod sdp_format_tests {
    //! Byte-fixture regression tests for the format-strings →
    //! `SdpBuilder` refactor (Step 2B.1, decision D11). Builds the same
    //! SDP via the typed builder and asserts byte-identical output to
    //! what the previous `format!` block would have produced.
    //!
    //! When the SRTP offer landing in 2B.2 changes the m= transport to
    //! `RTP/SAVP` and adds `a=crypto:` lines, these tests will need a
    //! second fixture for that case.

    use super::*;

    #[test]
    fn inbound_trunk_policies_are_isolated_and_order_the_offered_intersection() {
        let offer = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16000, "RTP/AVP")
            .formats(&["0", "8", "101"])
            .rtpmap("0", "PCMU/8000")
            .rtpmap("8", "PCMA/8000")
            .rtpmap("101", "telephone-event/8000")
            .done()
            .build()
            .unwrap();
        let alaw_first = vec!["PCMA".into(), "PCMU".into()];
        let ulaw_only = vec!["PCMU".into()];
        let answer = |policy: &[String]| {
            compute_answer_formats_with_policy(
                &offer,
                &[0, 8, 101],
                true,
                false,
                false,
                Some(policy),
            )
            .unwrap()
        };
        assert_eq!(answer(&alaw_first), vec!["8", "101"]);
        assert_eq!(answer(&ulaw_only), vec!["0", "101"]);
        assert_eq!(answer(&alaw_first), vec!["8", "101"]);
        assert!(compute_answer_formats_with_policy(
            &offer,
            &[0, 8, 101],
            true,
            false,
            false,
            Some(&["opus".into()])
        )
        .is_err());
        // Codec policy cannot relax the existing requirement for encrypted media.
        assert!(compute_answer_formats_with_policy(
            &offer,
            &[0, 8, 101],
            true,
            true,
            true,
            Some(&alaw_first)
        )
        .is_err());
        assert_eq!(
            compute_answer_formats(&offer, &[0, 8, 101], true, false, false).unwrap(),
            vec!["0", "101"]
        );
    }

    #[cfg(feature = "opus")]
    #[test]
    fn inbound_trunk_policy_keeps_remote_dynamic_payload_identity() {
        let offer = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16000, "RTP/AVP")
            .formats(&["0", "96", "101"])
            .rtpmap("0", "PCMU/8000")
            .rtpmap("96", "opus/48000/2")
            .rtpmap("101", "telephone-event/8000")
            .done()
            .build()
            .unwrap();
        let formats = compute_answer_formats_with_policy(
            &offer,
            &[111, 0, 101],
            true,
            false,
            false,
            Some(&["opus".into(), "PCMU".into()]),
        )
        .unwrap();
        assert_eq!(formats, vec!["96", "101"]);
    }

    /// What a browser offers: Opus with `telephone-event/48000` on 110,
    /// G.711 with `telephone-event/8000` on 126.
    fn browser_audio_offer() -> SdpSession {
        SdpBuilder::new("Session")
            .origin("-", "0", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(9, "RTP/AVP")
            .formats(&["111", "0", "8", "110", "126"])
            .rtpmap("111", "opus/48000/2")
            .rtpmap("0", "PCMU/8000")
            .rtpmap("8", "PCMA/8000")
            .rtpmap("110", "telephone-event/48000")
            .rtpmap("126", "telephone-event/8000")
            .done()
            .build()
            .unwrap()
    }

    /// M5: the event clock follows the audio codec (RFC 4733 2.1). A
    /// browser's offer answered with Opus keeps `telephone-event/48000`;
    /// answered with G.711 it keeps `telephone-event/8000`.
    #[test]
    fn m5_the_answered_telephone_event_matches_the_audio_clock() {
        let offer = browser_audio_offer();
        if cfg!(feature = "opus") {
            let formats =
                compute_answer_formats(&offer, &[111, 0, 8, 101], true, false, false).unwrap();
            assert_eq!(formats, vec!["111", "110"]);
            assert_eq!(
                select_telephone_event(&offer, &formats, 48_000),
                Some(rvoip_rtp_core::transport::TelephoneEventFormat {
                    payload_type: 110,
                    clock_rate: 48_000
                })
            );
        }
        let formats = compute_answer_formats(&offer, &[0, 8, 101], true, false, false).unwrap();
        assert_eq!(formats, vec!["0", "126"]);
        assert_eq!(
            select_telephone_event(&offer, &formats, 8_000),
            Some(rvoip_rtp_core::transport::TelephoneEventFormat {
                payload_type: 126,
                clock_rate: 8_000
            })
        );
        assert_eq!(
            answer_rtpmap_for_pt(&offer, 126).as_deref(),
            Some("telephone-event/8000")
        );
        assert_eq!(
            answer_rtpmap_for_pt(&offer, 110).as_deref(),
            Some("telephone-event/48000")
        );
        // The fmtp follows the mapping, not the number.
        assert_eq!(
            answer_fmtp_for_pt(&offer, 126, false).as_deref(),
            Some("0-15")
        );
        assert_eq!(
            answer_fmtp_for_pt(&offer, 110, false).as_deref(),
            Some("0-15")
        );
    }

    /// M5: a peer that maps events only at another rate than its audio
    /// (Opus with `telephone-event/8000`) still gets them, on its clock; a
    /// peer that offers none gets none, which the application can see.
    #[test]
    fn m5_a_lone_or_missing_telephone_event_mapping_is_reported_as_it_is() {
        let build = |formats: &[&str], with_event: bool| {
            let mut media = SdpBuilder::new("Session")
                .origin("-", "0", "0", "IN", "IP4", "127.0.0.1")
                .connection("IN", "IP4", "127.0.0.1")
                .time("0", "0")
                .media_audio(9, "RTP/AVP")
                .formats(formats)
                .rtpmap("0", "PCMU/8000")
                .rtpmap("96", "opus/48000/2");
            if with_event {
                media = media.rtpmap("100", "telephone-event/8000");
            }
            media.done().build().unwrap()
        };
        if cfg!(feature = "opus") {
            let offer = build(&["96", "100"], true);
            let formats =
                compute_answer_formats(&offer, &[111, 0, 101], true, false, false).unwrap();
            assert_eq!(formats, vec!["96", "100"]);
            assert_eq!(
                select_telephone_event(&offer, &formats, 48_000),
                Some(rvoip_rtp_core::transport::TelephoneEventFormat {
                    payload_type: 100,
                    clock_rate: 8_000
                })
            );
        }
        let offer = build(&["0"], false);
        let formats = compute_answer_formats(&offer, &[0, 8, 101], true, false, false).unwrap();
        assert_eq!(formats, vec!["0"]);
        assert_eq!(select_telephone_event(&offer, &formats, 8_000), None);
        // Payload type 101 listed without a telephone-event rtpmap is not one.
        let unmapped = build(&["0", "101"], false);
        let formats = compute_answer_formats(&unmapped, &[0, 8, 101], true, false, false).unwrap();
        assert_eq!(formats, vec!["0"]);
    }

    /// M5: our own number for telephone-event may be the peer's number for
    /// a codec. The rtpmap decides.
    #[cfg(feature = "opus")]
    #[test]
    fn m5_payload_type_101_can_be_the_peers_opus() {
        let offer = SdpBuilder::new("Session")
            .origin("-", "0", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(9, "RTP/AVP")
            .formats(&["101", "97"])
            .rtpmap("101", "opus/48000/2")
            .rtpmap("97", "telephone-event/48000")
            .done()
            .build()
            .unwrap();
        let formats = compute_answer_formats(&offer, &[111, 0, 101], true, false, false).unwrap();
        assert_eq!(formats, vec!["101", "97"]);
        assert_eq!(select_primary_audio_payload(&offer, &formats), Some(101));
        assert_eq!(answer_fmtp_for_pt(&offer, 101, false), None);
        // Without Opus in our own list, 101 is not acceptable as a codec.
        assert!(compute_answer_formats(&offer, &[0, 101], true, false, false).is_err());
    }

    /// M5: as the offerer, the answer's kept mapping decides, at the audio
    /// clock: an Opus answer selects our `telephone-event/48000` (110), a
    /// G.711 answer our `telephone-event/8000` (101), an answer without
    /// telephone-event none.
    #[test]
    fn m5_the_offerer_reads_the_mapping_from_the_answer() {
        let ours = |formats: &[&str]| {
            SdpBuilder::new("Session")
                .origin("-", "0", "0", "IN", "IP4", "127.0.0.1")
                .connection("IN", "IP4", "127.0.0.1")
                .time("0", "0")
                .media_audio(9, "RTP/AVP")
                .formats(formats)
                .rtpmap("111", "opus/48000/2")
                .rtpmap("0", "PCMU/8000")
                .rtpmap("101", "telephone-event/8000")
                .rtpmap("110", "telephone-event/48000")
                .done()
                .build()
                .unwrap()
        };
        let offer = ours(&["111", "0", "101", "110"]);
        let event = |payload_type, clock_rate| {
            Some(rvoip_rtp_core::transport::TelephoneEventFormat {
                payload_type,
                clock_rate,
            })
        };
        assert_eq!(
            answered_telephone_event(&offer, &ours(&["111", "110", "101"]), 48_000),
            event(110, 48_000)
        );
        assert_eq!(
            answered_telephone_event(&offer, &ours(&["0", "101"]), 8_000),
            event(101, 8_000)
        );
        // An Opus answer that kept only the 8 kHz mapping uses that one.
        assert_eq!(
            answered_telephone_event(&offer, &ours(&["111", "101"]), 48_000),
            event(101, 8_000)
        );
        assert_eq!(answered_telephone_event(&offer, &ours(&["0"]), 8_000), None);
        // A mapping the offer did not list is not ours to use.
        let narrow_offer = ours(&["0", "101"]);
        assert_eq!(
            answered_telephone_event(&narrow_offer, &ours(&["0", "110"]), 8_000),
            None
        );
    }

    /// M5: a re-offer keeps the telephone-event number the peer chose, and
    /// our own numbers otherwise.
    #[test]
    fn m5_a_reoffer_keeps_the_peers_telephone_event_number() {
        let event = |payload_type, clock_rate| {
            Some(rvoip_rtp_core::transport::TelephoneEventFormat {
                payload_type,
                clock_rate,
            })
        };
        assert_eq!(
            offer_formats_keeping_telephone_event(vec![0, 8, 101], event(96, 8_000)),
            (vec![0, 8, 96], event(96, 8_000))
        );
        assert_eq!(
            offer_formats_keeping_telephone_event(vec![111, 0, 101, 110], event(126, 48_000)),
            (vec![111, 0, 126], event(126, 48_000))
        );
        // Our own mappings, a leg with none, and an offer without
        // telephone-event are left as they are.
        assert_eq!(
            offer_formats_keeping_telephone_event(vec![0, 8, 101], event(101, 8_000)),
            (vec![0, 8, 101], None)
        );
        assert_eq!(
            offer_formats_keeping_telephone_event(vec![0, 8, 101], None),
            (vec![0, 8, 101], None)
        );
        assert_eq!(
            offer_formats_keeping_telephone_event(vec![0, 8], event(96, 8_000)),
            (vec![0, 8], None)
        );
        // The peer's number is a codec in this offer: no telephone-event.
        assert_eq!(
            offer_formats_keeping_telephone_event(vec![111, 0, 101], event(111, 8_000)),
            (vec![111, 0], None)
        );
    }

    /// M5: telephone-event is a dynamic payload: the offer picks its number
    /// and the answer uses that number, whatever it is.
    #[test]
    fn m5_telephone_event_is_answered_on_the_offered_payload_type() {
        for payload_type in ["96", "100", "126"] {
            let offer = SdpBuilder::new("Session")
                .origin("-", "0", "0", "IN", "IP4", "127.0.0.1")
                .connection("IN", "IP4", "127.0.0.1")
                .time("0", "0")
                .media_audio(9, "RTP/AVP")
                .formats(&["0", "8", payload_type])
                .rtpmap("0", "PCMU/8000")
                .rtpmap("8", "PCMA/8000")
                .rtpmap(payload_type, "telephone-event/8000")
                .fmtp(payload_type, "0-16")
                .done()
                .build()
                .unwrap();
            for strict in [true, false] {
                assert_eq!(
                    compute_answer_formats(&offer, &[0, 8, 101], strict, false, false).unwrap(),
                    vec!["0", payload_type],
                    "telephone-event offered on {payload_type} was not answered on it"
                );
            }
            // An endpoint that does not do telephone-event does not answer it.
            assert_eq!(
                compute_answer_formats(&offer, &[0, 8], true, false, false).unwrap(),
                vec!["0"]
            );
        }
    }

    #[test]
    fn inbound_trunk_policy_persists_for_local_reoffers() {
        assert_eq!(
            apply_inbound_offer_policy(vec![0, 8, 111, 101], Some(&["PCMA".into()])).unwrap(),
            vec![8, 101]
        );
        assert!(apply_inbound_offer_policy(vec![0, 101], Some(&["PCMA".into()])).is_err());
        assert_eq!(
            apply_inbound_offer_policy(vec![0, 8, 101], None).unwrap(),
            vec![0, 8, 101]
        );
    }

    #[cfg(feature = "amr-wb")]
    #[test]
    fn inbound_trunk_policy_matches_amr_by_mapping_not_local_payload_number() {
        let offer = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16000, "RTP/AVP")
            .formats(&["0", "111", "101"])
            .rtpmap("0", "PCMU/8000")
            .rtpmap("111", "AMR-WB/16000")
            .fmtp("111", "octet-align=1")
            .rtpmap("101", "telephone-event/8000")
            .done()
            .build()
            .unwrap();
        assert_eq!(
            compute_answer_formats_with_policy(
                &offer,
                &[0, 111, AMR_WB_OA_PT, 101],
                true,
                false,
                false,
                Some(&["AMR-WB".into(), "PCMU".into()])
            )
            .unwrap(),
            vec!["111", "101"]
        );
        assert!(compute_answer_formats_with_policy(
            &offer,
            &[0, 111, AMR_WB_OA_PT, 101],
            true,
            false,
            false,
            Some(&["opus".into()])
        )
        .is_err());
    }

    #[cfg(feature = "dtls-srtp")]
    #[test]
    fn dtls_profile_projection_rejects_unknown_profiles_instead_of_misreporting_them() {
        use rvoip_rtp_core::srtp::{
            SrtpAuthenticationAlgorithm, SrtpCryptoSuite, SrtpEncryptionAlgorithm,
            SRTP_AES128_CM_SHA1_80,
        };

        assert_eq!(
            dtls_profile_to_crypto_suite(&SRTP_AES128_CM_SHA1_80).unwrap(),
            CryptoSuite::AesCm128HmacSha1_80
        );
        let unsupported = SrtpCryptoSuite {
            encryption: SrtpEncryptionAlgorithm::AesF8,
            authentication: SrtpAuthenticationAlgorithm::HmacSha1_80,
            key_length: 16,
            tag_length: 10,
        };
        assert!(dtls_profile_to_crypto_suite(&unsupported).is_err());
    }

    #[cfg(feature = "dtls-srtp")]
    #[test]
    fn dtls_profile_offer_uses_the_configured_suites_in_order() {
        use rvoip_rtp_core::dtls_srtp::SrtpProtectionProfile;

        let profiles = dtls_protection_profiles(&[
            CryptoSuite::AesCm128HmacSha1_32,
            CryptoSuite::AesCm128HmacSha1_80,
        ])
        .expect("supported DTLS-SRTP profiles");

        assert_eq!(
            profiles,
            vec![
                SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_32,
                SrtpProtectionProfile::Srtp_Aes128_Cm_Hmac_Sha1_80,
            ]
        );
    }

    fn build_srtp_answer(attr: Option<CryptoAttribute>) -> String {
        let mut media = SdpBuilder::new("Session")
            .origin("-", "answer", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(
                18_000,
                if attr.is_some() {
                    "RTP/SAVP"
                } else {
                    "RTP/AVP"
                },
            )
            .formats(&["0"])
            .rtpmap("0", "PCMU/8000");
        if let Some(attr) = attr {
            media = media.crypto_attribute(attr);
        }
        media.done().build().expect("answer builds").to_string()
    }

    #[tokio::test]
    async fn legacy_bridge_facades_never_report_false_success() {
        use crate::session_store::SessionStore;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::{IpAddr, Ipv4Addr};

        let adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_000,
            16_100,
        );
        let first = SessionId::new();
        let second = SessionId::new();

        assert!(matches!(
            adapter.create_bridge(&first, &second).await,
            Err(SessionError::InvalidTransition(_))
        ));
        assert!(matches!(
            adapter.destroy_bridge(&first).await,
            Err(SessionError::InvalidTransition(_))
        ));
    }

    #[tokio::test]
    async fn unsupported_media_facades_never_report_false_success() {
        use crate::session_store::SessionStore;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::{IpAddr, Ipv4Addr};

        let adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_000,
            16_100,
        );
        let media_id = crate::types::MediaSessionId::new_v4();

        assert!(adapter.create_media_session().await.is_err());
        assert!(adapter.stop_media_session(media_id.clone()).await.is_err());
        assert!(adapter
            .start_recording_media(media_id.clone())
            .await
            .is_err());
        assert!(adapter
            .stop_recording_media(media_id.clone())
            .await
            .is_err());
        assert!(adapter.create_audio_mixer().await.is_err());
        assert!(adapter
            .redirect_to_mixer(media_id.clone(), media_id.clone())
            .await
            .is_err());
        assert!(adapter
            .remove_from_mixer(media_id.clone(), media_id.clone())
            .await
            .is_err());
        assert!(adapter.destroy_mixer(media_id).await.is_err());
        assert!(adapter
            .set_conference_recording_enabled(true)
            .await
            .is_err());

        let source = include_str!("media_adapter.rs");
        for (left, right) in [
            ("Recording started", " at:"),
            ("Recording", " stopped"),
            ("For now, we'll generate", " a simple recording ID"),
            ("For now, return", " a mock status"),
            ("For now, just return", " Ok"),
            ("audio_mixers: Arc", "<DashMap"),
        ] {
            let retired = format!("{left}{right}");
            assert!(
                !source.contains(&retired),
                "retired facade remains: {retired}"
            );
        }
    }

    #[tokio::test]
    async fn signaling_only_hold_and_resume_sdp_need_no_media_allocation() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::{IpAddr, Ipv4Addr};

        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("signaling-only-hold-resume".to_string());
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create signaling-only session");

        let mut adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            store,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_000,
            16_100,
        );
        adapter.set_media_mode(MediaMode::SignalingOnly { sdp_rtp_port: 9 });

        let hold = adapter
            .create_hold_sdp_for_session(&session_id)
            .await
            .expect("signaling-only hold SDP");
        let resume = adapter
            .create_active_sdp_for_session(&session_id)
            .await
            .expect("signaling-only resume SDP");

        assert!(hold.contains("m=audio 9 RTP/AVP"), "{hold}");
        assert!(hold.contains("a=sendonly"), "{hold}");
        assert!(resume.contains("m=audio 9 RTP/AVP"), "{resume}");
        assert!(resume.contains("a=sendrecv"), "{resume}");
        assert!(adapter.media_sessions.is_empty());
        assert!(adapter.media_resources.is_empty());
    }

    #[tokio::test]
    async fn per_session_offer_codecs_are_one_shot_and_cannot_bleed() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::{IpAddr, Ipv4Addr};

        let store = Arc::new(SessionStore::new());
        let pcmu = SessionId("codec-override-pcmu".to_string());
        let pcma = SessionId("codec-override-pcma".to_string());
        let baseline = SessionId("codec-override-baseline".to_string());
        for session_id in [&pcmu, &pcma, &baseline] {
            store
                .create_session(session_id.clone(), Role::UAC, false)
                .await
                .expect("create codec-override session");
        }

        let mut adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            Arc::clone(&store),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_000,
            16_100,
        );
        adapter.set_media_mode(MediaMode::SignalingOnly { sdp_rtp_port: 9 });

        let (pcmu_offer, pcma_offer) = tokio::join!(
            adapter.generate_local_sdp_offer_for_codecs(
                &pcmu,
                crate::types::MediaDirection::SendRecv,
                &[0, 101],
            ),
            adapter.generate_local_sdp_offer_for_codecs(
                &pcma,
                crate::types::MediaDirection::SendRecv,
                &[8, 101],
            ),
        );
        let pcmu_offer = pcmu_offer.expect("PCMU one-shot offer");
        let pcma_offer = pcma_offer.expect("PCMA one-shot offer");
        assert!(pcmu_offer.contains("m=audio 9 RTP/AVP 0 101\r\n"));
        assert!(!pcmu_offer.contains("PCMA/8000"));
        assert!(pcma_offer.contains("m=audio 9 RTP/AVP 8 101\r\n"));
        assert!(!pcma_offer.contains("PCMU/8000"));

        let baseline_offer = adapter
            .generate_local_sdp_offer(&baseline, crate::types::MediaDirection::SendRecv)
            .await
            .expect("adapter-wide baseline offer");
        assert!(baseline_offer.contains("m=audio 9 RTP/AVP 0 8 101\r\n"));
        for session_id in [&pcmu, &pcma] {
            assert!(
                store
                    .get_session(session_id)
                    .await
                    .expect("read codec-override session")
                    .negotiated_config
                    .is_none(),
                "rendering a rejected/unanswered offer must not replace stable negotiated media"
            );
        }
    }

    #[tokio::test]
    async fn required_rtcp_mux_negotiates_and_refuses_separate_port_peers() {
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        let mut adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            "127.0.0.1".parse().unwrap(),
            16000,
            16100,
        );
        adapter.set_media_mode(MediaMode::SignalingOnly { sdp_rtp_port: 9 });
        let mut uac = SessionState::new(SessionId("rtcp-mux-uac".into()), Role::UAC);
        adapter.set_offer_rtcp_mux(false);
        let legacy = adapter
            .generate_local_sdp_offer_lane_owned(&mut uac, crate::types::MediaDirection::SendRecv)
            .await
            .unwrap();
        assert!(!audio_rtcp_mux(&legacy.parse().unwrap()));
        adapter.set_rtcp_mux_required(true);
        let offer = adapter
            .generate_local_sdp_offer_lane_owned(&mut uac, crate::types::MediaDirection::SendRecv)
            .await
            .unwrap();
        assert!(audio_rtcp_mux(&offer.parse().unwrap()));
        assert!(offer.contains("a=rtcp-mux-only\r\n"));
        uac.local_sdp = Some(offer.clone());
        let separate = build_answer("peer", "127.0.0.1", 18000);
        assert!(adapter
            .negotiate_sdp_as_uac_lane_owned(&mut uac, &separate)
            .await
            .is_err());
        assert!(adapter.staged_media_negotiations.is_empty());
        assert_eq!(uac.local_sdp.as_deref(), Some(offer.as_str()));
        let mut uas = SessionState::new(SessionId("rtcp-mux-uas".into()), Role::UAS);
        assert!(adapter
            .negotiate_sdp_as_uas_lane_owned(&mut uas, &separate)
            .await
            .is_err());
        // A compatible peer echoes mux even when its own default is permissive.
        adapter.set_rtcp_mux_required(false);
        let (answer, _) = adapter
            .negotiate_sdp_as_uas_lane_owned(&mut uas, &offer)
            .await
            .unwrap();
        assert!(audio_rtcp_mux(&answer.parse().unwrap()));
        adapter.set_rtcp_mux_required(true);
        adapter
            .negotiate_sdp_as_uac_lane_owned(&mut uac, &answer)
            .await
            .unwrap();
    }

    /// Bind a peer RTP socket whose RTP port + 1 is also free, so a test can
    /// prove nothing reaches a legacy (RFC 3550 port-pair) RTCP port either.
    async fn bind_peer_port_pair() -> (tokio::net::UdpSocket, tokio::net::UdpSocket) {
        for _ in 0..64 {
            let rtp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let rtp_port = rtp.local_addr().unwrap().port();
            let Some(rtcp_port) = rtp_port.checked_add(1) else {
                continue;
            };
            if let Ok(rtcp) = tokio::net::UdpSocket::bind(("127.0.0.1", rtcp_port)).await {
                return (rtp, rtcp);
            }
        }
        panic!("no free RTP/RTCP port pair on loopback");
    }

    /// True when an RTCP packet (PT 200-204) reaches `peer` within `window`.
    async fn rtcp_arrives(peer: &tokio::net::UdpSocket, window: Duration) -> bool {
        let mut bytes = [0u8; 2048];
        tokio::time::timeout(window, async {
            loop {
                let (n, _) = peer.recv_from(&mut bytes).await.expect("peer receive");
                if n >= 2 && (200..=204).contains(&bytes[1]) {
                    return;
                }
            }
        })
        .await
        .is_ok()
    }

    /// What a peer observed of one call's RTCP, on its RTP port and on the
    /// RTP port + 1 a non-mux RFC 3550 peer would listen on.
    struct RtcpObservation {
        offer: String,
        reports_on_rtp_port: bool,
        rtcp_on_rtp_port_plus_one: bool,
        bye_on_rtp_port: bool,
    }

    /// Run one real-media UAC call: generate the local offer, take the
    /// peer's answer (with or without `a=rtcp-mux`), commit it, watch the
    /// peer's sockets across several report intervals and through teardown.
    async fn observe_uac_rtcp(
        case: &str,
        port_base: u16,
        configure: impl FnOnce(&mut MediaAdapter),
        answer_mux: bool,
    ) -> RtcpObservation {
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let controller = Arc::new(MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId(format!("uac-rtcp-{case}"));
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create exact session");
        let mut adapter = MediaAdapter::new(
            controller,
            Arc::clone(&store),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port_base,
            port_base + 90,
        );
        configure(&mut adapter);
        let dialog_id = adapter
            .create_session(&session_id)
            .await
            .expect("create managed media");
        let handle = store
            .lifecycle_handle(&session_id)
            .expect("exact lifecycle handle");
        let mut working = store
            .get_session_exact(&handle)
            .await
            .expect("load exact session");
        working.media_session_id = Some(dialog_id);
        working.media_session_ready = true;
        working.local_media_direction = crate::types::MediaDirection::SendRecv;
        let offer = adapter
            .generate_local_sdp_offer_lane_owned(
                &mut working,
                crate::types::MediaDirection::SendRecv,
            )
            .await
            .expect("local offer");
        working.local_sdp = Some(offer.clone());

        let (peer_rtp, peer_rtcp) = bind_peer_port_pair().await;
        let mut answer = build_answer("peer", "127.0.0.1", peer_rtp.local_addr().unwrap().port());
        if answer_mux {
            answer.push_str("a=rtcp-mux\r\n");
        }
        adapter
            .negotiate_sdp_as_uac_lane_owned(&mut working, &answer)
            .await
            .expect("answer negotiates");
        adapter
            .commit_staged_media_negotiation_lane_owned(&mut working)
            .await
            .expect("commit negotiated media");

        // Reports run on a 1 s floor; 3.5 s spans several intervals.
        let (reports_on_rtp_port, during_call_plus_one) = tokio::join!(
            rtcp_arrives(&peer_rtp, Duration::from_millis(3_500)),
            rtcp_arrives(&peer_rtcp, Duration::from_millis(3_500)),
        );
        // Drain anything queued so the teardown window sees only the BYE.
        let mut drain = [0u8; 2048];
        while peer_rtp.try_recv_from(&mut drain).is_ok() {}
        adapter
            .cleanup_session(&session_id)
            .await
            .expect("cleanup managed media");
        let (bye_on_rtp_port, teardown_plus_one) = tokio::join!(
            rtcp_arrives(&peer_rtp, Duration::from_millis(750)),
            rtcp_arrives(&peer_rtcp, Duration::from_millis(750)),
        );
        RtcpObservation {
            offer,
            reports_on_rtp_port,
            rtcp_on_rtp_port_plus_one: during_call_plus_one || teardown_plus_one,
            bye_on_rtp_port,
        }
    }

    #[tokio::test]
    async fn default_offer_carries_rtcp_mux_and_periodic_rtcp_reaches_a_muxing_peer() {
        let seen = observe_uac_rtcp("default-mux", 17_400, |_| {}, true).await;
        assert!(
            audio_rtcp_mux(&seen.offer.parse().unwrap()),
            "the default offer must carry a=rtcp-mux:\n{}",
            seen.offer
        );
        assert!(
            seen.reports_on_rtp_port,
            "periodic RTCP must reach the RTP port of a peer that answered a=rtcp-mux"
        );
        assert!(
            seen.bye_on_rtp_port,
            "teardown sends RTCP BYE to a muxing peer"
        );
        assert!(!seen.rtcp_on_rtp_port_plus_one);
    }

    #[tokio::test]
    async fn default_offer_sends_no_rtcp_anywhere_when_the_answer_declines_mux() {
        let seen = observe_uac_rtcp("default-plain", 17_500, |_| {}, false).await;
        assert!(audio_rtcp_mux(&seen.offer.parse().unwrap()));
        // RFC 5761 §5.1.1: the answer declined, so no RTCP on the RTP port,
        // and the single-socket stack has no RTCP port to send from either.
        assert!(
            !seen.reports_on_rtp_port,
            "periodic RTCP reached a non-mux peer"
        );
        assert!(!seen.bye_on_rtp_port, "RTCP BYE reached a non-mux peer");
        assert!(
            !seen.rtcp_on_rtp_port_plus_one,
            "RTCP reached the peer's RTP port + 1"
        );
    }

    #[tokio::test]
    async fn rtcp_mux_opt_out_restores_the_plain_offer_and_sends_no_rtcp() {
        // Even a peer that wrongly echoes a=rtcp-mux gets none: mux needs
        // both sides (RFC 5761 §5.1.1).
        let seen = observe_uac_rtcp(
            "opt-out",
            17_600,
            |adapter| adapter.set_offer_rtcp_mux(false),
            true,
        )
        .await;
        assert!(
            !audio_rtcp_mux(&seen.offer.parse().unwrap()),
            "offer_rtcp_mux = false must omit a=rtcp-mux:\n{}",
            seen.offer
        );
        assert!(!seen.reports_on_rtp_port);
        assert!(!seen.bye_on_rtp_port);
        assert!(!seen.rtcp_on_rtp_port_plus_one);
    }

    #[tokio::test]
    async fn required_rtcp_mux_offer_still_carries_mux_only_and_reports_flow() {
        // Strict mode wins over the opt-out.
        let seen = observe_uac_rtcp(
            "required",
            17_700,
            |adapter| {
                adapter.set_offer_rtcp_mux(false);
                adapter.set_rtcp_mux_required(true);
            },
            true,
        )
        .await;
        assert!(audio_rtcp_mux(&seen.offer.parse().unwrap()));
        assert!(seen.offer.contains("a=rtcp-mux-only\r\n"), "{}", seen.offer);
        assert!(seen.reports_on_rtp_port);
        assert!(!seen.rtcp_on_rtp_port_plus_one);
    }

    #[tokio::test]
    async fn every_offer_path_carries_rtcp_mux_by_default_without_a_fallback_rtcp_port() {
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;

        let mut adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            "127.0.0.1".parse().unwrap(),
            16000,
            16100,
        );
        adapter.set_media_mode(MediaMode::SignalingOnly { sdp_rtp_port: 9 });
        let mut uac = SessionState::new(SessionId("default-offer-mux".into()), Role::UAC);
        let mut offers = Vec::new();
        for direction in [
            crate::types::MediaDirection::SendRecv,
            crate::types::MediaDirection::SendOnly,
            crate::types::MediaDirection::RecvOnly,
            crate::types::MediaDirection::Inactive,
        ] {
            offers.push(
                adapter
                    .generate_local_sdp_offer_lane_owned(&mut uac, direction)
                    .await
                    .expect("signaling-only offer"),
            );
        }
        offers.push(
            adapter
                .create_hold_sdp()
                .await
                .expect("fallback hold offer"),
        );
        offers.push(
            adapter
                .create_active_sdp()
                .await
                .expect("fallback active offer"),
        );
        for offer in &offers {
            assert!(audio_rtcp_mux(&offer.parse().unwrap()), "{offer}");
            assert_eq!(offer.matches("a=rtcp-mux\r\n").count(), 1, "{offer}");
            // Plain offer: no RFC 8858 mux-only, no RFC 3605 fallback port.
            assert!(!offer.contains("a=rtcp-mux-only"), "{offer}");
            assert!(!offer.contains("a=rtcp:"), "{offer}");
        }

        adapter.set_offer_rtcp_mux(false);
        let plain = adapter
            .generate_local_sdp_offer_lane_owned(&mut uac, crate::types::MediaDirection::SendRecv)
            .await
            .unwrap();
        assert!(!plain.contains("a=rtcp"), "{plain}");
        let fallback = adapter.create_hold_sdp().await.unwrap();
        assert!(!fallback.contains("a=rtcp"), "{fallback}");
    }

    /// One managed-media call for the separate-port RTCP tests: an adapter
    /// over a controller with its own port range, an exact session, and a
    /// created media session whose report interval is shortened.
    struct NonMuxCall {
        adapter: MediaAdapter,
        controller: Arc<rvoip_media_core::relay::controller::MediaSessionController>,
        session_id: SessionId,
        working: SessionState,
        dialog_id: DialogId,
    }

    async fn non_mux_call(
        case: &str,
        role: crate::state_table::types::Role,
        port_base: u16,
        remote_offer: Option<&str>,
        configure: impl FnOnce(&mut MediaAdapter),
    ) -> NonMuxCall {
        non_mux_call_with(case, role, port_base, remote_offer, false, configure).await
    }

    /// [`non_mux_call`] for a session whose per-call plain-RTP flag
    /// (`with_plain_rtp`) is `plain_rtp_offer`.
    async fn non_mux_call_with(
        case: &str,
        role: crate::state_table::types::Role,
        port_base: u16,
        remote_offer: Option<&str>,
        plain_rtp_offer: bool,
        configure: impl FnOnce(&mut MediaAdapter),
    ) -> NonMuxCall {
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let controller = Arc::new(MediaSessionController::with_port_range(
            port_base,
            port_base + 99,
        ));
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId(format!("non-mux-{case}"));
        store
            .create_session(session_id.clone(), role, false)
            .await
            .expect("create exact session");
        let mut adapter = MediaAdapter::new(
            Arc::clone(&controller),
            Arc::clone(&store),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port_base,
            port_base + 99,
        );
        configure(&mut adapter);
        let dialog_id = adapter
            .create_session_for_offer(&session_id, remote_offer, plain_rtp_offer)
            .await
            .expect("create managed media");
        let handle = store
            .lifecycle_handle(&session_id)
            .expect("exact lifecycle handle");
        let mut working = store
            .get_session_exact(&handle)
            .await
            .expect("load exact session");
        working.media_session_id = Some(dialog_id.clone());
        working.plain_rtp_offer = plain_rtp_offer;
        working.media_session_ready = true;
        working.local_media_direction = crate::types::MediaDirection::SendRecv;
        {
            let rtp = controller.get_rtp_session(&dialog_id).await.unwrap();
            let mut rtp = rtp.lock().await;
            // RFC 3550 reduced minimum at 2 Mbit/s: a report every ~0.2 s.
            rtp.set_bandwidth(2_000_000);
            rtp.set_rtcp_reduced_minimum(true);
        }
        NonMuxCall {
            adapter,
            controller,
            session_id,
            working,
            dialog_id,
        }
    }

    impl NonMuxCall {
        async fn offer(&mut self) -> String {
            let offer = self
                .adapter
                .generate_local_sdp_offer_lane_owned(
                    &mut self.working,
                    crate::types::MediaDirection::SendRecv,
                )
                .await
                .expect("local offer");
            self.working.local_sdp = Some(offer.clone());
            offer
        }

        async fn accept_answer(&mut self, answer: &str) {
            self.adapter
                .negotiate_sdp_as_uac_lane_owned(&mut self.working, answer)
                .await
                .expect("answer negotiates");
            self.adapter
                .commit_staged_media_negotiation_lane_owned(&mut self.working)
                .await
                .expect("commit negotiated media");
        }

        async fn info(&self) -> rvoip_media_core::relay::controller::MediaSessionInfo {
            self.controller
                .get_session_info(&self.dialog_id)
                .await
                .expect("media session")
        }

        async fn stats(&self) -> rvoip_rtp_core::session::RtpSessionStats {
            let rtp = self
                .controller
                .get_rtp_session(&self.dialog_id)
                .await
                .unwrap();
            let stats = rtp.lock().await.get_stats();
            stats
        }

        async fn hang_up(self) {
            self.adapter
                .cleanup_session(&self.session_id)
                .await
                .expect("cleanup managed media");
            assert_eq!(
                self.controller.allocated_port_count().await,
                0,
                "a port outlived the call"
            );
        }
    }

    /// The m=audio port and the `a=rtcp:` port of an SDP body, if any.
    fn sdp_ports(sdp: &str) -> (u16, Option<u16>) {
        let parsed = SdpSession::from_str(sdp).expect("valid SDP");
        let audio = parsed
            .media_descriptions
            .iter()
            .find(|m| m.media == "audio")
            .expect("audio stream");
        let rtcp = audio_rtcp_address(&parsed, IpAddr::from([127, 0, 0, 1])).map(|a| a.port());
        (audio.port, rtcp)
    }

    /// Receive compound RTCP on `socket` until `accept` holds or `window`
    /// ends. Returns the matching packet and its source.
    async fn recv_rtcp_until(
        socket: &tokio::net::UdpSocket,
        window: Duration,
        accept: impl Fn(&rvoip_rtp_core::packet::rtcp::RtcpCompoundPacket) -> bool,
    ) -> Option<(rvoip_rtp_core::packet::rtcp::RtcpCompoundPacket, SocketAddr)> {
        let mut bytes = [0u8; 2048];
        tokio::time::timeout(window, async {
            loop {
                let (n, source) = socket.recv_from(&mut bytes).await.expect("peer receive");
                if let Ok(packet) =
                    rvoip_rtp_core::packet::rtcp::RtcpCompoundPacket::parse(&bytes[..n])
                {
                    if accept(&packet) {
                        return (packet, source);
                    }
                }
            }
        })
        .await
        .ok()
    }

    fn report_ssrc(packet: &rvoip_rtp_core::packet::rtcp::RtcpCompoundPacket) -> u32 {
        packet
            .get_rr()
            .map(|rr| rr.ssrc)
            .or_else(|| packet.get_sr().map(|sr| sr.ssrc))
            .expect("compound RTCP starts with SR or RR")
    }

    fn has_bye(packet: &rvoip_rtp_core::packet::rtcp::RtcpCompoundPacket) -> bool {
        packet
            .packets
            .iter()
            .any(|p| matches!(p, rvoip_rtp_core::packet::rtcp::RtcpPacket::Goodbye(_)))
    }

    /// The peer's SR with a report block about `about`, which gives the
    /// receiver an RTT sample.
    fn peer_sender_report(about: u32) -> Vec<u8> {
        use rvoip_rtp_core::packet::rtcp::{
            NtpTimestamp, RtcpCompoundPacket, RtcpReportBlock, RtcpSenderReport,
        };
        let mut sr = RtcpSenderReport::new(0x5eed_0001);
        sr.ntp_timestamp = NtpTimestamp::now();
        let mut block = RtcpReportBlock::new(about);
        block.last_sr = NtpTimestamp::now().to_u32().wrapping_sub(0x0001_0000);
        sr.report_blocks.push(block);
        RtcpCompoundPacket::new_with_sr(sr)
            .serialize()
            .unwrap()
            .to_vec()
    }

    /// Option on, peer answers without a=rtcp-mux: RTCP flows between our
    /// RTCP port and the peer's RTCP port (its a=rtcp: one when it names
    /// one, RTP + 1 otherwise), both ways, and never touches its RTP port.
    async fn assert_non_mux_answer_gets_rtcp_on_rtcp_ports(
        case: &str,
        port_base: u16,
        a_rtcp: bool,
    ) {
        use crate::state_table::types::Role;
        let mut call = non_mux_call(case, Role::UAC, port_base, None, |adapter| {
            adapter.set_rtcp_non_mux(true)
        })
        .await;
        let offer = call.offer().await;
        let (rtp_port, rtcp_port) = sdp_ports(&offer);
        assert!(audio_rtcp_mux(&offer.parse().unwrap()), "{offer}");
        assert_eq!(rtp_port % 2, 0, "RTP port must be even: {offer}");
        assert_eq!(rtcp_port, Some(rtp_port + 1), "{offer}");
        assert_eq!(call.info().await.rtcp_port, Some(rtp_port + 1));
        let local_rtcp = SocketAddr::from(([127, 0, 0, 1], rtp_port + 1));

        let (peer_rtp, peer_rtp_plus_one) = bind_peer_port_pair().await;
        let peer_signalled = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut answer = build_answer("peer", "127.0.0.1", peer_rtp.local_addr().unwrap().port());
        let peer_rtcp = if a_rtcp {
            answer.push_str(&format!(
                "a=rtcp:{}\r\n",
                peer_signalled.local_addr().unwrap().port()
            ));
            &peer_signalled
        } else {
            &peer_rtp_plus_one
        };
        call.accept_answer(&answer).await;
        // The answer declined mux, so the RTCP port stays.
        assert_eq!(call.info().await.rtcp_port, Some(rtp_port + 1));

        let (report, source) = recv_rtcp_until(peer_rtcp, Duration::from_secs(3), |_| true)
            .await
            .expect("periodic RTCP must reach the peer's RTCP port");
        assert_eq!(source, local_rtcp, "RTCP must leave from our RTCP port");
        let local_ssrc = report_ssrc(&report);

        peer_rtcp
            .send_to(&peer_sender_report(local_ssrc), local_rtcp)
            .await
            .unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let stats = call.stats().await;
            if stats.rtt_ms.is_some() {
                assert!(stats.rtcp_packets_received >= 1);
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the peer's RTCP to our RTCP port was not parsed: {stats:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let (on_rtp, on_other) = tokio::join!(
            rtcp_arrives(&peer_rtp, Duration::from_millis(1_000)),
            rtcp_arrives(
                if a_rtcp {
                    &peer_rtp_plus_one
                } else {
                    &peer_signalled
                },
                Duration::from_millis(1_000)
            ),
        );
        assert!(!on_rtp, "RTCP reached the RTP port of a non-mux peer");
        assert!(
            !on_other,
            "RTCP went somewhere other than the peer's RTCP port"
        );

        call.hang_up().await;
        let (bye, source) = recv_rtcp_until(peer_rtcp, Duration::from_secs(2), has_bye)
            .await
            .expect("the close-time BYE must reach the peer's RTCP port");
        assert_eq!(source, local_rtcp);
        assert_eq!(report_ssrc(&bye), local_ssrc);
        assert!(
            !rtcp_arrives(&peer_rtp, Duration::from_millis(500)).await,
            "BYE reached the RTP port"
        );
    }

    #[tokio::test]
    async fn rtcp_non_mux_reaches_a_non_mux_peers_rtp_port_plus_one_both_ways() {
        assert_non_mux_answer_gets_rtcp_on_rtcp_ports("plus-one", 26_000, false).await;
    }

    #[tokio::test]
    async fn rtcp_non_mux_follows_the_answers_a_rtcp_port() {
        assert_non_mux_answer_gets_rtcp_on_rtcp_ports("a-rtcp", 26_100, true).await;
    }

    #[tokio::test]
    async fn rtcp_non_mux_releases_the_rtcp_port_when_the_answer_accepts_mux() {
        use crate::state_table::types::Role;
        let mut call = non_mux_call("accepts-mux", Role::UAC, 26_200, None, |adapter| {
            adapter.set_rtcp_non_mux(true)
        })
        .await;
        let offer = call.offer().await;
        let (rtp_port, rtcp_port) = sdp_ports(&offer);
        assert_eq!(rtcp_port, Some(rtp_port + 1));
        assert_eq!(call.controller.allocated_port_count().await, 2);

        let (peer_rtp, peer_rtp_plus_one) = bind_peer_port_pair().await;
        let mut answer = build_answer("peer", "127.0.0.1", peer_rtp.local_addr().unwrap().port());
        answer.push_str("a=rtcp-mux\r\n");
        call.accept_answer(&answer).await;

        assert_eq!(call.info().await.rtcp_port, None);
        assert_eq!(call.controller.allocated_port_count().await, 1);
        drop(
            std::net::UdpSocket::bind(("127.0.0.1", rtp_port + 1))
                .expect("the RTCP port must be closed once mux is agreed"),
        );
        let (_, source) = recv_rtcp_until(&peer_rtp, Duration::from_secs(3), |_| true)
            .await
            .expect("muxed RTCP must reach the RTP port");
        assert_eq!(source, SocketAddr::from(([127, 0, 0, 1], rtp_port)));
        assert!(!rtcp_arrives(&peer_rtp_plus_one, Duration::from_millis(800)).await);
        call.hang_up().await;
    }

    #[tokio::test]
    async fn rtcp_non_mux_off_reserves_no_rtcp_port_and_offers_no_a_rtcp() {
        use crate::state_table::types::Role;
        let mut call = non_mux_call("off", Role::UAC, 26_300, None, |_| {}).await;
        let offer = call.offer().await;
        assert!(!offer.contains("a=rtcp:"), "{offer}");
        assert_eq!(call.info().await.rtcp_port, None);
        assert_eq!(call.controller.allocated_port_count().await, 1);
        let (peer_rtp, peer_rtp_plus_one) = bind_peer_port_pair().await;
        call.accept_answer(&build_answer(
            "peer",
            "127.0.0.1",
            peer_rtp.local_addr().unwrap().port(),
        ))
        .await;
        let (on_rtp, on_plus_one) = tokio::join!(
            rtcp_arrives(&peer_rtp, Duration::from_millis(1_500)),
            rtcp_arrives(&peer_rtp_plus_one, Duration::from_millis(1_500)),
        );
        assert!(!on_rtp && !on_plus_one, "RTCP reached a non-mux peer");
        call.hang_up().await;
    }

    #[tokio::test]
    async fn rtcp_non_mux_is_suppressed_by_strict_mux_ice_and_dtls() {
        use crate::state_table::types::Role;
        // Strict mode: no a=rtcp: next to a=rtcp-mux-only (RFC 8858 §5.3).
        let mut call = non_mux_call("strict", Role::UAC, 26_400, None, |adapter| {
            adapter.set_rtcp_non_mux(true);
            adapter.set_rtcp_mux_required(true);
        })
        .await;
        let offer = call.offer().await;
        assert!(offer.contains("a=rtcp-mux-only\r\n"), "{offer}");
        assert!(!offer.contains("a=rtcp:"), "{offer}");
        assert_eq!(call.info().await.rtcp_port, None);
        call.hang_up().await;

        let mut adapter = MediaAdapter::new(
            Arc::new(rvoip_media_core::relay::controller::MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            "127.0.0.1".parse().unwrap(),
            16000,
            16100,
        );
        adapter.set_rtcp_non_mux(true);
        assert!(adapter.wants_separate_rtcp_port(None, false));
        let plain_offer = build_answer("peer", "127.0.0.1", 18_000);
        assert!(adapter.wants_separate_rtcp_port(Some(&plain_offer), false));
        let mux_offer = format!("{plain_offer}a=rtcp-mux\r\n");
        assert!(!adapter.wants_separate_rtcp_port(Some(&mux_offer), false));
        let dtls_offer = plain_offer.replace("RTP/AVP", "UDP/TLS/RTP/SAVP");
        assert!(!adapter.wants_separate_rtcp_port(Some(&dtls_offer), false));
        adapter.set_ice_policy(crate::adapters::ice_adapter::SipIcePolicy::Full);
        assert!(!adapter.wants_separate_rtcp_port(None, false));
        adapter.set_ice_policy(crate::adapters::ice_adapter::SipIcePolicy::Disabled);
        adapter.set_dtls_srtp_policy(true);
        assert!(!adapter.wants_separate_rtcp_port(None, false));
        adapter.set_dtls_srtp_policy(false);
        adapter.set_media_mode(MediaMode::SignalingOnly { sdp_rtp_port: 9 });
        assert!(!adapter.wants_separate_rtcp_port(None, false));
    }

    #[tokio::test]
    async fn rtcp_non_mux_uas_reserves_only_for_offers_without_mux() {
        use crate::state_table::types::Role;
        let (peer_rtp, peer_rtcp) = bind_peer_port_pair().await;
        let plain_offer = build_answer("peer", "127.0.0.1", peer_rtp.local_addr().unwrap().port());

        let muxed = format!("{plain_offer}a=rtcp-mux\r\n");
        let call = non_mux_call("uas-mux", Role::UAS, 26_500, Some(&muxed), |adapter| {
            adapter.set_rtcp_non_mux(true)
        })
        .await;
        assert_eq!(call.info().await.rtcp_port, None);
        assert_eq!(call.controller.allocated_port_count().await, 1);
        call.hang_up().await;

        let mut call = non_mux_call(
            "uas-plain",
            Role::UAS,
            26_600,
            Some(&plain_offer),
            |adapter| adapter.set_rtcp_non_mux(true),
        )
        .await;
        let rtcp_port = call
            .info()
            .await
            .rtcp_port
            .expect("RTCP port for a non-mux offer");
        let (answer, _) = call
            .adapter
            .negotiate_sdp_as_uas_lane_owned(&mut call.working, &plain_offer)
            .await
            .expect("answer the offer");
        assert!(!audio_rtcp_mux(&answer.parse().unwrap()), "{answer}");
        assert_eq!(
            sdp_ports(&answer),
            (rtcp_port - 1, Some(rtcp_port)),
            "{answer}"
        );
        call.adapter
            .commit_staged_media_negotiation_lane_owned(&mut call.working)
            .await
            .expect("commit");
        let (_, source) = recv_rtcp_until(&peer_rtcp, Duration::from_secs(3), |_| true)
            .await
            .expect("the answerer's RTCP must reach the offerer's RTP port + 1");
        assert_eq!(source.port(), rtcp_port);
        assert!(!rtcp_arrives(&peer_rtp, Duration::from_millis(800)).await);
        call.hang_up().await;
    }

    /// A WebRTC-profile endpoint: ICE, DTLS-SRTP and rtcp-mux required,
    /// carrier offers accepted as plain RTP, and separate-port RTCP on.
    fn webrtc_profile_with_rtcp_non_mux(adapter: &mut MediaAdapter) {
        adapter.set_rtcp_non_mux(true);
        adapter.set_rtcp_mux_required(true);
        adapter.set_dtls_srtp_policy(true);
        adapter.set_ice_policy(crate::adapters::ice_adapter::SipIcePolicy::Full);
        adapter.set_accept_plain_rtp_offers(true);
    }

    async fn s8_leg(
        name: &str,
        base_port: u16,
    ) -> (
        MediaAdapter,
        Arc<rvoip_media_core::relay::controller::MediaSessionController>,
        SessionId,
    ) {
        let controller =
            Arc::new(rvoip_media_core::relay::controller::MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId(name.to_string());
        store
            .create_session(
                session_id.clone(),
                crate::state_table::types::Role::UAS,
                false,
            )
            .await
            .expect("create session");
        let mut adapter = MediaAdapter::new(
            controller.clone(),
            store,
            "127.0.0.1".parse().unwrap(),
            base_port,
            base_port + 100,
        );
        adapter.set_offered_codecs(vec![0, 101]);
        adapter
            .start_session(&session_id)
            .await
            .expect("start session");
        (adapter, controller, session_id)
    }

    fn s8_offer(ip: &str, port: u16, direction: &str) -> String {
        SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "198.51.100.7")
            .connection("IN", "IP4", ip)
            .time("0", "0")
            .media_audio(port, "RTP/AVP")
            .formats(&["0"])
            .rtpmap("0", "PCMU/8000")
            .attribute(direction, None::<String>)
            .done()
            .build()
            .expect("offer builds")
            .to_string()
    }

    /// S8: on a leg flagged public, an SDP connection address nobody on the
    /// internet can hold is refused; a leg without the flag is unchanged.
    #[tokio::test]
    async fn s8_public_leg_refuses_private_and_loopback_connection_addresses() {
        let (adapter, _controller, session_id) = s8_leg("s8-public-leg", 36_000).await;
        set_leg_peer_policy(
            &session_id,
            LegPeerPolicy {
                public_leg: true,
                ..LegPeerPolicy::default()
            },
        );
        for address in [
            "10.1.2.3",
            "192.168.1.20",
            "172.16.0.9",
            "127.0.0.1",
            "169.254.7.7",
        ] {
            let refused = adapter
                .negotiate_sdp_as_uas(&session_id, &s8_offer(address, 40_000, "sendrecv"))
                .await;
            assert!(
                matches!(refused, Err(SessionError::SDPNegotiationFailed(_))),
                "a public leg accepted c={address}: {refused:?}"
            );
        }
        adapter
            .negotiate_sdp_as_uas(&session_id, &s8_offer("198.51.100.7", 40_000, "sendrecv"))
            .await
            .expect("a public address is accepted on a public leg");
        clear_leg_peer_policy(&session_id);

        let (adapter, _controller, session_id) = s8_leg("s8-private-leg", 36_200).await;
        adapter
            .negotiate_sdp_as_uas(&session_id, &s8_offer("10.1.2.3", 40_000, "sendrecv"))
            .await
            .expect("a leg not flagged public still accepts a private address");
    }

    /// S8: `c=IN IP4 0.0.0.0` without ICE is the RFC 2543 hold. It is
    /// answered as a hold and media is never pointed at 0.0.0.0.
    #[tokio::test]
    async fn s8_unspecified_connection_address_is_a_hold_not_a_destination() {
        let (adapter, controller, session_id) = s8_leg("s8-hold", 36_400).await;
        set_leg_peer_policy(
            &session_id,
            LegPeerPolicy {
                public_leg: true,
                ..LegPeerPolicy::default()
            },
        );
        adapter
            .negotiate_sdp_as_uas(&session_id, &s8_offer("198.51.100.7", 40_000, "sendrecv"))
            .await
            .expect("initial offer");
        let (answer, config) = adapter
            .negotiate_sdp_as_uas(&session_id, &s8_offer("0.0.0.0", 40_000, "sendrecv"))
            .await
            .expect("a 0.0.0.0 hold is accepted, public leg or not");
        assert!(answer.contains("a=recvonly"), "{answer}");
        assert_eq!(
            config.remote_direction,
            crate::types::MediaDirection::SendOnly
        );
        let dialog_id = adapter.current_media(&session_id).unwrap().dialog_id;
        let live = controller
            .get_session_info(&dialog_id)
            .await
            .unwrap()
            .config
            .remote_addr;
        assert_eq!(
            live,
            Some("198.51.100.7:40000".parse().unwrap()),
            "media was pointed at the hold placeholder"
        );
        clear_leg_peer_policy(&session_id);
    }

    /// M9: `m=audio 0` is a disabled stream (RFC 3264 §5.1/§6). It must not
    /// be answered with a live port.
    #[tokio::test]
    async fn m9_a_port_zero_audio_stream_is_not_answered_as_live() {
        let (adapter, _controller, session_id) = s8_leg("m9-port-zero", 36_600).await;
        let refused = adapter
            .negotiate_sdp_as_uas(&session_id, &s8_offer("127.0.0.1", 0, "sendrecv"))
            .await;
        assert!(
            matches!(refused, Err(SessionError::SDPNegotiationFailed(_))),
            "a disabled audio stream was answered as live: {refused:?}"
        );
    }

    /// LOW (media setup): an IPv6 or host-name connection address this
    /// IPv4 leg cannot send to is refused as a negotiation failure.
    #[tokio::test]
    async fn low_ipv6_and_host_name_connection_addresses_are_refused_cleanly() {
        let (adapter, _controller, session_id) = s8_leg("low-ip6", 36_800).await;
        let ip6 = s8_offer("127.0.0.1", 40_000, "sendrecv")
            .replace("c=IN IP4 127.0.0.1", "c=IN IP6 2001:db8::1");
        assert!(ip6.contains("c=IN IP6 2001:db8::1"), "{ip6}");
        let host = s8_offer("127.0.0.1", 40_000, "sendrecv")
            .replace("c=IN IP4 127.0.0.1", "c=IN IP4 media.example.invalid");
        for (what, offer) in [("IPv6", ip6), ("host name", host)] {
            let refused = adapter.negotiate_sdp_as_uas(&session_id, &offer).await;
            assert!(
                matches!(refused, Err(SessionError::SDPNegotiationFailed(_))),
                "{what} connection address: {refused:?}"
            );
        }
    }

    /// An audio offer with the given formats; `rtpmaps` are `(pt, mapping)`.
    fn m5_offer(formats: &[&str], rtpmaps: &[(&str, &str)]) -> String {
        let mut media = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(40_000, "RTP/AVP")
            .formats(formats);
        for (payload_type, mapping) in rtpmaps {
            media = media.rtpmap(*payload_type, *mapping);
        }
        media
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("offer")
            .to_string()
    }

    /// M5: telephone-event offered on payload types 96, 100 and 126 is
    /// answered on that number with its rtpmap and fmtp, the leg then reads
    /// and sends events on it, and a later re-offer keeps the number.
    #[tokio::test]
    async fn m5_an_offered_telephone_event_number_is_answered_used_and_kept() {
        for (index, payload_type) in ["96", "100", "126"].into_iter().enumerate() {
            let (adapter, controller, session_id) = s8_leg(
                &format!("m5-answer-{payload_type}"),
                38_000 + 200 * index as u16,
            )
            .await;
            let offer = m5_offer(
                &["0", payload_type],
                &[("0", "PCMU/8000"), (payload_type, "telephone-event/8000")],
            );
            let (answer, _) = adapter
                .negotiate_sdp_as_uas(&session_id, &offer)
                .await
                .expect("answer");
            assert!(
                answer.contains(&format!(" RTP/AVP 0 {payload_type}\r\n")),
                "telephone-event on {payload_type} was not answered: {answer}"
            );
            assert!(
                answer.contains(&format!("a=rtpmap:{payload_type} telephone-event/8000\r\n")),
                "{answer}"
            );
            assert!(
                answer.contains(&format!("a=fmtp:{payload_type} 0-15\r\n")),
                "{answer}"
            );
            let number: u8 = payload_type.parse().unwrap();
            if number != 101 {
                assert!(!answer.contains("a=rtpmap:101 "), "{answer}");
            }
            let dialog = adapter.current_media(&session_id).expect("media").dialog_id;
            let expected = rvoip_rtp_core::transport::TelephoneEventFormat {
                payload_type: number,
                clock_rate: 8_000,
            };
            assert_eq!(
                controller.telephone_event(&dialog).await,
                Some(Some(expected))
            );
            assert_eq!(
                adapter
                    .media_diagnostics(&session_id)
                    .await
                    .expect("diagnostics")
                    .telephone_event,
                Some(expected),
                "the application cannot see the negotiated mapping"
            );
            adapter
                .send_dtmf_rfc4733(&session_id, '5', 100)
                .await
                .expect("a digit on the negotiated mapping");

            // Our own re-offer on this leg keeps the peer's number.
            let reoffer = adapter
                .generate_local_sdp(&session_id)
                .await
                .expect("re-offer");
            assert!(
                reoffer.contains(&format!("a=rtpmap:{payload_type} telephone-event/8000\r\n"))
                    && reoffer.contains(&format!("a=fmtp:{payload_type} 0-15\r\n")),
                "the re-offer moved telephone-event off {payload_type}: {reoffer}"
            );
            assert!(
                !reoffer.contains("a=rtpmap:101 telephone-event"),
                "{reoffer}"
            );
        }
    }

    /// M5: a browser's offer (Opus, G.711, `telephone-event/48000` on 110
    /// and `/8000` on 126) answered with Opus keeps the 48 kHz mapping, and
    /// the leg uses it.
    #[cfg(feature = "opus")]
    #[tokio::test]
    async fn m5_an_opus_leg_takes_the_48k_telephone_event() {
        let (mut adapter, controller, session_id) = s8_leg("m5-browser", 38_800).await;
        adapter.set_offered_codecs(vec![111, 0, 8, 101]);
        let offer = m5_offer(
            &["111", "0", "8", "110", "126"],
            &[
                ("111", "opus/48000/2"),
                ("0", "PCMU/8000"),
                ("8", "PCMA/8000"),
                ("110", "telephone-event/48000"),
                ("126", "telephone-event/8000"),
            ],
        );
        let (answer, _) = adapter
            .negotiate_sdp_as_uas(&session_id, &offer)
            .await
            .expect("answer");
        assert!(answer.contains(" RTP/AVP 111 110\r\n"), "{answer}");
        assert!(
            answer.contains("a=rtpmap:110 telephone-event/48000\r\n")
                && answer.contains("a=fmtp:110 0-15\r\n"),
            "{answer}"
        );
        assert!(!answer.contains("telephone-event/8000"), "{answer}");
        let dialog = adapter.current_media(&session_id).expect("media").dialog_id;
        assert_eq!(
            controller.telephone_event(&dialog).await,
            Some(Some(rvoip_rtp_core::transport::TelephoneEventFormat {
                payload_type: 110,
                clock_rate: 48_000,
            }))
        );

        // As the offerer, Opus brings the 48 kHz mapping with it.
        let (mut adapter, _controller, session_id) = s8_leg("m5-opus-offer", 39_000).await;
        adapter.set_offered_codecs(vec![111, 0, 8, 101]);
        let ours = adapter
            .generate_local_sdp(&session_id)
            .await
            .expect("offer");
        assert!(ours.contains(" 111 0 8 101 110\r\n"), "{ours}");
        assert!(
            ours.contains("a=rtpmap:101 telephone-event/8000\r\n")
                && ours.contains("a=rtpmap:110 telephone-event/48000\r\n")
                && ours.contains("a=fmtp:110 0-15\r\n"),
            "{ours}"
        );
        // Without Opus there is no 48 kHz mapping to offer.
        let (adapter, _controller, session_id) = s8_leg("m5-g711-offer", 39_200).await;
        let ours = adapter
            .generate_local_sdp(&session_id)
            .await
            .expect("offer");
        assert!(!ours.contains("telephone-event/48000"), "{ours}");
    }

    /// M5: a leg whose offer carried no telephone-event has none: the
    /// application sees that and RFC 4733 sending fails, so it can use SIP
    /// INFO. A later exchange that adds the mapping turns it on.
    #[tokio::test]
    async fn m5_a_leg_without_telephone_event_says_so() {
        let (adapter, controller, session_id) = s8_leg("m5-none", 39_400).await;
        let (answer, _) = adapter
            .negotiate_sdp_as_uas(&session_id, &m5_offer(&["0"], &[("0", "PCMU/8000")]))
            .await
            .expect("answer");
        assert!(!answer.contains("telephone-event"), "{answer}");
        let dialog = adapter.current_media(&session_id).expect("media").dialog_id;
        assert_eq!(controller.telephone_event(&dialog).await, Some(None));
        assert_eq!(
            adapter
                .media_diagnostics(&session_id)
                .await
                .expect("diagnostics")
                .telephone_event,
            None
        );
        assert!(
            adapter
                .send_dtmf_rfc4733(&session_id, '5', 100)
                .await
                .is_err(),
            "RFC 4733 was sent to a leg that did not negotiate it"
        );

        let with = m5_offer(
            &["0", "97"],
            &[("0", "PCMU/8000"), ("97", "telephone-event/8000")],
        )
        .replace("o=- 1 0", "o=- 1 1");
        adapter
            .negotiate_sdp_as_uas(&session_id, &with)
            .await
            .expect("re-offer with telephone-event");
        assert_eq!(
            controller.telephone_event(&dialog).await,
            Some(Some(rvoip_rtp_core::transport::TelephoneEventFormat {
                payload_type: 97,
                clock_rate: 8_000,
            }))
        );
    }

    /// LOW-7: the CNAME announced for a call's video SSRCs is the one the
    /// call's audio stream reports: random per call, fixed for the call.
    #[tokio::test]
    async fn low7_a_calls_sdp_cname_is_its_audio_rtcp_cname() {
        let mut names = Vec::new();
        for index in 0..2u16 {
            let (adapter, controller, session_id) =
                s8_leg(&format!("low7-{index}"), 41_000 + 200 * index).await;
            let session = adapter
                .store
                .get_session(&session_id)
                .await
                .expect("session");
            let name = adapter.session_rtcp_cname(&session).await;
            let dialog = adapter.current_media(&session_id).expect("media").dialog_id;
            assert_eq!(
                Some(&name),
                controller
                    .media_diagnostics(&dialog)
                    .await
                    .map(|diagnostics| diagnostics.rtcp_cname)
                    .as_ref()
            );
            assert_eq!(name, adapter.session_rtcp_cname(&session).await);
            assert_eq!(name.len(), 16, "96 random bits, base64");
            names.push(name);
        }
        assert_ne!(names[0], names[1], "one CNAME per call, not per build");
    }

    /// Item 8c: comfort noise is sent to a leg only when the peer listed
    /// payload type 13 and this endpoint answered it. The local switch
    /// alone does not make a leg take it.
    #[tokio::test]
    async fn low8c_comfort_noise_is_negotiated_per_leg() {
        let with_noise = m5_offer(
            &["0", "13", "101"],
            &[
                ("0", "PCMU/8000"),
                ("13", "CN/8000"),
                ("101", "telephone-event/8000"),
            ],
        );
        let without = m5_offer(
            &["0", "101"],
            &[("0", "PCMU/8000"), ("101", "telephone-event/8000")],
        );
        // (comfort noise switched on locally, the peer's offer, negotiated)
        for (index, (enabled, offer, expected)) in [
            (true, &with_noise, true),
            (true, &without, false),
            (false, &with_noise, false),
            (false, &without, false),
        ]
        .into_iter()
        .enumerate()
        {
            let (mut adapter, controller, session_id) =
                s8_leg(&format!("low8c-{index}"), 39_600 + 200 * index as u16).await;
            adapter.set_comfort_noise(enabled);
            let (answer, _) = adapter
                .negotiate_sdp_as_uas(&session_id, offer)
                .await
                .expect("answer");
            assert_eq!(
                answer.contains(" 13") && answer.contains("a=rtpmap:13 CN/8000"),
                expected,
                "enabled={enabled}: {answer}"
            );
            let dialog = adapter.current_media(&session_id).expect("media").dialog_id;
            assert_eq!(
                controller.comfort_noise_negotiated(&dialog),
                Some(expected),
                "enabled={enabled}: {answer}"
            );
        }
    }

    /// H6: Opus is framed at 20 ms; offers and answers say so.
    #[cfg(feature = "opus")]
    #[tokio::test]
    async fn h6_opus_offers_and_answers_carry_ptime_20() {
        let (mut adapter, _controller, session_id) = s8_leg("h6-ptime", 37_000).await;
        adapter.set_offered_codecs(vec![111, 101]);
        let offer = adapter
            .generate_local_sdp(&session_id)
            .await
            .expect("local offer");
        assert!(offer.contains("a=ptime:20"), "offer without ptime: {offer}");

        let (mut adapter, _controller, session_id) = s8_leg("h6-ptime-answer", 37_200).await;
        adapter.set_offered_codecs(vec![111, 101]);
        let remote = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
m=audio 40000 RTP/AVP 111\r\na=rtpmap:111 opus/48000/2\r\na=sendrecv\r\n";
        let (answer, _) = adapter
            .negotiate_sdp_as_uas(&session_id, remote)
            .await
            .expect("opus offer");
        assert!(
            answer.contains("a=ptime:20"),
            "answer without ptime: {answer}"
        );
    }

    /// LOW (media setup): a `UDP/TLS/RTP/SAVPF` offer is answered with the
    /// same profile (RFC 3264 §6.1), not `UDP/TLS/RTP/SAVP`.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn low_a_savpf_offer_is_answered_with_savpf() {
        use crate::state_table::types::Role;
        let identity = rvoip_rtp_core::dtls_srtp::generate_identity().expect("identity");
        let offer = browser_offer(
            "127.0.0.1:40000".parse().unwrap(),
            None,
            &identity.fingerprint_sha256,
            1,
            "sendrecv",
        )
        .replace("UDP/TLS/RTP/SAVP 0", "UDP/TLS/RTP/SAVPF 0");
        let mut call =
            non_mux_call_with("low-savpf", Role::UAS, 37_400, Some(&offer), false, |a| {
                a.set_srtp_policy(true, true, Vec::new());
                a.set_dtls_srtp_policy(true);
            })
            .await;
        let answer = call.accept_offer(&offer).await;
        assert!(
            answer.contains(" UDP/TLS/RTP/SAVPF "),
            "the offered profile was not echoed: {answer}"
        );
        call.hang_up().await;
    }

    #[tokio::test]
    async fn rtcp_non_mux_is_decided_per_session_on_a_webrtc_profile() {
        let mut adapter = MediaAdapter::new(
            Arc::new(rvoip_media_core::relay::controller::MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            "127.0.0.1".parse().unwrap(),
            16000,
            16100,
        );
        webrtc_profile_with_rtcp_non_mux(&mut adapter);
        // WebRTC sessions keep rtcp-mux only.
        assert!(!adapter.wants_separate_rtcp_port(None, false));
        let plain_offer = build_answer("peer", "127.0.0.1", 18_000);
        let dtls_offer = plain_offer.replace("RTP/AVP", "UDP/TLS/RTP/SAVP");
        assert!(!adapter.wants_separate_rtcp_port(Some(&dtls_offer), false));
        // A UAC plain-RTP offer reserves.
        assert!(adapter.wants_separate_rtcp_port(None, true));
        // A UAS plain-RTP offer reserves unless it offers mux.
        assert!(adapter.wants_separate_rtcp_port(Some(&plain_offer), false));
        let mux_offer = format!("{plain_offer}a=rtcp-mux\r\n");
        assert!(!adapter.wants_separate_rtcp_port(Some(&mux_offer), false));
        // Keying makes an RTP/AVP offer secure, never plain.
        let sdes_offer = format!(
            "{plain_offer}a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\n"
        );
        assert!(!adapter.wants_separate_rtcp_port(Some(&sdes_offer), false));
        // A plain offer answered with ICE stays on component 1.
        let ice_offer = format!(
            "{plain_offer}a=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdefghijkl\r\na=candidate:1 1 UDP 2130706431 127.0.0.1 18000 typ host\r\n"
        );
        assert!(!adapter.wants_separate_rtcp_port(Some(&ice_offer), false));
        // Without accept_plain_rtp_offers the offer is answered by the
        // endpoint profile, which does not reserve.
        adapter.set_accept_plain_rtp_offers(false);
        assert!(!adapter.wants_separate_rtcp_port(Some(&plain_offer), false));
        // The option off reserves nothing, plain or not.
        adapter.set_accept_plain_rtp_offers(true);
        adapter.set_rtcp_non_mux(false);
        assert!(!adapter.wants_separate_rtcp_port(None, true));
        assert!(!adapter.wants_separate_rtcp_port(Some(&plain_offer), false));
    }

    /// Wait until the call has an RTT sample from the peer's SR.
    async fn await_rtt(call: &NonMuxCall) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let stats = call.stats().await;
            if stats.rtt_ms.is_some() {
                assert!(stats.rtcp_packets_received >= 1);
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the plain peer's RTCP was not parsed: {stats:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn rtcp_non_mux_gives_a_plain_rtp_uac_leg_rtcp_and_rtt_on_a_webrtc_profile() {
        use crate::state_table::types::Role;
        let mut call = non_mux_call_with(
            "webrtc-plain-uac",
            Role::UAC,
            27_300,
            None,
            true,
            webrtc_profile_with_rtcp_non_mux,
        )
        .await;
        let offer = call.offer().await;
        let (rtp_port, rtcp_port) = sdp_ports(&offer);
        assert!(offer.contains(" RTP/AVP "), "{offer}");
        assert!(!offer.contains("a=rtcp-mux"), "{offer}");
        assert!(!offer.contains("a=fingerprint"), "{offer}");
        assert!(!offer.contains("a=ice-ufrag"), "{offer}");
        assert_eq!(rtp_port % 2, 0, "RTP port must be even: {offer}");
        assert_eq!(rtcp_port, Some(rtp_port + 1), "{offer}");
        assert!(
            offer.contains(&format!("a=rtcp:{}\r\n", rtp_port + 1)),
            "{offer}"
        );
        assert_eq!(call.info().await.rtcp_port, Some(rtp_port + 1));
        let local_rtcp = SocketAddr::from(([127, 0, 0, 1], rtp_port + 1));

        let (peer_rtp, peer_rtcp) = bind_peer_port_pair().await;
        call.accept_answer(&build_answer(
            "peer",
            "127.0.0.1",
            peer_rtp.local_addr().unwrap().port(),
        ))
        .await;
        assert_eq!(call.info().await.rtcp_port, Some(rtp_port + 1));

        // Our RR/SR reaches the carrier's RTP port + 1 from our RTCP port.
        let (report, source) = recv_rtcp_until(&peer_rtcp, Duration::from_secs(3), |_| true)
            .await
            .expect("periodic RTCP must reach the plain peer's RTCP port");
        assert_eq!(source, local_rtcp);
        // The carrier's SR on our RTCP port yields an RTT sample.
        peer_rtcp
            .send_to(&peer_sender_report(report_ssrc(&report)), local_rtcp)
            .await
            .unwrap();
        await_rtt(&call).await;
        assert!(
            !rtcp_arrives(&peer_rtp, Duration::from_millis(800)).await,
            "RTCP reached the RTP port of a non-mux peer"
        );
        call.hang_up().await;
    }

    #[tokio::test]
    async fn rtcp_non_mux_gives_a_plain_rtp_uas_leg_rtcp_and_rtt_on_a_webrtc_profile() {
        use crate::state_table::types::Role;
        let (peer_rtp, peer_rtcp) = bind_peer_port_pair().await;
        let plain_offer = build_answer("peer", "127.0.0.1", peer_rtp.local_addr().unwrap().port());
        let mut call = non_mux_call(
            "webrtc-plain-uas",
            Role::UAS,
            27_400,
            Some(&plain_offer),
            webrtc_profile_with_rtcp_non_mux,
        )
        .await;
        let rtcp_port = call
            .info()
            .await
            .rtcp_port
            .expect("RTCP port for a plain-RTP offer");
        let (answer, _) = call
            .adapter
            .negotiate_sdp_as_uas_lane_owned(&mut call.working, &plain_offer)
            .await
            .expect("answer the plain offer");
        assert!(answer.contains(" RTP/AVP "), "{answer}");
        assert!(!audio_rtcp_mux(&answer.parse().unwrap()), "{answer}");
        assert_eq!(
            sdp_ports(&answer),
            (rtcp_port - 1, Some(rtcp_port)),
            "{answer}"
        );
        assert!(call.working.plain_rtp_offer);
        call.adapter
            .commit_staged_media_negotiation_lane_owned(&mut call.working)
            .await
            .expect("commit");
        let (report, source) = recv_rtcp_until(&peer_rtcp, Duration::from_secs(3), |_| true)
            .await
            .expect("the answerer's RTCP must reach the carrier's RTP port + 1");
        assert_eq!(source.port(), rtcp_port);
        peer_rtcp
            .send_to(
                &peer_sender_report(report_ssrc(&report)),
                SocketAddr::from(([127, 0, 0, 1], rtcp_port)),
            )
            .await
            .unwrap();
        await_rtt(&call).await;
        assert!(!rtcp_arrives(&peer_rtp, Duration::from_millis(800)).await);
        call.hang_up().await;
    }

    #[tokio::test]
    async fn rtcp_non_mux_keeps_rtcp_mux_on_a_webrtc_leg() {
        use crate::state_table::types::Role;
        // Only the dtls-srtp block below needs it mutable.
        #[cfg_attr(not(feature = "dtls-srtp"), allow(unused_mut))]
        let mut call = non_mux_call(
            "webrtc-dtls-uac",
            Role::UAC,
            27_500,
            None,
            webrtc_profile_with_rtcp_non_mux,
        )
        .await;
        assert_eq!(call.info().await.rtcp_port, None);
        assert_eq!(call.controller.allocated_port_count().await, 1);
        #[cfg(feature = "dtls-srtp")]
        {
            let offer = call.offer().await;
            assert!(offer.contains("UDP/TLS/RTP/SAVP"), "{offer}");
            assert!(offer.contains("a=rtcp-mux\r\n"), "{offer}");
            assert!(offer.contains("a=rtcp-mux-only\r\n"), "{offer}");
            assert!(!offer.contains("a=rtcp:"), "{offer}");
        }
        call.hang_up().await;

        // A browser's DTLS offer is answered without a separate port.
        let dtls_offer =
            build_answer("peer", "127.0.0.1", 18_000).replace("RTP/AVP", "UDP/TLS/RTP/SAVP");
        let call = non_mux_call(
            "webrtc-dtls-uas",
            Role::UAS,
            27_600,
            Some(&format!("{dtls_offer}a=rtcp-mux\r\n")),
            webrtc_profile_with_rtcp_non_mux,
        )
        .await;
        assert_eq!(call.info().await.rtcp_port, None);
        assert_eq!(call.controller.allocated_port_count().await, 1);
        call.hang_up().await;
    }

    #[tokio::test]
    async fn rtcp_non_mux_carries_srtcp_with_sdes_both_ways() {
        use crate::state_table::types::Role;
        let mut call = non_mux_call("sdes", Role::UAC, 26_700, None, |adapter| {
            adapter.set_rtcp_non_mux(true);
            adapter.set_srtp_policy(true, true, vec![CryptoSuite::AesCm128HmacSha1_80]);
        })
        .await;
        let offer = call.offer().await;
        let (rtp_port, rtcp_port) = sdp_ports(&offer);
        assert_eq!(rtcp_port, Some(rtp_port + 1));
        let offered_crypto =
            MediaAdapter::extract_audio_crypto(&SdpSession::from_str(&offer).unwrap());
        let (answer_attr, mut peer_keys) = SrtpNegotiator::new_answerer()
            .process_offer(&offered_crypto)
            .expect("peer keys");

        let (peer_rtp, peer_rtcp) = bind_peer_port_pair().await;
        let answer = SdpBuilder::new("Session")
            .origin("-", "answer", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(peer_rtp.local_addr().unwrap().port(), "RTP/SAVP")
            .formats(&["0"])
            .rtpmap("0", "PCMU/8000")
            .crypto_attribute(answer_attr)
            .done()
            .build()
            .expect("answer builds")
            .to_string();
        call.accept_answer(&answer).await;

        let mut bytes = [0u8; 2048];
        let (n, source) =
            tokio::time::timeout(Duration::from_secs(3), peer_rtcp.recv_from(&mut bytes))
                .await
                .expect("SRTCP must reach the peer's RTCP port")
                .unwrap();
        assert_eq!(source.port(), rtp_port + 1);
        let plaintext = peer_keys
            .recv_ctx
            .unprotect_rtcp(&bytes[..n])
            .expect("reports are SRTCP-protected with the negotiated key");
        assert_ne!(&bytes[..n], plaintext.as_ref());
        let report = rvoip_rtp_core::packet::rtcp::RtcpCompoundPacket::parse(&plaintext).unwrap();
        let local_ssrc = report_ssrc(&report);

        let protected = peer_keys
            .send_ctx
            .protect_rtcp(&peer_sender_report(local_ssrc))
            .unwrap();
        peer_rtcp.send_to(&protected, source).await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while call.stats().await.rtt_ms.is_none() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "SRTCP from the peer was not accepted on our RTCP port"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!rtcp_arrives(&peer_rtp, Duration::from_millis(500)).await);
        call.hang_up().await;
    }

    #[tokio::test]
    async fn rtcp_non_mux_calls_never_share_ports_and_release_them_all() {
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;
        let controller = Arc::new(MediaSessionController::with_port_range(26_801, 26_900));
        let store = Arc::new(SessionStore::new());
        let mut adapter = MediaAdapter::new(
            Arc::clone(&controller),
            Arc::clone(&store),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            26_801,
            26_900,
        );
        adapter.set_rtcp_non_mux(true);
        let adapter = Arc::new(adapter);
        let mut ids = Vec::new();
        for index in 0..40 {
            let id = SessionId(format!("non-mux-many-{index}"));
            store
                .create_session(id.clone(), crate::state_table::types::Role::UAC, false)
                .await
                .unwrap();
            ids.push(id);
        }
        let mut creates = Vec::new();
        for id in ids.clone() {
            let adapter = Arc::clone(&adapter);
            creates.push(tokio::spawn(async move {
                adapter.create_session(&id).await.map(|dialog| (id, dialog))
            }));
        }
        let mut created = Vec::new();
        let mut failed = 0;
        for create in creates {
            match create.await.unwrap() {
                Ok(pair) => created.push(pair),
                Err(_) => failed += 1,
            }
        }
        // 100 ports hold 50 pairs at most: all 40 calls fit.
        assert_eq!(failed, 0);
        let mut ports = std::collections::HashSet::new();
        for (_, dialog) in &created {
            let info = controller.get_session_info(dialog).await.unwrap();
            let rtp = info.rtp_port.unwrap();
            assert_eq!(rtp % 2, 0);
            assert_eq!(info.rtcp_port, Some(rtp + 1));
            assert!(ports.insert(rtp) && ports.insert(rtp + 1), "port shared");
        }
        assert_eq!(controller.allocated_port_count().await, 80);
        // Fill the rest of the range and past it: a call that does not fit
        // fails, and neither it nor any cleaned-up call holds a port.
        for index in 0..12 {
            let id = SessionId(format!("non-mux-overflow-{index}"));
            store
                .create_session(id.clone(), crate::state_table::types::Role::UAC, false)
                .await
                .unwrap();
            let _ = adapter.create_session(&id).await;
            let _ = adapter.cleanup_session(&id).await;
        }
        for (id, _) in &created {
            adapter.cleanup_session(id).await.unwrap();
        }
        assert_eq!(controller.allocated_port_count().await, 0, "ports leaked");
    }

    #[test]
    fn rtcp_xr_request_is_read_from_session_or_audio_level_voip_metrics() {
        let base = build_answer("peer", "127.0.0.1", 18_000);
        let parse = |sdp: &str| SdpSession::from_str(sdp).expect("valid SDP");
        assert!(!sdp_requests_voip_metrics_xr(&parse(&base)));
        let media_level = format!("{base}a=rtcp-xr:rcvr-rtt=all voip-metrics\r\n");
        assert!(sdp_requests_voip_metrics_xr(&parse(&media_level)));
        let other_blocks = format!("{base}a=rtcp-xr:rcvr-rtt=all stat-summary=loss\r\n");
        assert!(!sdp_requests_voip_metrics_xr(&parse(&other_blocks)));
        let session_level = base.replacen("t=0 0\r\n", "t=0 0\r\na=rtcp-xr:voip-metrics\r\n", 1);
        assert_ne!(session_level, base, "fixture has a t= line");
        assert!(sdp_requests_voip_metrics_xr(&parse(&session_level)));
    }

    #[tokio::test]
    async fn rtcp_xr_is_enabled_only_when_configured_and_requested_by_the_peer() {
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        // (config opt-in, peer asks with a=rtcp-xr, expected XR)
        for (case, (opt_in, peer_asks, expected)) in [
            (false, false, false),
            (false, true, false),
            (true, false, false),
            (true, true, true),
        ]
        .into_iter()
        .enumerate()
        {
            let controller = Arc::new(MediaSessionController::new());
            let store = Arc::new(SessionStore::new());
            let session_id = SessionId(format!("rtcp-xr-{case}"));
            store
                .create_session(session_id.clone(), Role::UAC, false)
                .await
                .expect("create exact session");
            let mut adapter = MediaAdapter::new(
                Arc::clone(&controller),
                Arc::clone(&store),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                17_600,
                17_700,
            );
            adapter.set_rtcp_reporting_policy(opt_in, opt_in);
            let dialog_id = adapter
                .create_session(&session_id)
                .await
                .expect("create managed media");
            let handle = store
                .lifecycle_handle(&session_id)
                .expect("exact lifecycle handle");
            let mut working = store
                .get_session_exact(&handle)
                .await
                .expect("load exact session");
            working.media_session_id = Some(dialog_id.clone());
            working.media_session_ready = true;
            working.local_media_direction = crate::types::MediaDirection::SendRecv;
            let offer = adapter
                .generate_local_sdp_offer_lane_owned(
                    &mut working,
                    crate::types::MediaDirection::SendRecv,
                )
                .await
                .expect("local offer");
            // rvoip does not advertise XR itself.
            assert!(!offer.contains("rtcp-xr"));
            working.local_sdp = Some(offer);
            let mut answer = build_answer("peer", "127.0.0.1", 18_100);
            if peer_asks {
                answer.push_str("a=rtcp-xr:voip-metrics\r\n");
            }
            adapter
                .negotiate_sdp_as_uac_lane_owned(&mut working, &answer)
                .await
                .expect("answer negotiates");
            adapter
                .commit_staged_media_negotiation_lane_owned(&mut working)
                .await
                .expect("commit negotiated media");

            let rtp = controller
                .get_rtp_session(&dialog_id)
                .await
                .expect("RTP session");
            {
                let rtp = rtp.lock().await;
                assert_eq!(
                    rtp.rtcp_xr_enabled(),
                    expected,
                    "opt_in={opt_in} peer_asks={peer_asks}"
                );
                // The interval floor is local policy, not negotiated.
                assert_eq!(rtp.rtcp_reduced_minimum(), opt_in);
            }
            adapter
                .cleanup_session(&session_id)
                .await
                .expect("cleanup managed media");
        }
    }

    #[tokio::test]
    async fn malformed_sdes_answer_preserves_offer_state_for_valid_retry() {
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::{IpAddr, Ipv4Addr};

        let mut adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_000,
            16_100,
        );
        adapter.set_media_mode(MediaMode::SignalingOnly { sdp_rtp_port: 9 });
        adapter.set_srtp_policy(true, true, vec![CryptoSuite::AesCm128HmacSha1_80]);
        let mut session = SessionState::new(SessionId("sdes-answer-retry".into()), Role::UAC);
        let offer = adapter
            .generate_local_sdp_offer_lane_owned(
                &mut session,
                crate::types::MediaDirection::SendRecv,
            )
            .await
            .expect("generate SRTP offer");
        session.local_sdp = Some(offer.clone());
        let negotiation_key = MediaAdapter::media_negotiation_key(&session).unwrap();
        let offered_crypto =
            MediaAdapter::extract_audio_crypto(&SdpSession::from_str(&offer).unwrap());
        let mut malformed_attr = offered_crypto[0].clone();
        malformed_attr.key_inline = "not-base64".to_string();

        assert!(
            adapter
                .negotiate_sdp_as_uac_lane_owned(
                    &mut session,
                    &build_srtp_answer(Some(malformed_attr)),
                )
                .await
                .is_err()
        );
        assert!(
            adapter.pending_srtp_offerers.contains_key(&negotiation_key),
            "a rejected answer must not consume the offerer's key state"
        );
        assert!(!adapter
            .staged_media_negotiations
            .contains_key(&negotiation_key));
        assert!(!adapter.negotiated_srtp.contains_key(&negotiation_key));

        let answerer = SrtpNegotiator::new_answerer();
        let (answer_attr, _) = answerer
            .process_offer(&offered_crypto)
            .expect("build valid answer keys");
        adapter
            .negotiate_sdp_as_uac_lane_owned(&mut session, &build_srtp_answer(Some(answer_attr)))
            .await
            .expect("the same offer accepts a corrected answer");
        assert!(
            adapter.pending_srtp_offerers.contains_key(&negotiation_key),
            "provisional negotiation must retain key state until commit"
        );

        adapter
            .commit_staged_media_negotiation_lane_owned(&mut session)
            .await
            .expect("commit corrected answer");
        assert!(
            !adapter.pending_srtp_offerers.contains_key(&negotiation_key),
            "successful finalization consumes the offerer's key state"
        );
        assert!(session.media_security.is_some());
    }

    #[tokio::test]
    async fn missing_sdes_offer_state_fails_closed_without_staging_plaintext() {
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::{IpAddr, Ipv4Addr};

        let mut adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_000,
            16_100,
        );
        adapter.set_media_mode(MediaMode::SignalingOnly { sdp_rtp_port: 9 });
        adapter.set_srtp_policy(true, true, vec![CryptoSuite::AesCm128HmacSha1_80]);
        let mut session = SessionState::new(SessionId("missing-sdes-state".into()), Role::UAC);
        let offer = adapter
            .generate_local_sdp_offer_lane_owned(
                &mut session,
                crate::types::MediaDirection::SendRecv,
            )
            .await
            .expect("generate SRTP offer");
        session.local_sdp = Some(offer);
        let negotiation_key = MediaAdapter::media_negotiation_key(&session).unwrap();
        adapter.pending_srtp_offerers.remove(&negotiation_key);

        let error = adapter
            .negotiate_sdp_as_uac_lane_owned(&mut session, &build_srtp_answer(None))
            .await
            .expect_err("lost offer state must not downgrade to plaintext");
        assert!(
            matches!(
                error.downcast_ref::<SessionError>(),
                Some(SessionError::SDPNegotiationFailed(detail))
                    if detail.contains("pending SDES key state is unavailable")
            ),
            "lost SDES state returned the wrong failure class"
        );
        assert!(!adapter
            .staged_media_negotiations
            .contains_key(&negotiation_key));
        assert!(!adapter.negotiated_srtp.contains_key(&negotiation_key));
        assert!(session.media_security.is_none());
    }

    #[cfg(feature = "dtls-srtp")]
    #[test]
    fn in_dialog_policy_applies_to_local_and_remote_offers() {
        let mut adapter = MediaAdapter::new(
            Arc::new(rvoip_media_core::relay::controller::MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            "127.0.0.1".parse().unwrap(),
            16000,
            16100,
        );
        adapter.inbound_leg_media = Some(Arc::new(|_, _| None));
        let plain = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 20000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
        let wrong_profile = plain.replace("RTP/AVP", "RTP/SAVP");
        for (offer, plain_leg, valid) in [
            (plain, true, true),
            (plain, false, false),
            (&wrong_profile, true, false),
            (&wrong_profile, false, false),
        ] {
            assert_eq!(
                adapter.validate_local_sdp_offer(offer, plain_leg).is_ok(),
                valid
            );
            assert_eq!(
                adapter.validate_inbound_sdp_offer(offer, plain_leg).is_ok(),
                valid
            );
        }
    }

    #[test]
    fn inbound_sdes_preflight_rejects_malformed_key_material_before_state_mutation() {
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::{IpAddr, Ipv4Addr};

        let mut adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_000,
            16_100,
        );
        adapter.set_srtp_policy(true, true, vec![CryptoSuite::AesCm128HmacSha1_80]);
        let malformed = CryptoAttribute::new(1, CryptoSuite::AesCm128HmacSha1_80, "not-base64");

        let error = adapter
            .validate_inbound_sdp_offer(&build_srtp_answer(Some(malformed)), false)
            .expect_err("malformed SDES offer must fail preflight");
        let diagnostic = error
            .downcast_ref::<crate::adapters::srtp_negotiator::SdesNegotiationFailure>()
            .expect("preflight preserves the structured SDES diagnostic")
            .diagnostic();
        assert_eq!(
            diagnostic.stage,
            crate::errors::SdesNegotiationStage::RemoteOffer
        );
        assert_eq!(
            diagnostic.failure_class,
            crate::errors::SdesNegotiationFailureClass::InvalidBase64
        );
    }

    #[cfg(feature = "perf-tests")]
    #[test]
    fn deleted_adapter_mappings_keep_zero_compatibility_diagnostics() {
        use crate::session_store::SessionStore;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::{IpAddr, Ipv4Addr};

        let adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_000,
            16_100,
        );

        assert_eq!(
            adapter.perf_diagnostic_counts()["session_to_dialog"].as_u64(),
            Some(0),
            "the removed forward map must remain a stable zero-valued diagnostic"
        );
        assert_eq!(
            adapter.perf_diagnostic_counts()["dialog_to_session"].as_u64(),
            Some(0),
            "the removed reverse map must remain a stable zero-valued diagnostic"
        );
        assert_eq!(
            adapter.perf_diagnostic_counts()["registry_media_bindings"].as_u64(),
            Some(0)
        );
        assert_eq!(
            adapter.perf_diagnostic_counts()["media_resources"].as_u64(),
            Some(0)
        );
        assert_eq!(
            adapter.perf_diagnostic_counts()["audio_mixers"].as_u64(),
            Some(0),
            "the removed metadata-only mixer projection remains a stable zero diagnostic"
        );
    }

    #[tokio::test]
    async fn remote_offer_parse_failure_is_bounded_before_state_machine_logging() {
        use crate::session_store::SessionStore;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16000,
            16100,
        );
        let canary = "FAST_AUTOACCEPT_SDP_CANARY_5ed91b";
        let malformed_offer = format!(
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=x\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio {canary} RTP/AVP 0\r\n"
        );

        let error = adapter
            .negotiate_sdp_as_uas(&SessionId("bounded-sdp-error".into()), &malformed_offer)
            .await
            .unwrap_err();
        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(matches!(
            &error,
            SessionError::SDPNegotiationFailed(detail)
                if detail == "SDP negotiation failed (stage=remote-offer, class=syntax)"
        ));
        assert!(!display.contains(canary));
        assert!(!debug.contains(canary));
    }

    #[test]
    fn offer_direction_maps_to_correct_answer_direction() {
        use rvoip_sip_core::MediaDirection as SipDirection;

        assert_eq!(
            answer_direction_for_offer(&Some(SipDirection::SendRecv)),
            crate::types::MediaDirection::SendRecv
        );
        assert_eq!(
            answer_direction_for_offer(&Some(SipDirection::SendOnly)),
            crate::types::MediaDirection::RecvOnly
        );
        assert_eq!(
            answer_direction_for_offer(&Some(SipDirection::RecvOnly)),
            crate::types::MediaDirection::SendOnly
        );
        assert_eq!(
            answer_direction_for_offer(&Some(SipDirection::Inactive)),
            crate::types::MediaDirection::Inactive
        );
        assert_eq!(
            answer_direction_for_offer(&None),
            crate::types::MediaDirection::SendRecv
        );
    }

    #[test]
    fn remote_answer_direction_maps_to_local_direction() {
        use rvoip_sip_core::MediaDirection as SipDirection;

        assert_eq!(
            local_direction_from_remote_answer(&Some(SipDirection::SendRecv)),
            crate::types::MediaDirection::SendRecv
        );
        assert_eq!(
            local_direction_from_remote_answer(&Some(SipDirection::SendOnly)),
            crate::types::MediaDirection::RecvOnly
        );
        assert_eq!(
            local_direction_from_remote_answer(&Some(SipDirection::RecvOnly)),
            crate::types::MediaDirection::SendOnly
        );
        assert_eq!(
            local_direction_from_remote_answer(&Some(SipDirection::Inactive)),
            crate::types::MediaDirection::Inactive
        );
        assert_eq!(
            local_direction_from_remote_answer(&None),
            crate::types::MediaDirection::SendRecv
        );
    }

    #[test]
    fn g729_fmtp_reflects_annex_b_flag() {
        assert_eq!(fmtp_for_pt_with_g729_annex_b(18, true), Some("annexb=yes"));
        assert_eq!(fmtp_for_pt_with_g729_annex_b(18, false), Some("annexb=no"));
        assert_eq!(fmtp_for_pt(101), Some("0-15"));
    }

    /// `mode-set` is rendered canonically, and a mode the variant does not
    /// have is dropped rather than offered.
    ///
    /// Narrowband stops at 7 and wideband at 8. Offering `mode-set=8` on
    /// narrowband names a mode that does not exist, which a conforming peer
    /// may reject the entire payload type over — losing the codec to a typo.
    #[test]
    fn amr_mode_set_is_canonical_and_range_checked() {
        // Sorted and deduplicated, so an offer and its echo compare directly.
        assert_eq!(
            amr_mode_set_param(AMR_NB_BE_PT, &[4, 0, 2, 4]).as_deref(),
            Some("mode-set=0,2,4")
        );
        // 8 exists for wideband and not for narrowband.
        assert_eq!(
            amr_mode_set_param(AMR_WB_BE_PT, &[8]).as_deref(),
            Some("mode-set=8")
        );
        assert_eq!(amr_mode_set_param(AMR_NB_BE_PT, &[8]), None);
        assert_eq!(amr_mode_set_param(AMR_NB_OA_PT, &[9, 200]), None);
        // Not an AMR payload type at all.
        assert_eq!(amr_mode_set_param(0, &[0, 1]), None);
        // An unrestricted offer says nothing, rather than listing every mode.
        assert_eq!(
            offer_fmtp_for_pt(AMR_NB_BE_PT, false, None).as_deref(),
            Some("max-red=0")
        );
        assert_eq!(
            offer_fmtp_for_pt(AMR_NB_OA_PT, false, Some(&[0, 2, 4])).as_deref(),
            Some("octet-align=1; max-red=0; mode-set=0,2,4")
        );
    }

    /// The answer must carry the offered `mode-set`.
    ///
    /// RFC 4867 §8.1 makes the set bi-directional and §8.3.1 requires the
    /// answerer to use the offered set or reject the payload type. An answer
    /// that omits it reads as "no restriction" — the opposite of what a peer
    /// naming a set asked for, and the kind of thing a carrier flags even
    /// though the media happens to work.
    #[test]
    fn an_answer_echoes_the_offered_mode_set() {
        let pt = AMR_WB_OA_PT.to_string();
        let offer = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(35200, "RTP/AVP")
            .formats(&[pt.as_str()])
            .rtpmap(pt.as_str(), "AMR-WB/16000")
            .fmtp(pt.as_str(), "octet-align=1; mode-set=0,2,4")
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("offer builds")
            .to_string();
        let parsed: SdpSession = offer.parse().expect("offer parses");

        let answer = answer_fmtp_for_pt(&parsed, AMR_WB_OA_PT, false).expect("an AMR answer fmtp");
        assert!(
            answer.contains("mode-set=0,2,4"),
            "the answer dropped the offered mode-set: {answer}"
        );
        assert!(
            answer.contains("octet-align=1"),
            "the framing must still be echoed: {answer}"
        );

        // An offer with no mode-set must not gain one: that would assert a
        // restriction the offerer never asked for.
        let unrestricted = offer.replace("; mode-set=0,2,4", "");
        let parsed: SdpSession = unrestricted.parse().expect("offer parses");
        let answer = answer_fmtp_for_pt(&parsed, AMR_WB_OA_PT, false).expect("an AMR answer fmtp");
        assert!(
            !answer.contains("mode-set"),
            "an unrestricted offer must not be answered with a restriction: {answer}"
        );
    }

    #[test]
    fn g729_annex_b_negotiation_honors_remote_no() {
        let sdp = "v=0\r\n\
o=- 1 1 IN IP4 127.0.0.1\r\n\
s=Session\r\n\
c=IN IP4 127.0.0.1\r\n\
t=0 0\r\n\
m=audio 17000 RTP/AVP 18 101\r\n\
a=rtpmap:18 G729/8000\r\n\
a=fmtp:18 annexb=no\r\n\
a=rtpmap:101 telephone-event/8000\r\n\
a=fmtp:101 0-15\r\n";
        let session = SdpSession::from_str(sdp).expect("sdp parses");

        assert!(!negotiated_g729_annex_b(&session, true));
        assert!(!negotiated_g729_annex_b(&session, false));
        assert_eq!(
            select_primary_audio_payload_from_session(&session),
            Some(18)
        );
        assert_eq!(codec_name_for_payload(18, false), "G729A");
        assert_eq!(codec_name_for_payload(AMR_WB_BE_PT, false), "AMR-WB");
        assert_eq!(codec_name_for_payload(AMR_WB_OA_PT, false), "AMR-WB");
        assert_eq!(codec_name_for_payload(AMR_NB_BE_PT, false), "AMR");
        assert_eq!(codec_name_for_payload(AMR_NB_OA_PT, false), "AMR");
    }

    #[test]
    fn audio_direction_prefers_media_level_direction() {
        use rvoip_sip_core::MediaDirection as SipDirection;

        let sdp = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .direction(SipDirection::SendRecv)
            .media_audio(16000, "RTP/AVP")
            .formats(&["0"])
            .rtpmap("0", "PCMU/8000")
            .direction(SipDirection::SendOnly)
            .done()
            .build()
            .expect("offer builds");

        assert_eq!(audio_direction(&sdp), Some(SipDirection::SendOnly));
    }

    /// Build the offer the same way `generate_local_sdp` does, but with
    /// fixed inputs so the output is deterministic. Mirrors the
    /// production shape: PCMU + PCMA + telephone-event, RTP/AVP profile.
    fn build_offer(dialog_id: &str, elapsed_secs: u64, ip: &str, port: u16) -> String {
        let elapsed = elapsed_secs.to_string();
        let origin_session_id = sdp_origin_session_id(dialog_id);
        SdpBuilder::new("Session")
            .origin("-", &origin_session_id, &elapsed, "IN", "IP4", ip)
            .connection("IN", "IP4", ip)
            .time("0", "0")
            .media_audio(port, "RTP/AVP")
            .formats(&["0", "8", "101"])
            .rtcp_mux()
            .rtpmap("0", "PCMU/8000")
            .rtpmap("8", "PCMA/8000")
            .rtpmap("101", "telephone-event/8000")
            .fmtp("101", "0-15")
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("offer builds")
            .to_string()
    }

    /// Same as `build_offer` but for the answer (different sess_version).
    fn build_answer(sess_id: &str, ip: &str, port: u16) -> String {
        SdpBuilder::new("Session")
            .origin("-", sess_id, "0", "IN", "IP4", ip)
            .connection("IN", "IP4", ip)
            .time("0", "0")
            .media_audio(port, "RTP/AVP")
            .formats(&["0", "8", "101"])
            .rtpmap("0", "PCMU/8000")
            .rtpmap("8", "PCMA/8000")
            .rtpmap("101", "telephone-event/8000")
            .fmtp("101", "0-15")
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("answer builds")
            .to_string()
    }

    /// Reference output for the unified offer (Sprint 2.5 P2): PCMU +
    /// PCMA + telephone-event on every offer regardless of SRTP. Pre-P2
    /// the non-SRTP path emitted only `0 8` (no DTMF) and the SRTP path
    /// only `0 101` (no PCMA); both have been merged into the unified
    /// shape below. Since 0.4.0 every offer also carries `a=rtcp-mux`
    /// (RFC 5761) and no `a=rtcp:` fallback port.
    fn legacy_offer(dialog_id: &str, elapsed_secs: u64, ip: &str, port: u16) -> String {
        let origin_session_id = sdp_origin_session_id(dialog_id);
        format!(
            "v=0\r\n\
             o=- {} {} IN IP4 {}\r\n\
             s=Session\r\n\
             c=IN IP4 {}\r\n\
             t=0 0\r\n\
             m=audio {} RTP/AVP 0 8 101\r\n\
             a=rtcp-mux\r\n\
             a=rtpmap:0 PCMU/8000\r\n\
             a=rtpmap:8 PCMA/8000\r\n\
             a=rtpmap:101 telephone-event/8000\r\n\
             a=fmtp:101 0-15\r\n\
             a=sendrecv\r\n",
            origin_session_id, elapsed_secs, ip, ip, port,
        )
    }

    fn legacy_answer(sess_id: &str, ip: &str, port: u16) -> String {
        format!(
            "v=0\r\n\
             o=- {} {} IN IP4 {}\r\n\
             s=Session\r\n\
             c=IN IP4 {}\r\n\
             t=0 0\r\n\
             m=audio {} RTP/AVP 0 8 101\r\n\
             a=rtpmap:0 PCMU/8000\r\n\
             a=rtpmap:8 PCMA/8000\r\n\
             a=rtpmap:101 telephone-event/8000\r\n\
             a=fmtp:101 0-15\r\n\
             a=sendrecv\r\n",
            sess_id, 0u64, ip, ip, port,
        )
    }

    #[test]
    fn offer_matches_legacy_format_byte_for_byte() {
        let dialog_id = "test-dialog-uuid";
        let elapsed = 42u64;
        let ip = "127.0.0.1";
        let port = 16000;
        let new = build_offer(dialog_id, elapsed, ip, port);
        let old = legacy_offer(dialog_id, elapsed, ip, port);
        assert_eq!(
            new, old,
            "SdpBuilder offer drifted from legacy format-string output"
        );
    }

    /// The production generator, not a builder mirror: the default offer
    /// equals the reference fixture byte for byte, `a=rtcp-mux` included.
    #[tokio::test]
    async fn default_production_offer_matches_reference_fixture_byte_for_byte() {
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;

        let mut adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            "127.0.0.1".parse().unwrap(),
            16000,
            16100,
        );
        adapter.set_media_mode(MediaMode::SignalingOnly { sdp_rtp_port: 9 });
        let mut uac = SessionState::new(SessionId("fixture-dialog".into()), Role::UAC);
        let offer = adapter
            .generate_local_sdp_offer_lane_owned(&mut uac, crate::types::MediaDirection::SendRecv)
            .await
            .expect("default offer");
        assert_eq!(offer, legacy_offer("fixture-dialog", 1, "127.0.0.1", 9));
    }

    #[test]
    fn answer_matches_legacy_format_byte_for_byte() {
        let sess_id = "1234567890";
        let ip = "192.168.1.42";
        let port = 16002;
        let new = build_answer(sess_id, ip, port);
        let old = legacy_answer(sess_id, ip, port);
        assert_eq!(
            new, old,
            "SdpBuilder answer drifted from legacy format-string output"
        );
    }

    #[test]
    fn offer_round_trips_through_typed_parser() {
        // Build → parse → assert key fields. Catches CRLF / spacing
        // issues that would also break peer interop.
        let sdp_str = build_offer("d", 0, "10.0.0.1", 5004);
        let parsed = SdpSession::from_str(&sdp_str).expect("parses back");
        assert_eq!(parsed.session_name, "Session");
        assert_eq!(parsed.media_descriptions.len(), 1);
        let m = &parsed.media_descriptions[0];
        assert_eq!(m.media, "audio");
        assert_eq!(m.port, 5004);
        assert_eq!(m.protocol, "RTP/AVP");
        assert_eq!(m.formats, vec!["0", "8", "101"]);
    }

    #[test]
    fn offer_origin_uses_numeric_session_id() {
        let sdp = build_offer(
            "media-session-3e071bea-bda5-4758-bf05-8bce16c690e6",
            0,
            "10.0.0.1",
            5004,
        );
        let origin = sdp
            .lines()
            .find(|line| line.starts_with("o="))
            .expect("origin line");
        let fields: Vec<&str> = origin.trim_start_matches("o=").split_whitespace().collect();

        assert_eq!(fields.len(), 6, "origin line was: {}", origin);
        assert!(
            fields[1].bytes().all(|b| b.is_ascii_digit()),
            "SDP sess-id must be numeric for PJMEDIA/Asterisk interop: {}",
            origin
        );
        assert!(
            fields[1].len() <= 20,
            "SDP sess-id should fit common 64-bit parser limits: {}",
            origin
        );
    }

    /// Sprint 2.5 P2 regression: every plaintext (RTP/AVP) offer must
    /// advertise PT 101 telephone-event + the RFC 4733 fmtp param
    /// range. Pre-P2 the non-SRTP code path emitted `m=audio … RTP/AVP
    /// 0 8` with no DTMF rtpmap, which silently broke DTMF negotiation
    /// for any plaintext call. The unified `generate_local_sdp` emits
    /// the full PCMU + PCMA + 101 set on every offer.
    #[test]
    fn offer_advertises_telephone_event_on_plaintext() {
        let sdp = build_offer("d", 0, "127.0.0.1", 16000);
        assert!(
            sdp.contains("m=audio 16000 RTP/AVP 0 8 101\r\n"),
            "plaintext offer must advertise PT 101 alongside PCMU + PCMA:\n{}",
            sdp
        );
        assert!(
            sdp.contains("a=rtpmap:101 telephone-event/8000\r\n"),
            "plaintext offer must carry the RFC 4733 telephone-event rtpmap:\n{}",
            sdp
        );
        assert!(
            sdp.contains("a=fmtp:101 0-15\r\n"),
            "plaintext offer must carry the RFC 4733 fmtp 0-15 range:\n{}",
            sdp
        );
    }

    /// Build an SRTP-flavoured offer (RFC 4568 §3.1.4: m= profile is
    /// `RTP/SAVP`) directly via the builder so we can assert the
    /// shape without standing up a full MediaAdapter. Mirrors the
    /// unified `generate_local_sdp` shape — PCMU + PCMA + telephone-event
    /// — with crypto lines appended.
    fn build_srtp_offer(ip: &str, port: u16, attrs: Vec<CryptoAttribute>) -> String {
        let mut media_builder = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", ip)
            .connection("IN", "IP4", ip)
            .time("0", "0")
            .media_audio(port, "RTP/SAVP")
            .formats(&["0", "8", "101"])
            .rtcp_mux()
            .rtpmap("0", "PCMU/8000")
            .rtpmap("8", "PCMA/8000")
            .rtpmap("101", "telephone-event/8000")
            .fmtp("101", "0-15");
        for attr in attrs {
            media_builder = media_builder.crypto_attribute(attr);
        }
        media_builder
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("srtp offer builds")
            .to_string()
    }

    #[test]
    fn srtp_offer_uses_savp_profile_and_carries_crypto_lines() {
        // RFC 4568 §3.1.4 — m= line MUST be RTP/SAVP when offering SDES.
        use crate::adapters::srtp_negotiator::SrtpNegotiator;
        let suites = vec![
            CryptoSuite::AesCm128HmacSha1_80,
            CryptoSuite::AesCm128HmacSha1_32,
        ];
        let (_, attrs) = SrtpNegotiator::new_offerer(&suites).unwrap();
        let sdp = build_srtp_offer("127.0.0.1", 16000, attrs);

        // Wire-level checks.
        assert!(
            sdp.contains("m=audio 16000 RTP/SAVP 0 8 101\r\n"),
            "SRTP offer should use RTP/SAVP profile per RFC 4568 §3.1.4 \
             with the unified PCMU+PCMA+telephone-event format set:\n{}",
            sdp
        );
        assert!(
            sdp.contains("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:"),
            "SRTP offer should carry tag-1 _80 crypto line:\n{}",
            sdp
        );
        assert!(
            sdp.contains("a=crypto:2 AES_CM_128_HMAC_SHA1_32 inline:"),
            "SRTP offer should carry tag-2 _32 crypto line:\n{}",
            sdp
        );

        // Round-trip: parse back via the typed parser, assert the
        // crypto attributes survive both directions.
        let parsed = SdpSession::from_str(&sdp).expect("parses");
        let m = &parsed.media_descriptions[0];
        assert_eq!(m.protocol, "RTP/SAVP");
        let crypto_count = m
            .generic_attributes
            .iter()
            .filter(|a| matches!(a, ParsedAttribute::Crypto(_)))
            .count();
        assert_eq!(crypto_count, 2);
    }

    #[test]
    fn extract_audio_crypto_finds_both_offered_lines() {
        use crate::adapters::srtp_negotiator::SrtpNegotiator;
        let (_, attrs) = SrtpNegotiator::new_offerer(&[
            CryptoSuite::AesCm128HmacSha1_80,
            CryptoSuite::AesCm128HmacSha1_32,
        ])
        .unwrap();
        let sdp = build_srtp_offer("127.0.0.1", 16000, attrs);
        let parsed = SdpSession::from_str(&sdp).expect("parses");
        let extracted = MediaAdapter::extract_audio_crypto(&parsed);
        assert_eq!(extracted.len(), 2);
        assert_eq!(extracted[0].tag, 1);
        assert_eq!(extracted[1].tag, 2);
    }

    #[test]
    fn extract_audio_crypto_ignores_unknown_crypto_suite_and_keeps_supported_lines() {
        let sdp = concat!(
            "v=0\r\n",
            "o=- 1 0 IN IP4 127.0.0.1\r\n",
            "s=Session\r\n",
            "c=IN IP4 127.0.0.1\r\n",
            "t=0 0\r\n",
            "m=audio 16000 RTP/SAVP 0 8 101\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=crypto:99 AEAD_AES_128_GCM inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\r\n",
            "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n",
            "a=sendrecv\r\n",
        );
        let parsed = SdpSession::from_str(sdp).expect("unknown crypto suite should not fail SDP");
        let extracted = MediaAdapter::extract_audio_crypto(&parsed);
        assert_eq!(extracted.len(), 1);
        assert_eq!(extracted[0].tag, 1);
        assert_eq!(extracted[0].suite, CryptoSuite::AesCm128HmacSha1_80);
    }

    #[test]
    fn extract_audio_crypto_parses_asterisk_default_aes256_name() {
        let sdp = concat!(
            "v=0\r\n",
            "o=- 1 0 IN IP4 127.0.0.1\r\n",
            "s=Session\r\n",
            "c=IN IP4 127.0.0.1\r\n",
            "t=0 0\r\n",
            "m=audio 16000 RTP/SAVP 0 8 101\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n",
            "a=crypto:2 AES_256_CM_HMAC_SHA1_80 inline:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\r\n",
            "a=sendrecv\r\n",
        );
        let parsed = SdpSession::from_str(sdp).expect("Asterisk AES-256 crypto name parses");
        let extracted = MediaAdapter::extract_audio_crypto(&parsed);
        assert_eq!(extracted.len(), 2);
        assert_eq!(extracted[0].suite, CryptoSuite::AesCm128HmacSha1_80);
        assert_eq!(extracted[1].suite, CryptoSuite::AesCm256HmacSha1_80);
    }

    /// Sprint 3 A6 — when a public RTP address is configured (static
    /// or STUN-discovered), the offer's c=/o=/m= lines must advertise
    /// it instead of the local interface IP/port. Mirrors what the
    /// generate_local_sdp body does — `local_ip_str` resolves to
    /// `public.ip()` when set, and `port` to `public.port()` when
    /// non-zero, else falls back to the per-session local port.
    #[test]
    fn public_rtp_addr_override_replaces_local_ip_and_port_in_offer() {
        let public: SocketAddr = "203.0.113.42:30000".parse().unwrap();
        let local_fallback: std::net::IpAddr = "192.168.1.10".parse().unwrap();
        let local_port_fallback: u16 = 16000;

        // Replicate the override branch the way generate_local_sdp does it.
        let public_opt = Some(public);
        let advertised_ip = public_opt.map(|sa| sa.ip()).unwrap_or(local_fallback);
        let port = public_opt
            .filter(|sa| sa.port() != 0)
            .map(|sa| sa.port())
            .unwrap_or(local_port_fallback);

        let dialog_id = "dlg";
        let origin_session_id = sdp_origin_session_id(dialog_id);
        let sdp = build_offer(dialog_id, 0, &advertised_ip.to_string(), port);
        assert!(
            sdp.contains("c=IN IP4 203.0.113.42\r\n"),
            "c= must carry public IP when override set:\n{}",
            sdp
        );
        assert!(
            sdp.contains(&format!(
                "o=- {} 0 IN IP4 203.0.113.42\r\n",
                origin_session_id
            )),
            "o= must carry public IP when override set:\n{}",
            sdp
        );
        assert!(
            sdp.contains("m=audio 30000 RTP/AVP"),
            "m=audio must carry public port when override set:\n{}",
            sdp
        );
    }

    #[test]
    fn public_rtp_addr_unset_falls_back_to_local_ip_and_local_port() {
        let public_opt: Option<SocketAddr> = None;
        let local_fallback: std::net::IpAddr = "192.168.1.10".parse().unwrap();
        let local_port_fallback: u16 = 16000;

        let advertised_ip = public_opt.map(|sa| sa.ip()).unwrap_or(local_fallback);
        let port = public_opt
            .filter(|sa| sa.port() != 0)
            .map(|sa| sa.port())
            .unwrap_or(local_port_fallback);

        let sdp = build_offer("dlg", 0, &advertised_ip.to_string(), port);
        assert!(
            sdp.contains("c=IN IP4 192.168.1.10\r\n"),
            "c= falls back to local_ip when no override:\n{}",
            sdp
        );
        assert!(
            sdp.contains("m=audio 16000 RTP/AVP"),
            "m=audio falls back to local_port when no override:\n{}",
            sdp
        );
    }

    /// Sprint 3 C1 — when `comfort_noise_enabled` is set, the SDP
    /// offer's `m=audio` line lists `13` and the body carries an
    /// `a=rtpmap:13 CN/8000` line. The order must be `0 8 13 101` so
    /// telephone-event remains last (Sprint 2.5 P2 fixture stability).
    #[test]
    fn cn_enabled_offer_advertises_pt13_and_rtpmap() {
        let ip = "127.0.0.1";
        let port = 16000;
        let sdp = SdpBuilder::new("Session")
            .origin("-", "dlg", "0", "IN", "IP4", ip)
            .connection("IN", "IP4", ip)
            .time("0", "0")
            .media_audio(port, "RTP/AVP")
            .formats(&["0", "8", "13", "101"])
            .rtpmap("0", "PCMU/8000")
            .rtpmap("8", "PCMA/8000")
            .rtpmap("13", "CN/8000")
            .rtpmap("101", "telephone-event/8000")
            .fmtp("101", "0-15")
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("offer builds")
            .to_string();

        assert!(
            sdp.contains("m=audio 16000 RTP/AVP 0 8 13 101\r\n"),
            "format list must include 13 between PCMA and telephone-event:\n{}",
            sdp
        );
        assert!(
            sdp.contains("a=rtpmap:13 CN/8000\r\n"),
            "RFC 3389 CN rtpmap must appear:\n{}",
            sdp
        );
        // Sanity: existing PTs still present in the right shape.
        assert!(sdp.contains("a=rtpmap:0 PCMU/8000\r\n"));
        assert!(sdp.contains("a=rtpmap:8 PCMA/8000\r\n"));
        assert!(sdp.contains("a=rtpmap:101 telephone-event/8000\r\n"));
    }

    /// Sprint 3.5 — strict matching answers with the intersection
    /// only. Offer = `0 101` (no PCMA); answer must carry `0 101`,
    /// not the legacy full `0 8 101` set.
    #[test]
    fn strict_default_answers_with_intersection_only() {
        let offer_sdp = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16000, "RTP/AVP")
            .formats(&["0", "101"])
            .rtpmap("0", "PCMU/8000")
            .rtpmap("101", "telephone-event/8000")
            .fmtp("101", "0-15")
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("offer builds")
            .to_string();
        let offer = SdpSession::from_str(&offer_sdp).expect("offer parses");

        let formats = compute_answer_formats(
            &offer,
            &[0, 8, 101], /*strict*/
            true,         /*offer_srtp*/
            false,        /*srtp_required*/
            false,
        )
        .expect("strict-mode match succeeds");
        assert_eq!(
            formats,
            vec!["0".to_string(), "101".to_string()],
            "strict answer must drop PCMA when the offer didn't list it"
        );
    }

    /// Compatibility mode still obeys RFC 3264 and cannot add an unoffered
    /// payload to the answer.
    #[test]
    fn compatibility_mode_still_answers_with_the_offered_intersection() {
        let offer_sdp = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16000, "RTP/AVP")
            .formats(&["0", "101"])
            .rtpmap("0", "PCMU/8000")
            .rtpmap("101", "telephone-event/8000")
            .fmtp("101", "0-15")
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("offer builds")
            .to_string();
        let offer = SdpSession::from_str(&offer_sdp).expect("offer parses");

        let formats = compute_answer_formats(
            &offer,
            &[0, 8, 101], /*strict*/
            false,        /*offer_srtp*/
            false,        /*srtp_required*/
            false,
        )
        .expect("compatibility mode accepts the offered overlap");
        assert_eq!(
            formats,
            vec!["0".to_string(), "101".to_string()],
            "an answer must not add unoffered PCMA"
        );
    }

    #[test]
    fn uas_selects_one_primary_codec_and_keeps_auxiliary_payloads() {
        let offer = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16_000, "RTP/AVP")
            .formats(&["8", "0", "13", "101"])
            .rtpmap("8", "PCMA/8000")
            .rtpmap("0", "PCMU/8000")
            .rtpmap("13", "CN/8000")
            .rtpmap("101", "telephone-event/8000")
            .done()
            .build()
            .unwrap();

        let formats = compute_answer_formats(&offer, &[0, 8, 13, 101], true, false, false)
            .expect("valid mixed offer");
        assert_eq!(formats, ["8", "13", "101"]);
    }

    #[test]
    fn uas_skips_invalid_mappings_and_never_answers_unmapped_dynamic_payloads() {
        let offer = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16_000, "RTP/AVP")
            .formats(&["96", "0", "101"])
            .rtpmap("0", "PCMU/16000")
            .rtpmap("101", "telephone-event/8000")
            .done()
            .build()
            .unwrap();

        assert!(compute_answer_formats(&offer, &[0, 8, 111, 101], true, false, false).is_err());
    }

    #[test]
    fn uac_answer_accepts_multiple_offered_primaries_and_validates_dynamic_mappings() {
        let offer = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16_000, "RTP/AVP")
            .formats(&["0", "8", "101"])
            .rtpmap("0", "PCMU/8000")
            .rtpmap("8", "PCMA/8000")
            .rtpmap("101", "telephone-event/8000")
            .done()
            .build()
            .unwrap();
        let multiple_primary = offer.clone();
        let negotiated = validate_uac_audio_answer(&offer, &multiple_primary, true)
            .expect("an answer may retain multiple offered formats");
        assert_eq!(negotiated.0, 0, "answer order selects the preferred codec");

        let missing_dynamic_map = SdpBuilder::new("Session")
            .origin("-", "2", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16_002, "RTP/AVP")
            .formats(&["0", "101"])
            .rtpmap("0", "PCMU/8000")
            .done()
            .build()
            .unwrap();
        assert!(validate_uac_audio_answer(&offer, &missing_dynamic_map, true).is_err());
    }

    #[test]
    fn initial_uac_answer_uses_the_exact_retained_wire_offer() {
        let mut session = SessionState::new(
            SessionId("retained-initial-offer".to_string()),
            crate::state_table::Role::UAC,
        );
        session.local_sdp = Some("v=0\r\na=x-later-working-description\r\n".to_string());
        session.initial_invite_offer_sdp = Some("v=0\r\nm=audio 16000 RTP/AVP 0\r\n".to_string());

        assert_eq!(
            exact_initial_uac_offer(&session),
            Some("v=0\r\nm=audio 16000 RTP/AVP 0\r\n")
        );
    }

    #[tokio::test]
    async fn uas_answer_and_runtime_choose_the_same_single_primary_codec() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let mut adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_000,
            16_100,
        );
        adapter.set_media_mode(MediaMode::SignalingOnly { sdp_rtp_port: 9 });
        adapter.set_offered_codecs(vec![0, 8, 101]);
        let mut session = SessionState::new(SessionId("single-primary".into()), Role::UAS);
        let offer = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(18_000, "RTP/AVP")
            .formats(&["8", "0", "101"])
            .rtpmap("8", "PCMA/8000")
            .rtpmap("0", "PCMU/8000")
            .rtpmap("101", "telephone-event/8000")
            .done()
            .build()
            .unwrap()
            .to_string();

        let (answer, config) = adapter
            .negotiate_sdp_as_uas_lane_owned(&mut session, &offer)
            .await
            .unwrap();
        assert!(answer.contains("m=audio 9 RTP/AVP 8 101\r\n"));
        assert!(!answer.contains("a=rtpmap:0 "));
        assert_eq!(config.codec, "PCMA");
        assert_eq!(config.payload_type, 8);
    }

    /// Video follows the negotiation it was staged with: a negotiation that
    /// fails to commit, or is discarded, leaves the session's video as it
    /// was; one that commits replaces it.
    #[tokio::test]
    async fn video_is_rolled_back_with_a_negotiation_that_does_not_commit() {
        use crate::adapters::video::{NegotiatedVideo, VideoConfig};
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let mut adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_000,
            16_100,
        );
        adapter.set_media_mode(MediaMode::SignalingOnly { sdp_rtp_port: 9 });
        adapter.set_offered_codecs(vec![0, 8, 101]);
        adapter.set_video_config(Some(VideoConfig {
            enabled_by_default: true,
            ..VideoConfig::default()
        }));
        let mut session = SessionState::new(SessionId("video-rollback".into()), Role::UAS);
        // The session has video from an earlier, committed negotiation.
        let established = vec![NegotiatedVideo {
            mid: "cam".to_string(),
            payload_type: 96,
            direction: crate::types::MediaDirection::SendRecv,
            rids: Vec::new(),
            rid_extension_id: None,
            mid_extension_id: None,
            local_ssrc: Some(7),
            remote_ssrcs: vec![8],
            content: None,
        }];
        let owner = MediaAdapter::media_negotiation_key(&session).unwrap();
        adapter.video.stage(&owner, established.clone());
        adapter.video.commit_staged(&owner);

        // A re-offer without usable video (plain RTP here) stages "no
        // video". Until it commits, the session still has its video.
        let reoffer = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
m=audio 18000 RTP/AVP 0 101\r\na=mid:mic\r\na=rtpmap:0 PCMU/8000\r\n\
a=rtpmap:101 telephone-event/8000\r\n\
m=video 0 RTP/AVP 96\r\na=mid:cam\r\n";
        adapter
            .negotiate_sdp_as_uas_lane_owned(&mut session, reoffer)
            .await
            .unwrap();
        assert_eq!(adapter.video.negotiated(&owner), established);

        // The re-INVITE fails: discarded, nothing changes.
        adapter.discard_staged_media_negotiation_for_session(&session);
        assert_eq!(adapter.video.negotiated(&owner), established);

        // The same re-offer again, and this time its commit fails.
        adapter
            .negotiate_sdp_as_uas_lane_owned(&mut session, reoffer)
            .await
            .unwrap();
        adapter.fail_next_staged_media_commit_for_test();
        adapter
            .commit_staged_media_negotiation_lane_owned(&mut session)
            .await
            .expect_err("injected commit failure");
        assert_eq!(adapter.video.negotiated(&owner), established);

        // The removed section's payload type stays away from audio.
        assert_eq!(adapter.video.diverted_payload_types(&owner), vec![96]);
    }

    /// RFC 3264 §6 and §8: an offered section the adapter does not negotiate
    /// is answered with port 0 in its offered place, and the adapter's own
    /// later offer keeps it there.
    #[tokio::test]
    async fn an_offered_video_section_is_declined_and_kept_in_later_offers() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let mut adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_000,
            16_100,
        );
        adapter.set_media_mode(MediaMode::SignalingOnly { sdp_rtp_port: 9 });
        adapter.set_offered_codecs(vec![0, 8, 101]);
        let mut session = SessionState::new(SessionId("audio-and-video".into()), Role::UAS);
        let offer = "v=0\r\no=- 1 0 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
m=video 18002 RTP/AVP 96\r\na=mid:cam\r\na=rtpmap:96 VP8/90000\r\n\
m=audio 18000 RTP/AVP 0 101\r\na=mid:mic\r\na=rtpmap:0 PCMU/8000\r\n\
a=rtpmap:101 telephone-event/8000\r\n";

        let (answer, config) = adapter
            .negotiate_sdp_as_uas_lane_owned(&mut session, offer)
            .await
            .unwrap();
        let m_lines = |sdp: &str| -> Vec<String> {
            sdp.lines()
                .filter(|line| line.starts_with("m="))
                .map(str::to_string)
                .collect()
        };
        assert_eq!(
            m_lines(&answer),
            vec!["m=video 0 RTP/AVP 96", "m=audio 9 RTP/AVP 0 101"],
            "{answer}"
        );
        assert!(answer.contains("m=video 0 RTP/AVP 96\r\na=mid:cam\r\n"));
        assert!(answer.contains("m=audio 9 RTP/AVP 0 101\r\na=mid:mic\r\n"));
        assert_eq!(config.codec, "PCMU");
        adapter
            .validate_local_sdp_offer(&answer, false)
            .expect("the completed SDP is a usable audio description");

        session.local_sdp = Some(answer);
        let hold = adapter
            .generate_local_sdp_offer_lane_owned(
                &mut session,
                crate::types::MediaDirection::SendOnly,
            )
            .await
            .unwrap();
        let lines = m_lines(&hold);
        assert_eq!(lines.len(), 2, "{hold}");
        assert_eq!(lines[0], "m=video 0 RTP/AVP 96");
        assert!(lines[1].starts_with("m=audio 9 RTP/AVP "), "{hold}");
        assert!(hold.contains("a=mid:cam\r\n") && hold.contains("a=mid:mic\r\n"));
        assert!(hold.contains("a=sendonly\r\n"), "{hold}");
    }

    #[tokio::test]
    async fn invalid_uas_codec_offer_does_not_commit_provisional_srtp_state() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let mut adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_000,
            16_100,
        );
        adapter.set_media_mode(MediaMode::SignalingOnly { sdp_rtp_port: 9 });
        adapter.set_srtp_policy(true, true, vec![CryptoSuite::AesCm128HmacSha1_80]);
        let (_, attrs) =
            SrtpNegotiator::new_offerer(&[CryptoSuite::AesCm128HmacSha1_80]).expect("offerer keys");
        let mut media = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(18_000, "RTP/SAVP")
            .formats(&["0"])
            .rtpmap("0", "PCMU/16000");
        for attr in attrs {
            media = media.crypto_attribute(attr);
        }
        let offer = media.done().build().unwrap().to_string();
        let session_id = SessionId("srtp-codec-rollback".into());
        let mut session = SessionState::new(session_id.clone(), Role::UAS);

        assert!(adapter
            .negotiate_sdp_as_uas_lane_owned(&mut session, &offer)
            .await
            .is_err());
        assert!(session.media_security.is_none());
        assert!(adapter.negotiated_srtp.is_empty());
    }

    /// Sprint 3.5 — strict mode + zero overlap returns
    /// `SDPNegotiationFailed`. The state machine turns this into
    /// `488 Not Acceptable Here` (the same path `srtp_required`
    /// already uses on a plain offer).
    #[test]
    fn strict_default_no_overlap_returns_negotiation_failed() {
        let offer_sdp = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16000, "RTP/AVP")
            .formats(&["97", "98"])
            .rtpmap("97", "VP8/90000")
            .rtpmap("98", "VP9/90000")
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("offer builds")
            .to_string();
        let offer = SdpSession::from_str(&offer_sdp).expect("offer parses");

        let err = compute_answer_formats(
            &offer,
            &[0, 8, 101], /*strict*/
            true,         /*offer_srtp*/
            false,        /*srtp_required*/
            false,
        )
        .unwrap_err();
        assert!(
            matches!(err, SessionError::SDPNegotiationFailed(_)),
            "no overlap must surface as SDPNegotiationFailed → 488 NAH; got {:?}",
            err
        );
    }

    /// Sprint 3.5 — strict matching preserves CN advertisement
    /// when both peers offer it. Offer `0 13 101`, our caps include
    /// `13` (comfort_noise_enabled=true), answer carries `0 13 101`.
    #[test]
    fn strict_with_cn_enabled_keeps_cn_in_intersection() {
        let offer_sdp = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16000, "RTP/AVP")
            .formats(&["0", "13", "101"])
            .rtpmap("0", "PCMU/8000")
            .rtpmap("13", "CN/8000")
            .rtpmap("101", "telephone-event/8000")
            .fmtp("101", "0-15")
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("offer builds")
            .to_string();
        let offer = SdpSession::from_str(&offer_sdp).expect("offer parses");

        let formats = compute_answer_formats(
            &offer,
            &[0, 8, 13, 101], /*strict*/
            true,             /*offer_srtp*/
            false,            /*srtp_required*/
            false,
        )
        .expect("CN-on-both-sides match succeeds");
        assert_eq!(
            formats,
            vec!["0".to_string(), "13".to_string(), "101".to_string()],
            "intersection must include 13 when both sides advertise it"
        );
    }

    #[test]
    fn cn_disabled_offer_omits_pt13_and_rtpmap() {
        // The pre-Sprint-3 baseline shape — no `13`, no CN rtpmap.
        let sdp = build_offer("dlg", 0, "127.0.0.1", 16000);
        assert!(
            sdp.contains("m=audio 16000 RTP/AVP 0 8 101\r\n"),
            "default offer must keep the pre-Sprint-3 format set:\n{}",
            sdp
        );
        assert!(
            !sdp.contains("CN/8000"),
            "default offer must not advertise CN: \n{}",
            sdp
        );
    }

    #[cfg(feature = "opus")]
    #[tokio::test]
    async fn opus_offered_codec_appears_in_generated_offer() {
        // NEXT_STEPS C2 — when Opus (PT 111) is in the configured
        // offered_codecs, the generated SDP offer MUST carry
        // `a=rtpmap:111 opus/48000/2` and list `111` in the m-line
        // format set. The legacy PCMU/PCMA/DTMF still go out alongside
        // when included in the list.
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let controller = Arc::new(MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("opus-offer-test".to_string());
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create session");

        let mut adapter = MediaAdapter::new(
            controller,
            store.clone(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16000,
            16100,
        );
        adapter.set_offered_codecs(vec![0, 8, 111, 101]);
        adapter
            .start_session(&session_id)
            .await
            .expect("start session");

        let sdp = adapter
            .generate_local_sdp_offer(&session_id, crate::types::MediaDirection::SendRecv)
            .await
            .expect("offer builds");

        assert!(
            sdp.contains("a=rtpmap:111 opus/48000/2"),
            "Opus rtpmap must appear in the offer when 111 is in offered_codecs:\n{}",
            sdp
        );
        assert!(
            sdp.contains("a=rtpmap:0 PCMU/8000"),
            "legacy PCMU rtpmap must still appear:\n{}",
            sdp
        );
        assert!(
            sdp.contains(" 111 ") || sdp.contains(" 111\r\n"),
            "m-line format list must include PT 111:\n{}",
            sdp
        );
    }

    #[cfg(feature = "g729")]
    #[tokio::test]
    async fn g729_offer_advertises_annex_b_yes() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let controller = Arc::new(MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("g729-annexb-yes-offer-test".to_string());
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create session");

        let mut adapter = MediaAdapter::new(
            controller,
            store.clone(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16000,
            16100,
        );
        adapter.set_offered_codecs(vec![18, 101]);
        adapter.set_g729_annex_b(true);
        adapter
            .start_session(&session_id)
            .await
            .expect("start session");

        let sdp = adapter
            .generate_local_sdp_offer(&session_id, crate::types::MediaDirection::SendRecv)
            .await
            .expect("offer builds");

        assert!(
            sdp.contains(" RTP/AVP 18 101\r\n"),
            "m-line must advertise PT18:\n{}",
            sdp
        );
        assert!(
            sdp.contains("a=rtpmap:18 G729/8000"),
            "G.729 rtpmap must appear:\n{}",
            sdp
        );
        assert!(
            sdp.contains("a=fmtp:18 annexb=yes"),
            "Annex B enabled offer must advertise annexb=yes:\n{}",
            sdp
        );
    }

    #[cfg(feature = "g729")]
    #[tokio::test]
    async fn g729_offer_advertises_annex_b_no() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let controller = Arc::new(MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("g729-annexb-no-offer-test".to_string());
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create session");

        let mut adapter = MediaAdapter::new(
            controller,
            store.clone(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16000,
            16100,
        );
        adapter.set_offered_codecs(vec![18, 101]);
        adapter.set_g729_annex_b(false);
        adapter
            .start_session(&session_id)
            .await
            .expect("start session");

        let sdp = adapter
            .generate_local_sdp_offer(&session_id, crate::types::MediaDirection::SendRecv)
            .await
            .expect("offer builds");

        assert!(
            sdp.contains("a=fmtp:18 annexb=no"),
            "Annex B disabled offer must advertise annexb=no:\n{}",
            sdp
        );
    }

    #[cfg(feature = "g729")]
    #[tokio::test]
    async fn g729_uas_negotiation_updates_media_core_codec() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let controller = Arc::new(MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("g729-negotiated-media-config-test".to_string());
        store
            .create_session(session_id.clone(), Role::UAS, false)
            .await
            .expect("create session");

        let mut adapter = MediaAdapter::new(
            controller.clone(),
            store.clone(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16000,
            16100,
        );
        adapter.set_offered_codecs(vec![18, 101]);
        adapter.set_g729_annex_b(false);
        adapter
            .start_session(&session_id)
            .await
            .expect("start session");

        let offer_sdp = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(35000, "RTP/AVP")
            .formats(&["18", "101"])
            .rtpmap("18", "G729/8000")
            .fmtp("18", "annexb=no")
            .rtpmap("101", "telephone-event/8000")
            .fmtp("101", "0-15")
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("offer builds")
            .to_string();

        let (answer_sdp, config) = adapter
            .negotiate_sdp_as_uas(&session_id, &offer_sdp)
            .await
            .expect("G.729 offer negotiates");

        assert!(
            answer_sdp.contains("a=fmtp:18 annexb=no"),
            "G.729A answer must keep annexb=no:\n{}",
            answer_sdp
        );
        assert_eq!(config.codec, "G729A");
        assert_eq!(config.payload_type, 18);

        let dialog_id = adapter
            .current_media(&session_id)
            .expect("exact media resource exists")
            .dialog_id;
        let info = controller
            .get_session_info(&dialog_id)
            .await
            .expect("media session exists");
        assert_eq!(info.config.preferred_codec, Some("G729A".to_string()));
        assert_eq!(
            info.config.remote_addr,
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 35000))
        );

        adapter
            .cleanup_session(&session_id)
            .await
            .expect("cleanup media session");
    }

    /// A peer's AMR-WB offer negotiates into a session that actually codes.
    ///
    /// The locally-testable half of interop. A live FreeSWITCH or Asterisk
    /// call exercises the same path plus the wire; this exercises everything
    /// up to it — SDP in, negotiated payload type, clock rate and fmtp out,
    /// then a codec built from exactly those and a frame put through it.
    ///
    /// Four things have to survive together and each was separately broken on
    /// this branch: the codec name, the dynamic payload type, the 16 kHz clock
    /// rate (the shape check refused it), and the `octet-align` that decides
    /// the payload's bit layout.
    #[tokio::test]
    #[cfg(feature = "amr-wb")]
    async fn an_amr_wideband_offer_negotiates_into_a_working_codec() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::{
            MediaSessionController, NEGOTIATED_FMTP_PARAMETER,
        };
        use std::net::Ipv4Addr;

        let controller = Arc::new(MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("amr-wb-offer".to_string());
        store
            .create_session(session_id.clone(), Role::UAS, false)
            .await
            .expect("create session");

        let mut adapter = MediaAdapter::new(
            controller.clone(),
            store.clone(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16400,
            16500,
        );
        adapter.set_offered_codecs(vec![AMR_WB_OA_PT, 101]);
        adapter
            .start_session(&session_id)
            .await
            .expect("start session");

        let pt = AMR_WB_OA_PT.to_string();
        let offer = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(35200, "RTP/AVP")
            .formats(&[pt.as_str()])
            .rtpmap(pt.as_str(), "AMR-WB/16000")
            .fmtp(pt.as_str(), "octet-align=1; mode-set=0,2,4")
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("offer builds")
            .to_string();

        adapter
            .negotiate_sdp_as_uas(&session_id, &offer)
            .await
            .expect("an AMR-WB offer negotiates");

        let dialog_id = adapter
            .current_media(&session_id)
            .expect("media resource exists")
            .dialog_id;
        let config = controller
            .get_session_info(&dialog_id)
            .await
            .expect("media session exists")
            .config;

        assert_eq!(
            config.preferred_codec.as_deref(),
            Some("AMR-WB"),
            "the negotiated codec name did not reach media-core"
        );
        assert_eq!(
            config
                .parameters
                .get(NEGOTIATED_FMTP_PARAMETER)
                .map(String::as_str),
            Some("octet-align=1; mode-set=0,2,4"),
            "the framing did not reach media-core"
        );

        // And the thing that actually matters: a codec built from exactly this
        // negotiation codes a frame. 320 samples, because AMR-WB is 16 kHz --
        // a path that assumed 8 kHz would refuse this and pass a narrowband
        // test.
        use rvoip_media_core::codec::spec::AudioCodecSpec;
        let spec = AudioCodecSpec::new("AMR-WB", AMR_WB_OA_PT, 16_000, 1).with_fmtp(
            config
                .parameters
                .get(NEGOTIATED_FMTP_PARAMETER)
                .map(String::as_str),
        );
        let mut codec = spec.build().expect("the negotiated codec builds");
        let pcm: Vec<i16> = (0..320)
            .map(|i| ((f64::from(i) * 0.05).sin() * 6000.0) as i16)
            .collect();
        let frame = rvoip_media_core::types::AudioFrame::new(pcm, 16_000, 1, 0);
        let payload = codec.encode(&frame).expect("encodes");
        assert!(!payload.is_empty());
        let decoded = codec.decode(&payload).expect("decodes");
        assert_eq!(decoded.samples.len(), 320);
        assert!(
            decoded.samples.iter().any(|&s| s != 0),
            "round trip was silent"
        );

        adapter
            .cleanup_session(&session_id)
            .await
            .expect("cleanup media session");
    }

    /// The negotiated `a=fmtp` string must survive from the peer's SDP into
    /// the media layer's own configuration.
    ///
    /// It did not, for the whole life of the parameter: `NegotiatedConfig`
    /// carried it, `apply_negotiated_media_config` did not take it, and
    /// `MediaConfig::with_negotiated_fmtp` had zero callers -- so the bridge's
    /// AMR framing guard read `None`, compared `""` against `""`, and could
    /// never fire. Every test that looked like coverage stopped one call short
    /// of the boundary.
    ///
    /// The `Config::amr_dtx` switch reaches the media layer, in both
    /// positions.
    ///
    /// DTX was implemented and unit-tested inside media-core for a long time
    /// while being unreachable from any public API: `amr_dtx` was set by
    /// nothing outside one media-core test, so every live call ran with it
    /// off and no configuration could change that. This pins the whole path —
    /// `Config` -> adapter -> the media configuration media-core resolves the
    /// codec from.
    ///
    /// Both positions are asserted, and that is the point rather than
    /// symmetry: on-when-asked proves the switch is not decorative, and
    /// off-by-default proves it is genuinely opt-in for something that
    /// changes what goes on the wire.
    #[cfg(feature = "amr")]
    #[tokio::test]
    async fn the_amr_dtx_switch_reaches_the_media_layer_in_both_positions() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::{MediaSessionController, AMR_DTX_PARAMETER};
        use std::net::Ipv4Addr;

        async fn negotiated_parameters(
            dtx: bool,
            port_base: u16,
            label: &str,
        ) -> std::collections::HashMap<String, String> {
            let controller = Arc::new(MediaSessionController::new());
            let store = Arc::new(SessionStore::new());
            let session_id = SessionId(format!("amr-dtx-{label}"));
            store
                .create_session(session_id.clone(), Role::UAS, false)
                .await
                .expect("create session");

            let mut adapter = MediaAdapter::new(
                controller.clone(),
                store.clone(),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                port_base,
                port_base + 100,
            );
            adapter.set_offered_codecs(vec![AMR_WB_OA_PT, 101]);
            // The one line under test: what a coordinator does with
            // `Config::amr_dtx` at boot.
            adapter.set_amr_dtx(dtx);
            adapter
                .start_session(&session_id)
                .await
                .expect("start session");

            let pt = AMR_WB_OA_PT.to_string();
            let offer = SdpBuilder::new("Session")
                .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
                .connection("IN", "IP4", "127.0.0.1")
                .time("0", "0")
                .media_audio(port_base + 200, "RTP/AVP")
                .formats(&[pt.as_str()])
                .rtpmap(pt.as_str(), "AMR-WB/16000")
                .fmtp(pt.as_str(), "octet-align=1")
                .attribute("sendrecv", None::<String>)
                .done()
                .build()
                .expect("offer builds")
                .to_string();

            adapter
                .negotiate_sdp_as_uas(&session_id, &offer)
                .await
                .expect("an AMR-WB offer negotiates");

            let dialog_id = adapter
                .current_media(&session_id)
                .expect("media resource exists")
                .dialog_id;
            controller
                .get_session_info(&dialog_id)
                .await
                .expect("media session exists")
                .config
                .parameters
        }

        let enabled = negotiated_parameters(true, 16600, "on").await;
        assert_eq!(
            enabled.get(AMR_DTX_PARAMETER).map(String::as_str),
            Some("true"),
            "Config::amr_dtx=true did not reach the media configuration"
        );

        let disabled = negotiated_parameters(false, 16800, "off").await;
        assert!(
            !disabled.contains_key(AMR_DTX_PARAMETER),
            "DTX must stay off unless asked for: it changes what goes on the wire"
        );
    }

    /// G.729 rather than AMR, still: the parameter is codec-agnostic and what
    /// is under test here is carriage rather than interpretation. The AMR
    /// case is `an_amr_wideband_offer_negotiates_into_a_working_codec` above,
    /// which is a different claim -- that the value is not merely carried but
    /// acted on.
    #[cfg(feature = "g729")]
    #[tokio::test]
    async fn negotiated_fmtp_reaches_the_media_layer() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::{
            MediaSessionController, NEGOTIATED_FMTP_PARAMETER,
        };
        use std::net::Ipv4Addr;

        let controller = Arc::new(MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("fmtp-reaches-media-layer".to_string());
        store
            .create_session(session_id.clone(), Role::UAS, false)
            .await
            .expect("create session");

        let mut adapter = MediaAdapter::new(
            controller.clone(),
            store.clone(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16200,
            16300,
        );
        adapter.set_offered_codecs(vec![18, 101]);
        adapter.set_g729_annex_b(false);
        adapter
            .start_session(&session_id)
            .await
            .expect("start session");

        let offer = |fmtp: Option<&str>| {
            let mut media = SdpBuilder::new("Session")
                .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
                .connection("IN", "IP4", "127.0.0.1")
                .time("0", "0")
                .media_audio(35100, "RTP/AVP")
                .formats(&["18"])
                .rtpmap("18", "G729/8000");
            if let Some(fmtp) = fmtp {
                media = media.fmtp("18", fmtp);
            }
            media
                .attribute("sendrecv", None::<String>)
                .done()
                .build()
                .expect("offer builds")
                .to_string()
        };

        adapter
            .negotiate_sdp_as_uas(&session_id, &offer(Some("annexb=no")))
            .await
            .expect("G.729 offer negotiates");

        let dialog_id = adapter
            .current_media(&session_id)
            .expect("exact media resource exists")
            .dialog_id;
        let carried = controller
            .get_session_info(&dialog_id)
            .await
            .expect("media session exists")
            .config
            .parameters
            .get(NEGOTIATED_FMTP_PARAMETER)
            .cloned();
        assert_eq!(
            carried.as_deref(),
            Some("annexb=no"),
            "the peer's fmtp did not reach media-core"
        );

        // And a renegotiation carrying no fmtp must CLEAR it rather than leave
        // the previous generation's string behind. This is the half an
        // insert-only builder gets wrong: the next configuration is seeded
        // from this one, so a stale `octet-align=1` would outlive the
        // negotiation that agreed it and make the bridge refuse a compatible
        // pair.
        adapter
            .negotiate_sdp_as_uas(&session_id, &offer(None))
            .await
            .expect("fmtp-less offer negotiates");
        let after = controller
            .get_session_info(&dialog_id)
            .await
            .expect("media session exists")
            .config
            .parameters
            .get(NEGOTIATED_FMTP_PARAMETER)
            .cloned();
        assert_eq!(
            after, None,
            "a negotiation without fmtp left the previous value in place"
        );

        adapter
            .cleanup_session(&session_id)
            .await
            .expect("cleanup media session");
    }

    #[tokio::test]
    async fn default_offered_codecs_omit_opus() {
        // Regression guard: the C2 default (PCMU + PCMA + DTMF) must
        // not silently start advertising Opus. Adding Opus support
        // when media-core has no `opus` feature would negotiate a
        // codec the encoder can't produce.
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let controller = Arc::new(MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("default-codecs-test".to_string());
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create session");

        let adapter = MediaAdapter::new(
            controller,
            store.clone(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16000,
            16100,
        );
        adapter
            .start_session(&session_id)
            .await
            .expect("start session");

        let sdp = adapter
            .generate_local_sdp_offer(&session_id, crate::types::MediaDirection::SendRecv)
            .await
            .expect("offer builds");

        assert!(
            !sdp.contains("opus"),
            "default offer must not advertise Opus:\n{}",
            sdp
        );
    }

    #[tokio::test]
    async fn stun_offer_advertises_the_live_rtp_socket_mapping() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use rvoip_rtp_core::network::stun::MAGIC_COOKIE;
        use std::net::Ipv4Addr;
        use tokio::net::UdpSocket;

        let stun_socket = UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind mock STUN server");
        let stun_addr = stun_socket.local_addr().expect("mock STUN address");
        let responder = tokio::spawn(async move {
            let mut request = [0u8; 1500];
            let (length, source) = stun_socket
                .recv_from(&mut request)
                .await
                .expect("receive STUN binding request");
            assert!(length >= 20, "STUN request must contain a full header");
            let transaction_id: [u8; 12] = request[8..20].try_into().expect("STUN transaction ID");
            let source_v4 = match source.ip() {
                IpAddr::V4(ip) => ip,
                IpAddr::V6(_) => panic!("test expects an IPv4 RTP socket"),
            };
            let xor_port = source.port() ^ ((MAGIC_COOKIE >> 16) as u16);
            let xor_ip = u32::from_be_bytes(source_v4.octets()) ^ MAGIC_COOKIE;

            let mut response = Vec::with_capacity(32);
            response.extend_from_slice(&0x0101u16.to_be_bytes());
            response.extend_from_slice(&12u16.to_be_bytes());
            response.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
            response.extend_from_slice(&transaction_id);
            response.extend_from_slice(&0x0020u16.to_be_bytes());
            response.extend_from_slice(&8u16.to_be_bytes());
            response.extend_from_slice(&[0, 1]);
            response.extend_from_slice(&xor_port.to_be_bytes());
            response.extend_from_slice(&xor_ip.to_be_bytes());
            stun_socket
                .send_to(&response, source)
                .await
                .expect("send STUN binding response");
            source
        });

        let controller = Arc::new(MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("stun-live-rtp-socket-test".to_string());
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create session");

        let mut adapter = MediaAdapter::new(
            Arc::clone(&controller),
            store,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_000,
            16_100,
        );
        adapter.set_stun_server(Some(stun_addr.to_string()));
        adapter
            .start_session(&session_id)
            .await
            .expect("start media session");

        let exact = adapter
            .current_media(&session_id)
            .expect("exact media resource");
        let info = controller
            .get_session_info(&exact.dialog_id)
            .await
            .expect("media session info");
        let rtp_port = info.rtp_port.expect("allocated RTP port");
        let sdp = adapter
            .generate_local_sdp_offer(&session_id, crate::types::MediaDirection::SendRecv)
            .await
            .expect("offer builds after STUN discovery");
        let stun_source = responder.await.expect("mock STUN responder completes");

        assert_eq!(stun_source.port(), rtp_port);
        assert!(
            sdp.lines()
                .any(|line| line.starts_with(&format!("m=audio {rtp_port} "))),
            "offer did not advertise the STUN-observed RTP port:\n{sdp}"
        );
        assert!(
            sdp.lines().any(|line| line == "c=IN IP4 127.0.0.1"),
            "offer did not advertise the STUN-observed RTP address:\n{sdp}"
        );

        adapter
            .cleanup_session(&session_id)
            .await
            .expect("cleanup media session");
    }

    #[test]
    fn configured_formats_filter_unavailable_codecs() {
        use crate::session_store::SessionStore;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let mut adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            Arc::new(SessionStore::new()),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_000,
            16_100,
        );
        adapter.set_offered_codecs(vec![9, 111, 0, 8, 101]);
        let formats = adapter.effective_offered_formats();
        assert!(!formats.contains(&9), "G.722 must never be advertised");
        #[cfg(feature = "opus")]
        assert!(formats.contains(&111));
        #[cfg(not(feature = "opus"))]
        assert!(!formats.contains(&111));
        assert!(formats.contains(&0));
        assert!(formats.contains(&8));
    }

    #[test]
    fn auxiliary_only_audio_formats_do_not_fall_back_to_pcmu() {
        let formats = vec!["13".to_string(), "101".to_string()];
        // Auxiliary formats are told from codecs by their rtpmap (M5).
        let described = dynamic_audio_offer("101", "telephone-event/8000");
        assert_eq!(select_primary_audio_payload(&described, &formats), None);
    }

    /// A minimal audio offer with one dynamic payload type and its rtpmap.
    fn dynamic_audio_offer(pt: &str, rtpmap: &str) -> SdpSession {
        SdpBuilder::new("Session")
            .origin("-", "1", "1", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16_000, "RTP/AVP")
            .formats(&[pt])
            .rtpmap(pt, rtpmap)
            .done()
            .build()
            .unwrap()
    }

    #[test]
    #[cfg(feature = "amr-wb")]
    fn dynamic_payload_types_are_resolved_from_the_rtpmap_not_assumed_to_be_opus() {
        // The whole dynamic range used to be hardcoded to Opus, so an AMR-WB
        // offer on any PT above 95 was rejected. Which codec a dynamic PT
        // carries is decided by the encoding name the peer declared.
        let offer = dynamic_audio_offer("100", "AMR-WB/16000");
        assert!(sdp_payload_codec_available(&offer, 100));

        let (codec, clock_rate, channels) =
            negotiated_audio_shape_from_sdp(&offer, 100, false).unwrap();
        assert_eq!(codec, "AMR-WB");
        assert_eq!(clock_rate, 16_000);
        assert_eq!(channels, 1);
    }

    #[test]
    #[cfg(feature = "amr-nb")]
    fn amr_narrowband_is_resolved_on_a_dynamic_payload_type() {
        let offer = dynamic_audio_offer("98", "AMR/8000");
        assert!(sdp_payload_codec_available(&offer, 98));
        let (codec, clock_rate, _) = negotiated_audio_shape_from_sdp(&offer, 98, false).unwrap();
        assert_eq!(codec, "AMR");
        assert_eq!(clock_rate, 8_000);
    }

    #[test]
    #[cfg(all(feature = "amr-wb", feature = "opus"))]
    fn amr_and_opus_coexist_in_the_dynamic_range() {
        // Both must be resolvable on arbitrary dynamic payload types, which is
        // the point of dispatching on the encoding name.
        let amr = dynamic_audio_offer("111", "AMR-WB/16000");
        assert_eq!(
            negotiated_audio_shape_from_sdp(&amr, 111, false).unwrap().0,
            "AMR-WB"
        );
        let opus = dynamic_audio_offer("104", "opus/48000/2");
        assert_eq!(
            negotiated_audio_shape_from_sdp(&opus, 104, false)
                .unwrap()
                .0,
            "opus"
        );
    }

    #[test]
    #[cfg(feature = "amr-wb")]
    fn amr_wideband_with_the_wrong_clock_rate_is_rejected() {
        // AMR-WB is 16 kHz. An offer claiming 8 kHz is malformed, and its
        // clock rate is what distinguishes it from AMR when both are present.
        let offer = dynamic_audio_offer("100", "AMR-WB/8000");
        assert!(negotiated_audio_shape_from_sdp(&offer, 100, false).is_err());
        assert!(!sdp_payload_codec_available(&offer, 100));
    }

    #[test]
    fn unknown_dynamic_encodings_are_still_rejected() {
        // Widening the dynamic range must not turn it into a wildcard.
        let offer = dynamic_audio_offer("100", "SPEEX/16000");
        assert!(!sdp_payload_codec_available(&offer, 100));
        assert!(negotiated_audio_shape_from_sdp(&offer, 100, false).is_err());
    }

    #[test]
    #[cfg(feature = "amr-wb")]
    fn amr_fmtp_is_read_out_of_the_offer_verbatim() {
        // Scope: this asserts the SDP parser hands back the parameter string
        // unchanged. It says nothing about whether the value survives into
        // media-core -- for a long time it did not, and this test's previous
        // name claimed otherwise while the body never crossed the boundary.
        // `negotiated_fmtp_reaches_the_media_layer` below is the one that
        // crosses it.
        let offer = SdpBuilder::new("Session")
            .origin("-", "1", "1", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16_000, "RTP/AVP")
            .formats(&["100"])
            .rtpmap("100", "AMR-WB/16000")
            .fmtp("100", "octet-align=1; mode-set=0,1,2")
            .done()
            .build()
            .unwrap();

        let params = audio_fmtp_params(&offer, 100).expect("fmtp must be carried");
        assert!(params.contains("octet-align=1"), "{params}");
        assert!(params.contains("mode-set=0,1,2"), "{params}");
    }

    #[test]
    fn a_payload_type_without_fmtp_reports_none_rather_than_empty() {
        // Absent is meaningful for AMR — it selects every RFC 4867 default —
        // so it must be distinguishable from an empty parameter string.
        let offer = dynamic_audio_offer("100", "AMR-WB/16000");
        assert_eq!(audio_fmtp_params(&offer, 100), None);
        // And a payload type that is not present at all.
        assert_eq!(audio_fmtp_params(&offer, 99), None);
    }

    #[test]
    #[cfg(feature = "amr-wb")]
    fn an_answer_on_a_peers_payload_type_carries_its_rtpmap() {
        // Found by Asterisk, not by a test: it offers AMR on PT 98, we
        // answered `m=audio ... 98` with an `a=fmtp:98` and no `a=rtpmap:98`,
        // and it replied 488 Not Acceptable Here. For a dynamic payload type
        // the number alone means nothing, so the answer must describe it.
        //
        // Two rvoip endpoints never hit this: they use the same constants, so
        // the local table always had an answer.
        let offer = SdpBuilder::new("Session")
            .origin("-", "1", "1", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16_000, "RTP/AVP")
            .formats(&["98"])
            .rtpmap("98", "AMR/8000")
            .fmtp("98", "octet-align=1")
            .done()
            .build()
            .unwrap();

        assert_eq!(
            answer_rtpmap_for_pt(&offer, 98).as_deref(),
            Some("AMR/8000"),
            "an answer on the peer's number must echo its rtpmap"
        );
        // A static type still comes from the local table.
        assert_eq!(
            answer_rtpmap_for_pt(&offer, 0).as_deref(),
            Some("PCMU/8000")
        );
        // And an unmapped dynamic type yields nothing rather than a guess.
        assert_eq!(answer_rtpmap_for_pt(&offer, 99), None);
    }

    #[cfg(feature = "amr-wb")]
    #[test]
    fn amr_matches_a_peers_own_dynamic_payload_type() {
        // Asterisk and most handsets pick their own number for AMR. Opus
        // already has this remap; AMR did not, so a peer offering AMR-WB on
        // 96 got a 488 even though we support exactly that codec. Our own
        // call test passed only because both ends used our private constants.
        let offer = SdpBuilder::new("Session")
            .origin("-", "1", "1", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16_000, "RTP/AVP")
            .formats(&["96", "101"])
            .rtpmap("96", "AMR-WB/16000")
            .fmtp("96", "octet-align=1")
            .rtpmap("101", "telephone-event/8000")
            .done()
            .build()
            .unwrap();

        let answer = compute_answer_formats(&offer, &[AMR_WB_OA_PT, 101], true, false, false)
            .expect("a peer's own dynamic payload type for AMR must negotiate");
        assert_eq!(
            answer.first().map(String::as_str),
            Some("96"),
            "the answer must use the peer's number, not ours: {answer:?}"
        );
    }

    /// What we advertise and what we transmit must be the same framing.
    ///
    /// The answer's fmtp came from a fixed per-PT table while the codec was
    /// configured from the *offer's* fmtp. A peer offering `octet-align=1` on
    /// PT 104 — our bandwidth-efficient number — was accepted, answered with
    /// no fmtp at all, and then sent octet-aligned frames. Unparseable audio
    /// with no error anywhere, which is the exact failure the bridge's framing
    /// guard exists to catch one layer up.
    #[test]
    fn the_answers_framing_matches_what_the_codec_is_given() {
        for (offer_pt, offered_fmtp) in [
            (AMR_WB_BE_PT, Some("octet-align=1")),
            (AMR_WB_OA_PT, Some("octet-align=1")),
            (AMR_WB_BE_PT, None),
            (AMR_NB_BE_PT, Some("octet-align=1")),
        ] {
            let pt = offer_pt.to_string();
            let mut media = SdpBuilder::new("Session")
                .origin("-", "1", "1", "IN", "IP4", "127.0.0.1")
                .connection("IN", "IP4", "127.0.0.1")
                .time("0", "0")
                .media_audio(16_000, "RTP/AVP")
                .formats(&[pt.as_str()])
                .rtpmap(
                    pt.as_str(),
                    if offer_pt >= AMR_NB_BE_PT {
                        "AMR/8000"
                    } else {
                        "AMR-WB/16000"
                    },
                );
            if let Some(fmtp) = offered_fmtp {
                media = media.fmtp(pt.as_str(), fmtp);
            }
            let offer = media.done().build().unwrap();

            // What the codec will be configured with.
            let to_codec = audio_fmtp_params(&offer, offer_pt).unwrap_or_default();
            // What we would put in the answer.
            let advertised = answer_fmtp_for_pt(&offer, offer_pt, false).unwrap_or_default();

            let transmits_octet_aligned = to_codec.contains("octet-align=1");
            let advertises_octet_aligned = advertised.contains("octet-align=1");
            assert_eq!(
                transmits_octet_aligned, advertises_octet_aligned,
                "PT {offer_pt} offered {offered_fmtp:?}: we would transmit \
                 octet-aligned={transmits_octet_aligned} while advertising \
                 octet-aligned={advertises_octet_aligned} ({advertised:?})"
            );
        }
    }

    #[test]
    #[cfg(feature = "amr-wb")]
    fn amr_offers_advertise_each_framing_as_its_own_payload_type() {
        // RFC 4867 §8.3.1: transport configurations are mutually incompatible
        // bit patterns, so they are separate payload types rather than
        // negotiated down. Bandwidth-efficient is the default and needs no
        // fmtp; octet-aligned must say so.
        assert_eq!(rtpmap_for_pt(AMR_WB_BE_PT), Some("AMR-WB/16000"));
        assert_eq!(rtpmap_for_pt(AMR_WB_OA_PT), Some("AMR-WB/16000"));
        // Bandwidth-efficient states itself by omitting `octet-align`; both
        // framings decline redundancy explicitly, because an absent `max-red`
        // means *no limit* rather than none.
        assert_eq!(
            fmtp_for_pt_with_g729_annex_b(AMR_WB_BE_PT, false),
            Some("max-red=0")
        );
        assert_eq!(
            fmtp_for_pt_with_g729_annex_b(AMR_WB_OA_PT, false),
            Some("octet-align=1; max-red=0")
        );
        assert!(payload_codec_available(AMR_WB_BE_PT));
        assert!(payload_codec_available(AMR_WB_OA_PT));
    }

    #[test]
    fn uac_answer_rejects_unoffered_unsupported_and_changed_payloads() {
        let offer = SdpBuilder::new("Session")
            .origin("-", "1", "1", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16_000, "RTP/AVP")
            .formats(&["0", "111"])
            .rtpmap("0", "PCMU/8000")
            .rtpmap("111", "opus/48000/2")
            .done()
            .build()
            .unwrap();
        let unoffered = SdpBuilder::new("Session")
            .origin("-", "2", "2", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16_002, "RTP/AVP")
            .formats(&["96"])
            .rtpmap("96", "opus/48000/2")
            .done()
            .build()
            .unwrap();
        assert!(validate_uac_audio_answer(&offer, &unoffered, true).is_err());

        // Real carriers append telephone-event (101) to an answer even when
        // the offer did not list it; that auxiliary format must be ignored, and
        // the offered primary format selected.
        let carrier_answer = SdpBuilder::new("Session")
            .origin("-", "2", "2", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16_002, "RTP/AVP")
            .formats(&["0", "101"])
            .rtpmap("0", "PCMU/8000")
            .rtpmap("101", "telephone-event/8000")
            .done()
            .build()
            .unwrap();
        let (payload_type, codec, clock_rate, channels) =
            validate_uac_audio_answer(&offer, &carrier_answer, true).expect("carrier answer");
        assert_eq!(
            (payload_type, codec.as_str(), clock_rate, channels),
            (0, "PCMU", 8_000, 1)
        );

        let changed = SdpBuilder::new("Session")
            .origin("-", "3", "3", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16_002, "RTP/AVP")
            .formats(&["111"])
            .rtpmap("111", "PCMU/8000")
            .done()
            .build()
            .unwrap();
        assert!(validate_uac_audio_answer(&offer, &changed, true).is_err());

        let unsupported_offer = SdpBuilder::new("Session")
            .origin("-", "4", "4", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16_000, "RTP/AVP")
            .formats(&["9"])
            .rtpmap("9", "G722/8000")
            .done()
            .build()
            .unwrap();
        let unsupported_answer = SdpBuilder::new("Session")
            .origin("-", "5", "5", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16_002, "RTP/AVP")
            .formats(&["9"])
            .rtpmap("9", "G722/8000")
            .done()
            .build()
            .unwrap();
        assert!(validate_uac_audio_answer(&unsupported_offer, &unsupported_answer, true).is_err());
    }

    #[cfg(feature = "opus")]
    #[test]
    fn dynamic_opus_payload_is_matched_and_preserved() {
        let offer = SdpBuilder::new("Session")
            .origin("-", "1", "1", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16_000, "RTP/AVP")
            .formats(&["96"])
            .rtpmap("96", "OpUs/48000/1")
            .done()
            .build()
            .unwrap();
        let formats = compute_answer_formats(&offer, &[0, 8, 111], true, false, false).unwrap();
        assert_eq!(formats, vec!["96"]);
        let (codec, clock_rate, channels) =
            negotiated_audio_shape_from_sdp(&offer, 96, false).unwrap();
        assert_eq!(codec, "opus");
        assert_eq!(clock_rate, 48_000);
        assert_eq!(channels, 1);
    }

    #[test]
    fn lane_owned_sdp_origin_increments_version_across_calls() {
        // RFC 3264 §8 — every fresh local SDP body on a session must
        // carry a strictly greater `o=` version. The pure mutation runs on
        // the executor's working state; the canonical lane commit publishes
        // it with the rest of the transition.
        use crate::state_table::types::Role;

        let session_id = SessionId("test-version-bump".to_string());
        let mut session = SessionState::new(session_id, Role::UAC);
        let (sess1, v_initial) = advance_sdp_origin(&mut session);
        let (sess2, v_hold) = advance_sdp_origin(&mut session);
        let (sess3, v_resume) = advance_sdp_origin(&mut session);

        // o= session-id must stay stable across re-INVITEs on the same
        // dialog (RFC 3264 §6 + §8) — only the version advances.
        assert_eq!(
            sess1, sess2,
            "session-id must not change between offer and hold re-INVITE"
        );
        assert_eq!(
            sess1, sess3,
            "session-id must not change between offer and resume re-INVITE"
        );

        // Strict version monotonicity, RFC 3264 §8.
        assert!(
            v_hold > v_initial,
            "hold re-INVITE version ({}) must exceed initial offer ({})",
            v_hold,
            v_initial
        );
        assert!(
            v_resume > v_hold,
            "resume re-INVITE version ({}) must exceed hold ({})",
            v_resume,
            v_hold
        );
    }

    #[test]
    fn port_zero_rejection_emits_m_audio_zero_with_offered_proto() {
        // RFC 3264 §6 / RFC 4568 §7.3: when we decline an offered
        // m-line (here: peer offered SRTP, our policy is plaintext),
        // the answer's m-line port must be 0 and the proto must echo
        // the offer's proto so the peer distinguishes a policy
        // rejection from a parse error.
        let sdp = build_port_zero_rejection_sdp("1234", 7, "192.0.2.10", "RTP/SAVP")
            .expect("rejection SDP builds");

        assert!(
            sdp.contains("m=audio 0 RTP/SAVP"),
            "rejection answer must carry port=0 and the offered proto:\n{}",
            sdp
        );
        assert!(
            sdp.contains("o=- 1234 7 IN IP4 192.0.2.10"),
            "rejection answer must carry the supplied origin line:\n{}",
            sdp
        );
        assert!(
            sdp.contains("c=IN IP4 192.0.2.10"),
            "rejection answer must include a c= line:\n{}",
            sdp
        );
        assert!(
            !sdp.contains("a=crypto"),
            "rejection answer must not advertise any crypto attributes:\n{}",
            sdp
        );
    }

    #[test]
    fn port_zero_rejection_echoes_avp_proto_when_offered() {
        // If peer ever offers plaintext but we still want to decline
        // (e.g. require_srtp branch wired through this helper later),
        // the proto echoed must be `RTP/AVP`, not the SAVP default.
        let sdp = build_port_zero_rejection_sdp("1", 0, "10.0.0.1", "RTP/AVP")
            .expect("rejection SDP builds");

        assert!(
            sdp.contains("m=audio 0 RTP/AVP"),
            "rejection must echo the offered proto verbatim:\n{}",
            sdp
        );
    }

    #[test]
    fn public_rtp_addr_with_zero_port_keeps_local_port() {
        // The override semantics: when `media_public_addr` carries an
        // IP-only mapping (port 0), advertise the public IP but keep
        // the per-session local port. Useful for SBC-fronted setups
        // where the port doesn't change but the IP does.
        let public: SocketAddr = "203.0.113.42:0".parse().unwrap();
        let public_opt = Some(public);
        let local_fallback: std::net::IpAddr = "192.168.1.10".parse().unwrap();
        let local_port_fallback: u16 = 16000;

        let advertised_ip = public_opt.map(|sa| sa.ip()).unwrap_or(local_fallback);
        let port = public_opt
            .filter(|sa| sa.port() != 0)
            .map(|sa| sa.port())
            .unwrap_or(local_port_fallback);

        assert_eq!(advertised_ip.to_string(), "203.0.113.42");
        assert_eq!(port, 16000, "zero port must defer to local_port_fallback");
    }

    #[tokio::test]
    async fn uas_plain_avp_answer_uses_allocated_rtp_port() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let controller = Arc::new(MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("uas-plain-avp-answer-test".to_string());
        store
            .create_session(session_id.clone(), Role::UAS, false)
            .await
            .expect("create session");

        let adapter = MediaAdapter::new(
            controller,
            store,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16000,
            16100,
        );
        adapter
            .start_session(&session_id)
            .await
            .expect("start media session");

        let offer_sdp = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(35000, "RTP/AVP")
            .formats(&["0"])
            .rtpmap("0", "PCMU/8000")
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("offer builds")
            .to_string();

        let (answer_sdp, config) = adapter
            .negotiate_sdp_as_uas(&session_id, &offer_sdp)
            .await
            .expect("plain RTP offer negotiates");
        let parsed = SdpSession::from_str(&answer_sdp).expect("answer parses");
        let media = parsed
            .media_descriptions
            .iter()
            .find(|media| media.media == "audio")
            .expect("audio media line");

        assert_eq!(media.protocol, "RTP/AVP");
        assert_eq!(media.formats, vec!["0".to_string()]);
        assert_eq!(media.port, config.local_addr.port());
        assert_ne!(
            media.port, 5060,
            "SDP answer must advertise the allocated RTP port, not the SIP listener port"
        );

        adapter
            .cleanup_session(&session_id)
            .await
            .expect("cleanup media session");
    }

    #[tokio::test]
    async fn teardown_during_media_create_rolls_back_exact_allocated_dialog() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let controller = Arc::new(MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("teardown-during-media-create".to_string());
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create exact session");
        let handle = store
            .lifecycle_handle(&session_id)
            .expect("exact lifecycle handle");
        let expected_dialog = DialogId::new(format!(
            "media-{}-{}",
            session_id.0,
            handle.key().resource_generation_suffix()
        ));
        let adapter = MediaAdapter::new(
            Arc::clone(&controller),
            Arc::clone(&store),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_000,
            16_100,
        );
        adapter
            .pause_media_create_after_allocation
            .store(true, Ordering::Release);

        let create_adapter = adapter.clone();
        let create_session_id = session_id.clone();
        let create =
            tokio::spawn(async move { create_adapter.create_session(&create_session_id).await });
        tokio::time::timeout(
            Duration::from_secs(3),
            adapter.media_create_allocated.notified(),
        )
        .await
        .expect("media allocation pause was reached");
        assert!(controller
            .get_session_info(&expected_dialog)
            .await
            .is_some());
        assert!(
            adapter.media_resources.is_empty(),
            "exact resource binding must remain unpublished before owned commit"
        );
        assert!(
            store.registry().get_media_handle_exact(&handle).is_none(),
            "canonical registry association must remain unpublished before owned commit"
        );
        assert!(
            controller.get_media_id(&session_id.0).is_none(),
            "media-core compatibility mapping must remain unpublished"
        );

        let remove_store = Arc::clone(&store);
        let remove_session_id = session_id.clone();
        let remove =
            tokio::spawn(async move { remove_store.remove_session(&remove_session_id).await });
        let create_result = tokio::time::timeout(Duration::from_secs(3), create)
            .await
            .expect("retained media creator should observe teardown")
            .expect("media creator task");
        assert!(create_result.is_err());
        tokio::time::timeout(Duration::from_secs(3), remove)
            .await
            .expect("exact teardown should await and finish rollback")
            .expect("remove task")
            .expect("remove exact session");

        assert!(controller
            .get_session_info(&expected_dialog)
            .await
            .is_none());
        assert!(adapter.media_create_reservations.is_empty());
        assert!(adapter.media_resources.is_empty());
        assert!(store.registry().get_media_retained_exact(&handle).is_none());
        assert_eq!(
            adapter.cleanup_attempt_total.load(Ordering::Relaxed),
            1,
            "allocation rollback must stop the exact dialog once"
        );
    }

    #[tokio::test]
    async fn stale_exact_audio_authority_cannot_target_reused_media_session() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let controller = Arc::new(MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("exact-audio-reuse".to_string());
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create media generation A");
        let generation_a = store
            .lifecycle_handle(&session_id)
            .expect("generation A exact handle");
        let adapter = MediaAdapter::new(
            controller,
            Arc::clone(&store),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_200,
            16_300,
        );
        adapter
            .start_session(&session_id)
            .await
            .expect("allocate generation A media");

        store
            .remove_session_exact(&generation_a)
            .await
            .expect("retire generation A and release exact media");
        assert!(
            store.authority().elapse_reuse_horizon_for_test(&session_id),
            "expire media anti-reuse horizon"
        );
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create media generation B");
        let generation_b = store
            .lifecycle_handle(&session_id)
            .expect("generation B exact handle");
        assert_ne!(generation_a, generation_b);
        adapter
            .start_session(&session_id)
            .await
            .expect("allocate generation B media");

        let stale_frame = AudioFrame::new(vec![0; 160], 8_000, 1, 0);
        assert!(adapter
            .send_audio_frame_exact(&generation_a, stale_frame)
            .await
            .is_err());
        assert!(adapter
            .subscribe_to_audio_frames_exact(&generation_a)
            .await
            .is_err());
        assert!(adapter
            .set_audio_source_exact(&generation_a, AudioSource::PassThrough)
            .await
            .is_err());
        assert!(
            adapter.media_for_handle_exact(&generation_b).is_some(),
            "stale generation-A audio work must leave generation B media intact"
        );

        store
            .remove_session_exact(&generation_b)
            .await
            .expect("cleanup generation B");
    }

    #[tokio::test]
    async fn stale_media_negotiation_cleanup_cannot_cross_session_generation_reuse() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("exact-negotiation-reuse".to_string());
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create generation A");
        let generation_a = store
            .lifecycle_handle(&session_id)
            .expect("generation A handle");
        store
            .remove_session_exact(&generation_a)
            .await
            .expect("retire generation A");
        assert!(store.authority().elapse_reuse_horizon_for_test(&session_id));
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create generation B");
        let generation_b = store
            .lifecycle_handle(&session_id)
            .expect("generation B handle");

        let adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            store,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_400,
            16_500,
        );
        let staged = StagedMediaNegotiation {
            config: NegotiatedConfig {
                local_addr: "127.0.0.1:16400".parse().unwrap(),
                remote_addr: "127.0.0.1:16402".parse().unwrap(),
                codec: "PCMU".to_string(),
                payload_type: 0,
                clock_rate: 8_000,
                channels: 1,
                negotiated_fmtp: None,
                local_direction: crate::types::MediaDirection::SendRecv,
                remote_direction: crate::types::MediaDirection::SendRecv,
            },
            stable_local_direction: crate::types::MediaDirection::SendRecv,
            srtp_negotiated: false,
            rtcp_mux: false,
            rtcp_xr: false,
            remote_rtcp_addr: None,
            telephone_event: Some(Default::default()),
            comfort_noise: false,
            #[cfg(feature = "dtls-srtp")]
            dtls: None,
            ice: None,
        };
        adapter.staged_media_negotiations.insert(
            MediaNegotiationKey::Exact(generation_a.clone()),
            staged.clone(),
        );
        adapter
            .staged_media_negotiations
            .insert(MediaNegotiationKey::Exact(generation_b.clone()), staged);
        // Both generations staged video too; B then commits another.
        let video = |ssrc| {
            vec![crate::adapters::video::NegotiatedVideo {
                mid: "cam".to_string(),
                payload_type: 96,
                direction: crate::types::MediaDirection::SendRecv,
                rids: Vec::new(),
                rid_extension_id: None,
                mid_extension_id: None,
                local_ssrc: Some(ssrc),
                remote_ssrcs: Vec::new(),
                content: None,
            }]
        };
        let key_a = MediaNegotiationKey::Exact(generation_a.clone());
        let key_b = MediaNegotiationKey::Exact(generation_b.clone());
        adapter.video.stage(&key_a, video(1));
        adapter.video.stage(&key_b, video(2));
        adapter.video.commit_staged(&key_b);
        adapter.video.stage(&key_b, video(3));

        adapter.discard_staged_media_negotiation_exact(&generation_a);

        // B's committed and staged video survive A's discard and A's
        // cleanup, with the payload type still diverted.
        assert_eq!(adapter.negotiated_video(&session_id), video(2));
        adapter.video.forget(&key_a, &session_id, false);
        assert!(adapter.video.holds_nothing_of(&key_a));
        assert_eq!(adapter.negotiated_video(&session_id), video(2));
        // A touching video after its cleanup does not shadow B.
        adapter.video.stage(&key_a, Vec::new());
        adapter.video.commit_staged(&key_a);
        assert_eq!(adapter.negotiated_video(&session_id), video(2));
        adapter.video.forget(&key_a, &session_id, false);
        assert_eq!(adapter.video.diverted_payload_types(&key_b), vec![96]);
        assert_eq!(adapter.video.commit_staged(&key_b), Some(video(3)));
        adapter.video.stage(&key_b, video(4));

        assert!(!adapter
            .staged_media_negotiations
            .contains_key(&MediaNegotiationKey::Exact(generation_a)));
        assert!(adapter
            .staged_media_negotiations
            .contains_key(&MediaNegotiationKey::Exact(generation_b)));
    }

    /// The per-session video switches are held only for a session that has
    /// a current generation: one set for an unknown or finished session is
    /// ignored, and switching a content back on drops the entry.
    #[tokio::test]
    async fn video_switches_of_a_session_without_a_lifetime_hold_nothing() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let store = Arc::new(SessionStore::new());
        let live = SessionId("video-switch-live".to_string());
        store
            .create_session(live.clone(), Role::UAS, false)
            .await
            .expect("create the live session");
        let mut adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            store.clone(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_600,
            16_700,
        );
        adapter.set_video_config(Some(crate::adapters::video::VideoConfig::default()));

        let gone = SessionId("video-switch-gone".to_string());
        adapter.set_video_enabled(&gone, true);
        adapter.set_video_offered(&gone, true);
        adapter.set_video_content_enabled(&gone, "slides", false);
        assert!(adapter.video.offered(&gone).is_none());
        assert!(adapter.video.disabled_contents(&gone).is_empty());
        assert!(!adapter.video.holds_switches_of(&gone));

        adapter.set_video_enabled(&live, true);
        adapter.set_video_content_enabled(&live, "slides", false);
        assert!(adapter.video.holds_switches_of(&live));
        assert_eq!(adapter.video.disabled_contents(&live), vec!["slides"]);
        adapter.set_video_content_enabled(&live, "slides", true);
        assert!(adapter.video.disabled_contents(&live).is_empty());

        // has_video_content reads the current generation's committed video.
        let handle = store.lifecycle_handle(&live).expect("live handle");
        let key = MediaAdapter::exact_media_negotiation_key(&handle);
        let section = |mid: &str, content: Option<&str>| crate::adapters::video::NegotiatedVideo {
            mid: mid.to_string(),
            payload_type: 96,
            direction: crate::types::MediaDirection::SendRecv,
            rids: Vec::new(),
            rid_extension_id: None,
            mid_extension_id: None,
            local_ssrc: Some(1),
            remote_ssrcs: Vec::new(),
            content: content.map(str::to_string),
        };
        assert!(!adapter.has_video_content(&live, "slides"));
        adapter.video.stage(&key, vec![section("1", None)]);
        assert!(
            !adapter.has_video_content(&live, "slides"),
            "staged video is not the session's yet"
        );
        adapter.video.commit_staged(&key);
        assert!(!adapter.has_video_content(&live, "slides"));
        adapter.video.stage(
            &key,
            vec![section("1", None), section("3", Some("main, Slides"))],
        );
        adapter.video.commit_staged(&key);
        assert!(adapter.has_video_content(&live, "slides"));
        assert!(adapter.has_video_content(&live, "SLIDES"));
        assert!(!adapter.has_video_content(&live, "speaker"));
        assert!(!adapter.has_video_content(&gone, "slides"));

        store
            .remove_session_exact(&handle)
            .await
            .expect("remove the live session");
        // Once the session is gone, nothing new is held for it.
        adapter.video.forget(
            &MediaAdapter::exact_media_negotiation_key(&handle),
            &live,
            true,
        );
        adapter.set_video_content_enabled(&live, "slides", false);
        adapter.set_video_enabled(&live, false);
        assert!(!adapter.video.holds_switches_of(&live));
    }

    #[tokio::test]
    async fn stale_prepared_media_finalization_cannot_cross_session_generation_reuse() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("exact-prepared-negotiation-reuse".to_string());
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create generation A");
        let generation_a = store
            .lifecycle_handle(&session_id)
            .expect("generation A handle");
        store
            .remove_session_exact(&generation_a)
            .await
            .expect("retire generation A");
        assert!(store.authority().elapse_reuse_horizon_for_test(&session_id));
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create generation B");
        let generation_b = store
            .lifecycle_handle(&session_id)
            .expect("generation B handle");

        let mut adapter = MediaAdapter::new(
            Arc::new(MediaSessionController::new()),
            store,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_400,
            16_500,
        );
        adapter.set_media_mode(MediaMode::SignalingOnly { sdp_rtp_port: 9 });
        let staged = StagedMediaNegotiation {
            config: NegotiatedConfig {
                local_addr: "127.0.0.1:16400".parse().unwrap(),
                remote_addr: "127.0.0.1:16402".parse().unwrap(),
                codec: "PCMU".to_string(),
                payload_type: 0,
                clock_rate: 8_000,
                channels: 1,
                negotiated_fmtp: None,
                local_direction: crate::types::MediaDirection::SendRecv,
                remote_direction: crate::types::MediaDirection::SendRecv,
            },
            stable_local_direction: crate::types::MediaDirection::SendRecv,
            srtp_negotiated: false,
            rtcp_mux: false,
            rtcp_xr: false,
            remote_rtcp_addr: None,
            telephone_event: Some(Default::default()),
            comfort_noise: false,
            #[cfg(feature = "dtls-srtp")]
            dtls: None,
            ice: None,
        };
        adapter.staged_media_negotiations.insert(
            MediaNegotiationKey::Exact(generation_a.clone()),
            staged.clone(),
        );
        adapter
            .staged_media_negotiations
            .insert(MediaNegotiationKey::Exact(generation_b.clone()), staged);
        let mut working = SessionState::new(session_id, Role::UAC);
        working.lifecycle_handle = Some(generation_a.clone());
        let prepared = adapter
            .prepare_staged_media_negotiation_lane_owned(&mut working)
            .await
            .expect("prepare generation A");

        working.lifecycle_handle = Some(generation_b.clone());
        adapter
            .finalize_prepared_media_negotiation_lane_owned(&mut working, prepared)
            .await
            .expect_err("stale prepared authority must fail closed");

        assert!(!adapter
            .staged_media_negotiations
            .contains_key(&MediaNegotiationKey::Exact(generation_a)));
        assert!(adapter
            .staged_media_negotiations
            .contains_key(&MediaNegotiationKey::Exact(generation_b)));
    }

    #[tokio::test]
    async fn failed_commit_after_srtp_swap_restores_stable_media() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use rvoip_rtp_core::srtp::{SrtpContext, SrtpCryptoKey, SRTP_AES128_CM_SHA1_80};
        use std::net::Ipv4Addr;

        let controller = Arc::new(MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("post-srtp-swap-rollback".to_string());
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create exact session");
        let adapter = MediaAdapter::new(
            Arc::clone(&controller),
            Arc::clone(&store),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_400,
            16_500,
        );
        let dialog_id = adapter
            .create_session(&session_id)
            .await
            .expect("create managed media");
        let handle = store
            .lifecycle_handle(&session_id)
            .expect("exact lifecycle handle");
        let mut working = store
            .get_session_exact(&handle)
            .await
            .expect("load exact session");
        working.media_session_id = Some(dialog_id.clone());
        working.media_session_ready = true;
        working.local_media_direction = crate::types::MediaDirection::SendRecv;

        let before = controller
            .get_session_info(&dialog_id)
            .await
            .expect("stable lower media");
        let make_context = |key_byte, salt_byte| {
            SrtpContext::new(
                SRTP_AES128_CM_SHA1_80,
                SrtpCryptoKey::new(vec![key_byte; 16], vec![salt_byte; 14]),
            )
            .expect("test SRTP context")
        };
        let key = MediaNegotiationKey::Exact(handle.clone());
        adapter.negotiated_srtp.insert(
            key.clone(),
            SrtpPair {
                send_ctx: make_context(0x11, 0x22),
                recv_ctx: make_context(0x33, 0x44),
                suite: CryptoSuite::AesCm128HmacSha1_80,
            },
        );
        adapter.staged_media_negotiations.insert(
            key,
            StagedMediaNegotiation {
                config: NegotiatedConfig {
                    local_addr: before.config.local_addr,
                    remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 35_000),
                    codec: "PCMA".to_string(),
                    payload_type: 8,
                    clock_rate: 8_000,
                    channels: 1,
                    negotiated_fmtp: None,
                    local_direction: crate::types::MediaDirection::Inactive,
                    remote_direction: crate::types::MediaDirection::SendRecv,
                },
                stable_local_direction: crate::types::MediaDirection::SendRecv,
                srtp_negotiated: true,
                rtcp_mux: false,
                rtcp_xr: false,
                remote_rtcp_addr: None,
                telephone_event: Some(Default::default()),
                comfort_noise: false,
                #[cfg(feature = "dtls-srtp")]
                dtls: None,
                ice: None,
            },
        );
        adapter
            .fail_media_commit_after_srtp_swap
            .store(true, Ordering::Release);

        let error = adapter
            .commit_staged_media_negotiation_lane_owned(&mut working)
            .await
            .expect_err("post-swap failure must abort the media commit");
        assert!(matches!(
            &error,
            SessionError::MediaError(detail)
                if detail == "injected failure after SRTP context replacement"
        ));
        assert_eq!(working.media_security, None);

        let after = controller
            .get_session_info(&dialog_id)
            .await
            .expect("restored lower media");
        assert_eq!(after.config.local_addr, before.config.local_addr);
        assert_eq!(after.config.remote_addr, before.config.remote_addr);
        assert_eq!(after.config.preferred_codec, before.config.preferred_codec);
        assert_eq!(after.config.parameters, before.config.parameters);

        adapter
            .cleanup_session(&session_id)
            .await
            .expect("cleanup managed media");
    }

    #[tokio::test]
    async fn failed_public_uas_commit_does_not_publish_advanced_sdp_origin() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let controller = Arc::new(MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("failed-public-uas-origin-rollback".to_string());
        store
            .create_session(session_id.clone(), Role::UAS, false)
            .await
            .expect("create exact UAS session");
        let mut adapter = MediaAdapter::new(
            controller,
            Arc::clone(&store),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            17_200,
            17_300,
        );
        adapter.set_srtp_policy(true, true, vec![CryptoSuite::AesCm128HmacSha1_80]);
        adapter
            .start_session(&session_id)
            .await
            .expect("start exact media");

        let handle = store
            .lifecycle_handle(&session_id)
            .expect("capture exact UAS lifetime");
        let before = store
            .get_session_exact(&handle)
            .await
            .expect("load stable UAS state");
        let (_, offered_crypto) = SrtpNegotiator::new_offerer(&[CryptoSuite::AesCm128HmacSha1_80])
            .expect("build SRTP offer");
        let mut offer = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(35_010, "RTP/SAVP")
            .formats(&["0"])
            .rtpmap("0", "PCMU/8000");
        for crypto in offered_crypto {
            offer = offer.crypto_attribute(crypto);
        }
        let offer = offer
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("build SRTP SDP offer")
            .to_string();

        adapter
            .fail_media_commit_after_srtp_swap
            .store(true, Ordering::Release);
        adapter
            .negotiate_sdp_as_uas(&session_id, &offer)
            .await
            .expect_err("injected media commit failure must reject the answer");

        let after = store
            .get_session_exact(&handle)
            .await
            .expect("reload stable UAS state");
        assert_eq!(after.sdp_origin_session_id, before.sdp_origin_session_id);
        assert_eq!(after.sdp_origin_version, before.sdp_origin_version);
        assert_eq!(after.media_security, before.media_security);
        assert!(adapter.staged_media_negotiations.is_empty());
        assert!(adapter.negotiated_srtp.is_empty());

        adapter
            .cleanup_session(&session_id)
            .await
            .expect("cleanup managed media");
    }

    #[tokio::test]
    async fn failed_prepared_media_rollback_quarantines_exact_allocation() {
        use crate::api::events::{MediaSecurityKeying, MediaSecurityProfile, MediaSecurityState};
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use rvoip_rtp_core::srtp::{SrtpContext, SrtpCryptoKey, SRTP_AES128_CM_SHA1_80};
        use std::net::Ipv4Addr;

        let controller = Arc::new(MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("failed-media-rollback-quarantine".to_string());
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create exact session");
        let adapter = MediaAdapter::new(
            Arc::clone(&controller),
            Arc::clone(&store),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_600,
            16_700,
        );
        let dialog_id = adapter
            .create_session(&session_id)
            .await
            .expect("create managed media");
        let handle = store
            .lifecycle_handle(&session_id)
            .expect("exact lifecycle handle");
        let mut working = store
            .get_session_exact(&handle)
            .await
            .expect("load exact session");
        working.media_session_id = Some(dialog_id.clone());
        working.media_session_ready = true;
        working.local_media_direction = crate::types::MediaDirection::SendRecv;
        working.media_security = Some(MediaSecurityState {
            keying: MediaSecurityKeying::Sdes,
            suite: CryptoSuite::AesCm128HmacSha1_80,
            profile: MediaSecurityProfile::RtpSavp,
            contexts_installed: true,
        });

        let make_context = |key_byte, salt_byte| {
            SrtpContext::new(
                SRTP_AES128_CM_SHA1_80,
                SrtpCryptoKey::new(vec![key_byte; 16], vec![salt_byte; 14]),
            )
            .expect("test SRTP context")
        };
        controller
            .install_srtp_contexts(
                &dialog_id,
                make_context(0x01, 0x02),
                make_context(0x03, 0x04),
            )
            .await
            .expect("install stable SRTP contexts");
        let before = controller
            .get_session_info(&dialog_id)
            .await
            .expect("stable lower media");
        let key = MediaNegotiationKey::Exact(handle);
        adapter.negotiated_srtp.insert(
            key.clone(),
            SrtpPair {
                send_ctx: make_context(0x11, 0x12),
                recv_ctx: make_context(0x13, 0x14),
                suite: CryptoSuite::AesCm128HmacSha1_80,
            },
        );
        adapter.staged_media_negotiations.insert(
            key,
            StagedMediaNegotiation {
                config: NegotiatedConfig {
                    local_addr: before.config.local_addr,
                    remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 35_200),
                    codec: "PCMA".to_string(),
                    payload_type: 8,
                    clock_rate: 8_000,
                    channels: 1,
                    negotiated_fmtp: None,
                    local_direction: crate::types::MediaDirection::Inactive,
                    remote_direction: crate::types::MediaDirection::SendRecv,
                },
                stable_local_direction: crate::types::MediaDirection::SendRecv,
                srtp_negotiated: true,
                rtcp_mux: false,
                rtcp_xr: false,
                remote_rtcp_addr: None,
                telephone_event: Some(Default::default()),
                comfort_noise: false,
                #[cfg(feature = "dtls-srtp")]
                dtls: None,
                ice: None,
            },
        );

        let prepared = adapter
            .prepare_staged_media_negotiation_lane_owned(&mut working)
            .await
            .expect("reversibly apply new media");
        adapter.fail_media_rollback.store(true, Ordering::Release);
        let error = adapter
            .rollback_prepared_media_negotiation_lane_owned(&mut working, prepared)
            .await
            .expect_err("rollback failure must quarantine media");
        assert!(matches!(
            error,
            SessionError::MediaError(detail)
                if detail.contains("media was quarantined") && detail.contains("injected")
        ));
        assert_eq!(working.media_session_id, None);
        assert!(!working.media_session_ready);
        assert_eq!(working.media_security, None);
        assert!(
            controller.get_session_info(&dialog_id).await.is_none(),
            "the failed rollback must release the exact lower allocation"
        );
    }

    #[tokio::test]
    async fn lane_owned_cleanup_leaves_store_unpublished_for_executor_commit() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let controller = Arc::new(MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("lane-owned-media-cleanup".to_string());
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create exact session");
        let handle = store
            .lifecycle_handle(&session_id)
            .expect("exact lifecycle handle");
        let adapter = MediaAdapter::new(
            Arc::clone(&controller),
            Arc::clone(&store),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_000,
            16_100,
        );
        let media_id = adapter
            .create_session(&session_id)
            .await
            .expect("create managed media");
        let mut initial = store
            .get_session_exact(&handle)
            .await
            .expect("load initial exact state");
        initial.media_session_id = Some(media_id.clone());
        initial.media_session_ready = true;
        initial.sdp_negotiated = true;
        initial.local_sdp = Some("v=0\r\n".to_string());
        store
            .update_state_machine_session_and_snapshot(initial)
            .expect("publish initial media identity");

        let before = store
            .get_session_snapshot_exact(&handle)
            .expect("pre-cleanup snapshot");
        let mut working = before.state().clone();
        adapter
            .cleanup_session_lane_owned(&working)
            .await
            .expect("clean lower media in exact lane");

        let during = store
            .get_session_snapshot_exact(&handle)
            .expect("snapshot during lane-owned cleanup");
        assert_eq!(
            during.revision(),
            before.revision(),
            "lower cleanup must not publish an intermediate session revision"
        );
        assert_eq!(
            during.media_session_id.as_ref(),
            Some(&media_id),
            "the store changes only when the executor commits its working state"
        );
        assert!(controller.get_session_info(&media_id).await.is_none());
        assert!(adapter.media_resources.is_empty());
        assert!(adapter.media_sessions.is_empty());
        assert!(store.registry().get_media_handle_exact(&handle).is_none());

        working.media_session_id = None;
        working.media_session_ready = false;
        working.sdp_negotiated = false;
        working.local_sdp = None;
        working.negotiated_config = None;
        let committed = store
            .update_state_machine_session_and_snapshot(working)
            .expect("executor canonical media cleanup commit");
        assert_eq!(committed.revision(), before.revision() + 1);
        assert!(committed.media_session_id.is_none());
        assert!(!committed.media_session_ready);

        store
            .remove_session(&session_id)
            .await
            .expect("retire exact session");
        assert_eq!(
            adapter.cleanup_attempt_total.load(Ordering::Relaxed),
            1,
            "quiesced teardown must reuse the completed lower release"
        );
    }

    #[tokio::test]
    async fn repeated_exact_media_cleanup_releases_managed_resource_once() {
        use crate::session_store::SessionStore;
        use crate::state_table::types::Role;
        use rvoip_media_core::relay::controller::MediaSessionController;
        use std::net::Ipv4Addr;

        let controller = Arc::new(MediaSessionController::new());
        let store = Arc::new(SessionStore::new());
        let session_id = SessionId("managed-media-double-cleanup".to_string());
        store
            .create_session(session_id.clone(), Role::UAC, false)
            .await
            .expect("create exact session");
        let adapter = MediaAdapter::new(
            Arc::clone(&controller),
            Arc::clone(&store),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            16_000,
            16_100,
        );
        let media_id = adapter
            .create_session(&session_id)
            .await
            .expect("create managed media");
        let mut state = store.get_session(&session_id).await.expect("session state");
        state.media_session_id = Some(media_id.clone());
        state.media_session_ready = true;
        store
            .update_session(state)
            .await
            .expect("publish media identity to exact session state");

        adapter
            .cleanup_session(&session_id)
            .await
            .expect("first exact cleanup");
        adapter
            .cleanup_session(&session_id)
            .await
            .expect("second exact cleanup is a no-op");

        assert_eq!(
            adapter.cleanup_attempt_total.load(Ordering::Relaxed),
            1,
            "explicit cleanup and its retry must share one release cell"
        );
        assert!(controller.get_session_info(&media_id).await.is_none());
        assert!(adapter.media_create_reservations.is_empty());
        assert!(adapter.media_resources.is_empty());
        assert!(adapter.media_sessions.is_empty());
        assert!(store
            .registry()
            .get_media_by_session(&session_id)
            .await
            .is_none());
        assert_eq!(
            store
                .get_session(&session_id)
                .await
                .expect("retained state")
                .media_session_id,
            None,
            "managed release must clear the exact retained media identity"
        );

        store
            .remove_session(&session_id)
            .await
            .expect("retire exact session");
        assert_eq!(
            adapter.cleanup_attempt_total.load(Ordering::Relaxed),
            1,
            "authority teardown must reuse the completed release cell"
        );
    }

    // ===== ICE-lite offerer: the answer commit and the nominated pair =====
    //
    // An ICE-lite offerer answers the peer's connectivity checks as soon as
    // the peer has the offer, which is usually before the SDP answer comes
    // back. When the peer nominates (USE-CANDIDATE) in that window, the
    // nominated pair must survive the answer commit and every later
    // renegotiation commit: the answer's default `c=`/`m=` address can be an
    // address this endpoint cannot reach (a private host address behind a
    // NAT), while the nominated address is the one the checks proved.

    #[cfg(feature = "dtls-srtp")]
    /// A WebRTC-style offerer: ICE-lite, DTLS-SRTP, rtcp-mux.
    fn ice_lite_dtls_offerer(adapter: &mut MediaAdapter) {
        adapter.set_rtcp_mux_required(true);
        adapter.set_dtls_srtp_policy(true);
        adapter.set_ice_policy(crate::adapters::ice_adapter::SipIcePolicy::Lite);
    }

    /// An address nothing answers on (TEST-NET-1, discard port): the
    /// answer's default when the peer's host address is not reachable.
    #[cfg(feature = "dtls-srtp")]
    fn unreachable_default() -> SocketAddr {
        "192.0.2.10:9".parse().unwrap()
    }

    /// A full, controlling ICE peer on a raw socket that nominates the
    /// offer's candidate, as a browser does.
    #[cfg(feature = "dtls-srtp")]
    struct IceTestPeer {
        socket: tokio::net::UdpSocket,
        agent: rvoip_ice_core::IceAgent,
        addr: SocketAddr,
    }

    #[cfg(feature = "dtls-srtp")]
    impl IceTestPeer {
        async fn for_offer(offer: &str) -> Self {
            use rvoip_ice_core::{AgentConfig, Candidate, Credentials, IceAgent, IceRole};
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            let remote = crate::adapters::ice_adapter::extract_remote_ice(
                &SdpSession::from_str(offer).expect("offer parses"),
            )
            .expect("the offer carries ICE");
            assert!(remote.lite, "the offerer is ICE-lite: {offer}");
            let mut agent = IceAgent::new(AgentConfig::full(
                IceRole::Controlling,
                Credentials::generate(),
            ));
            agent.add_local_candidate(Candidate::host(addr, 1, 65_535));
            agent.set_remote_credentials(remote.credentials);
            for candidate in remote.candidates {
                agent.add_remote_candidate(candidate);
            }
            Self {
                socket,
                agent,
                addr,
            }
        }

        fn credentials(&self) -> rvoip_ice_core::Credentials {
            self.agent.local_credentials().clone()
        }

        /// Run checks until the peer has nominated a pair.
        async fn nominate(&mut self) {
            use rvoip_ice_core::IceState;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            let mut buffer = [0_u8; 1500];
            while tokio::time::Instant::now() < deadline
                && self.agent.state() != IceState::Completed
            {
                self.agent.handle_timeout(std::time::Instant::now());
                while let Some(transmit) = self.agent.poll_transmit() {
                    self.socket
                        .send_to(&transmit.payload, transmit.to)
                        .await
                        .unwrap();
                }
                while self.agent.poll_event().is_some() {}
                if let Ok(Ok((size, from))) = tokio::time::timeout(
                    Duration::from_millis(20),
                    self.socket.recv_from(&mut buffer),
                )
                .await
                {
                    let _ = self.agent.handle_packet(
                        std::time::Instant::now(),
                        self.addr,
                        from,
                        &buffer[..size],
                    );
                }
            }
            assert_eq!(
                self.agent.state(),
                IceState::Completed,
                "the peer must nominate a pair against the ICE-lite offerer"
            );
        }
    }

    /// A browser-style answer whose default address and only candidate are
    /// `default`, with `a=setup:active` (the peer is the DTLS client).
    #[cfg(feature = "dtls-srtp")]
    fn ice_dtls_answer(
        default: SocketAddr,
        credentials: &rvoip_ice_core::Credentials,
        fingerprint: &[u8; 32],
    ) -> String {
        let ip = default.ip();
        let port = default.port();
        format!(
            "v=0\r\n\
             o=- 4242 2 IN IP4 {ip}\r\n\
             s=-\r\n\
             c=IN IP4 {ip}\r\n\
             t=0 0\r\n\
             m=audio {port} UDP/TLS/RTP/SAVP 0\r\n\
             a=rtcp-mux\r\n\
             a=setup:active\r\n\
             a=fingerprint:sha-256 {}\r\n\
             a=ice-ufrag:{}\r\n\
             a=ice-pwd:{}\r\n\
             a=candidate:1 1 UDP 2130706431 {ip} {port} typ host\r\n\
             a=rtpmap:0 PCMU/8000\r\n\
             a=sendrecv\r\n",
            fingerprint_hex(fingerprint),
            credentials.ufrag,
            credentials.pwd,
        )
    }

    impl NonMuxCall {
        #[cfg(feature = "dtls-srtp")]
        async fn local_rtp_addr(&self) -> SocketAddr {
            let port = self.info().await.rtp_port.expect("RTP port allocated");
            SocketAddr::from(([127, 0, 0, 1], port))
        }

        async fn live_remote(&self) -> Option<SocketAddr> {
            self.controller
                .media_diagnostics(&self.dialog_id)
                .await
                .expect("media diagnostics")
                .current_remote_addr
        }

        /// Wait until media is sent to `expected` (the ICE pump retargets
        /// asynchronously).
        #[cfg(feature = "dtls-srtp")]
        async fn await_live_remote(&self, expected: SocketAddr) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < deadline {
                if self.live_remote().await == Some(expected) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!(
                "media was never retargeted to the nominated address; live remote is {:?}",
                self.live_remote().await
            );
        }
    }

    /// The failure this guards: the peer nominates before the answer, the
    /// answer's default address is unreachable, and the answer commit used
    /// to move media and the DTLS handshake back to that default. The DTLS
    /// server then answered the peer's ClientHello at an address the peer
    /// is not on, and the call stayed silent.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ice_lite_offerer_keeps_a_nomination_made_before_the_answer() {
        use crate::state_table::types::Role;
        let mut call =
            non_mux_call_with("ice-before-answer", Role::UAC, 31_100, None, false, |a| {
                ice_lite_dtls_offerer(a)
            })
            .await;
        let offer = call.offer().await;
        let our_addr = call.local_rtp_addr().await;

        let mut peer = IceTestPeer::for_offer(&offer).await;
        peer.nominate().await;
        call.await_live_remote(peer.addr).await;

        // The peer starts DTLS as soon as ICE completes, before the answer
        // reaches the offerer.
        let identity = rvoip_rtp_core::dtls_srtp::generate_identity().expect("identity");
        let answer = ice_dtls_answer(
            unreachable_default(),
            &peer.credentials(),
            &identity.fingerprint_sha256,
        );
        let peer_addr = peer.addr;
        peer.socket.connect(our_addr).await.unwrap();
        let client = tokio::spawn(rvoip_rtp_core::dtls_srtp::handshake_client(
            Arc::new(peer.socket),
            identity,
            rvoip_rtp_core::dtls_srtp::default_srtp_profiles(),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;

        call.accept_answer(&answer).await;
        assert_eq!(
            call.live_remote().await,
            Some(peer_addr),
            "the answer commit replaced the ICE-nominated address with the SDP default"
        );

        let handshake = tokio::time::timeout(Duration::from_secs(8), client)
            .await
            .expect("DTLS replies must reach the nominated address")
            .expect("client task");
        assert!(
            handshake.is_ok(),
            "the DTLS handshake must complete over the nominated pair: {handshake:?}"
        );
        assert_eq!(call.live_remote().await, Some(peer_addr));
        call.hang_up().await;
    }

    /// The opposite order already worked and must keep working: the answer
    /// commits first, the nomination after it retargets media.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ice_lite_offerer_follows_a_nomination_made_after_the_answer() {
        use crate::state_table::types::Role;
        let mut call = non_mux_call_with("ice-after-answer", Role::UAC, 31_200, None, false, |a| {
            ice_lite_dtls_offerer(a)
        })
        .await;
        let offer = call.offer().await;
        let our_addr = call.local_rtp_addr().await;

        let mut peer = IceTestPeer::for_offer(&offer).await;
        let identity = rvoip_rtp_core::dtls_srtp::generate_identity().expect("identity");
        call.accept_answer(&ice_dtls_answer(
            unreachable_default(),
            &peer.credentials(),
            &identity.fingerprint_sha256,
        ))
        .await;
        assert_eq!(call.live_remote().await, Some(unreachable_default()));

        peer.nominate().await;
        call.await_live_remote(peer.addr).await;

        let peer_addr = peer.addr;
        peer.socket.connect(our_addr).await.unwrap();
        let handshake = tokio::time::timeout(
            Duration::from_secs(8),
            rvoip_rtp_core::dtls_srtp::handshake_client(
                Arc::new(peer.socket),
                identity,
                rvoip_rtp_core::dtls_srtp::default_srtp_profiles(),
            ),
        )
        .await
        .expect("DTLS replies must reach the nominated address");
        assert!(handshake.is_ok(), "{handshake:?}");
        assert_eq!(call.live_remote().await, Some(peer_addr));
        call.hang_up().await;
    }

    /// A renegotiation (hold, resume, session refresh with SDP) commits the
    /// answer's default address again; it must not undo the nomination.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ice_lite_offerer_keeps_the_nomination_across_a_renegotiation() {
        use crate::state_table::types::Role;
        let mut call = non_mux_call_with("ice-reoffer", Role::UAC, 31_300, None, false, |a| {
            ice_lite_dtls_offerer(a)
        })
        .await;
        let offer = call.offer().await;
        let mut peer = IceTestPeer::for_offer(&offer).await;
        let identity = rvoip_rtp_core::dtls_srtp::generate_identity().expect("identity");
        let answer = ice_dtls_answer(
            unreachable_default(),
            &peer.credentials(),
            &identity.fingerprint_sha256,
        );
        call.accept_answer(&answer).await;
        peer.nominate().await;
        call.await_live_remote(peer.addr).await;

        // The re-offer reuses the ICE material; the re-answer repeats the
        // same unreachable default.
        let reoffer = call.offer().await;
        assert!(reoffer.contains("a=ice-lite"), "{reoffer}");
        call.accept_answer(&answer.replace("o=- 4242 2", "o=- 4242 3"))
            .await;
        assert_eq!(
            call.live_remote().await,
            Some(peer.addr),
            "the renegotiation commit replaced the ICE-nominated address with the SDP default"
        );
        call.hang_up().await;
    }

    /// A leg without ICE (a carrier, a desk phone) is unchanged: the answer's
    /// address is where media goes, even on an endpoint that offers ICE.
    #[tokio::test]
    async fn a_peer_without_ice_gets_media_at_its_answer_address() {
        use crate::state_table::types::Role;
        let (peer_rtp, _peer_rtcp) = bind_peer_port_pair().await;
        let peer_addr = peer_rtp.local_addr().unwrap();

        let mut call =
            non_mux_call_with("no-ice-plain", Role::UAC, 31_400, None, false, |_| {}).await;
        let offer = call.offer().await;
        assert!(!offer.contains("a=ice-ufrag"), "{offer}");
        let mut answer = build_answer("peer", "127.0.0.1", peer_addr.port());
        answer.push_str("a=rtcp-mux\r\n");
        call.accept_answer(&answer).await;
        assert_eq!(call.live_remote().await, Some(peer_addr));
        call.hang_up().await;

        // An ICE-lite endpoint whose peer declines ICE (no ICE attributes in
        // the answer) also sends to the answer's address.
        let mut call = non_mux_call_with("no-ice-declined", Role::UAC, 31_500, None, false, |a| {
            a.set_ice_policy(crate::adapters::ice_adapter::SipIcePolicy::Lite)
        })
        .await;
        let offer = call.offer().await;
        assert!(offer.contains("a=ice-lite"), "{offer}");
        call.accept_answer(&answer).await;
        assert_eq!(call.live_remote().await, Some(peer_addr));
        call.hang_up().await;
    }

    // ===== ICE-lite answerer: re-offers, ICE restart and DTLS continuity =====
    //
    // A browser calls an ICE-lite, DTLS-SRTP answerer. It later re-offers:
    // to hold (same ICE credentials, same certificate), or after its
    // network changed (new ICE credentials, same certificate, a new
    // address). RFC 8445 §9 / RFC 8839 §4.4.1.1: new remote credentials are
    // an ICE restart, answered with new local credentials, after which the
    // peer's nomination from the new address carries the media. RFC 8842
    // §5: an unchanged fingerprint and setup keep the DTLS association, so
    // neither re-offer may start a second handshake or change the answer's
    // certificate.

    /// A browser-style offer: `a=setup:actpass`, rtcp-mux, one host
    /// candidate at `default` (ICE attributes only when `ice` is given).
    #[cfg(feature = "dtls-srtp")]
    fn browser_offer(
        default: SocketAddr,
        ice: Option<&rvoip_ice_core::Credentials>,
        fingerprint: &[u8; 32],
        version: u32,
        direction: &str,
    ) -> String {
        let ip = default.ip();
        let port = default.port();
        let ice_lines = ice.map_or_else(String::new, |credentials| {
            format!(
                "a=ice-ufrag:{}\r\na=ice-pwd:{}\r\n\
                 a=candidate:1 1 UDP 2130706431 {ip} {port} typ host\r\n",
                credentials.ufrag, credentials.pwd
            )
        });
        format!(
            "v=0\r\n\
             o=- 7171 {version} IN IP4 {ip}\r\n\
             s=-\r\n\
             c=IN IP4 {ip}\r\n\
             t=0 0\r\n\
             m=audio {port} UDP/TLS/RTP/SAVP 0\r\n\
             a=rtcp-mux\r\n\
             a=setup:actpass\r\n\
             a=fingerprint:sha-256 {}\r\n\
             {ice_lines}\
             a=rtpmap:0 PCMU/8000\r\n\
             a={direction}\r\n",
            fingerprint_hex(fingerprint),
        )
    }

    /// `sdp` with `a=tls-id` on its (only) media section.
    #[cfg(feature = "dtls-srtp")]
    fn with_tls_id(sdp: String, tls_id: Option<&str>) -> String {
        match tls_id {
            Some(tls_id) => format!("{sdp}a=tls-id:{tls_id}\r\n"),
            None => sdp,
        }
    }

    #[cfg(feature = "dtls-srtp")]
    fn sdp_attribute(sdp: &str, name: &str) -> Option<String> {
        let prefix = format!("a={name}:");
        sdp.lines()
            .find_map(|line| line.trim().strip_prefix(prefix.as_str()))
            .map(str::to_string)
    }

    #[cfg(feature = "dtls-srtp")]
    impl IceTestPeer {
        /// A full, controlling peer on `socket` that offered `credentials`
        /// and checks the candidates of the lite `answer`.
        fn answering(
            socket: tokio::net::UdpSocket,
            credentials: rvoip_ice_core::Credentials,
            answer: &str,
        ) -> Self {
            use rvoip_ice_core::{AgentConfig, Candidate, IceAgent, IceRole};
            let addr = socket.local_addr().unwrap();
            let remote = crate::adapters::ice_adapter::extract_remote_ice(
                &SdpSession::from_str(answer).expect("answer parses"),
            )
            .expect("the answer carries ICE");
            assert!(remote.lite, "the answerer is ICE-lite: {answer}");
            let mut agent = IceAgent::new(AgentConfig::full(IceRole::Controlling, credentials));
            agent.add_local_candidate(Candidate::host(addr, 1, 65_535));
            agent.set_remote_credentials(remote.credentials);
            for candidate in remote.candidates {
                agent.add_remote_candidate(candidate);
            }
            Self {
                socket,
                agent,
                addr,
            }
        }
    }

    impl NonMuxCall {
        #[cfg(feature = "dtls-srtp")]
        async fn accept_offer(&mut self, offer: &str) -> String {
            let (answer, _) = self
                .adapter
                .negotiate_sdp_as_uas_lane_owned(&mut self.working, offer)
                .await
                .expect("offer negotiates");
            self.adapter
                .commit_staged_media_negotiation_lane_owned(&mut self.working)
                .await
                .expect("commit negotiated media");
            answer
        }

        /// The media-security failures reported for this call so far.
        #[cfg(feature = "dtls-srtp")]
        fn media_security_failures(&self) -> Vec<crate::api::events::MediaSecurityFailure> {
            self.adapter
                .media_security_failures
                .lock()
                .unwrap()
                .iter()
                .filter(|(session, _)| *session == self.session_id)
                .map(|(_, reason)| *reason)
                .collect()
        }

        #[cfg(feature = "dtls-srtp")]
        async fn dtls_state(&self) -> Option<rvoip_media_core::relay::DtlsState> {
            self.controller
                .media_diagnostics(&self.dialog_id)
                .await
                .and_then(|diagnostics| diagnostics.dtls)
                .map(|status| status.state)
        }

        #[cfg(feature = "dtls-srtp")]
        async fn await_dtls_connected(&self) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while tokio::time::Instant::now() < deadline {
                if self.dtls_state().await == Some(rvoip_media_core::relay::DtlsState::Connected) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("DTLS never connected: {:?}", self.dtls_state().await);
        }

        #[cfg(feature = "dtls-srtp")]
        async fn receive(&self) -> rvoip_rtp_core::transport::TransportReceiveDiagnostics {
            self.controller
                .media_diagnostics(&self.dialog_id)
                .await
                .expect("media diagnostics")
                .receive
        }
    }

    /// One established browser call against an ICE-lite DTLS answerer:
    /// the peer nominated from `peer_addr` and completed DTLS as client.
    #[cfg(feature = "dtls-srtp")]
    struct BrowserCall {
        call: NonMuxCall,
        answer: String,
        identity_fingerprint: [u8; 32],
        credentials: rvoip_ice_core::Credentials,
        peer_addr: SocketAddr,
        keys: rvoip_rtp_core::dtls_srtp::DtlsSrtpHandshakeResult,
        /// The browser's media socket (connected to our RTP address) and
        /// certificate, for a later handshake on the same association.
        peer_socket: Arc<tokio::net::UdpSocket>,
        identity: rvoip_rtp_core::dtls_srtp::DtlsIdentity,
    }

    #[cfg(feature = "dtls-srtp")]
    async fn browser_call(case: &str, port_base: u16) -> BrowserCall {
        browser_call_with_tls_id(case, port_base, None).await
    }

    /// As [`browser_call`], with the browser's offer carrying `a=tls-id`.
    #[cfg(feature = "dtls-srtp")]
    async fn browser_call_with_tls_id(
        case: &str,
        port_base: u16,
        tls_id: Option<&str>,
    ) -> BrowserCall {
        use crate::state_table::types::Role;
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = socket.local_addr().unwrap();
        let credentials = rvoip_ice_core::Credentials::generate();
        let identity = rvoip_rtp_core::dtls_srtp::generate_identity().expect("identity");
        let identity_fingerprint = identity.fingerprint_sha256;
        let offer = with_tls_id(
            browser_offer(
                peer_addr,
                Some(&credentials),
                &identity_fingerprint,
                1,
                "sendrecv",
            ),
            tls_id,
        );
        let mut call = non_mux_call_with(case, Role::UAS, port_base, Some(&offer), false, |a| {
            // A WebRTC answerer: SRTP required, keyed by DTLS.
            a.set_srtp_policy(true, true, Vec::new());
            ice_lite_dtls_offerer(a)
        })
        .await;
        let answer = call.accept_offer(&offer).await;
        assert_eq!(
            sdp_attribute(&answer, "setup").as_deref(),
            Some("passive"),
            "{answer}"
        );
        let mut peer = IceTestPeer::answering(socket, credentials.clone(), &answer);
        peer.nominate().await;
        call.await_live_remote(peer_addr).await;

        let our_addr = call.local_rtp_addr().await;
        peer.socket.connect(our_addr).await.unwrap();
        let peer_socket = Arc::new(peer.socket);
        let keys = tokio::time::timeout(
            Duration::from_secs(8),
            rvoip_rtp_core::dtls_srtp::handshake_client(
                peer_socket.clone(),
                identity.clone(),
                rvoip_rtp_core::dtls_srtp::default_srtp_profiles(),
            ),
        )
        .await
        .expect("DTLS completes in time")
        .expect("DTLS completes");
        call.await_dtls_connected().await;
        BrowserCall {
            call,
            answer,
            identity_fingerprint,
            credentials,
            peer_addr,
            keys,
            peer_socket,
            identity,
        }
    }

    /// Send `count` SRTP packets keyed by the browser's (client) DTLS keys
    /// from `socket` to `to`.
    #[cfg(feature = "dtls-srtp")]
    async fn send_srtp(
        socket: &tokio::net::UdpSocket,
        to: SocketAddr,
        keys: &rvoip_rtp_core::dtls_srtp::DtlsSrtpHandshakeResult,
        first_sequence: u16,
        count: u16,
    ) {
        let mut context = rvoip_rtp_core::srtp::SrtpContext::new(
            keys.profile.clone(),
            keys.client_write_key.clone(),
        )
        .expect("SRTP context");
        for offset in 0..count {
            let sequence = first_sequence.wrapping_add(offset);
            let packet = rvoip_rtp_core::RtpPacket::new_with_payload(
                0,
                sequence,
                u32::from(sequence) * 160,
                0x5EED_0001,
                bytes::Bytes::from(vec![0xFF_u8; 160]),
            );
            let protected = context
                .protect(&packet)
                .expect("protect")
                .serialize()
                .expect("serialize");
            if socket.peer_addr().ok() == Some(to) {
                socket.send(&protected).await.unwrap();
            } else {
                socket.send_to(&protected, to).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// A hold re-offer (same ICE credentials, same certificate) must keep
    /// the DTLS association: the answer repeats the certificate and setup
    /// role, and no second handshake starts.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hold_reoffer_keeps_the_dtls_association() {
        let mut browser = browser_call("dtls-hold-reoffer", 31_600).await;
        let hold = browser_offer(
            browser.peer_addr,
            Some(&browser.credentials),
            &browser.identity_fingerprint,
            2,
            "sendonly",
        );
        let answer = browser.call.accept_offer(&hold).await;
        assert_eq!(
            sdp_attribute(&answer, "fingerprint"),
            sdp_attribute(&browser.answer, "fingerprint"),
            "an unchanged association keeps its certificate"
        );
        assert_eq!(sdp_attribute(&answer, "setup").as_deref(), Some("passive"));
        assert_eq!(
            sdp_attribute(&answer, "ice-ufrag"),
            sdp_attribute(&browser.answer, "ice-ufrag"),
            "the same remote credentials are not a restart"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            browser.call.dtls_state().await,
            Some(rvoip_media_core::relay::DtlsState::Connected),
            "a hold re-offer must not start a second DTLS handshake"
        );
        browser.call.hang_up().await;
    }

    /// The network-change case end to end: a re-offer with new ICE
    /// credentials from a new address is an ICE restart. The answer
    /// carries new credentials and the same certificate; media stays on the
    /// old pair until the peer nominates the new one, then moves; SRTP
    /// keyed by the original handshake keeps flowing from the new address.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ice_restart_reoffer_moves_media_to_the_new_address_on_the_same_keys() {
        let mut browser = browser_call("ice-restart-reoffer", 31_700).await;
        let our_addr = browser.call.local_rtp_addr().await;

        // The browser's network changed: a new socket, new credentials.
        let moved = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let moved_addr = moved.local_addr().unwrap();
        let restarted = rvoip_ice_core::Credentials::generate();
        let reoffer = browser_offer(
            moved_addr,
            Some(&restarted),
            &browser.identity_fingerprint,
            2,
            "sendrecv",
        );
        let answer = browser.call.accept_offer(&reoffer).await;
        let first = crate::adapters::ice_adapter::extract_remote_ice(
            &SdpSession::from_str(&browser.answer).unwrap(),
        )
        .unwrap();
        let second = crate::adapters::ice_adapter::extract_remote_ice(
            &SdpSession::from_str(&answer).unwrap(),
        )
        .unwrap();
        assert_ne!(
            second.credentials.ufrag, first.credentials.ufrag,
            "RFC 8839 §4.4.1.1.2: the answer to a restart has a new ufrag"
        );
        assert_ne!(second.credentials.pwd, first.credentials.pwd);
        assert_eq!(
            second.candidates.len(),
            first.candidates.len(),
            "candidates are unchanged"
        );
        assert_eq!(
            sdp_attribute(&answer, "fingerprint"),
            sdp_attribute(&browser.answer, "fingerprint"),
            "an ICE restart keeps the DTLS association"
        );
        assert_eq!(sdp_attribute(&answer, "setup").as_deref(), Some("passive"));
        assert_eq!(
            browser.call.live_remote().await,
            Some(browser.peer_addr),
            "media stays on the old pair until the new one is nominated"
        );

        let mut peer = IceTestPeer::answering(moved, restarted, &answer);
        peer.nominate().await;
        browser.call.await_live_remote(moved_addr).await;

        let before = browser.call.receive().await;
        send_srtp(&peer.socket, our_addr, &browser.keys, 100, 20).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            let now = browser.call.receive().await;
            if now.rtp_delivered >= before.rtp_delivered + 10 {
                assert_eq!(
                    now.srtp_unprotect_failures, before.srtp_unprotect_failures,
                    "the original keys still decrypt"
                );
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "SRTP from the new address was not delivered: {now:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            browser.call.dtls_state().await,
            Some(rvoip_media_core::relay::DtlsState::Connected),
            "an ICE restart must not start a second DTLS handshake"
        );
        browser.call.hang_up().await;
    }

    /// A re-offer that drops ICE (the peer stopped doing ICE) releases the
    /// ICE hold: media returns to the re-offer's signalled address.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reoffer_without_ice_releases_the_ice_hold() {
        let mut browser = browser_call("ice-dropped-reoffer", 31_800).await;
        let signalled: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let reoffer = browser_offer(
            signalled,
            None,
            &browser.identity_fingerprint,
            2,
            "sendrecv",
        );
        let answer = browser.call.accept_offer(&reoffer).await;
        assert!(!answer.contains("a=ice-ufrag"), "{answer}");
        assert_eq!(
            browser.call.live_remote().await,
            Some(signalled),
            "media must leave the ICE-nominated pair once the peer drops ICE"
        );
        assert!(
            !browser.call.adapter.ice.is_active(&browser.call.session_id),
            "the ICE runtime stops with the re-offer that dropped ICE"
        );
        browser.call.hang_up().await;
    }

    /// PR #6 follow-up on the state-machine (lane-owned) answer path: an
    /// answer that declines ICE stops the runtime and releases the ICE hold,
    /// as the public `negotiate_sdp_as_uac` always did. Before, this path
    /// never touched the ICE runtime, so media stayed on the pair the peer
    /// nominated before the answer even though the peer gave up ICE.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_lane_owned_answer_path_stops_ice_when_the_answer_declines_it() {
        use crate::state_table::types::Role;
        let mut call =
            non_mux_call_with("ice-declined-lane", Role::UAC, 32_000, None, false, |a| {
                ice_lite_dtls_offerer(a)
            })
            .await;
        let offer = call.offer().await;
        let mut peer = IceTestPeer::for_offer(&offer).await;
        peer.nominate().await;
        call.await_live_remote(peer.addr).await;

        let identity = rvoip_rtp_core::dtls_srtp::generate_identity().expect("identity");
        let signalled: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let answer = ice_dtls_answer(signalled, &peer.credentials(), &identity.fingerprint_sha256)
            .lines()
            .filter(|line| !line.starts_with("a=ice-") && !line.starts_with("a=candidate"))
            .map(|line| format!("{line}\r\n"))
            .collect::<String>();
        call.accept_answer(&answer).await;
        assert!(
            !call.adapter.ice.is_active(&call.session_id),
            "an answer without ICE retires the runtime"
        );
        assert_eq!(call.live_remote().await, Some(signalled));
        call.hang_up().await;
    }

    /// Offerer-side restart (a full-ICE endpoint that changed networks, or a
    /// lite one asked to): the next offer carries new ICE credentials and
    /// the committed DTLS certificate; the answer restarts the agent, the
    /// peer's nomination from a new address moves media, and the DTLS
    /// association (and its keys) stays.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_offerer_side_restart_keeps_dtls_and_follows_the_new_nomination() {
        use crate::state_table::types::Role;
        let mut call =
            non_mux_call_with("ice-offerer-restart", Role::UAC, 32_100, None, false, |a| {
                ice_lite_dtls_offerer(a)
            })
            .await;
        let offer = call.offer().await;
        let our_addr = call.local_rtp_addr().await;
        let mut peer = IceTestPeer::for_offer(&offer).await;
        let identity = rvoip_rtp_core::dtls_srtp::generate_identity().expect("identity");
        let peer_fingerprint = identity.fingerprint_sha256;
        call.accept_answer(&ice_dtls_answer(
            peer.addr,
            &peer.credentials(),
            &peer_fingerprint,
        ))
        .await;
        peer.nominate().await;
        call.await_live_remote(peer.addr).await;
        peer.socket.connect(our_addr).await.unwrap();
        let keys = tokio::time::timeout(
            Duration::from_secs(8),
            rvoip_rtp_core::dtls_srtp::handshake_client(
                Arc::new(peer.socket),
                identity,
                rvoip_rtp_core::dtls_srtp::default_srtp_profiles(),
            ),
        )
        .await
        .expect("DTLS in time")
        .expect("DTLS completes");
        call.await_dtls_connected().await;

        assert!(call.adapter.restart_ice_local(&call.session_id).is_some());
        let reoffer = call.offer().await;
        assert_ne!(
            sdp_attribute(&reoffer, "ice-ufrag"),
            sdp_attribute(&offer, "ice-ufrag"),
            "the restart offer carries new credentials"
        );
        assert_eq!(
            sdp_attribute(&reoffer, "fingerprint"),
            sdp_attribute(&offer, "fingerprint"),
            "the re-offer repeats the committed certificate"
        );

        let moved = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let moved_addr = moved.local_addr().unwrap();
        let restarted = rvoip_ice_core::Credentials::generate();
        let remote = crate::adapters::ice_adapter::extract_remote_ice(
            &SdpSession::from_str(&reoffer).unwrap(),
        )
        .unwrap();
        let mut moved_peer = {
            use rvoip_ice_core::{AgentConfig, Candidate, IceAgent, IceRole};
            let mut agent =
                IceAgent::new(AgentConfig::full(IceRole::Controlling, restarted.clone()));
            agent.add_local_candidate(Candidate::host(moved_addr, 1, 65_535));
            agent.set_remote_credentials(remote.credentials);
            for candidate in remote.candidates {
                agent.add_remote_candidate(candidate);
            }
            IceTestPeer {
                socket: moved,
                agent,
                addr: moved_addr,
            }
        };
        call.accept_answer(
            &ice_dtls_answer(moved_addr, &restarted, &peer_fingerprint)
                .replace("o=- 4242 2", "o=- 4242 3"),
        )
        .await;
        moved_peer.nominate().await;
        call.await_live_remote(moved_addr).await;

        let before = call.receive().await;
        send_srtp(&moved_peer.socket, our_addr, &keys, 300, 20).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while call.receive().await.rtp_delivered < before.rtp_delivered + 10 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "SRTP on the original keys must flow from the new address"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            call.dtls_state().await,
            Some(rvoip_media_core::relay::DtlsState::Connected),
            "no second handshake"
        );
        call.hang_up().await;
    }

    /// A peer that starts a new DTLS handshake on an association both sides
    /// kept (some endpoints re-handshake after an address change even with
    /// an unchanged certificate) gets a server handshake on the same
    /// certificate, and the new keys are installed.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_new_client_hello_on_a_kept_association_is_answered() {
        let mut browser = browser_call("dtls-rehandshake", 32_200).await;
        let our_addr = browser.call.local_rtp_addr().await;
        let hold = browser_offer(
            browser.peer_addr,
            Some(&browser.credentials),
            &browser.identity_fingerprint,
            2,
            "sendrecv",
        );
        let answer = browser.call.accept_offer(&hold).await;
        assert_eq!(
            sdp_attribute(&answer, "fingerprint"),
            sdp_attribute(&browser.answer, "fingerprint"),
            "the association is kept"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        let keys = tokio::time::timeout(
            Duration::from_secs(8),
            rvoip_rtp_core::dtls_srtp::handshake_client(
                browser.peer_socket.clone(),
                browser.identity.clone(),
                rvoip_rtp_core::dtls_srtp::default_srtp_profiles(),
            ),
        )
        .await
        .expect("a new ClientHello on a kept association must be answered")
        .expect("the new handshake completes");
        assert_eq!(
            Some(format!(
                "sha-256 {}",
                fingerprint_hex(&keys.remote_fingerprint_sha256)
            )),
            sdp_attribute(&browser.answer, "fingerprint"),
            "the server answers with the same certificate"
        );
        browser.call.await_dtls_connected().await;
        let before = browser.call.receive().await;
        send_srtp(&browser.peer_socket, our_addr, &keys, 500, 20).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while browser.call.receive().await.rtp_delivered < before.rtp_delivered + 10 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "SRTP on the new handshake's keys must be delivered"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        browser.call.hang_up().await;
    }

    /// A ClientHello-shaped datagram (record type 22, epoch 0, handshake
    /// type 1) with `random` as its random: not a real handshake.
    #[cfg(feature = "dtls-srtp")]
    fn fake_client_hello(random: u8) -> Vec<u8> {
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

    #[cfg(feature = "dtls-srtp")]
    async fn srtp_flows(
        browser: &BrowserCall,
        keys: &rvoip_rtp_core::dtls_srtp::DtlsSrtpHandshakeResult,
        first_sequence: u16,
    ) {
        let our_addr = browser.call.local_rtp_addr().await;
        let before = browser.call.receive().await;
        send_srtp(&browser.peer_socket, our_addr, keys, first_sequence, 20).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while browser.call.receive().await.rtp_delivered < before.rtp_delivered + 10 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "SRTP on the expected keys was not delivered"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// A ClientHello from anyone but the peer, on an established
    /// association, starts nothing: the state stays Connected, media keeps
    /// flowing on the same keys, and the peer's own new handshake is still
    /// answered afterwards.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_strangers_client_hello_leaves_the_association_alone() {
        let browser = browser_call("dtls-stranger-hello", 32_600).await;
        let our_addr = browser.call.local_rtp_addr().await;
        let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        stranger
            .send_to(&fake_client_hello(9), our_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(
            browser.call.dtls_state().await,
            Some(rvoip_media_core::relay::DtlsState::Connected)
        );
        srtp_flows(&browser, &browser.keys, 700).await;

        let keys = tokio::time::timeout(
            Duration::from_secs(8),
            rvoip_rtp_core::dtls_srtp::handshake_client(
                browser.peer_socket.clone(),
                browser.identity.clone(),
                rvoip_rtp_core::dtls_srtp::default_srtp_profiles(),
            ),
        )
        .await
        .expect("the peer's new handshake must still be answered")
        .expect("the new handshake completes");
        browser.call.await_dtls_connected().await;
        srtp_flows(&browser, &keys, 900).await;
        browser.call.hang_up().await;
    }

    /// A new handshake from the peer that never completes (here a
    /// ClientHello-shaped datagram that is not one) changes nothing: the
    /// state returns to Connected, the installed keys keep carrying media,
    /// and a later genuine handshake is answered.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_rehandshake_keeps_the_association() {
        let browser = browser_call("dtls-failed-rehandshake", 32_700).await;
        browser
            .peer_socket
            .send(&fake_client_hello(7))
            .await
            .unwrap();
        // A new server handshake starts for it ...
        let started = tokio::time::Instant::now() + Duration::from_secs(3);
        while browser.call.dtls_state().await
            != Some(rvoip_media_core::relay::DtlsState::Handshaking)
        {
            assert!(
                tokio::time::Instant::now() < started,
                "the peer's ClientHello must start a handshake"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // ... and ends without completing (an error or the 10 s timeout).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while browser.call.dtls_state().await != Some(rvoip_media_core::relay::DtlsState::Connected)
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the state must return to Connected: {:?}",
                browser.call.dtls_state().await
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        srtp_flows(&browser, &browser.keys, 1_100).await;
        // H8: the application is told, with the reason that says this side
        // still has keys. A peer that really started over has none.
        let reported = browser.call.media_security_failures();
        assert_eq!(
            reported,
            vec![crate::api::events::MediaSecurityFailure::Rehandshake],
            "a failed re-handshake must be reported once"
        );

        let keys = tokio::time::timeout(
            Duration::from_secs(8),
            rvoip_rtp_core::dtls_srtp::handshake_client(
                browser.peer_socket.clone(),
                browser.identity.clone(),
                rvoip_rtp_core::dtls_srtp::default_srtp_profiles(),
            ),
        )
        .await
        .expect("a genuine handshake after a failed one must be answered")
        .expect("the new handshake completes");
        browser.call.await_dtls_connected().await;
        srtp_flows(&browser, &keys, 1_300).await;
        browser.call.hang_up().await;
    }

    /// tls-id (RFC 8842 5.3), answering a peer that uses it: the answer
    /// names this side of the association; a re-offer with the same tls-id
    /// keeps the association and gets the same name back; a re-offer whose
    /// tls-id changed (same certificate and setup) is a new association:
    /// a new name, a new certificate and a new handshake.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_id_of_the_offerer_keeps_or_renews_the_association() {
        use crate::adapters::dtls_negotiator::valid_tls_id;
        let theirs = "browserTlsId0000000001";
        let mut browser = browser_call_with_tls_id("tls-id-uas", 33_500, Some(theirs)).await;
        let ours = sdp_attribute(&browser.answer, "tls-id").expect("the answer carries tls-id");
        assert!(valid_tls_id(&ours), "{ours}");
        assert_ne!(ours, theirs);

        // Same tls-id: the association is kept.
        let reoffer = |version: u32, tls_id: &str| {
            with_tls_id(
                browser_offer(
                    browser.peer_addr,
                    Some(&browser.credentials),
                    &browser.identity_fingerprint,
                    version,
                    "sendrecv",
                ),
                Some(tls_id),
            )
        };
        let kept = browser.call.accept_offer(&reoffer(2, theirs)).await;
        assert_eq!(
            sdp_attribute(&kept, "tls-id").as_deref(),
            Some(ours.as_str())
        );
        assert_eq!(
            sdp_attribute(&kept, "fingerprint"),
            sdp_attribute(&browser.answer, "fingerprint")
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            browser.call.dtls_state().await,
            Some(rvoip_media_core::relay::DtlsState::Connected),
            "no new handshake for an unchanged tls-id"
        );
        srtp_flows(&browser, &browser.keys, 700).await;

        // A new tls-id, everything else unchanged: a new association.
        let renewed_offer = reoffer(3, "browserTlsId0000000002");
        let renewed = browser.call.accept_offer(&renewed_offer).await;
        let renewed_id = sdp_attribute(&renewed, "tls-id").expect("tls-id in the new answer");
        assert!(valid_tls_id(&renewed_id));
        assert_ne!(renewed_id, ours, "a new association needs a new tls-id");
        assert_ne!(
            sdp_attribute(&renewed, "fingerprint"),
            sdp_attribute(&browser.answer, "fingerprint"),
            "the new association has its own certificate"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        let keys = tokio::time::timeout(
            Duration::from_secs(8),
            rvoip_rtp_core::dtls_srtp::handshake_client(
                browser.peer_socket.clone(),
                browser.identity.clone(),
                rvoip_rtp_core::dtls_srtp::default_srtp_profiles(),
            ),
        )
        .await
        .expect("the new association's handshake is answered")
        .expect("the new handshake completes");
        assert_eq!(
            Some(format!(
                "sha-256 {}",
                fingerprint_hex(&keys.remote_fingerprint_sha256)
            )),
            sdp_attribute(&renewed, "fingerprint"),
            "the handshake used the new association's certificate"
        );
        browser.call.await_dtls_connected().await;
        srtp_flows(&browser, &keys, 900).await;
        assert!(browser.call.media_security_failures().is_empty());
        browser.call.hang_up().await;
    }

    /// tls-id, a peer that does not use it: nothing changes. No tls-id is
    /// answered (RFC 8842 5.3), a re-offer with the same certificate keeps
    /// the association, and one with a new certificate renews it.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_peer_without_tls_id_is_handled_as_before() {
        let mut browser = browser_call("tls-id-absent", 33_700).await;
        assert_eq!(
            sdp_attribute(&browser.answer, "tls-id"),
            None,
            "{}",
            browser.answer
        );

        let hold = browser_offer(
            browser.peer_addr,
            Some(&browser.credentials),
            &browser.identity_fingerprint,
            2,
            "sendrecv",
        );
        let kept = browser.call.accept_offer(&hold).await;
        assert_eq!(sdp_attribute(&kept, "tls-id"), None, "{kept}");
        assert_eq!(
            sdp_attribute(&kept, "fingerprint"),
            sdp_attribute(&browser.answer, "fingerprint"),
            "the association is kept"
        );
        srtp_flows(&browser, &browser.keys, 700).await;

        // A peer that starts sending tls-id mid-call (it sent none for the
        // association) is still judged by its certificate: kept.
        let late = with_tls_id(
            browser_offer(
                browser.peer_addr,
                Some(&browser.credentials),
                &browser.identity_fingerprint,
                3,
                "sendrecv",
            ),
            Some("lateBrowserTlsId000001"),
        );
        let still = browser.call.accept_offer(&late).await;
        assert_eq!(
            sdp_attribute(&still, "fingerprint"),
            sdp_attribute(&browser.answer, "fingerprint"),
            "the association is kept"
        );
        assert!(sdp_attribute(&still, "tls-id").is_some(), "{still}");
        srtp_flows(&browser, &browser.keys, 900).await;

        // A new certificate without tls-id is a new association.
        let identity = rvoip_rtp_core::dtls_srtp::generate_identity().expect("identity");
        let renewed = browser
            .call
            .accept_offer(&browser_offer(
                browser.peer_addr,
                Some(&browser.credentials),
                &identity.fingerprint_sha256,
                4,
                "sendrecv",
            ))
            .await;
        assert_eq!(sdp_attribute(&renewed, "tls-id"), None, "{renewed}");
        assert_ne!(
            sdp_attribute(&renewed, "fingerprint"),
            sdp_attribute(&browser.answer, "fingerprint")
        );
        browser.call.hang_up().await;
    }

    /// tls-id (RFC 8842 5.2, 5.4), offering: every DTLS offer names this
    /// side of the association; a re-offer on the committed association
    /// repeats the name and the certificate; an answer that keeps its
    /// tls-id keeps the association, and one that changes it (same
    /// certificate) starts a new handshake.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tls_id_of_the_answerer_keeps_or_renews_our_offered_association() {
        use crate::adapters::dtls_negotiator::valid_tls_id;
        use crate::state_table::types::Role;
        let mut call = non_mux_call_with("tls-id-uac", Role::UAC, 33_900, None, false, |a| {
            ice_lite_dtls_offerer(a)
        })
        .await;
        let offer = call.offer().await;
        let ours = sdp_attribute(&offer, "tls-id").expect("a DTLS offer carries tls-id");
        assert!(valid_tls_id(&ours), "{ours}");
        let our_addr = call.local_rtp_addr().await;

        let mut peer = IceTestPeer::for_offer(&offer).await;
        let identity = rvoip_rtp_core::dtls_srtp::generate_identity().expect("identity");
        let answer = |version: u32, tls_id: &str, peer: &IceTestPeer| {
            with_tls_id(
                ice_dtls_answer(
                    unreachable_default(),
                    &peer.credentials(),
                    &identity.fingerprint_sha256,
                )
                .replace("o=- 4242 2", &format!("o=- 4242 {version}")),
                Some(tls_id),
            )
        };
        call.accept_answer(&answer(2, "answererTlsId000000001", &peer))
            .await;
        peer.nominate().await;
        call.await_live_remote(peer.addr).await;
        let credentials = peer.credentials();
        peer.socket.connect(our_addr).await.unwrap();
        let socket = Arc::new(peer.socket);
        let handshake = || async {
            tokio::time::timeout(
                Duration::from_secs(8),
                rvoip_rtp_core::dtls_srtp::handshake_client(
                    socket.clone(),
                    identity.clone(),
                    rvoip_rtp_core::dtls_srtp::default_srtp_profiles(),
                ),
            )
            .await
        };
        handshake()
            .await
            .expect("first handshake in time")
            .expect("first handshake");
        call.await_dtls_connected().await;
        let answer_with = |version: u32, tls_id: &str| {
            with_tls_id(
                ice_dtls_answer(
                    unreachable_default(),
                    &credentials,
                    &identity.fingerprint_sha256,
                )
                .replace("o=- 4242 2", &format!("o=- 4242 {version}")),
                Some(tls_id),
            )
        };

        // A re-offer keeps the association: same name, same certificate.
        let reoffer = call.offer().await;
        assert_eq!(
            sdp_attribute(&reoffer, "tls-id").as_deref(),
            Some(ours.as_str())
        );
        assert_eq!(
            sdp_attribute(&reoffer, "fingerprint"),
            sdp_attribute(&offer, "fingerprint")
        );
        call.accept_answer(&answer_with(3, "answererTlsId000000001"))
            .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            call.dtls_state().await,
            Some(rvoip_media_core::relay::DtlsState::Connected),
            "an unchanged tls-id keeps the association"
        );

        // The answerer changes its tls-id: a new association, a new
        // handshake, although certificate and setup are the same.
        let again = call.offer().await;
        assert_eq!(
            sdp_attribute(&again, "tls-id").as_deref(),
            Some(ours.as_str())
        );
        call.accept_answer(&answer_with(4, "answererTlsId000000002"))
            .await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while call.dtls_state().await != Some(rvoip_media_core::relay::DtlsState::Handshaking) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "a changed tls-id must start a new handshake (state {:?})",
                call.dtls_state().await
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        handshake()
            .await
            .expect("new handshake in time")
            .expect("new handshake");
        call.await_dtls_connected().await;
        call.hang_up().await;
    }

    /// S3: the address the signalling edge observed a peer at
    /// ([`LegPeerPolicy::observed_peer_ips`]) decides the plain-RTP latch
    /// on both sides of an offer/answer: a phone behind NAT signals an
    /// address media never comes from, and its media is accepted from the
    /// observed address only. Answering and offering legs behave alike.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test]
    async fn s3_observed_peer_address_decides_the_latch_for_offer_and_answer_legs() {
        use crate::state_table::types::Role;
        let signalled: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        let sdp = s8_offer("198.51.100.7", 40_000, "sendrecv");
        let cases = [
            (Role::UAS, "127.0.0.1", true),
            (Role::UAS, "203.0.113.9", false),
            (Role::UAC, "127.0.0.1", true),
            (Role::UAC, "203.0.113.9", false),
        ];
        for (index, (role, observed, latches)) in cases.into_iter().enumerate() {
            let answering = matches!(role, Role::UAS);
            let case = format!("s3-observed-{index}");
            let mut call = non_mux_call_with(
                &case,
                role,
                34_100 + 100 * index as u16,
                answering.then_some(sdp.as_str()),
                false,
                |_| {},
            )
            .await;
            set_leg_peer_policy(
                &call.session_id,
                LegPeerPolicy {
                    observed_peer_ips: vec![observed.parse().unwrap()],
                    ..LegPeerPolicy::default()
                },
            );
            if answering {
                call.accept_offer(&sdp).await;
            } else {
                call.offer().await;
                call.accept_answer(&sdp).await;
            }
            assert_eq!(call.live_remote().await, Some(signalled), "{case}");

            // The phone's media arrives from its NAT's address, not the
            // one it signalled.
            let phone = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let to = call.local_rtp_addr().await;
            for sequence in 0..12u16 {
                let packet = rvoip_rtp_core::RtpPacket::new_with_payload(
                    0,
                    sequence,
                    u32::from(sequence) * 160,
                    0x0053_0003,
                    bytes::Bytes::from_static(&[0xFF; 160]),
                );
                phone
                    .send_to(&packet.serialize().unwrap(), to)
                    .await
                    .unwrap();
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            let expected = if latches {
                phone.local_addr().unwrap()
            } else {
                signalled
            };
            assert_eq!(
                call.live_remote().await,
                Some(expected),
                "{case}: answering={answering} observed={observed}"
            );
            clear_leg_peer_policy(&call.session_id);
            call.hang_up().await;
        }
    }

    /// H8: a new association the peer asks for mid-call (a re-offer with a
    /// new certificate and new ICE credentials, as after an ICE restart)
    /// whose handshake never completes is reported like a first handshake
    /// that fails. The association before it reported nothing.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn h8_a_failed_handshake_for_a_new_association_is_reported() {
        let mut browser = browser_call("dtls-new-association-fails", 33_300).await;
        assert!(browser.call.media_security_failures().is_empty());
        let identity = rvoip_rtp_core::dtls_srtp::generate_identity().expect("identity");
        let credentials = rvoip_ice_core::Credentials::generate();
        let restart = browser_offer(
            browser.peer_addr,
            Some(&credentials),
            &identity.fingerprint_sha256,
            2,
            "sendrecv",
        );
        let answer = browser.call.accept_offer(&restart).await;
        assert_ne!(
            sdp_attribute(&answer, "ice-ufrag"),
            sdp_attribute(&browser.answer, "ice-ufrag"),
            "the re-offer restarted ICE: {answer}"
        );
        // The peer never sends its ClientHello for the new association.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while browser.call.media_security_failures().is_empty() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "a handshake that never completed was not reported (state {:?})",
                browser.call.dtls_state().await
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(
            browser.call.media_security_failures(),
            vec![crate::api::events::MediaSecurityFailure::Timeout]
        );
        browser.call.hang_up().await;
    }

    /// A browser re-offer whose default is the RFC 8840 placeholder
    /// (`c=IN IP4 0.0.0.0`, port 9) with the same credentials is not an
    /// ICE mismatch: ICE keeps running and media stays on the nominated
    /// pair.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_placeholder_default_in_a_reoffer_keeps_ice_running() {
        let mut browser = browser_call("ice-placeholder-reoffer", 32_300).await;
        let reoffer = browser_offer(
            browser.peer_addr,
            Some(&browser.credentials),
            &browser.identity_fingerprint,
            2,
            "sendrecv",
        )
        .replace("c=IN IP4 127.0.0.1", "c=IN IP4 0.0.0.0")
        .replace(
            &format!("m=audio {} ", browser.peer_addr.port()),
            "m=audio 9 ",
        );
        assert!(reoffer.contains("m=audio 9 "), "{reoffer}");
        let answer = browser.call.accept_offer(&reoffer).await;
        assert!(answer.contains("a=ice-ufrag"), "{answer}");
        assert!(browser.call.adapter.ice.is_active(&browser.call.session_id));
        assert_eq!(browser.call.live_remote().await, Some(browser.peer_addr));
        browser.call.hang_up().await;
    }

    /// A re-offer that really is ice-mismatched (its default is neither a
    /// candidate nor the placeholder) is answered without ICE, as before,
    /// but does not stop the running agent or move media off its pair.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_mismatched_reoffer_leaves_the_running_agent_alone() {
        let mut browser = browser_call("ice-mismatch-reoffer", 32_400).await;
        let reoffer = browser_offer(
            browser.peer_addr,
            Some(&browser.credentials),
            &browser.identity_fingerprint,
            2,
            "sendrecv",
        )
        .replace("c=IN IP4 127.0.0.1", "c=IN IP4 192.0.2.10");
        let answer = browser.call.accept_offer(&reoffer).await;
        assert!(!answer.contains("a=ice-ufrag"), "{answer}");
        assert!(browser.call.adapter.ice.is_active(&browser.call.session_id));
        assert_eq!(browser.call.live_remote().await, Some(browser.peer_addr));
        browser.call.hang_up().await;
    }

    /// A mismatched answer to a re-offer leaves the running, nominated agent
    /// alone, symmetric with a mismatched re-offer.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_mismatched_reanswer_leaves_the_running_agent_alone() {
        use crate::state_table::types::Role;
        let mut call = non_mux_call_with(
            "ice-mismatch-reanswer",
            Role::UAC,
            32_800,
            None,
            false,
            ice_lite_dtls_offerer,
        )
        .await;
        let offer = call.offer().await;
        let mut peer = IceTestPeer::for_offer(&offer).await;
        let identity = rvoip_rtp_core::dtls_srtp::generate_identity().expect("identity");
        let answer = ice_dtls_answer(peer.addr, &peer.credentials(), &identity.fingerprint_sha256);
        call.accept_answer(&answer).await;
        peer.nominate().await;
        call.await_live_remote(peer.addr).await;

        let _reoffer = call.offer().await;
        let mismatched = answer
            .replace("o=- 4242 2", "o=- 4242 3")
            .replace("c=IN IP4 127.0.0.1", "c=IN IP4 192.0.2.10");
        call.accept_answer(&mismatched).await;
        assert!(call.adapter.ice.is_active(&call.session_id));
        assert_eq!(call.live_remote().await, Some(peer.addr));
        call.hang_up().await;
    }

    /// The same placeholder in an answer on the state-machine (lane-owned)
    /// answer path keeps ICE and the nominated pair.
    #[cfg(feature = "dtls-srtp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_placeholder_default_in_an_answer_keeps_ice_running() {
        use crate::state_table::types::Role;
        let mut call = non_mux_call_with(
            "ice-placeholder-answer",
            Role::UAC,
            32_500,
            None,
            false,
            ice_lite_dtls_offerer,
        )
        .await;
        let offer = call.offer().await;
        let mut peer = IceTestPeer::for_offer(&offer).await;
        peer.nominate().await;
        call.await_live_remote(peer.addr).await;
        let identity = rvoip_rtp_core::dtls_srtp::generate_identity().expect("identity");
        let answer = ice_dtls_answer(peer.addr, &peer.credentials(), &identity.fingerprint_sha256)
            .replace("c=IN IP4 127.0.0.1", "c=IN IP4 0.0.0.0")
            .replace(&format!("m=audio {} ", peer.addr.port()), "m=audio 9 ");
        assert!(answer.contains("m=audio 9 "), "{answer}");
        call.accept_answer(&answer).await;
        assert!(call.adapter.ice.is_active(&call.session_id));
        assert_eq!(call.live_remote().await, Some(peer.addr));
        call.hang_up().await;
    }

    /// A plain-RTP answerer (a carrier or desk-phone leg, no ICE, no DTLS)
    /// re-offered to a new address simply follows the re-offer, as before.
    #[tokio::test]
    async fn a_plain_rtp_reoffer_still_moves_media_to_its_address() {
        use crate::state_table::types::Role;
        let (first, _first_rtcp) = bind_peer_port_pair().await;
        let (second, _second_rtcp) = bind_peer_port_pair().await;
        let first_addr = first.local_addr().unwrap();
        let second_addr = second.local_addr().unwrap();
        let offer = build_offer("plain", 1, "127.0.0.1", first_addr.port());
        let mut call = non_mux_call_with(
            "plain-reoffer",
            Role::UAS,
            31_900,
            Some(&offer),
            true,
            |_| {},
        )
        .await;
        let (answer, _) = call
            .adapter
            .negotiate_sdp_as_uas_lane_owned(&mut call.working, &offer)
            .await
            .expect("offer negotiates");
        call.adapter
            .commit_staged_media_negotiation_lane_owned(&mut call.working)
            .await
            .expect("commit");
        assert!(!answer.contains("a=ice-"), "{answer}");
        assert_eq!(call.live_remote().await, Some(first_addr));
        let reoffer = build_offer("plain", 2, "127.0.0.1", second_addr.port());
        let (reanswer, _) = call
            .adapter
            .negotiate_sdp_as_uas_lane_owned(&mut call.working, &reoffer)
            .await
            .expect("re-offer negotiates");
        call.adapter
            .commit_staged_media_negotiation_lane_owned(&mut call.working)
            .await
            .expect("commit");
        assert!(!reanswer.contains("a=ice-"), "{reanswer}");
        assert_eq!(call.live_remote().await, Some(second_addr));
        call.hang_up().await;
    }
}
