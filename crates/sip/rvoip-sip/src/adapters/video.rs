//! Video sections on a SIP session.
//!
//! The media adapter negotiates and runs one audio stream. A video section
//! is carried beside it without a second transport: it is bundled on the
//! audio section's ICE and DTLS-SRTP association (RFC 8843), its packets are
//! told apart by payload type, and the application moves them itself. This
//! endpoint never decodes or encodes video. It:
//!
//! - answers an offered VP8 section that is bundled with the audio section
//!   (anything else is declined with port 0, see `sdp_sections`);
//! - hands the application every RTP packet of an accepted section, whole,
//!   and every RTCP feedback packet ([`VideoStream::recv`]);
//! - sends the RTP and RTCP the application gives it through the leg's SRTP
//!   context ([`VideoStream::send_rtp`], [`VideoStream::send_rtcp`]).
//!
//! Only DTLS-SRTP legs carry video. Simulcast offered with `a=rid` /
//! `a=simulcast` (RFC 8853) is accepted for receiving: the layers arrive as
//! separate SSRCs whose `rid` header extension names the layer.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use rvoip_rtp_core::packet::RtpPacket;
use rvoip_rtp_core::traits::RtpEvent;
use rvoip_rtp_core::transport::{ExtraMediaPacket, RtpTransport, UdpRtpTransport};
use tokio::sync::broadcast;

use super::sdp_sections::{section_port, transport_lines, Section};
use crate::errors::{Result, SessionError};
use crate::state_table::types::SessionId;
use crate::types::MediaDirection;

/// The one video codec this endpoint takes.
pub const VIDEO_CODEC: &str = "VP8";
const VIDEO_CLOCK_RATE: u32 = 90_000;
const MID_EXTENSION: &str = "urn:ietf:params:rtp-hdrext:sdes:mid";
const RID_EXTENSION: &str = "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id";
/// RTCP feedback this endpoint agrees to when it is offered.
const FEEDBACK: [&str; 4] = ["nack", "nack pli", "ccm fir", "goog-remb"];

/// Video policy of an endpoint, from [`Config::video`](crate::api::unified::Config::video).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoConfig {
    /// Whether a session takes offered video unless told otherwise with
    /// [`UnifiedCoordinator::set_video_enabled`](crate::api::unified::UnifiedCoordinator::set_video_enabled).
    pub enabled_by_default: bool,
    /// Most video sections accepted on one session. The rest are declined.
    pub max_sections: usize,
    /// `b=TIAS` written on an accepted section (bits per second), the most
    /// the peer should send on it.
    pub max_bitrate_bps: Option<u32>,
}

impl Default for VideoConfig {
    fn default() -> Self {
        Self {
            enabled_by_default: false,
            max_sections: 1,
            max_bitrate_bps: None,
        }
    }
}

/// One video section a session agreed to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedVideo {
    /// The section's `a=mid`.
    pub mid: String,
    /// VP8's payload type on this leg.
    pub payload_type: u8,
    /// This endpoint's direction on the section.
    pub direction: MediaDirection,
    /// Simulcast layers the peer sends, by `rid`, in the offered order.
    /// Empty when the peer sends one unnamed stream.
    pub rids: Vec<String>,
    /// Header extension id that carries the `rid`, when agreed.
    pub rid_extension_id: Option<u8>,
    /// Header extension id that carries the `mid`, when agreed.
    pub mid_extension_id: Option<u8>,
    /// The SSRC this endpoint announced for what it sends on the section.
    /// `None` on a section it only receives on.
    pub local_ssrc: Option<u32>,
    /// SSRCs the peer announced for the section (`a=ssrc`), possibly none.
    pub remote_ssrcs: Vec<u32>,
    /// The section's `a=content` (RFC 4796) as offered, for example
    /// `slides` for a shared screen. `None` when the section has none.
    pub content: Option<String>,
}

/// Whether this endpoint receives on a section it has `direction` on: the
/// peer may send there. A content switched off is a content the peer may
/// not send; a section with it that this endpoint only sends on (a viewer's
/// slot for a screen share, offered `recvonly`) stays.
pub(crate) fn receives(direction: MediaDirection) -> bool {
    matches!(
        direction,
        MediaDirection::SendRecv | MediaDirection::RecvOnly
    )
}

/// Whether a section's `a=content` value names `content`. The value is a
/// comma-separated list of tokens (RFC 4796 §5), compared without case.
pub fn content_names(value: &str, content: &str) -> bool {
    value
        .split(',')
        .any(|token| token.trim().eq_ignore_ascii_case(content.trim()))
}

/// Per-session video state of a media adapter.
///
/// A `SessionId` can be used again by a new session generation while a
/// late cleanup, or a stale negotiation, of the old one is still to run. So
/// everything a negotiation produces belongs to the generation that
/// produced it (`K`, the adapter's negotiation key): staged video,
/// committed video and diverted payload types are all keyed by it, and
/// discarding or cleaning up one generation cannot touch another's. Reads
/// name the generation too: the registry does not know which generation of
/// a `SessionId` is the current one, only the session store does, so a
/// caller without a key resolves the session's lifecycle handle first.
pub(crate) struct VideoRegistry<K> {
    enabled: DashMap<SessionId, bool>,
    /// Whether this endpoint's own offers carry a video section.
    offered: DashMap<SessionId, bool>,
    /// `a=content` values switched off on a session: an offered section
    /// with one that the peer would send on is declined, and this
    /// endpoint's own offers decline a live one this endpoint would receive
    /// on. A section with one that only this endpoint sends on stays.
    disabled_contents: DashMap<SessionId, Vec<String>>,
    /// Committed video.
    negotiated: DashMap<K, Vec<NegotiatedVideo>>,
    /// Video of a negotiation that is staged and not yet committed.
    staged: DashMap<K, Vec<NegotiatedVideo>>,
    /// Every payload type the generation ever offered or agreed to for
    /// video. They stay diverted for its life, so a late packet of a removed
    /// section is dropped instead of reaching the audio stream. They are
    /// never released: RFC 3264 §8.3.2 forbids mapping a payload type to
    /// another codec within a session anyway.
    seen_payload_types: DashMap<K, Vec<u8>>,
}

impl<K: Eq + std::hash::Hash> Default for VideoRegistry<K> {
    fn default() -> Self {
        Self {
            enabled: DashMap::new(),
            offered: DashMap::new(),
            disabled_contents: DashMap::new(),
            negotiated: DashMap::new(),
            staged: DashMap::new(),
            seen_payload_types: DashMap::new(),
        }
    }
}

impl<K: Clone + Eq + std::hash::Hash> VideoRegistry<K> {
    pub(crate) fn set_enabled(&self, session: &SessionId, enabled: bool) {
        self.enabled.insert(session.clone(), enabled);
    }

    pub(crate) fn enabled(&self, session: &SessionId, config: Option<&VideoConfig>) -> bool {
        let Some(config) = config else {
            return false;
        };
        self.enabled
            .get(session)
            .map_or(config.enabled_by_default, |entry| *entry.value())
    }

    /// Switch the sections with `a=content` `content` on or off for a
    /// session. Every content is on until it is switched off. Switching one
    /// on holds nothing: an entry exists only while something is off.
    pub(crate) fn set_content_enabled(&self, session: &SessionId, content: &str, enabled: bool) {
        let content = content.trim().to_ascii_lowercase();
        if enabled {
            self.disabled_contents
                .remove_if_mut(session, |_, disabled| {
                    disabled.retain(|off| *off != content);
                    disabled.is_empty()
                });
            return;
        }
        let mut disabled = self.disabled_contents.entry(session.clone()).or_default();
        if !disabled.contains(&content) {
            disabled.push(content);
        }
    }

    /// The `a=content` values switched off for a session.
    pub(crate) fn disabled_contents(&self, session: &SessionId) -> Vec<String> {
        self.disabled_contents
            .get(session)
            .map(|entry| entry.value().clone())
            .unwrap_or_default()
    }

    /// The committed video of `owner`'s generation.
    pub(crate) fn negotiated(&self, owner: &K) -> Vec<NegotiatedVideo> {
        self.negotiated
            .get(owner)
            .map(|entry| entry.value().clone())
            .unwrap_or_default()
    }

    pub(crate) fn set_offered(&self, session: &SessionId, offered: bool) {
        self.offered.insert(session.clone(), offered);
    }

    pub(crate) fn offered(&self, session: &SessionId) -> Option<bool> {
        self.offered.get(session).map(|entry| *entry.value())
    }

    /// Hold the video of `owner`'s negotiation until it commits or is
    /// discarded.
    pub(crate) fn stage(&self, owner: &K, sections: Vec<NegotiatedVideo>) {
        self.note_payload_types(owner, sections.iter().map(|video| video.payload_type));
        self.staged.insert(owner.clone(), sections);
    }

    /// `owner`'s staged negotiation committed: its video is that
    /// generation's video. `None` when it had staged nothing.
    pub(crate) fn commit_staged(&self, owner: &K) -> Option<Vec<NegotiatedVideo>> {
        let (_, sections) = self.staged.remove(owner)?;
        if sections.is_empty() {
            self.negotiated.remove(owner);
        } else {
            self.negotiated.insert(owner.clone(), sections.clone());
        }
        Some(sections)
    }

    /// `owner`'s staged negotiation failed or was rolled back.
    pub(crate) fn discard_staged(&self, owner: &K) {
        self.staged.remove(owner);
    }

    /// Remember payload types `owner`'s generation used for video.
    pub(crate) fn note_payload_types(
        &self,
        owner: &K,
        payload_types: impl IntoIterator<Item = u8>,
    ) {
        let mut seen = self.seen_payload_types.entry(owner.clone()).or_default();
        for payload_type in payload_types {
            if !seen.contains(&payload_type) {
                seen.push(payload_type);
            }
        }
    }

    /// Every payload type to keep away from the audio stream of `owner`'s
    /// generation.
    pub(crate) fn diverted_payload_types(&self, owner: &K) -> Vec<u8> {
        self.seen_payload_types
            .get(owner)
            .map(|entry| entry.value().clone())
            .unwrap_or_default()
    }

    /// The generation `owner` of `session` is gone: drop what it staged,
    /// its committed video and its diverted payload types, and nothing of
    /// any other generation. The per-session switches go only when `owner`
    /// is the session's current generation, or the session has none
    /// (`last`): a newer one that reuses the `SessionId` keeps those set
    /// for it.
    pub(crate) fn forget(&self, owner: &K, session: &SessionId, last: bool) {
        self.staged.remove(owner);
        self.negotiated.remove(owner);
        self.seen_payload_types.remove(owner);
        if last {
            self.offered.remove(session);
            self.enabled.remove(session);
            self.disabled_contents.remove(session);
        }
    }

    /// Whether any per-session switch is held for `session`.
    #[cfg(test)]
    pub(crate) fn holds_switches_of(&self, session: &SessionId) -> bool {
        self.enabled.contains_key(session)
            || self.offered.contains_key(session)
            || self.disabled_contents.contains_key(session)
    }

    /// Whether nothing is held for `owner`'s generation.
    #[cfg(test)]
    pub(crate) fn holds_nothing_of(&self, owner: &K) -> bool {
        !self.staged.contains_key(owner)
            && !self.negotiated.contains_key(owner)
            && !self.seen_payload_types.contains_key(owner)
    }
}

fn attribute<'a>(lines: &[&'a str], name: &str) -> Vec<&'a str> {
    lines
        .iter()
        .filter_map(|line| line.strip_prefix("a="))
        .filter_map(|line| line.strip_prefix(name))
        .filter_map(|line| line.strip_prefix(':'))
        .map(str::trim)
        .collect()
}

fn has_flag(lines: &[&str], name: &str) -> bool {
    lines.iter().any(|line| {
        line.strip_prefix("a=")
            .is_some_and(|flag| flag.trim() == name)
    })
}

/// The answerer's direction for an offered section.
fn answer_direction(offered: &[&str]) -> Option<MediaDirection> {
    if has_flag(offered, "inactive") {
        None
    } else if has_flag(offered, "sendonly") {
        Some(MediaDirection::RecvOnly)
    } else if has_flag(offered, "recvonly") {
        Some(MediaDirection::SendOnly)
    } else {
        Some(MediaDirection::SendRecv)
    }
}

/// This endpoint's direction on a section of its own offer (no attribute
/// is `sendrecv`, RFC 3264 §5.1).
fn offer_direction(lines: &[&str]) -> MediaDirection {
    if has_flag(lines, "inactive") {
        MediaDirection::Inactive
    } else if has_flag(lines, "sendonly") {
        MediaDirection::SendOnly
    } else if has_flag(lines, "recvonly") {
        MediaDirection::RecvOnly
    } else {
        MediaDirection::SendRecv
    }
}

fn direction_line(direction: MediaDirection) -> &'static str {
    match direction {
        MediaDirection::SendRecv => "a=sendrecv",
        MediaDirection::SendOnly => "a=sendonly",
        MediaDirection::RecvOnly => "a=recvonly",
        MediaDirection::Inactive => "a=inactive",
    }
}

/// Whether the offer bundles `mid` with `audio_mid` (`a=group:BUNDLE`).
fn bundled_with(offer_session: &[&str], audio_mid: &str, mid: &str) -> bool {
    attribute(offer_session, "group").iter().any(|group| {
        let mut tokens = group.split_ascii_whitespace();
        tokens.next() == Some("BUNDLE") && {
            let mids: Vec<&str> = tokens.collect();
            mids.contains(&audio_mid) && mids.contains(&mid)
        }
    })
}

/// VP8's payload type in an offered section.
fn vp8_payload_type(section: &Section<'_>) -> Option<u8> {
    let offered: Vec<&str> = section.fields().into_iter().skip(3).collect();
    attribute(&section.lines, "rtpmap")
        .into_iter()
        .find_map(|mapping| {
            let (payload_type, encoding) = mapping.split_once(char::is_whitespace)?;
            let mut encoding = encoding.trim().split('/');
            let named_vp8 = encoding.next()?.eq_ignore_ascii_case(VIDEO_CODEC)
                && encoding.next()?.parse() == Ok(VIDEO_CLOCK_RATE);
            (named_vp8 && offered.contains(&payload_type)).then_some(payload_type)
        })
        .and_then(|payload_type| payload_type.parse().ok())
        .filter(|payload_type| (96..=127).contains(payload_type))
}

/// Whether `payload_type` may carry video beside the audio section: it must
/// not be one of the audio section's payload types (the two streams are
/// told apart by payload type alone) nor 101, which the transport reads as
/// RFC 4733 telephone events.
fn free_for_video(audio: &Section<'_>, payload_type: u8) -> bool {
    payload_type != 101 && !section_payload_types(audio).contains(&payload_type)
}

fn section_payload_types(section: &Section<'_>) -> Vec<u8> {
    section
        .fields()
        .into_iter()
        .skip(3)
        .filter_map(|format| format.parse().ok())
        .collect()
}

/// The payload types on the first audio section of an SDP body.
pub(crate) fn audio_payload_types(sdp: &str) -> Vec<u8> {
    let (_, sections) = super::sdp_sections::split(sdp);
    sections
        .iter()
        .find(|section| section.media().eq_ignore_ascii_case("audio"))
        .map(section_payload_types)
        .unwrap_or_default()
}

fn extension_id(section: &Section<'_>, uri: &str) -> Option<u8> {
    attribute(&section.lines, "extmap")
        .into_iter()
        .find_map(|extension| {
            let (id, rest) = extension.split_once(char::is_whitespace)?;
            (rest.split_ascii_whitespace().next() == Some(uri))
                // A direction suffix (`3/recvonly`) is not part of the id.
                .then(|| id.split('/').next())
                .flatten()
        })
        .and_then(|id| id.parse().ok())
        .filter(|id| (1..=14).contains(id))
}

/// The `rid`s the offerer sends, in the order of its `a=simulcast:send`.
fn offered_send_rids(section: &Section<'_>) -> Vec<String> {
    let send_rids: Vec<&str> = attribute(&section.lines, "rid")
        .into_iter()
        .filter_map(|rid| {
            let mut tokens = rid.split_ascii_whitespace();
            let id = tokens.next()?;
            (tokens.next() == Some("send")).then_some(id)
        })
        .collect();
    let Some(simulcast) = attribute(&section.lines, "simulcast").into_iter().next() else {
        return Vec::new();
    };
    let mut tokens = simulcast.split_ascii_whitespace();
    let mut listed = Vec::new();
    while let Some(direction) = tokens.next() {
        let Some(list) = tokens.next() else { break };
        if direction == "send" {
            // Alternatives (`,`) and paused layers (`~`) are not taken.
            listed = list
                .split(';')
                .filter(|rid| !rid.contains(',') && !rid.starts_with('~'))
                .filter(|rid| send_rids.contains(rid))
                .map(str::to_string)
                .collect();
        }
    }
    if listed.len() < 2 {
        Vec::new()
    } else {
        listed
    }
}

fn remote_ssrcs(section: &Section<'_>) -> Vec<u32> {
    let mut ssrcs = Vec::new();
    for ssrc in attribute(&section.lines, "ssrc")
        .into_iter()
        .filter_map(|line| line.split_ascii_whitespace().next()?.parse().ok())
    {
        if !ssrcs.contains(&ssrc) {
            ssrcs.push(ssrc);
        }
    }
    ssrcs
}

/// What the answerer needs to decide on one offered video section.
pub(super) struct VideoAnswerContext<'a> {
    pub(crate) config: &'a VideoConfig,
    /// The `a=mid` of the offered audio section.
    pub(crate) audio_mid: &'a str,
    /// Sections accepted so far in this answer.
    pub(crate) accepted: usize,
    /// The payload types of the offered audio section.
    pub(crate) offered_audio: &'a [u8],
    /// What the session has negotiated so far: a section answered again
    /// keeps the SSRC this endpoint announced for it.
    pub(crate) previous: &'a [NegotiatedVideo],
    /// SSRC to announce on a section this endpoint has not sent on before.
    pub(crate) fresh_ssrc: u32,
    /// The RTCP CNAME of this endpoint on the call: the one its audio
    /// stream reports, so that every SSRC it announces shares it
    /// (RFC 3550 6.5.1).
    pub(crate) cname: &'a str,
    /// `a=content` values switched off on the session: an offered section
    /// with one that the peer would send on is declined.
    pub(crate) disabled_contents: &'a [String],
}

/// The section's `a=content` value, when it has one.
fn section_content(section: &Section<'_>) -> Option<String> {
    attribute(&section.lines, "content")
        .into_iter()
        .next()
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// Answer one offered section with video, when it is a VP8 section bundled
/// with the audio section on a DTLS-SRTP transport. `None` declines it.
pub(super) fn answer_video_section(
    context: &VideoAnswerContext<'_>,
    offer_session: &[&str],
    offered: &Section<'_>,
    built_audio: &Section<'_>,
) -> Option<(Vec<String>, NegotiatedVideo)> {
    if !offered.media().eq_ignore_ascii_case("video")
        || offered.port_is_zero()
        || context.accepted >= context.config.max_sections
    {
        return None;
    }
    let fields = offered.fields();
    let protocol = fields.get(2).copied()?;
    let secure = |protocol: &str| {
        protocol.eq_ignore_ascii_case("UDP/TLS/RTP/SAVPF")
            || protocol.eq_ignore_ascii_case("UDP/TLS/RTP/SAVP")
    };
    // Video rides the audio leg's DTLS-SRTP association or not at all.
    if !secure(protocol) || !secure(built_audio.fields().get(2).copied()?) {
        return None;
    }
    let content = section_content(offered);
    // A content switched off is one the peer may not send: a section with
    // it that the peer only receives on (offered `recvonly`, such as a
    // viewer's slot for someone else's screen share) is answered as usual.
    if content.as_deref().is_some_and(|value| {
        context
            .disabled_contents
            .iter()
            .any(|off| content_names(value, off))
    }) && answer_direction(&offered.lines).is_none_or(receives)
    {
        return None;
    }
    let mid = offered.mid()?;
    if !bundled_with(offer_session, context.audio_mid, mid)
        || !has_flag(&offered.lines, "rtcp-mux")
        || !has_flag(&built_audio.lines, "rtcp-mux")
    {
        return None;
    }
    let payload_type = vp8_payload_type(offered)?;
    // The offered audio section's payload types matter too: the peer sends
    // audio on them. They are a superset of the built answer's.
    if !free_for_video(built_audio, payload_type) || context.offered_audio.contains(&payload_type) {
        return None;
    }
    let direction = answer_direction(&offered.lines)?;
    let rids = offered_send_rids(offered);
    let rid_extension_id = extension_id(offered, RID_EXTENSION);
    let mid_extension_id = extension_id(offered, MID_EXTENSION);
    // Layers cannot be told apart without the rid extension.
    let rids = if rid_extension_id.is_some() {
        rids
    } else {
        Vec::new()
    };
    let sends = matches!(
        direction,
        MediaDirection::SendRecv | MediaDirection::SendOnly
    );

    let mut lines = vec![format!(
        "m=video {} {protocol} {payload_type}",
        section_port(built_audio)
    )];
    if let Some(bitrate) = context.config.max_bitrate_bps {
        lines.push(format!("b=TIAS:{bitrate}"));
    }
    lines.push(format!("a=mid:{mid}"));
    // RFC 4796: the answer says what the section carries, as offered.
    if let Some(content) = &content {
        lines.push(format!("a=content:{content}"));
    }
    lines.extend(transport_lines(built_audio));
    lines.push("a=rtcp-mux".to_string());
    lines.push(format!(
        "a=rtpmap:{payload_type} {VIDEO_CODEC}/{VIDEO_CLOCK_RATE}"
    ));
    let offered_feedback = attribute(&offered.lines, "rtcp-fb");
    for feedback in FEEDBACK {
        let wanted = format!("{payload_type} {feedback}");
        if offered_feedback
            .iter()
            .any(|line| *line == wanted || *line == format!("* {feedback}"))
        {
            lines.push(format!("a=rtcp-fb:{wanted}"));
        }
    }
    if let Some(id) = mid_extension_id {
        lines.push(format!("a=extmap:{id} {MID_EXTENSION}"));
    }
    if let Some(id) = rid_extension_id {
        lines.push(format!("a=extmap:{id} {RID_EXTENSION}"));
    }
    if !rids.is_empty() {
        for rid in &rids {
            lines.push(format!("a=rid:{rid} recv"));
        }
        lines.push(format!("a=simulcast:recv {}", rids.join(";")));
    }
    lines.push(direction_line(direction).to_string());
    let local_ssrc = sends.then(|| {
        context
            .previous
            .iter()
            .find(|earlier| earlier.mid == mid)
            .and_then(|earlier| earlier.local_ssrc)
            .unwrap_or(context.fresh_ssrc)
    });
    if let Some(ssrc) = local_ssrc {
        lines.push(format!("a=msid:rvoip {mid}"));
        lines.push(format!("a=ssrc:{ssrc} cname:{}", context.cname));
    }

    Some((
        lines,
        NegotiatedVideo {
            mid: mid.to_string(),
            payload_type,
            direction,
            rids,
            rid_extension_id,
            mid_extension_id,
            local_ssrc,
            remote_ssrcs: remote_ssrcs(offered),
            content,
        },
    ))
}

/// The payload type this endpoint offers VP8 on, unless the audio section
/// uses it; then the next free one.
const OFFERED_PAYLOAD_TYPE: u8 = 96;

fn dtls_protocol(section: &Section<'_>) -> bool {
    section.fields().get(2).is_some_and(|protocol| {
        protocol.eq_ignore_ascii_case("UDP/TLS/RTP/SAVPF")
            || protocol.eq_ignore_ascii_case("UDP/TLS/RTP/SAVP")
    })
}

fn is_video(section: &Section<'_>) -> bool {
    section.media().eq_ignore_ascii_case("video")
}

fn owned(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|line| (*line).to_string()).collect()
}

fn render(session: &[String], sections: &[Vec<String>]) -> String {
    let mut out = String::new();
    for line in session.iter().chain(sections.iter().flatten()) {
        out.push_str(line);
        out.push_str("\r\n");
    }
    out
}

/// The name each section of this endpoint's offer goes by, in order: its
/// own `a=mid`; else the `a=mid` the peer gave the section at the same place
/// in its last SDP (`remote`); else the section's index. A section that had
/// no `a=mid` in the exchange that created it is identified by its index by
/// a JSEP endpoint (libwebrtc, and so Chrome, Safari and the mobile SDKs):
/// naming it anything else in a later offer is refused as a reordering of
/// the `m=` lines (RFC 8829 §5.2.2 keeps an m= section's MID for good).
fn section_names(sections: &[Section<'_>], remote: Option<&str>) -> Vec<String> {
    let remote = remote.map(super::sdp_sections::split);
    sections
        .iter()
        .enumerate()
        .map(|(index, section)| {
            section
                .mid()
                .or_else(|| {
                    remote
                        .as_ref()
                        .and_then(|(_, theirs)| theirs.get(index))
                        .and_then(Section::mid)
                })
                .map_or_else(|| index.to_string(), str::to_string)
        })
        .collect()
}

/// A name for a new section of this endpoint's offer: the first index-like
/// name, from `count` (the offer's section count) on and above every
/// index-like name the offer or the peer's last SDP has, that neither uses.
/// Names only grow, so a slot recycled again and again never gets back a
/// name the session used before (each recycled slot keeps the newest one).
fn fresh_mid(count: usize, names: &[String], remote: Option<&str>) -> String {
    let theirs: Vec<String> = remote
        .map(|remote| {
            let (_, sections) = super::sdp_sections::split(remote);
            sections
                .iter()
                .filter_map(Section::mid)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let taken = |candidate: &String| names.contains(candidate) || theirs.contains(candidate);
    let above = names
        .iter()
        .chain(&theirs)
        .filter_map(|name| name.parse::<usize>().ok())
        .max()
        .map_or(0, |highest| highest.saturating_add(1));
    (count.max(above)..)
        .map(|index| index.to_string())
        .find(|candidate| !taken(candidate))
        .unwrap_or_else(|| count.to_string())
}

/// Put one bundled VP8 section into a local offer (`want`), or take the
/// offer's live video sections out of it (`!want`).
///
/// The offer is what the adapter built, with the session's earlier sections
/// already in place; `remote` is the peer's last SDP on the session. A video
/// section the offer already carries is left as it is. A new one reuses the
/// slot of a declined video section (RFC 3264 §8.2) or is appended, and is
/// bundled on the audio section's transport.
///
/// Bundling needs every section named. A section without an `a=mid` keeps
/// the name the peer already knows it by ([`section_names`]): the peer's own
/// `a=mid` for it, or its index. A new section, recycled slot included,
/// takes a name no section has had ([`fresh_mid`]): JSEP gives a recycled
/// m= section a new MID (RFC 8829 §5.2.2), and the declined slot's old name
/// leaves the bundle. A live section is never renamed.
///
/// Video is only offered on a DTLS-SRTP audio section with `a=rtcp-mux`;
/// otherwise the offer is returned unchanged.
pub(crate) fn offer_video(
    offer: &str,
    remote: Option<&str>,
    want: bool,
    config: &VideoConfig,
    local_ssrc: u32,
    cname: &str,
) -> String {
    let (session, sections) = super::sdp_sections::split(offer);
    let Some(audio) = sections
        .iter()
        .position(|section| section.media().eq_ignore_ascii_case("audio"))
    else {
        return offer.to_string();
    };
    let live: Vec<usize> = sections
        .iter()
        .enumerate()
        .filter(|(_, section)| is_video(section) && !section.port_is_zero())
        .map(|(index, _)| index)
        .collect();
    // Nothing to do: video is wanted and present, or unwanted and absent.
    if want != live.is_empty() {
        return offer.to_string();
    }
    let mut session = owned(&session);
    let mut out: Vec<Vec<String>> = sections
        .iter()
        .map(|section| owned(&section.lines))
        .collect();
    let group = session
        .iter()
        .position(|line| line.starts_with("a=group:BUNDLE"));
    let mut bundle: Vec<String> = group
        .map(|index| {
            session[index]
                .split_ascii_whitespace()
                .skip(1)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    if !want {
        for index in live {
            let fields = sections[index].fields();
            let mut declined = vec![format!(
                "m=video 0 {} {}",
                fields.get(2).copied().unwrap_or("UDP/TLS/RTP/SAVPF"),
                fields.get(3).copied().unwrap_or("96")
            )];
            if let Some(mid) = sections[index].mid() {
                declined.push(format!("a=mid:{mid}"));
                bundle.retain(|bundled| bundled != mid);
            }
            out[index] = declined;
        }
    } else {
        let audio_section = &sections[audio];
        if audio_section.port_is_zero()
            || !dtls_protocol(audio_section)
            || !has_flag(&audio_section.lines, "rtcp-mux")
        {
            return offer.to_string();
        }
        // The first dynamic payload type the audio section does not use.
        let Some(payload_type) = (OFFERED_PAYLOAD_TYPE..=127)
            .find(|payload_type| free_for_video(audio_section, *payload_type))
        else {
            return offer.to_string();
        };
        let names = section_names(&sections, remote);
        // A section that had no `a=mid` gets the one it is known by.
        for (index, section) in sections.iter().enumerate() {
            if section.mid().is_none() {
                // Attributes follow the section's `c=` and `b=` lines.
                let at = out[index]
                    .iter()
                    .position(|line| line.starts_with("a="))
                    .unwrap_or(out[index].len());
                out[index].insert(at, format!("a=mid:{}", names[index]));
            }
        }
        let audio_mid = names[audio].clone();
        let slot = sections
            .iter()
            .position(|section| is_video(section) && section.port_is_zero());
        // The new section, in a recycled slot or appended, gets a name no
        // section has: a recycled m= section takes a new MID (RFC 8829
        // §5.2.2), so the declined slot's own name is not reused. Its old
        // name leaves the bundle with it. A live section is never renamed.
        let mid = fresh_mid(sections.len(), &names, remote);
        if let Some(index) = slot {
            let old = &names[index];
            bundle.retain(|bundled| bundled != old);
        }
        let mut lines = vec![format!(
            "m=video {} UDP/TLS/RTP/SAVPF {payload_type}",
            section_port(audio_section)
        )];
        if let Some(bitrate) = config.max_bitrate_bps {
            lines.push(format!("b=TIAS:{bitrate}"));
        }
        lines.push(format!("a=mid:{mid}"));
        lines.extend(transport_lines(audio_section));
        lines.push("a=rtcp-mux".to_string());
        lines.push(format!(
            "a=rtpmap:{payload_type} {VIDEO_CODEC}/{VIDEO_CLOCK_RATE}"
        ));
        for feedback in FEEDBACK {
            lines.push(format!("a=rtcp-fb:{payload_type} {feedback}"));
        }
        lines.push("a=sendrecv".to_string());
        lines.push(format!("a=msid:rvoip {mid}"));
        lines.push(format!("a=ssrc:{local_ssrc} cname:{cname}"));
        match slot {
            Some(index) => out[index] = lines,
            None => out.push(lines),
        }
        if !bundle.contains(&audio_mid) {
            bundle.insert(0, audio_mid);
        }
        if !bundle.contains(&mid) {
            bundle.push(mid);
        }
    }

    // A group the session established is kept, also when only the audio
    // section is left in it (RFC 8843 §7.3.1: a JSEP peer refuses a
    // description that drops a section from an established group).
    let group_line = (!bundle.is_empty()).then(|| format!("a=group:BUNDLE {}", bundle.join(" ")));
    match (group, group_line) {
        (Some(index), Some(line)) => session[index] = line,
        (Some(index), None) => {
            session.remove(index);
        }
        (None, Some(line)) => session.push(line),
        (None, None) => {}
    }
    render(&session, &out)
}

/// Decline, in a local offer, every live video section whose `a=content`
/// names one of `disabled` and that this endpoint would receive on (the
/// offer's direction `sendrecv` or `recvonly`): port 0 and its `a=mid`, out
/// of the bundle (RFC 3264 §8.2). A section this endpoint only sends on (or
/// `inactive`) stays. Returns the offer unchanged when there is none.
pub(crate) fn decline_video_content(offer: &str, disabled: &[String]) -> String {
    if disabled.is_empty() {
        return offer.to_string();
    }
    let (session, sections) = super::sdp_sections::split(offer);
    let declined: Vec<usize> = sections
        .iter()
        .enumerate()
        .filter(|(_, section)| {
            is_video(section)
                && !section.port_is_zero()
                && receives(offer_direction(&section.lines))
                && section_content(section)
                    .is_some_and(|value| disabled.iter().any(|off| content_names(&value, off)))
        })
        .map(|(index, _)| index)
        .collect();
    if declined.is_empty() {
        return offer.to_string();
    }
    let mut session = owned(&session);
    let mut out: Vec<Vec<String>> = sections
        .iter()
        .map(|section| owned(&section.lines))
        .collect();
    let mut removed = Vec::new();
    for index in declined {
        let fields = sections[index].fields();
        let mut lines = vec![format!(
            "m=video 0 {} {}",
            fields.get(2).copied().unwrap_or("UDP/TLS/RTP/SAVPF"),
            fields.get(3).copied().unwrap_or("96")
        )];
        if let Some(mid) = sections[index].mid() {
            lines.push(format!("a=mid:{mid}"));
            removed.push(mid.to_string());
        }
        out[index] = lines;
    }
    if let Some(index) = session
        .iter()
        .position(|line| line.starts_with("a=group:BUNDLE"))
    {
        let bundle: Vec<String> = session[index]
            .split_ascii_whitespace()
            .skip(1)
            .filter(|mid| !removed.iter().any(|removed| removed == mid))
            .map(str::to_string)
            .collect();
        // The audio section stays in the established group, alone if need
        // be (RFC 8843 §7.3.1).
        if !bundle.is_empty() {
            session[index] = format!("a=group:BUNDLE {}", bundle.join(" "));
        } else {
            session.remove(index);
        }
    }
    render(&session, &out)
}

/// The payload types of the live video sections of an SDP body.
pub(crate) fn video_payload_types(sdp: &str) -> Vec<u8> {
    let (_, sections) = super::sdp_sections::split(sdp);
    sections
        .iter()
        .filter(|section| is_video(section) && !section.port_is_zero())
        .flat_map(|section| section.fields().into_iter().skip(3))
        .filter_map(|format| format.parse().ok())
        .collect()
}

/// The video this endpoint offered that the peer's answer took: for each
/// live video section of `offer`, the answer's section at the same place
/// when it is a live VP8 section.
///
/// A section whose `a=content`, in the offer or only in the answer, names
/// one of `disabled` (switched off on the session) and that the peer sends
/// on is not taken: its packets are not delivered, as if it had been
/// declined. One this endpoint only sends on is taken.
pub(crate) fn answered_video(
    offer: &str,
    answer: &str,
    disabled: &[String],
) -> Vec<NegotiatedVideo> {
    let (_, offered) = super::sdp_sections::split(offer);
    let (_, answered) = super::sdp_sections::split(answer);
    let audio_sections: Vec<&Section<'_>> = offered
        .iter()
        .chain(&answered)
        .filter(|section| section.media().eq_ignore_ascii_case("audio"))
        .collect();
    offered
        .iter()
        .zip(&answered)
        .filter(|(ours, theirs)| {
            is_video(ours) && !ours.port_is_zero() && is_video(theirs) && !theirs.port_is_zero()
        })
        .filter_map(|(ours, theirs)| {
            let payload_type = vp8_payload_type(theirs)?;
            // An answer that puts VP8 on an audio payload type (or on 101)
            // cannot be told from audio: the section is not used.
            if !audio_sections
                .iter()
                .all(|audio| free_for_video(audio, payload_type))
            {
                return None;
            }
            // The answer states the peer's direction; ours is its mirror.
            let direction = answer_direction(&theirs.lines)?;
            let sends = matches!(
                direction,
                MediaDirection::SendRecv | MediaDirection::SendOnly
            );
            let content = section_content(ours).or_else(|| section_content(theirs));
            if receives(direction)
                && content
                    .as_deref()
                    .is_some_and(|value| disabled.iter().any(|off| content_names(value, off)))
            {
                return None;
            }
            Some(NegotiatedVideo {
                mid: ours.mid()?.to_string(),
                payload_type,
                direction,
                rids: Vec::new(),
                rid_extension_id: None,
                mid_extension_id: None,
                local_ssrc: remote_ssrcs(ours).first().copied().filter(|_| sends),
                remote_ssrcs: remote_ssrcs(theirs),
                content,
            })
        })
        .collect()
}

/// What a video stream delivers.
#[derive(Debug, Clone)]
pub enum VideoEvent {
    /// One RTP packet of an accepted video section, as received.
    Rtp(RtpPacket),
    /// One RTCP feedback packet (RTPFB or PSFB: NACK, PLI, FIR, REMB),
    /// header included, already through SRTCP.
    Feedback(Bytes),
    /// The consumer fell behind and this many video packets were dropped
    /// before the next one. The picture is broken until a keyframe: ask the
    /// sender for one.
    Lagged(u64),
    /// The consumer fell behind on the leg's RTCP and this many RTCP
    /// datagrams were dropped unread, feedback among them: a PLI or FIR the
    /// peer sent may be lost, and a REMB may be stale. Act as on a PLI for
    /// everything sent to the peer (ask its sources for a keyframe).
    FeedbackLagged(u64),
}

/// RTCP feedback an application acts on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoFeedback {
    /// Picture loss indication for `media_ssrc`.
    Pli { media_ssrc: u32 },
    /// Full intra request (RFC 5104); treat as a PLI for `media_ssrc`.
    Fir { media_ssrc: u32 },
    /// Generic NACK for `media_ssrc`.
    Nack { media_ssrc: u32 },
    /// Receiver estimated maximum bitrate, in bits per second.
    Remb { bitrate_bps: u64 },
    /// Any other feedback message.
    Other,
}

impl VideoFeedback {
    /// Classify one RTCP feedback packet as [`VideoEvent::Feedback`] carries it.
    pub fn parse(packet: &[u8]) -> Self {
        if packet.len() < 12 {
            return Self::Other;
        }
        let format = packet[0] & 0x1f;
        let media_ssrc = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);
        match (packet[1], format) {
            (205, 1) => Self::Nack { media_ssrc },
            (206, 1) => Self::Pli { media_ssrc },
            (206, 4) if packet.len() >= 16 => Self::Fir {
                media_ssrc: u32::from_be_bytes([packet[12], packet[13], packet[14], packet[15]]),
            },
            (206, 15) if packet.len() >= 20 && &packet[12..16] == b"REMB" => {
                let exponent = u32::from(packet[17] >> 2);
                let mantissa = (u64::from(packet[17] & 0x03) << 16)
                    | (u64::from(packet[18]) << 8)
                    | u64::from(packet[19]);
                Self::Remb {
                    bitrate_bps: mantissa.checked_shl(exponent).unwrap_or(u64::MAX),
                }
            }
            _ => Self::Other,
        }
    }

    /// A PLI from `sender_ssrc` asking the source of `media_ssrc` for a
    /// keyframe.
    pub fn pli(sender_ssrc: u32, media_ssrc: u32) -> Bytes {
        let mut packet = BytesMut::with_capacity(12);
        packet.put_u8(0x81);
        packet.put_u8(206);
        packet.put_u16(2);
        packet.put_u32(sender_ssrc);
        packet.put_u32(media_ssrc);
        packet.freeze()
    }

    /// A REMB from `sender_ssrc` limiting the sources `media_ssrcs` to
    /// `bitrate_bps` in total.
    pub fn remb(sender_ssrc: u32, bitrate_bps: u64, media_ssrcs: &[u32]) -> Bytes {
        let media_ssrcs = &media_ssrcs[..media_ssrcs.len().min(255)];
        let mut exponent = 0_u8;
        let mut mantissa = bitrate_bps;
        while mantissa > 0x3_ffff && exponent < 63 {
            mantissa >>= 1;
            exponent += 1;
        }
        let mantissa = mantissa.min(0x3_ffff);
        let mut packet = BytesMut::with_capacity(20 + 4 * media_ssrcs.len());
        packet.put_u8(0x8f);
        packet.put_u8(206);
        packet.put_u16(4 + media_ssrcs.len() as u16);
        packet.put_u32(sender_ssrc);
        packet.put_u32(0);
        packet.put_slice(b"REMB");
        packet.put_u8(media_ssrcs.len() as u8);
        packet.put_u8((exponent << 2) | ((mantissa >> 16) as u8 & 0x03));
        packet.put_u16((mantissa & 0xffff) as u16);
        for ssrc in media_ssrcs {
            packet.put_u32(*ssrc);
        }
        packet.freeze()
    }
}

/// The feedback packets of one compound RTCP datagram.
fn feedback_packets(compound: &Bytes) -> Vec<Bytes> {
    let mut packets = Vec::new();
    let mut offset = 0;
    while compound.len() >= offset + 4 {
        let words = usize::from(u16::from_be_bytes([
            compound[offset + 2],
            compound[offset + 3],
        ]));
        let end = offset + 4 * (words + 1);
        if compound[offset] >> 6 != 2 || end > compound.len() {
            break;
        }
        if matches!(compound[offset + 1], 205 | 206) {
            packets.push(compound.slice(offset..end));
        }
        offset = end;
    }
    packets
}

/// The video of one session: what arrives on its accepted sections, and a
/// way to send on them. Dropping it stops delivery; the sections stay
/// negotiated.
pub struct VideoStream {
    sections: Vec<NegotiatedVideo>,
    transport: Arc<dyn RtpTransport>,
    media: broadcast::Receiver<ExtraMediaPacket>,
    events: broadcast::Receiver<RtpEvent>,
    pending_feedback: std::collections::VecDeque<Bytes>,
}

impl std::fmt::Debug for VideoStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VideoStream")
            .field("sections", &self.sections)
            .finish_non_exhaustive()
    }
}

fn udp(transport: &Arc<dyn RtpTransport>) -> Result<&UdpRtpTransport> {
    transport
        .as_any()
        .downcast_ref::<UdpRtpTransport>()
        .ok_or_else(|| SessionError::MediaError("video needs a UDP media transport".to_string()))
}

/// Keep `payload_types` away from the audio stream on `transport`.
pub(crate) fn divert(transport: &Arc<dyn RtpTransport>, payload_types: &[u8]) {
    if let Ok(transport) = udp(transport) {
        transport.set_extra_payload_types(payload_types);
    }
}

impl VideoStream {
    pub(crate) fn open(
        transport: Arc<dyn RtpTransport>,
        sections: Vec<NegotiatedVideo>,
        diverted: &[u8],
    ) -> Result<Self> {
        if sections.is_empty() {
            return Err(SessionError::MediaError(
                "the session has no negotiated video section".to_string(),
            ));
        }
        let (media, events) = {
            let udp = udp(&transport)?;
            udp.set_extra_payload_types(diverted);
            (udp.subscribe_extra_media(), udp.subscribe())
        };
        Ok(Self {
            sections,
            transport,
            media,
            events,
            pending_feedback: std::collections::VecDeque::new(),
        })
    }

    fn carries(&self, payload_type: u8) -> bool {
        self.sections
            .iter()
            .any(|video| video.payload_type == payload_type)
    }

    /// The sections this stream carries, as negotiated when it was opened.
    pub fn sections(&self) -> &[NegotiatedVideo] {
        &self.sections
    }

    /// The next video packet or feedback packet. `None` when the leg's
    /// media is gone. A consumer that falls behind loses the oldest packets
    /// and is told so: [`VideoEvent::Lagged`] for video it lost (ask the
    /// sender for a keyframe), [`VideoEvent::FeedbackLagged`] for the leg's
    /// RTCP it lost (treat as a keyframe request from the peer).
    pub async fn recv(&mut self) -> Option<VideoEvent> {
        loop {
            if let Some(feedback) = self.pending_feedback.pop_front() {
                return Some(VideoEvent::Feedback(feedback));
            }
            tokio::select! {
                media = self.media.recv() => match media {
                    // Payload types of removed sections stay diverted and
                    // are dropped here.
                    Ok(extra) if self.carries(extra.packet.header.payload_type) => {
                        return Some(VideoEvent::Rtp(extra.packet));
                    }
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Lagged(lost)) => {
                        return Some(VideoEvent::Lagged(lost));
                    }
                    Err(broadcast::error::RecvError::Closed) => return None,
                },
                event = self.events.recv() => match event {
                    Ok(RtpEvent::RtcpReceived { data, .. }) => {
                        self.pending_feedback.extend(feedback_packets(&data));
                    }
                    Ok(_) => {}
                    // Feedback may be lost with what was dropped: the
                    // caller asks for keyframes instead.
                    Err(broadcast::error::RecvError::Lagged(lost)) => {
                        return Some(VideoEvent::FeedbackLagged(lost));
                    }
                    Err(broadcast::error::RecvError::Closed) => return None,
                },
            }
        }
    }

    async fn destination(&self) -> Result<SocketAddr> {
        udp(&self.transport)?
            .remote_rtp_addr()
            .await
            .ok_or_else(|| SessionError::MediaError("the leg has no media address yet".to_string()))
    }

    /// Send one RTP packet on the leg, through its SRTP context. The caller
    /// owns the header: payload type, SSRC, sequence number, timestamp and
    /// marker go out as given.
    pub async fn send_rtp(&self, packet: &RtpPacket) -> Result<()> {
        let destination = self.destination().await?;
        self.transport
            .send_rtp(packet, destination)
            .await
            .map_err(|error| SessionError::MediaError(format!("video RTP send failed: {error}")))
    }

    /// Send one RTCP packet (a PLI or REMB from [`VideoFeedback`], or a
    /// feedback packet relayed from the other leg) through SRTCP.
    pub async fn send_rtcp(&self, packet: &[u8]) -> Result<()> {
        let destination = self.destination().await?;
        self.transport
            .send_rtcp_bytes(packet, destination)
            .await
            .map_err(|error| SessionError::MediaError(format!("video RTCP send failed: {error}")))
    }
}

#[cfg(test)]
mod tests {
    use super::super::sdp_sections::answer_sections;
    use super::*;

    const AUDIO: &str = "m=audio 50000 UDP/TLS/RTP/SAVPF 111\r\n\
c=IN IP4 192.0.2.10\r\na=mid:0\r\na=rtcp-mux\r\na=sendrecv\r\n\
a=rtpmap:111 opus/48000/2\r\n";

    fn offer(group: &str, video: &str) -> String {
        format!("v=0\r\no=- 1 2 IN IP4 192.0.2.10\r\ns=-\r\nt=0 0\r\n{group}{AUDIO}{video}")
    }

    const CAMERA: &str = "m=video 9 UDP/TLS/RTP/SAVPF 102 96 97\r\n\
c=IN IP4 0.0.0.0\r\na=mid:1\r\na=rtcp-mux\r\na=sendrecv\r\n\
a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid\r\n\
a=extmap:10 urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id\r\n\
a=extmap:3 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time\r\n\
a=rtpmap:102 H264/90000\r\na=rtpmap:96 VP8/90000\r\n\
a=rtcp-fb:96 goog-remb\r\na=rtcp-fb:96 transport-cc\r\na=rtcp-fb:96 ccm fir\r\n\
a=rtcp-fb:96 nack\r\na=rtcp-fb:96 nack pli\r\n\
a=rtpmap:97 rtx/90000\r\na=fmtp:97 apt=96\r\n\
a=ssrc:1111 cname:x\r\na=ssrc:1111 msid:s t\r\n";

    const ANSWER: &str = "v=0\r\no=- 9 1 IN IP4 198.51.100.5\r\ns=Session\r\n\
c=IN IP4 198.51.100.5\r\nt=0 0\r\na=ice-lite\r\n\
a=fingerprint:sha-256 AA:BB\r\n\
m=audio 20000 UDP/TLS/RTP/SAVP 111\r\na=rtcp-mux\r\na=setup:passive\r\n\
a=ice-ufrag:uf\r\na=ice-pwd:pw\r\n\
a=candidate:1 1 UDP 2130706431 198.51.100.5 20000 typ host\r\n\
a=rtpmap:111 opus/48000/2\r\na=sendrecv\r\n";

    fn answer(offer: &str, config: &VideoConfig) -> (String, Vec<NegotiatedVideo>) {
        answer_without(offer, config, &[])
    }

    /// As [`answer`], with the session's switched-off `a=content` values.
    fn answer_without(
        offer: &str,
        config: &VideoConfig,
        disabled_contents: &[String],
    ) -> (String, Vec<NegotiatedVideo>) {
        let mut negotiated = Vec::new();
        let text = answer_sections(offer, ANSWER, |session, offered, audio| {
            let context = VideoAnswerContext {
                config,
                audio_mid: "0",
                accepted: negotiated.len(),
                offered_audio: &[],
                previous: &[],
                fresh_ssrc: 4242,
                cname: "rvoip",
                disabled_contents,
            };
            let (lines, video) = answer_video_section(&context, session, offered, audio)?;
            negotiated.push(video);
            Some(lines)
        });
        (text, negotiated)
    }

    fn one() -> VideoConfig {
        VideoConfig {
            enabled_by_default: true,
            max_sections: 1,
            max_bitrate_bps: Some(1_500_000),
        }
    }

    #[test]
    fn a_bundled_vp8_section_is_answered_on_the_audio_transport() {
        let (text, negotiated) = answer(&offer("a=group:BUNDLE 0 1\r\n", CAMERA), &one());
        assert!(text.contains("a=group:BUNDLE 0 1\r\n"), "{text}");
        let video = &text[text.find("m=video").expect("video section")..];
        assert_eq!(
            video,
            "m=video 20000 UDP/TLS/RTP/SAVPF 96\r\n\
b=TIAS:1500000\r\n\
a=mid:1\r\n\
a=setup:passive\r\n\
a=ice-ufrag:uf\r\n\
a=ice-pwd:pw\r\n\
a=candidate:1 1 UDP 2130706431 198.51.100.5 20000 typ host\r\n\
a=rtcp-mux\r\n\
a=rtpmap:96 VP8/90000\r\n\
a=rtcp-fb:96 nack\r\n\
a=rtcp-fb:96 nack pli\r\n\
a=rtcp-fb:96 ccm fir\r\n\
a=rtcp-fb:96 goog-remb\r\n\
a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid\r\n\
a=extmap:10 urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id\r\n\
a=sendrecv\r\n\
a=msid:rvoip 1\r\n\
a=ssrc:4242 cname:rvoip\r\n"
        );
        assert_eq!(
            negotiated,
            vec![NegotiatedVideo {
                mid: "1".to_string(),
                payload_type: 96,
                direction: MediaDirection::SendRecv,
                rids: Vec::new(),
                rid_extension_id: Some(10),
                mid_extension_id: Some(4),
                local_ssrc: Some(4242),
                remote_ssrcs: vec![1111],
                content: None,
            }]
        );
        use rvoip_sip_core::types::sdp::SdpSession;
        use std::str::FromStr;
        let parsed = SdpSession::from_str(&text).expect("the answer parses");
        assert_eq!(parsed.media_descriptions.len(), 2);
    }

    #[test]
    fn video_is_declined_without_vp8_bundle_dtls_or_room() {
        let declined = |offer: String, config: &VideoConfig| {
            let (text, negotiated) = answer(&offer, config);
            assert!(negotiated.is_empty(), "{text}");
            assert!(text.contains("m=video 0 "), "{text}");
            // An offer that bundles the audio section keeps it bundled,
            // alone (RFC 8843 §7.3.1); any other gets no group.
            if offer.contains("a=group:BUNDLE 0 ") {
                assert!(text.contains("a=group:BUNDLE 0\r\n"), "{text}");
            } else {
                assert!(!text.contains("a=group:BUNDLE"), "{text}");
            }
        };
        // H.264 only.
        declined(
            offer(
                "a=group:BUNDLE 0 1\r\n",
                &CAMERA.replace("a=rtpmap:96 VP8/90000\r\n", ""),
            ),
            &one(),
        );
        // VP8 mapped but not on the m= line.
        declined(
            offer(
                "a=group:BUNDLE 0 1\r\n",
                &CAMERA.replace("SAVPF 102 96 97", "SAVPF 102 97"),
            ),
            &one(),
        );
        // Not bundled with the audio section.
        declined(offer("", CAMERA), &one());
        declined(offer("a=group:BUNDLE 1\r\n", CAMERA), &one());
        // Not DTLS-SRTP.
        declined(
            offer(
                "a=group:BUNDLE 0 1\r\n",
                &CAMERA.replace("UDP/TLS/RTP/SAVPF", "RTP/SAVPF"),
            ),
            &one(),
        );
        // No rtcp-mux, inactive, or no room.
        declined(
            offer(
                "a=group:BUNDLE 0 1\r\n",
                &CAMERA.replace("a=rtcp-mux\r\n", ""),
            ),
            &one(),
        );
        declined(
            offer(
                "a=group:BUNDLE 0 1\r\n",
                &CAMERA.replace("a=sendrecv", "a=inactive"),
            ),
            &one(),
        );
        declined(
            offer("a=group:BUNDLE 0 1\r\n", CAMERA),
            &VideoConfig {
                max_sections: 0,
                ..one()
            },
        );
    }

    #[test]
    fn vp8_on_an_audio_payload_type_or_on_101_is_declined() {
        // VP8 on 101 would be read as telephone events.
        let on_101 = CAMERA
            .replace("SAVPF 102 96 97", "SAVPF 102 101 97")
            .replace("a=rtpmap:96 VP8", "a=rtpmap:101 VP8");
        let (text, negotiated) = answer(&offer("a=group:BUNDLE 0 1\r\n", &on_101), &one());
        assert!(negotiated.is_empty(), "{text}");
        assert!(text.contains("m=video 0 "), "{text}");
        // VP8 on the audio codec's payload type would swallow the audio.
        let on_111 = CAMERA
            .replace("SAVPF 102 96 97", "SAVPF 102 111 97")
            .replace("a=rtpmap:96 VP8", "a=rtpmap:111 VP8");
        let (text, negotiated) = answer(&offer("a=group:BUNDLE 0 1\r\n", &on_111), &one());
        assert!(negotiated.is_empty(), "{text}");
        assert!(text.contains("m=video 0 "), "{text}");

        // This endpoint's own offer steps over a payload type audio uses.
        let audio_on_96 = LOCAL_OFFER
            .replace("SAVP 111", "SAVP 96 97")
            .replace("a=rtpmap:111", "a=rtpmap:96");
        let offered = offer_video(&audio_on_96, None, true, &one(), 5, "rvoip");
        assert!(
            offered.contains("m=video 20000 UDP/TLS/RTP/SAVPF 98\r\n"),
            "{offered}"
        );
        assert!(offered.contains("a=rtpmap:98 VP8/90000\r\n"), "{offered}");

        // An answer that moves VP8 onto an audio payload type is not used.
        let ours = offer_video(LOCAL_OFFER, None, true, &one(), 77, "rvoip");
        let colliding = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
m=audio 4000 UDP/TLS/RTP/SAVP 111\r\na=mid:audio\r\n\
m=video 4000 UDP/TLS/RTP/SAVPF 111\r\na=mid:video\r\na=rtpmap:111 VP8/90000\r\n";
        assert!(answered_video(&ours, colliding, &[]).is_empty());
        assert!(answered_video(
            &ours,
            &colliding
                .replace("111 VP8", "101 VP8")
                .replace("SAVPF 111", "SAVPF 101"),
            &[]
        )
        .is_empty());
    }

    #[test]
    fn a_section_answered_again_keeps_its_ssrc() {
        let offered = offer("a=group:BUNDLE 0 1\r\n", CAMERA);
        let (_, first) = answer(&offered, &one());
        let mut again = Vec::new();
        let text = answer_sections(&offered, ANSWER, |session, section, audio| {
            let context = VideoAnswerContext {
                config: &one(),
                audio_mid: "0",
                accepted: again.len(),
                offered_audio: &[],
                previous: &first,
                fresh_ssrc: 9999,
                cname: "rvoip",
                disabled_contents: &[],
            };
            let (lines, video) = answer_video_section(&context, session, section, audio)?;
            again.push(video);
            Some(lines)
        });
        assert_eq!(again[0].local_ssrc, Some(4242));
        assert!(text.contains("a=ssrc:4242 cname:rvoip"), "{text}");
        assert!(!text.contains("9999"), "{text}");
    }

    #[test]
    fn staged_video_becomes_the_sessions_only_on_commit() {
        let registry: VideoRegistry<u8> = VideoRegistry::default();
        let session = SessionId("staged".into());
        let (_, video) = answer(&offer("a=group:BUNDLE 0 1\r\n", CAMERA), &one());
        registry.stage(&1, video.clone());
        assert!(registry.negotiated(&1).is_empty());
        // The payload type is kept away from audio from the moment it is
        // staged, and stays so after a rollback.
        assert_eq!(registry.diverted_payload_types(&1), vec![96]);
        registry.discard_staged(&1);
        assert!(registry.negotiated(&1).is_empty());
        assert!(registry.commit_staged(&1).is_none());
        assert_eq!(registry.diverted_payload_types(&1), vec![96]);

        registry.stage(&1, video.clone());
        assert_eq!(registry.commit_staged(&1), Some(video.clone()));
        assert_eq!(registry.negotiated(&1), video);
        // A later negotiation that fails leaves the committed video alone.
        registry.stage(&1, Vec::new());
        registry.discard_staged(&1);
        assert_eq!(registry.negotiated(&1), video);
        // One that commits without video removes it; the payload type stays
        // diverted.
        registry.stage(&1, Vec::new());
        registry.commit_staged(&1);
        assert!(registry.negotiated(&1).is_empty());
        assert_eq!(registry.diverted_payload_types(&1), vec![96]);
        registry.forget(&1, &session, true);
        assert!(registry.diverted_payload_types(&1).is_empty());
    }

    #[test]
    fn one_generations_discard_and_cleanup_leave_the_next_generations_video() {
        // Generation 1 of a session is being cleaned up late; generation 2
        // already reuses its SessionId.
        let registry: VideoRegistry<u8> = VideoRegistry::default();
        let session = SessionId("reused".into());
        let (_, video) = answer(&offer("a=group:BUNDLE 0 1\r\n", CAMERA), &one());

        // 2 has video staged: a discard or a cleanup of 1 does not drop it.
        registry.stage(&1, video.clone());
        registry.set_offered(&session, true);
        registry.stage(&2, video.clone());
        registry.discard_staged(&1);
        registry.forget(&1, &session, false);
        assert_eq!(registry.diverted_payload_types(&2), vec![96]);
        assert_eq!(registry.offered(&session), Some(true));
        assert_eq!(registry.commit_staged(&2), Some(video.clone()));

        // 2 has video committed: the same holds, also for a stale
        // negotiation of 1 that is discarded.
        registry.stage(&1, Vec::new());
        registry.discard_staged(&1);
        registry.forget(&1, &session, false);
        assert_eq!(registry.negotiated(&2), video);
        assert_eq!(registry.diverted_payload_types(&2), vec![96]);

        // 2's own cleanup, as the last generation, clears everything.
        registry.forget(&2, &session, true);
        assert!(registry.negotiated(&2).is_empty());
        assert!(registry.diverted_payload_types(&2).is_empty());
        assert!(registry.offered(&session).is_none());
    }

    #[test]
    fn a_stale_generation_touching_video_later_does_not_shadow_the_current_one() {
        // Generation 2 reuses the SessionId of generation 1, which is stale
        // but still running: it stages and offers video after 2 did, also
        // after its own cleanup.
        let registry: VideoRegistry<u8> = VideoRegistry::default();
        let session = SessionId("shadowed".into());
        let (_, video) = answer(&offer("a=group:BUNDLE 0 1\r\n", CAMERA), &one());
        registry.set_offered(&session, true);
        registry.set_enabled(&session, true);
        registry.stage(&2, video.clone());
        registry.commit_staged(&2);
        registry.note_payload_types(&2, [97]);

        // 1 stages "no video" and offers another payload type after 2.
        registry.stage(&1, Vec::new());
        registry.commit_staged(&1);
        registry.note_payload_types(&1, [100]);
        assert_eq!(registry.negotiated(&2), video);
        assert_eq!(registry.diverted_payload_types(&2), vec![96, 97]);
        assert_eq!(registry.diverted_payload_types(&1), vec![100]);

        // 1's cleanup runs, not as the current generation, and 1 touches
        // video once more after it.
        registry.forget(&1, &session, false);
        assert!(registry.holds_nothing_of(&1));
        registry.stage(&1, Vec::new());
        registry.note_payload_types(&1, [101]);
        assert_eq!(registry.negotiated(&2), video);
        assert_eq!(registry.diverted_payload_types(&2), vec![96, 97]);
        assert_eq!(registry.offered(&session), Some(true));
        assert!(registry.enabled(&session, Some(&VideoConfig::default())));
        // 2 staging again is still 2's own.
        registry.stage(&2, video.clone());
        assert_eq!(registry.commit_staged(&2), Some(video.clone()));
        assert_eq!(registry.negotiated(&2), video);

        // 2's cleanup, as the current generation, leaves nothing of 2 and
        // no switch for a later generation to inherit.
        registry.forget(&2, &session, true);
        assert!(registry.holds_nothing_of(&2));
        assert!(registry.negotiated(&2).is_empty());
        assert!(registry.diverted_payload_types(&2).is_empty());
        assert!(registry.offered(&session).is_none());
        assert!(!registry.enabled(&session, Some(&VideoConfig::default())));
        // What 1 left after its own cleanup goes with a repeat of it.
        registry.forget(&1, &session, false);
        assert!(registry.holds_nothing_of(&1));
    }

    #[test]
    fn simulcast_layers_and_receive_only_slots_are_answered() {
        let camera = CAMERA.replace(
            "a=sendrecv\r\n",
            "a=sendonly\r\na=rid:q send\r\na=rid:f send\r\na=simulcast:send q;f\r\n",
        );
        let slot = "m=video 9 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 0.0.0.0\r\na=mid:2\r\n\
a=rtcp-mux\r\na=recvonly\r\na=rtpmap:96 VP8/90000\r\na=rtcp-fb:96 nack pli\r\n";
        let config = VideoConfig {
            max_sections: 2,
            max_bitrate_bps: None,
            ..one()
        };
        let (text, negotiated) = answer(
            &offer("a=group:BUNDLE 0 1 2\r\n", &format!("{camera}{slot}")),
            &config,
        );
        assert!(text.contains("a=group:BUNDLE 0 1 2\r\n"), "{text}");
        assert!(
            text.contains("a=rid:q recv\r\na=rid:f recv\r\na=simulcast:recv q;f\r\na=recvonly\r\n"),
            "{text}"
        );
        assert_eq!(negotiated.len(), 2);
        assert_eq!(negotiated[0].direction, MediaDirection::RecvOnly);
        assert_eq!(negotiated[0].rids, vec!["q".to_string(), "f".to_string()]);
        assert_eq!(negotiated[0].local_ssrc, None);
        // The slot is the peer's receive-only section: this endpoint sends.
        assert_eq!(negotiated[1].mid, "2");
        assert_eq!(negotiated[1].direction, MediaDirection::SendOnly);
        assert_eq!(negotiated[1].local_ssrc, Some(4242));
        assert!(
            text.ends_with("a=rtcp-fb:96 nack pli\r\na=sendonly\r\na=msid:rvoip 2\r\na=ssrc:4242 cname:rvoip\r\n"),
            "{text}"
        );
    }

    const LOCAL_OFFER: &str = "v=0\r\no=- 9 1 IN IP4 198.51.100.5\r\ns=Session\r\n\
c=IN IP4 198.51.100.5\r\nt=0 0\r\n\
m=audio 20000 UDP/TLS/RTP/SAVP 111\r\na=rtcp-mux\r\na=setup:actpass\r\n\
a=fingerprint:sha-256 AA:BB\r\na=rtpmap:111 opus/48000/2\r\na=sendrecv\r\n";

    /// A screen share: a second section the peer sends on, marked
    /// `a=content:slides` (RFC 4796), beside its camera.
    const SHARE: &str = "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n\
c=IN IP4 0.0.0.0\r\na=mid:2\r\na=content:slides\r\na=rtcp-mux\r\na=sendonly\r\n\
a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid\r\n\
a=rtpmap:96 VP8/90000\r\na=rtcp-fb:96 nack pli\r\n\
a=ssrc:2222 cname:x\r\n";

    fn two() -> VideoConfig {
        VideoConfig {
            max_sections: 2,
            ..one()
        }
    }

    fn camera_and_share() -> String {
        offer("a=group:BUNDLE 0 1 2\r\n", &format!("{CAMERA}{SHARE}"))
    }

    #[test]
    fn a_slides_section_is_reported_with_its_content_and_echoed() {
        let (text, negotiated) = answer(&camera_and_share(), &two());
        assert!(text.contains("a=group:BUNDLE 0 1 2\r\n"), "{text}");
        assert_eq!(negotiated.len(), 2, "{text}");
        assert_eq!(negotiated[0].content, None);
        let share = &negotiated[1];
        assert_eq!(share.mid, "2");
        assert_eq!(share.content.as_deref(), Some("slides"));
        // The peer only sends: this endpoint only receives and announces no
        // SSRC of its own.
        assert_eq!(share.direction, MediaDirection::RecvOnly);
        assert_eq!(share.local_ssrc, None);
        assert_eq!(share.remote_ssrcs, vec![2222]);
        let share_answer = &text[text.find("a=mid:2").expect("share section")..];
        assert!(
            share_answer.starts_with("a=mid:2\r\na=content:slides\r\n"),
            "{text}"
        );
        assert!(share_answer.contains("a=recvonly\r\n"), "{text}");
        // The camera's answer carries no content line.
        let camera_answer =
            &text[text.find("a=mid:1").expect("camera")..text.find("a=mid:2").unwrap()];
        assert!(!camera_answer.contains("a=content"), "{text}");
        use rvoip_sip_core::types::sdp::SdpSession;
        use std::str::FromStr;
        let parsed = SdpSession::from_str(&text).expect("the answer parses");
        assert_eq!(parsed.media_descriptions.len(), 3);
    }

    #[test]
    fn a_switched_off_content_is_declined_and_the_camera_still_taken() {
        let disabled = vec!["slides".to_string()];
        let (text, negotiated) = answer_without(&camera_and_share(), &two(), &disabled);
        assert_eq!(negotiated.len(), 1, "{text}");
        assert_eq!(negotiated[0].mid, "1");
        assert_eq!(negotiated[0].content, None);
        assert!(
            text.contains("m=video 20000 UDP/TLS/RTP/SAVPF 96\r\n"),
            "{text}"
        );
        assert!(
            text.contains("m=video 0 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 198.51.100.5\r\na=mid:2\r\n")
                || text.contains("m=video 0 UDP/TLS/RTP/SAVPF 96\r\na=mid:2\r\n"),
            "{text}"
        );
        assert!(text.contains("a=group:BUNDLE 0 1\r\n"), "{text}");
        // A content list naming it, in any case, is declined the same way.
        let listed = camera_and_share().replace("a=content:slides", "a=content:main, SLIDES");
        let (_, negotiated) = answer_without(&listed, &two(), &disabled);
        assert_eq!(negotiated.len(), 1);
        // Another content switched off leaves both sections alone.
        let (_, negotiated) = answer_without(&camera_and_share(), &two(), &["speaker".to_string()]);
        assert_eq!(negotiated.len(), 2);
    }

    #[test]
    fn a_section_without_content_is_answered_as_before_whatever_is_switched_off() {
        let plain = offer("a=group:BUNDLE 0 1\r\n", CAMERA);
        let (before, first) = answer(&plain, &one());
        let (after, second) = answer_without(&plain, &one(), &["slides".to_string()]);
        assert_eq!(before, after);
        assert_eq!(first, second);
        assert_eq!(first[0].content, None);
        assert!(!after.contains("a=content"), "{after}");
    }

    #[test]
    fn the_registry_switches_contents_per_session() {
        let registry: VideoRegistry<u8> = VideoRegistry::default();
        let session = SessionId("share".into());
        let other = SessionId("other".into());
        assert!(registry.disabled_contents(&session).is_empty());
        registry.set_content_enabled(&session, "Slides", false);
        registry.set_content_enabled(&session, "slides", false);
        assert_eq!(
            registry.disabled_contents(&session),
            vec!["slides".to_string()]
        );
        assert!(registry.disabled_contents(&other).is_empty());
        registry.set_content_enabled(&session, "slides", true);
        assert!(registry.disabled_contents(&session).is_empty());
        registry.set_content_enabled(&session, "slides", false);
        // A cleanup that is not the session's last leaves it; the last
        // clears it.
        registry.forget(&1, &session, false);
        assert_eq!(registry.disabled_contents(&session).len(), 1);
        registry.forget(&1, &session, true);
        assert!(registry.disabled_contents(&session).is_empty());
    }

    #[test]
    fn enabling_a_content_on_an_unknown_session_holds_nothing() {
        let registry: VideoRegistry<u8> = VideoRegistry::default();
        let session = SessionId("gone".into());
        registry.set_content_enabled(&session, "slides", true);
        assert!(registry.disabled_contents.get(&session).is_none());
    }

    #[test]
    fn a_content_switched_back_on_drops_the_sessions_entry() {
        let registry: VideoRegistry<u8> = VideoRegistry::default();
        let session = SessionId("share".into());
        registry.set_content_enabled(&session, "slides", false);
        registry.set_content_enabled(&session, "speaker", false);
        registry.set_content_enabled(&session, "slides", true);
        assert_eq!(registry.disabled_contents(&session), vec!["speaker"]);
        registry.set_content_enabled(&session, "SPEAKER", true);
        assert!(registry.disabled_contents.get(&session).is_none());
        assert!(!registry.holds_switches_of(&session));
    }

    /// LOW-7 (RFC 3550 6.5.1, RFC 7022): the CNAME a video section
    /// announces for this endpoint's SSRC is the call's own, the one its
    /// audio stream reports, in offers and in answers.
    #[test]
    fn low7_a_video_section_announces_the_calls_cname() {
        let cname = "q0Zr1+aB/cD2eF3g";
        let ours = offer_video(LOCAL_OFFER, None, true, &one(), 77, cname);
        assert!(
            ours.contains(&format!("a=ssrc:77 cname:{cname}\r\n")),
            "{ours}"
        );
        assert!(!ours.contains("cname:rvoip"), "{ours}");

        let mut negotiated = Vec::new();
        let answer = answer_sections(
            &offer("a=group:BUNDLE 0 1\r\n", CAMERA),
            ANSWER,
            |session, offered, audio| {
                let context = VideoAnswerContext {
                    config: &one(),
                    audio_mid: "0",
                    accepted: negotiated.len(),
                    offered_audio: &[],
                    previous: &[],
                    fresh_ssrc: 4242,
                    cname,
                    disabled_contents: &[],
                };
                let (lines, video) = answer_video_section(&context, session, offered, audio)?;
                negotiated.push(video);
                Some(lines)
            },
        );
        assert_eq!(negotiated.len(), 1, "{answer}");
        assert!(
            answer.contains(&format!("a=ssrc:4242 cname:{cname}\r\n")),
            "{answer}"
        );
        // Reduced-size RTCP (RFC 5506) is not implemented, so it is not
        // answered even when offered: both sides must list it to use it.
        let with_rsize = offer("a=group:BUNDLE 0 1\r\n", CAMERA)
            .replace("a=rtcp-mux\r\n", "a=rtcp-mux\r\na=rtcp-rsize\r\n");
        assert!(with_rsize.contains("a=rtcp-rsize"));
        let mut again = Vec::new();
        let answer = answer_sections(&with_rsize, ANSWER, |session, offered, audio| {
            let context = VideoAnswerContext {
                config: &one(),
                audio_mid: "0",
                accepted: again.len(),
                offered_audio: &[],
                previous: &[],
                fresh_ssrc: 4242,
                cname,
                disabled_contents: &[],
            };
            let (lines, video) = answer_video_section(&context, session, offered, audio)?;
            again.push(video);
            Some(lines)
        });
        assert_eq!(again.len(), 1, "{answer}");
        assert!(!answer.contains("rtcp-rsize"), "{answer}");
        assert!(!ours.contains("rtcp-rsize"), "{ours}");
    }

    #[test]
    fn a_local_offer_declines_a_live_section_whose_content_is_switched_off() {
        // This endpoint's last answer, kept in its re-offer: audio, the
        // camera and the share, bundled.
        let (answered, _) = answer(&camera_and_share(), &two());
        let disabled = vec!["slides".to_string()];
        let offer = decline_video_content(&answered, &disabled);
        assert!(offer.contains("a=group:BUNDLE 0 1\r\n"), "{offer}");
        assert!(
            offer.contains("m=video 0 UDP/TLS/RTP/SAVPF 96\r\na=mid:2\r\n"),
            "{offer}"
        );
        assert!(!offer.contains("a=content"), "{offer}");
        // The camera section is untouched.
        let camera = |sdp: &str| {
            let start = sdp.find("a=mid:1").expect("camera section");
            let end = sdp[start..].find("m=").map_or(sdp.len(), |end| start + end);
            sdp[start..end].to_string()
        };
        assert!(
            offer.contains("m=video 20000 UDP/TLS/RTP/SAVPF 96\r\n"),
            "{offer}"
        );
        assert_eq!(camera(&offer), camera(&answered));
        assert!(camera(&offer).contains("a=sendrecv"), "{offer}");
        // Nothing switched off, or no such section: unchanged.
        assert_eq!(decline_video_content(&answered, &[]), answered);
        assert_eq!(
            decline_video_content(&answered, &["speaker".to_string()]),
            answered
        );
        // A section already declined stays as it is.
        assert_eq!(decline_video_content(&offer, &disabled), offer);
        // Only the share was live beside audio: the audio section stays in
        // the established group, alone (RFC 8843 §7.3.1).
        let share_only = offer_text_with_share_only();
        let declined = decline_video_content(&share_only, &disabled);
        assert!(declined.contains("a=group:BUNDLE 0\r\n"), "{declined}");
        assert!(declined.contains("m=video 0 "), "{declined}");
    }

    /// A viewer's slot for someone else's screen share: `recvonly`,
    /// marked `slides` (sudosip `docs/video-clients.md`).
    const SLOT: &str = "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n\
c=IN IP4 0.0.0.0\r\na=mid:3\r\na=content:slides\r\na=rtcp-mux\r\na=recvonly\r\n\
a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid\r\n\
a=rtpmap:96 VP8/90000\r\na=rtcp-fb:96 nack pli\r\n";

    fn three() -> VideoConfig {
        VideoConfig {
            max_sections: 3,
            ..one()
        }
    }

    fn taken_mids(negotiated: &[NegotiatedVideo]) -> Vec<&str> {
        negotiated.iter().map(|video| video.mid.as_str()).collect()
    }

    /// While someone else shares, the node switches `slides` off on every
    /// other participant so a second share is refused. A viewer who turns
    /// the camera on (a re-offer with the camera `sendrecv` and the share
    /// slot `recvonly`) keeps the slot: it only receives there.
    #[test]
    fn a_switched_off_content_keeps_a_slot_the_peer_only_receives_on() {
        let disabled = vec!["slides".to_string()];
        let camera_on = offer("a=group:BUNDLE 0 1 3\r\n", &format!("{CAMERA}{SLOT}"));
        let (text, negotiated) = answer_without(&camera_on, &two(), &disabled);
        assert_eq!(taken_mids(&negotiated), vec!["1", "3"], "{text}");
        let slot = &negotiated[1];
        assert_eq!(slot.direction, MediaDirection::SendOnly);
        assert_eq!(slot.content.as_deref(), Some("slides"));
        assert!(text.contains("a=group:BUNDLE 0 1 3\r\n"), "{text}");
        assert!(!text.contains("m=video 0 "), "{text}");
        // Answered exactly as with nothing switched off.
        assert_eq!(answer(&camera_on, &two()).0, text);
    }

    /// A participant refused as a second sharer offers its own share
    /// `sendonly` and its slot `recvonly`: only the share it would send is
    /// declined.
    #[test]
    fn a_switched_off_content_declines_only_the_section_the_peer_would_send() {
        let disabled = vec!["slides".to_string()];
        let both = offer(
            "a=group:BUNDLE 0 1 2 3\r\n",
            &format!("{CAMERA}{SHARE}{SLOT}"),
        );
        let (text, negotiated) = answer_without(&both, &three(), &disabled);
        assert_eq!(taken_mids(&negotiated), vec!["1", "3"], "{text}");
        assert!(text.contains("a=group:BUNDLE 0 1 3\r\n"), "{text}");
        assert!(
            text.contains("m=video 0 UDP/TLS/RTP/SAVPF 96\r\n"),
            "{text}"
        );
        // A share section offered `sendrecv` would send too: declined.
        let sendrecv = offer(
            "a=group:BUNDLE 0 3\r\n",
            &SLOT.replace("a=recvonly", "a=sendrecv"),
        );
        let (text, negotiated) = answer_without(&sendrecv, &one(), &disabled);
        assert!(negotiated.is_empty(), "{text}");
    }

    /// Hold and resume while someone else shares: the hold offer has the
    /// slot `inactive` (declined, as every inactive video section is), and
    /// the resume offer has it `recvonly` again: it is answered.
    #[test]
    fn a_resume_after_hold_answers_the_slot_while_its_content_is_switched_off() {
        let disabled = vec!["slides".to_string()];
        let held = offer(
            "a=group:BUNDLE 0 1 3\r\n",
            &format!(
                "{}{}",
                CAMERA.replace("a=sendrecv", "a=sendonly"),
                SLOT.replace("a=recvonly", "a=inactive")
            ),
        );
        let (_, on_hold) = answer_without(&held, &two(), &disabled);
        assert_eq!(taken_mids(&on_hold), vec!["1"]);
        let resumed = offer("a=group:BUNDLE 0 1 3\r\n", &format!("{CAMERA}{SLOT}"));
        let (text, negotiated) = answer_without(&resumed, &two(), &disabled);
        assert_eq!(taken_mids(&negotiated), vec!["1", "3"], "{text}");
        assert_eq!(negotiated[1].direction, MediaDirection::SendOnly);
    }

    /// This endpoint's own re-offer (after a refused share, or any later
    /// one) keeps the section it only sends on, the peer's share slot, and
    /// declines the one it would receive the refused share on.
    #[test]
    fn a_local_offer_keeps_a_switched_off_section_it_only_sends_on() {
        let disabled = vec!["slides".to_string()];
        let both = offer(
            "a=group:BUNDLE 0 1 2 3\r\n",
            &format!("{CAMERA}{SHARE}{SLOT}"),
        );
        // This endpoint's last answer, as its re-offer repeats it: the
        // peer's share `recvonly` here, its slot `sendonly`.
        let (answered, negotiated) = answer(&both, &three());
        assert_eq!(taken_mids(&negotiated), vec!["1", "2", "3"], "{answered}");
        let offer = decline_video_content(&answered, &disabled);
        assert!(
            offer.contains("m=video 0 UDP/TLS/RTP/SAVPF 96\r\na=mid:2\r\n"),
            "{offer}"
        );
        assert!(offer.contains("a=group:BUNDLE 0 1 3\r\n"), "{offer}");
        let slot_start = offer.find("a=mid:3").expect("slot section");
        assert!(offer[slot_start..].contains("a=content:slides"), "{offer}");
        assert!(offer[slot_start..].contains("a=sendonly"), "{offer}");
        // The peer's answer to it takes the slot and the camera.
        let theirs = offer.replace("a=sendonly", "a=recvonly");
        let taken = answered_video(&offer, &theirs, &disabled);
        assert_eq!(taken_mids(&taken), vec!["1", "3"], "{theirs}");
        // A slot the answer turns `sendrecv` (the peer would send there)
        // is not taken while slides are off.
        let sending = offer.replacen("a=sendonly", "a=sendrecv", 1);
        let taken = answered_video(&offer, &sending, &disabled);
        assert!(!taken_mids(&taken).contains(&"3"), "{sending}");
    }

    fn offer_text_with_share_only() -> String {
        let (answered, negotiated) = answer(&offer("a=group:BUNDLE 0 2\r\n", SHARE), &one());
        assert_eq!(negotiated.len(), 1, "{answered}");
        answered
    }

    #[test]
    fn an_answer_to_a_local_offer_reports_the_content_it_offered() {
        let (answered, _) = answer(&camera_and_share(), &two());
        // The peer's answer to this endpoint's re-offer, sections in place.
        let theirs = answered.replace("a=recvonly", "a=sendonly");
        let video = answered_video(&answered, &theirs, &[]);
        assert_eq!(video.len(), 2);
        assert_eq!(video[0].content, None);
        assert_eq!(video[1].content.as_deref(), Some("slides"));
    }

    /// This endpoint offered a camera with no `a=content`; the answer
    /// labels the section `slides`. The label is reported, and when slides
    /// are switched off on the session the section is not taken.
    #[test]
    fn a_content_only_in_the_answer_is_reported_and_obeys_the_switch() {
        let ours = offer_video(LOCAL_OFFER, None, true, &one(), 77, "rvoip");
        assert!(!ours.contains("a=content"), "{ours}");
        let labelled = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
m=audio 4000 UDP/TLS/RTP/SAVP 111\r\na=mid:0\r\n\
m=video 4000 UDP/TLS/RTP/SAVPF 96\r\na=mid:1\r\na=content:slides\r\n\
a=rtpmap:96 VP8/90000\r\na=sendrecv\r\na=ssrc:5 cname:y\r\n";
        let taken = answered_video(&ours, labelled, &[]);
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].content.as_deref(), Some("slides"));
        // Another content switched off leaves it.
        assert_eq!(
            answered_video(&ours, labelled, &["speaker".to_string()]).len(),
            1
        );
        // Slides switched off: not taken, in any case or listed form.
        assert!(answered_video(&ours, labelled, &["slides".to_string()]).is_empty());
        let listed = labelled.replace("a=content:slides", "a=content:main,SLIDES");
        assert!(answered_video(&ours, &listed, &["slides".to_string()]).is_empty());
        // An unlabelled answer is taken whatever is switched off.
        let plain = labelled.replace("a=content:slides\r\n", "");
        assert_eq!(
            answered_video(&ours, &plain, &["slides".to_string()]).len(),
            1
        );
    }

    #[test]
    fn a_local_offer_gains_one_bundled_video_section_and_can_drop_it() {
        let with_video = offer_video(LOCAL_OFFER, None, true, &one(), 77, "rvoip");
        // The audio section had no name: it keeps the one a JSEP peer
        // already gave it, its index.
        assert!(
            with_video.contains("a=group:BUNDLE 0 1\r\n"),
            "{with_video}"
        );
        assert!(
            with_video.contains("m=audio 20000 UDP/TLS/RTP/SAVP 111\r\na=mid:0\r\na=rtcp-mux\r\n"),
            "{with_video}"
        );
        assert!(
            with_video.ends_with(
                "m=video 20000 UDP/TLS/RTP/SAVPF 96\r\nb=TIAS:1500000\r\na=mid:1\r\n\
a=setup:actpass\r\na=fingerprint:sha-256 AA:BB\r\na=rtcp-mux\r\n\
a=rtpmap:96 VP8/90000\r\na=rtcp-fb:96 nack\r\na=rtcp-fb:96 nack pli\r\n\
a=rtcp-fb:96 ccm fir\r\na=rtcp-fb:96 goog-remb\r\na=sendrecv\r\n\
a=msid:rvoip 1\r\na=ssrc:77 cname:rvoip\r\n"
            ),
            "{with_video}"
        );
        // Asking again changes nothing: the section and its SSRC are stable.
        assert_eq!(
            offer_video(&with_video, None, true, &one(), 78, "rvoip"),
            with_video
        );

        let without = offer_video(&with_video, None, false, &one(), 79, "rvoip");
        assert!(
            without.ends_with("m=video 0 UDP/TLS/RTP/SAVPF 96\r\na=mid:1\r\n"),
            "{without}"
        );
        // The audio section stays in the group the session established.
        assert!(without.contains("a=group:BUNDLE 0\r\n"), "{without}");
        assert_eq!(
            offer_video(&without, None, false, &one(), 80, "rvoip"),
            without
        );

        // Offering again reuses the declined slot under a new name (RFC 8829
        // §5.2.2): the old name is gone from the offer and the bundle.
        let again = offer_video(&without, None, true, &one(), 81, "rvoip");
        assert_eq!(again.matches("m=video").count(), 1, "{again}");
        assert_eq!(mids(&again), ["0", "2"], "{again}");
        assert!(again.contains("a=group:BUNDLE 0 2\r\n"), "{again}");
        assert!(!again.contains("a=mid:1\r\n"), "{again}");
        assert!(again.contains("a=msid:rvoip 2\r\n"), "{again}");
        assert!(again.contains("a=ssrc:81 cname:rvoip\r\n"), "{again}");

        // No video on a plain-RTP offer.
        let plain = LOCAL_OFFER.replace("UDP/TLS/RTP/SAVP", "RTP/AVP");
        assert_eq!(offer_video(&plain, None, true, &one(), 1, "rvoip"), plain);
    }

    #[test]
    fn the_peers_answer_decides_what_was_taken() {
        let ours = offer_video(LOCAL_OFFER, None, true, &one(), 77, "rvoip");
        let taken = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
m=audio 4000 UDP/TLS/RTP/SAVP 111\r\na=mid:0\r\n\
m=video 4000 UDP/TLS/RTP/SAVPF 96\r\na=mid:1\r\na=rtpmap:96 VP8/90000\r\n\
a=recvonly\r\na=ssrc:5 cname:y\r\n";
        assert_eq!(
            answered_video(&ours, taken, &[]),
            vec![NegotiatedVideo {
                mid: "1".to_string(),
                payload_type: 96,
                // The peer only receives, so this endpoint only sends.
                direction: MediaDirection::SendOnly,
                rids: Vec::new(),
                rid_extension_id: None,
                mid_extension_id: None,
                local_ssrc: Some(77),
                remote_ssrcs: vec![5],
                content: None,
            }]
        );
        let declined = taken.replace("m=video 4000", "m=video 0");
        assert!(answered_video(&ours, &declined, &[]).is_empty());
        let audio_only_answer = "v=0\r\nm=audio 4000 UDP/TLS/RTP/SAVP 111\r\n";
        assert!(answered_video(&ours, audio_only_answer, &[]).is_empty());
    }

    /// The peer's last SDP: an audio-only answer, `a=mid` as given.
    fn remote_audio(mid: Option<&str>) -> String {
        let mid = mid
            .map(|mid| format!("a=mid:{mid}\r\n"))
            .unwrap_or_default();
        format!(
            "v=0\r\no=- 3 1 IN IP4 192.0.2.10\r\ns=-\r\nt=0 0\r\n\
m=audio 50000 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 192.0.2.10\r\n{mid}\
a=rtcp-mux\r\na=sendrecv\r\na=rtpmap:111 opus/48000/2\r\n"
        )
    }

    /// The names of the offer's sections, in order.
    fn mids(sdp: &str) -> Vec<String> {
        let (_, sections) = super::super::sdp_sections::split(sdp);
        sections
            .iter()
            .map(|section| section.mid().unwrap_or("").to_string())
            .collect()
    }

    fn bundle(sdp: &str) -> Option<&str> {
        sdp.lines()
            .find_map(|line| line.trim_end().strip_prefix("a=group:BUNDLE "))
    }

    /// libwebrtc's rule (`MediaSectionsInSameOrder`): a later offer may not
    /// rename an m= line. A first exchange in which neither side named the
    /// audio section leaves it named "0" at the peer, so the re-offer that
    /// adds video must call it "0"; any other name is refused with "The
    /// order of m-lines in subsequent offer doesn't match order from
    /// previous offer/answer".
    #[test]
    fn a_video_re_offer_after_an_unnamed_exchange_names_the_audio_section_by_its_index() {
        for remote in [None, Some(remote_audio(None))] {
            let offer = offer_video(LOCAL_OFFER, remote.as_deref(), true, &one(), 7, "rvoip");
            assert_eq!(mids(&offer), ["0", "1"], "{offer}");
            assert_eq!(bundle(&offer), Some("0 1"), "{offer}");
            assert!(!offer.contains("a=mid:audio"), "{offer}");
            assert!(offer.contains("a=msid:rvoip 1\r\n"), "{offer}");
        }
    }

    /// A peer that named its audio section (libwebrtc offers `a=mid:0`,
    /// other stacks other names) while this endpoint's answer did not:
    /// the re-offer uses the peer's name exactly.
    #[test]
    fn a_video_re_offer_keeps_the_name_the_peer_gave_the_audio_section() {
        let remote = remote_audio(Some("0"));
        let offer = offer_video(LOCAL_OFFER, Some(&remote), true, &one(), 7, "rvoip");
        assert_eq!(mids(&offer), ["0", "1"], "{offer}");
        assert_eq!(bundle(&offer), Some("0 1"), "{offer}");

        let remote = remote_audio(Some("mic"));
        let offer = offer_video(LOCAL_OFFER, Some(&remote), true, &one(), 7, "rvoip");
        assert_eq!(mids(&offer), ["mic", "1"], "{offer}");
        assert_eq!(bundle(&offer), Some("mic 1"), "{offer}");

        // The new section's name never collides with one the session has.
        let remote = remote_audio(Some("1"));
        let offer = offer_video(LOCAL_OFFER, Some(&remote), true, &one(), 7, "rvoip");
        assert_eq!(mids(&offer), ["1", "2"], "{offer}");
        assert_eq!(bundle(&offer), Some("1 2"), "{offer}");

        // This endpoint's own name for the section wins: it is the one the
        // last exchange agreed. The new section still avoids the name the
        // peer's last SDP used ("1").
        let named =
            LOCAL_OFFER.replace("a=rtcp-mux\r\na=setup", "a=mid:a0\r\na=rtcp-mux\r\na=setup");
        let offer = offer_video(&named, Some(&remote), true, &one(), 7, "rvoip");
        assert_eq!(mids(&offer), ["a0", "2"], "{offer}");
        assert_eq!(bundle(&offer), Some("a0 2"), "{offer}");
    }

    /// Every section without a name is named by the same rule before the
    /// bundle lists them: a declined data section keeps its place and is
    /// named by its index, and the new video section goes after it.
    #[test]
    fn every_unnamed_section_is_named_by_its_index_and_the_new_one_takes_a_free_name() {
        let with_data =
            format!("{LOCAL_OFFER}m=application 0 UDP/DTLS/SCTP webrtc-datachannel\r\n");
        let offer = offer_video(&with_data, None, true, &one(), 7, "rvoip");
        assert_eq!(mids(&offer), ["0", "1", "2"], "{offer}");
        assert_eq!(bundle(&offer), Some("0 2"), "{offer}");

        // A declined video slot without a name (known to the peer by its
        // index, 1) is recycled under a new name.
        let with_slot = format!("{LOCAL_OFFER}m=video 0 UDP/TLS/RTP/SAVPF 96\r\n");
        let offer = offer_video(&with_slot, None, true, &one(), 7, "rvoip");
        assert_eq!(mids(&offer), ["0", "2"], "{offer}");
        assert_eq!(offer.matches("m=video").count(), 1, "{offer}");
        assert_eq!(bundle(&offer), Some("0 2"), "{offer}");

        // Taking video out keeps every name; adding it again recycles the
        // slot under a name the session never had.
        let without = offer_video(&offer, None, false, &one(), 8, "rvoip");
        assert_eq!(mids(&without), ["0", "2"], "{without}");
        assert_eq!(bundle(&without), Some("0"), "{without}");
        let again = offer_video(&without, None, true, &one(), 9, "rvoip");
        assert_eq!(mids(&again), ["0", "3"], "{again}");
        assert_eq!(bundle(&again), Some("0 3"), "{again}");
    }

    /// RFC 8829 §5.2.2: offer video, have it declined or withdrawn, offer
    /// again: the recycled slot gets a new mid, the bundle lists it, the
    /// old mid is gone, and a live section keeps its name throughout.
    #[test]
    fn a_recycled_slot_gets_a_fresh_mid_and_a_live_section_keeps_its_own() {
        let first = offer_video(LOCAL_OFFER, None, true, &one(), 7, "rvoip");
        assert_eq!(mids(&first), ["0", "1"], "{first}");

        // The peer declines it: its answer has port 0 on the section, and
        // this endpoint's next offer keeps the slot declined.
        let declined_answer = "v=0\r\no=- 1 2 IN IP4 192.0.2.1\r\ns=-\r\nt=0 0\r\n\
a=group:BUNDLE 0\r\nm=audio 4000 UDP/TLS/RTP/SAVP 111\r\na=mid:0\r\n\
m=video 0 UDP/TLS/RTP/SAVPF 96\r\na=mid:1\r\n";
        assert!(answered_video(&first, declined_answer, &[]).is_empty());
        let kept = offer_video(&first, Some(declined_answer), false, &one(), 8, "rvoip");
        assert_eq!(mids(&kept), ["0", "1"], "{kept}");
        let again = offer_video(&kept, Some(declined_answer), true, &one(), 9, "rvoip");
        assert_eq!(mids(&again), ["0", "2"], "{again}");
        assert_eq!(bundle(&again), Some("0 2"), "{again}");
        assert!(!again.contains("a=mid:1\r\n"), "{again}");
        assert_eq!(again.matches("m=video").count(), 1, "{again}");

        // Asking again while it is live renames nothing.
        assert_eq!(offer_video(&again, None, true, &one(), 10, "rvoip"), again);

        // A name the peer's last SDP uses is not taken either.
        let remote_has_two = declined_answer.replace("a=mid:1", "a=mid:2");
        let named = offer_video(&kept, Some(&remote_has_two), true, &one(), 9, "rvoip");
        assert_eq!(mids(&named), ["0", "3"], "{named}");

        // A live camera beside a declined share: re-adding video when
        // the camera is live does nothing, and the share slot is untouched.
        let (answered, _) = answer(&camera_and_share(), &two());
        let share_off = decline_video_content(&answered, &["slides".to_string()]);
        assert_eq!(
            offer_video(&share_off, None, true, &two(), 11, "rvoip"),
            share_off
        );
        assert_eq!(mids(&share_off), ["0", "1", "2"], "{share_off}");
    }

    /// A client re-offers camera + share with the share recycled under a
    /// new mid (2 renamed to 3, BUNDLE `0 1 3`): the answer has both video
    /// sections, the share under mid 3 with its content, and the bundle
    /// `0 1 3`.
    #[test]
    fn a_client_re_offer_recycling_the_share_under_a_new_mid_is_answered() {
        let recycled = camera_and_share()
            .replace("a=group:BUNDLE 0 1 2", "a=group:BUNDLE 0 1 3")
            .replace("a=mid:2\r\n", "a=mid:3\r\n")
            .replace("a=ssrc:2222", "a=ssrc:3333");
        let (text, video) = answer(&recycled, &two());
        assert_eq!(video.len(), 2, "{text}");
        assert_eq!(video[0].mid, "1");
        assert_eq!(video[1].mid, "3");
        assert_eq!(video[1].content.as_deref(), Some("slides"));
        assert_eq!(video[1].remote_ssrcs, vec![3333]);
        assert!(text.contains("a=group:BUNDLE 0 1 3\r\n"), "{text}");
        assert!(!text.contains("a=mid:2\r\n"), "{text}");
        assert_eq!(text.matches("m=video 20000 ").count(), 2, "{text}");
    }

    /// A stream reading its leg's RTCP that falls behind reports the loss
    /// (feedback such as a PLI may be in it) instead of dropping it
    /// silently, then goes on with what is still queued.
    #[tokio::test]
    async fn rtcp_the_stream_fell_behind_on_is_reported_as_feedback_lag() {
        use rvoip_rtp_core::transport::RtpTransportConfig;
        let transport: Arc<dyn RtpTransport> = Arc::new(
            UdpRtpTransport::new(RtpTransportConfig {
                local_rtp_addr: "127.0.0.1:0".parse().unwrap(),
                ..RtpTransportConfig::default()
            })
            .await
            .expect("a UDP transport"),
        );
        let (_media_tx, media) = broadcast::channel::<ExtraMediaPacket>(4);
        let (events_tx, events) = broadcast::channel::<RtpEvent>(2);
        let mut stream = VideoStream {
            sections: Vec::new(),
            transport,
            media,
            events,
            pending_feedback: std::collections::VecDeque::new(),
        };
        let source: SocketAddr = "127.0.0.1:9".parse().unwrap();
        for media_ssrc in 1..=5 {
            events_tx
                .send(RtpEvent::RtcpReceived {
                    data: VideoFeedback::pli(100, media_ssrc),
                    source,
                })
                .expect("a receiver");
        }
        async fn next(stream: &mut VideoStream) -> VideoEvent {
            tokio::time::timeout(std::time::Duration::from_secs(1), stream.recv())
                .await
                .expect("an event")
                .expect("the stream is open")
        }
        // Three of the five PLIs were dropped before the stream read any.
        assert!(matches!(
            next(&mut stream).await,
            VideoEvent::FeedbackLagged(3)
        ));
        for media_ssrc in 4..=5 {
            let VideoEvent::Feedback(packet) = next(&mut stream).await else {
                panic!("not feedback");
            };
            assert_eq!(
                VideoFeedback::parse(&packet),
                VideoFeedback::Pli { media_ssrc }
            );
        }
        drop(events_tx);
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(1), stream.recv())
                .await
                .expect("the stream ends")
                .is_none()
        );
    }

    #[test]
    fn feedback_packets_are_classified_and_built() {
        let pli = VideoFeedback::pli(1, 0x0bad_cafe);
        assert_eq!(pli.len(), 12);
        assert_eq!(
            VideoFeedback::parse(&pli),
            VideoFeedback::Pli {
                media_ssrc: 0x0bad_cafe
            }
        );
        for bitrate in [0_u64, 150_000, 600_000, 1_500_000, 50_000_000] {
            let remb = VideoFeedback::remb(1, bitrate, &[7, 8]);
            assert_eq!(remb.len(), 28);
            let VideoFeedback::Remb { bitrate_bps } = VideoFeedback::parse(&remb) else {
                panic!("not a REMB");
            };
            // The mantissa has 18 bits: at most 1/2^17 is lost.
            assert!(bitrate_bps <= bitrate && bitrate - bitrate_bps <= bitrate >> 17);
        }
        let nack = [0x81, 205, 0, 3, 0, 0, 0, 1, 0, 0, 0, 9, 0, 5, 0, 0];
        assert_eq!(
            VideoFeedback::parse(&nack),
            VideoFeedback::Nack { media_ssrc: 9 }
        );
        let fir = [
            0x84, 206, 0, 4, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 9, 1, 0, 0, 0,
        ];
        assert_eq!(
            VideoFeedback::parse(&fir),
            VideoFeedback::Fir { media_ssrc: 9 }
        );
        assert_eq!(
            VideoFeedback::parse(&[0x80, 201, 0, 1]),
            VideoFeedback::Other
        );

        // A compound datagram: receiver report, then PLI, then NACK.
        let mut compound = BytesMut::new();
        compound.put_slice(&[0x80, 201, 0, 1, 0, 0, 0, 1]);
        compound.put_slice(&pli);
        compound.put_slice(&nack);
        let found = feedback_packets(&compound.freeze());
        assert_eq!(found.len(), 2);
        assert_eq!(&found[0][..], &pli[..]);
        assert_eq!(&found[1][..], &nack[..]);
        // A truncated packet ends the walk without a panic.
        assert!(feedback_packets(&Bytes::from_static(&[0x81, 206, 0, 9, 0, 0])).is_empty());
    }
}
