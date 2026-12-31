//! Media Session Controller for Session-Core Integration
//!
//! This module provides the high-level interface for session-core to control
//! media sessions. It manages the lifecycle of media sessions tied to SIP dialogs.
//!
//! ## Audio Muting
//!
//! The controller implements production-ready audio muting using silence-based
//! approach. When `set_audio_muted()` is called, the RTP stream continues but
//! audio samples are replaced with silence before encoding. This maintains:
//!
//! - Continuous RTP sequence numbers and timestamps
//! - NAT traversal and firewall state
//! - Compatibility with all SIP endpoints
//! - Instant mute/unmute without renegotiation
//!
//! Use `set_audio_muted()` and `is_audio_muted()` for muting functionality.

use dashmap::DashMap;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, error, info, trace, warn};

use crate::codec::mapping::CodecMapper;
use crate::diagnostics;
use crate::error::{Error, Result};
use crate::integration::{RtpBridge, RtpBridgeConfig, RtpEventCallback};
use crate::performance::{
    metrics::ConcurrentPerformanceMetrics,
    pool::{AudioFramePool, PoolConfig, RtpBufferPool},
    simd::SimdProcessor,
};
use crate::processing::audio::AudioMixer;
use crate::quality::QualityMonitor;
use crate::relay::controller::codec_detection::CodecDetector;
use crate::relay::controller::codec_fallback::CodecFallbackManager;
use crate::types::conference::{ConferenceMixingConfig, ConferenceMixingEvent};
use crate::types::{AudioFrame, DialogId, MediaDirection, MediaSessionId};

use rvoip_rtp_core as rtp_core;
use rvoip_rtp_core::transport::{
    AllocationStrategy, GlobalPortAllocator, PortAllocator, PortAllocatorConfig, SymmetricRtpPolicy,
};
use rvoip_rtp_core::{
    RtpPacket, RtpSession, RtpSessionBufferConfig, RtpSessionConfig, RtpTransportBufferConfig,
};

mod codec_runtime;
mod source_timeline;

const RTP_REORDER_HOLD: Duration = Duration::from_millis(45);
const RTP_REORDER_MAX_PACKETS: usize = 64;
const RTP_MAX_CONCEALMENT_PACKETS: u16 = 8;
/// How long a leg may send no RTP before a keepalive goes out (RFC 6263
/// recommends 15 s).
pub const DEFAULT_RTP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// Payload type of the keepalive packet: a dynamic one this stack never
/// offers.
pub const RTP_KEEPALIVE_PAYLOAD_TYPE: u8 = 125;
/// In-order packets behind the expected sequence number that show the
/// sender restarted its numbering (RFC 3550 appendix A.1 uses two; the
/// third is the first one delivered).
const RTP_RESTART_PACKETS: u8 = 3;
/// Decoded frames queued for playout that count as a backlog, how long the
/// backlog may stand before it is dropped, and what is kept. A burst that
/// drains by itself (its source went quiet) never stands that long; a
/// backlog behind a source that keeps sending would otherwise delay the
/// audio for the rest of the call.
const PLAYOUT_BACKLOG_FRAMES: usize = 8;
const PLAYOUT_BACKLOG_PATIENCE: Duration = Duration::from_millis(1_500);
const PLAYOUT_BACKLOG_KEEP_FRAMES: usize = 2;

/// One sequence number held in the reorder window.
#[derive(Debug)]
enum PendingRtpPacket {
    /// An audio packet to decode.
    Audio(RtpPacket),
    /// A packet on the audio SSRC that carries no audio frame, such as an
    /// RFC 4733 telephone-event or RFC 3389 comfort-noise packet. It shares
    /// the audio sequence space, so the window must step over it instead of
    /// mistaking its sequence number for lost audio. It does not advance the
    /// audio clock.
    NonAudio,
}

impl PendingRtpPacket {
    fn audio_timestamp(&self) -> Option<u32> {
        match self {
            Self::Audio(packet) => Some(packet.header.timestamp),
            Self::NonAudio => None,
        }
    }
}

#[derive(Debug)]
enum RtpPlayoutItem {
    Packet(RtpPacket),
    Gap {
        sequence_number: u16,
        timestamp: u32,
        samples_per_channel: usize,
    },
}

/// Small per-dialog reorder window at the media decode boundary.
///
/// rtp-core currently exposes its jitter-buffer settings but does not connect
/// them to the event-driven session path. Keeping this stage here preserves RTP
/// sequence/timestamp information until packets are ordered, while still
/// delivering decoded PCM through the existing bounded callback channel.
struct RtpPlayoutBuffer {
    active_ssrc: Option<u32>,
    pending: BTreeMap<u16, PendingRtpPacket>,
    expected_sequence: Option<u16>,
    startup_started_at: Option<Instant>,
    gap_started_at: Option<Instant>,
    last_timestamp: Option<u32>,
    timestamp_step: Option<u32>,
    /// A non-audio packet was released since the last audio timestamp, so
    /// the next audio timestamp delta may span a pause and is not a frame
    /// size.
    non_audio_since_last_audio: bool,
    /// A run of in-order packets behind `expected_sequence`: the sequence
    /// number that would continue it, and its length so far.
    restart_run: Option<(u16, u8)>,
}

impl RtpPlayoutBuffer {
    fn new() -> Self {
        Self {
            active_ssrc: None,
            pending: BTreeMap::new(),
            expected_sequence: None,
            startup_started_at: None,
            gap_started_at: None,
            last_timestamp: None,
            timestamp_step: None,
            non_audio_since_last_audio: false,
            restart_run: None,
        }
    }

    /// Account for a packet on the audio stream that is not decoded as audio
    /// (telephone-event, comfort noise). Its sequence number is consumed so
    /// the window does not wait for it and then conceal it as lost audio.
    /// Packets on another SSRC, or before any audio, are ignored: they say
    /// nothing about the active audio sequence space.
    fn skip_non_audio(&mut self, ssrc: u32, sequence: u16, now: Instant) -> Vec<RtpPlayoutItem> {
        if self.active_ssrc != Some(ssrc) {
            return Vec::new();
        }
        if self.expected_sequence.is_some_and(|expected| {
            sequence != expected && sequence.wrapping_sub(expected) >= 32_768
        }) {
            return Vec::new();
        }
        self.pending
            .entry(sequence)
            .or_insert(PendingRtpPacket::NonAudio);
        self.tick(now)
    }

    fn push(&mut self, packet: RtpPacket, now: Instant) -> Vec<RtpPlayoutItem> {
        let ssrc = packet.header.ssrc;
        if self.active_ssrc.is_some_and(|active| active != ssrc) {
            // A re-INVITE can replace a temporary media relay with the final
            // peer while keeping the dialog and payload type unchanged. RTP
            // sequence and timestamp spaces belong to an SSRC, so retaining
            // the former source's reorder state would classify the new stream
            // as late and discard it indefinitely.
            self.pending.clear();
            self.expected_sequence = None;
            self.startup_started_at = None;
            self.gap_started_at = None;
            self.last_timestamp = None;
            self.timestamp_step = None;
            self.non_audio_since_last_audio = false;
            self.restart_run = None;
        }
        self.active_ssrc = Some(ssrc);
        let sequence = packet.header.sequence_number;
        if self.expected_sequence.is_some_and(|expected| {
            sequence != expected && sequence.wrapping_sub(expected) >= 32_768
        }) {
            // Behind the window: late, unless it continues a run of such
            // packets, which is a sender that restarted its numbering.
            let run = match self.restart_run {
                Some((next, run)) if next == sequence => run + 1,
                _ => 1,
            };
            if run < RTP_RESTART_PACKETS {
                self.restart_run = Some((sequence.wrapping_add(1), run));
                return Vec::new();
            }
            self.pending.clear();
            self.expected_sequence = None;
            self.startup_started_at = None;
            self.gap_started_at = None;
            self.last_timestamp = None;
            self.timestamp_step = None;
            self.non_audio_since_last_audio = false;
        }
        self.restart_run = None;
        self.pending
            .entry(sequence)
            .or_insert(PendingRtpPacket::Audio(packet));
        self.startup_started_at.get_or_insert(now);

        self.tick(now)
    }

    fn tick(&mut self, now: Instant) -> Vec<RtpPlayoutItem> {
        if self.expected_sequence.is_none() {
            let Some(started_at) = self.startup_started_at else {
                return Vec::new();
            };
            // Hold the stream start only while the pending packets show a
            // gap. An unbroken run carries no evidence of reordering, and
            // holding it would cost every call up to RTP_REORDER_HOLD of
            // first-frame latency, which an application that answers on the
            // first delivered early-media frame cannot afford.
            let startup_elapsed = now.saturating_duration_since(started_at);
            if !self.pending_is_contiguous()
                && startup_elapsed < RTP_REORDER_HOLD
                && self.pending.len() < RTP_REORDER_MAX_PACKETS
            {
                return Vec::new();
            }
            self.expected_sequence = self.oldest_pending_sequence();
        }

        self.drain_ready(now)
    }

    /// True when the pending packets form one unbroken sequence run.
    fn pending_is_contiguous(&self) -> bool {
        let Some(oldest) = self.oldest_pending_sequence() else {
            return true;
        };
        (0..self.pending.len() as u16)
            .all(|offset| self.pending.contains_key(&oldest.wrapping_add(offset)))
    }

    fn oldest_pending_sequence(&self) -> Option<u16> {
        self.pending.keys().copied().find(|candidate| {
            self.pending
                .keys()
                .all(|other| other == candidate || other.wrapping_sub(*candidate) < 32_768)
        })
    }

    fn drain_ready(&mut self, now: Instant) -> Vec<RtpPlayoutItem> {
        let mut ready = Vec::new();
        loop {
            let Some(expected) = self.expected_sequence else {
                break;
            };
            if let Some(buffered) = self.pending.remove(&expected) {
                self.expected_sequence = Some(expected.wrapping_add(1));
                self.gap_started_at = None;
                match buffered {
                    PendingRtpPacket::Audio(packet) => {
                        self.observe_timestamp(packet.header.timestamp);
                        ready.push(RtpPlayoutItem::Packet(packet));
                    }
                    PendingRtpPacket::NonAudio => self.non_audio_since_last_audio = true,
                }
                continue;
            }

            let ahead = |sequence: u16| {
                let distance = sequence.wrapping_sub(expected);
                (distance > 0 && distance < 32_768).then_some(distance)
            };
            let Some((distance, nearest_sequence)) = self
                .pending
                .keys()
                .filter_map(|sequence| ahead(*sequence).map(|distance| (distance, *sequence)))
                .min_by_key(|(distance, _)| *distance)
            else {
                break;
            };
            let missing_since = *self.gap_started_at.get_or_insert(now);
            if now.saturating_duration_since(missing_since) < RTP_REORDER_HOLD
                && self.pending.len() < RTP_REORDER_MAX_PACKETS
            {
                break;
            }

            if distance > RTP_MAX_CONCEALMENT_PACKETS {
                self.expected_sequence = Some(nearest_sequence);
                self.gap_started_at = None;
                continue;
            }

            // Concealment is bounded by the next audio packet's timestamp:
            // a concealed frame must end at or before it, and must start
            // after the last delivered timestamp. Without a later audio
            // packet there is no bound, so the hole is stepped over silently.
            let next_audio = self
                .pending
                .iter()
                .filter_map(|(sequence, buffered)| {
                    Some((ahead(*sequence)?, buffered.audio_timestamp()?))
                })
                .min_by_key(|(distance, _)| *distance);
            let concealed = match (self.last_timestamp, next_audio) {
                (Some(previous), Some((audio_distance, next_timestamp))) => {
                    let step = self.timestamp_step.unwrap_or_else(|| {
                        next_timestamp.wrapping_sub(previous) / (u32::from(audio_distance) + 1)
                    });
                    let timestamp = previous.wrapping_add(step);
                    let room = next_timestamp.wrapping_sub(timestamp);
                    (step > 0 && step < (1 << 31) && room < (1 << 31) && room >= step)
                        .then_some((timestamp, step))
                }
                _ => None,
            };
            // The hold has already expired for this hole, and every later
            // missing number up to the next pending packet is confirmed
            // missing by the same evidence, so the hold clock keeps running.
            self.expected_sequence = Some(expected.wrapping_add(1));
            if let Some((timestamp, step)) = concealed {
                self.last_timestamp = Some(timestamp);
                self.timestamp_step = Some(step);
                ready.push(RtpPlayoutItem::Gap {
                    sequence_number: expected,
                    timestamp,
                    samples_per_channel: step as usize,
                });
            }
        }
        ready
    }

    fn observe_timestamp(&mut self, timestamp: u32) {
        // Across a telephone-event or comfort-noise run the audio clock may
        // have jumped by a pause, which is not a frame size.
        let spans_non_audio = std::mem::take(&mut self.non_audio_since_last_audio);
        if let (Some(previous), false) = (self.last_timestamp, spans_non_audio) {
            let step = timestamp.wrapping_sub(previous);
            // A backward clock step on the same SSRC is not a frame size; a
            // concealment frame sized from it would be gigabytes of silence.
            if step > 0 && step < (1 << 31) {
                self.timestamp_step = Some(step);
            }
        }
        self.last_timestamp = Some(timestamp);
    }
}

/// Keep the RTP talkspurt marker with its PCM through the playout queue.
#[derive(Clone)]
struct PlayoutFrame {
    audio: AudioFrame,
    source_epoch: u64,
    source_clock_rate: u32,
    marker: bool,
}

enum TranscodeInput {
    Audio(PlayoutFrame),
    Auxiliary(RtpPacket),
}

type TranscodeInputs = DashMap<DialogId, mpsc::Sender<TranscodeInput>>;

struct DecodedPlayoutQueue {
    source_epoch: u64,
    pending: VecDeque<PlayoutFrame>,
    next_delivery_at: Option<Instant>,
    /// Frames dropped on overflow. The first drop is logged; the rest are
    /// counted so a burst does not flood the log.
    dropped_frames: u64,
    /// Since when the queue has held a backlog without a break.
    backlog_since: Option<Instant>,
    /// Frames dropped to catch up with a live source.
    caught_up_frames: u64,
    /// The next frame follows dropped ones: it starts a new talkspurt.
    mark_next: bool,
}

impl DecodedPlayoutQueue {
    fn new() -> Self {
        Self {
            source_epoch: 0,
            pending: VecDeque::new(),
            next_delivery_at: None,
            dropped_frames: 0,
            backlog_since: None,
            caught_up_frames: 0,
            mark_next: false,
        }
    }

    fn push(
        &mut self,
        frame: AudioFrame,
        marker: bool,
        source_clock_rate: u32,
        now: Instant,
    ) -> bool {
        if self.pending.len() >= RTP_REORDER_MAX_PACKETS {
            return false;
        }
        if self.pending.is_empty() {
            self.next_delivery_at = Some(self.next_delivery_at.unwrap_or(now).max(now));
        }
        self.pending.push_back(PlayoutFrame {
            source_epoch: self.source_epoch,
            source_clock_rate,
            audio: frame,
            marker,
        });
        true
    }

    fn pop_due(&mut self, now: Instant) -> Option<PlayoutFrame> {
        let deadline = self.next_delivery_at?;
        if now < deadline {
            return None;
        }
        if self.pending.len() >= PLAYOUT_BACKLOG_FRAMES {
            let since = *self.backlog_since.get_or_insert(now);
            if now.saturating_duration_since(since) >= PLAYOUT_BACKLOG_PATIENCE {
                let excess = self.pending.len() - PLAYOUT_BACKLOG_KEEP_FRAMES;
                self.pending.drain(..excess);
                self.caught_up_frames += excess as u64;
                self.backlog_since = None;
                self.mark_next = true;
                tracing::debug!(
                    dropped_frames = excess,
                    "playout backlog behind a live source dropped to catch up"
                );
            }
        } else {
            self.backlog_since = None;
        }
        let mut frame = self.pending.pop_front()?;
        if std::mem::take(&mut self.mark_next) {
            frame.marker = true;
        }
        self.next_delivery_at = Some({
            let duration = frame.audio.duration.max(Duration::from_millis(1));
            // Preserve the packet cadence through ordinary scheduler jitter,
            // but start a fresh interval after a whole missed frame.
            if now.saturating_duration_since(deadline) >= duration {
                now + duration
            } else {
                deadline + duration
            }
        });
        Some(frame)
    }
}

#[cfg(test)]
mod rtp_playout_tests {
    use super::*;
    use bytes::Bytes;
    use rvoip_rtp_core::RtpHeader;

    fn packet(sequence: u16) -> RtpPacket {
        packet_for_ssrc(sequence, 0x0102_0304)
    }

    fn packet_for_ssrc(sequence: u16, ssrc: u32) -> RtpPacket {
        RtpPacket {
            header: RtpHeader::new(0, sequence, u32::from(sequence) * 160, ssrc),
            payload: Bytes::from(vec![0xff; 160]),
            padding_size: 0,
        }
    }

    const SSRC: u32 = 0x0102_0304;

    fn audio(sequence: u16, timestamp: u32) -> RtpPacket {
        RtpPacket {
            header: RtpHeader::new(0, sequence, timestamp, SSRC),
            payload: Bytes::from(vec![0xff; 160]),
            padding_size: 0,
        }
    }

    /// `(timestamp, concealed)` for every released item.
    fn timeline(items: &[RtpPlayoutItem]) -> Vec<(u32, bool)> {
        items
            .iter()
            .map(|item| match item {
                RtpPlayoutItem::Packet(packet) => (packet.header.timestamp, false),
                RtpPlayoutItem::Gap { timestamp, .. } => (*timestamp, true),
            })
            .collect()
    }

    #[test]
    fn telephone_event_sequence_is_stepped_over_without_concealment() {
        // RFC 4733 events share the audio SSRC and sequence space but do not
        // advance the audio clock: audio, event, audio at 0, 0, 160.
        let start = Instant::now();
        let mut buffer = RtpPlayoutBuffer::new();
        let mut released = buffer.push(audio(1, 0), start);
        released.extend(buffer.skip_non_audio(SSRC, 2, start + Duration::from_millis(20)));
        released.extend(buffer.push(audio(3, 160), start + Duration::from_millis(40)));
        released.extend(buffer.tick(start + Duration::from_millis(200)));
        assert_eq!(timeline(&released), [(0, false), (160, false)]);
    }

    #[test]
    fn telephone_event_ahead_of_its_predecessor_waits_in_order() {
        let start = Instant::now();
        let mut buffer = RtpPlayoutBuffer::new();
        let mut released = buffer.push(audio(1, 0), start);
        // The event (3) arrives before the audio packet (2) it follows.
        released.extend(buffer.skip_non_audio(SSRC, 3, start + Duration::from_millis(10)));
        released.extend(buffer.push(audio(2, 160), start + Duration::from_millis(20)));
        released.extend(buffer.push(audio(4, 320), start + Duration::from_millis(30)));
        released.extend(buffer.tick(start + Duration::from_millis(200)));
        assert_eq!(
            timeline(&released),
            [(0, false), (160, false), (320, false)]
        );
    }

    #[test]
    fn unreported_sequence_with_no_timestamp_room_is_not_concealed() {
        // An event the window never saw: after the hold, the hole is stepped
        // over, because the next audio packet leaves no room for a frame.
        // Concealing here would stamp a frame with the next packet's own
        // timestamp.
        let start = Instant::now();
        let mut buffer = RtpPlayoutBuffer::new();
        let mut released = buffer.push(audio(10, 0), start);
        released.extend(buffer.push(audio(11, 160), start + Duration::from_millis(20)));
        released.extend(buffer.push(audio(13, 320), start + Duration::from_millis(40)));
        released.extend(buffer.tick(start + Duration::from_millis(200)));
        assert_eq!(
            timeline(&released),
            [(0, false), (160, false), (320, false)]
        );
    }

    #[test]
    fn real_loss_inside_a_telephone_event_burst_is_concealed() {
        // 8 and 9 set the frame size. 10 and 12 are events; 11 is lost.
        // The next audio packet (13) is two frames after 9, so one frame
        // of audio is missing and is concealed at 320.
        let start = Instant::now();
        let mut buffer = RtpPlayoutBuffer::new();
        let mut released = buffer.push(audio(8, 0), start);
        released.extend(buffer.push(audio(9, 160), start + Duration::from_millis(20)));
        released.extend(buffer.skip_non_audio(SSRC, 10, start + Duration::from_millis(30)));
        released.extend(buffer.skip_non_audio(SSRC, 12, start + Duration::from_millis(40)));
        released.extend(buffer.push(audio(13, 480), start + Duration::from_millis(50)));
        released.extend(buffer.tick(start + Duration::from_millis(200)));
        assert_eq!(
            timeline(&released),
            [(0, false), (160, false), (320, true), (480, false)]
        );
    }

    #[test]
    fn concealment_never_fills_more_frames_than_the_timestamp_gap() {
        // Three sequence numbers are missing but the clock moved only two
        // frames: one frame is concealed, never three.
        let start = Instant::now();
        let mut buffer = RtpPlayoutBuffer::new();
        let mut released = buffer.push(audio(1, 0), start);
        released.extend(buffer.push(audio(2, 160), start + Duration::from_millis(20)));
        released.extend(buffer.push(audio(6, 480), start + Duration::from_millis(40)));
        released.extend(buffer.tick(start + Duration::from_millis(200)));
        assert_eq!(
            timeline(&released),
            [(0, false), (160, false), (320, true), (480, false)]
        );
    }

    #[test]
    fn non_audio_on_another_ssrc_is_ignored() {
        let start = Instant::now();
        let mut buffer = RtpPlayoutBuffer::new();
        let mut released = buffer.push(audio(1, 0), start);
        assert!(buffer.skip_non_audio(0x0bad_f00d, 2, start).is_empty());
        released.extend(buffer.push(audio(2, 160), start + Duration::from_millis(20)));
        assert_eq!(timeline(&released), [(0, false), (160, false)]);
    }

    #[test]
    fn released_timestamps_always_increase() {
        // A deterministic mix of audio, telephone events, loss, reordering
        // and events the window is never told about. Whatever the window
        // releases, timestamps strictly increase.
        let mut state: u32 = 0x1234_5678;
        let mut next = || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            state >> 16
        };
        let start = Instant::now();
        let mut buffer = RtpPlayoutBuffer::new();
        let mut released = Vec::new();
        let mut timestamp = 0u32;
        let mut held: Option<(u16, Option<u32>)> = None;
        for index in 0..2_000u32 {
            let sequence = 40_000u16.wrapping_add(index as u16);
            let roll = next() % 100;
            let packet = if roll < 25 {
                // Telephone event: no clock advance.
                (sequence, None)
            } else {
                timestamp = timestamp.wrapping_add(160);
                (sequence, Some(timestamp))
            };
            let now = start + Duration::from_millis(u64::from(index) * 20);
            let deliver =
                |buffer: &mut RtpPlayoutBuffer, (sequence, ts): (u16, Option<u32>)| match ts {
                    Some(ts) => buffer.push(audio(sequence, ts), now),
                    None => buffer.skip_non_audio(SSRC, sequence, now),
                };
            match next() % 100 {
                // Lost on the wire.
                0..=4 => {}
                // An event the receiver is never told about.
                5..=7 if packet.1.is_none() => {}
                // Held back and delivered after the next packet.
                8..=15 if held.is_none() => held = Some(packet),
                _ => {
                    released.extend(deliver(&mut buffer, packet));
                    if let Some(late) = held.take() {
                        released.extend(deliver(&mut buffer, late));
                    }
                }
            }
            released.extend(buffer.tick(now));
        }
        released.extend(buffer.tick(start + Duration::from_secs(3_600)));
        let stamps = timeline(&released);
        assert!(
            stamps.len() > 1_000,
            "too little released: {}",
            stamps.len()
        );
        for pair in stamps.windows(2) {
            let delta = pair[1].0.wrapping_sub(pair[0].0);
            assert!(
                delta > 0 && delta < (1 << 31),
                "timestamp did not increase: {:?} then {:?}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn ssrc_handoff_resets_the_sequence_and_timestamp_space() {
        let start = Instant::now();
        let mut buffer = RtpPlayoutBuffer::new();
        let first = buffer.push(packet_for_ssrc(50_000, 0x1111_1111), start);
        assert_eq!(first.iter().map(sequence).collect::<Vec<_>>(), [50_000]);
        assert!(buffer.tick(start + Duration::from_millis(46)).is_empty());

        // A new SSRC resets the sequence space: 100 is not "late" relative to
        // 50_000, it is the first packet of a new stream and leaves at once.
        let handoff = buffer.push(
            packet_for_ssrc(100, 0x2222_2222),
            start + Duration::from_millis(100),
        );
        assert_eq!(handoff.iter().map(sequence).collect::<Vec<_>>(), [100]);
        assert!(buffer.tick(start + Duration::from_millis(146)).is_empty());
    }

    fn sequence(item: &RtpPlayoutItem) -> u16 {
        match item {
            RtpPlayoutItem::Packet(packet) => packet.header.sequence_number,
            RtpPlayoutItem::Gap {
                sequence_number, ..
            } => *sequence_number,
        }
    }

    #[test]
    fn startup_releases_a_contiguous_first_packet_without_holding_it() {
        // The first packet of a stream carries no evidence of reordering, so
        // it is not held for RTP_REORDER_HOLD. An application that answers a
        // call on the first delivered early-media frame depends on this.
        let start = Instant::now();
        let mut buffer = RtpPlayoutBuffer::new();
        let ready = buffer.push(packet(101), start);
        assert_eq!(ready.iter().map(sequence).collect::<Vec<_>>(), [101]);
        // A lower sequence arriving afterwards is late relative to a stream
        // that has already started, and is discarded rather than reordered.
        assert!(buffer
            .push(packet(100), start + Duration::from_millis(35))
            .is_empty());
        assert!(buffer.tick(start + Duration::from_millis(46)).is_empty());
    }

    #[test]
    fn startup_holds_only_once_a_gap_is_observed() {
        // Reorder protection is still in force from the first observed gap:
        // 103 arriving ahead of 102 waits, and both leave in order once 102
        // arrives inside the hold.
        let start = Instant::now();
        let mut buffer = RtpPlayoutBuffer::new();
        assert_eq!(
            buffer
                .push(packet(101), start)
                .iter()
                .map(sequence)
                .collect::<Vec<_>>(),
            [101]
        );
        assert!(buffer
            .push(packet(103), start + Duration::from_millis(20))
            .is_empty());
        let ready = buffer.push(packet(102), start + Duration::from_millis(35));
        assert_eq!(ready.iter().map(sequence).collect::<Vec<_>>(), [102, 103]);
    }

    #[test]
    fn active_window_waits_for_a_delayed_predecessor() {
        let start = Instant::now();
        let mut buffer = RtpPlayoutBuffer::new();
        let mut initial = Vec::new();
        initial.extend(buffer.push(packet(100), start));
        initial.extend(buffer.push(packet(101), start + Duration::from_millis(20)));
        initial.extend(buffer.push(packet(102), start + Duration::from_millis(40)));
        assert_eq!(
            initial.iter().map(sequence).collect::<Vec<_>>(),
            [100, 101, 102]
        );
        assert!(buffer.tick(start + Duration::from_millis(46)).is_empty());
        assert!(buffer
            .push(packet(104), start + Duration::from_millis(80))
            .is_empty());
        let ready = buffer.push(packet(103), start + Duration::from_millis(95));
        assert_eq!(ready.iter().map(sequence).collect::<Vec<_>>(), [103, 104]);
    }

    #[test]
    fn confirmed_gap_advances_one_timestamp_sized_playout_slot() {
        let start = Instant::now();
        let mut buffer = RtpPlayoutBuffer::new();
        buffer.push(packet(100), start);
        buffer.push(packet(101), start + Duration::from_millis(20));
        buffer.push(packet(102), start + Duration::from_millis(40));
        buffer.tick(start + Duration::from_millis(46));
        assert!(buffer
            .push(packet(104), start + Duration::from_millis(80))
            .is_empty());
        let ready = buffer.tick(start + Duration::from_millis(126));
        assert_eq!(ready.iter().map(sequence).collect::<Vec<_>>(), [103, 104]);
        assert!(matches!(
            &ready[0],
            RtpPlayoutItem::Gap {
                timestamp,
                samples_per_channel: 160,
                ..
            } if *timestamp == 103 * 160
        ));
    }

    #[test]
    fn loss_of_the_second_packet_conceals_one_frame() {
        let start = Instant::now();
        let mut buffer = RtpPlayoutBuffer::new();
        buffer.push(packet(1), start);
        buffer.push(packet(3), start + Duration::from_millis(40));
        let ready = buffer.tick(start + Duration::from_millis(90));
        assert!(matches!(
            ready[0],
            RtpPlayoutItem::Gap {
                samples_per_channel: 160,
                timestamp: 320,
                ..
            }
        ));
    }

    #[test]
    fn backward_clock_step_does_not_size_a_concealment_frame() {
        let start = Instant::now();
        let mut buffer = RtpPlayoutBuffer::new();
        let at = |sequence: u16, timestamp: u32| {
            let mut packet = packet(sequence);
            packet.header.timestamp = timestamp;
            packet
        };
        buffer.push(at(100, 1_000_000), start);
        buffer.push(at(101, 1_000_160), start + Duration::from_millis(20));
        // Same SSRC resets its clock, then the next packet is lost.
        buffer.push(at(102, 0), start + Duration::from_millis(40));
        buffer.push(at(104, 320), start + Duration::from_millis(80));
        let ready = buffer.tick(start + Duration::from_millis(126));
        assert_eq!(ready.iter().map(sequence).collect::<Vec<_>>(), [103, 104]);
        assert!(matches!(
            &ready[0],
            RtpPlayoutItem::Gap {
                timestamp: 160,
                samples_per_channel: 160,
                ..
            }
        ));
    }

    #[test]
    fn duplicate_and_late_packets_do_not_reenter_playout() {
        let start = Instant::now();
        let mut buffer = RtpPlayoutBuffer::new();
        let ready = buffer.push(packet(100), start);
        assert_eq!(ready.iter().map(sequence).collect::<Vec<_>>(), [100]);
        assert!(buffer.tick(start + Duration::from_millis(46)).is_empty());
        assert!(buffer
            .push(packet(100), start + Duration::from_millis(50))
            .is_empty());
    }

    #[test]
    fn decoded_playout_paces_a_reordered_batch() {
        let start = Instant::now();
        let mut playout = DecodedPlayoutQueue::new();
        for timestamp in [0, 160, 320] {
            assert!(playout.push(
                AudioFrame::new(vec![0; 160], 8_000, 1, timestamp),
                false,
                8_000,
                start,
            ));
        }
        assert_eq!(
            playout.pop_due(start).expect("first frame").audio.timestamp,
            0
        );
        assert!(playout.pop_due(start + Duration::from_millis(19)).is_none());
        assert_eq!(
            playout
                .pop_due(start + Duration::from_millis(20))
                .expect("second frame")
                .audio
                .timestamp,
            160
        );
    }

    #[test]
    fn early_arrivals_stay_paced_when_the_queue_was_empty() {
        let start = Instant::now();
        let mut playout = DecodedPlayoutQueue::new();
        for n in 0..5 {
            let due = start + Duration::from_millis(20 * n);
            let arrival = if n == 0 {
                start
            } else {
                due - Duration::from_millis(10)
            };
            assert!(playout.push(
                AudioFrame::new(vec![1; 160], 8000, 1, 160 * n as u32),
                false,
                8000,
                arrival
            ));
            if arrival < due {
                assert!(playout.pop_due(arrival).is_none());
            }
            assert!(playout.pop_due(due).is_some());
        }
    }

    #[test]
    fn playout_deadlines_do_not_accumulate_scheduler_jitter() {
        let start = Instant::now();
        let mut playout = DecodedPlayoutQueue::new();
        for n in 0..30 {
            assert!(playout.push(
                AudioFrame::new(vec![0; 160], 8000, 1, n * 160),
                false,
                8_000,
                start
            ));
        }
        for n in 0..30 {
            let late = (n * 3) % 5;
            let due = start + Duration::from_millis(20 * n + late);
            assert_eq!(
                playout.pop_due(due).unwrap().audio.timestamp,
                n as u32 * 160
            );
        }
    }

    /// M6: a network stall delivers its backlog in one burst. If the source
    /// then keeps sending in real time, pacing every queued frame would keep
    /// the whole backlog as delay for the rest of the call.
    #[test]
    fn m6_a_backlog_behind_a_live_source_is_dropped_to_catch_up() {
        let start = Instant::now();
        let mut playout = DecodedPlayoutQueue::new();
        let frame = |n: u32| AudioFrame::new(vec![0; 160], 8_000, 1, n * 160);
        for n in 0..40 {
            assert!(playout.push(frame(n), false, 8_000, start));
        }
        let mut delivered = 0u32;
        for tick in 0..200u32 {
            let now = start + Duration::from_millis(20 * u64::from(tick));
            playout.push(frame(40 + tick), false, 8_000, now);
            if playout.pop_due(now).is_some() {
                delivered += 1;
            }
        }
        assert!(delivered > 150, "audio stopped: {delivered} frames in 4 s");
        assert!(
            playout.pending.len() <= 8,
            "{} frames ({} ms) of standing delay after 4 s",
            playout.pending.len(),
            playout.pending.len() * 20
        );
    }

    /// M7: a sender that restarts its sequence numbers on the same SSRC
    /// (RFC 3550 appendix A.1) is followed after a few in-order packets, not
    /// discarded as late until the numbers catch up.
    #[test]
    fn m7_a_sequence_restart_is_followed() {
        let start = Instant::now();
        let mut buffer = RtpPlayoutBuffer::new();
        let mut released = Vec::new();
        for (index, sequence) in (30_000u16..30_005).enumerate() {
            let now = start + Duration::from_millis(20 * index as u64);
            released.extend(buffer.push(audio(sequence, u32::from(sequence) * 160), now));
        }
        assert_eq!(released.len(), 5);

        let mut after_restart = Vec::new();
        for (index, sequence) in (100u16..110).enumerate() {
            let now = start + Duration::from_millis(100 + 20 * index as u64);
            after_restart.extend(buffer.push(audio(sequence, u32::from(sequence) * 160), now));
        }
        assert!(
            after_restart.len() >= 7,
            "{} of 10 packets delivered after the sender restarted at 100",
            after_restart.len()
        );
        // One stray late packet is still just late.
        assert!(buffer
            .push(audio(50, 8_000), start + Duration::from_millis(400))
            .is_empty());
    }

    #[test]
    fn decoded_playout_does_not_invent_audio_across_a_talkspurt_pause() {
        let start = Instant::now();
        let mut playout = DecodedPlayoutQueue::new();
        assert!(playout.push(
            AudioFrame::new(vec![0; 160], 8_000, 1, 0),
            false,
            8_000,
            start
        ));
        assert!(playout.pop_due(start).is_some());
        assert!(playout.pop_due(start + Duration::from_secs(5)).is_none());

        assert!(playout.push(
            AudioFrame::new(vec![1; 160], 8_000, 1, 40_000),
            false,
            8_000,
            start + Duration::from_secs(5),
        ));
        assert_eq!(
            playout
                .pop_due(start + Duration::from_secs(5))
                .expect("new talkspurt")
                .audio
                .timestamp,
            40_000
        );
    }

    #[tokio::test]
    async fn decoded_playout_overflow_drops_frames_but_keeps_the_receive_loop_alive() {
        // A bridge that releases media buffered until commit, or any producer
        // running ahead of real time, can hand the decode boundary more than
        // RTP_REORDER_MAX_PACKETS frames in one drain. That must cost frames,
        // never the dialog's receive loop.
        let config = MediaConfig {
            local_addr: "127.0.0.1:0".parse().expect("local addr"),
            remote_addr: None,
            preferred_codec: Some("PCMU".to_string()),
            parameters: std::collections::HashMap::new(),
        };
        let format = codec_runtime::resolve_codec(&config).expect("PCMU resolves");
        let runtime =
            Arc::new(codec_runtime::DialogCodecRuntime::new(format).expect("codec runtime"));
        let dialog_id = DialogId::new("playout-overflow");
        let mut playout = DecodedPlayoutQueue::new();
        let now = Instant::now();
        let overflow = 16u16;
        let burst: Vec<RtpPlayoutItem> = (0..(RTP_REORDER_MAX_PACKETS as u16 + overflow))
            .map(|sequence| RtpPlayoutItem::Packet(packet(sequence)))
            .collect();

        let terminate = enqueue_rtp_playout_items(
            burst,
            &runtime,
            &dialog_id,
            &mut playout,
            &mut source_timeline::SourceTimeline::default(),
            now,
        )
        .await;

        assert!(
            !terminate,
            "a playout overflow must not terminate the RTP receive loop"
        );
        assert_eq!(playout.pending.len(), RTP_REORDER_MAX_PACKETS);
        assert_eq!(playout.dropped_frames, u64::from(overflow));
        assert_eq!(
            playout
                .pop_due(now)
                .expect("the head frame survives the overflow")
                .audio
                .timestamp,
            0,
            "overflow drops the newest frames, not the ones already queued"
        );
    }
    #[tokio::test]
    async fn selected_source_keeps_reordering_and_continuous_decoded_timestamps() {
        let config = MediaConfig {
            local_addr: "127.0.0.1:0".parse().unwrap(),
            remote_addr: None,
            preferred_codec: Some("PCMU".into()),
            parameters: Default::default(),
        };
        let runtime = Arc::new(
            codec_runtime::DialogCodecRuntime::new(codec_runtime::resolve_codec(&config).unwrap())
                .unwrap(),
        );
        let mut timeline = source_timeline::SourceTimeline::default();
        let mut reorder = RtpPlayoutBuffer::new();
        let mut decoded = DecodedPlayoutQueue::new();
        let now = Instant::now();
        let mut delivered = Vec::new();
        // Out-of-order packets inside the first source must remain reorderable.
        for (ssrc, seq, timestamp, elapsed) in [
            (1, 10, 14_560, 0),
            (1, 12, 14_880, 20),
            (1, 11, 14_720, 30),
            (2, 80, 456_000, 40),
            (2, 81, 456_160, 50),
            (1, 13, 15_040, 60),
            (2, 82, 456_320, 70),
        ] {
            let at = now + Duration::from_millis(elapsed);
            if !timeline.should_buffer(ssrc, seq, timestamp, at, 8_000) {
                continue;
            }
            let mut packet = packet_for_ssrc(seq, ssrc);
            packet.header.timestamp = timestamp;
            packet.payload = Bytes::from(vec![0x90; 160]);
            let items = reorder.push(packet, at);
            enqueue_rtp_playout_items(
                items,
                &runtime,
                &DialogId::new("source-switch"),
                &mut decoded,
                &mut timeline,
                at,
            )
            .await;
        }
        let mut deadline = now + Duration::from_secs(1);
        while let Some(PlayoutFrame { audio: frame, .. }) = decoded.pop_due(deadline) {
            assert!(frame.samples.iter().any(|sample| *sample != 0));
            delivered.push(frame.timestamp);
            deadline += Duration::from_millis(20);
        }
        assert_eq!(&delivered[..3], &[14_560, 14_720, 14_880]);
        assert_eq!(
            delivered.len(),
            5,
            "probation and retired-source audio do not escape"
        );
        assert_eq!(delivered[4].wrapping_sub(delivered[3]), 160);
        assert!(delivered[3].wrapping_sub(delivered[2]) <= 400);
    }
}

/// Which side of the DTLS handshake a dialog plays, per RFC 4145/5763's
/// `a=setup` active/passive mapping (the caller resolves the SDP
/// `a=setup` role to this before calling
/// [`MediaSessionController::run_dtls_handshake_and_install`]).
#[cfg(feature = "dtls-srtp")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtlsRole {
    /// Initiates the handshake (`a=setup:active`).
    Client,
    /// Accepts the handshake (`a=setup:passive`).
    Server,
}

#[cfg(feature = "dtls-srtp")]
fn verify_dtls_fingerprint(actual: [u8; 32], expected: [u8; 32]) -> Result<()> {
    if actual != expected {
        return Err(Error::config(
            "DTLS-SRTP certificate fingerprint does not match the authenticated SDP".to_string(),
        ));
    }
    Ok(())
}

/// Releases a media-controller port reservation if `start_media` is cancelled
/// before ownership is committed to the controller maps.
struct MediaPortReservationGuard {
    allocator: Arc<PortAllocator>,
    session_id: Option<String>,
}

impl MediaPortReservationGuard {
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

impl Drop for MediaPortReservationGuard {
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

/// Controller-level capacity and pool tuning.
#[derive(Debug, Clone)]
pub struct MediaSessionControllerConfig {
    /// Initial capacity for hot session indexes.
    pub capacity_hint: usize,
    /// Shared audio frame pool configuration.
    pub audio_frame_pool: PoolConfig,
    /// RTP output buffer size in bytes.
    pub rtp_buffer_size: usize,
    /// Initial RTP output buffer count.
    pub rtp_buffer_initial_count: usize,
    /// Maximum RTP output buffer count.
    pub rtp_buffer_max_count: usize,
    /// RTP session queue sizing.
    pub rtp_session_buffer_config: RtpSessionBufferConfig,
    /// RTP transport event and receive buffer sizing.
    pub rtp_transport_buffer_config: RtpTransportBufferConfig,
}

impl Default for MediaSessionControllerConfig {
    fn default() -> Self {
        Self {
            capacity_hint: 0,
            audio_frame_pool: PoolConfig {
                initial_size: 32,
                max_size: 128,
                sample_rate: 8000,
                channels: 1,
                samples_per_frame: 160,
            },
            rtp_buffer_size: 480,
            rtp_buffer_initial_count: 32,
            rtp_buffer_max_count: 128,
            rtp_session_buffer_config: RtpSessionBufferConfig::default(),
            rtp_transport_buffer_config: RtpTransportBufferConfig::default(),
        }
    }
}

fn configured_port_range_len(base_port: u16, max_port: u16) -> usize {
    if max_port < base_port {
        0
    } else {
        usize::from(max_port - base_port) + 1
    }
}

fn is_retryable_rtp_bind_error(error: &rtp_core::Error) -> bool {
    let text = error.to_string();
    text.contains("bind") || text.contains("Address already in use")
}

// Sub-modules
pub mod advanced_processing;
pub mod audio_generation;
pub mod bridge;
pub mod cn_gate;
pub mod cn_transmitter;
pub mod codec_detection;
pub mod codec_fallback;
pub mod conference;
pub mod dtmf_transmitter;
pub mod rtp_management;
pub mod statistics;
pub mod types;
pub mod zero_copy;

#[cfg(test)]
mod telephone_event_tests;
#[cfg(test)]
mod tests;

// Re-export important types
pub use audio_generation::{AudioSource, AudioTransmitterConfig};
pub use bridge::{BridgeError, BridgeHandle, BridgeMode};
pub use statistics::{DtlsFailure, DtlsState, DtlsStatus, MediaDiagnostics};
pub use types::{
    AdvancedProcessorConfig, AdvancedProcessorSet, MediaConfig, MediaSessionEvent,
    MediaSessionInfo, MediaSessionStatus, AMR_DTX_PARAMETER, NEGOTIATED_FMTP_PARAMETER,
    REMOTE_RTCP_ADDR_PARAMETER, RTCP_MUX_PARAMETER, RTCP_REDUCED_MINIMUM_PARAMETER,
    RTCP_SEPARATE_PORT_PARAMETER, RTCP_XR_PARAMETER,
};

use types::RtpSessionWrapper;

#[cfg(feature = "memory-diagnostics")]
fn spawn_memory_tracked<F>(kind: &'static str, future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let guard = rvoip_infra_common::memory_diagnostics::ObjectGuard::new(kind, 0);
    rvoip_rtp_core::task_runtime::spawn_media_task(async move {
        let _guard = guard;
        future.await
    })
}

#[cfg(not(feature = "memory-diagnostics"))]
fn spawn_memory_tracked<F>(_: &'static str, future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    rvoip_rtp_core::task_runtime::spawn_media_task(future)
}

#[cfg(feature = "memory-diagnostics")]
fn record_transient_allocation(kind: &'static str, bytes: usize) {
    rvoip_infra_common::memory_diagnostics::record_transient_allocation(kind, bytes as u64);
}

#[cfg(not(feature = "memory-diagnostics"))]
fn record_transient_allocation(_: &'static str, _: usize) {}

fn perf_skip_audio_frame_delivery() -> bool {
    static SKIP: OnceLock<bool> = OnceLock::new();
    *SKIP.get_or_init(|| {
        if !cfg!(feature = "memory-diagnostics") {
            return false;
        }
        matches!(
            std::env::var("RVOIP_PERF_SKIP_AUDIO_FRAME_DELIVERY").as_deref(),
            Ok("1") | Ok("true") | Ok("TRUE") | Ok("yes") | Ok("YES") | Ok("on") | Ok("ON")
        )
    })
}

#[derive(Default)]
struct RtpDeliveryState {
    decoded_audio_frame_count: u64,
    logged_missing_audio_callback: bool,
    last_delivered_at: Option<Instant>,
}

#[allow(clippy::too_many_arguments)]
/// Step the reorder window over a non-audio packet (telephone-event,
/// comfort noise) on the audio stream, and queue any audio it releases.
/// Returns `true` when the receive loop must stop, as
/// [`enqueue_rtp_playout_items`] does.
async fn skip_non_audio_sequence(
    rtp_playout: &mut RtpPlayoutBuffer,
    ssrc: u32,
    sequence: u16,
    codec_runtime: Option<&Arc<codec_runtime::DialogCodecRuntime>>,
    dialog_id: &DialogId,
    decoded_playout: &mut DecodedPlayoutQueue,
    timeline: &mut source_timeline::SourceTimeline,
) -> bool {
    let now = Instant::now();
    let items = rtp_playout.skip_non_audio(ssrc, sequence, now);
    let Some(codec_runtime) = codec_runtime else {
        return false;
    };
    if items.is_empty() {
        return false;
    }
    enqueue_rtp_playout_items(
        items,
        codec_runtime,
        dialog_id,
        decoded_playout,
        timeline,
        now,
    )
    .await
}

async fn enqueue_rtp_playout_items(
    items: Vec<RtpPlayoutItem>,
    codec_runtime: &Arc<codec_runtime::DialogCodecRuntime>,
    dialog_id: &DialogId,
    decoded_playout: &mut DecodedPlayoutQueue,
    timeline: &mut source_timeline::SourceTimeline,
    arrived_at: Instant,
) -> bool {
    for item in items {
        let marker = matches!(&item, RtpPlayoutItem::Packet(packet) if packet.header.marker);
        let audio_frame = match item {
            RtpPlayoutItem::Packet(packet) => {
                let Some(accepted) = timeline.prepare(
                    packet.header.ssrc,
                    packet.header.sequence_number,
                    packet.header.timestamp,
                    arrived_at,
                    codec_runtime.format.clock_rate,
                ) else {
                    continue;
                };
                match codec_runtime
                    .decode_source(&packet.payload, accepted.timestamp, accepted.source_changed)
                    .await
                {
                    Ok(frame) => {
                        let ticks = (frame.samples_per_channel() as u64
                            * u64::from(codec_runtime.format.clock_rate)
                            / u64::from(frame.sample_rate.max(1)))
                            as u32;
                        timeline.commit(accepted, arrived_at, ticks);
                        frame
                    }
                    Err(error) => {
                        warn!(
                            "Failed to decode {} for dialog {}: {}",
                            codec_runtime.format.name, dialog_id, error
                        );
                        continue;
                    }
                }
            }
            RtpPlayoutItem::Gap {
                sequence_number,
                timestamp,
                samples_per_channel,
            } => {
                // A timestamp jump can include a talkspurt pause. Conceal one frame.
                let frame_ticks = timeline
                    .last_duration_ticks()
                    .unwrap_or(codec_runtime.format.clock_rate / 50);
                let samples_per_channel = samples_per_channel.min(frame_ticks as usize);
                warn!(
                    %dialog_id,
                    sequence_number,
                    timestamp,
                    samples_per_channel,
                    "concealing confirmed missing RTP audio packet"
                );
                AudioFrame::new(
                    vec![0; samples_per_channel * usize::from(codec_runtime.format.channels)],
                    codec_runtime.format.clock_rate,
                    codec_runtime.format.channels,
                    timeline.map_gap(timestamp),
                )
            }
        };
        if !decoded_playout.push(
            audio_frame,
            marker,
            codec_runtime.format.clock_rate,
            arrived_at,
        ) {
            // The paced queue is a jitter bound, not a lifecycle boundary. A
            // producer running ahead of real time, such as a bridge releasing
            // media it buffered until commit, overflows it in bursts. Drop the
            // newest frame and keep the receive loop alive, exactly as a full
            // application callback channel is handled: terminating the loop
            // here silenced the dialog for the rest of the call.
            decoded_playout.dropped_frames += 1;
            if decoded_playout.dropped_frames == 1 {
                warn!(
                    %dialog_id,
                    capacity_frames = RTP_REORDER_MAX_PACKETS,
                    "decoded playout queue overflow; dropping frames until playout catches up"
                );
            }
        }
    }
    false
}

fn receives_audio(
    media_directions: &DashMap<DialogId, MediaDirection>,
    dialog_id: &DialogId,
) -> bool {
    media_directions
        .get(dialog_id)
        .map(|direction| {
            matches!(
                *direction,
                MediaDirection::SendRecv | MediaDirection::RecvOnly
            )
        })
        .unwrap_or(true)
}

#[allow(clippy::too_many_arguments)]
fn deliver_due_audio_frame(
    now: Instant,
    decoded_playout: &mut DecodedPlayoutQueue,
    dialog_id: &DialogId,
    media_directions: &DashMap<DialogId, MediaDirection>,
    audio_frame_callbacks: &DashMap<DialogId, mpsc::Sender<AudioFrame>>,
    transcode_inputs: &TranscodeInputs,
    collect_audio_quality: bool,
    skip_audio_frame_delivery: bool,
    state: &mut RtpDeliveryState,
) {
    let Some(frame) = decoded_playout.pop_due(now) else {
        return;
    };

    if !receives_audio(media_directions, dialog_id) {
        debug!(
            "Dropping received RTP audio for dialog {} due to media direction",
            dialog_id
        );
        return;
    }
    if collect_audio_quality {
        diagnostics::record_audio_rx_decoded_frame();
    }

    if let Some(input) = transcode_inputs.get(dialog_id) {
        if let Err(mpsc::error::TrySendError::Full(_)) =
            input.try_send(TranscodeInput::Audio(frame.clone()))
        {
            warn!(%dialog_id, "transcoder fell behind playout; dropping frame");
        }
    }
    let audio_frame = frame.audio;
    let decoded_len = audio_frame.samples.len();

    if skip_audio_frame_delivery {
        state.decoded_audio_frame_count += 1;
        record_transient_allocation(
            "media_core.audio.rx.decoded_without_frame_delivery",
            decoded_len * std::mem::size_of::<i16>(),
        );
        return;
    }

    let sender = audio_frame_callbacks
        .get(dialog_id)
        .map(|entry| entry.value().clone());
    if let Some(sender) = sender {
        state.decoded_audio_frame_count += 1;
        record_transient_allocation(
            "media_core.audio.rx.audio_frame.samples_vec",
            audio_frame.samples.capacity() * std::mem::size_of::<i16>(),
        );

        match sender.try_send(audio_frame) {
            Ok(()) => {
                if collect_audio_quality {
                    let delivered_at = Instant::now();
                    let delivery_gap = state
                        .last_delivered_at
                        .map(|previous| delivered_at.duration_since(previous));
                    diagnostics::record_audio_rx_delivered_frame(delivery_gap);
                    state.last_delivered_at = Some(delivered_at);
                }
                if state.decoded_audio_frame_count % 10 == 0
                    || state.decoded_audio_frame_count == 100
                    || state.decoded_audio_frame_count == 101
                {
                    info!(
                        "✅ Sent decoded audio frame #{} to callback for dialog {}",
                        state.decoded_audio_frame_count, dialog_id
                    );
                }
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                warn!(
                    "Audio frame buffer full for dialog {} at frame #{}, dropping frame",
                    dialog_id, state.decoded_audio_frame_count
                );
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                // Session audio/taps can be dropped independently of the bridge.
                audio_frame_callbacks
                    .remove_if(dialog_id, |_, current| current.same_channel(&sender));
            }
        }
    } else if !state.logged_missing_audio_callback {
        info!(
            "⚠️ No audio frame callback registered yet for dialog {}",
            dialog_id
        );
        state.logged_missing_audio_callback = true;
    }
}

/// RFC 4733 DTMF event delivered from media-core to session-core.
#[derive(Debug, Clone, Copy)]
pub struct DtmfNotification {
    /// Decoded digit character ('0'-'9', '*', '#', 'A'-'D'). Unknown
    /// event codes (reserved for future use / fax / modem tones) are
    /// mapped to `'?'` so the callback consumer can choose to ignore.
    pub digit: char,
    /// Duration of the event at the time we observed `E=1`, converted
    /// from RTP timestamp units to milliseconds with the clock rate of the
    /// leg's negotiated telephone-event mapping (8 kHz unless the SDP
    /// agreed `telephone-event/48000` or another rate).
    pub duration_ms: u32,
    /// Sending SSRC — for b2bua disambiguation when multiple streams
    /// share a socket.
    pub ssrc: u32,
}

/// Media Session Controller for managing media sessions and conference audio mixing
pub struct MediaSessionController {
    /// Active media sessions indexed by dialog ID. `DashMap` so
    /// per-dialog inserts/lookups don't serialise through one async
    /// RwLock on every bridge forward, RTCP report, stats query, or
    /// audio-frame callback dispatch.
    pub(super) sessions: Arc<DashMap<DialogId, MediaSessionInfo>>,
    /// Active RTP sessions indexed by dialog ID. Same `DashMap`
    /// rationale as [`Self::sessions`].
    pub(super) rtp_sessions: Arc<DashMap<DialogId, RtpSessionWrapper>>,
    /// Event channel for media session events
    pub(super) event_tx: mpsc::UnboundedSender<MediaSessionEvent>,
    /// Event receiver (taken by the user). Held here until
    /// `take_event_receiver` drains it on the consumer side.
    #[allow(dead_code)]
    event_rx: RwLock<Option<mpsc::UnboundedReceiver<MediaSessionEvent>>>,
    /// Event hub for global event coordination
    event_hub: Arc<RwLock<Option<Arc<crate::events::MediaEventHub>>>>,
    /// Session to media mapping
    session_to_media: Arc<DashMap<String, MediaSessionId>>,
    /// Media to session mapping
    media_to_session: Arc<DashMap<MediaSessionId, String>>,
    /// Audio mixer for conference calls
    pub(super) audio_mixer: Option<Arc<AudioMixer>>,
    /// Conference mixing configuration
    pub(super) conference_config: ConferenceMixingConfig,
    /// Conference event sender
    pub(super) conference_event_tx: mpsc::UnboundedSender<ConferenceMixingEvent>,
    /// Conference event receiver
    conference_event_rx: RwLock<Option<mpsc::UnboundedReceiver<ConferenceMixingEvent>>>,
    /// Quality monitor for conference sessions. Wired in but the
    /// per-controller reads land via the conference task; retained
    /// here so the controller can install/replace it at runtime.
    #[allow(dead_code)]
    pub(super) quality_monitor: Option<Arc<QualityMonitor>>,
    /// Port allocator for RTP ports (if custom range specified)
    port_allocator: Option<Arc<PortAllocator>>,

    // Performance library integration fields
    /// Global performance metrics for all sessions. Lock-free
    /// padded atomics — every per-frame `add_timing` /
    /// `add_allocation` is a handful of relaxed `fetch_add` /
    /// `fetch_min` / `fetch_max` calls on independent cache lines.
    /// Snapshot via `.snapshot()` materialises a `PerformanceMetrics`
    /// for external consumers.
    pub(super) performance_metrics: Arc<ConcurrentPerformanceMetrics>,
    /// Global frame pool for efficient allocation (shared across sessions)
    pub(super) frame_pool: Arc<AudioFramePool>,
    /// RTP output buffer pool for zero-copy encoding
    pub(super) rtp_buffer_pool: Arc<RtpBufferPool>,
    /// Advanced processors per dialog. `DashMap` so the per-frame
    /// AEC/AGC/VAD lookup doesn't take an outer async RwLock. The
    /// value is `Arc<AdvancedProcessorSet>` so callers can clone the
    /// Arc out of the shard guard and drop the guard before awaiting
    /// — the shard guard is `!Send` and would otherwise infect every
    /// task that holds one across `.await`.
    pub(super) advanced_processors: Arc<DashMap<DialogId, Arc<AdvancedProcessorSet>>>,
    /// Default configuration for advanced processors
    pub(super) default_processor_config: AdvancedProcessorConfig,
    /// SIMD processor for audio operations
    pub(super) simd_processor: SimdProcessor,

    /// Audio frame callbacks for sending decoded frames to session-core.
    /// `DashMap` so per-frame dispatch (called from the recv hot
    /// path) doesn't acquire an outer async RwLock just to find the
    /// per-dialog sender.
    transcode_inputs: Arc<TranscodeInputs>,
    pub(super) audio_frame_callbacks: Arc<DashMap<DialogId, mpsc::Sender<AudioFrame>>>,

    /// RFC 4733 DTMF callbacks for sending decoded digits to
    /// session-core. Fired once per digit (on the first observed
    /// end-of-event frame), deduping the two extra RFC 4733 §2.5.1.3
    /// retransmissions on the sender side.
    pub(super) dtmf_callbacks: Arc<DashMap<DialogId, mpsc::Sender<DtmfNotification>>>,

    /// M5: the RFC 4733 telephone-event mapping each dialog negotiated
    /// (`None`: its SDP agreed none). A dialog without an entry has the
    /// default mapping, `101 telephone-event/8000`.
    pub(super) telephone_events:
        Arc<DashMap<DialogId, Option<rvoip_rtp_core::transport::TelephoneEventFormat>>>,

    /// Codec mapper for payload type resolution
    pub(super) codec_mapper: Arc<CodecMapper>,

    /// RTP bridge for processing incoming packets
    pub(super) rtp_bridge: Arc<RtpBridge>,

    bridges: Arc<bridge::BridgeRegistry>,
    /// DTLS-SRTP handshake role and progress per dialog, for diagnostics.
    pub(super) dtls_status: Arc<DashMap<DialogId, statistics::DtlsStatus>>,
    /// One DTLS handshake at a time per dialog: a re-handshake and a
    /// re-offer's new association run one after the other, so neither can
    /// steal the other's datagrams or record its result last.
    dtls_handshake_locks: Arc<DashMap<DialogId, Arc<tokio::sync::Mutex<()>>>>,
    /// RFC 6263 keepalive interval in milliseconds; 0 turns it off
    /// ([`Self::set_rtp_keepalive_interval`]).
    rtp_keepalive_interval_ms: Arc<std::sync::atomic::AtomicU64>,

    /// Sprint 3.6 C1 follow-up — RFC 3389 comfort-noise gate state per
    /// dialog. Lazily populated on first audio frame for sessions
    /// whose controller has [`comfort_noise_enabled`] set; the gate
    /// runs the simple energy/ZCR VAD over each outbound frame and
    /// returns `Send`/`Suppress`/`EmitCnThenSuppress`. Cleared on
    /// `stop_media` alongside the rest of the per-dialog state.
    ///
    /// [`comfort_noise_enabled`]: Self::comfort_noise_enabled
    pub(super) cn_gate_state:
        Arc<DashMap<DialogId, Arc<tokio::sync::Mutex<crate::relay::controller::cn_gate::CnGate>>>>,

    /// Sprint 3.6 C1 follow-up — global toggle. When `true`,
    /// `encode_and_send_audio_frame` consults the per-dialog
    /// [`cn_gate_state`](Self::cn_gate_state) to decide whether to
    /// send the audio packet, suppress it, or emit one PT 13 CN
    /// packet first. Wired from
    /// `session-core::Config::comfort_noise_enabled` via
    /// [`Self::set_comfort_noise_enabled`].
    pub(super) comfort_noise_enabled: Arc<std::sync::atomic::AtomicBool>,
    /// Per leg, whether comfort noise (PT 13) was negotiated with the peer;
    /// see [`Self::set_comfort_noise_negotiated`].
    pub(super) comfort_noise_legs: Arc<DashMap<DialogId, bool>>,

    /// Per-dialog RTP/audio direction. This is the media-core enforcement
    /// point for SIP hold/resume and remote direction changes.
    pub(super) media_directions: Arc<DashMap<DialogId, MediaDirection>>,

    /// Exact negotiated codec identity and state for each dialog. Replacing
    /// the `Arc` commits a codec update atomically for both transmit and
    /// receive paths.
    codec_runtimes: Arc<DashMap<DialogId, Arc<codec_runtime::DialogCodecRuntime>>>,

    /// RTP session queue sizing for new sessions.
    rtp_session_buffer_config: RtpSessionBufferConfig,

    /// RTP transport event and receive buffer sizing for new sessions.
    rtp_transport_buffer_config: RtpTransportBufferConfig,

    /// Source-compatible policy sidecar for symmetric-RTP learning. This is
    /// configured through a controller builder instead of adding a field to
    /// the public `MediaSessionControllerConfig` struct.
    symmetric_rtp_policy: SymmetricRtpPolicy,
}

impl MediaSessionController {
    /// Exact number of RTP/RTCP UDP ports currently leased by this controller.
    /// Controllers without a configured allocator own no range-backed ports.
    pub async fn allocated_port_count(&self) -> usize {
        match &self.port_allocator {
            Some(allocator) => allocator.allocated_count().await,
            None => 0,
        }
    }

    /// Create a new media session controller
    pub fn new() -> Self {
        Self::new_with_capacity_hint(0)
    }

    /// Create a media session controller with preallocated hot indexes.
    pub fn with_capacity(capacity: usize) -> Self {
        Self::new_with_capacity_hint(capacity)
    }

    /// Create a media session controller with explicit capacity and pool tuning.
    pub fn with_config(config: MediaSessionControllerConfig) -> Self {
        Self::new_with_config(config)
    }

    fn new_with_capacity_hint(capacity_hint: usize) -> Self {
        Self::new_with_config(MediaSessionControllerConfig {
            capacity_hint,
            ..Default::default()
        })
    }

    fn new_with_config(config: MediaSessionControllerConfig) -> Self {
        let capacity_hint = config.capacity_hint;
        let rtp_session_buffer_config = config.rtp_session_buffer_config;
        let rtp_transport_buffer_config = config.rtp_transport_buffer_config;
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let (conference_event_tx, conference_event_rx) = mpsc::unbounded_channel();

        // Initialize performance components
        let performance_metrics = Arc::new(ConcurrentPerformanceMetrics::new());

        // Create global frame pool (shared across sessions)
        let frame_pool: Arc<AudioFramePool> = AudioFramePool::new(config.audio_frame_pool.clone());

        // Create RTP buffer pool
        let rtp_buffer_pool = RtpBufferPool::new(
            config.rtp_buffer_size,
            config.rtp_buffer_initial_count,
            config.rtp_buffer_max_count,
        );

        // Default advanced processor configuration
        let default_processor_config = AdvancedProcessorConfig::default();

        // G.711 µ-law / A-law codecs are stateless (just `variant` +
        // `frame_size`), so we instantiate fresh per call instead of
        // sharing one tokio::Mutex<G711Codec> across every session.
        // That mutex was the single biggest serialisation point on the
        // per-frame encode/decode hot path under load — see Phase C5.

        // Create SIMD processor
        let simd_processor = SimdProcessor::new();

        // Create codec mapper
        let codec_mapper = Arc::new(CodecMapper::new());

        // Create RTP bridge with its dependencies
        let (integration_event_tx, _integration_event_rx) = mpsc::unbounded_channel();
        let codec_detector = Arc::new(CodecDetector::new(codec_mapper.clone()));
        let fallback_manager = Arc::new(CodecFallbackManager::new(
            codec_detector.clone(),
            codec_mapper.clone(),
        ));
        let rtp_bridge = Arc::new(RtpBridge::new(
            RtpBridgeConfig::default(),
            integration_event_tx,
            codec_mapper.clone(),
            codec_detector,
            fallback_manager,
        ));

        Self {
            sessions: Arc::new(DashMap::with_capacity(capacity_hint)),
            rtp_sessions: Arc::new(DashMap::with_capacity(capacity_hint)),
            event_tx,
            event_rx: RwLock::new(None),
            event_hub: Arc::new(RwLock::new(None)),
            session_to_media: Arc::new(DashMap::with_capacity(capacity_hint)),
            media_to_session: Arc::new(DashMap::with_capacity(capacity_hint)),
            audio_mixer: None,
            conference_config: ConferenceMixingConfig::default(),
            conference_event_tx,
            conference_event_rx: RwLock::new(Some(conference_event_rx)),
            quality_monitor: None,
            port_allocator: None, // Use GlobalPortAllocator by default
            // Performance fields
            performance_metrics,
            frame_pool,
            rtp_buffer_pool,
            advanced_processors: Arc::new(DashMap::with_capacity(capacity_hint)),
            default_processor_config,
            simd_processor,
            transcode_inputs: Arc::new(DashMap::new()),
            audio_frame_callbacks: Arc::new(DashMap::with_capacity(capacity_hint)),
            dtmf_callbacks: Arc::new(DashMap::with_capacity(capacity_hint)),
            telephone_events: Arc::new(DashMap::new()),
            codec_mapper,
            rtp_bridge,
            bridges: Arc::default(),
            dtls_status: Arc::new(DashMap::new()),
            dtls_handshake_locks: Arc::new(DashMap::new()),
            rtp_keepalive_interval_ms: Arc::new(std::sync::atomic::AtomicU64::new(
                DEFAULT_RTP_KEEPALIVE_INTERVAL.as_millis() as u64,
            )),
            cn_gate_state: Arc::new(DashMap::with_capacity(capacity_hint)),
            comfort_noise_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            comfort_noise_legs: Arc::new(DashMap::new()),
            media_directions: Arc::new(DashMap::with_capacity(capacity_hint)),
            codec_runtimes: Arc::new(DashMap::with_capacity(capacity_hint)),
            rtp_session_buffer_config,
            rtp_transport_buffer_config,
            symmetric_rtp_policy: SymmetricRtpPolicy::default(),
        }
    }

    /// Configure bounded symmetric-RTP learning for sessions created by this
    /// controller.
    pub fn with_symmetric_rtp_policy(mut self, policy: SymmetricRtpPolicy) -> Self {
        self.symmetric_rtp_policy = policy;
        self
    }

    /// Toggle RFC 3389 Comfort Noise gating on the audio TX path.
    /// When enabled, [`encode_and_send_audio_frame`](Self::encode_and_send_audio_frame)
    /// runs a per-dialog VAD over each outbound PCM frame and either
    /// sends the audio normally, suppresses it (silence already
    /// covered), or emits one PT 13 CN packet then suppresses
    /// (speech→silence transition / §4.1 refresh). Wired from
    /// `session-core::Config::comfort_noise_enabled` at coordinator
    /// boot via the media adapter.
    ///
    /// The switch alone does not send comfort noise to a leg whose peer did
    /// not negotiate it; see [`Self::set_comfort_noise_negotiated`].
    pub fn set_comfort_noise_enabled(&self, enabled: bool) {
        self.comfort_noise_enabled
            .store(enabled, std::sync::atomic::Ordering::Relaxed);
        if !enabled {
            // Drop any per-dialog gate state — next time CN is
            // re-enabled the gate will rebuild fresh.
            self.cn_gate_state.clear();
        }
    }

    /// Record whether comfort noise (RFC 3389, payload type 13) was
    /// negotiated on a leg: both sides listed it in the offer/answer.
    ///
    /// With `false`, no PT 13 packet is sent to the leg: the silence gate
    /// sends its audio, and a bridge drops comfort noise relayed from the
    /// other leg. A leg this was never called for is governed by
    /// [`Self::set_comfort_noise_enabled`] and its codec alone.
    pub fn set_comfort_noise_negotiated(&self, dialog_id: &DialogId, negotiated: bool) {
        self.comfort_noise_legs
            .insert(dialog_id.clone(), negotiated);
        if !negotiated {
            self.cn_gate_state.remove(dialog_id);
        }
    }

    /// What [`Self::set_comfort_noise_negotiated`] recorded for the leg.
    pub fn comfort_noise_negotiated(&self, dialog_id: &DialogId) -> Option<bool> {
        self.comfort_noise_legs
            .get(dialog_id)
            .map(|negotiated| *negotiated)
    }

    /// Register an RTP event callback with the RTP bridge
    /// This allows external subscribers (like session-core) to receive RTP events
    pub async fn add_rtp_event_callback(&self, callback: RtpEventCallback) {
        self.rtp_bridge.add_rtp_event_callback(callback).await;
    }

    // ===== Event Hub Helper Methods =====

    /// Set the event hub for global event coordination
    pub async fn set_event_hub(&self, event_hub: Arc<crate::events::MediaEventHub>) {
        *self.event_hub.write().await = Some(event_hub);
    }

    /// Store session to media mapping
    pub fn store_session_mapping(&self, session_id: String, media_id: MediaSessionId) {
        self.session_to_media
            .insert(session_id.clone(), media_id.clone());
        self.media_to_session.insert(media_id, session_id);
    }

    /// Get media session ID from session ID
    pub fn get_media_id(&self, session_id: &str) -> Option<MediaSessionId> {
        self.session_to_media
            .get(session_id)
            .map(|e| e.value().clone())
    }

    /// Get session ID from media session ID
    pub fn get_session_id(&self, media_id: &MediaSessionId) -> Option<String> {
        self.media_to_session
            .get(media_id)
            .map(|e| e.value().clone())
    }

    /// Feature-gated retained-object counts for perf leak investigations.
    #[cfg(feature = "perf-diagnostics")]
    #[doc(hidden)]
    pub fn diagnostic_counts(&self) -> serde_json::Value {
        let mut rtp_sender_queue_packets = 0usize;
        let mut rtp_sender_capacity_packets = 0usize;
        let mut rtp_receiver_queue_packets = 0usize;
        let mut rtp_receiver_capacity_packets = 0usize;
        let mut rtp_event_queue_events = 0usize;
        let mut rtp_event_receiver_count = 0usize;
        let mut rtp_sessions_locked_for_diag = 0usize;
        #[cfg(feature = "memory-diagnostics")]
        let mut rtp_streams = 0usize;

        for entry in self.rtp_sessions.iter() {
            match entry.value().session.try_lock() {
                Ok(session) => {
                    let counts = session.queue_diagnostics();
                    rtp_sender_queue_packets += counts.sender_queue_packets;
                    rtp_sender_capacity_packets += counts.sender_capacity_packets;
                    rtp_receiver_queue_packets += counts.receiver_queue_packets;
                    rtp_receiver_capacity_packets += counts.receiver_capacity_packets;
                    rtp_event_queue_events += counts.event_queue_events;
                    rtp_event_receiver_count += counts.event_receiver_count;
                    #[cfg(feature = "memory-diagnostics")]
                    {
                        rtp_streams += counts.stream_count;
                    }
                }
                Err(_) => {
                    rtp_sessions_locked_for_diag += 1;
                }
            }
        }

        let audio_callback_queue_frames: usize = self
            .audio_frame_callbacks
            .iter()
            .map(|entry| {
                let sender = entry.value();
                sender.max_capacity().saturating_sub(sender.capacity())
            })
            .sum();
        let audio_callback_capacity_frames: usize = self
            .audio_frame_callbacks
            .iter()
            .map(|entry| entry.value().max_capacity())
            .sum();

        #[cfg_attr(not(feature = "memory-diagnostics"), allow(unused_mut))]
        let mut value = serde_json::json!({
            "sessions": self.sessions.len(),
            "rtp_sessions": self.rtp_sessions.len(),
            "rtp_sender_queue_packets": rtp_sender_queue_packets,
            "rtp_sender_capacity_packets": rtp_sender_capacity_packets,
            "rtp_receiver_queue_packets": rtp_receiver_queue_packets,
            "rtp_receiver_capacity_packets": rtp_receiver_capacity_packets,
            "rtp_event_queue_events": rtp_event_queue_events,
            "rtp_event_receiver_count": rtp_event_receiver_count,
            "rtp_sessions_locked_for_diag": rtp_sessions_locked_for_diag,
            "session_to_media": self.session_to_media.len(),
            "media_to_session": self.media_to_session.len(),
            "audio_frame_callbacks": self.audio_frame_callbacks.len(),
            "audio_callback_queue_frames": audio_callback_queue_frames,
            "audio_callback_capacity_frames": audio_callback_capacity_frames,
            "dtmf_callbacks": self.dtmf_callbacks.len(),
            "bridge_partners": self.bridges.len(),
            "cn_gate_state": self.cn_gate_state.len(),
            "advanced_processors": self.advanced_processors.len(),
            "media_directions": self.media_directions.len(),
        });
        #[cfg(feature = "memory-diagnostics")]
        if let Some(obj) = value.as_object_mut() {
            obj.insert("rtp_streams".into(), serde_json::json!(rtp_streams));
            obj.insert("frame_pool".into(), self.frame_pool.diagnostic_counts());
            obj.insert(
                "rtp_buffer_pool".into(),
                self.rtp_buffer_pool.diagnostic_counts(),
            );
        }
        value
    }

    /// Emit a media event through both channel and event hub. Held
    /// alongside the public `take_event_receiver` path; new emission
    /// sites will use this helper once dialog events get wired in.
    #[allow(dead_code)]
    async fn emit_event(&self, event: MediaSessionEvent) {
        // Send to channel (legacy)
        let _ = self.event_tx.send(event.clone());

        // Send to event hub (new global bus)
        if let Some(hub) = self.event_hub.read().await.as_ref() {
            if let Err(e) = hub.publish_media_event(event).await {
                warn!("Failed to publish media event to global bus: {}", e);
            }
        }
    }

    /// Create a new media session controller with custom port range
    pub fn with_port_range(base_port: u16, max_port: u16) -> Self {
        Self::with_port_range_and_capacity(base_port, max_port, 0)
    }

    /// Create a media session controller with custom port range and capacity.
    pub fn with_port_range_and_capacity(
        base_port: u16,
        max_port: u16,
        capacity_hint: usize,
    ) -> Self {
        Self::with_port_range_and_config(
            base_port,
            max_port,
            MediaSessionControllerConfig {
                capacity_hint,
                ..Default::default()
            },
        )
    }

    /// Create a media session controller with custom port range and explicit tuning.
    pub fn with_port_range_and_config(
        base_port: u16,
        max_port: u16,
        config: MediaSessionControllerConfig,
    ) -> Self {
        let capacity_hint = config.capacity_hint;
        let mut controller = Self::new_with_config(config);

        // Create a custom port allocator with the specified range
        let mut config = PortAllocatorConfig::default();
        config.port_range_start = base_port;
        config.port_range_end = max_port;
        config.validate_ports = false;
        config.capacity_hint = capacity_hint;
        // Media controllers perform the authoritative bind in RtpSession. Use
        // the indexed unvalidated pool for every custom range so controllers
        // with the same bind domain share reservations before that bind.
        config.allocation_strategy = AllocationStrategy::Incremental;
        // Not from the bottom of the range on every start: a restarted
        // process must not hand its first calls its predecessor's ports.
        config.randomize_start_cursor = true;
        // And not the previous call's port plus one either: an attacker who
        // learns one call's port must not know the next (S3).
        config.randomize_each_allocation = true;
        config.prefer_port_reuse = false;
        config.allocation_retries = configured_port_range_len(base_port, max_port) as u32;

        controller.port_allocator = Some(Arc::new(PortAllocator::with_config(config)));
        info!(
            "Created MediaSessionController with custom port range {}-{}",
            base_port, max_port
        );

        controller
    }

    /// Create a new media session controller with conference audio mixing enabled
    pub async fn with_conference_mixing(
        base_port: u16,
        max_port: u16,
        conference_config: ConferenceMixingConfig,
    ) -> Result<Self> {
        let (event_tx, _event_rx) = mpsc::unbounded_channel();
        let (conference_event_tx, conference_event_rx) = mpsc::unbounded_channel();

        // Create audio mixer with the provided configuration
        let audio_mixer: Arc<AudioMixer> =
            Arc::new(AudioMixer::new(conference_config.clone()).await?);

        // Set up conference event forwarding
        audio_mixer
            .set_event_sender(conference_event_tx.clone())
            .await;

        // Initialize performance components
        let performance_metrics = Arc::new(ConcurrentPerformanceMetrics::new());

        // Create global frame pool with larger capacity for conference mixing
        let pool_config = PoolConfig {
            initial_size: 64, // Larger pool for conference mixing
            max_size: 256,
            sample_rate: conference_config.output_sample_rate,
            channels: conference_config.output_channels as u8,
            samples_per_frame: conference_config.output_samples_per_frame as usize,
        };
        let frame_pool: Arc<AudioFramePool> = AudioFramePool::new(pool_config);

        // Create RTP buffer pool
        let rtp_buffer_pool = RtpBufferPool::new(
            480, // Buffer size: max G.711 frame size (60ms at 8kHz)
            32,  // Initial buffer count (more for conference)
            128, // Max buffer count (more for conference)
        );

        // Default advanced processor configuration for conference
        let mut default_processor_config = AdvancedProcessorConfig::default();
        default_processor_config.frame_pool_size = 32; // Per-session pool size
        default_processor_config.enable_simd = conference_config.enable_simd_optimization;

        // G.711 µ-law / A-law codecs are stateless (just `variant` +
        // `frame_size`); see Phase C5 comment on the matching block in
        // `Self::new()`. Per-call instantiation avoids the shared
        // tokio::Mutex<G711Codec> hot-path lock that previously
        // serialised every encode/decode in every concurrent session.

        // Create SIMD processor
        let simd_processor = SimdProcessor::new();

        // Create codec mapper
        let codec_mapper = Arc::new(CodecMapper::new());

        // Create RTP bridge with its dependencies
        let (integration_event_tx, _integration_event_rx) = mpsc::unbounded_channel();
        let codec_detector = Arc::new(CodecDetector::new(codec_mapper.clone()));
        let fallback_manager = Arc::new(CodecFallbackManager::new(
            codec_detector.clone(),
            codec_mapper.clone(),
        ));
        let rtp_bridge = Arc::new(RtpBridge::new(
            RtpBridgeConfig::default(),
            integration_event_tx,
            codec_mapper.clone(),
            codec_detector,
            fallback_manager,
        ));

        // Create a custom port allocator with the specified range
        let mut port_config = PortAllocatorConfig::default();
        port_config.port_range_start = base_port;
        port_config.port_range_end = max_port;
        port_config.validate_ports = false;
        port_config.allocation_strategy = AllocationStrategy::Incremental;
        // See `with_port_range`: no fixed starting port across restarts.
        port_config.randomize_start_cursor = true;
        port_config.randomize_each_allocation = true;
        port_config.prefer_port_reuse = false;
        port_config.allocation_retries = configured_port_range_len(base_port, max_port) as u32;
        let port_allocator = Some(Arc::new(PortAllocator::with_config(port_config)));

        Ok(Self {
            sessions: Arc::new(DashMap::new()),
            rtp_sessions: Arc::new(DashMap::new()),
            event_tx,
            event_rx: RwLock::new(None),
            event_hub: Arc::new(RwLock::new(None)),
            session_to_media: Arc::new(DashMap::new()),
            media_to_session: Arc::new(DashMap::new()),
            audio_mixer: Some(audio_mixer),
            conference_config,
            conference_event_tx,
            conference_event_rx: RwLock::new(Some(conference_event_rx)),
            quality_monitor: None,
            port_allocator,
            // Performance fields
            performance_metrics,
            frame_pool,
            rtp_buffer_pool,
            advanced_processors: Arc::new(DashMap::new()),
            default_processor_config,
            simd_processor,
            transcode_inputs: Arc::new(DashMap::new()),
            audio_frame_callbacks: Arc::new(DashMap::new()),
            dtmf_callbacks: Arc::new(DashMap::new()),
            telephone_events: Arc::new(DashMap::new()),
            codec_mapper,
            rtp_bridge,
            bridges: Arc::default(),
            dtls_status: Arc::new(DashMap::new()),
            dtls_handshake_locks: Arc::new(DashMap::new()),
            rtp_keepalive_interval_ms: Arc::new(std::sync::atomic::AtomicU64::new(
                DEFAULT_RTP_KEEPALIVE_INTERVAL.as_millis() as u64,
            )),
            cn_gate_state: Arc::new(DashMap::new()),
            comfort_noise_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            comfort_noise_legs: Arc::new(DashMap::new()),
            media_directions: Arc::new(DashMap::new()),
            codec_runtimes: Arc::new(DashMap::new()),
            rtp_session_buffer_config: RtpSessionBufferConfig::default(),
            rtp_transport_buffer_config: RtpTransportBufferConfig::default(),
            symmetric_rtp_policy: SymmetricRtpPolicy::default(),
        })
    }

    /// Start a media session for a dialog
    pub async fn start_media(&self, dialog_id: DialogId, config: MediaConfig) -> Result<()> {
        let media_start_guard = diagnostics::MediaStartGuard::new();
        info!("Starting media session for dialog: {}", dialog_id);

        // Check if media session already exists for this dialog
        if self.sessions.contains_key(&dialog_id) {
            return Err(Error::config(format!(
                "Media session already exists for dialog: {}",
                dialog_id
            )));
        }

        // Resolve and construct the complete codec generation before
        // allocating a port or mutating any controller state. Unsupported,
        // disabled, or malformed codec requests therefore fail atomically.
        let codec_format = codec_runtime::resolve_codec(&config)?;
        let codec_runtime = Arc::new(codec_runtime::DialogCodecRuntime::new(
            codec_format.clone(),
        )?);

        // Allocate RTP port using either our local allocator or the global one
        let allocator = if let Some(ref port_alloc) = self.port_allocator {
            // Use our custom port allocator with configured range
            port_alloc.clone()
        } else {
            // Fall back to global allocator
            GlobalPortAllocator::instance().await
        };

        let payload_type = codec_format.payload_type;
        let clock_rate = codec_format.clock_rate;

        let dialog_session_id = format!("dialog_{}", dialog_id);
        let mut last_bind_error: Option<rtp_core::Error> = None;
        let mut created_session = None;
        // The real RTP socket bind is authoritative. Scan at most one complete
        // configured range so occupied candidates are quarantined and skipped
        // without either failing after an arbitrary eight ports or looping
        // forever when the host has no usable port left.
        let bind_attempt_limit = allocator.configured_port_capacity().max(1);
        // RFC 3550 §11 pair for a peer that may decline rtcp-mux: even RTP
        // port, RTCP on the port above, reserved together.
        let separate_rtcp = config.rtcp_separate_port();
        for attempt in 1..=bind_attempt_limit {
            let allocate_started = Instant::now();
            let allocation = if separate_rtcp {
                allocator
                    .allocate_rtp_rtcp_pair(&dialog_session_id, Some(config.local_addr.ip()))
                    .await
                    .map(|(rtp, rtcp)| (rtp, Some(rtcp)))
            } else {
                allocator
                    .allocate_port_pair(&dialog_session_id, Some(config.local_addr.ip()))
                    .await
                    .map(|(rtp, _)| (rtp, None))
            };
            diagnostics::record_rtp_port_allocate(allocate_started.elapsed());
            let (local_rtp_addr, local_rtcp_addr) = match allocation {
                Ok(allocation) => allocation,
                Err(e) => {
                    let failure_kind = if last_bind_error.is_some() {
                        "rtp_bind_collision"
                    } else {
                        "port_pool_exhausted"
                    };
                    return Err(Error::config(format!(
                        "Media allocation failed [kind={}]: {}",
                        failure_kind, e
                    )));
                }
            };
            let mut reservation_guard =
                MediaPortReservationGuard::new(allocator.clone(), dialog_session_id.clone());

            // Create RTP session configuration
            let rtp_config = RtpSessionConfig {
                local_addr: local_rtp_addr,
                remote_addr: config.remote_addr,
                ssrc: Some(rand::random()),    // Generate random SSRC
                payload_type,                  // Use negotiated payload type
                clock_rate,                    // Use codec-appropriate clock rate
                jitter_buffer_size: Some(500), // Increased from 50 to handle burst traffic
                max_packet_age_ms: Some(1000), // Increased from 200ms to 1s for localhost testing
                enable_jitter_buffer: false,   // Disabled to reduce processing overhead
                session_buffer_config: self.rtp_session_buffer_config,
                transport_buffer_config: self.rtp_transport_buffer_config,
            };

            let session_started = Instant::now();
            let created = match local_rtcp_addr {
                Some(local_rtcp_addr) => {
                    RtpSession::new_event_driven_with_rtcp_socket(
                        rtp_config,
                        self.symmetric_rtp_policy,
                        local_rtcp_addr,
                    )
                    .await
                }
                None => {
                    RtpSession::new_event_driven_with_symmetric_rtp_policy(
                        rtp_config,
                        self.symmetric_rtp_policy,
                    )
                    .await
                }
            };
            match created {
                Ok(rtp_session) => {
                    diagnostics::record_rtp_session_new(session_started.elapsed());
                    created_session = Some((local_rtp_addr, rtp_session, reservation_guard));
                    break;
                }
                Err(e) => {
                    diagnostics::record_rtp_session_new(session_started.elapsed());
                    reservation_guard.disarm();
                    if is_retryable_rtp_bind_error(&e) {
                        if let Err(quarantine_error) =
                            allocator.quarantine_session(&dialog_session_id).await
                        {
                            warn!(
                                "Failed to quarantine RTP bind candidate for {}: {}",
                                dialog_id, quarantine_error
                            );
                            let _ = allocator.release_session(&dialog_session_id).await;
                        }

                        // Try the next reserved port. The allocator no longer probe-binds
                        // for media-controller sessions; the real RTP socket bind is the
                        // authoritative availability check.
                        debug!(
                            "RTP bind failed for {} on {} (attempt {}/{}); retrying with another port: {}",
                            dialog_id, local_rtp_addr, attempt, bind_attempt_limit, e
                        );
                        last_bind_error = Some(e);
                        if attempt < bind_attempt_limit {
                            continue;
                        }
                        break;
                    }

                    let _ = allocator.release_session(&dialog_session_id).await;
                    return Err(Error::config(format!(
                        "Media allocation failed [kind=rtp_session_creation] on {}: {}",
                        local_rtp_addr, e
                    )));
                }
            }
        }

        let (local_rtp_addr, rtp_session, mut reservation_guard) =
            created_session.ok_or_else(|| {
                Error::config(format!(
                    "Media allocation failed [kind=rtp_bind_collision] after {} bind attempts: {}",
                    bind_attempt_limit,
                    last_bind_error
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "no bind attempt completed".to_string())
                ))
            })?;

        let rtp_port = local_rtp_addr.port();
        let rtcp_port = rtp_session.local_rtcp_addr().map(|addr| addr.port());
        if rtcp_port.is_some() {
            if config.remote_rtcp_addr().is_some() {
                rtp_session.set_remote_rtcp_addr(config.remote_rtcp_addr());
            }
            if config.rtcp_mux() {
                rtp_session.set_rtcp_mux(true);
            }
        }

        // RTCP policy carried in the configuration. Both default off in the
        // RTP session, so only an explicit opt-in needs applying.
        if config.rtcp_xr() {
            rtp_session.set_rtcp_xr_enabled(true);
        }
        if config.rtcp_reduced_minimum() {
            rtp_session.set_rtcp_reduced_minimum(true);
        }

        // Subscribe to RTP session events before wrapping
        let subscribe_started = Instant::now();
        let rtp_events = rtp_session.subscribe();
        diagnostics::record_rtp_event_subscription(subscribe_started.elapsed());

        // Wrap RTP session
        let rtp_wrapper = RtpSessionWrapper {
            session: Arc::new(tokio::sync::Mutex::new(rtp_session)),
            update_lock: Arc::new(tokio::sync::Mutex::new(())),
            local_addr: local_rtp_addr,
            remote_addr: config.remote_addr,
            created_at: std::time::Instant::now(),
            audio_transmitter: None,
            transmission_enabled: true, // Enable transmission by default
            is_muted: false,
            #[cfg(feature = "memory-diagnostics")]
            memory_guard: rvoip_infra_common::memory_diagnostics::ObjectGuard::new(
                "media_core.rtp_session_wrapper",
                std::mem::size_of::<RtpSessionWrapper>(),
            ),
        };
        self.media_directions
            .insert(dialog_id.clone(), MediaDirection::SendRecv);

        // Create media session info
        let session_info = MediaSessionInfo {
            dialog_id: dialog_id.clone(),
            status: MediaSessionStatus::Active,
            config: config.clone(),
            rtp_port: Some(rtp_port),
            rtcp_port,
            rtp_stats: None,
            stats_updated_at: None,
            created_at: std::time::Instant::now(),
        };

        // Store session and RTP session (DashMap inserts are sharded
        // and don't take any outer guard).
        #[cfg(feature = "memory-diagnostics")]
        rvoip_infra_common::memory_diagnostics::record_created(
            "media_core.media_session_info",
            std::mem::size_of::<MediaSessionInfo>(),
        );
        self.spawn_rtp_keepalive(Arc::downgrade(&rtp_wrapper.session));
        self.sessions.insert(dialog_id.clone(), session_info);
        self.rtp_sessions.insert(dialog_id.clone(), rtp_wrapper);
        self.codec_runtimes.insert(dialog_id.clone(), codec_runtime);
        // The controller maps now own the RTP session and stop_media owns the
        // matching allocator release.
        reservation_guard.disarm();

        // Send event
        let _ = self.event_tx.send(MediaSessionEvent::SessionCreated {
            dialog_id: dialog_id.clone(),
            session_id: dialog_id.clone(),
        });

        // Spawn task to handle RTP events for this session
        let handler_started = Instant::now();
        self.spawn_rtp_event_handler(dialog_id.clone(), rtp_events, payload_type);
        diagnostics::record_rtp_event_handler_spawn(handler_started.elapsed());

        info!(
            "✅ Created media session with REAL RTP session: {} (port: {}, codec: {}, PT: {}, clock: {}Hz)",
            dialog_id,
            rtp_port,
            config.preferred_codec.as_deref().unwrap_or("PCMU"),
            payload_type,
            clock_rate
        );
        media_start_guard.finish_success();
        Ok(())
    }

    /// Install RFC 4568 SDES-SRTP contexts on the dialog's RTP
    /// session, switching its transport from plain RTP to encrypted
    /// SRTP for both directions.
    ///
    /// Must be called after [`Self::start_media`] (the RTP session
    /// must already exist) and before audio transmission begins so
    /// that no plaintext packets leak. The contexts are consumed —
    /// each call replaces any previously-installed pair (allowing
    /// re-keying after a session refresh, though that's not yet
    /// driven from session-core).
    pub async fn install_srtp_contexts(
        &self,
        dialog_id: &DialogId,
        send_ctx: rvoip_rtp_core::srtp::SrtpContext,
        recv_ctx: rvoip_rtp_core::srtp::SrtpContext,
    ) -> Result<()> {
        // Extract the session Arc from the DashMap shard, drop the
        // shard guard before any `.await`, then lock the per-session
        // mutex against just our caller — no cross-dialog
        // serialisation.
        let session_arc = self
            .rtp_sessions
            .get(dialog_id)
            .map(|r| r.value().session.clone())
            .ok_or_else(|| Error::session_not_found(dialog_id.as_str()))?;

        // RtpSession exposes its transport via a typed accessor; we
        // need the UdpRtpTransport concrete type to reach
        // the reversible SRTP context API. Downcast once — the only transport
        // type media-core constructs is UDP, so this is the
        // architecturally-correct narrowing.
        let session_guard = session_arc.lock().await;
        let transport = session_guard.transport();
        let udp_transport = transport
            .as_any()
            .downcast_ref::<rvoip_rtp_core::transport::UdpRtpTransport>()
            .ok_or_else(|| {
                Error::config(
                    "install_srtp_contexts: RTP session is not a UdpRtpTransport".to_string(),
                )
            })?;
        let _rollback = udp_transport
            .replace_srtp_contexts(send_ctx, recv_ctx)
            .await
            .map_err(|error| Error::config(format!("failed to install SRTP contexts: {error}")))?;
        info!("Installed SDES-SRTP contexts on dialog {}", dialog_id);
        Ok(())
    }

    /// Prepare a reversible directional SRTP replacement for one exact RTP
    /// session. Dropping the returned token commits the new contexts.
    pub async fn prepare_srtp_context_swap(
        &self,
        dialog_id: &DialogId,
        send_ctx: rvoip_rtp_core::srtp::SrtpContext,
        recv_ctx: rvoip_rtp_core::srtp::SrtpContext,
    ) -> Result<rvoip_rtp_core::transport::SrtpContextRollback> {
        let session_arc = self
            .rtp_sessions
            .get(dialog_id)
            .map(|entry| entry.value().session.clone())
            .ok_or_else(|| Error::session_not_found(dialog_id.as_str()))?;
        let session_guard = session_arc.lock().await;
        let transport = session_guard.transport();
        let udp_transport = transport
            .as_any()
            .downcast_ref::<rvoip_rtp_core::transport::UdpRtpTransport>()
            .ok_or_else(|| {
                Error::config(
                    "prepare_srtp_context_swap: RTP session is not a UdpRtpTransport".to_string(),
                )
            })?;
        udp_transport
            .replace_srtp_contexts(send_ctx, recv_ctx)
            .await
            .map_err(|error| Error::config(format!("failed to replace SRTP contexts: {error}")))
    }

    /// Restore a prepared SRTP replacement if its SIP commit reaches a
    /// definite zero-wire failure.
    pub async fn rollback_srtp_context_swap(
        &self,
        dialog_id: &DialogId,
        rollback: rvoip_rtp_core::transport::SrtpContextRollback,
    ) -> Result<()> {
        let session_arc = self
            .rtp_sessions
            .get(dialog_id)
            .map(|entry| entry.value().session.clone())
            .ok_or_else(|| Error::session_not_found(dialog_id.as_str()))?;
        let session_guard = session_arc.lock().await;
        let transport = session_guard.transport();
        let udp_transport = transport
            .as_any()
            .downcast_ref::<rvoip_rtp_core::transport::UdpRtpTransport>()
            .ok_or_else(|| {
                Error::config(
                    "rollback_srtp_context_swap: RTP session is not a UdpRtpTransport".to_string(),
                )
            })?;
        udp_transport
            .rollback_srtp_contexts(rollback)
            .await
            .map_err(|error| Error::config(format!("failed to restore SRTP contexts: {error}")))
    }

    /// Irreversibly latch one media session into secure-only operation before
    /// asynchronous DTLS key agreement starts. DTLS packets continue through
    /// RFC 7983 demux, but RTP/RTCP cannot fall back to plaintext.
    #[cfg(feature = "dtls-srtp")]
    pub async fn require_secure_media(&self, dialog_id: &DialogId) -> Result<()> {
        let session_arc = self
            .rtp_sessions
            .get(dialog_id)
            .map(|entry| entry.value().session.clone())
            .ok_or_else(|| Error::session_not_found(dialog_id.as_str()))?;
        let session_guard = session_arc.lock().await;
        let transport = session_guard.transport();
        let udp_transport = transport
            .as_any()
            .downcast_ref::<rtp_core::transport::UdpRtpTransport>()
            .ok_or_else(|| {
                Error::config(
                    "require_secure_media: RTP session is not a UdpRtpTransport".to_string(),
                )
            })?;
        udp_transport.require_secure_media();
        Ok(())
    }

    /// Watch ClientHellos that reach a dialog's established DTLS association
    /// (the peer starting a new handshake on the same transport). `None`
    /// without a UDP transport.
    #[cfg(feature = "dtls-srtp")]
    pub async fn dtls_client_hello_watch(
        &self,
        dialog_id: &DialogId,
    ) -> Option<tokio::sync::watch::Receiver<u64>> {
        let transport = self.ice_transport(dialog_id).await?;
        let udp = transport
            .as_any()
            .downcast_ref::<rtp_core::transport::UdpRtpTransport>()?;
        Some(udp.subscribe_dtls_client_hello())
    }

    /// Run a real DTLS-SRTP handshake (RFC 5764) for a dialog's RTP session
    /// and install the resulting keys the same way [`Self::install_srtp_contexts`]
    /// installs SDES ones — this is the DTLS-SRTP equivalent of that call,
    /// sharing the same underlying `UdpRtpTransport::set_srtp_contexts`.
    ///
    /// Must be called after [`Self::start_media`], with `remote_addr` set to
    /// the peer's RTP address from its SDP answer/offer (the handshake runs
    /// over the same socket RTP/RTCP already use, demultiplexed by the
    /// first byte of each datagram — see `rvoip_rtp_core::transport::dtls_bridge`).
    /// `expected_remote_fingerprint_sha256` is the fingerprint authenticated
    /// by SIP/SDP. It is checked before any SRTP context is installed.
    #[cfg(feature = "dtls-srtp")]
    pub async fn run_dtls_handshake_and_install(
        &self,
        dialog_id: &DialogId,
        identity: rtp_core::dtls_srtp::DtlsIdentity,
        role: DtlsRole,
        remote_addr: std::net::SocketAddr,
        expected_remote_fingerprint_sha256: [u8; 32],
        srtp_profiles: Vec<rtp_core::dtls_srtp::SrtpProtectionProfile>,
        timeout: std::time::Duration,
    ) -> Result<rtp_core::dtls_srtp::DtlsSrtpHandshakeResult> {
        self.run_dtls_handshake_mode(
            dialog_id,
            identity,
            role,
            remote_addr,
            expected_remote_fingerprint_sha256,
            srtp_profiles,
            timeout,
            false,
        )
        .await
    }

    /// [`Self::run_dtls_handshake_and_install`] for a peer that starts a new
    /// handshake on an association whose keys are installed and working.
    /// On success the new keys replace them. On failure (a timeout, a wrong
    /// certificate) nothing changes: the installed keys keep carrying the
    /// call, the DTLS status returns to what it was, and the transport goes
    /// back to reporting new ClientHellos.
    #[cfg(feature = "dtls-srtp")]
    #[allow(clippy::too_many_arguments)]
    pub async fn run_dtls_rehandshake_and_install(
        &self,
        dialog_id: &DialogId,
        identity: rtp_core::dtls_srtp::DtlsIdentity,
        role: DtlsRole,
        remote_addr: std::net::SocketAddr,
        expected_remote_fingerprint_sha256: [u8; 32],
        srtp_profiles: Vec<rtp_core::dtls_srtp::SrtpProtectionProfile>,
        timeout: std::time::Duration,
    ) -> Result<rtp_core::dtls_srtp::DtlsSrtpHandshakeResult> {
        self.run_dtls_handshake_mode(
            dialog_id,
            identity,
            role,
            remote_addr,
            expected_remote_fingerprint_sha256,
            srtp_profiles,
            timeout,
            true,
        )
        .await
    }

    #[cfg(feature = "dtls-srtp")]
    async fn mark_dtls_established(&self, dialog_id: &DialogId) {
        if let Some(transport) = self.ice_transport(dialog_id).await {
            if let Some(udp) = transport
                .as_any()
                .downcast_ref::<rtp_core::transport::UdpRtpTransport>()
            {
                udp.mark_dtls_established();
            }
        }
    }

    #[cfg(feature = "dtls-srtp")]
    #[allow(clippy::too_many_arguments)]
    async fn run_dtls_handshake_mode(
        &self,
        dialog_id: &DialogId,
        identity: rtp_core::dtls_srtp::DtlsIdentity,
        role: DtlsRole,
        remote_addr: std::net::SocketAddr,
        expected_remote_fingerprint_sha256: [u8; 32],
        srtp_profiles: Vec<rtp_core::dtls_srtp::SrtpProtectionProfile>,
        timeout: std::time::Duration,
        rehandshake: bool,
    ) -> Result<rtp_core::dtls_srtp::DtlsSrtpHandshakeResult> {
        let lock = self
            .dtls_handshake_locks
            .entry(dialog_id.clone())
            .or_default()
            .clone();
        let _serialized = lock.lock().await;
        let role_name = match role {
            DtlsRole::Client => "client",
            DtlsRole::Server => "server",
        };
        let status = |state, failure| statistics::DtlsStatus {
            role: role_name,
            state,
            failure,
        };
        let previous = self
            .dtls_status
            .get(dialog_id)
            .map(|entry| entry.value().clone());
        self.dtls_status.insert(
            dialog_id.clone(),
            status(statistics::DtlsState::Handshaking, None),
        );
        let result = self
            .run_dtls_handshake_and_install_inner(
                dialog_id,
                identity,
                role,
                remote_addr,
                expected_remote_fingerprint_sha256,
                srtp_profiles,
                timeout,
            )
            .await;
        // A ClientHello from now on is a new handshake by the peer: after a
        // success, and after a failed re-handshake (the old keys still
        // carry the call).
        if result.is_ok() || rehandshake {
            self.mark_dtls_established(dialog_id).await;
        }
        // Only the dialog's current entry is updated: a stopped dialog's
        // side state is gone and must not be recreated.
        if let Some(mut entry) = self.dtls_status.get_mut(dialog_id) {
            *entry = match (&result, rehandshake, previous) {
                (Ok(_), _, _) => status(statistics::DtlsState::Connected, None),
                (Err(_), true, Some(previous)) => previous,
                (Err((failure, _)), _, _) => status(statistics::DtlsState::Failed, Some(*failure)),
            };
        }
        result.map_err(|(_, error)| error)
    }

    #[cfg(feature = "dtls-srtp")]
    #[allow(clippy::too_many_arguments)]
    async fn run_dtls_handshake_and_install_inner(
        &self,
        dialog_id: &DialogId,
        identity: rtp_core::dtls_srtp::DtlsIdentity,
        role: DtlsRole,
        remote_addr: std::net::SocketAddr,
        expected_remote_fingerprint_sha256: [u8; 32],
        srtp_profiles: Vec<rtp_core::dtls_srtp::SrtpProtectionProfile>,
        timeout: std::time::Duration,
    ) -> std::result::Result<
        rtp_core::dtls_srtp::DtlsSrtpHandshakeResult,
        (statistics::DtlsFailure, Error),
    > {
        use statistics::DtlsFailure;
        let setup = |error: Error| (DtlsFailure::Setup, error);
        let session_arc = self
            .rtp_sessions
            .get(dialog_id)
            .map(|r| r.value().session.clone())
            .ok_or_else(|| setup(Error::session_not_found(dialog_id.as_str())))?;

        let conn = {
            let session_guard = session_arc.lock().await;
            let transport = session_guard.transport();
            let udp_transport = transport
                .as_any()
                .downcast_ref::<rtp_core::transport::UdpRtpTransport>()
                .ok_or_else(|| {
                    setup(Error::config(
                        "run_dtls_handshake_and_install: RTP session is not a UdpRtpTransport"
                            .to_string(),
                    ))
                })?;
            // Do not overwrite an ICE-nominated remote address with the
            // SDP default. ICE retargets the RTP transport as soon as a pair
            // is nominated; DTLS must send its handshake replies to that same
            // nominated address or Chrome never sees ServerHello. Keep the
            // SDP address only as a fallback for non-ICE calls.
            if udp_transport.remote_rtp_addr().await.is_none() {
                udp_transport.set_remote_rtp_addr(remote_addr).await;
            }
            udp_transport
                .dtls_conn_adapter()
                .map_err(|e| setup(Error::config(format!("dtls_conn_adapter: {e}"))))?
        };

        let handshake = async {
            match role {
                DtlsRole::Client => {
                    rtp_core::dtls_srtp::handshake_client(conn, identity, srtp_profiles).await
                }
                DtlsRole::Server => {
                    rtp_core::dtls_srtp::handshake_server(conn, identity, srtp_profiles).await
                }
            }
        };

        let result = tokio::time::timeout(timeout, handshake)
            .await
            .map_err(|_| {
                (
                    DtlsFailure::Timeout,
                    Error::config("DTLS-SRTP handshake timed out".to_string()),
                )
            })?
            .map_err(|e| {
                (
                    match &e {
                        rtp_core::Error::CertificateValidationError(_) => {
                            DtlsFailure::FingerprintMismatch
                        }
                        _ => DtlsFailure::Handshake,
                    },
                    Error::config(format!("DTLS-SRTP handshake failed: {e}")),
                )
            })?;

        // Authenticate the peer certificate before deriving or installing any
        // media context. A mismatch leaves the already-latched transport with
        // no keys, so RTP/RTCP cannot fall through to plaintext.
        verify_dtls_fingerprint(
            result.remote_fingerprint_sha256,
            expected_remote_fingerprint_sha256,
        )
        .map_err(|error| (DtlsFailure::FingerprintMismatch, error))?;

        let (send_key, recv_key) = match role {
            DtlsRole::Client => (
                result.client_write_key.clone(),
                result.server_write_key.clone(),
            ),
            DtlsRole::Server => (
                result.server_write_key.clone(),
                result.client_write_key.clone(),
            ),
        };
        let send_ctx =
            rtp_core::srtp::SrtpContext::new(result.profile.clone(), send_key).map_err(|e| {
                setup(Error::config(format!(
                    "building DTLS-SRTP send context: {e}"
                )))
            })?;
        let recv_ctx =
            rtp_core::srtp::SrtpContext::new(result.profile.clone(), recv_key).map_err(|e| {
                setup(Error::config(format!(
                    "building DTLS-SRTP recv context: {e}"
                )))
            })?;

        self.install_srtp_contexts(dialog_id, send_ctx, recv_ctx)
            .await
            .map_err(setup)?;
        info!("Installed DTLS-SRTP contexts on dialog {}", dialog_id);

        Ok(result)
    }

    fn cleanup_per_dialog_side_state(&self, dialog_id: &DialogId) {
        self.media_directions.remove(dialog_id);
        self.advanced_processors.remove(dialog_id);
        self.audio_frame_callbacks.remove(dialog_id);
        self.dtmf_callbacks.remove(dialog_id);
        self.telephone_events.remove(dialog_id);
        self.comfort_noise_legs.remove(dialog_id);
        self.cn_gate_state.remove(dialog_id);
        self.codec_runtimes.remove(dialog_id);
        self.dtls_status.remove(dialog_id);
        self.dtls_handshake_locks.remove(dialog_id);

        let media_id = MediaSessionId::from_dialog(dialog_id);
        if let Some((_, session_id)) = self.media_to_session.remove(&media_id) {
            // A raw session identifier can be rebound to a newer media
            // generation before delayed cleanup of the old reverse entry is
            // observed. Remove the forward entry only when it still points at
            // the exact media id being stopped.
            self.session_to_media
                .remove_if(&session_id, |_, mapped| mapped == &media_id);
        }

        let stale_session_ids: Vec<String> = self
            .session_to_media
            .iter()
            .filter_map(|entry| {
                if entry.value() == &media_id {
                    Some(entry.key().clone())
                } else {
                    None
                }
            })
            .collect();
        for session_id in stale_session_ids {
            self.session_to_media
                .remove_if(&session_id, |_, mapped| mapped == &media_id);
        }
    }

    /// Stop media session for a dialog.
    ///
    /// Idempotent: repeated cleanup attempts still clear callbacks and side
    /// maps and then return `Ok(())`.
    pub async fn stop_media(&self, dialog_id: &DialogId) -> Result<()> {
        let stop_started = Instant::now();
        info!("Stopping media session for dialog: {}", dialog_id);

        // Close admission before releasing the partnership. Bridge installation
        // rechecks this session after taking the same registry lock as release.
        let session_info = match self.remove_session_and_bridge(dialog_id) {
            Some(info) => {
                #[cfg(feature = "memory-diagnostics")]
                rvoip_infra_common::memory_diagnostics::record_dropped(
                    "media_core.media_session_info",
                    std::mem::size_of::<MediaSessionInfo>(),
                );
                info
            }
            None => {
                self.cleanup_per_dialog_side_state(dialog_id);
                diagnostics::record_stop_media(stop_started.elapsed());
                debug!(
                    "Media session for dialog {} was already stopped; cleared side state",
                    dialog_id
                );
                return Ok(());
            }
        };

        // Stop and remove RTP session. Extract the wrapper out of the
        // shard, drop the guard, then close the underlying session
        // outside the map's locking territory.
        if let Some((_, mut rtp_wrapper)) = self.rtp_sessions.remove(dialog_id) {
            if let Some(transmitter) = rtp_wrapper.audio_transmitter.take() {
                transmitter.stop().await;
            }
            let mut rtp_session = rtp_wrapper.session.lock().await;
            let _ = rtp_session.close().await;
            info!("✅ Stopped RTP session for dialog: {}", dialog_id);
        }

        // Release port via the appropriate allocator
        if session_info.rtp_port.is_some() {
            let allocator = if let Some(ref port_alloc) = self.port_allocator {
                // Use our custom port allocator
                port_alloc.clone()
            } else {
                // Fall back to global allocator
                GlobalPortAllocator::instance().await
            };

            let dialog_session_id = format!("dialog_{}", dialog_id);
            let release_started = Instant::now();
            if let Err(e) = allocator.release_session(&dialog_session_id).await {
                warn!("Failed to release ports for dialog {}: {}", dialog_id, e);
            }
            diagnostics::record_port_release(release_started.elapsed());
        }

        self.cleanup_per_dialog_side_state(dialog_id);

        // Send event
        let _ = self.event_tx.send(MediaSessionEvent::SessionDestroyed {
            dialog_id: dialog_id.clone(),
            session_id: dialog_id.clone(),
        });

        diagnostics::record_stop_media(stop_started.elapsed());
        Ok(())
    }

    /// Close a dialog's separate RTCP socket and hand its port back to the
    /// allocator, once RTP/RTCP multiplexing makes it unnecessary. RTCP uses
    /// the RTP socket from then on. Returns whether a port was released;
    /// `false` when the session has none (already released, or started
    /// without [`RTCP_SEPARATE_PORT_PARAMETER`]).
    ///
    /// Call it only after multiplexing is committed: the port cannot be
    /// reserved again for this session, so a negotiation that may still roll
    /// back to a non-mux answer must keep it.
    pub async fn release_rtcp_port(&self, dialog_id: &DialogId) -> Result<bool> {
        let update_lock = self
            .rtp_sessions
            .get(dialog_id)
            .map(|entry| Arc::clone(&entry.value().update_lock))
            .ok_or_else(|| Error::session_not_found(dialog_id.as_str()))?;
        let _update_guard = update_lock.lock().await;
        let rtp_session_arc = self
            .rtp_sessions
            .get(dialog_id)
            .map(|entry| entry.value().session.clone())
            .ok_or_else(|| Error::session_not_found(dialog_id.as_str()))?;
        let released = rtp_session_arc.lock().await.release_rtcp_socket().await;
        let Some(released) = released else {
            return Ok(false);
        };
        if let Some(mut entry) = self.sessions.get_mut(dialog_id) {
            entry.value_mut().rtcp_port = None;
        }
        let allocator = if let Some(ref port_alloc) = self.port_allocator {
            port_alloc.clone()
        } else {
            GlobalPortAllocator::instance().await
        };
        let dialog_session_id = format!("dialog_{}", dialog_id);
        if !allocator
            .release_session_port(&dialog_session_id, released.ip(), released.port())
            .await
        {
            warn!(
                "RTCP port of dialog {} was not tracked by the allocator",
                dialog_id
            );
        }
        Ok(true)
    }

    /// Update media configuration (e.g., when remote address becomes known or codec changes during re-INVITE).
    ///
    /// Restructured for DashMap: each shard guard is acquired,
    /// mutated synchronously, and dropped before any `.await`. The
    /// actual RTP-session mutations happen on the per-session Arc
    /// after the map guards are released.
    pub async fn update_media(&self, dialog_id: DialogId, config: MediaConfig) -> Result<()> {
        info!("Updating media session for dialog: {}", dialog_id);

        let update_lock = self
            .rtp_sessions
            .get(&dialog_id)
            .map(|entry| Arc::clone(&entry.value().update_lock))
            .ok_or_else(|| Error::session_not_found(dialog_id.as_str()))?;
        let _update_guard = update_lock.lock().await;

        let old_config = self
            .sessions
            .get(&dialog_id)
            .map(|entry| entry.value().config.clone())
            .ok_or_else(|| Error::session_not_found(dialog_id.as_str()))?;
        let old_runtime = self
            .codec_runtimes
            .get(&dialog_id)
            .map(|entry| entry.value().clone())
            .ok_or_else(|| Error::session_not_found(dialog_id.as_str()))?;

        // A live bridge's framing guard ran once, when the bridge was made.
        // Re-check it here, before anything is mutated, so a re-INVITE that
        // would leave the bridge relaying a framing the far end cannot parse
        // is refused with the previous generation intact.
        self.revalidate_bridge_format(&dialog_id, &config)
            .map_err(|error| Error::config(error.to_string()))?;

        // Build replacement codec state before changing the RTP session or
        // published configuration. Any unsupported codec or invalid shape
        // leaves the preceding stable generation untouched.
        let new_format = codec_runtime::resolve_codec(&config)?;
        let codec_changed = old_runtime.format != new_format;
        let replacement_runtime = if codec_changed {
            Some(Arc::new(codec_runtime::DialogCodecRuntime::new(
                new_format.clone(),
            )?))
        } else {
            None
        };
        let remote_changed = config.remote_addr != old_config.remote_addr;
        let rtcp_mux_changed = config.rtcp_mux() != old_config.rtcp_mux();
        let remote_rtcp_changed = config.remote_rtcp_addr() != old_config.remote_rtcp_addr();
        let rtcp_xr_changed = config.rtcp_xr() != old_config.rtcp_xr();
        let rtcp_reduced_minimum_changed =
            config.rtcp_reduced_minimum() != old_config.rtcp_reduced_minimum();

        let rtp_session_arc = self
            .rtp_sessions
            .get(&dialog_id)
            .map(|entry| entry.value().session.clone())
            .ok_or_else(|| Error::session_not_found(dialog_id.as_str()))?;

        // A generated-audio task owns one codec generation. Stop it only
        // after the replacement runtime has been validated, then rebuild it
        // against the new generation before publishing the update.
        let transmitter_to_replace = if codec_changed {
            self.rtp_sessions.get_mut(&dialog_id).and_then(|mut entry| {
                entry
                    .value_mut()
                    .audio_transmitter
                    .take()
                    .map(|transmitter| {
                        let config = transmitter.replacement_config();
                        (transmitter, config)
                    })
            })
        } else {
            None
        };
        let replacement_transmitter_config = transmitter_to_replace
            .as_ref()
            .map(|(_, config)| config.clone());
        if let Some((transmitter, _)) = transmitter_to_replace {
            transmitter.stop().await;
        }

        {
            let mut rtp_session = rtp_session_arc.lock().await;
            // Before the peer address: a non-mux peer must never see a report.
            if rtcp_mux_changed {
                rtp_session.set_rtcp_mux(config.rtcp_mux());
            }
            if remote_rtcp_changed {
                rtp_session.set_remote_rtcp_addr(config.remote_rtcp_addr());
            }
            if rtcp_xr_changed {
                rtp_session.set_rtcp_xr_enabled(config.rtcp_xr());
            }
            if rtcp_reduced_minimum_changed {
                rtp_session.set_rtcp_reduced_minimum(config.rtcp_reduced_minimum());
            }
            if let Some(remote_addr) = config.remote_addr.filter(|_| remote_changed) {
                rtp_session.set_remote_addr(remote_addr).await;
            }
            if codec_changed {
                rtp_session.set_payload_type(new_format.payload_type);
                rtp_session.set_clock_rate(new_format.clock_rate);
            }
        }

        // Commit the externally visible generation only after all validation
        // and lower-layer application succeeds.
        if let Some(runtime) = replacement_runtime.as_ref() {
            self.codec_runtimes
                .insert(dialog_id.clone(), Arc::clone(runtime));
        }
        if let Some(mut entry) = self.rtp_sessions.get_mut(&dialog_id) {
            entry.value_mut().remote_addr = config.remote_addr;
        } else {
            return Err(Error::session_not_found(dialog_id.as_str()));
        }
        if let Some(mut entry) = self.sessions.get_mut(&dialog_id) {
            entry.value_mut().config = config.clone();
        } else {
            return Err(Error::session_not_found(dialog_id.as_str()));
        }

        if let (Some(transmitter_config), Some(runtime)) =
            (replacement_transmitter_config, replacement_runtime)
        {
            let mut replacement = audio_generation::AudioTransmitter::new_with_config(
                Arc::clone(&rtp_session_arc),
                transmitter_config,
                runtime,
            );
            replacement.start().await;
            if let Some(mut entry) = self.rtp_sessions.get_mut(&dialog_id) {
                entry.value_mut().audio_transmitter = Some(replacement);
            } else {
                return Err(Error::session_not_found(dialog_id.as_str()));
            }
        }

        if let Some(remote_addr) = config.remote_addr.filter(|_| remote_changed) {
            let _ = self.event_tx.send(MediaSessionEvent::RemoteAddressUpdated {
                dialog_id: dialog_id.clone(),
                remote_addr,
            });
        }
        if codec_changed {
            info!(
                "🔄 Codec changed for dialog {}: {} (PT {}, {}Hz) -> {} (PT {}, {}Hz)",
                dialog_id,
                old_runtime.format.name,
                old_runtime.format.payload_type,
                old_runtime.format.clock_rate,
                new_format.name,
                new_format.payload_type,
                new_format.clock_rate
            );
            let _ = self.event_tx.send(MediaSessionEvent::CodecChanged {
                dialog_id: dialog_id.clone(),
                old_codec: old_config.preferred_codec.clone(),
                new_codec: config.preferred_codec.clone(),
                new_payload_type: new_format.payload_type,
                new_clock_rate: new_format.clock_rate,
            });
        }

        if remote_changed || codec_changed || config != old_config {
            info!(
                "✅ Media session successfully updated for dialog: {}",
                dialog_id
            );
        } else {
            debug!("No RTP session updates needed for dialog: {}", dialog_id);
        }

        Ok(())
    }

    /// Get information about a media session
    pub async fn get_session_info(&self, dialog_id: &DialogId) -> Option<MediaSessionInfo> {
        // Clone the MediaSessionInfo out of the shard, drop the
        // guard, then enrich with stats (an async call that may
        // re-touch other maps).
        let mut info = self.sessions.get(dialog_id).map(|r| r.value().clone())?;
        info.rtp_stats = self.get_rtp_statistics(dialog_id).await;
        info.stats_updated_at = Some(Instant::now());
        Some(info)
    }

    /// Get all active sessions
    pub async fn get_all_sessions(&self) -> Vec<MediaSessionInfo> {
        self.sessions.iter().map(|r| r.value().clone()).collect()
    }

    // REMOVED: Channel-based communication - use GlobalEventCoordinator instead
    // pub async fn take_event_receiver(&self) -> Option<mpsc::UnboundedReceiver<MediaSessionEvent>> {
    //     let mut event_rx = self.event_rx.write().await;
    //     event_rx.take()
    // }

    /// Set audio frame callback for a dialog
    pub async fn set_audio_frame_callback(
        &self,
        dialog_id: DialogId,
        sender: mpsc::Sender<AudioFrame>,
    ) -> Result<()> {
        self.audio_frame_callbacks.insert(dialog_id.clone(), sender);
        info!("🔊 Set audio frame callback for dialog: {}", dialog_id);
        Ok(())
    }

    /// Remove audio frame callback for a dialog
    pub async fn remove_audio_frame_callback(&self, dialog_id: &DialogId) -> Result<()> {
        if self.audio_frame_callbacks.remove(dialog_id).is_some() {
            debug!("🔇 Removed audio frame callback for dialog: {}", dialog_id);
        }
        Ok(())
    }

    /// Set RFC 4733 DTMF callback for a dialog. The callback fires once
    /// per digit (on the first observed `E=1` frame), so session-core
    /// can surface `Event::DtmfReceived` without dedup logic.
    pub async fn set_dtmf_callback(
        &self,
        dialog_id: DialogId,
        sender: mpsc::Sender<DtmfNotification>,
    ) -> Result<()> {
        self.dtmf_callbacks.insert(dialog_id.clone(), sender);
        info!("☎️  Set DTMF callback for dialog: {}", dialog_id);
        Ok(())
    }

    /// Remove RFC 4733 DTMF callback for a dialog.
    pub async fn remove_dtmf_callback(&self, dialog_id: &DialogId) -> Result<()> {
        if self.dtmf_callbacks.remove(dialog_id).is_some() {
            debug!("☎️  Removed DTMF callback for dialog: {}", dialog_id);
        }
        Ok(())
    }

    /// Send audio frame to session-core for a dialog. Extract the
    /// sender out of the DashMap shard and drop the guard before
    /// awaiting the send — `mpsc::Sender::send` is async and we don't
    /// want to hold a shard guard across it.
    pub async fn send_audio_frame(&self, dialog_id: &DialogId, frame: AudioFrame) -> Result<()> {
        let sender = self
            .audio_frame_callbacks
            .get(dialog_id)
            .map(|r| r.value().clone());
        if let Some(sender) = sender {
            if let Err(e) = sender.send(frame).await {
                warn!(
                    "Failed to send audio frame to session-core for dialog {}: {}",
                    dialog_id, e
                );
                return Err(Error::config(format!("Failed to send audio frame: {}", e)));
            }
            debug!(
                "📤 Sent audio frame to session-core for dialog: {}",
                dialog_id
            );
        }
        Ok(())
    }

    /// Set how long a leg may send no RTP before a keepalive packet goes out
    /// (RFC 6263); `None` turns keepalives off. Applies from each session's
    /// next check. Default [`DEFAULT_RTP_KEEPALIVE_INTERVAL`].
    pub fn set_rtp_keepalive_interval(&self, interval: Option<Duration>) {
        self.rtp_keepalive_interval_ms.store(
            interval.map_or(0, |interval| interval.as_millis().max(1) as u64),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// M8: keep the media path's NAT bindings and the peer's latch alive
    /// while this side has nothing to send (it only listens, or the call is
    /// held). RFC 6263 §4.6: an RTP packet with no payload on a payload type
    /// that is not negotiated, which receivers discard. It is part of the
    /// leg's one outgoing stream (its sequence numbers continue). Legs under
    /// ICE are left alone: their connectivity checks keep the path open.
    fn spawn_rtp_keepalive(&self, session: std::sync::Weak<tokio::sync::Mutex<RtpSession>>) {
        let interval_ms = self.rtp_keepalive_interval_ms.clone();
        tokio::spawn(async move {
            let mut sent_at_last_check: Option<u64> = None;
            loop {
                let interval = interval_ms.load(std::sync::atomic::Ordering::Relaxed);
                let wait = if interval == 0 {
                    DEFAULT_RTP_KEEPALIVE_INTERVAL
                } else {
                    Duration::from_millis(interval)
                };
                tokio::time::sleep(wait).await;
                let Some(session) = session.upgrade() else {
                    return;
                };
                if interval == 0 {
                    sent_at_last_check = None;
                    continue;
                }
                let session = session.lock().await;
                let sent = session.get_stats().packets_sent;
                if sent_at_last_check != Some(sent) {
                    sent_at_last_check = Some(sent);
                    continue;
                }
                let transport = session.transport();
                let under_ice = transport
                    .as_any()
                    .downcast_ref::<rtp_core::transport::UdpRtpTransport>()
                    .is_some_and(|udp| udp.ice_selected_rtp_addr().is_some());
                if !under_ice {
                    // No destination yet, or no SRTP keys yet: nothing to
                    // keep alive.
                    let _ = session
                        .send_packet_with_pt(
                            session.current_timestamp(),
                            bytes::Bytes::new(),
                            false,
                            RTP_KEEPALIVE_PAYLOAD_TYPE,
                        )
                        .await;
                }
                sent_at_last_check = Some(session.get_stats().packets_sent);
            }
        });
    }

    /// Spawn a task to handle RTP events and decode audio
    fn spawn_rtp_event_handler(
        &self,
        dialog_id: DialogId,
        mut rtp_events: tokio::sync::broadcast::Receiver<rtp_core::session::RtpSessionEvent>,
        _expected_payload_type: u8,
    ) {
        let audio_frame_callbacks = self.audio_frame_callbacks.clone();
        let transcode_inputs = self.transcode_inputs.clone();
        let dtmf_callbacks = self.dtmf_callbacks.clone();
        let telephone_events = self.telephone_events.clone();
        let codec_runtimes = self.codec_runtimes.clone();
        let media_directions = self.media_directions.clone();

        // RFC 4733 §2.5.1.3 retransmit dedup formerly lived here as a
        // `(ssrc, rtp_timestamp)` seen-set. Sprint 2.5 P4 moved it
        // down to `rtp-core::transport::udp::UdpRtpTransport` (keyed
        // by `(peer_addr, ssrc, ts)`) so this handler now sees one
        // logical digit per tone — the upstream layer collapses the
        // three E=1 retransmits before they are even decoded into a
        // typed `DtmfEvent`.

        let skip_audio_frame_delivery = perf_skip_audio_frame_delivery();
        let collect_audio_quality = diagnostics::audio_quality_enabled();

        spawn_memory_tracked("media_core.rtp_event_handler_task", async move {
            info!("🎧 Started RTP event handler for dialog: {}", dialog_id);
            let mut rtp_count = 0u64;
            let mut last_sequence_number: Option<u16> = None;
            let mut last_rtp_timestamp: Option<u32> = None;
            let mut last_rtp_arrival: Option<Instant> = None;
            let mut jitter_ns = 0.0_f64;
            let mut rtp_playout = RtpPlayoutBuffer::new();
            let mut source_timeline = source_timeline::SourceTimeline::default();
            let mut receive_codec: Option<Arc<codec_runtime::DialogCodecRuntime>> = None;
            let mut metrics_ssrc = None;
            let mut decoded_playout = DecodedPlayoutQueue::new();
            let mut delivery_state = RtpDeliveryState::default();
            let mut playout_tick = tokio::time::interval(Duration::from_millis(5));
            playout_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            'events: loop {
                let received = tokio::select! {
                    event = rtp_events.recv() => Some(event),
                    _ = playout_tick.tick() => None,
                };
                if received.is_none() {
                    let now = Instant::now();
                    let items = rtp_playout.tick(now);
                    if !items.is_empty() {
                        // Buffered packets retain the generation that admitted
                        // them, even when a re-INVITE precedes this timer.
                        if let Some(codec_runtime) = receive_codec.as_ref() {
                            if enqueue_rtp_playout_items(
                                items,
                                codec_runtime,
                                &dialog_id,
                                &mut decoded_playout,
                                &mut source_timeline,
                                now,
                            )
                            .await
                            {
                                break 'events;
                            }
                        }
                    }
                    deliver_due_audio_frame(
                        now,
                        &mut decoded_playout,
                        &dialog_id,
                        &media_directions,
                        &audio_frame_callbacks,
                        &transcode_inputs,
                        collect_audio_quality,
                        skip_audio_frame_delivery,
                        &mut delivery_state,
                    );
                    continue;
                }
                match received.expect("received event checked above") {
                    Ok(event) => {
                        match event {
                            rtp_core::session::RtpSessionEvent::PacketReceived(packet) => {
                                rtp_count += 1;
                                let packet_arrival = collect_audio_quality.then(Instant::now);
                                let Some(codec_runtime) = codec_runtimes
                                    .get(&dialog_id)
                                    .map(|entry| entry.value().clone())
                                else {
                                    debug!("No codec runtime for dialog {}", dialog_id);
                                    continue;
                                };
                                if packet.header.payload_type != codec_runtime.format.payload_type {
                                    debug!(
                                        "Ignoring unnegotiated payload type {} for dialog {} (expected {})",
                                        packet.header.payload_type,
                                        dialog_id,
                                        codec_runtime.format.payload_type
                                    );
                                    // A delayed audio packet from an earlier negotiation
                                    // must never become raw audio on the other leg.
                                    // M5: a telephone-event on the leg's negotiated
                                    // payload type never gets here (the transport
                                    // hands it up as a typed event). A packet on
                                    // 101 when the leg agreed another mapping, or
                                    // none, is not an event and is not forwarded.
                                    let non_audio = packet.header.payload_type
                                        == crate::codec::audio::payload_type::COMFORT_NOISE;
                                    // Telephone-event and comfort-noise packets share
                                    // the audio SSRC's sequence space. The reorder
                                    // window must step over them, or it waits for
                                    // their sequence numbers and then conceals each
                                    // as lost audio at the next audio timestamp.
                                    // The same holds for any other packet that is
                                    // not this leg's audio, such as an RFC 6263
                                    // keepalive on an unnegotiated payload type.
                                    if skip_non_audio_sequence(
                                        &mut rtp_playout,
                                        packet.header.ssrc,
                                        packet.header.sequence_number,
                                        receive_codec.as_ref(),
                                        &dialog_id,
                                        &mut decoded_playout,
                                        &mut source_timeline,
                                    )
                                    .await
                                    {
                                        break 'events;
                                    }
                                    if non_audio && receives_audio(&media_directions, &dialog_id) {
                                        if let Some(input) = transcode_inputs.get(&dialog_id) {
                                            let _ =
                                                input.try_send(TranscodeInput::Auxiliary(packet));
                                        }
                                    }
                                    continue;
                                }

                                if receive_codec
                                    .as_ref()
                                    .is_some_and(|previous| !Arc::ptr_eq(previous, &codec_runtime))
                                {
                                    // Packets buffered under the previous codec
                                    // cannot be decoded by this one. Frames already
                                    // decoded are valid audio and still play.
                                    decoded_playout.source_epoch =
                                        decoded_playout.source_epoch.wrapping_add(1);
                                    source_timeline = source_timeline::SourceTimeline::default();
                                    rtp_playout = RtpPlayoutBuffer::new();
                                    metrics_ssrc = None;
                                }
                                receive_codec = Some(Arc::clone(&codec_runtime));
                                let arrived_at = Instant::now();
                                if !source_timeline.should_buffer(
                                    packet.header.ssrc,
                                    packet.header.sequence_number,
                                    packet.header.timestamp,
                                    arrived_at,
                                    codec_runtime.format.clock_rate,
                                ) {
                                    continue;
                                }
                                if metrics_ssrc != Some(packet.header.ssrc) {
                                    last_sequence_number = None;
                                    last_rtp_timestamp = None;
                                    last_rtp_arrival = None;
                                    jitter_ns = 0.0;
                                    metrics_ssrc = Some(packet.header.ssrc);
                                }

                                if rtp_count % 10 == 0
                                    || rtp_count == 100
                                    || rtp_count == 101
                                    || rtp_count > 100 && rtp_count < 110
                                {
                                    trace!(
                                        "📦 Received RTP packet #{} for dialog {}: PT={}, seq={}, ts={}, payload_size={}",
                                        rtp_count,
                                        dialog_id,
                                        packet.header.payload_type,
                                        packet.header.sequence_number,
                                        packet.header.timestamp,
                                        packet.payload.len()
                                    );
                                }

                                if let Some(arrival) = packet_arrival {
                                    let sequence_gap_packets =
                                        if let Some(previous) = last_sequence_number {
                                            let expected = previous.wrapping_add(1);
                                            if packet.header.sequence_number == expected {
                                                0
                                            } else {
                                                let gap = packet
                                                    .header
                                                    .sequence_number
                                                    .wrapping_sub(expected);
                                                if gap < 32_768 {
                                                    u64::from(gap)
                                                } else {
                                                    0
                                                }
                                            }
                                        } else {
                                            0
                                        };

                                    let interarrival_gap = last_rtp_arrival
                                        .map(|previous| arrival.duration_since(previous));
                                    if let (Some(previous_arrival), Some(previous_timestamp)) =
                                        (last_rtp_arrival, last_rtp_timestamp)
                                    {
                                        let arrival_delta =
                                            arrival.duration_since(previous_arrival).as_nanos()
                                                as f64;
                                        let rtp_delta_samples = packet
                                            .header
                                            .timestamp
                                            .wrapping_sub(previous_timestamp)
                                            as f64;
                                        let rtp_delta_ns = rtp_delta_samples * 1_000_000_000_f64
                                            / f64::from(codec_runtime.format.clock_rate);
                                        let transit_delta = (arrival_delta - rtp_delta_ns).abs();
                                        jitter_ns += (transit_delta - jitter_ns) / 16.0;
                                    }

                                    diagnostics::record_audio_rx_packet(
                                        sequence_gap_packets,
                                        interarrival_gap,
                                        Some(std::time::Duration::from_nanos(
                                            jitter_ns.max(0.0).min(u64::MAX as f64) as u64,
                                        )),
                                    );
                                    last_sequence_number = Some(packet.header.sequence_number);
                                    last_rtp_timestamp = Some(packet.header.timestamp);
                                    last_rtp_arrival = Some(arrival);
                                }

                                let playout_items = rtp_playout.push(packet, arrived_at);
                                if enqueue_rtp_playout_items(
                                    playout_items,
                                    &codec_runtime,
                                    &dialog_id,
                                    &mut decoded_playout,
                                    &mut source_timeline,
                                    arrived_at,
                                )
                                .await
                                {
                                    break 'events;
                                }
                                // A frame that is already due leaves on arrival
                                // rather than waiting up to one playout tick.
                                // The first frame of a stream is due the moment
                                // it is queued, so this keeps first-frame
                                // latency at the pre-pacing sub-millisecond
                                // level; later frames still pace on the tick.
                                deliver_due_audio_frame(
                                    arrived_at,
                                    &mut decoded_playout,
                                    &dialog_id,
                                    &media_directions,
                                    &audio_frame_callbacks,
                                    &transcode_inputs,
                                    collect_audio_quality,
                                    skip_audio_frame_delivery,
                                    &mut delivery_state,
                                );
                            }
                            rtp_core::session::RtpSessionEvent::NewStreamDetected {
                                ssrc, ..
                            } => {
                                info!(
                                    "🎵 New RTP stream detected for dialog {}: SSRC={:08x}",
                                    dialog_id, ssrc
                                );
                            }
                            rtp_core::session::RtpSessionEvent::DtmfRetransmit {
                                sequence_number,
                                ssrc,
                                ..
                            } => {
                                if skip_non_audio_sequence(
                                    &mut rtp_playout,
                                    ssrc,
                                    sequence_number,
                                    receive_codec.as_ref(),
                                    &dialog_id,
                                    &mut decoded_playout,
                                    &mut source_timeline,
                                )
                                .await
                                {
                                    break 'events;
                                }
                            }
                            rtp_core::session::RtpSessionEvent::DtmfReceived {
                                event,
                                end_of_event,
                                duration,
                                ssrc: dtmf_ssrc,
                                sequence_number,
                                ..
                            } => {
                                // Telephone-event packets share the audio
                                // stream's sequence space and do not
                                // advance its clock. Step the reorder
                                // window over every frame (start,
                                // continuation and end), or it waits for
                                // the sequence number and then conceals it
                                // as lost audio at the next audio
                                // packet's timestamp.
                                if skip_non_audio_sequence(
                                    &mut rtp_playout,
                                    dtmf_ssrc,
                                    sequence_number,
                                    receive_codec.as_ref(),
                                    &dialog_id,
                                    &mut decoded_playout,
                                    &mut source_timeline,
                                )
                                .await
                                {
                                    break 'events;
                                }
                                // Dedup is upstream now (Sprint 2.5 P4 —
                                // moved to UDP transport). We still gate
                                // on `end_of_event` because the sender
                                // emits start (E=0) + continuations
                                // (E=0) + 3× end (E=1); only the first
                                // E=1 reaches us, marking the tone
                                // boundary at which we fire the
                                // callback.
                                if !end_of_event {
                                    continue;
                                }
                                let digit = match event {
                                    0..=9 => (b'0' + event) as char,
                                    10 => '*',
                                    11 => '#',
                                    12..=15 => (b'A' + (event - 12)) as char,
                                    _ => '?',
                                };
                                // M5: the duration field counts in the
                                // clock of the leg's telephone-event
                                // mapping (8 kHz next to G.711, 48 kHz
                                // next to Opus).
                                let duration_ms = telephone_events
                                    .get(&dialog_id)
                                    .map_or_else(
                                        || Some(Default::default()),
                                        |entry| *entry.value(),
                                    )
                                    .unwrap_or_default()
                                    .duration_ms(duration);
                                let notification = DtmfNotification {
                                    digit,
                                    duration_ms,
                                    ssrc: dtmf_ssrc,
                                };
                                let sender =
                                    dtmf_callbacks.get(&dialog_id).map(|r| r.value().clone());
                                if let Some(sender) = sender {
                                    match sender.try_send(notification) {
                                        // The digit itself is never logged: digits
                                        // are PINs and card numbers.
                                        Ok(_) => debug!(
                                            "Delivered a DTMF digit (duration={}ms) for dialog {}",
                                            duration_ms, dialog_id
                                        ),
                                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                            warn!(
                                                "DTMF callback buffer full for dialog {}; dropping a digit",
                                                dialog_id
                                            );
                                        }
                                        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                                            debug!(
                                                "DTMF callback channel closed for dialog {}; '{}' dropped",
                                                dialog_id, digit
                                            );
                                        }
                                    }
                                } else {
                                    debug!(
                                        "No DTMF callback registered for dialog {}; '{}' dropped",
                                        dialog_id, digit
                                    );
                                }
                            }
                            _ => {
                                // Other events we don't need to handle
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        error!(
                            "❌ RTP event handler lagged {} events for dialog {} - PACKET LOSS!",
                            n, dialog_id
                        );
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        info!(
                            "RTP event channel closed for dialog {}, stopping handler",
                            dialog_id
                        );
                        break;
                    }
                }
            }

            info!("🛑 RTP event handler stopped for dialog: {}", dialog_id);
        });
    }
}

impl Default for MediaSessionController {
    fn default() -> Self {
        Self::new()
    }
}

// Implementation modules are in separate files
