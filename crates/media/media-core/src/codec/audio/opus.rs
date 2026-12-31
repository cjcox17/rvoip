//! Opus audio codec adapter.
//!
//! The actual encoder and decoder live in `rvoip-codec-core`. This module only
//! converts between media-core frames and codec-core's PCM-oriented API.

use super::common::{AudioCodec, CodecInfo};
use crate::error::{CodecError, Result};
use crate::types::{AudioFrame, SampleRate};
#[cfg(feature = "opus")]
use codec_core::codecs::opus::OpusCodec as CodecCoreOpus;
#[cfg(feature = "opus")]
use codec_core::types::{
    AudioCodec as CodecCoreAudioCodec, CodecConfig as CodecCoreConfig, CodecType as CodecCoreType,
    OpusApplication as CodecCoreApplication, SampleRate as CodecCoreSampleRate,
};
#[cfg(feature = "opus")]
use tracing::debug;

/// Opus codec configuration.
#[derive(Debug, Clone)]
pub struct OpusConfig {
    /// Target bitrate (6000-510000 bps).
    pub bitrate: u32,
    /// Encoding complexity (0-10, higher is better quality/more CPU).
    pub complexity: u32,
    /// Use variable bitrate.
    pub vbr: bool,
    /// Application type.
    pub application: OpusApplication,
    /// Frame size in milliseconds (2.5, 5, 10, 20, 40, or 60).
    pub frame_size_ms: f32,
}

/// Opus application types.
#[derive(Debug, Clone, Copy)]
pub enum OpusApplication {
    /// Voice over IP.
    Voip,
    /// General audio streaming.
    Audio,
}

impl Default for OpusConfig {
    fn default() -> Self {
        Self {
            bitrate: 64_000,
            complexity: 5,
            vbr: true,
            application: OpusApplication::Voip,
            frame_size_ms: 20.0,
        }
    }
}

/// What the receiver of an Opus stream asked for in its `a=fmtp`
/// (RFC 7587 section 6.1). The sender's encoder follows it; the RTP mapping
/// stays `opus/48000/2` either way (section 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OpusPeerParameters {
    /// `stereo=1`: the receiver prefers stereo. Absent or `0`, it prefers
    /// mono and the encoder codes one channel.
    pub stereo: bool,
    /// `maxaveragebitrate`: the most the receiver wants, in bits per second.
    pub max_average_bitrate: Option<u32>,
    /// `useinbandfec=1`: the receiver can use in-band FEC.
    pub use_inband_fec: bool,
    /// `usedtx=1`: the receiver prefers discontinuous transmission.
    pub use_dtx: bool,
    /// `maxplaybackrate`: the highest sample rate the receiver plays.
    pub max_playback_rate: Option<u32>,
}

impl OpusPeerParameters {
    /// Expected loss the encoder sizes in-band FEC for when the receiver
    /// asked for FEC: libopus adds none at zero.
    pub const FEC_PACKET_LOSS_PERCENT: u8 = 5;

    /// Read the receiver's parameters from the value of its `a=fmtp` line
    /// (`minptime=10;useinbandfec=1`). No line is every default: mono, no
    /// FEC, no DTX, no limits. Unknown parameters and values that do not
    /// parse are ignored.
    #[must_use]
    pub fn from_fmtp(fmtp: Option<&str>) -> Self {
        let mut parameters = Self::default();
        for part in fmtp.unwrap_or_default().split(';') {
            let Some((name, value)) = part.split_once('=') else {
                continue;
            };
            let value = value.trim();
            let flag = value == "1";
            match name.trim().to_ascii_lowercase().as_str() {
                "stereo" => parameters.stereo = flag,
                "useinbandfec" => parameters.use_inband_fec = flag,
                "usedtx" => parameters.use_dtx = flag,
                "maxaveragebitrate" => parameters.max_average_bitrate = value.parse().ok(),
                "maxplaybackrate" => parameters.max_playback_rate = value.parse().ok(),
                _ => {}
            }
        }
        parameters
    }
}

/// Media-core adapter for codec-core's real libopus implementation.
pub struct OpusCodec {
    config: OpusConfig,
    sample_rate: u32,
    channels: u8,
    #[cfg(feature = "opus")]
    frame_size: usize,
    #[cfg(feature = "opus")]
    inner: CodecCoreOpus,
}

impl OpusCodec {
    /// Create a new Opus codec.
    ///
    /// Construction fails when the `opus` feature is disabled. This prevents
    /// callers from mistaking a placeholder object for a working codec.
    pub fn new(sample_rate: SampleRate, channels: u8, config: OpusConfig) -> Result<Self> {
        Self::build(sample_rate, channels, config, None)
    }

    /// Create an Opus codec whose encoder follows what the receiver asked
    /// for in its `a=fmtp`: one coded channel unless it said `stereo=1`,
    /// no more than its `maxaveragebitrate`, FEC and DTX as it said, and no
    /// audio above its `maxplaybackrate`. `channels` is still the input and
    /// output shape (two for `opus/48000/2`); a mono encoder mixes it down.
    pub fn for_peer(
        sample_rate: SampleRate,
        channels: u8,
        config: OpusConfig,
        peer: &OpusPeerParameters,
    ) -> Result<Self> {
        Self::build(sample_rate, channels, config, Some(peer))
    }

    /// What the libopus encoder is set to.
    #[cfg(feature = "opus")]
    pub fn encoder_state(&mut self) -> Result<codec_core::codecs::opus::OpusEncoderState> {
        self.inner.encoder_state().map_err(|error| {
            CodecError::InitializationFailed {
                reason: format!("codec-core Opus encoder query failed: {error}"),
            }
            .into()
        })
    }

    fn build(
        sample_rate: SampleRate,
        channels: u8,
        mut config: OpusConfig,
        peer: Option<&OpusPeerParameters>,
    ) -> Result<Self> {
        if let Some(limit) = peer.and_then(|peer| peer.max_average_bitrate) {
            config.bitrate = config.bitrate.min(limit.max(6_000));
        }
        let sample_rate_hz = sample_rate.as_hz();
        if channels == 0 || channels > 2 {
            return Err(CodecError::InvalidParameters {
                details: format!("Invalid Opus channel count: {channels}"),
            }
            .into());
        }
        if !matches!(sample_rate_hz, 8_000 | 12_000 | 16_000 | 24_000 | 48_000) {
            return Err(CodecError::InvalidParameters {
                details: format!("Invalid Opus sample rate: {sample_rate_hz}"),
            }
            .into());
        }
        if !(6_000..=510_000).contains(&config.bitrate) {
            return Err(CodecError::InvalidParameters {
                details: format!("Invalid Opus bitrate: {}", config.bitrate),
            }
            .into());
        }
        if config.complexity > 10 {
            return Err(CodecError::InvalidParameters {
                details: format!("Invalid Opus complexity: {}", config.complexity),
            }
            .into());
        }
        if !matches!(config.frame_size_ms, 2.5 | 5.0 | 10.0 | 20.0 | 40.0 | 60.0) {
            return Err(CodecError::InvalidParameters {
                details: format!("Invalid Opus frame duration: {}ms", config.frame_size_ms),
            }
            .into());
        }

        #[cfg(not(feature = "opus"))]
        {
            let _ = (sample_rate_hz, channels, config, peer);
            return Err(CodecError::UnsupportedCodec {
                name: "Opus (enable the `opus` feature)".to_string(),
            }
            .into());
        }

        #[cfg(feature = "opus")]
        {
            let core_sample_rate = CodecCoreSampleRate::from_hz(sample_rate_hz);
            let core_application = match config.application {
                OpusApplication::Voip => CodecCoreApplication::Voip,
                OpusApplication::Audio => CodecCoreApplication::Audio,
            };
            let mut core_config = CodecCoreConfig::new(CodecCoreType::Opus)
                .with_sample_rate(core_sample_rate)
                .with_channels(channels)
                .with_bitrate(config.bitrate)
                .with_frame_size_ms(config.frame_size_ms)
                .with_opus_application(core_application)
                .with_opus_vbr(config.vbr)
                .with_opus_complexity(config.complexity as u8);
            core_config.parameters.opus.bitrate = config.bitrate;
            if let Some(peer) = peer {
                core_config.parameters.opus.force_mono = !peer.stereo;
                core_config.parameters.opus.dtx = peer.use_dtx;
                core_config.parameters.opus.inband_fec = peer.use_inband_fec;
                if peer.use_inband_fec {
                    core_config.parameters.opus.packet_loss_perc =
                        OpusPeerParameters::FEC_PACKET_LOSS_PERCENT;
                }
            }

            let mut inner = CodecCoreOpus::new(core_config).map_err(|error| {
                CodecError::InitializationFailed {
                    reason: format!("codec-core Opus initialization failed: {error}"),
                }
            })?;
            if let Some(rate) = peer.and_then(|peer| peer.max_playback_rate) {
                inner.set_max_playback_rate(rate).map_err(|error| {
                    CodecError::InitializationFailed {
                        reason: format!("codec-core Opus bandwidth limit failed: {error}"),
                    }
                })?;
            }
            let frame_size = (sample_rate_hz as f32 * config.frame_size_ms / 1_000.0) as usize
                * usize::from(channels);

            debug!(
                "Creating codec-core Opus adapter: {}Hz, {}ch, {}ms frames",
                sample_rate_hz, channels, config.frame_size_ms
            );
            Ok(Self {
                config,
                sample_rate: sample_rate_hz,
                channels,
                frame_size,
                inner,
            })
        }
    }
}

impl AudioCodec for OpusCodec {
    fn encode(&mut self, audio_frame: &AudioFrame) -> Result<Vec<u8>> {
        #[cfg(not(feature = "opus"))]
        {
            let _ = audio_frame;
            Err(CodecError::UnsupportedCodec {
                name: "Opus (enable the `opus` feature)".to_string(),
            }
            .into())
        }

        #[cfg(feature = "opus")]
        {
            if audio_frame.sample_rate != self.sample_rate || audio_frame.channels != self.channels
            {
                return Err(CodecError::InvalidParameters {
                    details: format!(
                        "Opus frame format is {}Hz/{}ch, expected {}Hz/{}ch",
                        audio_frame.sample_rate,
                        audio_frame.channels,
                        self.sample_rate,
                        self.channels
                    ),
                }
                .into());
            }
            if audio_frame.samples.len() != self.frame_size {
                return Err(CodecError::InvalidFrameSize {
                    expected: self.frame_size,
                    actual: audio_frame.samples.len(),
                }
                .into());
            }
            self.inner.encode(&audio_frame.samples).map_err(|error| {
                CodecError::EncodingFailed {
                    reason: format!("codec-core Opus encoding failed: {error}"),
                }
                .into()
            })
        }
    }

    fn decode(&mut self, encoded_data: &[u8]) -> Result<AudioFrame> {
        #[cfg(not(feature = "opus"))]
        {
            let _ = encoded_data;
            Err(CodecError::UnsupportedCodec {
                name: "Opus (enable the `opus` feature)".to_string(),
            }
            .into())
        }

        #[cfg(feature = "opus")]
        {
            if encoded_data.is_empty() {
                return Err(CodecError::DecodingFailed {
                    reason: "empty Opus packet".to_string(),
                }
                .into());
            }
            let samples =
                self.inner
                    .decode(encoded_data)
                    .map_err(|error| CodecError::DecodingFailed {
                        reason: format!("codec-core Opus decoding failed: {error}"),
                    })?;
            Ok(AudioFrame::new(samples, self.sample_rate, self.channels, 0))
        }
    }

    fn get_info(&self) -> CodecInfo {
        CodecInfo {
            name: "Opus".to_string(),
            sample_rate: self.sample_rate,
            channels: self.channels,
            bitrate: self.config.bitrate,
        }
    }

    fn reset(&mut self) {
        #[cfg(feature = "opus")]
        if let Err(error) = self.inner.reset() {
            tracing::warn!("codec-core Opus reset failed: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "opus")]
    #[test]
    fn real_opus_round_trip_uses_codec_core() {
        let mut codec = OpusCodec::new(SampleRate::Rate48000, 1, OpusConfig::default()).unwrap();
        let samples: Vec<i16> = (0..960)
            .map(|index| {
                let t = index as f32 / 48_000.0;
                (12_000.0 * (2.0 * std::f32::consts::PI * 440.0 * t).sin()) as i16
            })
            .collect();
        let encoded = codec
            .encode(&AudioFrame::new(samples, 48_000, 1, 0))
            .unwrap();
        assert!(!encoded.is_empty());
        assert_ne!(
            encoded,
            (0..encoded.len()).map(|i| i as u8).collect::<Vec<_>>()
        );

        let decoded = codec.decode(&encoded).unwrap();
        assert_eq!(decoded.samples.len(), 960);
        assert!(decoded.samples.iter().any(|sample| *sample != 0));
    }

    /// LOW-4: 20 ms of stereo whose two channels differ, so that an
    /// encoder free to choose codes two channels.
    #[cfg(feature = "opus")]
    fn stereo_frame() -> AudioFrame {
        let samples: Vec<i16> = (0..960)
            .flat_map(|index| {
                let t = index as f32 / 48_000.0;
                let left = (12_000.0 * (2.0 * std::f32::consts::PI * 440.0 * t).sin()) as i16;
                let right = (12_000.0 * (2.0 * std::f32::consts::PI * 1_300.0 * t).sin()) as i16;
                [left, right]
            })
            .collect();
        AudioFrame::new(samples, 48_000, 2, 0)
    }

    #[cfg(feature = "opus")]
    fn coded_channels(codec: &mut OpusCodec) -> Vec<u8> {
        (0..10)
            .map(|_| {
                let packet = codec.encode(&stereo_frame()).unwrap();
                codec_core::codecs::opus::opus_packet_channels(&packet).unwrap()
            })
            .collect()
    }

    #[test]
    fn low4_the_receivers_fmtp_is_read() {
        assert_eq!(
            OpusPeerParameters::from_fmtp(None),
            OpusPeerParameters::default()
        );
        assert_eq!(
            OpusPeerParameters::from_fmtp(Some("minptime=10;useinbandfec=1")),
            OpusPeerParameters {
                use_inband_fec: true,
                ..Default::default()
            }
        );
        assert_eq!(
            OpusPeerParameters::from_fmtp(Some(
                "maxplaybackrate=16000; sprop-maxcapturerate=16000; Stereo=1; sprop-stereo=1; \
                 maxaveragebitrate=20000; usedtx=1; useinbandfec=0; cbr=0; junk; x=y"
            )),
            OpusPeerParameters {
                stereo: true,
                max_average_bitrate: Some(20_000),
                use_inband_fec: false,
                use_dtx: true,
                max_playback_rate: Some(16_000),
            }
        );
        // The peer's own sending (`sprop-stereo`) is not a request to us.
        assert!(!OpusPeerParameters::from_fmtp(Some("sprop-stereo=1")).stereo);
        assert!(!OpusPeerParameters::from_fmtp(Some("stereo=0")).stereo);
    }

    /// LOW-4 (RFC 7587 6.1): a receiver that did not say `stereo=1` gets
    /// one coded channel on `opus/48000/2`; one that did gets two.
    #[cfg(feature = "opus")]
    #[test]
    fn low4_opus_is_coded_mono_unless_the_receiver_asked_for_stereo() {
        for (fmtp, expected) in [
            (None, 1),
            (Some("minptime=10;useinbandfec=1"), 1),
            (Some("stereo=0;sprop-stereo=1"), 1),
            (Some("stereo=1"), 2),
        ] {
            let peer = OpusPeerParameters::from_fmtp(fmtp);
            let mut codec =
                OpusCodec::for_peer(SampleRate::Rate48000, 2, OpusConfig::default(), &peer)
                    .unwrap();
            assert_eq!(
                codec.encoder_state().unwrap().force_mono,
                expected == 1,
                "{fmtp:?}"
            );
            assert_eq!(coded_channels(&mut codec), vec![expected; 10], "{fmtp:?}");
            // The shape handed back to the caller is the mapping's either way.
            let packet = codec.encode(&stereo_frame()).unwrap();
            let decoded = codec.decode(&packet).unwrap();
            assert_eq!((decoded.channels, decoded.samples.len()), (2, 1_920));
        }
        // Without peer parameters (a direct user of the codec) nothing is
        // forced: this is the constructor's behaviour before.
        let mut free = OpusCodec::new(SampleRate::Rate48000, 2, OpusConfig::default()).unwrap();
        assert!(!free.encoder_state().unwrap().force_mono);
    }

    /// LOW-4: bitrate, FEC, DTX and bandwidth follow the receiver's fmtp.
    #[cfg(feature = "opus")]
    #[test]
    fn low4_the_encoder_follows_the_receivers_limits() {
        let state = |fmtp: Option<&str>| {
            OpusCodec::for_peer(
                SampleRate::Rate48000,
                2,
                OpusConfig::default(),
                &OpusPeerParameters::from_fmtp(fmtp),
            )
            .unwrap()
            .encoder_state()
            .unwrap()
        };
        let plain = state(None);
        assert_eq!(plain.bitrate, Some(64_000));
        assert!(!plain.inband_fec && !plain.dtx);
        assert_eq!(plain.packet_loss_perc, 0);
        assert_eq!(plain.max_playback_rate, 48_000);

        let limited = state(Some(
            "maxaveragebitrate=20000;useinbandfec=1;usedtx=1;maxplaybackrate=16000",
        ));
        assert_eq!(limited.bitrate, Some(20_000));
        assert!(limited.inband_fec && limited.dtx);
        assert_eq!(
            limited.packet_loss_perc,
            OpusPeerParameters::FEC_PACKET_LOSS_PERCENT
        );
        assert_eq!(limited.max_playback_rate, 16_000);

        // A limit above ours changes nothing; one below libopus's floor is
        // raised to the floor rather than refused.
        assert_eq!(
            state(Some("maxaveragebitrate=510000")).bitrate,
            Some(64_000)
        );
        assert_eq!(state(Some("maxaveragebitrate=10")).bitrate, Some(6_000));
        assert_eq!(state(Some("maxplaybackrate=8000")).max_playback_rate, 8_000);
    }

    #[cfg(not(feature = "opus"))]
    #[test]
    fn opus_construction_fails_without_feature() {
        assert!(matches!(
            OpusCodec::new(SampleRate::Rate48000, 1, OpusConfig::default()),
            Err(crate::error::Error::Codec(
                CodecError::UnsupportedCodec { .. }
            ))
        ));
    }

    #[cfg(feature = "opus-sim")]
    #[test]
    fn deprecated_opus_sim_alias_constructs_the_real_backend() {
        let mut codec = OpusCodec::new(SampleRate::Rate48000, 1, OpusConfig::default()).unwrap();
        let samples = vec![0; 960];
        let packet = codec
            .encode(&AudioFrame::new(samples, 48_000, 1, 0))
            .unwrap();

        assert!(!packet.is_empty());
        assert_eq!(codec.decode(&packet).unwrap().samples.len(), 960);
    }
}
