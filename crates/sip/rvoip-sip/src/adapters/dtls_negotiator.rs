//! NEXT_STEPS C3 — DTLS-SRTP SDP-level negotiation (RFC 5763 / 8842).
//!
//! This module is the SDP-side scaffold for DTLS-SRTP. It handles:
//!
//! 1. Detecting a DTLS-SRTP offer (presence of `a=fingerprint:` and
//!    `a=setup:` on an audio m-line with `UDP/TLS/RTP/SAVP` or
//!    `UDP/TLS/RTP/SAVPF` proto).
//! 2. Computing the complementary `a=setup:` role per RFC 8842 §5.1
//!    so the answer carries the matching active/passive value.
//! 3. Selecting our advertised fingerprint hash.
//!
//! The media adapter owns the matching per-call certificate identity and
//! hands the validated fingerprint to media-core before context installation.

use crate::errors::{Result, SessionError};
use rvoip_sip_core::types::sdp::{ParsedAttribute, SdpSession};

/// DTLS setup role per RFC 4145 / RFC 8842 §5.1. We use a string-typed
/// representation because the SDP parser already hands us
/// `ParsedAttribute::Setup(String)`; this is a thin wrapper that
/// enforces the four legal values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupRole {
    /// Endpoint initiates the DTLS handshake (TLS client role).
    Active,
    /// Endpoint waits for the peer to initiate (TLS server role).
    Passive,
    /// Endpoint accepts either role; the peer decides.
    Actpass,
    /// Existing DTLS association is being kept; no new handshake.
    Holdconn,
}

impl SetupRole {
    /// Parse the role from the lower-cased `a=setup:` value.
    /// Trailing whitespace and case variations are tolerated; unknown
    /// values surface as `Err(SDPNegotiationFailed)` so the state
    /// machine can route them to a 488.
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_lowercase().as_str() {
            "active" => Ok(SetupRole::Active),
            "passive" => Ok(SetupRole::Passive),
            "actpass" => Ok(SetupRole::Actpass),
            "holdconn" => Ok(SetupRole::Holdconn),
            other => Err(SessionError::SDPNegotiationFailed(format!(
                "Unknown a=setup role: {}",
                other
            ))),
        }
    }

    /// Lower-cased wire form.
    pub fn as_str(self) -> &'static str {
        match self {
            SetupRole::Active => "active",
            SetupRole::Passive => "passive",
            SetupRole::Actpass => "actpass",
            SetupRole::Holdconn => "holdconn",
        }
    }

    /// RFC 8842 §5.1 — the complementary role we MUST pick in the
    /// answer given the peer's offer.
    ///
    /// | Offer role | Answer role |
    /// |---|---|
    /// | `actpass` | `passive` (we accept the peer's client handshake) |
    /// | `active`  | `passive` (peer initiates) |
    /// | `passive` | `active`  (we initiate) |
    /// | `holdconn`| `holdconn` (re-use existing) |
    ///
    /// Answering `actpass` with `passive` is valid (RFC 8842 §5.1) and is
    /// required for this stack: the committed DTLS handshake implementation is
    /// the server for an answerer. Answering `active` there left the answerer
    /// waiting for a ClientHello as a server while Chrome waited as the server
    /// too, stalling media.
    pub fn complementary(self) -> Self {
        match self {
            SetupRole::Actpass => SetupRole::Passive,
            SetupRole::Active => SetupRole::Passive,
            SetupRole::Passive => SetupRole::Active,
            SetupRole::Holdconn => SetupRole::Holdconn,
        }
    }
}

/// What we extracted from a DTLS-SRTP offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtlsOffer {
    /// Hash function (e.g. `"sha-256"`).
    pub hash_function: String,
    /// Colon-separated hex fingerprint.
    pub fingerprint: String,
    /// Parsed SHA-256 fingerprint used for the pre-install certificate check.
    pub fingerprint_sha256: [u8; 32],
    /// Peer's chosen setup role.
    pub setup_role: SetupRole,
    /// The peer's `a=tls-id` (RFC 8842 section 4), when it sent a
    /// well-formed one: the identity of its side of the DTLS association.
    pub tls_id: Option<String>,
}

/// Whether `value` is a well-formed `tls-id` (RFC 8842 section 4.1):
/// 20 to 255 letters, digits, `+`, `/`, `-` or `_`.
#[must_use]
pub fn valid_tls_id(value: &str) -> bool {
    (20..=255).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_'))
}

/// A new `tls-id` for a new DTLS association: 128 random bits as 32 hex
/// digits (RFC 8842 asks for at least 120 bits of randomness).
#[must_use]
pub fn new_tls_id() -> String {
    let bytes: [u8; 16] = rand::random();
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The `a=tls-id` of the audio section (a media-level attribute; one given
/// at session level is accepted as its default). A malformed one is
/// treated as absent.
fn audio_tls_id(sdp: &SdpSession) -> Option<String> {
    let find = |attributes: &[ParsedAttribute]| {
        attributes.iter().find_map(|attribute| match attribute {
            ParsedAttribute::TlsId(value) => Some(value.trim().to_string()),
            ParsedAttribute::Value(name, value) if name.eq_ignore_ascii_case("tls-id") => {
                Some(value.trim().to_string())
            }
            ParsedAttribute::Other(name, Some(value)) if name.eq_ignore_ascii_case("tls-id") => {
                Some(value.trim().to_string())
            }
            _ => None,
        })
    };
    let audio = sdp
        .media_descriptions
        .iter()
        .find(|media| media.media.eq_ignore_ascii_case("audio"))?;
    find(&audio.generic_attributes)
        .or_else(|| find(&sdp.generic_attributes))
        .filter(|value| valid_tls_id(value))
}

fn parse_sha256_fingerprint(value: &str) -> Result<[u8; 32]> {
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() != 32 || parts.iter().any(|part| part.len() != 2) {
        return Err(SessionError::SDPNegotiationFailed(
            "DTLS-SRTP fingerprint must contain exactly 32 colon-separated SHA-256 bytes"
                .to_string(),
        ));
    }
    let mut out = [0_u8; 32];
    for (index, part) in parts.into_iter().enumerate() {
        out[index] = u8::from_str_radix(part, 16).map_err(|_| {
            SessionError::SDPNegotiationFailed(
                "DTLS-SRTP fingerprint contains non-hexadecimal bytes".to_string(),
            )
        })?;
    }
    Ok(out)
}

/// Parse and validate the DTLS-SRTP attributes for the audio media section.
/// Partial, malformed, unsupported-hash, and wrong-transport offers are
/// explicit negotiation failures rather than plaintext fallbacks.
pub fn parse_dtls_offer(sdp: &SdpSession) -> Result<Option<DtlsOffer>> {
    let Some(audio) = sdp
        .media_descriptions
        .iter()
        .find(|media| media.media.eq_ignore_ascii_case("audio"))
    else {
        return Ok(None);
    };

    let parse_scope = |attributes: &[ParsedAttribute], scope: &str| {
        let mut fingerprints = Vec::new();
        let mut setup = None;
        for attr in attributes {
            match attr {
                ParsedAttribute::Fingerprint(hash, value) => {
                    // RFC 8122 §5: several fingerprints may be given, at
                    // most one per hash function.
                    if fingerprints
                        .iter()
                        .any(|(seen, _): &(String, String)| seen.eq_ignore_ascii_case(hash))
                    {
                        return Err(SessionError::SDPNegotiationFailed(format!(
                            "DTLS-SRTP {scope} scope contains multiple a=fingerprint attributes for one hash function"
                        )));
                    }
                    fingerprints.push((hash.clone(), value.clone()));
                }
                ParsedAttribute::Setup(value) => {
                    if setup.is_some() {
                        return Err(SessionError::SDPNegotiationFailed(format!(
                            "DTLS-SRTP {scope} scope contains multiple a=setup attributes"
                        )));
                    }
                    setup = Some(value.clone());
                }
                _ => {}
            }
        }
        // The supported hash function (SHA-256) is used wherever it stands
        // in the list; without one the first is reported as unsupported
        // below.
        let fingerprint = fingerprints
            .iter()
            .find(|(hash, _)| hash.eq_ignore_ascii_case("sha-256"))
            .or(fingerprints.first())
            .cloned();
        Ok((fingerprint, setup))
    };
    let (media_fingerprint, media_setup) = parse_scope(&audio.generic_attributes, "media")?;
    let (session_fingerprint, session_setup) = parse_scope(&sdp.generic_attributes, "session")?;
    // RFC 8122/8842 permit session defaults and media-level overrides.
    let fingerprint = media_fingerprint.or(session_fingerprint);
    let setup = media_setup.or(session_setup);

    if fingerprint.is_none() && setup.is_none() {
        return Ok(None);
    }
    if !audio.protocol.eq_ignore_ascii_case("UDP/TLS/RTP/SAVP")
        && !audio.protocol.eq_ignore_ascii_case("UDP/TLS/RTP/SAVPF")
    {
        return Err(SessionError::SDPNegotiationFailed(
            "DTLS-SRTP attributes require UDP/TLS/RTP/SAVP or UDP/TLS/RTP/SAVPF".to_string(),
        ));
    }
    let (hash_function, fingerprint) = fingerprint.ok_or_else(|| {
        SessionError::SDPNegotiationFailed("DTLS-SRTP offer is missing a=fingerprint".to_string())
    })?;
    if !hash_function.eq_ignore_ascii_case("sha-256") {
        return Err(SessionError::SDPNegotiationFailed(
            "DTLS-SRTP currently requires a SHA-256 certificate fingerprint".to_string(),
        ));
    }
    let setup_role = SetupRole::parse(&setup.ok_or_else(|| {
        SessionError::SDPNegotiationFailed("DTLS-SRTP offer is missing a=setup".to_string())
    })?)?;
    if setup_role == SetupRole::Holdconn {
        return Err(SessionError::SDPNegotiationFailed(
            "a=setup:holdconn is not valid for a new DTLS association".to_string(),
        ));
    }
    let fingerprint_sha256 = parse_sha256_fingerprint(&fingerprint)?;
    Ok(Some(DtlsOffer {
        hash_function,
        fingerprint,
        fingerprint_sha256,
        setup_role,
        tls_id: audio_tls_id(sdp),
    }))
}

/// Inspect the parsed offer's audio m-line for DTLS-SRTP attributes.
/// Returns `Some` only when *both* `a=fingerprint` AND `a=setup` are
/// present on the audio m-line. RFC 8842 §5.1 requires both.
pub fn detect_dtls_offer(sdp: &SdpSession) -> Option<DtlsOffer> {
    parse_dtls_offer(sdp).ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rvoip_sip_core::sdp::SdpBuilder;
    use std::str::FromStr;

    fn dtls_audio_offer(hash: &str, fp: &str, setup: &str) -> SdpSession {
        let sdp = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16000, "UDP/TLS/RTP/SAVP")
            .formats(&["0"])
            .rtpmap("0", "PCMU/8000")
            .attribute("fingerprint", Some(format!("{} {}", hash, fp)))
            .attribute("setup", Some(setup.to_string()))
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("offer builds")
            .to_string();
        SdpSession::from_str(&sdp).expect("offer parses")
    }

    #[test]
    fn rfc_8842_complementary_role_matrix() {
        assert_eq!(SetupRole::Actpass.complementary(), SetupRole::Passive);
        assert_eq!(SetupRole::Active.complementary(), SetupRole::Passive);
        assert_eq!(SetupRole::Passive.complementary(), SetupRole::Active);
        assert_eq!(SetupRole::Holdconn.complementary(), SetupRole::Holdconn);
    }

    #[test]
    fn parse_round_trip_preserves_role() {
        for role in ["active", "passive", "actpass", "holdconn"] {
            let parsed = SetupRole::parse(role).expect("legal role parses");
            assert_eq!(parsed.as_str(), role);
        }
    }

    #[test]
    fn accepts_secure_feedback_profile_used_by_webrtc_media_servers() {
        let fingerprint = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";
        let mut answer = dtls_audio_offer("sha-256", fingerprint, "passive");
        answer.media_descriptions[0].protocol = "UDP/TLS/RTP/SAVPF".to_string();

        let parsed = parse_dtls_offer(&answer)
            .expect("SAVPF is a valid DTLS-SRTP transport profile")
            .expect("DTLS attributes detected");
        assert_eq!(parsed.setup_role, SetupRole::Passive);
    }

    /// LOW (media setup): RFC 8122 §5 allows one fingerprint per hash
    /// function; the SHA-256 one is used wherever it appears in the list.
    #[test]
    fn low_several_fingerprints_accept_the_supported_hash() {
        let sha256 = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";
        let sha1 = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01";
        for sha1_first in [true, false] {
            let text = dtls_audio_offer("sha-256", sha256, "actpass").to_string();
            let own = format!("a=fingerprint:sha-256 {sha256}\r\n");
            let other = format!("a=fingerprint:sha-1 {sha1}\r\n");
            assert!(text.contains(&own), "{text}");
            let both = if sha1_first {
                text.replace(&own, &format!("{other}{own}"))
            } else {
                text.replace(&own, &format!("{own}{other}"))
            };
            let offer = SdpSession::from_str(&both).expect("offer parses");
            let parsed = parse_dtls_offer(&offer)
                .expect("an offer with a SHA-1 and a SHA-256 fingerprint is valid")
                .expect("DTLS attributes detected");
            assert_eq!(parsed.fingerprint, sha256);
        }
    }

    /// tls-id (RFC 8842 4.1): read from the audio section, with a session
    /// default; a malformed one counts as absent.
    #[test]
    fn tls_id_is_read_when_well_formed() {
        let with = |level: &str, value: &str| {
            let mut text =
                dtls_audio_offer("sha-256", &"AB:".repeat(32)[..95], "actpass").to_string();
            let line = format!("a=tls-id:{value}\r\n");
            match level {
                "media" => text.push_str(&line),
                _ => text = text.replacen("t=0 0\r\n", &format!("t=0 0\r\n{line}"), 1),
            }
            let parsed = SdpSession::from_str(&text).expect("sdp");
            parse_dtls_offer(&parsed).unwrap().unwrap().tls_id
        };
        let id = "abcdefghij0123456789+/-_";
        assert_eq!(with("media", id).as_deref(), Some(id));
        assert_eq!(with("session", id).as_deref(), Some(id));
        assert_eq!(with("media", "tooshort"), None);
        assert_eq!(with("media", "abcdefghij0123456789!!"), None);
        let none = dtls_audio_offer("sha-256", &"AB:".repeat(32)[..95], "actpass");
        assert_eq!(parse_dtls_offer(&none).unwrap().unwrap().tls_id, None);

        let fresh = new_tls_id();
        assert!(valid_tls_id(&fresh), "{fresh}");
        assert_eq!(fresh.len(), 32);
        assert_ne!(fresh, new_tls_id());
    }

    #[test]
    fn parse_rejects_unknown_role() {
        assert!(SetupRole::parse("random-garbage").is_err());
        assert!(SetupRole::parse("").is_err());
    }

    #[test]
    fn parse_is_case_insensitive_and_trims_whitespace() {
        assert_eq!(
            SetupRole::parse("  ACTPASS  ").expect("trim+casefold"),
            SetupRole::Actpass
        );
    }

    #[test]
    fn detect_dtls_offer_returns_some_when_both_attributes_present() {
        let offer = dtls_audio_offer(
            "sha-256",
            "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89",
            "actpass",
        );
        let detected = detect_dtls_offer(&offer).expect("detect");
        assert_eq!(detected.hash_function, "sha-256");
        assert!(detected.fingerprint.starts_with("AB:CD:EF"));
        assert_eq!(detected.fingerprint_sha256[0..3], [0xAB, 0xCD, 0xEF]);
        assert_eq!(detected.setup_role, SetupRole::Actpass);
    }

    #[test]
    fn parse_rejects_ambiguous_duplicate_fingerprint_and_setup_attributes() {
        let fingerprint = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";
        let mut duplicate_fingerprint = dtls_audio_offer("sha-256", fingerprint, "actpass");
        duplicate_fingerprint.media_descriptions[0]
            .generic_attributes
            .push(ParsedAttribute::Fingerprint(
                "sha-256".to_string(),
                fingerprint.to_string(),
            ));
        assert!(parse_dtls_offer(&duplicate_fingerprint).is_err());

        let mut duplicate_setup = dtls_audio_offer("sha-256", fingerprint, "actpass");
        duplicate_setup.media_descriptions[0]
            .generic_attributes
            .push(ParsedAttribute::Setup("passive".to_string()));
        assert!(parse_dtls_offer(&duplicate_setup).is_err());
    }

    #[test]
    fn media_level_dtls_attributes_override_session_defaults() {
        let media_fingerprint = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";
        let session_fingerprint = "10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F";
        let mut offer = dtls_audio_offer("sha-256", media_fingerprint, "actpass");
        offer.generic_attributes.push(ParsedAttribute::Fingerprint(
            "sha-256".to_string(),
            session_fingerprint.to_string(),
        ));
        offer
            .generic_attributes
            .push(ParsedAttribute::Setup("passive".to_string()));

        let parsed = parse_dtls_offer(&offer)
            .expect("session defaults plus media override are valid")
            .expect("DTLS attributes detected");
        assert_eq!(parsed.fingerprint, media_fingerprint);
        assert_eq!(parsed.setup_role, SetupRole::Actpass);
    }

    #[test]
    fn detect_dtls_offer_returns_none_for_plain_rtp_avp() {
        let plain = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16000, "RTP/AVP")
            .formats(&["0"])
            .rtpmap("0", "PCMU/8000")
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("plain offer builds")
            .to_string();
        let parsed = SdpSession::from_str(&plain).expect("offer parses");
        assert!(detect_dtls_offer(&parsed).is_none());
    }

    #[test]
    fn detect_dtls_offer_returns_none_when_only_fingerprint_present() {
        // RFC 8842 §5.1 — fingerprint without setup is malformed for
        // DTLS-SRTP. Return None so the caller falls back to plain or
        // rejects via the higher-level policy.
        let sdp = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16000, "RTP/SAVP")
            .formats(&["0"])
            .rtpmap("0", "PCMU/8000")
            .attribute("fingerprint", Some("sha-256 AB:CD:EF"))
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("partial offer builds")
            .to_string();
        let parsed = SdpSession::from_str(&sdp).expect("offer parses");
        assert!(detect_dtls_offer(&parsed).is_none());
    }

    #[test]
    fn unknown_setup_value_short_circuits_detection() {
        // A peer offering `a=setup:bogus` is invalid per RFC 8842;
        // we treat that exactly like a missing setup line and return
        // None so the higher-level negotiator's plain/strict fallback
        // applies.
        let sdp = SdpBuilder::new("Session")
            .origin("-", "1", "0", "IN", "IP4", "127.0.0.1")
            .connection("IN", "IP4", "127.0.0.1")
            .time("0", "0")
            .media_audio(16000, "RTP/SAVP")
            .formats(&["0"])
            .rtpmap("0", "PCMU/8000")
            .attribute("fingerprint", Some("sha-256 AB:CD:EF"))
            .attribute("setup", Some("bogus"))
            .attribute("sendrecv", None::<String>)
            .done()
            .build()
            .expect("offer with bogus setup builds")
            .to_string();
        let parsed = SdpSession::from_str(&sdp).expect("offer parses");
        assert!(detect_dtls_offer(&parsed).is_none());
    }
}
