//! Media sections this endpoint does not negotiate.
//!
//! The media adapter negotiates exactly one section, the first `m=audio`.
//! RFC 3264 still binds it for every other section a peer offers:
//!
//! - §6: an answer has one `m=` line per offered `m=` line, in the offered
//!   order; a stream the answerer does not take is answered with port 0.
//! - §8: a later offer never has fewer `m=` lines than the session already
//!   has; a declined stream keeps its place with port 0.
//!
//! The functions here take the single-section SDP the adapter built and put
//! the other sections back, declined. They work on the SDP text so the
//! negotiated section is passed through byte for byte. A session that only
//! ever had one section gets its SDP back unchanged.

/// One media section of an SDP body, as text.
pub(super) struct Section<'a> {
    /// The lines of the section, starting with its `m=` line.
    pub(super) lines: Vec<&'a str>,
}

impl<'a> Section<'a> {
    pub(super) fn m_line(&self) -> &'a str {
        self.lines[0]
    }

    /// `<media> <port> <proto> <fmt>...` split into its fields.
    pub(super) fn fields(&self) -> Vec<&'a str> {
        self.m_line()[2..].split_ascii_whitespace().collect()
    }

    pub(super) fn media(&self) -> &'a str {
        self.fields().first().copied().unwrap_or("")
    }

    fn is_audio(&self) -> bool {
        self.media().eq_ignore_ascii_case("audio")
    }

    pub(super) fn port_is_zero(&self) -> bool {
        self.fields()
            .get(1)
            .map(|port| port.split('/').next().unwrap_or("") == "0")
            .unwrap_or(false)
    }

    pub(super) fn mid(&self) -> Option<&'a str> {
        self.lines
            .iter()
            .find_map(|line| line.strip_prefix("a=mid:"))
            .map(str::trim)
            .filter(|mid| !mid.is_empty())
    }

    /// The section declined: port 0, the offered transport, its first format
    /// and its `a=mid`. RFC 3264 §6 ignores the formats of a declined
    /// stream; one is kept because an `m=` line needs one. `connection` is
    /// the `c=` line to give the section when the session has none of its
    /// own (RFC 8866 §5.7 wants one at one of the two levels).
    fn declined(&self, connection: Option<&str>) -> Vec<String> {
        let fields = self.fields();
        let media = fields.first().copied().unwrap_or("audio");
        let proto = fields.get(2).copied().unwrap_or("RTP/AVP");
        let format = fields.get(3).copied().unwrap_or("0");
        let mut out = vec![format!("m={media} 0 {proto} {format}")];
        if let Some(connection) = connection {
            out.push(connection.to_string());
        }
        if let Some(mid) = self.mid() {
            out.push(format!("a=mid:{mid}"));
        }
        out
    }
}

/// Split an SDP body into its session-level lines and its media sections.
pub(super) fn split(sdp: &str) -> (Vec<&str>, Vec<Section<'_>>) {
    let mut session = Vec::new();
    let mut sections: Vec<Section<'_>> = Vec::new();
    for line in sdp.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with("m=") {
            sections.push(Section { lines: vec![line] });
        } else if let Some(section) = sections.last_mut() {
            section.lines.push(line);
        } else {
            session.push(line);
        }
    }
    (session, sections)
}

fn join(session: &[&str], sections: Vec<Vec<String>>) -> String {
    let mut out = String::new();
    for line in session {
        out.push_str(line);
        out.push_str("\r\n");
    }
    for section in sections {
        for line in section {
            out.push_str(&line);
            out.push_str("\r\n");
        }
    }
    out
}

/// Bind bundled audio to the sender without changing any video SSRCs.
pub(super) fn announce_audio_ssrc(sdp: &str, ssrc: u32) -> String {
    let (session, sections) = split(sdp);
    let mut announced = false;
    let sections = sections
        .into_iter()
        .map(|section| {
            let mut lines: Vec<String> =
                section.lines.iter().map(|line| line.to_string()).collect();
            if !announced && section.is_audio() && !section.port_is_zero() {
                announced = true;
                if !section.lines.iter().any(|line| {
                    matches!(*line, "a=inactive" | "a=recvonly") || line.starts_with("a=ssrc:")
                }) {
                    lines.push(format!("a=ssrc:{ssrc} cname:rvoip"));
                }
            }
            lines
        })
        .collect();
    join(&session, sections)
}

/// The negotiated section's lines, carrying `mid` when the layout names one
/// and the adapter's section does not.
fn negotiated_lines(built: &Section<'_>, mid: Option<&str>) -> Vec<String> {
    let mut lines: Vec<String> = built.lines.iter().map(|line| (*line).to_string()).collect();
    if let (Some(mid), None) = (mid, built.mid()) {
        // Attributes follow the section's `c=` and `b=` lines (RFC 8866 §5).
        let at = lines
            .iter()
            .position(|line| line.starts_with("a="))
            .unwrap_or(lines.len());
        lines.insert(at, format!("a=mid:{mid}"));
    }
    lines
}

/// The built section's own `c=` line, when the session level has none: a
/// declined section then needs it too.
fn section_connection<'a>(session: &[&str], built: &Section<'a>) -> Option<&'a str> {
    if session.iter().any(|line| line.starts_with("c=")) {
        return None;
    }
    built
        .lines
        .iter()
        .copied()
        .find(|line| line.starts_with("c="))
}

/// Index of the section the adapter negotiates: the first `m=audio`.
fn negotiated_index(sections: &[Section<'_>]) -> Option<usize> {
    sections.iter().position(Section::is_audio)
}

/// The `a=mid` of the offer's negotiated (first audio) section.
pub(super) fn audio_mid(offer: &str) -> Option<String> {
    let (_, offered) = split(offer);
    let negotiated = negotiated_index(&offered)?;
    offered[negotiated].mid().map(str::to_string)
}

/// Complete `answer`, built for the first audio section of `offer`, with one
/// declined section for every other section of `offer`, in the offered order.
///
/// Returns `answer` unchanged when the offer has a single section, has no
/// audio section, or when `answer` is not a single-section SDP.
pub(crate) fn answer_every_offered_section(offer: &str, answer: &str) -> String {
    answer_sections(offer, answer, |_, _, _| None)
}

/// As [`answer_every_offered_section`], but `accept` may take a section
/// instead of declining it. It is given the offer's session-level lines, the
/// offered section and the built audio section, and returns the answer
/// lines of a section bundled on the audio section's transport (RFC 8843).
/// Accepted sections are named, with the audio section, in an
/// `a=group:BUNDLE` line. Nothing is accepted when the audio section itself
/// was declined or has no `a=mid` to bundle with.
pub(super) fn answer_sections(
    offer: &str,
    answer: &str,
    mut accept: impl FnMut(&[&str], &Section<'_>, &Section<'_>) -> Option<Vec<String>>,
) -> String {
    let (offer_session, offered) = split(offer);
    let (session, mut built) = split(answer);
    if offered.len() == 1 && built.len() == 1 && offered[0].is_audio() && built[0].is_audio() {
        // One stream: nothing to decline or bundle, but the section keeps
        // the name the offer gave it (`a=mid`, RFC 5888 §9.1).
        return match (offered[0].mid(), built[0].mid()) {
            (Some(mid), None) => join(&session, vec![negotiated_lines(&built[0], Some(mid))]),
            _ => answer.to_string(),
        };
    }
    if offered.len() < 2 || built.len() != 1 {
        return answer.to_string();
    }
    let Some(negotiated) = negotiated_index(&offered) else {
        return answer.to_string();
    };
    let built = built.remove(0);
    let connection = section_connection(&session, &built);
    let audio_mid = offered[negotiated].mid();
    let may_bundle = audio_mid.is_some() && !built.port_is_zero();
    let mut bundled = Vec::new();
    let sections = offered
        .iter()
        .enumerate()
        .map(|(index, section)| {
            if index == negotiated {
                return negotiated_lines(&built, section.mid());
            }
            let accepted = (may_bundle && section.mid().is_some())
                .then(|| accept(&offer_session, section, &built))
                .flatten();
            match accepted {
                Some(lines) => {
                    bundled.extend(section.mid());
                    lines
                }
                None => section.declined(connection),
            }
        })
        .collect();
    let mut session: Vec<String> = session.iter().map(|line| (*line).to_string()).collect();
    // RFC 8843 §7.3.1: an offer that bundles the audio section is answered
    // with a group that keeps it, also when every other section is declined
    // (a hold, an ICE restart or the removal of video after a bundle was
    // established). JSEP endpoints refuse an answer that drops a section
    // from an established group.
    let offered_bundle = audio_mid.is_some_and(|audio_mid| bundles(&offer_session, audio_mid));
    if let Some(audio_mid) = audio_mid.filter(|_| may_bundle) {
        if !bundled.is_empty() || offered_bundle {
            let mut group = format!("a=group:BUNDLE {audio_mid}");
            for mid in &bundled {
                group.push(' ');
                group.push_str(mid);
            }
            session.push(group);
        }
    }
    let session: Vec<&str> = session.iter().map(String::as_str).collect();
    join(&session, sections)
}

/// Whether a session's `a=group:BUNDLE` line names `mid`.
fn bundles(session: &[&str], mid: &str) -> bool {
    session.iter().any(|line| {
        line.strip_prefix("a=group:BUNDLE")
            .is_some_and(|mids| mids.split_ascii_whitespace().any(|bundled| bundled == mid))
    })
}

/// Complete `offer`, built with the one audio section, with the sections the
/// session already has in `previous_local` (this endpoint's last SDP), so a
/// re-offer keeps every `m=` line in place.
///
/// Returns `offer` unchanged when the session had at most one section.
pub(crate) fn offer_keeps_session_sections(previous_local: Option<&str>, offer: &str) -> String {
    let Some(previous_local) = previous_local else {
        return offer.to_string();
    };
    let (_, previous) = split(previous_local);
    let (session, mut built) = split(offer);
    if previous.len() < 2 || built.len() != 1 {
        return offer.to_string();
    }
    let Some(negotiated) = negotiated_index(&previous) else {
        return offer.to_string();
    };
    let built = built.remove(0);
    let connection = section_connection(&session, &built);
    // The bundle the session has, kept only while the audio section lives.
    let (previous_session, _) = split(previous_local);
    let bundle = previous_session
        .iter()
        .copied()
        .find(|line| line.starts_with("a=group:BUNDLE "))
        .filter(|_| !built.port_is_zero());
    let sections = previous
        .iter()
        .enumerate()
        .map(|(index, section)| {
            if index == negotiated {
                negotiated_lines(&built, section.mid())
            } else if section.port_is_zero() {
                section
                    .lines
                    .iter()
                    .map(|line| (*line).to_string())
                    .collect()
            } else if bundle.is_some() {
                rebundled_lines(section, &built)
            } else {
                section.declined(connection)
            }
        })
        .collect();
    let mut session: Vec<&str> = session;
    session.extend(bundle);
    join(&session, sections)
}

/// Attribute lines that describe a section's transport. In a bundle they
/// are the tagged (audio) section's, repeated on every other section.
const TRANSPORT_ATTRIBUTES: [&str; 8] = [
    "a=ice-ufrag:",
    "a=ice-pwd:",
    "a=ice-options:",
    "a=candidate:",
    "a=end-of-candidates",
    "a=fingerprint:",
    "a=setup:",
    // RFC 8842: identical in every bundled section.
    "a=tls-id:",
];

fn is_transport_line(line: &str) -> bool {
    TRANSPORT_ATTRIBUTES
        .iter()
        .any(|attribute| line.starts_with(attribute))
}

/// The transport lines of the built audio section, for a section bundled
/// with it.
pub(super) fn transport_lines(built: &Section<'_>) -> Vec<String> {
    built
        .lines
        .iter()
        .filter(|line| is_transport_line(line))
        .map(|line| (*line).to_string())
        .collect()
}

/// The audio section's port, as written on its `m=` line.
pub(super) fn section_port<'a>(section: &Section<'a>) -> &'a str {
    section.fields().get(1).copied().unwrap_or("9")
}

/// A section this session bundled earlier, moved onto the transport of the
/// newly built audio section: its port and transport attributes follow the
/// audio section's, everything else is kept.
fn rebundled_lines(section: &Section<'_>, built: &Section<'_>) -> Vec<String> {
    let fields = section.fields();
    let mut lines = vec![format!(
        "m={} {} {}",
        fields.first().copied().unwrap_or("video"),
        section_port(built),
        fields
            .get(2..)
            .map(|rest| rest.join(" "))
            .unwrap_or_default()
    )];
    let mut transport = Some(transport_lines(built));
    for line in &section.lines[1..] {
        if is_transport_line(line) {
            continue;
        }
        // Attributes follow `c=` and `b=`; the transport goes first of them.
        if line.starts_with("a=") {
            lines.extend(transport.take().into_iter().flatten());
        }
        lines.push((*line).to_string());
    }
    lines.extend(transport.take().into_iter().flatten());
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_identifies_the_sending_audio_section_once() {
        let video = "m=video 5000 UDP/TLS/RTP/SAVPF 96\r\na=mid:1\r\na=ssrc:77 cname:rvoip\r\n";
        let audio = "m=audio 5000 UDP/TLS/RTP/SAVPF 0\r\na=mid:0\r\n";
        let answer = format!("v=0\r\na=group:BUNDLE 1 0\r\n{video}{audio}");
        let tagged = announce_audio_ssrc(&answer, 42);
        assert_eq!(tagged, format!("{answer}a=ssrc:42 cname:rvoip\r\n"));
        assert_eq!(announce_audio_ssrc(&tagged, 42), tagged);
        for direction in ["inactive", "recvonly"] {
            let held = format!("{answer}a={direction}\r\n");
            assert_eq!(announce_audio_ssrc(&held, 42), held);
        }
    }

    use rvoip_sip_core::types::sdp::SdpSession;
    use std::str::FromStr;

    /// A browser-shaped audio + video offer (bundled, DTLS-SRTP).
    const AUDIO_VIDEO_OFFER: &str = "v=0\r\n\
o=- 4611731400430051336 2 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
a=group:BUNDLE 0 1\r\n\
a=msid-semantic: WMS stream\r\n\
m=audio 50000 UDP/TLS/RTP/SAVPF 111 0 8 101\r\n\
c=IN IP4 192.0.2.10\r\n\
a=rtcp:9 IN IP4 0.0.0.0\r\n\
a=candidate:1 1 udp 2113937151 192.0.2.10 50000 typ host\r\n\
a=ice-ufrag:abcd\r\n\
a=ice-pwd:0123456789abcdefghijklmn\r\n\
a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r\n\
a=setup:actpass\r\n\
a=mid:0\r\n\
a=sendrecv\r\n\
a=rtcp-mux\r\n\
a=rtpmap:111 opus/48000/2\r\n\
a=fmtp:111 minptime=10;useinbandfec=1\r\n\
a=rtpmap:0 PCMU/8000\r\n\
a=rtpmap:8 PCMA/8000\r\n\
a=rtpmap:101 telephone-event/8000\r\n\
m=video 50002 UDP/TLS/RTP/SAVPF 96 97 102\r\n\
c=IN IP4 192.0.2.10\r\n\
a=rtcp:9 IN IP4 0.0.0.0\r\n\
a=candidate:1 1 udp 2113937151 192.0.2.10 50002 typ host\r\n\
a=ice-ufrag:abcd\r\n\
a=ice-pwd:0123456789abcdefghijklmn\r\n\
a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r\n\
a=setup:actpass\r\n\
a=mid:1\r\n\
a=sendrecv\r\n\
a=rtcp-mux\r\n\
a=rtcp-rsize\r\n\
a=rtpmap:96 VP8/90000\r\n\
a=rtcp-fb:96 nack pli\r\n\
a=rtpmap:97 rtx/90000\r\n\
a=fmtp:97 apt=96\r\n\
a=rtpmap:102 H264/90000\r\n\
a=fmtp:102 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f\r\n";

    const AUDIO_ANSWER: &str = "v=0\r\n\
o=- 1 1 IN IP4 198.51.100.5\r\n\
s=Session\r\n\
c=IN IP4 198.51.100.5\r\n\
t=0 0\r\n\
m=audio 20000 UDP/TLS/RTP/SAVP 111 101\r\n\
a=rtcp-mux\r\n\
a=setup:passive\r\n\
a=rtpmap:111 opus/48000/2\r\n\
a=rtpmap:101 telephone-event/8000\r\n\
a=sendrecv\r\n";

    fn m_lines(sdp: &str) -> Vec<&str> {
        sdp.lines().filter(|line| line.starts_with("m=")).collect()
    }

    /// LOW (media setup): `a=mid` of a single-section offer is kept in the
    /// answer (RFC 8843 §9.1 / JSEP: the answer identifies the section).
    #[test]
    fn low_a_single_section_offer_keeps_its_mid_in_the_answer() {
        let offer = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
m=audio 4000 UDP/TLS/RTP/SAVP 111\r\na=mid:audio0\r\n";
        let answer = answer_every_offered_section(offer, AUDIO_ANSWER);
        assert!(
            answer.contains("a=mid:audio0\r\n"),
            "the answer dropped a=mid: {answer}"
        );
        assert_eq!(m_lines(&answer).len(), 1);
    }

    #[test]
    fn a_single_section_offer_leaves_the_answer_untouched() {
        let offer = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
m=audio 4000 RTP/AVP 0\r\n";
        assert_eq!(
            answer_every_offered_section(offer, AUDIO_ANSWER),
            AUDIO_ANSWER
        );
        assert_eq!(
            offer_keeps_session_sections(Some(AUDIO_ANSWER), AUDIO_ANSWER),
            AUDIO_ANSWER
        );
        assert_eq!(
            offer_keeps_session_sections(None, AUDIO_ANSWER),
            AUDIO_ANSWER
        );
    }

    #[test]
    fn an_offered_video_section_is_declined_with_port_zero_after_the_audio() {
        let answer = answer_every_offered_section(AUDIO_VIDEO_OFFER, AUDIO_ANSWER);
        assert_eq!(
            m_lines(&answer),
            vec![
                "m=audio 20000 UDP/TLS/RTP/SAVP 111 101",
                "m=video 0 UDP/TLS/RTP/SAVPF 96",
            ]
        );
        // Both sections are named as the offer named them.
        assert!(answer.contains("m=audio 20000 UDP/TLS/RTP/SAVP 111 101\r\na=mid:0\r\n"));
        assert!(answer.ends_with("m=video 0 UDP/TLS/RTP/SAVPF 96\r\na=mid:1\r\n"));
        // The negotiated section is otherwise what the adapter built.
        assert!(answer.contains("a=setup:passive\r\na=rtpmap:111 opus/48000/2\r\n"));
        // Nothing of the declined section's transport leaks into the answer.
        assert!(!answer.contains("50002"));
        assert!(!answer.contains("H264"));

        let parsed = SdpSession::from_str(&answer).expect("the completed answer parses");
        assert_eq!(parsed.media_descriptions.len(), 2);
        assert_eq!(parsed.media_descriptions[0].media, "audio");
        assert_eq!(parsed.media_descriptions[0].port, 20000);
        assert_eq!(parsed.media_descriptions[1].media, "video");
        assert_eq!(parsed.media_descriptions[1].port, 0);
    }

    #[test]
    fn sections_keep_the_offered_order_when_audio_is_not_first() {
        let offer = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
m=video 4002 RTP/AVP 96\r\na=rtpmap:96 VP8/90000\r\n\
m=audio 4000 RTP/AVP 0\r\n\
m=application 4004 UDP/DTLS/SCTP webrtc-datachannel\r\na=mid:data\r\n\
m=audio 4006 RTP/AVP 8\r\n";
        let answer = answer_every_offered_section(offer, AUDIO_ANSWER);
        assert_eq!(
            m_lines(&answer),
            vec![
                "m=video 0 RTP/AVP 96",
                "m=audio 20000 UDP/TLS/RTP/SAVP 111 101",
                "m=application 0 UDP/DTLS/SCTP webrtc-datachannel",
                "m=audio 0 RTP/AVP 8",
            ]
        );
        assert!(
            answer.contains("m=application 0 UDP/DTLS/SCTP webrtc-datachannel\r\na=mid:data\r\n")
        );
        // No `a=mid` is invented for a section the offer did not name.
        assert!(!answer.contains("m=video 0 RTP/AVP 96\r\na=mid"));
        assert!(SdpSession::from_str(&answer).is_ok());
    }

    #[test]
    fn a_declined_audio_answer_still_answers_every_section() {
        let declined = "v=0\r\no=- 1 1 IN IP4 198.51.100.5\r\ns=Session\r\n\
c=IN IP4 198.51.100.5\r\nt=0 0\r\nm=audio 0 RTP/SAVP 0\r\n";
        let answer = answer_every_offered_section(AUDIO_VIDEO_OFFER, declined);
        assert_eq!(
            m_lines(&answer),
            vec!["m=audio 0 RTP/SAVP 0", "m=video 0 UDP/TLS/RTP/SAVPF 96"]
        );
    }

    #[test]
    fn an_offer_without_audio_is_left_to_the_adapter() {
        let offer = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n\
m=video 4002 RTP/AVP 96\r\nm=video 4004 RTP/AVP 96\r\n";
        assert_eq!(
            answer_every_offered_section(offer, AUDIO_ANSWER),
            AUDIO_ANSWER
        );
    }

    #[test]
    fn a_later_offer_keeps_the_declined_sections_in_place() {
        let stable = answer_every_offered_section(AUDIO_VIDEO_OFFER, AUDIO_ANSWER);
        let hold = "v=0\r\no=- 1 2 IN IP4 198.51.100.5\r\ns=Session\r\n\
c=IN IP4 198.51.100.5\r\nt=0 0\r\n\
m=audio 20000 UDP/TLS/RTP/SAVP 111 101\r\na=rtcp-mux\r\na=sendonly\r\n";
        let offer = offer_keeps_session_sections(Some(&stable), hold);
        assert_eq!(
            m_lines(&offer),
            vec![
                "m=audio 20000 UDP/TLS/RTP/SAVP 111 101",
                "m=video 0 UDP/TLS/RTP/SAVPF 96",
            ]
        );
        assert!(offer.contains("o=- 1 2 IN IP4 198.51.100.5\r\n"));
        assert!(offer.contains("m=audio 20000 UDP/TLS/RTP/SAVP 111 101\r\na=mid:0\r\n"));
        assert!(offer.contains("a=sendonly\r\nm=video 0 UDP/TLS/RTP/SAVPF 96\r\na=mid:1\r\n"));

        // And the offer after that one is stable: nothing accumulates.
        let again = offer_keeps_session_sections(Some(&offer), hold);
        assert_eq!(again, offer);
    }

    #[test]
    fn the_section_name_follows_the_sections_connection_line() {
        let answer = "v=0\r\no=- 1 1 IN IP4 198.51.100.5\r\ns=Session\r\nt=0 0\r\n\
m=audio 20000 RTP/AVP 0\r\nc=IN IP4 198.51.100.5\r\nb=AS:64\r\na=sendrecv\r\n";
        let completed = answer_every_offered_section(AUDIO_VIDEO_OFFER, answer);
        assert!(
            completed.contains("c=IN IP4 198.51.100.5\r\nb=AS:64\r\na=mid:0\r\na=sendrecv\r\n"),
            "{completed}"
        );
        // The session has no `c=` line, so the declined section gets one.
        assert!(
            completed.ends_with(
                "m=video 0 UDP/TLS/RTP/SAVPF 96\r\nc=IN IP4 198.51.100.5\r\na=mid:1\r\n"
            ),
            "{completed}"
        );
        assert!(SdpSession::from_str(&completed).is_ok());
    }

    /// A re-INVITE after a bundle was established (`BUNDLE 0 1`) that puts
    /// the video at port 0: a hold, or the removal of video. The answer
    /// keeps the group with the audio section in it (RFC 8843 §7.3.1);
    /// libwebrtc refuses one without ("Answer cannot remove m= section with
    /// mid='0' from already-established BUNDLE group").
    #[test]
    fn a_bundled_offer_with_its_video_declined_keeps_the_audio_in_the_group() {
        let removed = AUDIO_VIDEO_OFFER.replace("m=video 50002 ", "m=video 0 ");
        let hold = removed.replace("a=mid:0\r\na=sendrecv", "a=mid:0\r\na=sendonly");
        assert!(hold.contains("a=sendonly"));
        let held_answer = AUDIO_ANSWER.replace("a=sendrecv", "a=recvonly");
        for (offer, answer) in [(&removed, AUDIO_ANSWER), (&hold, held_answer.as_str())] {
            let completed = answer_every_offered_section(offer, answer);
            assert!(completed.contains("a=group:BUNDLE 0\r\n"), "{completed}");
            assert!(
                completed.contains("m=audio 20000 UDP/TLS/RTP/SAVP 111 101\r\na=mid:0\r\n"),
                "{completed}"
            );
            assert!(completed.contains("m=video 0 "), "{completed}");
            assert!(SdpSession::from_str(&completed).is_ok(), "{completed}");
        }
        // A video section offered live and declined by this endpoint: the
        // same.
        let declined = answer_every_offered_section(AUDIO_VIDEO_OFFER, AUDIO_ANSWER);
        assert!(declined.contains("a=group:BUNDLE 0\r\n"), "{declined}");
        // No group offered, or one without the audio section: none answered.
        let unbundled = AUDIO_VIDEO_OFFER.replace("a=group:BUNDLE 0 1\r\n", "");
        let completed = answer_every_offered_section(&unbundled, AUDIO_ANSWER);
        assert!(!completed.contains("a=group:BUNDLE"), "{completed}");
        let video_only = AUDIO_VIDEO_OFFER.replace("a=group:BUNDLE 0 1", "a=group:BUNDLE 1");
        let completed = answer_every_offered_section(&video_only, AUDIO_ANSWER);
        assert!(!completed.contains("a=group:BUNDLE"), "{completed}");
        // A declined audio section is in no group.
        let refused = "v=0\r\no=- 1 1 IN IP4 198.51.100.5\r\ns=Session\r\n\
c=IN IP4 198.51.100.5\r\nt=0 0\r\nm=audio 0 RTP/SAVP 0\r\n";
        let completed = answer_every_offered_section(&removed, refused);
        assert!(!completed.contains("a=group:BUNDLE"), "{completed}");
        // And this endpoint's next offer keeps the group it answered.
        let next = offer_keeps_session_sections(Some(&declined), &held_answer);
        assert!(next.contains("a=group:BUNDLE 0\r\n"), "{next}");
    }

    #[test]
    fn bare_line_feeds_are_accepted() {
        let offer = AUDIO_VIDEO_OFFER.replace("\r\n", "\n");
        let answer = answer_every_offered_section(&offer, AUDIO_ANSWER);
        assert_eq!(m_lines(&answer).len(), 2);
    }
}
