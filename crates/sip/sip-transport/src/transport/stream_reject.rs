//! Answering a syntactically bad SIP request on a stream transport.
//!
//! RFC 3261 §18.3 frames messages on TCP/TLS by `Content-Length`. When the
//! frame is intact but the SIP parser rejects what is inside it, the end of
//! the message is still known, so the connection is not out of sync: the
//! one bad message is answered `400 Bad Request` and the connection stays
//! up. Closing it instead lets a single malformed message from one caller
//! drop a shared connection (the edge-to-node link carries every call).
//! Only input whose framing cannot be trusted closes the connection.

use bytes::Bytes;
use std::hash::{BuildHasher, Hasher};

/// Consecutive rejected messages after which a stream connection is closed
/// anyway. A peer that sends nothing but garbage is not worth keeping; any
/// valid message resets the count.
pub(crate) const MAX_CONSECUTIVE_REJECTED_MESSAGES: u32 = 16;

/// Longest single header line copied into a generated 400.
const MAX_COPIED_HEADER_BYTES: usize = 1024;
/// Most Via lines copied into a generated 400.
const MAX_COPIED_VIAS: usize = 16;

/// Build a `400 Bad Request` for a framed message the SIP parser rejected.
///
/// Works on the raw bytes because no parsed message exists. Returns `None`
/// when no response may or can be sent: the message is a response, an ACK,
/// or lacks a usable Via/From/To/Call-ID/CSeq to route the answer with. The
/// caller then drops the message and still keeps the connection.
pub(crate) fn bad_request_for_unparsed(raw: &[u8]) -> Option<Bytes> {
    let head_end = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head = &raw[..head_end];
    let mut lines = head
        .split(|byte| *byte == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line));

    let start_line = lines.next()?;
    if start_line.len() >= 4 && start_line[..4].eq_ignore_ascii_case(b"SIP/") {
        return None;
    }
    let method = start_line.split(|byte| *byte == b' ').next()?;
    if method.is_empty() || method.eq_ignore_ascii_case(b"ACK") {
        return None;
    }

    // Unfold continuation lines (RFC 3261 §7.3.1) onto their header.
    let mut headers: Vec<Vec<u8>> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            if let Some(last) = headers.last_mut() {
                last.push(b' ');
                last.extend_from_slice(trim_ascii(line));
            }
            continue;
        }
        headers.push(line.to_vec());
    }

    let mut vias: Vec<&[u8]> = Vec::new();
    let mut from: Option<&[u8]> = None;
    let mut to: Option<&[u8]> = None;
    let mut call_id: Option<&[u8]> = None;
    let mut cseq: Option<&[u8]> = None;
    for header in &headers {
        let Some(colon) = header.iter().position(|byte| *byte == b':') else {
            continue;
        };
        let name = trim_ascii(&header[..colon]);
        let value = trim_ascii(&header[colon + 1..]);
        if value.is_empty() || !copyable(value) {
            continue;
        }
        if name.eq_ignore_ascii_case(b"via") || name.eq_ignore_ascii_case(b"v") {
            if vias.len() < MAX_COPIED_VIAS {
                vias.push(value);
            }
        } else if name.eq_ignore_ascii_case(b"from") || name.eq_ignore_ascii_case(b"f") {
            from.get_or_insert(value);
        } else if name.eq_ignore_ascii_case(b"to") || name.eq_ignore_ascii_case(b"t") {
            to.get_or_insert(value);
        } else if name.eq_ignore_ascii_case(b"call-id") || name.eq_ignore_ascii_case(b"i") {
            call_id.get_or_insert(value);
        } else if name.eq_ignore_ascii_case(b"cseq") {
            cseq.get_or_insert(value);
        }
    }
    let (from, to, call_id, cseq) = (from?, to?, call_id?, cseq?);
    if vias.is_empty() {
        return None;
    }
    // Never answer an ACK, however its request line was mangled.
    if cseq
        .rsplit(|byte| *byte == b' ' || *byte == b'\t')
        .next()
        .is_some_and(|method| method.eq_ignore_ascii_case(b"ACK"))
    {
        return None;
    }

    let mut response = Vec::with_capacity(256);
    response.extend_from_slice(b"SIP/2.0 400 Bad Request\r\n");
    for via in vias {
        response.extend_from_slice(b"Via: ");
        response.extend_from_slice(via);
        response.extend_from_slice(b"\r\n");
    }
    response.extend_from_slice(b"From: ");
    response.extend_from_slice(from);
    response.extend_from_slice(b"\r\nTo: ");
    response.extend_from_slice(to);
    if !to.to_ascii_lowercase().windows(5).any(|w| w == b";tag=") {
        let tag = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish();
        response.extend_from_slice(format!(";tag={tag:016x}").as_bytes());
    }
    response.extend_from_slice(b"\r\nCall-ID: ");
    response.extend_from_slice(call_id);
    response.extend_from_slice(b"\r\nCSeq: ");
    response.extend_from_slice(cseq);
    response.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
    Some(Bytes::from(response))
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t'))
        .map_or(start, |index| index + 1);
    &bytes[start..end]
}

/// A value is copied back only if it is short and free of control bytes, so
/// a generated 400 can never carry an injected line.
fn copyable(value: &[u8]) -> bool {
    value.len() <= MAX_COPIED_HEADER_BYTES
        && value
            .iter()
            .all(|byte| *byte == b'\t' || (*byte >= 0x20 && *byte != 0x7f))
}

/// Test fixtures shared by the TCP and TLS S6 tests: a request whose framing
/// is intact but which the parser rejects (a header line with no colon), and a valid request.
#[cfg(test)]
pub(crate) mod fixtures {
    pub(crate) const BAD_REQUEST: &[u8] = b"OPTIONS sip:service.example SIP/2.0\r\n\
Via: SIP/2.0/TLS client.example;branch=z9hG4bK-s6\r\n\
f: <sip:caller@example.invalid>;tag=a\r\n\
To: <sip:service@example.invalid>\r\n\
Call-ID: s6-call\r\n\
CSeq: 1 OPTIONS\r\n\
this header line has no colon\r\n\
Content-Length: 0\r\n\r\n";

    pub(crate) const VALID_REQUEST: &[u8] = b"OPTIONS sip:service.example SIP/2.0\r\n\
Via: SIP/2.0/TLS client.example;branch=z9hG4bK-s6-valid\r\n\
From: <sip:caller@example.invalid>;tag=a\r\n\
To: <sip:service@example.invalid>\r\n\
Call-ID: s6-valid\r\n\
CSeq: 2 OPTIONS\r\n\
Max-Forwards: 70\r\n\
Content-Length: 0\r\n\r\n";
}

#[cfg(test)]
mod tests {
    use super::fixtures::BAD_REQUEST;
    use super::*;

    #[test]
    fn builds_a_parseable_400_from_the_routing_headers() {
        let response = bad_request_for_unparsed(BAD_REQUEST).expect("400 for a bad request");
        let text = std::str::from_utf8(&response).unwrap();
        assert!(text.starts_with("SIP/2.0 400 Bad Request\r\n"));
        assert!(text.contains("Via: SIP/2.0/TLS client.example;branch=z9hG4bK-s6\r\n"));
        assert!(text.contains("Call-ID: s6-call\r\n"));
        assert!(text.contains("To: <sip:service@example.invalid>;tag="));
        assert!(text.ends_with("Content-Length: 0\r\n\r\n"));
    }

    #[test]
    fn never_answers_a_response_or_an_ack() {
        assert!(bad_request_for_unparsed(
            b"SIP/2.0 200 OK\r\nVia: x\r\nFrom: a\r\nTo: b\r\nCall-ID: c\r\nCSeq: z INVITE\r\n\r\n"
        )
        .is_none());
        assert!(bad_request_for_unparsed(
            b"ACK sip:a SIP/2.0\r\nVia: x\r\nFrom: a\r\nTo: b\r\nCall-ID: c\r\nCSeq: z ACK\r\n\r\n"
        )
        .is_none());
    }

    #[test]
    fn needs_every_routing_header() {
        assert!(bad_request_for_unparsed(
            b"OPTIONS sip:a SIP/2.0\r\nFrom: a\r\nTo: b\r\nCall-ID: c\r\nCSeq: z OPTIONS\r\n\r\n"
        )
        .is_none());
    }
}
