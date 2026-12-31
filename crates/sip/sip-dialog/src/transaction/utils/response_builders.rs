//! SIP response builders for transaction-core
//!
//! This module provides convenient functions for creating various types of SIP responses
//! according to RFC 3261 specifications.

use crate::transaction::TransactionKey;
use rvoip_sip_core::prelude::*;
use sha2::{Digest, Sha256};
use std::str::FromStr;

const LOCAL_TO_TAG_DOMAIN: &[u8] = b"rvoip-local-response-tag-v1";
const LOCAL_TO_TAG_PREFIX: &str = "rvoip-";
const LOCAL_TO_TAG_DIGEST_BYTES: usize = 16;
const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

/// Create a response based on a request.
///
/// RFC 3261 section 8.2.6.2 requires a UAS to add a To tag to every
/// response other than 100 (Trying) when the request's To header is
/// untagged. The compatibility entry point derives that tag from the SIP
/// transaction-identifying fields in the request, so independently built
/// responses for the same request retain the same tag.
pub fn create_response(request: &Request, status: StatusCode) -> Response {
    create_response_inner(request, status, None)
}

/// Create a response for one exact internal transaction generation.
///
/// This is the authoritative form for transaction-manager generated
/// responses. Including the exact [`TransactionKey`] and its internal
/// generation keeps tags stable across retransmissions while distinguishing
/// separate admitted generations even when malformed or hostile peers reuse
/// the same on-wire identifiers.
///
/// The existing [`create_response`] API remains available for callers that do
/// not own an exact transaction generation.
pub fn create_response_for_transaction_generation(
    request: &Request,
    status: StatusCode,
    transaction_id: &TransactionKey,
    generation: u64,
) -> Response {
    create_response_inner(request, status, Some((transaction_id, generation)))
}

fn create_response_inner(
    request: &Request,
    status: StatusCode,
    transaction_identity: Option<(&TransactionKey, u64)>,
) -> Response {
    let mut builder = ResponseBuilder::new(status, None);

    // Copy needed headers from request to response using the header method
    for header in request
        .headers
        .iter()
        .filter(|header| matches!(header, TypedHeader::Via(_)))
    {
        builder = builder.header(header.clone());
    }
    // RFC 3261 §12.1.1: echo Record-Route so a dialog-forming response
    // teaches the UAC its route set. Proxies ignore it elsewhere.
    for header in request
        .headers
        .iter()
        .filter(|header| matches!(header, TypedHeader::RecordRoute(_)))
    {
        builder = builder.header(header.clone());
    }
    if let Some(header) = request.header(&HeaderName::From) {
        builder = builder.header(header.clone());
    }
    if let Some(header) = request.header(&HeaderName::To) {
        let header = match header {
            TypedHeader::To(to) if status.as_u16() > 100 && to.tag().is_none() => {
                let tag = derive_local_to_tag(request, transaction_identity);
                TypedHeader::To(to.clone().with_tag(tag))
            }
            _ => header.clone(),
        };
        builder = builder.header(header);
    }
    if let Some(header) = request.header(&HeaderName::CallId) {
        builder = builder.header(header.clone());
    }
    if let Some(header) = request.header(&HeaderName::CSeq) {
        builder = builder.header(header.clone());
    }

    // Add Content-Length: 0
    builder = builder.header(TypedHeader::ContentLength(ContentLength::new(0)));

    builder.build()
}

fn derive_local_to_tag(
    request: &Request,
    transaction_identity: Option<(&TransactionKey, u64)>,
) -> String {
    let mut hasher = Sha256::new();
    update_digest_component(&mut hasher, LOCAL_TO_TAG_DOMAIN);

    if let Some((transaction_id, generation)) = transaction_identity {
        update_digest_component(&mut hasher, b"exact-transaction-generation");
        update_digest_component(&mut hasher, transaction_id.branch().as_bytes());
        update_digest_component(&mut hasher, transaction_id.method().to_string().as_bytes());
        update_digest_component(&mut hasher, &[u8::from(transaction_id.is_server())]);
        update_digest_component(&mut hasher, &generation.to_be_bytes());
    } else {
        update_digest_component(&mut hasher, b"request-transaction-fingerprint");
        update_digest_component(&mut hasher, request.method().to_string().as_bytes());
        update_digest_component(&mut hasher, request.uri().to_string().as_bytes());
        update_digest_optional(&mut hasher, request.via_branch());
        update_digest_optional(
            &mut hasher,
            request.call_id().map(|call_id| call_id.value()),
        );
        update_digest_optional(
            &mut hasher,
            request.cseq_number().map(|sequence| sequence.to_string()),
        );
        update_digest_optional(
            &mut hasher,
            request.cseq().map(|cseq| cseq.method().to_string()),
        );
        update_digest_optional(&mut hasher, request.from_tag());
        update_digest_optional(&mut hasher, request.from_uri());
        update_digest_optional(&mut hasher, request.to_uri());
    }

    encode_local_to_tag(&hasher.finalize()[..LOCAL_TO_TAG_DIGEST_BYTES])
}

fn update_digest_optional<T>(hasher: &mut Sha256, value: Option<T>)
where
    T: AsRef<[u8]>,
{
    match value {
        Some(value) => {
            hasher.update([1]);
            update_digest_component(hasher, value.as_ref());
        }
        None => hasher.update([0]),
    }
}

fn update_digest_component(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

fn encode_local_to_tag(digest: &[u8]) -> String {
    let mut tag = String::with_capacity(LOCAL_TO_TAG_PREFIX.len() + LOCAL_TO_TAG_DIGEST_BYTES * 2);
    tag.push_str(LOCAL_TO_TAG_PREFIX);
    for byte in digest {
        tag.push(LOWER_HEX[usize::from(byte >> 4)] as char);
        tag.push(LOWER_HEX[usize::from(byte & 0x0f)] as char);
    }
    tag
}

/// Convenience method to create a 100 Trying response
pub fn create_trying_response(request: &Request) -> Response {
    create_response(request, StatusCode::Trying)
}

/// Convenience method to create a 180 Ringing response
pub fn create_ringing_response(request: &Request) -> Response {
    create_response(request, StatusCode::Ringing)
}

/// Convenience method to create a 200 OK response
pub fn create_ok_response(request: &Request) -> Response {
    create_response(request, StatusCode::Ok)
}

/// Create a 200 OK response for BYE requests
///
/// This function creates a simple 200 OK response for BYE requests.
/// Unlike INVITE responses, BYE responses don't need To-tags (dialog already established)
/// or Contact headers (dialog is being terminated).
///
/// # Arguments
/// * `request` - The original BYE request
///
/// # Returns
/// A simple 200 OK response for BYE termination
pub fn create_ok_response_for_bye(request: &Request) -> Response {
    create_response(request, StatusCode::Ok)
}

/// Create a 200 OK response for CANCEL requests
///
/// This function creates a simple 200 OK response for CANCEL requests.
/// CANCEL responses are always simple 200 OK responses without additional headers.
///
/// # Arguments
/// * `request` - The original CANCEL request
///
/// # Returns
/// A simple 200 OK response for CANCEL acknowledgment
pub fn create_ok_response_for_cancel(request: &Request) -> Response {
    create_response(request, StatusCode::Ok)
}

/// Create a 200 OK response for OPTIONS requests with Allow header
///
/// This function creates a 200 OK response for OPTIONS requests that includes
/// an Allow header listing the supported SIP methods.
///
/// # Arguments
/// * `request` - The original OPTIONS request
/// * `allowed_methods` - List of methods supported by this server/UA
///
/// # Returns
/// A 200 OK response with Allow header for OPTIONS capability query
/// Option tags (RFC 3261 section 19.2) this stack implements as a UAS.
pub const SUPPORTED_EXTENSIONS: &[&str] = &["100rel", "timer"];

/// The option tags in the request's `Require` headers that this stack does
/// not implement, in request order without repeats.
pub fn unsupported_required_extensions(request: &Request) -> Vec<String> {
    let mut unsupported: Vec<String> = Vec::new();
    for header in &request.headers {
        let TypedHeader::Require(require) = header else {
            continue;
        };
        for tag in &require.option_tags {
            let known = SUPPORTED_EXTENSIONS
                .iter()
                .any(|supported| supported.eq_ignore_ascii_case(tag));
            if !known
                && !unsupported
                    .iter()
                    .any(|seen| seen.eq_ignore_ascii_case(tag))
            {
                unsupported.push(tag.clone());
            }
        }
    }
    unsupported
}

/// 420 Bad Extension naming `unsupported` in `Unsupported`
/// (RFC 3261 section 8.2.2.3).
pub fn create_bad_extension_response(request: &Request, unsupported: Vec<String>) -> Response {
    let mut response = create_response(request, StatusCode::BadExtension);
    response.headers.push(TypedHeader::Unsupported(
        rvoip_sip_core::types::unsupported::Unsupported::with_tags(unsupported),
    ));
    response
}

/// Methods this stack accepts, as advertised in `Allow`.
pub const ALLOWED_METHODS: &[Method] = &[
    Method::Invite,
    Method::Ack,
    Method::Bye,
    Method::Cancel,
    Method::Options,
    Method::Update,
    Method::Info,
    Method::Refer,
    Method::Notify,
    Method::Message,
    Method::Prack,
];

/// The `Allow` header for [`ALLOWED_METHODS`].
pub fn allow_header() -> rvoip_sip_core::types::allow::Allow {
    let methods = ALLOWED_METHODS
        .iter()
        .map(|method| method.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    rvoip_sip_core::types::allow::Allow::from_str(&methods)
        .unwrap_or_else(|_| rvoip_sip_core::types::allow::Allow::new())
}

/// 500 for an in-dialog request whose CSeq is out of order (RFC 3261
/// section 12.2.2), or for a second INVITE that arrives before the first is
/// answered (section 14.2). `Retry-After` is a random 0 to 10 seconds, as
/// section 14.2 asks.
pub fn create_out_of_order_response(request: &Request) -> Response {
    let mut response = create_response(request, StatusCode::ServerInternalError);
    response.headers.push(TypedHeader::RetryAfter(
        rvoip_sip_core::types::retry_after::RetryAfter::new(rand::random::<u32>() % 11),
    ));
    response
}

/// `Accept: application/sdp`, the one body type this stack reads.
pub fn accept_sdp_header() -> TypedHeader {
    TypedHeader::Other(
        HeaderName::Accept,
        HeaderValue::Raw(b"application/sdp".to_vec()),
    )
}

/// `Supported` listing [`SUPPORTED_EXTENSIONS`].
pub fn supported_header() -> TypedHeader {
    TypedHeader::Supported(rvoip_sip_core::types::supported::Supported::new(
        SUPPORTED_EXTENSIONS
            .iter()
            .map(|tag| tag.to_string())
            .collect(),
    ))
}

/// Whether the Request-URI uses a scheme this stack can route
/// (RFC 3261 section 8.2.2.1; otherwise 416).
pub fn request_uri_scheme_is_supported(request: &Request) -> bool {
    use rvoip_sip_core::types::uri::Scheme;
    matches!(
        request.uri().scheme,
        Scheme::Sip | Scheme::Sips | Scheme::Tel
    )
}

/// Whether the body of `request` is one this stack can read: no body, a
/// session description, or a multipart body (whose parts the session layer
/// picks apart). RFC 3261 section 8.2.3; otherwise 415.
pub fn request_body_type_is_supported(request: &Request) -> bool {
    if request.body().is_empty() {
        return true;
    }
    let content_type = request.headers.iter().find_map(|header| match header {
        TypedHeader::ContentType(content_type) => Some(content_type.to_string()),
        _ => None,
    });
    match content_type {
        // No Content-Type: leave the decision to the session layer, as before.
        None => true,
        Some(content_type) => {
            let content_type = content_type.trim().to_ascii_lowercase();
            content_type.starts_with("application/sdp") || content_type.starts_with("multipart/")
        }
    }
}

/// 415 Unsupported Media Type with the `Accept` list.
pub fn create_unsupported_media_type_response(request: &Request) -> Response {
    let mut response = create_response(request, StatusCode::UnsupportedMediaType);
    response.headers.push(accept_sdp_header());
    response
}

/// The dialog an INVITE's `Replaces` header (RFC 3891) names:
/// `(call_id, to_tag, from_tag)`. `None` when the header is absent.
pub fn replaces_target(request: &Request) -> Option<(String, String, String)> {
    let value = request.headers.iter().find_map(|header| {
        let line = header.to_string();
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("Replaces")
            .then(|| value.trim().to_string())
    })?;
    let mut parts = value.split(';');
    let call_id = parts.next().unwrap_or_default().trim().to_string();
    let mut to_tag = String::new();
    let mut from_tag = String::new();
    for part in parts {
        if let Some((key, value)) = part.split_once('=') {
            match key.trim().to_ascii_lowercase().as_str() {
                "to-tag" => to_tag = value.trim().to_string(),
                "from-tag" => from_tag = value.trim().to_string(),
                _ => {}
            }
        }
    }
    Some((call_id, to_tag, from_tag))
}

/// One `Replaces` header (RFC 3891 section 6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplacesHeader {
    /// Call-ID of the dialog to replace.
    pub call_id: String,
    /// Tag of the UA that receives the INVITE (its local tag).
    pub to_tag: String,
    /// Tag of the other party of the dialog to replace.
    pub from_tag: String,
    /// `early-only`: replace the dialog only while it is still early.
    pub early_only: bool,
}

/// The `Replaces` header of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplacesParse {
    /// The request has no `Replaces` header.
    Absent,
    /// More than one `Replaces` header, or one without a Call-ID, `to-tag`
    /// or `from-tag` (RFC 3891 section 3: answered 400).
    Malformed,
    /// Exactly one well-formed header.
    One(ReplacesHeader),
}

/// Parse the `Replaces` header of `request` (RFC 3891).
pub fn parse_replaces(request: &Request) -> ReplacesParse {
    let mut values = request.headers.iter().filter_map(|header| {
        let line = header.to_string();
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("Replaces")
            .then(|| value.trim().to_string())
    });
    let Some(value) = values.next() else {
        return ReplacesParse::Absent;
    };
    if values.next().is_some() {
        return ReplacesParse::Malformed;
    }
    let mut parts = value.split(';');
    let call_id = parts.next().unwrap_or_default().trim().to_string();
    let mut to_tag: Option<String> = None;
    let mut from_tag: Option<String> = None;
    let mut early_only = false;
    for part in parts {
        let (key, value) = match part.split_once('=') {
            Some((key, value)) => (key.trim(), Some(value.trim())),
            None => (part.trim(), None),
        };
        match (key.to_ascii_lowercase().as_str(), value) {
            ("to-tag", Some(value)) if to_tag.is_none() => to_tag = Some(value.to_string()),
            ("from-tag", Some(value)) if from_tag.is_none() => from_tag = Some(value.to_string()),
            ("to-tag" | "from-tag", _) => return ReplacesParse::Malformed,
            ("early-only", None) => early_only = true,
            _ => {}
        }
    }
    match (to_tag, from_tag) {
        (Some(to_tag), Some(from_tag))
            if !call_id.is_empty() && !to_tag.is_empty() && !from_tag.is_empty() =>
        {
            ReplacesParse::One(ReplacesHeader {
                call_id,
                to_tag,
                from_tag,
                early_only,
            })
        }
        _ => ReplacesParse::Malformed,
    }
}

pub fn create_ok_response_for_options(request: &Request, allowed_methods: &[Method]) -> Response {
    let mut response = create_response(request, StatusCode::Ok);

    // Add Allow header with supported methods
    let methods_str = allowed_methods
        .iter()
        .map(|m| m.to_string())
        .collect::<Vec<_>>()
        .join(", ");

    // Create Allow header using proper typed header
    let allow = rvoip_sip_core::types::allow::Allow::from_str(&methods_str)
        .unwrap_or_else(|_| rvoip_sip_core::types::allow::Allow::new());

    response.headers.push(TypedHeader::Allow(allow));
    // RFC 3261 section 11.2: an OPTIONS answer also says which bodies and
    // extensions are understood.
    response.headers.push(accept_sdp_header());
    response.headers.push(supported_header());

    response
}

/// Create a 200 OK response for MESSAGE requests
///
/// This function creates a simple 200 OK response for MESSAGE requests.
/// MESSAGE responses are typically simple acknowledgments.
///
/// # Arguments
/// * `request` - The original MESSAGE request
///
/// # Returns
/// A simple 200 OK response for MESSAGE acknowledgment
pub fn create_ok_response_for_message(request: &Request) -> Response {
    create_response(request, StatusCode::Ok)
}

/// Create a 200 OK response for REGISTER requests with Contact and Expires
///
/// This function creates a 200 OK response for REGISTER requests that includes
/// the registered Contact header and Expires value.
///
/// # Arguments
/// * `request` - The original REGISTER request
/// * `expires` - The registration expiration time in seconds
///
/// # Returns
/// A 200 OK response with Contact and Expires headers for REGISTER confirmation
pub fn create_ok_response_for_register(request: &Request, expires: u32) -> Response {
    let mut response = create_response(request, StatusCode::Ok);

    // Copy Contact header from request (if present)
    if let Some(contact_header) = request.header(&HeaderName::Contact) {
        response.headers.push(contact_header.clone());
    }

    // Add Expires header using proper typed header
    response
        .headers
        .push(TypedHeader::Expires(Expires::new(expires)));

    response
}

/// Create a 200 OK response with To-tag and Contact header for dialog establishment
///
/// This function creates a proper 200 OK response for INVITE requests that includes:
/// - A generated To-tag for dialog identification
/// - A Contact header for future in-dialog requests
/// - All standard headers copied from the request
///
/// # Arguments
/// * `request` - The original INVITE request
/// * `contact_user` - The user part for the Contact URI (e.g., "server", "alice", etc.)
/// * `contact_host` - The host/IP for the Contact URI (e.g., "192.168.1.1")
/// * `contact_port` - Optional port for the Contact URI
///
/// # Returns
/// A 200 OK response ready for dialog establishment
pub fn create_ok_response_with_dialog_info(
    request: &Request,
    contact_user: &str,
    contact_host: &str,
    contact_port: Option<u16>,
) -> Response {
    // Start with basic response
    let mut response = create_response(request, StatusCode::Ok);

    // Create Contact header using proper sip-core URI builder
    let mut contact_uri = Uri::sip(contact_host).with_user(contact_user);
    if let Some(port) = contact_port {
        contact_uri = contact_uri.with_port(port);
    }

    let contact_addr = Address::new(contact_uri);
    let contact_info = ContactParamInfo {
        address: contact_addr,
    };
    let contact = Contact::new_params(vec![contact_info]);
    response.headers.push(TypedHeader::Contact(contact));

    response
}

/// Create a 200 OK response for INVITE using an explicit Contact URI.
pub fn create_ok_response_with_contact_uri(
    request: &Request,
    contact_uri: &str,
) -> std::result::Result<Response, rvoip_sip_core::error::Error> {
    let mut response = create_response(request, StatusCode::Ok);

    let contact_addr = Address::new(Uri::from_str(contact_uri)?);
    let contact = Contact::new_params(vec![ContactParamInfo {
        address: contact_addr,
    }]);
    response.headers.push(TypedHeader::Contact(contact));

    Ok(response)
}

/// Create a 180 Ringing response with To-tag for early dialog establishment
///
/// This function creates a 180 Ringing response that includes a To-tag,
/// which establishes an early dialog state.
///
/// # Arguments
/// * `request` - The original INVITE request
///
/// # Returns
/// A 180 Ringing response with To-tag for early dialog
pub fn create_ringing_response_with_tag(request: &Request) -> Response {
    create_ringing_response(request)
}

/// Create a 180 Ringing response with To-tag and Contact header for early dialog
///
/// This function creates a 180 Ringing response that includes both a To-tag
/// and Contact header for early dialog establishment with media capabilities.
///
/// # Arguments
/// * `request` - The original INVITE request
/// * `contact_user` - The user part for the Contact URI (e.g., "server", "alice", etc.)
/// * `contact_host` - The host/IP for the Contact URI (e.g., "192.168.1.1")
/// * `contact_port` - Optional port for the Contact URI
///
/// # Returns
/// A 180 Ringing response with To-tag and Contact header
pub fn create_ringing_response_with_dialog_info(
    request: &Request,
    contact_user: &str,
    contact_host: &str,
    contact_port: Option<u16>,
) -> Response {
    // Start with basic ringing response
    let mut response = create_ringing_response(request);

    // Create Contact header using proper sip-core URI builder
    let mut contact_uri = Uri::sip(contact_host).with_user(contact_user);
    if let Some(port) = contact_port {
        contact_uri = contact_uri.with_port(port);
    }

    let contact_addr = Address::new(contact_uri);
    let contact_info = ContactParamInfo {
        address: contact_addr,
    };
    let contact = Contact::new_params(vec![contact_info]);
    response.headers.push(TypedHeader::Contact(contact));

    response
}
