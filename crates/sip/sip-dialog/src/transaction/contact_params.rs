//! Extra Contact header parameters stamped on outgoing messages.
//!
//! A user agent sometimes needs to advertise header parameters on its
//! `Contact`, after the closing `>`: RFC 3840 feature tags such as `;video`
//! or `;+sip.instance="<urn:...>"`. The stack builds that Contact in several
//! places (initial INVITE, re-INVITE, UPDATE, REGISTER, the 2xx answer and
//! per-candidate failover rewrites), so the parameters are applied once at
//! the transaction layer, after the message is complete and before it is
//! validated and written.
//!
//! The policy applies to:
//!
//! - outgoing `INVITE`, `UPDATE` and `REGISTER` requests;
//! - outgoing responses to `INVITE` and `UPDATE` with a status from 101 to
//!   299 that carry a Contact (the 2xx answer and any 18x with a Contact).
//!
//! It only decorates Contact headers the message already has; it never adds
//! one. A parameter whose name the Contact already carries (for example the
//! stack-managed `+sip.instance` or `reg-id` of RFC 5626) is left as it is.
//! A `*` Contact is never changed.
//!
//! The default set comes from configuration. A per-call set, keyed by the
//! SIP `Call-ID`, replaces it for every message of that call; an empty
//! per-call set means "no extra parameters on this call".

use std::sync::{Arc, RwLock};

use dashmap::DashMap;
use rvoip_sip_core::types::contact::Contact;
use rvoip_sip_core::types::param::{GenericValue, Param};
use rvoip_sip_core::types::{HeaderName, HeaderValue, Method, TypedHeader};
use rvoip_sip_core::{Request, Response};

/// Why a configured Contact parameter was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidContactParam {
    /// The name is empty or contains a character outside the RFC 3261
    /// `token` set.
    #[error("Contact parameter name {0:?} is not a SIP token")]
    Name(String),
    /// The name is one the stack manages itself (`expires`, `q`).
    #[error("Contact parameter {0:?} is managed by the stack and cannot be configured")]
    Reserved(String),
    /// The value contains a control character (CR, LF, NUL, ...).
    #[error("Contact parameter {0:?} has a value with a control character")]
    Value(String),
}

/// Contact parameter names the stack owns. `expires` and `q` change the
/// meaning of a REGISTER binding and are set through the registration API.
const RESERVED_NAMES: &[&str] = &["expires", "q"];

/// RFC 3261 §25.1 `token` characters.
fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '-' | '.' | '!' | '%' | '*' | '_' | '+' | '`' | '\'' | '~'
        )
}

fn is_token(value: &str) -> bool {
    !value.is_empty() && value.chars().all(is_token_char)
}

/// Build typed Contact parameters from `(name, value)` pairs.
///
/// `None` is a flag parameter (`;video`). A value made only of `token`
/// characters is written bare (`;+sip.priority=10`); any other value is
/// written as an RFC 3261 quoted string with `"` and `\` escaped
/// (`;+sip.instance="<urn:uuid:...>"`). Pass values unquoted.
pub fn contact_params_from_pairs(
    pairs: &[(String, Option<String>)],
) -> Result<Vec<Param>, InvalidContactParam> {
    pairs
        .iter()
        .map(|(name, value)| contact_param(name, value.as_deref()))
        .collect()
}

fn contact_param(name: &str, value: Option<&str>) -> Result<Param, InvalidContactParam> {
    if !is_token(name) {
        return Err(InvalidContactParam::Name(name.to_string()));
    }
    if RESERVED_NAMES
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
    {
        return Err(InvalidContactParam::Reserved(name.to_string()));
    }
    let value = match value {
        None => None,
        Some(value) if value.chars().any(|c| c.is_control() && c != '\t') => {
            return Err(InvalidContactParam::Value(name.to_string()));
        }
        Some(value) if is_token(value) => Some(GenericValue::Token(value.to_string())),
        Some(value) => Some(GenericValue::Quoted(value.to_string())),
    };
    Ok(Param::Other(name.to_string(), value))
}

fn param_name(param: &Param) -> Option<&str> {
    match param {
        Param::Other(name, _) => Some(name.as_str()),
        _ => None,
    }
}

/// Add `params` to every address of every Contact header in `headers`,
/// skipping names an address already carries. Untyped Contact headers are
/// parsed first; one that does not parse is left untouched.
pub fn apply_contact_params(headers: &mut [TypedHeader], params: &[Param]) {
    if params.is_empty() {
        return;
    }
    for header in headers.iter_mut() {
        match header {
            TypedHeader::Contact(contact) => decorate_contact(contact, params),
            TypedHeader::Other(name, HeaderValue::Raw(raw)) if *name == HeaderName::Contact => {
                let Ok(text) = std::str::from_utf8(raw) else {
                    continue;
                };
                let Ok(mut contact) = text.parse::<Contact>() else {
                    continue;
                };
                decorate_contact(&mut contact, params);
                *header = TypedHeader::Contact(contact);
            }
            _ => {}
        }
    }
}

fn decorate_contact(contact: &mut Contact, params: &[Param]) {
    for address in contact.addresses_mut() {
        for param in params {
            let Some(name) = param_name(param) else {
                continue;
            };
            if !address.has_param(name) {
                address.params.push(param.clone());
            }
        }
    }
}

/// Extra Contact parameters for outgoing messages: a configured default and
/// optional per-call replacements keyed by `Call-ID`.
#[derive(Debug, Default)]
pub struct ContactParamPolicy {
    default: RwLock<Arc<[Param]>>,
    per_call: DashMap<String, Arc<[Param]>>,
}

impl ContactParamPolicy {
    /// Replace the default parameters used by every call without a per-call
    /// set.
    pub fn set_default(&self, params: Vec<Param>) {
        let mut guard = self
            .default
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = params.into();
    }

    /// The default parameters.
    pub fn default_params(&self) -> Arc<[Param]> {
        self.default
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Use `params` instead of the default for every message of the call
    /// with this `Call-ID`. An empty set suppresses the default on that call.
    pub fn set_for_call(&self, call_id: impl Into<String>, params: Vec<Param>) {
        self.per_call.insert(call_id.into(), params.into());
    }

    /// Drop the per-call set for this `Call-ID`, if any.
    pub fn clear_for_call(&self, call_id: &str) {
        self.per_call.remove(call_id);
    }

    /// Whether a per-call set exists for this `Call-ID`.
    pub fn has_call(&self, call_id: &str) -> bool {
        self.per_call.contains_key(call_id)
    }

    /// Number of per-call sets currently held.
    pub fn per_call_len(&self) -> usize {
        self.per_call.len()
    }

    fn params_for(&self, call_id: Option<String>) -> Arc<[Param]> {
        if !self.per_call.is_empty() {
            if let Some(params) = call_id.and_then(|id| self.per_call.get(&id).map(|p| p.clone())) {
                return params;
            }
        }
        self.default_params()
    }

    /// Decorate an outgoing `INVITE`, `UPDATE` or `REGISTER`.
    pub fn apply_to_request(&self, request: &mut Request) {
        if !matches!(
            request.method(),
            Method::Invite | Method::Update | Method::Register
        ) {
            return;
        }
        let params = self.params_for(request.call_id().map(|id| id.value()));
        apply_contact_params(&mut request.headers, &params);
    }

    /// Decorate an outgoing 101-299 response to `INVITE` or `UPDATE`.
    pub fn apply_to_response(&self, response: &mut Response) {
        let status = response.status().as_u16();
        if !(101..=299).contains(&status) {
            return;
        }
        let Some(TypedHeader::CSeq(cseq)) = response.header(&HeaderName::CSeq) else {
            return;
        };
        if !matches!(cseq.method(), Method::Invite | Method::Update) {
            return;
        }
        let params = self.params_for(response.call_id().map(|id| id.value()));
        apply_contact_params(&mut response.headers, &params);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rvoip_sip_core::builder::{SimpleRequestBuilder, SimpleResponseBuilder};
    use rvoip_sip_core::{Message, StatusCode};

    fn pairs(items: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
        items
            .iter()
            .map(|(n, v)| (n.to_string(), v.map(str::to_string)))
            .collect()
    }

    fn invite(contact: &str) -> Request {
        SimpleRequestBuilder::new(Method::Invite, "sip:bob@192.0.2.2")
            .unwrap()
            .from("Alice", "sip:alice@192.0.2.1", Some("a1"))
            .to("Bob", "sip:bob@192.0.2.2", None)
            .call_id("call-1@test")
            .cseq(1)
            .via("192.0.2.1:5060", "UDP", Some("z9hG4bK-1"))
            .contact(contact, None)
            .build()
    }

    fn contact_text(message: Message) -> String {
        let wire = message.to_string();
        wire.lines()
            .find(|line| line.to_ascii_lowercase().starts_with("contact:"))
            .unwrap_or_default()
            .to_string()
    }

    #[test]
    fn flag_token_and_quoted_values_render() {
        let params = contact_params_from_pairs(&pairs(&[
            ("video", None),
            ("+sip.priority", Some("10")),
            ("+sip.instance", Some("<urn:uuid:1234>")),
            ("+x.label", Some(r#"a "b" \c"#)),
        ]))
        .unwrap();
        let mut request = invite("sip:alice@192.0.2.1:5060");
        apply_contact_params(&mut request.headers, &params);
        let line = contact_text(Message::Request(request));
        assert!(
            line.ends_with(
                r#"<sip:alice@192.0.2.1:5060>;video;+sip.priority=10;+sip.instance="<urn:uuid:1234>";+x.label="a \"b\" \\c""#
            ),
            "{line}"
        );
    }

    #[test]
    fn invalid_names_and_values_are_refused() {
        for bad in ["", "vi deo", "a;b", "a=b", "\"x\""] {
            assert_eq!(
                contact_params_from_pairs(&pairs(&[(bad, None)])),
                Err(InvalidContactParam::Name(bad.to_string()))
            );
        }
        assert_eq!(
            contact_params_from_pairs(&pairs(&[("Expires", Some("60"))])),
            Err(InvalidContactParam::Reserved("Expires".to_string()))
        );
        assert_eq!(
            contact_params_from_pairs(&pairs(&[("q", Some("0.5"))])),
            Err(InvalidContactParam::Reserved("q".to_string()))
        );
        assert_eq!(
            contact_params_from_pairs(&pairs(&[("x", Some("a\r\nVia: evil"))])),
            Err(InvalidContactParam::Value("x".to_string()))
        );
    }

    #[test]
    fn existing_params_win_and_star_is_untouched() {
        let params = contact_params_from_pairs(&pairs(&[("video", Some("x"))])).unwrap();
        let mut contact: Contact = "<sip:a@192.0.2.1>;video".parse().unwrap();
        decorate_contact(&mut contact, &params);
        assert_eq!(contact.to_string(), "<sip:a@192.0.2.1>;video");

        let mut star: Contact = "*".parse().unwrap();
        decorate_contact(&mut star, &params);
        assert_eq!(star.to_string(), "*");
    }

    #[test]
    fn policy_scopes_methods_and_responses() {
        let policy = ContactParamPolicy::default();
        policy.set_default(contact_params_from_pairs(&pairs(&[("video", None)])).unwrap());

        let mut request = invite("sip:alice@192.0.2.1");
        policy.apply_to_request(&mut request);
        assert!(contact_text(Message::Request(request.clone())).ends_with(";video"));

        let mut ok = SimpleResponseBuilder::response_from_request(&request, StatusCode::Ok, None)
            .contact("sip:bob@192.0.2.2", None)
            .build();
        policy.apply_to_response(&mut ok);
        assert!(contact_text(Message::Response(ok)).ends_with(";video"));

        let mut busy =
            SimpleResponseBuilder::response_from_request(&request, StatusCode::BusyHere, None)
                .contact("sip:bob@192.0.2.2", None)
                .build();
        policy.apply_to_response(&mut busy);
        assert!(!contact_text(Message::Response(busy)).contains("video"));

        let mut options = SimpleRequestBuilder::new(Method::Options, "sip:bob@192.0.2.2")
            .unwrap()
            .call_id("opt@test")
            .contact("sip:alice@192.0.2.1", None)
            .build();
        policy.apply_to_request(&mut options);
        assert!(!contact_text(Message::Request(options)).contains("video"));
    }

    #[test]
    fn per_call_set_replaces_default() {
        let policy = ContactParamPolicy::default();
        let mut request = invite("sip:alice@192.0.2.1");
        policy.apply_to_request(&mut request);
        assert!(contact_text(Message::Request(request)).ends_with("<sip:alice@192.0.2.1>"));

        policy.set_default(contact_params_from_pairs(&pairs(&[("audio", None)])).unwrap());
        policy.set_for_call("call-1@test", Vec::new());
        let mut request = invite("sip:alice@192.0.2.1");
        policy.apply_to_request(&mut request);
        assert!(contact_text(Message::Request(request)).ends_with("<sip:alice@192.0.2.1>"));

        policy.set_for_call(
            "call-1@test",
            contact_params_from_pairs(&pairs(&[("video", None)])).unwrap(),
        );
        let mut request = invite("sip:alice@192.0.2.1");
        policy.apply_to_request(&mut request);
        assert!(contact_text(Message::Request(request)).ends_with(";video"));

        policy.clear_for_call("call-1@test");
        assert_eq!(policy.per_call_len(), 0);
    }
}
