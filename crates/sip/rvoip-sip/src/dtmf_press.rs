//! One key press, one event.
//!
//! A phone can report the same key press twice: as RFC 4733 events in the
//! media stream ([`Event::DtmfReceived`](crate::Event::DtmfReceived)) and as
//! a SIP INFO request with an `application/dtmf-relay` body
//! ([`Event::InfoReceived`](crate::Event::InfoReceived)). Some send both for
//! every press. An application that acts on both hears each digit twice.
//!
//! [`DtmfPressFilter`] pairs the two reports. It never logs or exposes a
//! digit.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How a key press was reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtmfSource {
    /// RFC 4733 telephone-events in the RTP stream.
    Rtp,
    /// A SIP INFO request.
    SipInfo,
}

/// Decides whether a reported key press is new or the second report of a
/// press already delivered by the other mechanism.
///
/// A report of a digit cancels exactly one earlier report of the same digit
/// on the same call from the *other* source, if one arrived within
/// [`DtmfPressFilter::PAIRING_WINDOW`]. Reports from one source never cancel
/// each other, so a phone that uses a single mechanism is never filtered,
/// and the same key pressed twice is delivered twice.
///
/// One filter serves every call: reports are keyed by the call identifier
/// the caller passes, and forgotten once the window has passed.
#[derive(Debug, Default)]
pub struct DtmfPressFilter {
    pending: Mutex<HashMap<String, Vec<Pending>>>,
}

#[derive(Debug, Clone, Copy)]
struct Pending {
    digit: char,
    source: DtmfSource,
    at: Instant,
}

impl DtmfPressFilter {
    /// How long after one report the other mechanism's report of the same
    /// press is still paired with it. A SIP INFO crosses proxies and can
    /// trail the media by a retransmission or two.
    pub const PAIRING_WINDOW: Duration = Duration::from_secs(2);

    /// Unpaired reports kept per call. A phone cannot press keys this fast;
    /// beyond it the oldest is forgotten.
    const MAX_PENDING_PER_CALL: usize = 32;

    /// Calls tracked at once before reports past their window are swept.
    const SWEEP_AT_CALLS: usize = 1_024;

    /// A filter with nothing pending.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether to deliver a key press reported for `call` by `source` at
    /// `now`. `false` means the other mechanism already reported it.
    pub fn admit(&self, call: &str, source: DtmfSource, digit: char, now: Instant) -> bool {
        let digit = digit.to_ascii_uppercase();
        let mut calls = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let fresh =
            |entry: &Pending| now.saturating_duration_since(entry.at) <= Self::PAIRING_WINDOW;
        if calls.len() >= Self::SWEEP_AT_CALLS {
            calls.retain(|_, pending| {
                pending.retain(fresh);
                !pending.is_empty()
            });
        }
        let pending = calls.entry(call.to_owned()).or_default();
        pending.retain(fresh);
        if let Some(index) = pending
            .iter()
            .position(|entry| entry.digit == digit && entry.source != source)
        {
            pending.remove(index);
            if pending.is_empty() {
                calls.remove(call);
            }
            return false;
        }
        if pending.len() >= Self::MAX_PENDING_PER_CALL {
            pending.remove(0);
        }
        pending.push(Pending {
            digit,
            source,
            at: now,
        });
        true
    }

    /// Forget a call's pending reports (when the call ends). Optional: they
    /// expire on their own.
    pub fn forget(&self, call: &str) {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(call);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delivered(reports: &[(u64, DtmfSource, char)]) -> String {
        let filter = DtmfPressFilter::new();
        let start = Instant::now();
        reports
            .iter()
            .filter(|(at_ms, source, digit)| {
                filter.admit(
                    "call",
                    *source,
                    *digit,
                    start + Duration::from_millis(*at_ms),
                )
            })
            .map(|(_, _, digit)| *digit)
            .collect()
    }

    use DtmfSource::{Rtp, SipInfo};

    /// Item 8b: a phone that reports each press both ways delivers each
    /// press once, whichever report comes first.
    #[test]
    fn a_press_reported_both_ways_is_delivered_once() {
        assert_eq!(delivered(&[(0, Rtp, '5'), (40, SipInfo, '5')]), "5");
        assert_eq!(delivered(&[(0, SipInfo, '5'), (40, Rtp, '5')]), "5");
        // A PIN with a repeated digit, both mechanisms, interleaved as a
        // phone sends them.
        assert_eq!(
            delivered(&[
                (0, Rtp, '1'),
                (30, SipInfo, '1'),
                (300, Rtp, '1'),
                (330, SipInfo, '1'),
                (600, SipInfo, '2'),
                (640, Rtp, '2'),
                (900, Rtp, '#'),
                (930, SipInfo, '#'),
            ]),
            "112#"
        );
        // The INFO requests arrive late and bunched (a slow proxy).
        assert_eq!(
            delivered(&[
                (0, Rtp, '1'),
                (300, Rtp, '1'),
                (600, Rtp, '2'),
                (700, SipInfo, '1'),
                (710, SipInfo, '1'),
                (720, SipInfo, '2'),
            ]),
            "112"
        );
        // Letters compare without case.
        assert_eq!(delivered(&[(0, Rtp, 'A'), (10, SipInfo, 'a')]), "A");
    }

    /// A phone that uses one mechanism is never filtered, however fast or
    /// repetitive the presses.
    #[test]
    fn one_mechanism_alone_is_never_filtered() {
        assert_eq!(
            delivered(&[(0, Rtp, '7'), (100, Rtp, '7'), (200, Rtp, '7')]),
            "777"
        );
        assert_eq!(
            delivered(&[(0, SipInfo, '7'), (100, SipInfo, '7'), (200, SipInfo, '8')]),
            "778"
        );
    }

    /// Reports further apart than the window are two presses, different
    /// digits never pair, and calls do not affect each other.
    #[test]
    fn only_the_same_press_is_paired() {
        let late = u64::try_from(DtmfPressFilter::PAIRING_WINDOW.as_millis()).unwrap() + 1;
        assert_eq!(delivered(&[(0, Rtp, '5'), (late, SipInfo, '5')]), "55");
        assert_eq!(delivered(&[(0, Rtp, '5'), (10, SipInfo, '6')]), "56");
        // One INFO cancels one event, not every later one.
        assert_eq!(
            delivered(&[(0, Rtp, '5'), (10, SipInfo, '5'), (20, SipInfo, '5')]),
            "55"
        );

        let filter = DtmfPressFilter::new();
        let now = Instant::now();
        assert!(filter.admit("a", Rtp, '5', now));
        assert!(filter.admit("b", SipInfo, '5', now));
        assert!(!filter.admit("a", SipInfo, '5', now));
        filter.forget("b");
        assert!(filter.admit("b", Rtp, '5', now));
    }

    /// The filter's memory is bounded per call and across calls.
    #[test]
    fn pending_reports_are_bounded() {
        let filter = DtmfPressFilter::new();
        let now = Instant::now();
        for _ in 0..1_000 {
            assert!(filter.admit("call", Rtp, '1', now));
        }
        assert_eq!(
            filter.pending.lock().unwrap()["call"].len(),
            DtmfPressFilter::MAX_PENDING_PER_CALL
        );
        for call in 0..5_000 {
            filter.admit(&format!("call-{call}"), Rtp, '1', now);
        }
        let later = now + DtmfPressFilter::PAIRING_WINDOW + Duration::from_millis(1);
        filter.admit("last", Rtp, '1', later);
        assert_eq!(filter.pending.lock().unwrap().len(), 1);
    }
}
