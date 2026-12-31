//! Symmetric-RTP destination learning with bounded rebinding.
//!
//! A peer behind NAT may send RTP from a different socket than the address in
//! SDP.  The first valid RTP packet therefore latches the observed source.
//! Moving an established latch is deliberately stricter: the source must pass
//! a short same-SSRC/sequence probation and the number of moves is bounded.
//! This does not replace SRTP authentication, but it prevents a single spoofed
//! UDP packet from redirecting an established plain-RTP call.
//!
//! The peer's signalled address (SDP, or the ICE-nominated pair) may reclaim
//! a learned latch, under the same rules as any other move. Media ports are
//! reused: a call can be handed a port that a previous call — possibly in a
//! previous process, whose peer has not noticed yet — is still receiving a
//! stream on. If that stale stream's first packet wins the initial latch, the
//! new call's own peer was starved: a different IP is rejected outright, and a
//! same-IP candidate never finished probation because every packet from the
//! latched source cancelled it. So, for [`SIGNALLED_RECLAIM_WINDOW`] after the
//! address is signalled, a stream from exactly that address may move the latch
//! even across IPs and SSRCs: it must pass the normal probation (N in-sequence
//! packets with one SSRC within the rebind window), it counts against
//! `max_rebindings`, and packets from the latched source do not cancel it. One
//! spoofed packet from the signalled address cannot move an established latch,
//! and after the window the signalled address has no special standing. A peer
//! behind NAT, or a carrier whose media relay sends from an address other than
//! its SDP `c=`, never sends from the signalled address and is learned as
//! before.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long after the peer's address is signalled a stream from it may
/// reclaim a latch learned from another source (see the module docs).
pub const SIGNALLED_RECLAIM_WINDOW: Duration = Duration::from_secs(10);

/// Which source may win the *initial* latch of a plain-RTP stream.
///
/// A packet that passed SRTP authentication is always eligible: the key
/// exchange already bound it to the signalled peer.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum InitialLatchPolicy {
    /// Any source (the behaviour before the restriction existed). For
    /// deployments whose peers send from addresses nobody can name.
    AnySource,
    /// Only the signalled peer's IP address (any port) or an IP address
    /// supplied as edge-observed (`UdpRtpTransport::set_trusted_source_ips`).
    /// One exception keeps NATed endpoints working when nobody supplied an
    /// observed address: while the signalled address is not globally
    /// routable (RFC 1918, CGNAT, loopback, link-local, unspecified) *and*
    /// no observed address was supplied, any source may latch. Supplying an
    /// observed address closes that exception for the leg.
    #[default]
    TrustedOrNatFallback,
    /// Only the signalled or edge-observed IP address, with no exception.
    TrustedOnly,
}

/// Whether `ip` can be the source of a packet that crossed the public
/// internet. Private, shared (CGNAT), loopback, link-local, unspecified,
/// multicast, broadcast and documentation-free unique-local addresses are
/// not.
pub fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (octets[0] == 100 && (octets[1] & 0xC0) == 64))
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_globally_routable_ip(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xFE00) == 0xFC00
                || (first & 0xFFC0) == 0xFE80)
        }
    }
}

/// Policy for learning and rebinding a symmetric-RTP destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SymmetricRtpPolicy {
    /// Whether validated inbound RTP may update the outbound destination.
    pub enabled: bool,
    /// Permit a rebind to a different IP address. The default only permits a
    /// source-port change on the already-latched IP.
    pub allow_ip_change: bool,
    /// Consecutive packets required from a new source before it becomes the
    /// outbound destination.
    pub probation_packets: u8,
    /// Maximum accepted destination changes after the initial latch.
    pub max_rebindings: u8,
    /// Maximum time allowed to complete one probation sequence.
    pub rebind_window: Duration,
    /// Largest forward RTP sequence-number jump accepted during probation.
    pub max_sequence_jump: u16,
    /// Which source may win the initial latch.
    pub initial_latch: InitialLatchPolicy,
}

impl Default for SymmetricRtpPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_ip_change: false,
            probation_packets: 3,
            max_rebindings: 2,
            rebind_window: Duration::from_secs(2),
            max_sequence_jump: 512,
            initial_latch: InitialLatchPolicy::TrustedOrNatFallback,
        }
    }
}

impl SymmetricRtpPolicy {
    /// A policy that never learns a destination from inbound RTP.
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            allow_ip_change: false,
            probation_packets: 1,
            max_rebindings: 0,
            rebind_window: Duration::from_secs(1),
            max_sequence_jump: 1,
            initial_latch: InitialLatchPolicy::AnySource,
        }
    }

    /// Validate bounds before a receive task is started.
    pub fn validate(self) -> Result<(), &'static str> {
        if self.probation_packets == 0 || self.probation_packets > 32 {
            return Err("symmetric RTP probation_packets must be between 1 and 32");
        }
        if self.rebind_window.is_zero() || self.rebind_window > Duration::from_secs(60) {
            return Err("symmetric RTP rebind_window must be greater than zero and at most 60s");
        }
        if self.max_sequence_jump == 0 || self.max_sequence_jump >= 0x8000 {
            return Err("symmetric RTP max_sequence_jump must be between 1 and 32767");
        }
        Ok(())
    }

    /// Choose which source may win the initial latch.
    pub const fn with_initial_latch(mut self, initial_latch: InitialLatchPolicy) -> Self {
        self.initial_latch = initial_latch;
        self
    }

    /// Permit authenticated deployments to opt into bounded IP changes.
    pub const fn with_ip_change(mut self, enabled: bool) -> Self {
        self.allow_ip_change = enabled;
        self
    }
}

/// Aggregate-only diagnostics. No peer address, SSRC, token, or session ID is
/// exposed, so this snapshot is safe to include in operational diagnostics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SymmetricRtpDiagnostics {
    pub destination_learned: bool,
    pub accepted_rebindings: u64,
    pub probation_packets: u64,
    pub rejected_packets: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SymmetricRtpDecision {
    Accept,
    LatchInitial,
    Probation,
    Rebind,
    Reject,
}

#[derive(Clone, Copy, Debug)]
struct LatchedSource {
    address: SocketAddr,
    ssrc: u32,
    last_sequence: u16,
}

#[derive(Clone, Copy, Debug)]
struct RebindCandidate {
    address: SocketAddr,
    ssrc: u32,
    last_sequence: u16,
    packets: u8,
    started_at: Instant,
    /// Started by a stream from the signalled address (a reclaim): packets
    /// from the latched source do not cancel it.
    reclaim: bool,
}

pub(crate) struct SymmetricRtpLearner {
    policy: SymmetricRtpPolicy,
    /// The peer's signalled RTP address (SDP or ICE) and when it was
    /// signalled, when known.
    signalled: Option<(SocketAddr, Instant)>,
    /// Whether this signalled window already spent its one reclaim.
    reclaimed: bool,
    latched: Option<LatchedSource>,
    candidate: Option<RebindCandidate>,
    rebindings: u8,
    /// IP addresses the signalling edge observed the peer at (its NAT's
    /// public address). They may win the initial latch like the signalled
    /// address.
    trusted_ips: Arc<Vec<IpAddr>>,
    /// This stream's initial latch is open to any source, whatever the
    /// policy says ([`Self::set_any_source`]).
    any_source: bool,
}

impl SymmetricRtpLearner {
    pub(crate) fn new(policy: SymmetricRtpPolicy) -> Self {
        Self {
            policy,
            signalled: None,
            reclaimed: false,
            latched: None,
            candidate: None,
            rebindings: 0,
            trusted_ips: Arc::new(Vec::new()),
            any_source: false,
        }
    }

    /// Open (or close) this stream's initial latch to any source. For a
    /// peer known to send media from an address other than the one it
    /// signals (some carriers), when the operator chose to accept that.
    pub(crate) fn set_any_source(&mut self, any_source: bool) {
        self.any_source = any_source;
    }

    /// Replace the edge-observed peer addresses.
    pub(crate) fn set_trusted_ips(&mut self, trusted_ips: Arc<Vec<IpAddr>>) {
        self.trusted_ips = trusted_ips;
    }

    /// Whether an unauthenticated packet from `source` may win the initial
    /// latch (see [`InitialLatchPolicy`]).
    pub(crate) fn initial_source_allowed(&self, source: SocketAddr) -> bool {
        if self.any_source {
            return true;
        }
        let strict = match self.policy.initial_latch {
            InitialLatchPolicy::AnySource => return true,
            InitialLatchPolicy::TrustedOrNatFallback => false,
            InitialLatchPolicy::TrustedOnly => true,
        };
        let ip = source.ip().to_canonical();
        if self
            .trusted_ips
            .iter()
            .any(|trusted| trusted.to_canonical() == ip)
        {
            return true;
        }
        match self.signalled {
            Some((signalled, _)) => {
                let signalled_ip = signalled.ip().to_canonical();
                signalled_ip == ip
                    || (!strict
                        && self.trusted_ips.is_empty()
                        && !is_globally_routable_ip(signalled_ip))
            }
            // Nothing signalled yet: nothing to compare with. Signalling an
            // address later starts a fresh latch.
            None => !strict,
        }
    }

    /// The source the stream is latched to, if any.
    pub(crate) fn latched_address(&self) -> Option<SocketAddr> {
        self.latched.map(|latched| latched.address)
    }

    pub(crate) fn reset(&mut self) {
        self.latched = None;
        self.candidate = None;
        self.rebindings = 0;
        self.reclaimed = false;
    }

    /// Record the address the peer signalled (SDP connection address or the
    /// ICE-nominated pair). See the module docs for why it outranks a learned
    /// source.
    pub(crate) fn set_signalled(&mut self, signalled: Option<(SocketAddr, Instant)>) {
        self.signalled = signalled;
        self.reclaimed = false;
    }

    /// Drop the candidate in probation unless it is a reclaim by the
    /// signalled peer: packets from a third, rejected source must not be
    /// able to cancel that.
    fn clear_learned_candidate(&mut self) {
        if !self.candidate.is_some_and(|candidate| candidate.reclaim) {
            self.candidate = None;
        }
    }

    fn reclaim_in_progress(&self) -> bool {
        self.candidate.is_some_and(|candidate| candidate.reclaim)
    }

    /// Whether a packet from `source` may start or continue a reclaim.
    fn may_reclaim(&self, source: SocketAddr, now: Instant) -> bool {
        self.signalled.is_some_and(|(address, since)| {
            address == source
                && !self.reclaimed
                && now.saturating_duration_since(since) <= SIGNALLED_RECLAIM_WINDOW
                && self.rebindings < self.policy.max_rebindings
        })
    }

    /// Probation for a stream from the signalled address. The same rules as
    /// a learned move, without the same-IP and same-SSRC-as-latched limits
    /// (the latched source is presumed stale).
    fn observe_reclaim(
        &mut self,
        source: SocketAddr,
        ssrc: u32,
        sequence: u16,
        now: Instant,
    ) -> SymmetricRtpDecision {
        let continuing = self.candidate.filter(|candidate| {
            candidate.reclaim
                && candidate.address == source
                && candidate.ssrc == ssrc
                && now.duration_since(candidate.started_at) <= self.policy.rebind_window
        });
        let candidate = match continuing {
            Some(candidate) => {
                let delta = sequence.wrapping_sub(candidate.last_sequence);
                if delta == 0 || delta > self.policy.max_sequence_jump {
                    self.candidate = None;
                    return SymmetricRtpDecision::Reject;
                }
                RebindCandidate {
                    last_sequence: sequence,
                    packets: candidate.packets.saturating_add(1),
                    ..candidate
                }
            }
            None => RebindCandidate {
                address: source,
                ssrc,
                last_sequence: sequence,
                packets: 1,
                started_at: now,
                reclaim: true,
            },
        };
        if candidate.packets >= self.policy.probation_packets {
            // One reclaim per signalled window: a spoofer cannot win it back
            // and forth within the window.
            self.reclaimed = true;
            self.accept_candidate(candidate);
            SymmetricRtpDecision::Rebind
        } else {
            self.candidate = Some(candidate);
            SymmetricRtpDecision::Probation
        }
    }

    /// [`Self::observe_packet`] for a packet that was not authenticated.
    #[cfg(test)]
    pub(crate) fn observe(
        &mut self,
        source: SocketAddr,
        ssrc: u32,
        sequence: u16,
        now: Instant,
    ) -> SymmetricRtpDecision {
        self.observe_packet(source, ssrc, sequence, now, false)
    }

    /// Decide what one inbound RTP packet does to the latch. `authenticated`
    /// is whether it passed SRTP authentication.
    pub(crate) fn observe_packet(
        &mut self,
        source: SocketAddr,
        ssrc: u32,
        sequence: u16,
        now: Instant,
        authenticated: bool,
    ) -> SymmetricRtpDecision {
        if !self.policy.enabled {
            return SymmetricRtpDecision::Accept;
        }

        let Some(mut latched) = self.latched else {
            if !authenticated && !self.initial_source_allowed(source) {
                return SymmetricRtpDecision::Reject;
            }
            self.latched = Some(LatchedSource {
                address: source,
                ssrc,
                last_sequence: sequence,
            });
            return SymmetricRtpDecision::LatchInitial;
        };

        if source == latched.address {
            // A packet from the established source wins over an in-progress
            // candidate. Legitimate SSRC changes are learned only on that
            // established tuple.
            latched.ssrc = ssrc;
            latched.last_sequence = sequence;
            self.latched = Some(latched);
            // A reclaim by the signalled peer is not cancelled by the source
            // it is reclaiming from: that source may be a stale stream that
            // never stops.
            self.clear_learned_candidate();
            return SymmetricRtpDecision::Accept;
        }

        if self.may_reclaim(source, now) {
            return self.observe_reclaim(source, ssrc, sequence, now);
        }

        if self.rebindings >= self.policy.max_rebindings
            || (!self.policy.allow_ip_change && source.ip() != latched.address.ip())
            || ssrc != latched.ssrc
        {
            self.clear_learned_candidate();
            return SymmetricRtpDecision::Reject;
        }

        let candidate = match self.candidate {
            Some(candidate)
                if !candidate.reclaim
                    && candidate.address == source
                    && candidate.ssrc == ssrc
                    && now.duration_since(candidate.started_at) <= self.policy.rebind_window =>
            {
                candidate
            }
            _ => {
                let delta = sequence.wrapping_sub(latched.last_sequence);
                if delta == 0 || delta > self.policy.max_sequence_jump {
                    self.clear_learned_candidate();
                    return SymmetricRtpDecision::Reject;
                }
                if self.reclaim_in_progress() {
                    // The signalled peer's reclaim keeps its slot; a learned
                    // move waits until it completes or lapses.
                    return SymmetricRtpDecision::Reject;
                }
                let candidate = RebindCandidate {
                    address: source,
                    ssrc,
                    last_sequence: sequence,
                    packets: 1,
                    started_at: now,
                    reclaim: false,
                };
                if self.policy.probation_packets == 1 {
                    self.accept_candidate(candidate);
                    return SymmetricRtpDecision::Rebind;
                }
                self.candidate = Some(candidate);
                return SymmetricRtpDecision::Probation;
            }
        };

        let delta = sequence.wrapping_sub(candidate.last_sequence);
        if delta == 0 || delta > self.policy.max_sequence_jump {
            self.candidate = None;
            return SymmetricRtpDecision::Reject;
        }

        let candidate = RebindCandidate {
            last_sequence: sequence,
            packets: candidate.packets.saturating_add(1),
            ..candidate
        };
        if candidate.packets >= self.policy.probation_packets {
            self.accept_candidate(candidate);
            SymmetricRtpDecision::Rebind
        } else {
            self.candidate = Some(candidate);
            SymmetricRtpDecision::Probation
        }
    }

    fn accept_candidate(&mut self, candidate: RebindCandidate) {
        self.latched = Some(LatchedSource {
            address: candidate.address,
            ssrc: candidate.ssrc,
            last_sequence: candidate.last_sequence,
        });
        self.candidate = None;
        self.rebindings = self.rebindings.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::from((ip, port))
    }

    /// S3: with a signalled peer address known, the first packet from an
    /// unrelated public address must not win the latch.
    #[test]
    fn s3_first_packet_from_an_unsignalled_address_does_not_latch() {
        let now = Instant::now();
        let mut learner = SymmetricRtpLearner::new(SymmetricRtpPolicy::default());
        let signalled = addr([198, 51, 100, 7], 20_000);
        learner.set_signalled(Some((signalled, now)));
        assert_eq!(
            learner.observe(addr([203, 0, 113, 66], 40_000), 9, 1, now),
            SymmetricRtpDecision::Reject,
            "a stranger's first packet latched the stream"
        );
        assert_eq!(learner.latched_address(), None);
        // The signalled peer still gets in, from any port of its address.
        assert_eq!(
            learner.observe(addr([198, 51, 100, 7], 20_002), 7, 100, now),
            SymmetricRtpDecision::LatchInitial
        );
    }

    /// A leg the application opened to any source latches to the first
    /// sender, as before the restriction; other legs are not affected.
    #[test]
    fn a_leg_opened_to_any_source_latches_to_the_first_sender() {
        let now = Instant::now();
        let mut learner = SymmetricRtpLearner::new(SymmetricRtpPolicy::default());
        learner.set_signalled(Some((addr([198, 51, 100, 7], 20_000), now)));
        learner.set_any_source(true);
        assert_eq!(
            learner.observe(addr([203, 0, 113, 66], 40_000), 9, 1, now),
            SymmetricRtpDecision::LatchInitial
        );
    }

    /// S3: a NATed phone signals a private address; the edge-observed
    /// public address is what may latch, and nothing else.
    #[test]
    fn s3_edge_observed_address_latches_a_natted_peer() {
        let now = Instant::now();
        let mut learner = SymmetricRtpLearner::new(SymmetricRtpPolicy::default());
        learner.set_signalled(Some((addr([192, 168, 1, 20], 16_384), now)));
        learner.set_trusted_ips(Arc::new(vec![IpAddr::from([203, 0, 113, 9])]));
        assert_eq!(
            learner.observe(addr([203, 0, 113, 66], 40_000), 9, 1, now),
            SymmetricRtpDecision::Reject
        );
        assert_eq!(
            learner.observe(addr([203, 0, 113, 9], 51_000), 7, 100, now),
            SymmetricRtpDecision::LatchInitial
        );
    }

    /// S3: with no observed address supplied, a privately-addressed peer is
    /// not locked out by default, and is under `TrustedOnly`.
    #[test]
    fn s3_nat_fallback_applies_only_without_an_observed_address() {
        let now = Instant::now();
        let private = addr([10, 0, 0, 5], 16_384);
        let nat = addr([203, 0, 113, 9], 51_000);

        let mut fallback = SymmetricRtpLearner::new(SymmetricRtpPolicy::default());
        fallback.set_signalled(Some((private, now)));
        assert_eq!(
            fallback.observe(nat, 7, 100, now),
            SymmetricRtpDecision::LatchInitial
        );

        let mut strict = SymmetricRtpLearner::new(
            SymmetricRtpPolicy::default().with_initial_latch(InitialLatchPolicy::TrustedOnly),
        );
        strict.set_signalled(Some((private, now)));
        assert_eq!(
            strict.observe(nat, 7, 100, now),
            SymmetricRtpDecision::Reject
        );

        let mut legacy = SymmetricRtpLearner::new(
            SymmetricRtpPolicy::default().with_initial_latch(InitialLatchPolicy::AnySource),
        );
        legacy.set_signalled(Some((addr([198, 51, 100, 7], 20_000), now)));
        assert_eq!(
            legacy.observe(nat, 7, 100, now),
            SymmetricRtpDecision::LatchInitial
        );
    }

    /// S3: an SRTP-authenticated packet is the peer wherever it comes from.
    #[test]
    fn s3_authenticated_packets_latch_from_any_address() {
        let now = Instant::now();
        let mut learner = SymmetricRtpLearner::new(SymmetricRtpPolicy::default());
        learner.set_signalled(Some((addr([198, 51, 100, 7], 20_000), now)));
        assert_eq!(
            learner.observe_packet(addr([203, 0, 113, 66], 40_000), 9, 1, now, true),
            SymmetricRtpDecision::LatchInitial
        );
    }

    #[test]
    fn rebind_requires_probation_and_preserves_same_ip_by_default() {
        let now = Instant::now();
        let mut learner = SymmetricRtpLearner::new(SymmetricRtpPolicy::default());
        let original = addr([192, 0, 2, 10], 20_000);
        let rebound = addr([192, 0, 2, 10], 30_000);

        assert_eq!(
            learner.observe(original, 7, 100, now),
            SymmetricRtpDecision::LatchInitial
        );
        assert_eq!(
            learner.observe(rebound, 7, 101, now),
            SymmetricRtpDecision::Probation
        );
        assert_eq!(
            learner.observe(rebound, 7, 102, now),
            SymmetricRtpDecision::Probation
        );
        assert_eq!(
            learner.observe(rebound, 7, 103, now),
            SymmetricRtpDecision::Rebind
        );
        assert_eq!(
            learner.observe(rebound, 7, 104, now),
            SymmetricRtpDecision::Accept
        );
    }

    #[test]
    fn different_ip_ssrc_and_large_jump_are_rejected() {
        let now = Instant::now();
        let mut learner = SymmetricRtpLearner::new(SymmetricRtpPolicy::default());
        let original = addr([192, 0, 2, 10], 20_000);
        assert_eq!(
            learner.observe(original, 7, 100, now),
            SymmetricRtpDecision::LatchInitial
        );
        assert_eq!(
            learner.observe(addr([198, 51, 100, 1], 20_001), 7, 101, now),
            SymmetricRtpDecision::Reject
        );
        assert_eq!(
            learner.observe(addr([192, 0, 2, 10], 20_001), 8, 101, now),
            SymmetricRtpDecision::Reject
        );
        assert_eq!(
            learner.observe(addr([192, 0, 2, 10], 20_001), 7, 10_000, now),
            SymmetricRtpDecision::Reject
        );
    }

    #[test]
    fn established_source_cancels_spoof_candidate() {
        let now = Instant::now();
        let mut learner = SymmetricRtpLearner::new(SymmetricRtpPolicy::default());
        let original = addr([192, 0, 2, 10], 20_000);
        let candidate = addr([192, 0, 2, 10], 20_001);
        learner.observe(original, 7, 100, now);
        assert_eq!(
            learner.observe(candidate, 7, 101, now),
            SymmetricRtpDecision::Probation
        );
        assert_eq!(
            learner.observe(original, 7, 101, now),
            SymmetricRtpDecision::Accept
        );
        assert_eq!(
            learner.observe(candidate, 7, 102, now),
            SymmetricRtpDecision::Probation
        );
    }
    const SIGNALLED: [u8; 4] = [203, 0, 113, 5];

    /// A learner whose peer signalled `203.0.113.5:44276` at `now`, latched
    /// onto a stale stream from `stale` that arrived first.
    ///
    /// The initial latch is left open to any source: these tests are about
    /// reclaiming a latch once it is held, and a stale stream from another
    /// IP address only gets that far under `AnySource` (the default refuses
    /// it at the first packet, see the `s3_` tests).
    fn latched_to_stale(now: Instant, stale: SocketAddr) -> (SymmetricRtpLearner, SocketAddr) {
        let mut learner = SymmetricRtpLearner::new(
            SymmetricRtpPolicy::default().with_initial_latch(InitialLatchPolicy::AnySource),
        );
        let signalled = addr(SIGNALLED, 44_276);
        learner.set_signalled(Some((signalled, now)));
        assert_eq!(
            learner.observe(stale, 99, 5_000, now),
            SymmetricRtpDecision::LatchInitial
        );
        (learner, signalled)
    }

    #[test]
    fn signalled_peer_reclaims_a_stale_latch_after_probation_despite_the_stale_stream() {
        let now = Instant::now();
        let stale = addr(SIGNALLED, 51_000);
        let (mut learner, signalled) = latched_to_stale(now, stale);
        // The real peer and the stale stream interleave; the stale packets
        // must not cancel the reclaim.
        assert_eq!(
            learner.observe(signalled, 7, 100, now),
            SymmetricRtpDecision::Probation
        );
        assert_eq!(
            learner.observe(stale, 99, 5_001, now),
            SymmetricRtpDecision::Accept
        );
        assert_eq!(
            learner.observe(signalled, 7, 101, now),
            SymmetricRtpDecision::Probation
        );
        assert_eq!(
            learner.observe(stale, 99, 5_002, now),
            SymmetricRtpDecision::Accept
        );
        assert_eq!(
            learner.observe(signalled, 7, 102, now),
            SymmetricRtpDecision::Rebind
        );
        assert_eq!(
            learner.observe(signalled, 7, 103, now),
            SymmetricRtpDecision::Accept
        );
        // The stale stream (other SSRC) cannot take it back.
        assert_eq!(
            learner.observe(stale, 99, 5_003, now),
            SymmetricRtpDecision::Reject
        );
    }

    #[test]
    fn signalled_peer_on_another_ip_reclaims_after_probation() {
        let now = Instant::now();
        let (mut learner, signalled) = latched_to_stale(now, addr([198, 51, 100, 9], 40_000));
        for sequence in 100..102 {
            assert_eq!(
                learner.observe(signalled, 7, sequence, now),
                SymmetricRtpDecision::Probation
            );
        }
        assert_eq!(
            learner.observe(signalled, 7, 102, now),
            SymmetricRtpDecision::Rebind
        );
    }

    #[test]
    fn one_spoofed_packet_from_the_signalled_address_cannot_steal_the_latch() {
        let now = Instant::now();
        // A carrier whose relay sends from another address than its c=.
        let relay = addr([198, 51, 100, 20], 30_000);
        let (mut learner, signalled) = latched_to_stale(now, relay);
        assert_eq!(
            learner.observe(signalled, 1234, 9, now),
            SymmetricRtpDecision::Probation
        );
        for sequence in 5_001..5_010 {
            assert_eq!(
                learner.observe(relay, 99, sequence, now),
                SymmetricRtpDecision::Accept,
                "the relay keeps the latch"
            );
        }
        // Out-of-sequence or other-SSRC follow-ups do not complete it either.
        assert_eq!(
            learner.observe(signalled, 1234, 9, now),
            SymmetricRtpDecision::Reject
        );
        assert_eq!(
            learner.observe(signalled, 4321, 10, now),
            SymmetricRtpDecision::Probation
        );
        assert_eq!(
            learner.observe(relay, 99, 5_010, now),
            SymmetricRtpDecision::Accept
        );
    }

    #[test]
    fn a_relay_sending_from_another_address_than_c_latches_and_stays() {
        let now = Instant::now();
        let relay = addr([198, 51, 100, 20], 30_000);
        // By default such a relay must be named (S3)...
        let mut unnamed = SymmetricRtpLearner::new(SymmetricRtpPolicy::default());
        unnamed.set_signalled(Some((addr(SIGNALLED, 44_276), now)));
        assert_eq!(
            unnamed.observe(relay, 7, 100, now),
            SymmetricRtpDecision::Reject
        );
        // ...as an observed address of the peer.
        let mut learner = SymmetricRtpLearner::new(SymmetricRtpPolicy::default());
        learner.set_signalled(Some((addr(SIGNALLED, 44_276), now)));
        learner.set_trusted_ips(Arc::new(vec![relay.ip()]));
        assert_eq!(
            learner.observe(relay, 7, 100, now),
            SymmetricRtpDecision::LatchInitial
        );
        for sequence in 101..200 {
            assert_eq!(
                learner.observe(relay, 7, sequence, now),
                SymmetricRtpDecision::Accept
            );
        }
    }

    #[test]
    fn the_signalled_address_has_no_standing_after_the_window() {
        let now = Instant::now();
        let stale = addr(SIGNALLED, 51_000);
        let (mut learner, signalled) = latched_to_stale(now, stale);
        let late = now + SIGNALLED_RECLAIM_WINDOW + Duration::from_millis(1);
        // Same IP, other SSRC than the latch: an ordinary move, refused.
        assert_eq!(
            learner.observe(signalled, 7, 100, late),
            SymmetricRtpDecision::Reject
        );
    }

    #[test]
    fn a_reclaim_counts_against_max_rebindings() {
        let now = Instant::now();
        let policy = SymmetricRtpPolicy {
            max_rebindings: 1,
            ..SymmetricRtpPolicy::default()
        };
        let mut learner = SymmetricRtpLearner::new(policy);
        let signalled = addr(SIGNALLED, 44_276);
        learner.set_signalled(Some((signalled, now)));
        let stale = addr(SIGNALLED, 51_000);
        learner.observe(stale, 99, 5_000, now);
        for sequence in 100..103 {
            learner.observe(signalled, 7, sequence, now);
        }
        assert_eq!(learner.rebindings, 1);
        // The budget is spent: even a same-SSRC, same-IP move is refused now.
        let other_port = addr(SIGNALLED, 44_300);
        assert_eq!(
            learner.observe(other_port, 7, 103, now),
            SymmetricRtpDecision::Reject
        );
        // The budget is per learner generation: `set_remote_rtp_addr` (every
        // re-INVITE or ICE retarget) bumps the transport's generation and the
        // receive loop resets the learner, so a new signalled address starts
        // with a fresh budget and window, as the transport does it.
        learner.reset();
        learner.set_signalled(Some((other_port, now)));
        assert_eq!(learner.rebindings, 0);
        assert_eq!(
            learner.observe(stale, 99, 5_001, now),
            SymmetricRtpDecision::LatchInitial
        );
        for sequence in 104..106 {
            assert_eq!(
                learner.observe(other_port, 7, sequence, now),
                SymmetricRtpDecision::Probation
            );
        }
        assert_eq!(
            learner.observe(other_port, 7, 106, now),
            SymmetricRtpDecision::Rebind
        );
    }

    #[test]
    fn only_one_reclaim_per_signalled_window() {
        let now = Instant::now();
        // A generous budget, so only the one-per-window rule can refuse.
        let policy = SymmetricRtpPolicy {
            max_rebindings: 8,
            ..SymmetricRtpPolicy::default()
        };
        let mut learner = SymmetricRtpLearner::new(policy);
        let signalled = addr(SIGNALLED, 44_276);
        learner.set_signalled(Some((signalled, now)));
        let stale = addr(SIGNALLED, 51_000);
        learner.observe(stale, 99, 5_000, now);
        for sequence in 100..103 {
            learner.observe(signalled, 7, sequence, now);
        }
        assert_eq!(learner.rebindings, 1);
        // Something else learns the latch away (same IP, same SSRC)...
        let elsewhere = addr(SIGNALLED, 52_000);
        for sequence in 103..106 {
            learner.observe(elsewhere, 7, sequence, now);
        }
        assert_eq!(learner.rebindings, 2);
        // ...and a stream from the signalled address with another SSRC
        // cannot reclaim again inside the same window.
        for sequence in 200..210 {
            assert_ne!(
                learner.observe(signalled, 8, sequence, now),
                SymmetricRtpDecision::Rebind,
                "a second reclaim in one window must not be granted"
            );
        }
        assert_eq!(learner.rebindings, 2);
    }

    #[test]
    fn a_rejected_third_source_does_not_cancel_a_reclaim() {
        let now = Instant::now();
        let stale = addr(SIGNALLED, 51_000);
        let (mut learner, signalled) = latched_to_stale(now, stale);
        let third = addr([198, 51, 100, 77], 9_000);
        assert_eq!(
            learner.observe(signalled, 7, 100, now),
            SymmetricRtpDecision::Probation
        );
        // Another IP: rejected, and the reclaim survives.
        assert_eq!(
            learner.observe(third, 99, 5_001, now),
            SymmetricRtpDecision::Reject
        );
        // Same IP, same SSRC as the latch, far sequence jump: rejected too.
        assert_eq!(
            learner.observe(addr(SIGNALLED, 53_000), 99, 40_000, now),
            SymmetricRtpDecision::Reject
        );
        // Same IP, same SSRC, in sequence: would start a learned move, but
        // the reclaim keeps its slot.
        assert_eq!(
            learner.observe(addr(SIGNALLED, 53_000), 99, 5_002, now),
            SymmetricRtpDecision::Reject
        );
        assert_eq!(
            learner.observe(signalled, 7, 101, now),
            SymmetricRtpDecision::Probation
        );
        assert_eq!(
            learner.observe(signalled, 7, 102, now),
            SymmetricRtpDecision::Rebind
        );
    }

    #[test]
    fn nat_peer_that_never_uses_its_signalled_address_is_learned_as_before() {
        let now = Instant::now();
        let mut learner = SymmetricRtpLearner::new(SymmetricRtpPolicy::default());
        // A phone behind NAT signals its private address.
        learner.set_signalled(Some((addr([10, 0, 0, 7], 4_000), now)));
        let public = addr([192, 0, 2, 10], 20_000);
        assert_eq!(
            learner.observe(public, 7, 100, now),
            SymmetricRtpDecision::LatchInitial
        );
        assert_eq!(
            learner.observe(public, 7, 101, now),
            SymmetricRtpDecision::Accept
        );
        assert_eq!(
            learner.observe(addr([198, 51, 100, 1], 20_001), 7, 102, now),
            SymmetricRtpDecision::Reject
        );
    }
}
