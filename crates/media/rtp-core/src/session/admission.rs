//! Admission of remote SSRCs into a session's stream table.
//!
//! Every packet that reaches a session came from the latched (or signalled)
//! transport address, but that does not make its SSRC a stream worth a
//! record: a peer, or anyone able to send from its address, could otherwise
//! grow the table without bound by cycling SSRCs. So:
//!
//! - the first stream of a session (or the first after every older one went
//!   idle) is admitted with its first packet, so no call start is clipped;
//! - any further SSRC needs [`NEW_SSRC_PROBATION_PACKETS`] packets in
//!   sequence order (RFC 3550 appendix A.1 probation) before it gets a
//!   record; the packets before that are dropped;
//! - a session keeps at most [`MAX_REMOTE_SSRCS`] records; records idle for
//!   [`SSRC_IDLE_EXPIRY`] are expired, and the least recently active one
//!   makes room when the table is still full.

use std::time::{Duration, Instant};

/// Most remote SSRC records one session (call leg) keeps.
pub const MAX_REMOTE_SSRCS: usize = 8;

/// Packets in sequence order a new SSRC must send before it is admitted
/// next to a live stream.
pub const NEW_SSRC_PROBATION_PACKETS: u8 = 3;

/// A record that received nothing for this long is expired.
pub const SSRC_IDLE_EXPIRY: Duration = Duration::from_secs(30);

/// Candidates tracked at once. More than this and the oldest is forgotten.
const MAX_PENDING: usize = 8;

/// Time one probation may take.
const PROBATION_WINDOW: Duration = Duration::from_secs(2);

/// Largest forward step between two probation packets.
const MAX_PROBATION_STEP: u16 = 16;

#[derive(Clone, Copy, Debug)]
struct Pending {
    ssrc: u32,
    last_sequence: u16,
    packets: u8,
    started_at: Instant,
}

/// Probation state for SSRCs that have no stream record yet.
#[derive(Debug, Default)]
pub(crate) struct SsrcAdmission {
    pending: Vec<Pending>,
}

impl SsrcAdmission {
    /// Whether a packet of an SSRC without a record admits it now.
    /// `table_is_empty` is whether the session has no live record at all.
    pub(crate) fn admits(
        &mut self,
        ssrc: u32,
        sequence: u16,
        now: Instant,
        table_is_empty: bool,
    ) -> bool {
        if table_is_empty {
            self.pending.retain(|pending| pending.ssrc != ssrc);
            return true;
        }
        self.pending.retain(|pending| {
            now.saturating_duration_since(pending.started_at) <= PROBATION_WINDOW
        });
        if let Some(index) = self.pending.iter().position(|pending| pending.ssrc == ssrc) {
            let pending = &mut self.pending[index];
            let step = sequence.wrapping_sub(pending.last_sequence);
            if step == 0 || step > MAX_PROBATION_STEP {
                // Out of order: probation starts over with this packet.
                *pending = Pending {
                    ssrc,
                    last_sequence: sequence,
                    packets: 1,
                    started_at: now,
                };
                return false;
            }
            pending.last_sequence = sequence;
            pending.packets = pending.packets.saturating_add(1);
            if pending.packets >= NEW_SSRC_PROBATION_PACKETS {
                self.pending.swap_remove(index);
                return true;
            }
            return false;
        }
        if self.pending.len() >= MAX_PENDING {
            if let Some(oldest) = self
                .pending
                .iter()
                .enumerate()
                .min_by_key(|(_, pending)| pending.started_at)
                .map(|(index, _)| index)
            {
                self.pending.swap_remove(oldest);
            }
        }
        self.pending.push(Pending {
            ssrc,
            last_sequence: sequence,
            packets: 1,
            started_at: now,
        });
        false
    }

    #[cfg(test)]
    fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

/// Which records to drop before one more is added: every record idle for
/// [`SSRC_IDLE_EXPIRY`], then the least recently active ones until there is
/// room under [`MAX_REMOTE_SSRCS`]. `records` is `(ssrc, last packet time)`.
pub(crate) fn records_to_drop(records: &[(u32, Instant)], now: Instant) -> Vec<u32> {
    let mut live: Vec<(u32, Instant)> = Vec::with_capacity(records.len());
    let mut drop = Vec::new();
    for &(ssrc, last) in records {
        if now.saturating_duration_since(last) >= SSRC_IDLE_EXPIRY {
            drop.push(ssrc);
        } else {
            live.push((ssrc, last));
        }
    }
    live.sort_by_key(|&(_, last)| last);
    let excess = (live.len() + 1).saturating_sub(MAX_REMOTE_SSRCS);
    drop.extend(live.iter().take(excess).map(|&(ssrc, _)| ssrc));
    drop
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_stream_is_admitted_at_once_and_later_ones_after_probation() {
        let now = Instant::now();
        let mut admission = SsrcAdmission::default();
        assert!(admission.admits(1, 500, now, true));
        assert!(!admission.admits(2, 10, now, false));
        assert!(!admission.admits(2, 11, now, false));
        assert!(admission.admits(2, 12, now, false));
        assert_eq!(admission.pending_len(), 0);
    }

    #[test]
    fn out_of_order_or_slow_probation_starts_over() {
        let now = Instant::now();
        let mut admission = SsrcAdmission::default();
        assert!(!admission.admits(2, 10, now, false));
        assert!(!admission.admits(2, 11, now, false));
        // A repeat and a wild jump are not "in order".
        assert!(!admission.admits(2, 11, now, false));
        assert!(!admission.admits(2, 9_000, now, false));
        assert!(!admission.admits(2, 9_001, now, false));
        assert!(admission.admits(2, 9_002, now, false));

        assert!(!admission.admits(3, 1, now, false));
        assert!(!admission.admits(3, 2, now, false));
        let late = now + PROBATION_WINDOW + Duration::from_millis(1);
        assert!(!admission.admits(3, 3, late, false));
    }

    #[test]
    fn pending_candidates_are_bounded() {
        let now = Instant::now();
        let mut admission = SsrcAdmission::default();
        for ssrc in 0..1_000u32 {
            assert!(!admission.admits(ssrc, 1, now, false));
        }
        assert!(admission.pending_len() <= MAX_PENDING);
    }

    #[test]
    fn idle_records_expire_and_the_table_keeps_room_for_one_more() {
        let now = Instant::now();
        let fresh = now - Duration::from_secs(1);
        let idle = now - SSRC_IDLE_EXPIRY;
        assert_eq!(records_to_drop(&[(1, fresh), (2, idle)], now), vec![2]);

        let full: Vec<(u32, Instant)> = (0..MAX_REMOTE_SSRCS as u32)
            .map(|ssrc| (ssrc, now - Duration::from_millis(u64::from(ssrc) * 10)))
            .collect();
        // The least recently active record makes room.
        assert_eq!(
            records_to_drop(&full, now),
            vec![MAX_REMOTE_SSRCS as u32 - 1]
        );
        assert!(records_to_drop(&full[..MAX_REMOTE_SSRCS - 1], now).is_empty());
    }
}
