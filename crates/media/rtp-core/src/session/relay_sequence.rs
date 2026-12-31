//! Sequence numbers for packets relayed onto a session's outgoing stream.
//!
//! A session sends on one SSRC with one sequence space. Packets the session
//! produces itself (its own audio, DTMF, comfort noise) take the next number.
//! A packet relayed from another stream is different: the far end's jitter
//! buffer, loss concealment and RTCP loss figures all read the sequence
//! numbers, so a packet the source stream lost on the way to us must be
//! missing on the way out as well, and a packet that arrived out of order
//! must leave with the number that says so. Numbering relayed packets
//! contiguously in arrival order hides both.
//!
//! [`RelaySequence`] keeps a relayed source's numbers at a fixed offset from
//! the numbers it arrived with. The offset is re-anchored, so the output
//! continues with the next number, when the source changes, when its clock
//! was re-anchored (a new stream behind the same source), or when its
//! numbers jump further than loss or reordering explain. Packets of the
//! source that are deliberately not relayed (telephone-events, which the
//! application re-sends as its own; payload types the destination did not
//! negotiate) are stepped over, so they do not show as loss.

use super::timeline::TimelineSource;

/// A forward step in the source's numbers larger than this is a new
/// numbering, not loss: about a minute of 20 ms packets.
const MAX_FORWARD_GAP: i16 = 3_000;
/// A packet this far behind the newest one is still a late packet.
const MAX_LATE: i16 = 100;
/// Skipped source numbers remembered until the stream passes them.
const MAX_SKIPPED: usize = 128;

#[derive(Debug, Clone)]
struct Anchor {
    source: TimelineSource,
    /// Output = source number + offset (wrapping).
    offset: u16,
    /// The newest source number relayed.
    last_source: u16,
    /// Late packets that map at or before this output number may collide
    /// with a number another packet took, and get a fresh one instead.
    floor: u16,
    /// Source numbers newer than `last_source` that are not relayed.
    skipped: Vec<u16>,
}

/// `a` is strictly before `b` in wrapping sequence order.
fn before(a: u16, b: u16) -> bool {
    a != b && b.wrapping_sub(a) < 0x8000
}

/// Maps a relayed source's sequence numbers onto a session's own.
#[derive(Debug, Default)]
pub(crate) struct RelaySequence {
    anchor: Option<Anchor>,
}

impl RelaySequence {
    /// The number to send a relayed packet with, and the session's next
    /// free number afterwards.
    ///
    /// `next` is the session's next free number, `source_sequence` the
    /// number the packet arrived with, `reanchored` whether the packet
    /// starts the source afresh on the session's timeline.
    pub(crate) fn assign(
        &mut self,
        next: u16,
        source: TimelineSource,
        source_sequence: u16,
        reanchored: bool,
    ) -> (u16, u16) {
        if let Some(anchor) = self
            .anchor
            .as_mut()
            .filter(|anchor| anchor.source == source && !reanchored)
        {
            let delta = source_sequence.wrapping_sub(anchor.last_source) as i16;
            if (1..=MAX_FORWARD_GAP).contains(&delta) {
                let skipped = anchor
                    .skipped
                    .iter()
                    .filter(|skipped| before(**skipped, source_sequence))
                    .count() as u16;
                anchor
                    .skipped
                    .retain(|skipped| before(source_sequence, *skipped));
                anchor.offset = anchor.offset.wrapping_sub(skipped);
                let mut output = source_sequence.wrapping_add(anchor.offset);
                let taken = before(output, next);
                if taken {
                    // Packets of the session's own (DTMF, its own audio)
                    // took numbers since the last relayed packet.
                    anchor.offset = anchor.offset.wrapping_add(next.wrapping_sub(output));
                    output = next;
                }
                if taken || skipped > 0 {
                    anchor.floor = output.wrapping_sub(1);
                }
                anchor.last_source = source_sequence;
                return (output, output.wrapping_add(1));
            }
            if (-MAX_LATE..=0).contains(&delta) {
                let output = source_sequence.wrapping_add(anchor.offset);
                if before(anchor.floor, output) && before(output, next) {
                    // A late or duplicated packet keeps the number that
                    // says where it belongs.
                    return (output, next);
                }
                return (next, next.wrapping_add(1));
            }
        }
        self.anchor = Some(Anchor {
            source,
            offset: next.wrapping_sub(source_sequence),
            last_source: source_sequence,
            floor: next.wrapping_sub(1),
            skipped: Vec::new(),
        });
        (next, next.wrapping_add(1))
    }

    /// A packet of `source` with this number arrived and is not relayed:
    /// the numbers that follow close up over it.
    pub(crate) fn skip(&mut self, source: TimelineSource, source_sequence: u16) {
        let Some(anchor) = self
            .anchor
            .as_mut()
            .filter(|anchor| anchor.source == source)
        else {
            return;
        };
        let delta = source_sequence.wrapping_sub(anchor.last_source) as i16;
        if (1..=MAX_FORWARD_GAP).contains(&delta)
            && !anchor.skipped.contains(&source_sequence)
            && anchor.skipped.len() < MAX_SKIPPED
        {
            anchor.skipped.push(source_sequence);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Relay `arrivals` (source numbers) starting at session number `next`.
    fn relay(map: &mut RelaySequence, next: &mut u16, source: TimelineSource, arrival: u16) -> u16 {
        let (output, after) = map.assign(*next, source, arrival, false);
        *next = after;
        output
    }

    #[test]
    fn a_lost_packet_leaves_the_same_gap() {
        let source = TimelineSource::new_origin();
        let mut map = RelaySequence::default();
        let mut next = 500;
        let out: Vec<u16> = [10u16, 11, 13, 14, 17]
            .into_iter()
            .map(|arrival| relay(&mut map, &mut next, source, arrival))
            .collect();
        assert_eq!(out, [500, 501, 503, 504, 507]);
        assert_eq!(next, 508);
    }

    #[test]
    fn reordered_and_duplicated_packets_keep_their_numbers() {
        let source = TimelineSource::new_origin();
        let mut map = RelaySequence::default();
        let mut next = 65_530;
        let out: Vec<u16> = [100u16, 102, 101, 103, 103, 104]
            .into_iter()
            .map(|arrival| relay(&mut map, &mut next, source, arrival))
            .collect();
        assert_eq!(out, [65_530, 65_532, 65_531, 65_533, 65_533, 65_534]);
        // Across the 16-bit wrap too.
        let out: Vec<u16> = [106u16, 105, 107]
            .into_iter()
            .map(|arrival| relay(&mut map, &mut next, source, arrival))
            .collect();
        assert_eq!(out, [0, 65_535, 1]);
    }

    #[test]
    fn a_new_source_or_a_reanchored_one_continues_with_the_next_number() {
        let first = TimelineSource::new_origin();
        let second = TimelineSource::new_origin();
        let mut map = RelaySequence::default();
        let mut next = 40;
        assert_eq!(relay(&mut map, &mut next, first, 7_000), 40);
        assert_eq!(relay(&mut map, &mut next, first, 7_002), 42);
        // Another source: no gap of 20 000, the next number.
        assert_eq!(relay(&mut map, &mut next, second, 27_002), 43);
        assert_eq!(relay(&mut map, &mut next, second, 27_003), 44);
        // The same source restarted behind the relay.
        let (output, after) = map.assign(next, second, 27_010, true);
        assert_eq!((output, after), (45, 46));
        next = after;
        // A jump no loss explains is a new numbering as well.
        assert_eq!(relay(&mut map, &mut next, second, 2), 46);
        assert_eq!(relay(&mut map, &mut next, second, 3), 47);
    }

    #[test]
    fn the_sessions_own_packets_never_share_a_number_with_relayed_ones() {
        let source = TimelineSource::new_origin();
        let mut map = RelaySequence::default();
        let mut next = 100;
        assert_eq!(relay(&mut map, &mut next, source, 10), 100);
        assert_eq!(relay(&mut map, &mut next, source, 11), 101);
        // Three DTMF packets of the session's own take 102..=104.
        next = next.wrapping_add(3);
        assert_eq!(relay(&mut map, &mut next, source, 12), 105);
        // A late packet from before them cannot have its old place: the
        // numbers moved. It is sent, with a fresh number.
        assert_eq!(relay(&mut map, &mut next, source, 9), 106);
        // The source lost 14; the gap is kept.
        assert_eq!(relay(&mut map, &mut next, source, 13), 107);
        assert_eq!(relay(&mut map, &mut next, source, 15), 109);
        assert_eq!(relay(&mut map, &mut next, source, 14), 108);
    }

    #[test]
    fn packets_that_are_not_relayed_do_not_show_as_loss() {
        let source = TimelineSource::new_origin();
        let mut map = RelaySequence::default();
        let mut next = 100;
        assert_eq!(relay(&mut map, &mut next, source, 10), 100);
        // 11..=13 were telephone-event packets, handed up as a digit.
        for event in 11..=13u16 {
            map.skip(source, event);
        }
        assert_eq!(relay(&mut map, &mut next, source, 14), 101);
        // A real loss after them still shows.
        assert_eq!(relay(&mut map, &mut next, source, 16), 103);
        // A skip that was itself preceded by loss keeps the loss.
        map.skip(source, 18);
        assert_eq!(relay(&mut map, &mut next, source, 19), 105);
    }
}
