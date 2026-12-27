use std::{mem, time::Instant};

use crate::field_budget::{MAX_RPC_FIELDS, count_fields};

/// An honest peer outside our mesh sends up to 266,000 fields a slot at one
/// million validators on every subnet, and about 570,000 when it catches up
/// after a stall.
const RPC_FIELDS_PER_SLOT: u32 = 64 * MAX_RPC_FIELDS;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FrameDecision {
    Decode,
    TooManyFields,
    OverAllowance { first: bool },
}

/// What a peer has spent of its fields per slot, repaid continuously.
#[derive(Default)]
pub(crate) struct FieldAllowance {
    /// In fields × slot nanos so sub-field repayments accumulate exactly.
    spent: u128,
    repaid_at: Option<Instant>,
    exhausted: bool,
}

impl FieldAllowance {
    /// Charges the fields walked, also for a frame that is not decoded.
    pub(crate) fn admit(&mut self, rpc: &[u8], slot_nanos: u128, now: Instant) -> FrameDecision {
        self.repay(now);
        let capacity = u128::from(RPC_FIELDS_PER_SLOT) * slot_nanos;
        // Repayment lets a few fields through at a time. Without this gap a
        // flooding peer would run out again on every other frame.
        if self.spent <= capacity / 2 {
            self.exhausted = false;
        }

        let left = capacity.saturating_sub(self.spent) / slot_nanos;
        let limit = left.min(u128::from(MAX_RPC_FIELDS)) as u32;
        let fields = count_fields(rpc, limit);
        self.spent += u128::from(fields.unwrap_or(limit)) * slot_nanos;

        if fields.is_some() {
            FrameDecision::Decode
        } else if limit == MAX_RPC_FIELDS {
            FrameDecision::TooManyFields
        } else {
            FrameDecision::OverAllowance { first: !mem::replace(&mut self.exhausted, true) }
        }
    }

    pub(crate) fn merge(&mut self, mut other: Self) {
        if let Some(latest) = self.repaid_at.max(other.repaid_at) {
            self.repay(latest);
            other.repay(latest);
        }
        self.spent += other.spent;
        self.exhausted |= other.exhausted;
    }

    fn repay(&mut self, now: Instant) {
        if let Some(repaid_at) = self.repaid_at {
            let elapsed = now.saturating_duration_since(repaid_at).as_nanos();
            self.spent = self.spent.saturating_sub(elapsed * u128::from(RPC_FIELDS_PER_SLOT));
        }
        self.repaid_at = self.repaid_at.max(Some(now));
    }
}

#[cfg(test)]
mod tests {
    use std::{iter, time::Duration};

    use FrameDecision::*;

    use super::*;

    const SLOT: Duration = Duration::from_secs(12);
    const FULL_FRAMES: u32 = RPC_FIELDS_PER_SLOT / MAX_RPC_FIELDS;

    fn frame(fields: u32) -> Vec<u8> {
        // RPC.subscriptions, length 0.
        [0x0a, 0x00].repeat(fields as usize)
    }

    impl FieldAllowance {
        fn receive(&mut self, fields: u32, now: Instant) -> FrameDecision {
            self.admit(&frame(fields), SLOT.as_nanos(), now)
        }

        fn exhaust(&mut self, now: Instant) {
            for _ in 0..FULL_FRAMES {
                assert_eq!(self.receive(MAX_RPC_FIELDS, now), Decode);
            }
            assert_eq!(self.receive(1, now), OverAllowance { first: true });
        }
    }

    #[test]
    fn fields_return_with_time_up_to_one_slot() {
        let start = Instant::now();
        let mut peer = FieldAllowance::default();
        peer.exhaust(start);

        let quarter = start + SLOT / 4;
        for _ in 0..FULL_FRAMES / 4 {
            assert_eq!(peer.receive(MAX_RPC_FIELDS, quarter), Decode);
        }
        assert_eq!(peer.receive(1, quarter), OverAllowance { first: false });

        peer.exhaust(quarter + 10 * SLOT);
    }

    #[test]
    fn running_out_is_reported_again_only_after_half_a_slot() {
        let start = Instant::now();
        let mut peer = FieldAllowance::default();
        peer.exhaust(start);
        let soon = start + SLOT / 100;
        for (now, first) in [(soon, false), (soon + SLOT / 2, true)] {
            assert_eq!(peer.receive(1, now), Decode);
            let refused = iter::repeat_with(|| peer.receive(MAX_RPC_FIELDS, now))
                .find(|decision| *decision != Decode);
            assert_eq!(refused, Some(OverAllowance { first }));
        }
    }

    #[test]
    fn refused_and_malformed_frames_are_charged_for_the_walk() {
        let now = Instant::now();
        let mut peer = FieldAllowance::default();
        assert_eq!(peer.receive(MAX_RPC_FIELDS + 1, now), TooManyFields);
        let mut malformed = frame(MAX_RPC_FIELDS - 1);
        malformed.push(0x0a);
        assert_eq!(peer.admit(&malformed, SLOT.as_nanos(), now), Decode);
        for _ in 2..FULL_FRAMES {
            assert_eq!(peer.receive(MAX_RPC_FIELDS, now), Decode);
        }
        assert_eq!(peer.receive(1, now), OverAllowance { first: true });
    }

    #[test]
    fn honest_peaks_are_never_refused() {
        const FRAME: u32 = 3;
        // Every slot's traffic arrives at once, at one million validators.
        let mut steady = FieldAllowance::default();
        let start = Instant::now();
        for slot in 0..4 {
            for _ in 0..265_898u32.div_ceil(FRAME) {
                assert_eq!(steady.receive(FRAME, start + slot * SLOT), Decode);
            }
        }
        // A stalled peer that catches up.
        for _ in 0..570_000u32.div_ceil(FRAME) {
            assert_eq!(steady.receive(FRAME, start + 4 * SLOT), Decode);
        }
    }
}
