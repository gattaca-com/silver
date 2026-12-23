use std::{
    hash::{Hash, Hasher},
    time::{Duration, Instant},
};

const NANOS_PER_SEC: u64 = 1_000_000_000;

pub(super) const fn nanos(span: Duration) -> u64 {
    span.as_nanos() as u64
}

/// `Duration::as_secs_f64`, to the bit.
#[inline]
pub(super) fn secs(nanos: u64) -> f64 {
    if nanos < NANOS_PER_SEC { nanos as f64 / NANOS_PER_SEC as f64 } else { long_secs(nanos) }
}

#[cold]
#[inline(never)]
fn long_secs(nanos: u64) -> f64 {
    (nanos / NANOS_PER_SEC) as f64 + (nanos % NANOS_PER_SEC) as f64 / NANOS_PER_SEC as f64
}

/// `Duration::mul_f64`, to the bit.
#[inline]
pub(super) fn scaled(span: u64, by: f64) -> u64 {
    nanos(Duration::from_secs_f64(secs(span) * by))
}

/// An `Instant` packed into a word: whole seconds over `NANOS_BITS` bits of
/// nanoseconds. Packs with one instruction and keeps the order.
///
/// `Instant` offers only arithmetic to get at its reading, which the standard
/// library does not inline: a subtraction costs more than all else a call to
/// the controller does. An `Instant` hashes as its seconds and nanoseconds, and
/// that inlines to nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Stamp(i64);

const NANOS_BITS: u32 = 30;
const _: () = assert!(NANOS_PER_SEC <= 1 << NANOS_BITS);

impl Stamp {
    #[inline]
    pub(super) fn of(instant: Instant) -> Self {
        let mut reading = Reading::default();
        instant.hash(&mut reading);
        Self((reading.secs << NANOS_BITS) + i64::from(reading.nanos))
    }

    #[inline]
    pub(super) const fn plus_secs(self, secs: u64) -> Self {
        Self(self.0 + ((secs as i64) << NANOS_BITS))
    }

    /// Nanoseconds on the clock that `Instant` reads.
    #[inline]
    pub(super) const fn nanos(self) -> i64 {
        self.0 - (self.0 >> NANOS_BITS) * ((1 << NANOS_BITS) - NANOS_PER_SEC as i64)
    }
}

/// What an `Instant` hashes: seconds, then nanoseconds.
#[derive(Default)]
struct Reading {
    secs: i64,
    nanos: u32,
}

impl Hasher for Reading {
    #[inline]
    fn write_i64(&mut self, secs: i64) {
        self.secs = secs;
    }

    /// Of the `Duration` that an `Instant` is on some systems.
    #[inline]
    fn write_u64(&mut self, secs: u64) {
        self.write_i64(secs as i64);
    }

    #[inline]
    fn write_u32(&mut self, nanos: u32) {
        self.nanos = nanos;
    }

    fn write(&mut self, _: &[u8]) {}

    fn finish(&self) -> u64 {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readings_are_as_far_apart_as_their_instants() {
        let from = Instant::now();
        let nanosecond = Duration::from_nanos(1);
        assert_eq!(Stamp::of(from + Duration::from_secs(60)), Stamp::of(from).plus_secs(60));
        for span in [
            Duration::ZERO,
            nanosecond,
            Duration::from_micros(700),
            Duration::from_secs(1) - nanosecond,
            Duration::from_secs(1),
            Duration::from_secs(12_000_000) + nanosecond,
        ] {
            let (stamp, later) = (Stamp::of(from), Stamp::of(from + span));
            assert_eq!(later.nanos() - stamp.nanos(), nanos(span) as i64);
            assert_eq!(later > stamp, !span.is_zero());
        }
    }

    #[test]
    fn floats_are_those_of_a_duration() {
        for span in [0, 1, 16_000_001, 999_999_999, 1_000_000_000, 1_000_000_001, 180_123_456_789] {
            let duration = Duration::from_nanos(span);
            assert_eq!(secs(span), duration.as_secs_f64());
            for by in [1.0 / 32.0, 0.125, 0.3125, 0.375, 1.25 / 1.5, 1.5] {
                assert_eq!(scaled(span, by), nanos(duration.mul_f64(by)));
            }
        }
    }
}
