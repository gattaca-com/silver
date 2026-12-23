use std::time::{Duration, Instant};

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

/// Negative for an `instant` before `epoch`.
#[inline]
pub(super) fn nanos_since(epoch: Instant, instant: Instant) -> i64 {
    match instant.checked_duration_since(epoch) {
        Some(span) => nanos(span) as i64,
        None => -(nanos(epoch.duration_since(instant)) as i64),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_instant_reads_on_both_sides_of_the_epoch() {
        let epoch = Instant::now();
        let span = Duration::new(1, 1);
        assert_eq!(nanos_since(epoch, epoch), 0);
        assert_eq!(nanos_since(epoch, epoch + span), 1_000_000_001);
        assert_eq!(nanos_since(epoch + span, epoch), -1_000_000_001);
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
