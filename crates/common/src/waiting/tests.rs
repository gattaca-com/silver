use super::*;
use crate::{TCache, TCacheId, TCacheProducer, TCacheReader, TProducer, TReadMode};

const RING: usize = 1 << 16;

/// Declared before the reader its reads point into.
struct Rig {
    waiting: Waiting<u8, u32>,
    producer: TProducer,
    reader: TCacheReader,
}

impl Rig {
    fn new(max_keys: usize) -> Self {
        let producer = TCache::producer(TCacheId::NetworkProcessing, RING);
        let reader =
            TCacheReader::single(producer.cache_ref(), "waiting", TReadMode::Sliding).unwrap();
        Self { waiting: Waiting::new(max_keys), producer, reader }
    }

    fn park(&mut self, blocker: u8, meta: u32) -> bool {
        self.producer.loop_start();
        let read = self.producer.write_with(8, |_| {}).expect("room in the ring");
        let pending = Pending { read: self.reader.acquire(read), meta };
        self.waiting.park(blocker, pending)
    }

    /// `Ok` for a ready item, `Err` for a lost one.
    fn unblock(&mut self, blocker: u8) -> Vec<Result<u32, u32>> {
        let unblocked = self.waiting.unblock(&blocker).map(|unblocked| match unblocked {
            Unblocked::Ready(pending) => Ok(pending.meta),
            Unblocked::Lost(meta) => Err(meta),
        });
        unblocked.collect()
    }
}

#[test]
fn unblock_hands_back_its_bucket_once_in_park_order() {
    let mut rig = Rig::new(2);
    assert!(rig.park(1, 10) && rig.park(2, 20) && rig.park(1, 11));
    assert_eq!(rig.waiting.waiting_on(&1).len(), 2);

    assert_eq!(rig.unblock(1), [Ok(10), Ok(11)]);
    assert!(rig.unblock(1).is_empty(), "a bucket unblocks once");
    assert_eq!(rig.waiting.iter().map(|(blocker, _)| *blocker).collect::<Vec<_>>(), [2]);
}

#[test]
fn a_new_blocker_past_the_key_cap_is_refused() {
    let mut rig = Rig::new(1);
    assert!(rig.park(1, 10));
    assert!(!rig.park(2, 20), "a second key");
    assert!(rig.park(1, 11), "a known key takes more items");
}
