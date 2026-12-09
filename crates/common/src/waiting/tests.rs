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
        let mut released = self.waiting.unblock(&blocker);
        let unblocked = (&mut released)
            .map(|unblocked| match unblocked {
                Unblocked::Ready(pending) => Ok(pending.meta),
                Unblocked::Lost(meta) => Err(meta),
            })
            .collect();
        self.waiting.recycle(released);
        unblocked
    }

    /// Each frame is taken and dropped, so the reader's tail follows the
    /// producer past anything not pinned.
    fn lap_the_ring(&mut self) {
        const FRAME: usize = 1 << 10;
        for _ in 0..2 * RING / FRAME {
            self.producer.loop_start();
            let read = self.producer.write_with(FRAME, |_| {}).expect("room in the ring");
            drop(self.reader.acquire(read));
            self.reader.free();
        }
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
fn new_blocker_past_the_key_cap_is_refused() {
    let mut rig = Rig::new(1);
    assert!(rig.park(1, 10));
    assert!(!rig.park(2, 20), "a second key");
    assert!(rig.park(1, 11), "a known key takes more items");
}

#[test]
fn lapped_item_unblocks_as_lost() {
    let mut rig = Rig::new(1);
    assert!(rig.park(1, 10));
    rig.lap_the_ring();

    assert_eq!(rig.unblock(1), [Err(10)]);
}

#[test]
fn recycled_bucket_serves_the_next_key() {
    let mut rig = Rig::new(2);
    assert!(rig.park(1, 10));
    let bucket = rig.waiting.waiting_on(&1).as_ptr();
    assert_eq!(rig.unblock(1), [Ok(10)]);

    assert!(rig.park(2, 20));
    assert_eq!(rig.waiting.waiting_on(&2).as_ptr(), bucket);
}

#[test]
fn trim_drops_the_keys_it_empties() {
    let mut rig = Rig::new(2);
    assert!(rig.park(1, 10) && rig.park(1, 11) && rig.park(2, 20));

    rig.waiting.trim(|blocker, bucket| bucket.retain(|p| *blocker == 1 && p.meta == 11));

    let left: Vec<_> =
        rig.waiting.iter().map(|(blocker, bucket)| (*blocker, bucket.len())).collect();
    assert_eq!(left, [(1, 1)]);
    assert!(rig.park(2, 21), "the emptied key's slot is free again");
}
