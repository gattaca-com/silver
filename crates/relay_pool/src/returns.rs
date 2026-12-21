//! Transfer the unique allocation back to Control on the last owner drop.
use std::sync::{
    Arc,
    mpsc::{Receiver, SyncSender, TrySendError, sync_channel},
};

use super::{Frame, Returned, direct::Region};

pub(super) struct Shared {
    pub(super) region: Region,
    tx: SyncSender<Returned>,
}

pub(super) type Tx = Arc<Shared>;
pub(super) type Rx = Receiver<Returned>;

pub(super) fn new(descriptors: usize, capacity: usize) -> (Tx, Rx) {
    let (tx, rx) = sync_channel(descriptors);
    let region = Region::new(capacity);
    (Arc::new(Shared { region, tx }), rx)
}

impl Shared {
    pub(super) fn post(&self, frame: Frame) {
        // Each outstanding descriptor has at most one return. A disconnected
        // receiver means the pool has already been destroyed.
        if let Err(TrySendError::Full(_)) = self.tx.try_send(frame.into_return()) {
            unreachable!("more returns than outstanding reservations");
        }
    }
}
