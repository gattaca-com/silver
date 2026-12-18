use std::{
    io::{Error, ErrorKind},
    os::fd::{AsRawFd, RawFd},
    path::{Path, PathBuf},
};

use flux_disk::{DiskEvent, DiskIo, FileToken, OpenOptions};
use silver_common::{TCacheProducer, TCacheRead, TProducer, TReservation};

pub(super) enum ReadOutcome {
    Sent(TCacheRead),
    Missing,
    Failed(Error),
}

enum State {
    Sizing,
    /// Waiting for tcache room.
    Reserving(usize),
    /// The kernel is filling the reservation, so it must not drop yet.
    Reading(TReservation, usize),
    Done(ReadOutcome),
    Cancelled,
}

struct Read<T> {
    path: PathBuf,
    file: Option<FileToken>,
    tag: Option<T>,
    state: State,
}

/// Reads whole files straight into tcache payloads without blocking: open,
/// size, reserve, read into the reservation, close. Reads finish in the order
/// the disk completes them and hand the caller's tag back.
pub(super) struct FileReader<T> {
    // Drops first: its drop waits for the kernel to finish writing into the
    // reservations `reads` still holds.
    disk: DiskIo,
    reads: Vec<Read<T>>,
}

impl<T> FileReader<T> {
    pub(super) fn new() -> Result<Self, Error> {
        Ok(Self { disk: super::disk_ring()?, reads: Vec::new() })
    }

    pub(super) fn in_flight(&self) -> usize {
        self.reads.len()
    }

    /// A finished read's close outlives it; its completion must still be
    /// reaped, or the ring stays readable and the tile's wait never blocks.
    pub(super) fn is_idle(&self) -> bool {
        self.reads.is_empty() && self.disk.is_idle()
    }

    pub(super) fn ring_fd(&mut self) -> RawFd {
        self.disk.submit();
        self.disk.as_raw_fd()
    }

    pub(super) fn tags(&self) -> impl Iterator<Item = &T> {
        self.reads.iter().filter_map(|read| read.tag.as_ref())
    }

    /// Drop the caller's work now. Sizing and reading must wait for their
    /// disk completion before we can close the file and release its buffer.
    pub(super) fn cancel_where(&mut self, matches: impl Fn(&T) -> bool) {
        for read in &mut self.reads {
            if read.tag.as_ref().is_some_and(&matches) {
                read.tag = None;
                if matches!(read.state, State::Reserving(_)) {
                    read.state = State::Cancelled;
                }
            }
        }
    }

    /// Paths are built one way, so bytes compare exactly.
    pub(super) fn busy_with(&self, path: &Path) -> bool {
        self.reads.iter().any(|read| read.path.as_os_str() == path.as_os_str())
    }

    pub(super) fn start(&mut self, path: PathBuf, tag: T) {
        let (file, state) = match self.disk.open(&path, OpenOptions::new().read(true)) {
            Ok(file) if self.disk.file_len(file) => (Some(file), State::Sizing),
            Ok(file) => {
                let error = Error::other("file closed before its length was read");
                (Some(file), State::Done(ReadOutcome::Failed(error)))
            }
            Err(error) => (None, State::Done(ReadOutcome::Failed(error))),
        };
        self.reads.push(Read { path, file, tag: Some(tag), state });
    }

    /// Reaps completions and hands each finished read to `done`. A read that
    /// does not fit in `producer` yet waits for a later step.
    pub(super) fn step(
        &mut self,
        producer: &mut TProducer,
        mut done: impl FnMut(T, ReadOutcome, &TProducer),
    ) {
        let reads = &mut self.reads;
        self.disk.poll_with(|event| {
            let file = match &event {
                DiskEvent::FileLen { file, .. } |
                DiskEvent::ReadInto { file, .. } |
                DiskEvent::Failed { file, .. } => *file,
                _ => return,
            };
            if let Some(read) = reads.iter_mut().find(|read| read.file == Some(file)) {
                let state = std::mem::replace(&mut read.state, State::Sizing);
                read.state = state.after(event, read.tag.is_none());
            }
        });

        let mut index = 0;
        while index < self.reads.len() {
            let read = &mut self.reads[index];
            if let State::Reserving(len) = read.state {
                if len > producer.cache_ref().max_payload_len() {
                    let error = Error::other(format!("{len} bytes exceed the tcache"));
                    read.state = State::Done(ReadOutcome::Failed(error));
                } else if let Some(reservation) = producer.reserve(len, true) {
                    let file = read.file.expect("a sized read has a file");
                    read.state = fill(&mut self.disk, file, reservation, len);
                }
            }
            if !matches!(read.state, State::Done(_) | State::Cancelled) {
                index += 1;
                continue;
            }
            let read = self.reads.swap_remove(index);
            if let Some(file) = read.file {
                self.disk.close(file);
            }
            if let (Some(tag), State::Done(outcome)) = (read.tag, read.state) {
                done(tag, outcome, producer);
            }
        }
    }
}

impl State {
    fn after(self, event: DiskEvent, cancelled: bool) -> Self {
        match (self, event) {
            (Self::Sizing, DiskEvent::FileLen { .. }) |
            (Self::Reading(..), DiskEvent::ReadInto { .. })
                if cancelled =>
            {
                Self::Cancelled
            }
            (Self::Sizing, DiskEvent::FileLen { len, .. }) => Self::Reserving(len as usize),
            (Self::Sizing, DiskEvent::Failed { error, .. })
                if error.kind() == ErrorKind::NotFound =>
            {
                Self::Done(ReadOutcome::Missing)
            }
            (Self::Sizing, DiskEvent::Failed { error, .. }) => {
                Self::Done(ReadOutcome::Failed(error))
            }
            (Self::Reading(mut reservation, expected), DiskEvent::ReadInto { len, .. })
                if len == expected =>
            {
                reservation.increment_offset(len);
                Self::Done(ReadOutcome::Sent(reservation.read()))
            }
            (Self::Reading(_, expected), DiskEvent::ReadInto { len, .. }) => {
                let error = Error::other(format!("read {len} of {expected} bytes"));
                Self::Done(ReadOutcome::Failed(error))
            }
            (Self::Reading(..), DiskEvent::Failed { error, .. }) => {
                Self::Done(ReadOutcome::Failed(error))
            }
            (state, _) => state,
        }
    }
}

fn fill(disk: &mut DiskIo, file: FileToken, mut reservation: TReservation, len: usize) -> State {
    let target = match reservation.buffer() {
        Ok(buffer) => buffer.as_mut_ptr(),
        Err(error) => return State::Done(ReadOutcome::Failed(error)),
    };
    if len == 0 {
        reservation.increment_offset(0);
        return State::Done(ReadOutcome::Sent(reservation.read()));
    }
    // SAFETY: the reservation's `len` bytes stay valid and untouched: it is
    // held in `State::Reading` until the completion, and `disk` drops first.
    if !unsafe { disk.read_at_into(file, 0, target, len) } {
        return State::Done(ReadOutcome::Failed(Error::other("file closed before its read")));
    }
    State::Reading(reservation, len)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use silver_common::{TCache, TCacheId};
    use tempfile::TempDir;

    use super::*;

    fn step(reader: &mut FileReader<()>, producer: &mut TProducer, deadline: Instant) {
        assert!(Instant::now() < deadline, "disk operation did not finish");
        reader.step(producer, |_, _, _| panic!("cancelled work reached the caller"));
    }

    fn reap_cancelled(reader: &mut FileReader<()>, producer: &mut TProducer, deadline: Instant) {
        while reader.in_flight() != 0 {
            step(reader, producer, deadline);
        }
        assert!(!reader.is_idle(), "the file close must still be in flight");
        while !reader.is_idle() {
            step(reader, producer, deadline);
        }
    }

    #[test]
    fn cancellation_before_read_skips_reservation_and_reaps_closes() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("block");
        std::fs::write(&path, b"block").unwrap();
        let mut producer = TCache::producer(TCacheId::StorageDelivery, 1 << 12);
        let mut reader = FileReader::new().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);

        reader.start(path.clone(), ());
        reader.start("bad\0path".into(), ());
        assert!(matches!(reader.reads[0].state, State::Sizing));
        assert!(matches!(reader.reads[1].state, State::Done(_)));
        reader.cancel_where(|_| true);
        reap_cancelled(&mut reader, &mut producer, deadline);
        assert_eq!(producer.next_seq(), 0);

        let full = producer.reserve(producer.cache_ref().max_payload_len(), true).unwrap();
        reader.start(path, ());
        while !matches!(reader.reads[0].state, State::Reserving(_)) {
            step(&mut reader, &mut producer, deadline);
        }
        reader.cancel_where(|_| true);
        reap_cancelled(&mut reader, &mut producer, deadline);
        drop(full);
    }

    #[test]
    fn cancelled_read_keeps_its_reservation_until_kernel_completion() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("block");
        std::fs::write(&path, b"block").unwrap();
        let mut producer = TCache::producer(TCacheId::StorageDelivery, 1 << 12);
        let mut reader = FileReader::new().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        reader.start(path.clone(), ());
        let descriptor = loop {
            if let State::Reading(reservation, _) = &mut reader.reads[0].state {
                break reservation.descriptor();
            }
            step(&mut reader, &mut producer, deadline);
        };
        reader.ring_fd();
        reader.cancel_where(|_| true);
        assert_eq!(reader.tags().count(), 0);
        assert_eq!(reader.in_flight(), 1);
        assert!(reader.busy_with(&path));
        assert_eq!(producer.blocking_reservation(), Some(0));
        reap_cancelled(&mut reader, &mut producer, deadline);
        assert_eq!(producer.blocking_reservation(), None);
        assert!(producer.read_buffer(descriptor).unwrap().is_empty(), "cancelled bytes committed");
        assert!(!reader.busy_with(&path));
    }
}
