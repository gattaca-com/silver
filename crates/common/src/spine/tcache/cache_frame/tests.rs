use std::{
    io::Write,
    panic::{AssertUnwindSafe, catch_unwind},
    time::Duration,
};

use super::*;
use crate::{
    P2pSend, SubLayout, TCache, TCacheId, TCacheProducer, TCacheTable, TReadMode,
    spine::tcache::Producer,
    test_util::{TestDescriptors, follow_producer_floor},
};

fn frame_reader(columns: &Producer) -> Reader<Network> {
    crate::test_util::reader(columns.cache_ref(), "", TReadMode::Strict).unwrap()
}

fn view(frame: CacheFrameRef, descriptors: &TestDescriptors, now: Instant) -> CacheFrameView {
    frame.acquire(now, |ticket| descriptors.claim(ticket)).unwrap()
}

fn validator(columns: &Producer) -> Reader<crate::routes::Cells> {
    crate::test_util::reader(columns.cache_ref(), "validator", TReadMode::Strict).unwrap()
}

fn write(producer: &mut Producer, bytes: &[u8]) -> TCacheRead {
    let mut reservation = producer.reserve(bytes.len(), false).unwrap();
    reservation.write_all(bytes).unwrap();
    reservation.flush().unwrap();
    reservation.read()
}

#[test]
fn copy_handle_round_trips_framing_and_source_ranges() {
    fn is_copy<T: Copy>() {}
    is_copy::<P2pSend>();
    is_copy::<CacheFrameRef>();
    let mut descriptors = TestDescriptors::default();
    let mut columns = TCache::producer(TCacheId::ControlSlot, 1 << 18);
    let mut reader = frame_reader(&columns);
    let source = write(&mut columns, b"0123456789");
    let now = Instant::now();
    let frame = CacheFrameRef::write(
        &mut descriptors,
        now + Duration::from_secs(1),
        b"ab--cd",
        [
            CacheSegment::Framing { offset: 0, length: 2 },
            CacheSegment::DataColumns { read: source, offset: 3, length: 4 },
            CacheSegment::Framing { offset: 4, length: 2 },
        ]
        .into_iter(),
    )
    .unwrap();
    let view = view(frame, &descriptors, now);
    let restored = view.reference();
    assert_eq!(restored.frame, frame.frame);
    assert_eq!(restored.expires, frame.expires);
    assert_eq!(view.wire_len(), 8);
    assert_eq!(view.segment_count(), 3);
    let descriptor = view.descriptor();
    let mut wire = Vec::new();
    for segment in view.segments() {
        if let Some(range) = segment.framing_range() {
            wire.extend_from_slice(&descriptor[range]);
        } else {
            wire.extend_from_slice(segment.acquire(&mut reader).unwrap().as_ref());
        }
    }
    assert_eq!(wire, b"ab3456cd");
    assert!(matches!(
        frame.acquire(now + Duration::from_secs(1), |ticket| descriptors.claim(ticket)),
        Err(CacheFrameError::Expired)
    ));
}

#[test]
fn shared_segments_expose_only_verified_subranges() {
    let mut descriptors = TestDescriptors::default();
    let mut columns = TCache::producer(TCacheId::ControlSlot, 1 << 18);
    let mut reader = frame_reader(&columns);
    let reference = columns
        .sub_reservation(SubLayout { parts: 2, first_len: 4, second_len: 2 }, b"", b"")
        .unwrap();
    let pending = columns
        .view_sub_reservation(reference)
        .unwrap()
        .claim(0)
        .unwrap()
        .write(b"cell", b"pf")
        .unwrap();
    let now = Instant::now();
    let frame = CacheFrameRef::write(
        &mut descriptors,
        now + Duration::from_secs(1),
        b"",
        [
            CacheSegment::Shared {
                reservation: reference,
                part: 0,
                second: false,
                offset: 1,
                length: 2,
            },
            CacheSegment::Shared {
                reservation: reference,
                part: 0,
                second: true,
                offset: 0,
                length: 2,
            },
        ]
        .into_iter(),
    )
    .unwrap();
    let view = view(frame, &descriptors, now);
    assert!(view.segments().next().unwrap().acquire(&mut reader).is_none());
    pending.acquire(&mut validator(&columns)).unwrap().accept().unwrap();
    let ranges: Vec<_> =
        view.segments().map(|segment| segment.acquire(&mut reader).unwrap()).collect();
    assert_eq!(ranges[0].as_ref(), b"el");
    assert_eq!(ranges[1].as_ref(), b"pf");
    columns.view_sub_reservation(reference).unwrap().close();
    columns.retain_from(columns.next_seq());
    columns.loop_start();
    follow_producer_floor(reader.dynamic());
    assert!(view.segments().next().unwrap().acquire(&mut reader).is_none());
    assert_eq!(ranges[0].as_ref(), b"el");
}

#[test]
fn descriptor_bounds_and_sources_are_checked() {
    let mut descriptors = TestDescriptors::default();
    let mut columns = TCache::producer(TCacheId::ControlSlot, 1 << 18);
    let mut other = TCache::producer(TCacheId::ControlProcessing, 1 << 18);
    let mut reader =
        Reader::<Network>::new(TCacheTable::from_iter([columns.cache_ref(), other.cache_ref()]));
    let read = write(&mut columns, b"data");
    let other_read = write(&mut other, b"data");
    let expires = Instant::now() + Duration::from_secs(1);
    for segment in [
        CacheSegment::Framing { offset: usize::MAX, length: 1 },
        CacheSegment::Framing { offset: 0, length: 0 },
        CacheSegment::Framing { offset: 1, length: 4 },
        CacheSegment::DataColumns { read, offset: 0, length: 0 },
    ] {
        assert!(
            CacheFrameRef::write(&mut descriptors, expires, b"data", [segment].into_iter())
                .is_err()
        );
    }
    assert!(CacheFrameRef::write(&mut descriptors, expires, b"", [].into_iter()).is_err());
    assert!(
        CacheFrameRef::write(
            &mut descriptors,
            expires,
            b"x",
            std::iter::repeat_n(
                CacheSegment::Framing { offset: 0, length: 1 },
                MAX_CACHE_SEGMENTS + 1,
            )
        )
        .is_err()
    );
    let mut from = |read| {
        let segment = CacheSegment::DataColumns { read, offset: 2, length: 4 };
        CacheFrameRef::write(&mut descriptors, expires, b"", [segment].into_iter()).unwrap()
    };
    let past_the_end = from(read);
    let foreign = from(other_read);
    let now = Instant::now();
    let segments = view(past_the_end, &descriptors, now);
    let segment = segments.segments().next().unwrap();
    assert!(segment.acquire(&mut reader).is_none(), "source cache not open");
    reader.dynamic().open(TCacheId::ControlSlot, "", TReadMode::Strict).unwrap();
    assert!(segment.acquire(&mut reader).is_none(), "range past the source bytes");
    assert!(matches!(
        foreign.acquire(now, |ticket| descriptors.claim(ticket)),
        Err(CacheFrameError::InvalidDescriptor)
    ));

    for bytes in [&b"not a descriptor"[..], &b"SGFRAME1\xff\xff\xff\xff\x01\x00\x00\x00"[..]] {
        assert!(matches!(
            past_the_end.acquire(now, |_| Some(Bytes::from_static(bytes))),
            Err(CacheFrameError::InvalidDescriptor)
        ));
    }
}

#[test]
fn owned_range_slices_check_bounds() {
    let mut columns = TCache::producer(TCacheId::ControlSlot, 1 << 16);
    let mut reader = frame_reader(&columns);
    let read = write(&mut columns, b"0123456789");
    let acquired = reader.dynamic().acquire_strict(read).unwrap();
    let range = acquired.with_range(2, 6).unwrap();
    assert_eq!(range.clone().slice(2, 3).unwrap().as_ref(), b"456");
    assert!(range.clone().slice(6, 0).unwrap().is_empty());
    assert!(range.clone().slice(6, 1).is_none());
    assert!(range.clone().slice(usize::MAX, 1).is_none());
    assert!(range.slice(1, usize::MAX).is_none());
    let mut first = acquired.with_range(0, 3).unwrap();
    let next = acquired.with_range(3, 4).unwrap();
    let gap = acquired.with_range(8, 1).unwrap();
    assert!(!first.extend_contiguous(&gap));
    assert!(first.extend_contiguous(&next));
    drop(next);
    assert_eq!(first.as_ref(), b"0123456");
}

#[test]
fn failed_acquisition_releases_every_successful_prefix_without_touching_other_reads() {
    let mut descriptors = TestDescriptors::default();
    let mut columns = TCache::producer(TCacheId::ControlSlot, 1 << 18);
    let mut reader = frame_reader(&columns);
    let other = write(&mut columns, b"other!");
    let column = write(&mut columns, b"column");
    let other_guard = reader.dynamic().acquire_strict(other).unwrap();
    let column_guard = reader.dynamic().acquire_strict(column).unwrap();
    let shared = columns
        .sub_reservation(SubLayout { parts: 2, first_len: 4, second_len: 2 }, b"", b"")
        .unwrap();
    columns
        .view_sub_reservation(shared)
        .unwrap()
        .claim(0)
        .unwrap()
        .write(b"cell", b"pf")
        .unwrap()
        .acquire(&mut validator(&columns))
        .unwrap()
        .accept()
        .unwrap();
    let now = Instant::now();
    let segments = [
        CacheSegment::Framing { offset: 0, length: 1 },
        CacheSegment::DataColumns { read: other, offset: 1, length: 3 },
        CacheSegment::DataColumns { read: column, offset: 0, length: 4 },
        CacheSegment::Shared { reservation: shared, part: 0, second: false, offset: 0, length: 4 },
        CacheSegment::Shared { reservation: shared, part: 0, second: true, offset: 0, length: 2 },
        CacheSegment::DataColumns { read: other, offset: 1, length: 3 },
        CacheSegment::Framing { offset: 0, length: 1 },
    ];
    for failed in 0..segments.len() {
        let mut segments = segments;
        segments[failed] = CacheSegment::DataColumns { read: column, offset: 100, length: 1 };
        let frame = CacheFrameRef::write(
            &mut descriptors,
            now + Duration::from_secs(1),
            b"f",
            segments.into_iter(),
        )
        .unwrap();
        assert!(view(frame, &descriptors, now).acquire_segments(&mut reader).is_none());
        assert_eq!(
            reader.dynamic().active_count(TCacheId::ControlSlot),
            2,
            "failed descriptor {failed}"
        );
        assert_eq!(other_guard.buffer().unwrap().0, b"other!");
        assert_eq!(column_guard.buffer().unwrap().0, b"column");
    }
    drop(other_guard);
    drop(column_guard);
    assert_eq!(reader.dynamic().active_count(TCacheId::ControlSlot), 0);
}

#[test]
fn handoff_transfers_counts_and_frame_drop_releases_only_the_remainder() {
    let mut descriptors = TestDescriptors::default();
    let mut columns = TCache::producer(TCacheId::ControlSlot, 1 << 18);
    let mut reader = frame_reader(&columns);
    let other = write(&mut columns, b"other!");
    let column = write(&mut columns, b"column");
    let now = Instant::now();
    let reference = CacheFrameRef::write(
        &mut descriptors,
        now + Duration::from_secs(1),
        b"f",
        [
            CacheSegment::Framing { offset: 0, length: 1 },
            CacheSegment::DataColumns { read: other, offset: 0, length: 6 },
            CacheSegment::DataColumns { read: column, offset: 0, length: 6 },
            CacheSegment::DataColumns { read: column, offset: 0, length: 6 },
            CacheSegment::Framing { offset: 0, length: 1 },
        ]
        .into_iter(),
    )
    .unwrap();
    let mut frame = view(reference, &descriptors, now).acquire_segments(&mut reader).unwrap();
    assert_eq!(reader.dynamic().active_count(TCacheId::ControlSlot), 3);
    assert!(matches!(frame.take_next(), Some(AcquiredCacheSegment::Framing(_))));
    let Some(AcquiredCacheSegment::Data(other_range)) = frame.take_next() else { panic!() };
    let Some(AcquiredCacheSegment::Data(column_range)) = frame.take_next() else { panic!() };
    assert_eq!(reader.dynamic().active_count(TCacheId::ControlSlot), 3);
    columns.retain_from(columns.next_seq());
    columns.loop_start();
    follow_producer_floor(reader.dynamic());
    drop(frame);
    assert_eq!(reader.dynamic().active_count(TCacheId::ControlSlot), 2);
    assert_eq!(other_range.as_ref(), b"other!");
    assert_eq!(column_range.as_ref(), b"column");
    drop(other_range);
    drop(column_range);
    assert_eq!(reader.dynamic().active_count(TCacheId::ControlSlot), 0);
}

#[test]
fn shared_handoff_survives_closure_without_exposing_unverified_gaps() {
    let mut descriptors = TestDescriptors::default();
    let mut columns = TCache::producer(TCacheId::ControlSlot, 1 << 18);
    let mut reader = frame_reader(&columns);
    let shared = columns
        .sub_reservation(SubLayout { parts: 3, first_len: 4, second_len: 2 }, b"hdr", b"mid")
        .unwrap();
    for part in [0, 2] {
        columns
            .view_sub_reservation(shared)
            .unwrap()
            .claim(part)
            .unwrap()
            .write(&[part as u8; 4], &[part as u8 + 10; 2])
            .unwrap()
            .acquire(&mut validator(&columns))
            .unwrap()
            .accept()
            .unwrap();
    }
    let now = Instant::now();
    let reference = CacheFrameRef::write(
        &mut descriptors,
        now + Duration::from_secs(1),
        b"",
        [
            CacheSegment::Shared {
                reservation: shared,
                part: 0,
                second: false,
                offset: 1,
                length: 3,
            },
            CacheSegment::Shared {
                reservation: shared,
                part: 2,
                second: false,
                offset: 0,
                length: 4,
            },
            CacheSegment::Shared {
                reservation: shared,
                part: 0,
                second: true,
                offset: 0,
                length: 2,
            },
            CacheSegment::Shared {
                reservation: shared,
                part: 2,
                second: true,
                offset: 1,
                length: 1,
            },
        ]
        .into_iter(),
    )
    .unwrap();
    let mut frame = view(reference, &descriptors, now).acquire_segments(&mut reader).unwrap();
    assert_eq!(reader.dynamic().active_count(TCacheId::ControlSlot), 4);
    columns.view_sub_reservation(shared).unwrap().close();
    columns.retain_from(columns.next_seq());
    columns.loop_start();
    follow_producer_floor(reader.dynamic());
    assert!(view(reference, &descriptors, now).acquire_segments(&mut reader).is_none());
    assert_eq!(reader.dynamic().active_count(TCacheId::ControlSlot), 4);
    for (index, expected) in [&[0; 3][..], &[2; 4], &[10; 2], &[12; 1]].into_iter().enumerate() {
        let Some(AcquiredCacheSegment::Data(range)) = frame.take_next() else { panic!() };
        assert_eq!(reader.dynamic().active_count(TCacheId::ControlSlot), 4 - index);
        assert_eq!(range.as_ref(), expected);
        drop(range);
        assert_eq!(reader.dynamic().active_count(TCacheId::ControlSlot), 3 - index);
    }
    assert!(frame.take_next().is_none());
    drop(frame);
    assert_eq!(reader.dynamic().active_count(TCacheId::ControlSlot), 0);
}

#[test]
fn coalescing_transfers_one_pin_and_releases_redundant_pins() {
    let mut descriptors = TestDescriptors::default();
    let mut columns = TCache::producer(TCacheId::ControlSlot, 1 << 18);
    let mut reader = frame_reader(&columns);
    let source = write(&mut columns, b"0123456789");
    let now = Instant::now();
    let reference = CacheFrameRef::write(
        &mut descriptors,
        now + Duration::from_secs(1),
        b"",
        [
            CacheSegment::DataColumns { read: source, offset: 1, length: 3 },
            CacheSegment::DataColumns { read: source, offset: 4, length: 3 },
            CacheSegment::DataColumns { read: source, offset: 7, length: 2 },
        ]
        .into_iter(),
    )
    .unwrap();
    let mut frame = view(reference, &descriptors, now).acquire_segments(&mut reader).unwrap();
    assert_eq!(reader.dynamic().active_count(TCacheId::ControlSlot), 3);
    let Some(AcquiredCacheSegment::Data(range)) = frame.take_next() else { panic!() };
    assert_eq!(reader.dynamic().active_count(TCacheId::ControlSlot), 1);
    assert!(frame.take_next().is_none());
    drop(frame);
    assert_eq!(reader.dynamic().active_count(TCacheId::ControlSlot), 1);
    assert_eq!(range.as_ref(), b"12345678");
    drop(range);
    assert_eq!(reader.dynamic().active_count(TCacheId::ControlSlot), 0);
}

#[test]
fn unwinding_releases_untransferred_pins_but_not_the_handed_off_read() {
    let mut descriptors = TestDescriptors::default();
    let mut columns = TCache::producer(TCacheId::ControlSlot, 1 << 18);
    let mut reader = frame_reader(&columns);
    let source = write(&mut columns, b"data");
    let now = Instant::now();
    let reference = CacheFrameRef::write(
        &mut descriptors,
        now + Duration::from_secs(1),
        b"",
        [CacheSegment::DataColumns { read: source, offset: 0, length: 4 }; 3].into_iter(),
    )
    .unwrap();
    let mut handed_off = None;
    let result = catch_unwind(AssertUnwindSafe(|| {
        let mut frame = view(reference, &descriptors, now).acquire_segments(&mut reader).unwrap();
        let Some(AcquiredCacheSegment::Data(range)) = frame.take_next() else { panic!() };
        handed_off = Some(range);
        panic!("abort a partially handed-off frame");
    }));
    assert!(result.is_err());
    assert_eq!(reader.dynamic().active_count(TCacheId::ControlSlot), 1);
    assert_eq!(handed_off.as_ref().unwrap().as_ref(), b"data");
    drop(handed_off);
    assert_eq!(reader.dynamic().active_count(TCacheId::ControlSlot), 0);
}
