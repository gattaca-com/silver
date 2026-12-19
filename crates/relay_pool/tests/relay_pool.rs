use std::{panic::AssertUnwindSafe, thread};

use silver_relay_pool::{MAX_GOSSIP_FRAME_SIZE, Refused, RelayPool};

#[test]
fn fanout_is_admitted_once_and_partial_iteration_holds_one_descriptor() {
    let mut pool = RelayPool::new(128, 1);
    let net = pool.deliveries();
    let mut writer = pool.reserve(4).unwrap();
    writer.buffer_mut().copy_from_slice(b"data");
    let address = writer.as_ref().as_ptr();
    let ticket = pool.commit(writer).ok().unwrap();
    assert!(net.claim_fanout(ticket, 4).is_none());
    let entry = pool.approve(ticket).unwrap();
    assert!(net.claim_fanout(ticket, 0).is_none());
    let mut peers = net.claim_fanout(ticket, 4).unwrap();
    let first = peers.next().unwrap();
    assert_eq!(first.as_ref().as_ptr(), address);
    drop((first, entry));
    pool.reclaim();
    assert_eq!(pool.outstanding(), 1);
    assert_eq!(peers.len(), 3);
    assert!(net.claim_fanout(ticket, 1).is_none());
    let second = peers.next().unwrap();
    drop(peers);
    assert_eq!(second.as_ref().as_ptr(), address);
    let last = second.clone();
    drop(second);
    assert!(matches!(pool.reserve(1), Err(Refused::Descriptors)));
    thread::spawn(move || assert_eq!(last.as_ref(), b"data")).join().unwrap();

    let next = pool.write_with(1, |buf| buf[0] = 7).unwrap();
    let entry = pool.approve(next).unwrap();
    assert!(net.claim_owner(ticket).is_none());
    let mut single = net.claim_fanout(next, 1).unwrap();
    assert_eq!(single.next().unwrap().as_ref(), &[7]);
    drop(entry);
    pool.reclaim();
    assert_eq!(pool.used(), 0);
    assert!(single.next().is_none());
}

#[test]
fn same_slot_and_serial_in_another_pool_never_grant_access() {
    let mut a = RelayPool::new(128, 1);
    let mut b = RelayPool::new(128, 1);
    let first = a.write_with(3, |buf| buf.fill(1)).unwrap();
    let second = b.write_with(3, |buf| buf.fill(2)).unwrap();
    let net = a.deliveries();
    let retained = a.approve(first).unwrap();
    let other = b.approve(second).unwrap();
    assert!(net.claim_owner(other.ticket()).is_none());
    assert!(b.deliveries().claim(retained.ticket()).is_none());
    drop(a);
    let send = net.claim(first).unwrap();
    drop(retained);
    assert!(net.claim(first).is_none());
    drop(net);
    assert_eq!(&send[..], &[1; 3]);
}

#[test]
fn replacing_a_deadline_removes_the_old_expiry_and_verdict_wins_once() {
    let mut pool = RelayPool::new(256, 2);
    let first = pool.write_with(32, |_| {}).unwrap();
    let second = pool.write_with(32, |_| {}).unwrap();
    assert!(pool.set_deadline(first, 10));
    assert!(pool.set_deadline(second, 10));
    assert!(pool.set_deadline(first, 20));
    assert_eq!(pool.expire_pending(10), 1);
    assert!(pool.approve(second).is_none());
    let held = pool.approve(first).unwrap();
    assert_eq!(pool.expire_pending(20), 0);
    assert!(!pool.reject(first));
    drop(held);
    pool.reclaim();
    assert_eq!((pool.outstanding(), pool.used()), (0, 0));
}

#[test]
fn one_old_send_survives_many_laps_without_pinning_the_tail() {
    let mut pool = RelayPool::new(1024, 8);
    let network = pool.deliveries();
    let mut address = 0;
    let ticket = pool
        .write_with(128, |buf| {
            address = buf.as_ptr() as usize;
            buf.fill(42);
        })
        .unwrap();
    assert!(network.claim(ticket).is_none());
    let cache = pool.approve(ticket).unwrap();
    let send = network.claim(cache.ticket()).unwrap();
    assert_eq!(send.as_ptr() as usize, address);
    let retry = send.slice(3..97);
    drop((cache, send));
    assert!(network.claim(ticket).is_none());
    let laps = if cfg!(miri) { 16 } else { 2048 };
    for i in 0..laps {
        let junk = pool.write_with(896, |buf| buf.fill(i as u8)).unwrap();
        assert!(pool.reject(junk));
    }
    assert_eq!(pool.used(), 128);
    assert_eq!(pool.write_with(897, |_| {}), Err(Refused::Bytes));
    thread::spawn(move || assert_eq!(retry.as_ref(), &[42; 94])).join().unwrap();
    pool.reclaim();
    assert_eq!((pool.outstanding(), pool.largest_free()), (0, 1024));
}

#[test]
fn pending_expiry_cannot_revoke_a_new_generation() {
    let mut pool = RelayPool::new(128, 1);
    let mut other = RelayPool::new(128, 1);
    let old = pool.write_with(128, |buf| buf.fill(255)).unwrap();
    assert!(pool.set_deadline(old, 2));
    assert!(pool.set_deadline(old, 5));
    assert_eq!(pool.expire_pending(4), 0);
    assert_eq!(pool.expire_pending(5), 1);
    let new = pool.write_with(127, |buf| buf[0] = 1).unwrap();
    assert!(!pool.reject(old) && !pool.set_deadline(old, 6));
    assert!(pool.approve(old).is_none() && other.approve(new).is_none());
    assert!(pool.set_deadline(new, 8));
    let cache = pool.approve(new).unwrap();
    assert_eq!(pool.expire_pending(u64::MAX), 0);
    assert!(!pool.reject(new) && pool.approve(new).is_none());
    let net = pool.deliveries();
    assert!(net.claim(old).is_none() && other.deliveries().claim(new).is_none());
    let bytes = net.claim(new).unwrap();
    assert_eq!(bytes[0], 1);
    assert_eq!(bytes[1..], [0; 126]);
    drop((bytes, cache));
    let writer = pool.reserve(1).unwrap();
    let writer = other.commit(writer).unwrap_err();
    drop(writer);
    pool.reclaim();
    assert_eq!(pool.used(), 0);
}

#[test]
fn in_flight_writes_and_unconsumed_tickets_drain_at_the_descriptor_limit() {
    let mut pool = RelayPool::new(1 << 16, 64);
    for len in [0, MAX_GOSSIP_FRAME_SIZE + 1, usize::MAX] {
        assert!(matches!(pool.reserve(len), Err(Refused::InvalidLength)));
    }
    let mut writers = Vec::new();
    let mut cached = Vec::new();
    for _ in 0..32 {
        writers.push(pool.reserve(129).unwrap());
        let ticket = pool.write_with(1, |_| {}).unwrap();
        cached.push(pool.approve(ticket).unwrap());
    }
    assert!(matches!(pool.reserve(1), Err(Refused::Descriptors)));
    assert_eq!(pool.expire_pending(u64::MAX), 0);
    thread::scope(|scope| {
        scope.spawn(move || drop(writers));
        scope.spawn(move || drop(cached));
    });
    assert_eq!(pool.outstanding(), 64);
    pool.reclaim();
    assert_eq!(pool.outstanding(), 0);
    assert!(
        std::panic::catch_unwind(AssertUnwindSafe(|| {
            let _ = pool.write_with(4096, |_| panic!("cancel writer"));
        }))
        .is_err()
    );
    pool.reclaim();
    assert_eq!(pool.largest_free(), 1 << 16);
}

#[test]
fn independently_released_holes_coalesce_without_moving_the_middle() {
    let mut pool = RelayPool::new(768, 8);
    let a = pool.write_with(256, |_| {}).unwrap();
    let b = pool.write_with(256, |buf| buf.fill(1)).unwrap();
    let c = pool.write_with(256, |_| {}).unwrap();
    assert!(pool.reject(a) && pool.reject(c));
    assert_eq!(pool.write_with(257, |_| {}), Err(Refused::Fragmentation));
    let entry = pool.approve(b).unwrap();
    assert_eq!(pool.deliveries().claim(b).unwrap().as_ref(), &[1; 256]);
    drop(entry);
    pool.reclaim();
    assert_eq!(pool.largest_free(), 768);
}

#[test]
fn claim_racing_expiry_gets_the_right_bytes_or_nothing() {
    let mut pool = RelayPool::new(256, 2);
    let network = pool.deliveries();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let worker = thread::spawn(move || {
        for (ticket, tag) in rx {
            if let Some(bytes) = network.claim(ticket) {
                thread::yield_now();
                assert_eq!(&bytes[..], &[tag; 128]);
            }
        }
    });
    let iterations = if cfg!(miri) { 32 } else { 4096 };
    for tag in (0..=255u8).cycle().take(iterations) {
        let t = pool.write_with(128, |buf| buf.fill(tag)).unwrap();
        let held = pool.approve(t).unwrap();
        tx.send((t, tag)).unwrap();
        drop(held);
    }
    drop(tx);
    worker.join().unwrap();
    pool.reclaim();
    assert_eq!(pool.used(), 0);
}

#[test]
fn invalid_tickets_have_no_effect_and_the_final_slice_outlives_the_table_handles() {
    let slice = {
        let mut pool = RelayPool::new(128, 1);
        let net = pool.deliveries();
        let ticket = pool.write_with(7, |buf| buf.copy_from_slice(b"message")).unwrap();
        let invalid = [
            silver_relay_pool::Ticket { index: usize::MAX, ..ticket },
            silver_relay_pool::Ticket { serial: 0, ..ticket },
            silver_relay_pool::Ticket { instance: ticket.instance ^ 1, ..ticket },
        ];
        for wrong in invalid {
            assert!(!pool.set_deadline(wrong, 0));
            assert!(!pool.reject(wrong));
            assert!(pool.approve(wrong).is_none());
        }
        let retained = pool.approve(ticket).unwrap();
        for wrong in invalid {
            assert!(net.claim_owner(wrong).is_none());
        }
        let owner = net.claim_owner(ticket).unwrap();
        let bytes = bytes::Bytes::from_owner(owner);
        drop(pool);
        drop(retained);
        assert!(net.claim(ticket).is_none());
        bytes.slice(1..5)
    };
    thread::spawn(move || assert_eq!(&slice[..], b"essa")).join().unwrap();
}

#[test]
fn fragmented_arena_switches_indexes_without_losing_holes_or_moving_neighbors() {
    let mut pool = RelayPool::new(32 * 128 + 7, 32);
    let mut frames = Vec::new();
    for index in 0..32 {
        let mut writer = pool.reserve(128).unwrap();
        writer.buffer_mut().fill(index);
        let ptr = writer.as_ref().as_ptr();
        let ticket = pool.commit(writer).ok().unwrap();
        frames.push((ptr, ticket));
    }
    // Sixteen separate holes force the arena out of its inline representation.
    for &(_, ticket) in frames.iter().step_by(2) {
        assert!(pool.reject(ticket));
    }
    assert_eq!(pool.largest_free(), 128);
    assert!(matches!(pool.reserve(129), Err(Refused::Fragmentation)));
    let mut replacements = Vec::new();
    for &(ptr, _) in frames.iter().step_by(2) {
        let writer = pool.reserve(128).unwrap();
        assert_eq!(writer.as_ref().as_ptr(), ptr, "equal holes prefer the lower address");
        assert_eq!(writer.as_ref(), &[0; 128]);
        replacements.push(writer);
    }
    for (index, &(ptr, ticket)) in frames.iter().enumerate().skip(1).step_by(2) {
        let retained = pool.approve(ticket).unwrap();
        let claim = pool.deliveries().claim_owner(ticket).unwrap();
        assert_eq!(claim.as_ref().as_ptr(), ptr);
        assert_eq!(claim.as_ref(), &[index as u8; 128]);
        drop(retained);
    }
    drop(replacements);
    pool.reclaim();
    assert_eq!(pool.largest_free(), 32 * 128 + 7);
    assert_eq!(pool.outstanding(), 0);
}
