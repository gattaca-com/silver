use std::time::Instant;

use silver_common::SLOTS_PER_EPOCH;
use silver_relay_pool::{GossipWriter, PENDING_TIMEOUT, QUANTUM, Refusals, Refused};

fn expiry() -> Instant {
    Instant::now() + PENDING_TIMEOUT
}

#[test]
fn a_supernode_can_retain_a_slot_of_votes_across_all_subnets() {
    // Match the single-attestation workload in the BeaconState root memo benchmark.
    let votes = 50_000;
    let mut writer =
        GossipWriter::for_validators(votes * 3 * QUANTUM, votes * SLOTS_PER_EPOCH as usize);
    let mut retained = Vec::with_capacity(votes);
    for _ in 0..votes {
        let frame = writer.stage_inbound(300, |_| {}).unwrap();
        retained.push(writer.approve(frame.ticket).unwrap());
    }
    assert_eq!(writer.stage_inbound(1, |_| {}), Err(Refused::Bytes));
    drop(retained);
    writer.reclaim();
    assert!(writer.stage_inbound(300, |_| {}).is_ok());
}

#[test]
fn a_retired_frame_closes_once_network_passes_the_queue_end() {
    let mut writer = GossipWriter::new(8 * QUANTUM);
    let network = writer.deliveries();
    let multicast = writer.write_with(1, |buf| buf[0] = 11).unwrap();
    let cached = writer.stage_inbound(128, |buf| buf.fill(22)).unwrap();
    let retained = writer.approve(cached.ticket).unwrap();
    writer.finish_pass(5);
    writer.retire(retained);
    writer.finish_pass(6);

    network.complete_through(4);
    writer.reclaim();
    assert_eq!(network.claim(multicast.ticket).unwrap().as_ref(), &[11]);
    assert!(writer.write_with(1, |_| {}).is_err());
    network.complete_through(5);
    writer.reclaim();
    assert!(network.claim(multicast.ticket).is_none());
    let held = network.claim(cached.ticket).unwrap();
    network.complete_through(6);
    writer.reclaim();
    assert!(network.claim(cached.ticket).is_none());
    assert_eq!(&held[..], &[22; 128]);

    let unsent = writer.write_with(1, |_| {}).unwrap();
    assert_eq!(unsent.ticket.index, multicast.ticket.index);
    writer.finish_pass(6);
    assert!(network.claim(unsent.ticket).is_none(), "nothing queued since Network caught up");
}

#[test]
fn a_ticket_pending_throughout_still_expires_after_heavy_turnover() {
    let mut writer = GossipWriter::new(8 * QUANTUM);
    let lost = writer.stage_inbound(1, |_| {}).unwrap();
    for _ in 0..1000 {
        let resolved = writer.stage_local(1, |_| {}).unwrap();
        assert!(writer.reject(resolved.ticket));
    }
    assert_eq!(writer.expire_pending(Instant::now()), 0);
    assert_eq!(writer.expire_pending(expiry()), 1);
    assert!(writer.approve(lost.ticket).is_none());
}

#[test]
fn saturation_protects_local_and_control_then_recovers_all_three_budgets() {
    let mut writer = GossipWriter::new(8 * QUANTUM);
    let network = writer.deliveries();
    let mut tickets = Vec::new();
    for _ in 0..8 {
        let frame = writer.stage_inbound(1, |_| {}).unwrap();
        let owner = writer.approve(frame.ticket).unwrap();
        writer.retire(owner);
        tickets.push(frame.ticket);
        writer.finish_pass(tickets.len());
    }
    assert!(writer.stage_inbound(1, |_| {}).is_err());
    for _ in 0..7 {
        let local = writer.stage_local(1, |_| {}).unwrap();
        let owner = writer.approve(local.ticket).unwrap();
        writer.retire(owner);
        tickets.push(local.ticket);
        writer.finish_pass(tickets.len());
    }
    assert!(writer.stage_local(1, |_| {}).is_err());
    let control = writer.write_with(1, |_| {}).unwrap();
    tickets.push(control.ticket);
    writer.finish_pass(tickets.len());
    assert!(writer.write_with(1, |_| {}).is_err());
    assert_eq!(writer.expire_pending(expiry()), 0);
    assert!(tickets.iter().all(|t| network.claim(*t).is_some()));
    network.complete_through(tickets.len());
    writer.reclaim();
    assert!(tickets.iter().all(|t| network.claim(*t).is_none()));
    let local = writer.stage_local(7 * QUANTUM, |_| {}).unwrap();
    let borrowed = writer.stage_local(8 * QUANTUM, |_| {}).unwrap();
    assert_ne!(local.ticket.instance, borrowed.ticket.instance);
    assert!(writer.stage_inbound(1, |_| {}).is_err());
    assert!(writer.write_with(QUANTUM, |_| {}).is_ok());
    writer.finish_pass(tickets.len());
    assert_eq!(writer.expire_pending(expiry()), 2);
    assert!(writer.stage_inbound(8 * QUANTUM, |_| {}).is_ok());
}

#[test]
fn only_a_frame_that_finds_no_room_anywhere_counts_as_refused() {
    let mut writer = GossipWriter::new(8 * QUANTUM);
    writer.stage_local(7 * QUANTUM, |_| {}).unwrap();
    writer.stage_local(8 * QUANTUM, |_| {}).unwrap();
    assert_eq!(writer.take_refusals(), Refusals::default());

    assert!(writer.stage_local(1, |_| {}).is_err());
    assert!(writer.stage_inbound(1, |_| {}).is_err());
    assert_eq!(writer.take_refusals(), Refusals { bytes: 2, ..Refusals::default() });
    assert_eq!(writer.take_refusals(), Refusals::default());
}
