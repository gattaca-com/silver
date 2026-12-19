use silver_common::SLOTS_PER_EPOCH;
use silver_relay_pool::{GossipWriter, QUANTUM, Refused};

#[test]
fn a_supernode_can_retain_a_slot_of_votes_across_all_subnets() {
    // Match the single-attestation workload in the BeaconState root memo benchmark.
    let votes = 50_000;
    let mut writer =
        GossipWriter::for_validators(votes * 3 * QUANTUM, votes * SLOTS_PER_EPOCH as usize);
    let mut retained = Vec::with_capacity(votes);
    for _ in 0..votes {
        let frame = writer.stage_inbound(300, 1, |_| {}).unwrap();
        retained.push(writer.approve(frame.ticket).unwrap());
    }
    assert_eq!(writer.stage_inbound(1, 1, |_| {}), Err(Refused::Bytes));
    drop(retained);
    writer.reclaim();
    assert!(writer.stage_inbound(300, 1, |_| {}).is_ok());
}

#[test]
fn last_recipient_wins_even_when_cache_and_send_order_disagree() {
    let mut writer = GossipWriter::new(8 * QUANTUM);
    let network = writer.deliveries();
    let multicast = writer.write_with(1, |buf| buf[0] = 11).unwrap();
    let cached = writer.stage_inbound(128, u64::MAX, |buf| buf.fill(22)).unwrap();
    let retained = writer.approve(cached.ticket).unwrap();
    writer.record_send(multicast.ticket, 1);
    writer.record_send(cached.ticket, 3);
    writer.record_send(multicast.ticket, 5);
    writer.finish_pass(0);
    // A later pass closes a cached frame whose last send preceded the
    // multicast's final recipient. A frame with no recipients closes at once.
    let unsent = writer.stage_local(128, u64::MAX, |_| {}).unwrap();
    let empty = writer.approve(unsent.ticket).unwrap();
    writer.retire(retained);
    writer.retire(empty);
    writer.finish_pass(0);
    assert!(network.claim(unsent.ticket).is_none());
    let held = network.claim(cached.ticket).unwrap();
    network.complete_through(3);
    writer.reclaim();
    assert!(network.claim(cached.ticket).is_none());
    assert_eq!(network.claim(multicast.ticket).unwrap().as_ref(), &[11]);
    assert!(writer.write_with(1, |_| {}).is_err());
    network.complete_through(5);
    writer.reclaim();
    assert!(network.claim(multicast.ticket).is_none());
    let next = writer.write_with(1, |_| {}).unwrap();
    assert_eq!(next.ticket.index, multicast.ticket.index);
    writer.record_send(multicast.ticket, 10);
    writer.finish_pass(0);
    assert!(network.claim(next.ticket).is_none());
    assert_eq!(&held[..], &[22; 128]);
}

#[test]
fn saturation_protects_local_and_control_then_recovers_all_three_budgets() {
    let mut writer = GossipWriter::new(8 * QUANTUM);
    let network = writer.deliveries();
    let mut tickets = Vec::new();
    for _ in 0..8 {
        let frame = writer.stage_inbound(1, 12, |_| {}).unwrap();
        let owner = writer.approve(frame.ticket).unwrap();
        writer.retire(owner);
        tickets.push(frame.ticket);
        writer.finish_pass(tickets.len());
    }
    assert!(writer.stage_inbound(1, 12, |_| {}).is_err());
    for _ in 0..7 {
        let local = writer.stage_local(1, 12, |_| {}).unwrap();
        let owner = writer.approve(local.ticket).unwrap();
        writer.retire(owner);
        tickets.push(local.ticket);
        writer.finish_pass(tickets.len());
    }
    assert!(writer.stage_local(1, 12, |_| {}).is_err());
    let control = writer.write_with(1, |_| {}).unwrap();
    tickets.push(control.ticket);
    writer.finish_pass(tickets.len());
    assert!(writer.write_with(1, |_| {}).is_err());
    assert_eq!(writer.expire_pending(u64::MAX), 0);
    assert!(tickets.iter().all(|t| network.claim(*t).is_some()));
    network.complete_through(tickets.len());
    writer.reclaim();
    assert!(tickets.iter().all(|t| network.claim(*t).is_none()));
    let local = writer.stage_local(7 * QUANTUM, 1, |_| {}).unwrap();
    let borrowed = writer.stage_local(8 * QUANTUM, 2, |_| {}).unwrap();
    assert_ne!(local.ticket.instance, borrowed.ticket.instance);
    assert!(writer.stage_inbound(1, 12, |_| {}).is_err());
    assert!(writer.write_with(QUANTUM, |_| {}).is_ok());
    writer.finish_pass(0);
    assert_eq!(writer.expire_pending(2), 2);
    assert!(writer.stage_inbound(8 * QUANTUM, 12, |_| {}).is_ok());
}
