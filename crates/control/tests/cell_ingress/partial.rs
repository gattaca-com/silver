use silver_common::{
    PeerEvent,
    cell_store::{AssemblyRequest, ColumnGroupKey, HeaderValidationRequest},
    ssz_view::partial_column::{bitlist_bytes, write_bitlist_u128},
};
use silver_gossip::PartialInbound;

use super::*;

const PEER_1: PeerConnectionId = PeerConnectionId::new(1, 1);
const PEER_2: PeerConnectionId = PeerConnectionId::new(2, 1);
const PEER_3: PeerConnectionId = PeerConnectionId::new(3, 1);

fn payload(format: ForkName, count: usize, rows: u128, header: Option<&[u8]>) -> Vec<u8> {
    let fixed = if format == ForkName::Fulu { 16 } else { 12 };
    let cells = fixed + bitlist_bytes(count);
    let proofs = cells + rows.count_ones() as usize * BYTES_PER_CELL;
    let end = proofs + rows.count_ones() as usize * BYTES_PER_KZG_PROOF;
    let mut bytes = vec![0; end];
    bytes[..4].copy_from_slice(&(fixed as u32).to_le_bytes());
    bytes[4..8].copy_from_slice(&(cells as u32).to_le_bytes());
    bytes[8..12].copy_from_slice(&(proofs as u32).to_le_bytes());
    if format == ForkName::Fulu {
        bytes[12..16].copy_from_slice(&(end as u32).to_le_bytes());
    }
    write_bitlist_u128(rows, count, &mut bytes[fixed..cells]);
    bytes[cells..proofs].fill(0x11);
    bytes[proofs..end].fill(0x22);
    if let Some(header) = header {
        bytes.extend_from_slice(&4u32.to_le_bytes());
        bytes.extend_from_slice(header);
    }
    bytes
}

fn fulu_header(fill: u8) -> Vec<u8> {
    let mut signed = [fill; 208];
    signed[..8].copy_from_slice(&0u64.to_le_bytes());
    let data = ContextData::Fulu {
        signed_header: &signed,
        inclusion_proof: &[fill; 128],
        commitments: &[fill; 96],
    };
    let mut bytes = vec![0; data.encoded_len()];
    data.write(&mut bytes);
    bytes
}

impl Rig {
    fn partial(
        &mut self,
        count: usize,
        rows: u128,
        header: Option<&[u8]>,
        peer: PeerConnectionId,
    ) -> (Vec<CellValidationRequest>, Vec<HeaderValidationRequest>) {
        let bytes = payload(self.context.format, count, rows, header);
        self.control.receive_partial(
            PartialInbound {
                stream_id: P2pStreamId::new(peer, 0, StreamProtocol::GossipSubV13, true),
                group: ColumnGroupKey {
                    domain: GossipDomain::new([0; 4], self.context.format),
                    block_root: ROOT,
                    column: 0,
                },
                slot: (self.context.format == ForkName::Gloas).then_some(self.context.slot),
                received: Nanos(peer.index() as u64),
                payload: &bytes,
            },
            &self.adapters[0].producers,
        );
        // Calls into ingress use the real monotonic clock.
        self.now = Instant::now();
        let mut cells = Vec::new();
        let mut headers = Vec::new();
        self.adapters[1].consume(|event: CellStoreEvent, _| match event {
            CellStoreEvent::Validate(request) => cells.push(request),
            CellStoreEvent::Header(request) => headers.push(request),
            _ => {}
        });
        (cells, headers)
    }
}

#[test]
fn optimistic_cells_reuse_final_positions_after_context_in_both_forks() {
    for format in [ForkName::Fulu, ForkName::Gloas] {
        let mut rig = Rig::new(format);
        let first = rig.partial(2, 1, None, PEER_1).0[0];
        let head = rig.control.producer_mut().next_seq();
        assert!(rig.partial(2, 1, None, PEER_2).0.is_empty());
        assert_eq!(rig.control.producer_mut().next_seq(), head);
        let second = rig.partial(2, 2, None, PEER_2).0[0];
        let seq = first.pending.data.reservation().read().seq();
        assert_eq!(second.pending.data.reservation().read().seq(), seq);
        assert!(rig.store.context(&ROOT).is_none());
        if format == ForkName::Fulu {
            assert!(matches!(
                first.pending.data.acquire(&mut rig.columns),
                Err(SubReservationError::Incomplete)
            ));
        }

        rig.admit();
        let columns = rig.reservations();
        assert_eq!(columns[0].reservation.read().seq(), seq);
        for pending in [first.pending, second.pending] {
            let validation = pending.data.acquire(&mut rig.columns).unwrap();
            assert_eq!(validation.buffers(), [&[0x11; BYTES_PER_CELL][..], &PROOF[..]]);
            validation.accept().unwrap();
        }
        let complete = rig.store.refresh_column(&ROOT, 0, &mut rig.columns).unwrap();
        assert!(complete.column_completed);
        let read = rig
            .columns
            .acquire_strict_in::<silver_common::routes::ControlSlot>(
                complete.complete_read.unwrap(),
            )
            .unwrap();
        assert_eq!(read.buffer().unwrap().0.len(), rig.full_bytes(0).len());
    }
}

#[test]
fn conflicting_first_contact_suppresses_cells_until_trusted_replacement() {
    for format in [ForkName::Fulu, ForkName::Gloas] {
        let mut rig = Rig::new(format);
        let old = rig.partial(1, 1, None, PEER_1).0[0];
        let head = rig.control.producer_mut().next_seq();
        assert!(rig.partial(2, 2, None, PEER_2).0.is_empty());
        assert!(rig.partial(1, 1, None, PEER_3).0.is_empty());
        assert_eq!(rig.control.producer_mut().next_seq(), head);
        rig.admit();
        let columns = rig.reservations();
        assert_ne!(
            columns[0].reservation.read().seq(),
            old.pending.data.reservation().read().seq()
        );
        assert!(matches!(
            old.pending.data.acquire(&mut rig.columns),
            Err(SubReservationError::Closed)
        ));
        let next = rig.partial(2, 1, None, PEER_2).0[0];
        assert!(!rig.control.cancel(old.pending, rig.now));
        let validation = next.pending.data.acquire(&mut rig.columns).unwrap();
        validation.accept().unwrap();
    }
}

#[test]
fn a_later_conflicting_context_does_not_stop_the_first() {
    for format in [ForkName::Fulu, ForkName::Gloas] {
        let mut rig = Rig::new(format);
        let first = rig.partial(2, 1, None, PEER_1).0[0];
        let head = rig.control.producer_mut().next_seq();
        assert!(rig.partial(1, 1, None, PEER_2).0.is_empty());
        assert_eq!(rig.control.producer_mut().next_seq(), head);
        let second = rig.partial(2, 2, None, PEER_3).0[0];
        rig.admit();
        let columns = rig.reservations();
        for pending in [first.pending, second.pending] {
            assert_eq!(
                columns[0].reservation.read().seq(),
                pending.data.reservation().read().seq()
            );
            pending.data.acquire(&mut rig.columns).unwrap().accept().unwrap();
        }
    }
}

#[test]
fn an_altered_header_signature_does_not_block_honest_cells() {
    let mut rig = Rig::new(ForkName::Fulu);
    let honest = fulu_header(0x33);
    let mut altered = honest.clone();
    altered[4 + 112] ^= 1;
    assert_eq!(rig.partial(2, 1, Some(&altered), PEER_1).0.len(), 1);
    let (cells, headers) = rig.partial(2, 2, Some(&honest), PEER_2);
    assert_eq!((cells.len(), headers.len()), (1, 1));
}

#[test]
fn a_spent_header_budget_does_not_drop_cells() {
    for trusted in [false, true] {
        let mut rig = Rig::new(ForkName::Fulu);
        let header = fulu_header(0x33);
        let queued: usize = (0..16 * 9)
            .map(|n| {
                let peer = PeerConnectionId::new(100 + n % 16, 1);
                rig.partial(2, 0, Some(&header), peer).1.len()
            })
            .sum();
        assert_eq!(queued, 16 * 8);
        if trusted {
            rig.admit();
            rig.reservations();
        }
        let (cells, headers) = rig.partial(2, 1, Some(&header), PEER_1);
        assert_eq!((cells.len(), headers.len()), (1, 0), "trusted: {trusted}");
    }
}

#[test]
fn the_257th_peer_of_a_slot_is_admitted() {
    let mut rig = Rig::new(ForkName::Gloas);
    for index in 0..256 {
        rig.partial(2, 1, None, PeerConnectionId::new(100 + index, 1));
    }
    assert_eq!(rig.partial(2, 2, None, PEER_1).0.len(), 1);
}

#[test]
fn trusted_context_replaces_the_first_contacts_header_without_losing_cells() {
    let mut rig = Rig::new(ForkName::Fulu);
    let first = rig.partial(2, 1, Some(&fulu_header(0x99)), PEER_1).0[0].pending;
    rig.admit();
    let columns = rig.reservations();
    assert_eq!(columns[0].reservation.read().seq(), first.data.reservation().read().seq());
    first.data.acquire(&mut rig.columns).unwrap().accept().unwrap();
    let trusted_header = rig.store.availability(&ROOT, 0).unwrap().header.unwrap();
    assert_eq!(rig.control.producer_mut().read_buffer(trusted_header).unwrap(), fulu_header(0x33));
    let (cells, headers) = rig.partial(2, 2, Some(&fulu_header(0x33)), PEER_2);
    assert_eq!((cells.len(), headers.len()), (1, 1));
}

#[test]
fn headers_still_reach_validation_after_a_conflicting_first_contact() {
    let mut rig = Rig::new(ForkName::Fulu);
    rig.partial(1, 1, None, PEER_1);
    rig.partial(2, 2, None, PEER_2);
    // A header-only message need not use a bitmap matching its commitments.
    let (cells, headers) = rig.partial(0, 0, Some(&fulu_header(0x33)), PEER_3);
    assert!(cells.is_empty());
    assert_eq!(headers.len(), 1);
    rig.admit();
    rig.reservations();
    assert_eq!(rig.partial(2, 1, None, PEER_3).0.len(), 1);
}

#[test]
fn expiry_closes_unconfirmed_cells_without_leaking_the_retained_tail() {
    let mut rig = Rig::new(ForkName::Fulu);
    let pending = rig.partial(2, 1, None, PEER_1).0[0].pending;
    rig.now = rig.start + SLOT;
    let event = rig.expire();
    rig.network_boundaries();
    assert!(event.retain_from > pending.data.reservation().read().seq());
    assert!(pending.data.acquire(&mut rig.columns).is_err());
    rig.fill();
}

#[test]
fn speculative_budget_is_cumulative_and_preserves_trusted_replacement_capacity() {
    let mut rig = Rig::new(ForkName::Gloas);
    let domain = GossipDomain::new([0; 4], ForkName::Gloas);
    let context = rig.context;
    let allocator = rig.control.allocator_mut();
    allocator.optimistic(context, domain, PEER_1).unwrap();
    let head = allocator.producer().next_seq();
    let other = CommitmentContext { block_root: [2; 32], ..context };
    assert!(matches!(allocator.optimistic(other, domain, PEER_1), Err(StoreError::Full)));
    assert_eq!(allocator.producer().next_seq(), head);
    allocator.reject(&ROOT);
    assert!(matches!(allocator.optimistic(context, domain, PEER_1), Err(StoreError::Full)));
    let replacement = PeerConnectionId::new(PEER_1.index(), PEER_1.generation() + 1);
    allocator.optimistic(other, domain, replacement).unwrap();
    allocator
        .optimistic(CommitmentContext { block_root: [3; 32], ..context }, domain, PEER_3)
        .unwrap();
    assert!(matches!(
        allocator.optimistic(
            CommitmentContext { block_root: [4; 32], ..context },
            domain,
            PeerConnectionId::new(4, 1)
        ),
        Err(StoreError::Full)
    ));
    let trusted =
        allocator.allocate(AssemblyRequest { id: 1, context, domain, columns: 7 }).unwrap();
    assert_eq!(trusted.request.context, context);
    rig.now = rig.start + SLOT;
    rig.expire();
    rig.network_boundaries();
    rig.control
        .allocator_mut()
        .optimistic(CommitmentContext { slot: 1, ..context }, domain, PEER_1)
        .unwrap();
}

#[test]
fn closed_optimistic_column_is_replaced_before_promotion() {
    let mut rig = Rig::new(ForkName::Fulu);
    let pending = rig.partial(2, 1, None, PEER_1).0[0].pending;
    let allocator = rig.control.allocator_mut();
    let column = allocator.column(CellKey { column: 1, ..pending.key }).unwrap();
    allocator.producer().view_sub_reservation(column.reservation).unwrap().close();
    rig.admit();
    let mut request = None;
    rig.adapters[1].consume(|event: CellStoreEvent, _| {
        if let CellStoreEvent::Allocated { request: failed, set } = event {
            request = Some((failed, set.unwrap()));
        }
    });
    assert!(matches!(pending.data.acquire(&mut rig.columns), Err(SubReservationError::Closed)));
    let (request, set) = request.unwrap();
    assert_eq!(set.request.id, request.id);
    assert!(
        set.reservations
            .view(rig.control.allocator_mut().producer())
            .unwrap()
            .all(|reference| reference.read().seq() > pending.data.reservation().read().seq())
    );
}

#[test]
fn trusted_context_convicts_only_a_contradicted_first_contact() {
    for format in [ForkName::Fulu, ForkName::Gloas] {
        for lied in [true, false] {
            let mut rig = Rig::new(format);
            rig.adapters[2].consume(|_: PeerEvent, _| {});
            let count = if lied { 1 } else { 2 };
            assert_eq!(rig.partial(count, 1, None, PEER_1).0.len(), 1);
            rig.admit();
            let mut verdicts = Vec::new();
            rig.adapters[2].consume(|event: PeerEvent, _| {
                if let PeerEvent::ColumnVerdict { p2p_peer, accepted, .. } = event {
                    verdicts.push((p2p_peer, accepted));
                }
            });
            let expected: &[(PeerConnectionId, bool)] = if lied { &[(PEER_1, false)] } else { &[] };
            assert_eq!(verdicts, expected, "{format:?}, lied: {lied}");
        }
    }
}
