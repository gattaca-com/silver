use blst::min_pk::SecretKey;
use silver_beacon_state_data::{BeaconState, EpochStateFinalized, Validator};
use silver_common::cell_store::{CommitmentContext, ContextData, HeaderValidationRequest};

use super::*;
use crate::validate::{ColumnOutcome, HeaderOutcome};

impl Rig {
    fn full_outcome(&mut self, bytes: &[u8]) -> ColumnOutcome {
        let column = PendingColumn {
            sidecar: self.rpc_pin(bytes),
            source: ColumnSource::rpc(P2pStreamId::new(
                PEER_A,
                0,
                StreamProtocol::DataColumnSidecarsByRange,
                true,
            )),
        };
        self.tile.validator.validate_fulu(
            &column,
            bytes,
            &self.tile.sync_state,
            &mut self.tile.tracker,
            true,
        )
    }
}

#[test]
fn full_and_partial_keep_missing_snapshot_and_unresolved_proposer_policies() {
    let blob = BlockBlob::counting();
    let slot = 2 * SLOTS_PER_EPOCH + 1;
    let block = SynthBlock::fulu(slot, &blob.commitment).into_bytes();
    let sidecar = blob.fulu_sidecar(3, &block);
    let root = util::block_root_from_sidecar(&sidecar);
    let data = ContextData::Fulu {
        signed_header: sidecar[20..228].try_into().unwrap(),
        inclusion_proof: DataColumnSidecarFuluView::inclusion_proof(&sidecar),
        commitments: DataColumnSidecarFuluView::kzg_commitments(&sidecar),
    };
    let mut header = vec![0; data.encoded_len()];
    data.write(&mut header);
    let key = SecretKey::key_gen(&[42; 32], &[]).unwrap();
    let spec = fulu_from_genesis();
    let domain =
        GossipDomain::new(spec.fork_digest_at(slot / SLOTS_PER_EPOCH, &[0; 32]), ForkName::Fulu);
    for published in [false, true] {
        let state = BeaconState::for_test(
            EpochStateFinalized::default(),
            &[Validator { pubkey: key.sk_to_pk().to_bytes(), ..Default::default() }],
            0,
        );
        let mut owner = BeaconStateOwner::new(state);
        if published {
            let anchor = owner.roll_fresh();
            owner.publish_state_id(anchor);
        }
        let mut rig = Rig::with_state(CUSTODY_COLUMNS, owner.reader(), spec.clone());
        rig.follow([0; 32]);
        // Isolate state policy from the synthetic header's unsigned signature.
        rig.tile.tracker.set_signature(root, [0; 96], spec.fork_version_at(slot / SLOTS_PER_EPOCH));
        if published {
            assert!(matches!(rig.full_outcome(&sidecar), ColumnOutcome::Record {
                relay_eligible: false,
                ..
            }));
        } else {
            assert!(matches!(rig.full_outcome(&sidecar), ColumnOutcome::Skip));
        }
        assert_eq!(
            rig.tile.validator.validate_partial_header(
                root,
                domain,
                &header,
                &rig.tile.sync_state,
                &mut rig.tile.tracker,
            ),
            HeaderOutcome::Ignore
        );
    }
}

#[test]
fn pending_sparse_cells_join_full_sidecars_in_the_kzg_batch_and_isolate_invalid_senders() {
    const SLOT: u64 = 7;
    let blobs = [BlockBlob::counting(), BlockBlob::starting_at(1000)];
    let commitments: Vec<_> = blobs.iter().flat_map(|blob| blob.commitment).collect();
    for format in [ForkName::Fulu, ForkName::Gloas] {
        let mut rig = Rig::with_spec(CUSTODY_COLUMNS, SpecConfig {
            fulu_fork_epoch: 0,
            gloas_fork_epoch: if format == ForkName::Gloas { 0 } else { u64::MAX },
            ..SpecConfig::mainnet()
        });
        let mut allocator = rig.attach_cell_store(SLOT, CUSTODY_COLUMNS);
        rig.follow([0; 32]);
        rig.turn();
        let block = if format == ForkName::Fulu {
            SynthBlock::fulu(SLOT, &commitments)
        } else {
            SynthBlock::gloas(SLOT, SynthBid::new(&commitments))
        }
        .into_bytes();
        let body = SignedBeaconBlockView::body(&block);
        let root = block_root(&block, format.into());
        let domain = rig.tile.validator.domain_at(SLOT).unwrap();
        let context = CommitmentContext { block_root: root, slot: SLOT, format, blob_count: 2 };
        let candidate = allocator.optimistic(context, domain, None, PEER_A).unwrap();
        let mut requests = Vec::new();
        let replacement = PeerConnectionId::new(PEER_A.index(), PEER_A.generation() + 1);
        for (row, (peer, blob)) in [PEER_A, replacement].into_iter().zip(&blobs).enumerate() {
            let pending = allocator
                .stage(
                    CellKey { block_root: root, column: 3, row },
                    &blob.cells[3].to_bytes(),
                    &blob.proofs[if row == 0 { 3 } else { 7 }].to_bytes().into_inner(),
                )
                .unwrap()
                .unwrap();
            let request = CellValidationRequest {
                pending,
                slot: SLOT,
                domain,
                deadline: candidate.expires,
                origin: CellOrigin::Gossip {
                    stream_id: P2pStreamId::new(peer, 0, StreamProtocol::GossipSubV13, true),
                    topic: GossipTopic::DataColumnSidecar(3),
                    received: Nanos(row as u64 + 1),
                },
            };
            rig.inj.produce(CellStoreEvent::Validate(request));
            requests.push(request);
        }
        rig.turn();
        assert!(rig.tile.cells.as_ref().unwrap().store().context(&root).is_none());
        assert!(!rig.tile.tracker.holds(&root, 3));
        let requests_for_block = rig.drain().missing;
        if format.since_gloas() {
            assert_eq!(requests_for_block, [SyncNeed::Lookup {
                root,
                slot: SLOT,
                kind: DataKind::Block,
                columns: 0,
            }]);
        } else {
            assert!(requests_for_block.is_empty());
        }
        rig.inj.consume(|event: CellStoreEvent, _| {
            assert!(!matches!(event, CellStoreEvent::Validation { .. }))
        });

        let mut header = [0; 208];
        header[..8].copy_from_slice(&SLOT.to_le_bytes());
        header[80..112].copy_from_slice(&body_root(body));
        let proof = kzg_commitments_inclusion_proof(body);
        if format == ForkName::Gloas {
            rig.block(&block);
            assert!(rig.tile.cells.as_ref().unwrap().store().context(&root).is_none());
            rig.persist(&block);
        } else {
            let data = ContextData::Fulu {
                signed_header: &header,
                inclusion_proof: &proof,
                commitments: &commitments,
            };
            let store = rig.tile.cells.as_mut().unwrap().store_mut();
            store.admit_context(context, domain, data).unwrap();
            rig.conn.produce(CellStoreEvent::Allocate(store.request_assemblies(&root).unwrap()));
            let fork_version = rig.tile.spec.fork_version_at(SLOT / SLOTS_PER_EPOCH);
            rig.tile.tracker.set_signature(root, [0; 96], fork_version);
        }
        rig.allocate_cells(&mut allocator);
        assert_eq!(
            allocator.column(requests[0].pending.key).unwrap().reservation.read().seq(),
            requests[0].pending.data.reservation().read().seq()
        );

        let mut full = Vec::new();
        if format == ForkName::Fulu {
            full.extend_from_slice(&util::data_column_sidecar_prefix_fulu(7, 2, &header, &proof));
        } else {
            full.resize(56, 0);
            full[..8].copy_from_slice(&7u64.to_le_bytes());
            full[8..12].copy_from_slice(&56u32.to_le_bytes());
            full[12..16].copy_from_slice(&(56u32 + 2 * c_kzg::BYTES_PER_CELL as u32).to_le_bytes());
            full[16..24].copy_from_slice(&SLOT.to_le_bytes());
            full[24..56].copy_from_slice(&root);
        }
        for blob in &blobs {
            full.extend_from_slice(&blob.cells[7].to_bytes());
        }
        if format == ForkName::Fulu {
            full.extend_from_slice(&commitments);
        }
        for blob in &blobs {
            full.extend_from_slice(&blob.proofs[7].to_bytes().into_inner());
        }
        let read = tcache_write(allocator.producer_mut(), &full);
        rig.cached_gossip(read, 7, domain);
        rig.turn();
        let mut outcomes = Vec::new();
        rig.inj.consume(|event: CellStoreEvent, _| {
            if let CellStoreEvent::Validation { request, outcome } = event {
                outcomes.push((request.pending.key.row, outcome));
            }
        });
        assert!(outcomes.contains(&(0, CellValidationOutcome::Accepted)));
        assert!(outcomes.contains(&(1, CellValidationOutcome::Rejected)));
        let mut rejected = Vec::new();
        rig.inj.consume(|event: PeerEvent, _| {
            if let PeerEvent::ColumnVerdict { p2p_peer, accepted: false, .. } = event {
                rejected.push(p2p_peer);
            }
        });
        assert_eq!(rejected, [replacement]);
        assert!(rig.tile.tracker.holds(&root, 7));
        assert!(!rig.tile.tracker.holds(&root, 3));
        assert_eq!(
            rig.tile.cells.as_ref().unwrap().store().availability(&root, 3).unwrap().available,
            1
        );
        assert_eq!(rig.drain().available, 0);

        let pending = allocator
            .stage(
                requests[1].pending.key,
                &blobs[1].cells[3].to_bytes(),
                &blobs[1].proofs[3].to_bytes().into_inner(),
            )
            .unwrap()
            .unwrap();
        assert!(!allocator.cancel(requests[1].pending).unwrap());
        rig.inj.produce(CellStoreEvent::Validate(CellValidationRequest { pending, ..requests[1] }));
        rig.turn();
        let out = rig.drain();
        assert!(out.persisted(root, 3));
        assert_eq!(out.available, 1);
        assert_eq!(out.custody_complete, 1);
        rig.turn();
        assert_eq!(rig.drain().available, 0);
    }
}

#[test]
fn fulu_headers_use_snapshot_ancestry_and_validate_signature_and_inclusion() {
    const CASE: &str =
        "networking/gossip_data_column_sidecar/pyspec_tests/gossip_data_column_sidecar__valid";
    let Some((sidecar, state)) = ef_sidecar(CASE) else { return };
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../beacon_state/tile/consensus-spec-tests/tests")
        .join(silver_preset::PRESET_BASE)
        .join("fulu")
        .join(CASE);
    let blocks: Vec<_> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.file_name().unwrap().to_string_lossy().starts_with("block_"))
        .map(|path| {
            snap::raw::Decoder::new().decompress_vec(&std::fs::read(path).unwrap()).unwrap()
        })
        .collect();
    let parent_root = *DataColumnSidecarFuluView::parent_root(&sidecar);
    let parent = blocks.iter().find(|bytes| block_root_fulu(bytes) == parent_root).unwrap();
    let reader = reader_with_head(&state, parent_root);
    assert_eq!(
        reader.read(|view| view.slot.state().latest_block_header.slot),
        Some(SignedBeaconBlockView::slot(parent)),
        "the case's state is its sidecar's parent's post-state"
    );
    let index = DataColumnSidecarFuluView::index(&sidecar);
    let slot = DataColumnSidecarFuluView::slot(&sidecar);
    let root = util::block_root_from_sidecar(&sidecar);
    let mut rig = Rig::with_state(1 << index, reader.clone(), SpecConfig {
        max_blobs_per_block_electra: 12,
        blob_schedule: ef_blob_schedule(CASE),
        ..fulu_from_genesis()
    });
    let data = ContextData::Fulu {
        signed_header: sidecar[20..228].try_into().unwrap(),
        inclusion_proof: sidecar[228..356].try_into().unwrap(),
        commitments: DataColumnSidecarFuluView::kzg_commitments(&sidecar),
    };
    let mut header = vec![0; data.encoded_len()];
    data.write(&mut header);
    let domain = rig.tile.validator.domain_at(slot).unwrap();
    for bytes in &blocks {
        rig.tile
            .validator
            .note_validated(block_root_fulu(bytes), SignedBeaconBlockView::slot(bytes));
    }
    rig.follow([0xab; 32]); // A status event from another head cannot change the snapshot's ancestry.
    let verify = |rig: &mut Rig, bytes: &[u8], root| {
        rig.tile.validator.validate_partial_header(
            root,
            domain,
            bytes,
            &rig.tile.sync_state,
            &mut rig.tile.tracker,
        )
    };
    let outcome = verify(&mut rig, &header, root);
    assert!(
        matches!(outcome, HeaderOutcome::Valid(_)),
        "{outcome:?}; slot={slot}; snapshot={:?}",
        reader.read(|view| (view.slot.slot_number(), view.slot.state().latest_block_header))
    );
    let version = reader.read(|view| view.epoch.fork().current_version).unwrap();
    let signature = DataColumnSidecarFuluView::block_signature(&sidecar);
    assert!(rig.tile.tracker.signature_verified(&root, signature, version));
    assert!(matches!(rig.full_outcome(&sidecar), ColumnOutcome::Record {
        relay_eligible: true,
        ..
    }));

    // Exercise the reverse arrival order without recording a held column.
    rig.tile.tracker = ColumnTracker::new(1 << index, Duration::from_secs(60));
    assert!(matches!(rig.full_outcome(&sidecar), ColumnOutcome::Record {
        relay_eligible: true,
        ..
    }));
    assert!(rig.tile.tracker.signature_verified(&root, signature, version));
    assert!(matches!(verify(&mut rig, &header, root), HeaderOutcome::Valid(_)));
    assert_eq!(verify(&mut rig, &header, [0; 32]), HeaderOutcome::Reject);
    for offset in [4 + 112, 212, 340] {
        let mut bad = header.clone();
        bad[offset] ^= 1;
        assert_eq!(verify(&mut rig, &bad, root), HeaderOutcome::Reject);
    }
    let commitments_offset = 356 + DataColumnSidecarFuluView::column(&sidecar).len();
    for offset in [132, 228, commitments_offset] {
        let mut bad = sidecar.clone();
        bad[offset] ^= 1;
        assert!(matches!(rig.full_outcome(&bad), ColumnOutcome::Reject { .. }));
    }

    let mut allocator = rig.attach_cell_store(slot, 1 << index);
    rig.turn();
    let context = CommitmentContext {
        block_root: root,
        slot,
        format: ForkName::Fulu,
        blob_count: data.commitments().len() / 48,
    };
    let candidate = allocator.optimistic(context, domain, None, PEER_A).unwrap();
    let origin = CellOrigin::Gossip {
        stream_id: P2pStreamId::new(PEER_A, 0, StreamProtocol::GossipSubV13, true),
        topic: GossipTopic::DataColumnSidecar(index),
        received: Nanos::now(),
    };
    for (row, (cell, proof)) in DataColumnSidecarFuluView::column(&sidecar)
        .chunks_exact(c_kzg::BYTES_PER_CELL)
        .zip(DataColumnSidecarFuluView::kzg_proofs(&sidecar).chunks_exact(48))
        .enumerate()
    {
        let pending = allocator
            .stage(
                CellKey { block_root: root, column: index as usize, row },
                cell.try_into().unwrap(),
                proof.try_into().unwrap(),
            )
            .unwrap()
            .unwrap();
        rig.inj.produce(CellStoreEvent::Validate(CellValidationRequest {
            pending,
            slot,
            origin,
            domain,
            deadline: candidate.expires,
        }));
    }
    rig.turn();
    assert!(!rig.tile.tracker.holds(&root, index));
    let ssz = tcache_write(allocator.producer_mut(), &header);
    rig.inj.produce(CellStoreEvent::Header(HeaderValidationRequest {
        block_root: root,
        ssz,
        domain,
        origin,
        deadline: candidate.expires,
    }));
    rig.turn();
    rig.allocate_cells(&mut allocator);
    rig.turn();
    assert!(rig.tile.tracker.holds(&root, index));
    assert!(rig.drain().persisted(root, index));

    let parent = *DataColumnSidecarFuluView::parent_root(&sidecar);
    rig.tile.validator.note_rejected(&parent);
    assert_eq!(verify(&mut rig, &header, root), HeaderOutcome::Reject);
}
