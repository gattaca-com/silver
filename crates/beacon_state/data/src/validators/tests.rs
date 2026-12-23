use std::{
    cell::UnsafeCell,
    io,
    sync::atomic::{AtomicBool, Ordering},
    thread,
};

use blst::min_pk::{PublicKey, SecretKey};

use super::{
    FinalizedValidators, PubkeysFile, Validator, ValidatorsDecodeError, ValidatorsGroup,
    finalized::DECODE_CHUNK,
};
use crate::{
    B256, Withdrawals,
    merkle::{MerkleStack, hash_concat, hash_fixed_bytes, hash_list, merkleize, uint64_chunk},
    progressive::ProgressiveHasher,
    types::{BLSPubkey, FAR_FUTURE_EPOCH, HashFormat, VALIDATOR_REGISTRY_LIMIT},
};

fn pk(b: u8) -> BLSPubkey {
    [b; 48]
}

fn creds(b: u8) -> Withdrawals {
    Withdrawals([b; 32])
}

fn empty_validators() -> FinalizedValidators {
    FinalizedValidators::try_new(&[], None).unwrap()
}

fn group() -> ValidatorsGroup {
    ValidatorsGroup::new(empty_validators(), HashFormat::Fixed)
}

/// Written out without the shared chunk helpers, so it catches a wrong chunk
/// order or packing.
fn reference_validator_hash(validator: &Validator) -> B256 {
    let mut pk_chunks = [[0u8; 32]; 2];
    pk_chunks[0].copy_from_slice(&validator.pubkey[..32]);
    pk_chunks[1][..16].copy_from_slice(&validator.pubkey[32..48]);
    let pk_leaf = hash_concat(&pk_chunks[0], &pk_chunks[1]);

    let mut eff_balance_chunk = [0u8; 32];
    eff_balance_chunk[..8].copy_from_slice(&validator.effective_balance.to_le_bytes());

    let mut slashed_chunk = [0u8; 32];
    slashed_chunk[0] = u8::from(validator.slashed);

    let mut eligibility_chunk = [0u8; 32];
    eligibility_chunk[..8].copy_from_slice(&validator.activation_eligibility_epoch.to_le_bytes());

    let mut activation_chunk = [0u8; 32];
    activation_chunk[..8].copy_from_slice(&validator.activation_epoch.to_le_bytes());

    let mut exit_chunk = [0u8; 32];
    exit_chunk[..8].copy_from_slice(&validator.exit_epoch.to_le_bytes());

    let mut withdrawable_chunk = [0u8; 32];
    withdrawable_chunk[..8].copy_from_slice(&validator.withdrawable_epoch.to_le_bytes());

    let lvl1_0 = hash_concat(&pk_leaf, &validator.withdrawal_credentials.0);
    let lvl1_1 = hash_concat(&eff_balance_chunk, &slashed_chunk);
    let lvl1_2 = hash_concat(&eligibility_chunk, &activation_chunk);
    let lvl1_3 = hash_concat(&exit_chunk, &withdrawable_chunk);

    let lvl2_0 = hash_concat(&lvl1_0, &lvl1_1);
    let lvl2_1 = hash_concat(&lvl1_2, &lvl1_3);

    hash_concat(&lvl2_0, &lvl2_1)
}

#[test]
fn validator_hash_matches_reference_impl() {
    let cases = [
        Validator::default(),
        Validator {
            pubkey: [1; 48],
            withdrawal_credentials: Withdrawals([2; 32]),
            effective_balance: 1,
            slashed: true,
            activation_eligibility_epoch: 3,
            activation_epoch: 4,
            exit_epoch: 5,
            withdrawable_epoch: 6,
        },
        Validator {
            pubkey: [0xFF; 48],
            withdrawal_credentials: Withdrawals([0xFF; 32]),
            effective_balance: u64::MAX,
            slashed: true,
            ..Validator::default()
        },
    ];
    for (i, validator) in cases.iter().enumerate() {
        assert_eq!(validator.hash_tree_root(), reference_validator_hash(validator), "case {i}");
    }
}

#[test]
fn validator_hash_uses_pubkey_two_chunk_layout() {
    let pk_all_ff = [0xFF; 48];
    let other = [0u8; 32];

    let mut chunk2 = [0u8; 32];
    chunk2[..16].copy_from_slice(&[0xFF; 16]);
    let want_pk_field = hash_concat(&[0xFF; 32], &chunk2);

    assert_eq!(want_pk_field, hash_fixed_bytes(&pk_all_ff));

    let want_leaf = merkleize(&[
        want_pk_field,
        other, // credentials
        uint64_chunk(0),
        other, // slashed
        uint64_chunk(FAR_FUTURE_EPOCH),
        uint64_chunk(FAR_FUTURE_EPOCH),
        uint64_chunk(FAR_FUTURE_EPOCH),
        uint64_chunk(FAR_FUTURE_EPOCH),
    ]);
    let validator = Validator { pubkey: pk_all_ff, ..Validator::default() };
    assert_eq!(validator.hash_tree_root(), want_leaf);
}

#[test]
fn validator_hash_each_field_distinguishable() {
    let base = Validator::default();
    for changed in [
        Validator { pubkey: pk(1), ..base },
        Validator { withdrawal_credentials: creds(1), ..base },
        Validator { effective_balance: 1, ..base },
        Validator { slashed: true, ..base },
        Validator { activation_eligibility_epoch: 1, ..base },
        Validator { activation_epoch: 1, ..base },
        Validator { exit_epoch: 1, ..base },
        Validator { withdrawable_epoch: 1, ..base },
    ] {
        assert_ne!(changed.hash_tree_root(), base.hash_tree_root());
    }
}

#[test]
fn empty_validators_is_empty_and_well_formed() {
    let mut f = empty_validators();
    assert_eq!(f.validator_count(), 0);
    assert!(f.find_by_pubkey(&pk(7)).is_none());
    assert!(f.activation_epoch.is_empty(), "no slot is readable past the count");

    f.extend_to(1);
    assert_eq!(f.validator_count(), 1);
    assert!(!f.is_slashed(0));
    assert_eq!(f.activation_epoch[0], FAR_FUTURE_EPOCH);
}

#[test]
fn append_then_read_returns_baked_defaults() {
    let mut g = group();
    let mut wv = g.roll_fresh();
    let pk = pk(7);
    let creds = creds(0x42);
    let idx = wv.append(pk, PublicKey::default(), creds);
    assert_eq!(idx, 0);

    assert_eq!(wv.pubkey(0), &pk);
    assert_eq!(wv.credentials(0), &creds);

    assert_eq!(wv.effective_balance(0), 0);
    assert!(!wv.is_slashed(0));
    assert_eq!(wv.activation_eligibility_epoch(0), FAR_FUTURE_EPOCH);
    assert_eq!(wv.activation_epoch(0), FAR_FUTURE_EPOCH);
    assert_eq!(wv.exit_epoch(0), FAR_FUTURE_EPOCH);
    assert_eq!(wv.withdrawable_epoch(0), FAR_FUTURE_EPOCH);
}

#[test]
fn set_credentials_inserts_then_updates_in_place() {
    let mut g = group();
    let mut wv = g.roll_fresh();
    wv.append(pk(0), PublicKey::default(), creds(1));
    wv.append(pk(1), PublicKey::default(), creds(2));

    let new_cr = creds(0xFF);
    wv.set_credentials(0, new_cr);
    assert_eq!(wv.credentials(0), &new_cr);

    // Update in place.
    let newer = creds(0x55);
    wv.set_credentials(0, newer);
    assert_eq!(wv.credentials(0), &newer);

    // Setting back to the appended record's value still reads back correctly.
    wv.set_credentials(0, creds(1));
    assert_eq!(wv.credentials(0), &creds(1));
}

#[test]
fn set_slashed_round_trips() {
    let mut g = group();
    let mut wv = g.roll_fresh();
    wv.append(pk(0), PublicKey::default(), creds(0));

    assert!(!wv.is_slashed(0));
    wv.set_slashed(0, true);
    assert!(wv.is_slashed(0));
    wv.set_slashed(0, false);
    assert!(!wv.is_slashed(0));
}

#[test]
fn set_effective_balance_reproduces_independent_root() {
    // A `set_*` must refresh the hash overlay to the SSZ-correct leaf. Verify it
    // both changes the registry root and reproduces the root of the same
    // validator built straight into a finalized base (independent of the overlay
    // path) — the cross-check `column/tests.rs` makes for single columns.
    let mut g = group();
    let mut wv = g.roll_fresh();
    wv.append(pk(0), PublicKey::default(), creds(0));
    let before = wv.hash_root();
    wv.set_effective_balance(0, 32_000_000_000);
    assert_ne!(before, wv.hash_root(), "writing effective_balance changes the registry root");

    // Same validator decoded straight into a base; a fresh fork over it reads the
    // base's registry root with no edits.
    let base = FinalizedValidators::with_validators(&[Validator {
        pubkey: pk(0),
        effective_balance: 32_000_000_000,
        ..Validator::default()
    }]);
    let mut g2 = ValidatorsGroup::new(base, HashFormat::Fixed);
    assert_eq!(wv.hash_root(), g2.roll_fresh().hash_root());
}

#[test]
fn active_count_and_balance_follow_activation_and_exit_on_each_fork() {
    let base = FinalizedValidators::with_validators(&[
        Validator {
            pubkey: pk(1),
            activation_epoch: 1,
            effective_balance: 32,
            ..Validator::default()
        },
        Validator {
            pubkey: pk(2),
            activation_epoch: 2,
            effective_balance: 64,
            ..Validator::default()
        },
    ]);
    let mut group = ValidatorsGroup::new(base, HashFormat::Fixed);
    let mut writer = group.roll_fresh();
    writer.set_slashed(0, true);
    writer.set_exit_epoch(0, 3);
    let index = writer.append(pk(3), PublicKey::default(), creds(3));
    writer.set_activation_epoch(index, 3);
    writer.set_effective_balance(index, 16);
    let fork = writer.reader();
    assert_eq!(fork.active_count_and_balance_at(1), (1, 32));
    assert_eq!(fork.active_count_and_balance_at(2), (2, 96));
    assert_eq!(fork.active_count_and_balance_at(3), (2, 80));
    writer.commit();
    assert_eq!(group.roll_fresh().reader().active_count_and_balance_at(3), (2, 96));
}

#[test]
fn finalize_promotes_and_reanchors_winner() {
    // Finalizing the sole fork promotes its appended validator + edits into the
    // base and re-anchors it; a fresh fork over the result reads the promoted
    // values and reproduces the pre-finalize root.
    let mut g = group();
    let winner = {
        let mut w = g.roll_fresh();
        w.append(pk(0xAA), PublicKey::default(), creds(0xA1));
        w.set_effective_balance(0, 100_000_000);
        w.set_activation_epoch(0, 7);
        w.commit()
    };
    let before = g.hash_view(winner).hash_root();

    let live = g.finalize(winner, &[winner]);
    assert_eq!(g.finalized().validator_count(), 1);

    let mut wv = g.roll_from(live[0]);
    assert_eq!(wv.pubkey(0), &pk(0xAA));
    assert_eq!(wv.effective_balance(0), 100_000_000);
    assert_eq!(wv.activation_epoch(0), 7);
    assert_eq!(wv.hash_root(), before);
}

#[test]
fn descendant_view_survives_finalize() {
    // Fork-tree: parent → child. Finalizing the parent (winner) promotes it and
    // re-anchors the child; the child keeps its own divergence and root.
    let mut g = group();
    let parent = {
        let mut w = g.roll_fresh();
        w.append(pk(1), PublicKey::default(), creds(1));
        w.set_effective_balance(0, 1_000);
        w.commit()
    };
    let child = {
        let mut w = g.roll_from(parent);
        w.set_activation_epoch(0, 42);
        w.commit()
    };
    let child_before = g.hash_view(child).hash_root();

    let live = g.finalize(parent, &[parent, child]); // [reanchored parent, child]
    assert_eq!(g.finalized().validator_count(), 1);

    let mut wv = g.roll_from(live[1]);
    // Child still sees activation_epoch = 42 (its divergence) and the balance
    // from the promoted base.
    assert_eq!(wv.activation_epoch(0), 42);
    assert_eq!(wv.effective_balance(0), 1_000);
    assert_eq!(wv.hash_root(), child_before);
}

#[test]
fn finalize_grows_base_past_capacity() {
    let mut g = group();
    let capacity = g.finalized().capacity();
    let n = capacity + 1;
    let winner = {
        let mut w = g.roll_fresh();
        for i in 0..n {
            let mut key = [0u8; 48];
            key[..8].copy_from_slice(&(i as u64).to_le_bytes());
            w.append(key, PublicKey::default(), creds(i as u8));
        }
        w.set_effective_balance(n as u32 - 1, 32_000_000_000);
        w.set_slashed(n as u32 - 1, true);
        w.commit()
    };
    let before = g.hash_view(winner).hash_root();

    let live = g.finalize(winner, &[winner]);
    assert_eq!(g.finalized().validator_count(), n);
    assert!(g.finalized().capacity() > n);
    assert_eq!(g.finalized().index_len(), n);

    let mut wv = g.roll_from(live[0]);
    let last = n - 1;
    assert_eq!(wv.effective_balance(last), 32_000_000_000);
    assert!(wv.is_slashed(last));
    assert_eq!(wv.credentials(last), &creds(last as u8));
    assert_eq!(wv.exit_epoch(last), FAR_FUTURE_EPOCH);
    assert_eq!(wv.hash_root(), before);
    assert_eq!(wv.append(pk(0xEE), PublicKey::default(), creds(0)), n as u32);
}

/// Spec-default leaf of an appended-then-maybe-edited validator.
fn default_leaf(pk_byte: u8, effective_balance: u64) -> B256 {
    Validator {
        pubkey: pk(pk_byte),
        withdrawal_credentials: creds(pk_byte),
        effective_balance,
        ..Validator::default()
    }
    .hash_tree_root()
}

fn gloas_reference_root(leaves: &[B256]) -> B256 {
    hash_list(ProgressiveHasher::new(), leaves.iter().copied())
}

fn fulu_reference_root(leaves: &[B256]) -> B256 {
    hash_list(MerkleStack::new(VALIDATOR_REGISTRY_LIMIT), leaves.iter().copied())
}

#[test]
fn gloas_construction() {
    let mut g = ValidatorsGroup::new(empty_validators(), HashFormat::Progressive);
    let a = {
        let mut w = g.roll_fresh();
        for i in 0..5u8 {
            w.append(pk(i), PublicKey::default(), creds(i));
        }
        w.commit()
    };
    let leaves: Vec<_> = (0..5u8).map(|i| default_leaf(i, 0)).collect();
    assert_eq!(g.hash_view(a).hash_root(), gloas_reference_root(&leaves));

    let live = g.finalize(a, &[a]);
    assert_eq!(g.hash_view(live[0]).hash_root(), gloas_reference_root(&leaves));
}

#[test]
fn gloas_hash_transition_migrates_and_closes() {
    let mut g = group();
    let a = {
        let mut w = g.roll_fresh();
        for i in 0..5u8 {
            w.append(pk(i), PublicKey::default(), creds(i));
        }
        w.commit()
    };
    let fulu_leaves: Vec<_> = (0..5u8).map(|i| default_leaf(i, 0)).collect();
    assert_eq!(g.hash_view(a).hash_root(), fulu_reference_root(&fulu_leaves));

    // Fork B crosses the fork: its root flips to the gloas shape; the
    // pre-fork sibling A keeps producing the fulu root off its own snapshot.
    let b = {
        let mut w = g.roll_from(a);
        w.adopt_gloas();
        w.set_effective_balance(1, 777);
        w.append(pk(9), PublicKey::default(), creds(9));
        w.commit()
    };
    let mut gloas_leaves = fulu_leaves.clone();
    gloas_leaves[1] = default_leaf(1, 777);
    gloas_leaves.push(default_leaf(9, 0));
    assert_eq!(g.hash_view(b).hash_root(), gloas_reference_root(&gloas_leaves));
    assert_eq!(g.hash_view(a).hash_root(), fulu_reference_root(&fulu_leaves));

    // Finalizing the crossing fork adopts its gloas-format snapshot; the
    // reanchored survivor and every later fork are gloas-shaped.
    let live = g.finalize(b, &[b]);
    assert_eq!(g.hash_view(live[0]).hash_root(), gloas_reference_root(&gloas_leaves));

    let mut w = g.roll_fresh();
    w.set_effective_balance(0, 111);
    gloas_leaves[0] = default_leaf(0, 111);
    assert_eq!(w.hash_root(), gloas_reference_root(&gloas_leaves));
}

#[test]
fn transition_survives_pre_fork_winner_finalization() {
    let mut g = group();
    let a = {
        let mut w = g.roll_fresh();
        for i in 0..4u8 {
            w.append(pk(i), PublicKey::default(), creds(i));
        }
        w.commit()
    };

    let b = {
        let mut w = g.roll_from(a);
        w.adopt_gloas();
        w.set_effective_balance(2, 555);
        w.commit()
    };

    // Winner A never crossed: the finalized snapshot stays fulu-shaped while
    // the crossed survivor B keeps its own gloas-format snapshot.
    let live = g.finalize(a, &[a, b]);
    let fulu_leaves: Vec<_> = (0..4u8).map(|i| default_leaf(i, 0)).collect();
    let mut gloas_leaves = fulu_leaves.clone();
    gloas_leaves[2] = default_leaf(2, 555);
    assert_eq!(g.hash_view(live[0]).hash_root(), fulu_reference_root(&fulu_leaves));
    assert_eq!(g.hash_view(live[1]).hash_root(), gloas_reference_root(&gloas_leaves));

    // A later crossing finalization flips the finalized snapshot to gloas.
    let live = g.finalize(live[1], &[live[1]]);
    assert_eq!(g.hash_view(live[0]).hash_root(), gloas_reference_root(&gloas_leaves));
    let mut w = g.roll_fresh();
    assert_eq!(w.hash_root(), gloas_reference_root(&gloas_leaves));
}

/// Compressed keys that decode but fail `KeyValidate`: the point at infinity,
/// and the curve point with x = 4, which lies outside G1.
const INVALID_PUBKEYS: [BLSPubkey; 2] = {
    let mut infinity = [0u8; 48];
    infinity[0] = 0xc0;
    let mut outside_g1 = [0u8; 48];
    outside_g1[0] = 0x80;
    outside_g1[47] = 4;
    [infinity, outside_g1]
};

fn valid_pubkey(secret: u64) -> PublicKey {
    let mut scalar = [0u8; 32];
    scalar[24..].copy_from_slice(&secret.to_be_bytes());
    SecretKey::from_bytes(&scalar).unwrap().sk_to_pk()
}

fn registry_ssz(pubkeys: &[BLSPubkey]) -> Vec<u8> {
    let seeds: Vec<_> =
        pubkeys.iter().map(|&pubkey| Validator { pubkey, ..Validator::default() }).collect();
    let mut ssz = Vec::new();
    FinalizedValidators::with_validators(&seeds).write_ssz_range(0, seeds.len(), &mut ssz).unwrap();
    ssz
}

#[test]
fn try_new_rejects_invalid_record_pubkeys() {
    assert!(
        FinalizedValidators::try_new(&registry_ssz(&[valid_pubkey(1).compress()]), None).is_ok()
    );

    for pubkey in INVALID_PUBKEYS {
        assert!(PublicKey::from_bytes(&pubkey).is_ok(), "fixture must decode");
        assert!(matches!(
            FinalizedValidators::try_new(&registry_ssz(&[pubkey]), None),
            Err(ValidatorsDecodeError::InvalidPubkey { idx: 0 })
        ));
    }
}

/// Malformed encodings: non-canonical infinity, an unset compression flag,
/// and x ≥ p.
const MALFORMED_PUBKEYS: [BLSPubkey; 3] = {
    let mut infinity_with_tail = [0u8; 48];
    infinity_with_tail[0] = 0xc0;
    infinity_with_tail[47] = 1;
    let mut uncompressed_flag = [0u8; 48];
    uncompressed_flag[47] = 4;
    let mut x_above_p = [0xffu8; 48];
    x_above_p[0] = 0x9f;
    [infinity_with_tail, uncompressed_flag, x_above_p]
};

/// Exercises rejection in eight-lane chunks of the first and second batches,
/// and in the second batch's scalar tail. Supported CPUs use IFMA for full
/// chunks.
#[test]
fn try_new_rejects_invalid_pubkeys_in_batches() {
    let valid: Vec<_> = (1..=DECODE_CHUNK as u64 + 11).map(valid_pubkey).collect();
    let compressed: Vec<_> = valid.iter().map(PublicKey::compress).collect();

    let base = FinalizedValidators::try_new(&registry_ssz(&compressed), None).unwrap();
    let mut group = ValidatorsGroup::new(base, HashFormat::Fixed);
    let view = group.roll_fresh();
    for (i, key) in valid.iter().enumerate() {
        assert_eq!(view.reader().pubkey_decompressed(i), key);
    }

    for pubkey in MALFORMED_PUBKEYS {
        assert!(PublicKey::from_bytes(&pubkey).is_err(), "fixture must fail decoding");
    }
    for idx in [3, DECODE_CHUNK + 5, DECODE_CHUNK + 9] {
        for pubkey in INVALID_PUBKEYS.into_iter().chain(MALFORMED_PUBKEYS) {
            let mut records = compressed.clone();
            records[idx] = pubkey;
            assert!(matches!(
                FinalizedValidators::try_new(&registry_ssz(&records), None),
                Err(ValidatorsDecodeError::InvalidPubkey { idx: got }) if got == idx
            ));
        }
    }
}

#[test]
fn a_pubkeys_file_replaces_decompression_only_for_its_own_validators() {
    let keys: Vec<_> = (1..=3).map(valid_pubkey).collect();
    let ssz = registry_ssz(&keys.iter().map(PublicKey::compress).collect::<Vec<_>>());
    let file = |keys: &[PublicKey]| {
        let mut file = Vec::new();
        assert!(PubkeysFile::write_chunk(keys, 0, &mut file).unwrap());
        file
    };

    let own = file(&keys);
    let base = FinalizedValidators::try_new(&ssz, Some(PubkeysFile::parse(&own).unwrap())).unwrap();
    assert_eq!(base.decompressed_pubkeys(), keys);

    for other in [file(&keys[..2]), file(&[keys[0], keys[2], keys[1]])] {
        let other = PubkeysFile::parse(&other).unwrap();
        assert!(matches!(
            FinalizedValidators::try_new(&ssz, Some(other)),
            Err(ValidatorsDecodeError::PubkeysMismatch)
        ));
    }
}

#[test]
fn leaf_hashes_match_validator_hash() {
    let seeds: Vec<_> = (0..37u8)
        .map(|i| Validator {
            pubkey: pk(i + 1),
            withdrawal_credentials: creds(i),
            effective_balance: 32_000_000_000 + u64::from(i),
            exit_epoch: u64::from(i),
            ..Validator::default()
        })
        .collect();
    let f = FinalizedValidators::with_validators(&seeds);
    for range in [0..0, 0..37, 5..21] {
        for (i, root) in range.clone().zip(f.leaf_hashes(range)) {
            assert_eq!(root, seeds[i].hash_tree_root(), "validator {i}");
        }
    }
}

/// The checkpoint indexes every column with the validator count while a
/// finalize appends validators. Miri rejects the `&`/`&mut` overlap itself.
#[test]
#[cfg_attr(miri, ignore)]
fn a_racing_reader_finds_every_validator_it_counts() {
    struct Shared(UnsafeCell<FinalizedValidators>);
    // SAFETY: test-only single writer racing optimistic readers.
    unsafe impl Sync for Shared {}
    impl Shared {
        fn get(&self) -> *mut FinalizedValidators {
            self.0.get()
        }
    }

    let shared = Shared(UnsafeCell::new(empty_validators()));
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    // SAFETY: shared read under the optimistic discipline.
                    let validators = unsafe { &*shared.get() };
                    let count = validators.validator_count();
                    let newest = count.saturating_sub(1)..count;
                    validators.write_ssz_range(newest.start, newest.end, &mut io::sink()).unwrap();
                }
            });
        }
        for count in 1..=500_000 {
            // SAFETY: the only writer.
            unsafe { &mut *shared.get() }.extend_to(count);
        }
        done.store(true, Ordering::Relaxed);
    });
}
