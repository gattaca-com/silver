use rand::{Rng, SeedableRng, rngs::StdRng};
use silver_ssz::{merkle::hash_list, progressive::ProgressiveHasher};

use super::{
    BuilderPqRegistration, PqRegistration, Registry, RegistryGroup, ValidatorPqRegistration,
    XmssPubkey,
};
use crate::{B256, ring::Id};

type Group = RegistryGroup<ValidatorPqRegistration>;

const NOBODY: u64 = u64::MAX;

fn hex_b32(hex: &str) -> B256 {
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn naive_root<R: PqRegistration>(list: &[R]) -> B256 {
    hash_list(ProgressiveHasher::new(), list.iter().map(R::leaf))
}

fn ssz<R: PqRegistration>(list: &[R]) -> Vec<u8> {
    let mut out = Vec::new();
    list.iter().for_each(|registration| registration.write_ssz(&mut out).unwrap());
    out
}

fn xmss_pubkey(id: u16) -> XmssPubkey {
    let mut pubkey = [0xa5; 40];
    pubkey[..2].copy_from_slice(&id.to_le_bytes());
    pubkey
}

fn registration(validator_index: u64, pubkey: u16) -> ValidatorPqRegistration {
    let mut pq_data = [validator_index as u8; 80];
    pq_data[..40].copy_from_slice(&xmss_pubkey(pubkey));
    ValidatorPqRegistration {
        validator_index,
        pq_data,
        target_index: validator_index,
        sweep_threshold: 0,
        slot: 0,
    }
}

fn consolidation(validator_index: u64, target_index: u64) -> ValidatorPqRegistration {
    ValidatorPqRegistration { pq_data: [0; 80], target_index, ..registration(validator_index, 0) }
}

/// Roots pinned from the consensus-specs reference implementation
/// (eth-remerkleable 0.1.31) over `ProgressiveList[ValidatorPQRegistration]`
/// and `ProgressiveList[BuilderPQRegistration]`.
#[test]
fn remerkleable_pins() {
    let validators: Vec<_> = (0..3u8)
        .map(|i| {
            let mut pq_data = [0x60 + i; 80];
            pq_data[..40].fill(0x50 + i);
            ValidatorPqRegistration {
                validator_index: 7 + i as u64,
                pq_data,
                target_index: 7 + i as u64,
                sweep_threshold: 0x100 + i as u16,
                slot: 1000 + i as u64,
            }
        })
        .collect();
    assert_eq!(
        validators[0].leaf(),
        hex_b32("8e1ae5641f21913f63724402dce866f5a83c2daaad62945f8151ba7d14815790"),
    );
    let mut group = Group::new(Registry::from_ssz(&ssz(&validators)).unwrap());
    let id = group.roll_fresh().commit();
    assert_eq!(
        group.view(id).hash_root(),
        hex_b32("f7d44252b3c70460c1b7e53054b35ff04b7236f21337ca9aad834ac0c4acb456"),
    );

    let builders: Vec<_> = (0..2u8)
        .map(|i| BuilderPqRegistration {
            builder_pubkey: [0x71 + i; 48],
            pq_data: [0x72 + i; 40],
            slot: 2000 + i as u64,
        })
        .collect();
    assert_eq!(
        builders[0].leaf(),
        hex_b32("4706fbacff0bb91bdc08bab2925f900062fef05e6402bb45cdd43c7d3cfbf84d"),
    );
    let mut group = RegistryGroup::<BuilderPqRegistration>::new(Registry::default());
    let mut fork = group.roll_fresh();
    assert_eq!(
        fork.hashed_reader().hash_root(),
        hex_b32("f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"),
    );
    builders.iter().for_each(|builder| fork.register(*builder));
    let id = fork.commit();
    assert_eq!(
        group.view(id).hash_root(),
        hex_b32("fa4f4c9e85e4292c83f4ef81d98abe232c43997065f3b22714db0084a253fc74"),
    );
}

#[test]
fn overwrite_keeps_position_and_removal_moves_the_last_in() {
    let mut group = Group::new(Registry::default());
    let mut fork = group.roll_fresh();
    (0..4).for_each(|i| fork.register(registration(i, i as u16)));
    assert!(fork.is_xmss_pubkey_taken(&xmss_pubkey(2), &NOBODY));
    assert!(!fork.is_xmss_pubkey_taken(&xmss_pubkey(2), &2));

    fork.register(registration(1, 9));
    assert!(!fork.is_xmss_pubkey_taken(&xmss_pubkey(1), &NOBODY));
    fork.remove(&2);
    assert!(!fork.is_xmss_pubkey_taken(&xmss_pubkey(2), &NOBODY));
    fork.remove(&2);
    fork.remove(&77);

    let expected = [registration(0, 0), registration(1, 9), registration(3, 3)];
    let id = fork.commit();
    let view = group.view(id);
    assert_eq!(view.iter().collect::<Vec<_>>(), expected);
    assert_eq!(view.hash_root(), naive_root(&expected));
}

/// A builder that withdrew and deposited again registers under the same key:
/// it takes a new position at the tail, in the slot the removal emptied.
#[test]
fn removed_key_registers_again_at_the_tail() {
    let mut group = Group::new(Registry::default());
    let mut fork = group.roll_fresh();
    (0..3).for_each(|i| fork.register(registration(i, i as u16)));
    fork.remove(&0);
    fork.register(registration(0, 7));
    let first = fork.commit();

    let expected = [registration(2, 2), registration(1, 1), registration(0, 7)];
    assert_eq!(group.view(first).iter().collect::<Vec<_>>(), expected);

    let [first] = group.finalize(first, &[first])[..] else { panic!("one survivor") };
    let mut fork = group.roll_from(first);
    assert!(fork.is_xmss_pubkey_taken(&xmss_pubkey(7), &NOBODY));
    fork.register(registration(0, 8));
    let second = fork.commit();
    let expected = [registration(2, 2), registration(1, 1), registration(0, 8)];
    assert_eq!(group.view(second).iter().collect::<Vec<_>>(), expected);
    assert_eq!(group.view(second).hash_root(), naive_root(&expected));
}

/// `base 0 <- D1 (a) <- D2 (b) <- D3 (a)`: after finalizing `D1` then `D2`,
/// `D3` must still read `a`, the value it set.
#[test]
fn reverted_overwrite_survives_two_finalizations() {
    let mut group = Group::new(Registry::from_ssz(&ssz(&[registration(5, 0)])).unwrap());
    let genesis = group.roll_fresh().commit();
    let mut ids = Vec::new();
    let mut parent = genesis;
    for pubkey in [1, 2, 1] {
        let mut fork = group.roll_from(parent);
        fork.register(registration(5, pubkey));
        parent = fork.commit();
        ids.push(parent);
    }

    let mut ids = group.finalize(ids[0], &ids);
    ids = group.finalize(ids[1], &ids[1..]);
    assert_eq!(group.view(ids[1]).iter().collect::<Vec<_>>(), [registration(5, 1)]);
    assert_eq!(group.view(ids[1]).hash_root(), naive_root(&[registration(5, 1)]));

    let mut fork = group.roll_from(ids[1]);
    assert!(fork.is_xmss_pubkey_taken(&xmss_pubkey(1), &NOBODY));
    assert!(!fork.is_xmss_pubkey_taken(&xmss_pubkey(2), &NOBODY));
}

struct Fork {
    id: Id<Group>,
    parent: Option<usize>,
    list: Vec<ValidatorPqRegistration>,
}

/// The spec's `process_validator_pq_registration_request` tail and
/// `remove_validator_pq_registration`, over a plain list.
fn apply_to_model(list: &mut Vec<ValidatorPqRegistration>, op: Op) {
    match op {
        Op::Register(new) => {
            let taken = |held: &ValidatorPqRegistration| {
                new.target_index == new.validator_index &&
                    held.validator_index != new.validator_index &&
                    held.pq_data[..40] == new.pq_data[..40]
            };
            if list.iter().any(taken) {
                return;
            }
            match list.iter_mut().find(|held| held.validator_index == new.validator_index) {
                Some(held) => *held = new,
                None => list.push(new),
            }
        }
        Op::Remove(validator_index) => {
            if let Some(at) = list.iter().position(|held| held.validator_index == validator_index) {
                list.swap_remove(at);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Op {
    Register(ValidatorPqRegistration),
    Remove(u64),
}

/// Random forks, uncommitted rolls and finalizations against the list model:
/// every live fork must read the model's list, root and public keys.
#[test]
fn forks_match_the_list_model_across_finalizations() {
    forks_match_the_list_model(0.0);
}

#[test]
fn forks_with_consolidations_match_the_list_model() {
    forks_match_the_list_model(0.4);
}

fn forks_match_the_list_model(consolidation_share: f64) {
    const VALIDATORS: u64 = 40;
    const PUBKEYS: u16 = 60;

    for seed in 0..20 {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut group = Group::new(Registry::default());
        let mut forks = vec![Fork { id: group.roll_fresh().commit(), parent: None, list: vec![] }];

        for round in 0..120 {
            let parent = rng.gen_range(0..forks.len());
            let mut list = forks[parent].list.clone();
            let mut fork = group.roll_from(forks[parent].id);
            for _ in 0..rng.gen_range(0..6) {
                let op = if rng.gen_bool(0.75) {
                    let validator_index = rng.gen_range(0..VALIDATORS);
                    if consolidation_share > 0.0 && rng.gen_bool(consolidation_share) {
                        Op::Register(consolidation(validator_index, VALIDATORS))
                    } else {
                        Op::Register(registration(validator_index, rng.gen_range(0..PUBKEYS)))
                    }
                } else {
                    Op::Remove(rng.gen_range(0..VALIDATORS))
                };
                match op {
                    Op::Register(new) => fork.register(new),
                    Op::Remove(validator_index) => fork.remove(&validator_index),
                }
                apply_to_model(&mut list, op);
            }
            if rng.gen_bool(0.15) {
                drop(fork);
            } else {
                forks.push(Fork { id: fork.commit(), parent: Some(parent), list });
            }

            if round % 15 == 14 {
                let winner = rng.gen_range(0..forks.len());
                let descends = |mut at: usize| loop {
                    if at == winner {
                        return true;
                    }
                    match forks[at].parent {
                        Some(parent) => at = parent,
                        None => return false,
                    }
                };
                let survivors: Vec<usize> = (0..forks.len()).filter(|&at| descends(at)).collect();
                let ids: Vec<_> = survivors.iter().map(|&at| forks[at].id).collect();
                let fresh = group.finalize(forks[winner].id, &ids);
                forks = survivors
                    .iter()
                    .zip(fresh)
                    .map(|(&at, id)| Fork {
                        id,
                        parent: forks[at]
                            .parent
                            .filter(|_| at != winner)
                            .map(|parent| survivors.iter().position(|&s| s == parent).unwrap()),
                        list: forks[at].list.clone(),
                    })
                    .collect();
            }

            for fork in &forks {
                let view = group.view(fork.id);
                assert_eq!(view.iter().collect::<Vec<_>>(), fork.list, "seed {seed} round {round}");
                assert_eq!(view.len(), fork.list.len());
                assert_eq!(view.hash_root(), naive_root(&fork.list), "seed {seed} round {round}");
            }
            let probe = &forks[rng.gen_range(0..forks.len())];
            let mut writer = group.roll_from(probe.id);
            for pubkey in 0..PUBKEYS {
                assert_eq!(
                    writer.is_xmss_pubkey_taken(&xmss_pubkey(pubkey), &NOBODY),
                    probe.list.iter().any(|held| held.xmss_pubkey() == Some(&xmss_pubkey(pubkey))),
                    "seed {seed} round {round} pubkey {pubkey}",
                );
            }
            for validator_index in 0..VALIDATORS {
                assert_eq!(
                    writer.get(&validator_index),
                    probe.list.iter().find(|held| held.validator_index == validator_index).copied(),
                    "seed {seed} round {round} validator {validator_index}",
                );
            }
        }

        let base = group.with_finalized_locked(|base| {
            let mut out = Vec::new();
            let (count, size) = base.records();
            base.write_ssz(0, count, &mut out).unwrap();
            assert_eq!(out.len(), count * size);
            out
        });
        let root = forks.iter().find(|fork| fork.parent.is_none()).unwrap();
        assert_eq!(base, ssz(&root.list), "seed {seed}");
    }
}
