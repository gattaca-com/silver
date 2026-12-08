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
    let mut pubkey = [0xa5; 32];
    pubkey[..2].copy_from_slice(&id.to_le_bytes());
    pubkey
}

fn registration(validator_index: u64, pubkey: u16) -> ValidatorPqRegistration {
    let mut pq_data = [validator_index as u8; 64];
    pq_data[..32].copy_from_slice(&xmss_pubkey(pubkey));
    ValidatorPqRegistration { validator_index, pq_data }
}

/// Roots pinned from the consensus-specs reference implementation
/// (eth-remerkleable 0.1.31) over `ProgressiveList[ValidatorPQRegistration]`
/// and `ProgressiveList[BuilderPQRegistration]`.
#[test]
fn remerkleable_pins() {
    let validators: Vec<_> = (0..3u8)
        .map(|i| {
            let mut pq_data = [0x60 + i; 64];
            pq_data[..32].fill(0x50 + i);
            ValidatorPqRegistration { validator_index: 7 + i as u64, pq_data }
        })
        .collect();
    assert_eq!(
        validators[0].leaf(),
        hex_b32("70d343eb93561a930a8af0cde294bb74217988c255696433e881faa251bfef88"),
    );
    let mut group = Group::new(Registry::from_ssz(&ssz(&validators)).unwrap());
    let id = group.roll_fresh().commit();
    assert_eq!(
        group.view(id).hash_root(),
        hex_b32("e4903c8daa7219a00fa1b0079ecb1524913dd4c86f726d7c70bc7edb655cf64a"),
    );

    let builders: Vec<_> = (0..2u8)
        .map(|i| BuilderPqRegistration { builder_pubkey: [0x71 + i; 48], pq_data: [0x72 + i; 32] })
        .collect();
    assert_eq!(
        builders[0].leaf(),
        hex_b32("3c267aa46dc77ea768bbb12bc4d65853eb007ca7da26810dc26027e60ac0e29e"),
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
        hex_b32("517e72e202ce1e1bb3116f9dfda7041520ececa49a30fb134ad0c171860aa721"),
    );
}

#[test]
fn overwrite_keeps_position_and_removal_closes_the_gap() {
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
/// it takes a new position at the tail.
#[test]
fn a_removed_key_registers_again_at_the_tail() {
    let mut group = Group::new(Registry::default());
    let mut fork = group.roll_fresh();
    (0..3).for_each(|i| fork.register(registration(i, i as u16)));
    fork.remove(&0);
    fork.register(registration(0, 7));
    let first = fork.commit();

    let expected = [registration(1, 1), registration(2, 2), registration(0, 7)];
    assert_eq!(group.view(first).iter().collect::<Vec<_>>(), expected);

    let [first] = group.finalize(first, &[first])[..] else { panic!("one survivor") };
    let mut fork = group.roll_from(first);
    assert!(fork.is_xmss_pubkey_taken(&xmss_pubkey(7), &NOBODY));
    fork.register(registration(0, 8));
    let second = fork.commit();
    let expected = [registration(1, 1), registration(2, 2), registration(0, 8)];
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
                held.validator_index != new.validator_index &&
                    held.xmss_pubkey() == new.xmss_pubkey()
            };
            if list.iter().any(taken) {
                return;
            }
            match list.iter_mut().find(|held| held.validator_index == new.validator_index) {
                Some(held) => *held = new,
                None => list.push(new),
            }
        }
        Op::Remove(validator_index) => list.retain(|held| held.validator_index != validator_index),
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
                    Op::Register(registration(
                        rng.gen_range(0..VALIDATORS),
                        rng.gen_range(0..PUBKEYS),
                    ))
                } else {
                    Op::Remove(rng.gen_range(0..VALIDATORS))
                };
                match op {
                    Op::Register(new) => {
                        if !fork.is_xmss_pubkey_taken(new.xmss_pubkey(), &new.key()) {
                            fork.register(new);
                        }
                    }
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
                    probe.list.iter().any(|held| *held.xmss_pubkey() == xmss_pubkey(pubkey)),
                    "seed {seed} round {round} pubkey {pubkey}",
                );
            }
        }

        let base = group.with_finalized_locked(|base| {
            let mut out = Vec::new();
            base.write_ssz(&mut out).unwrap();
            assert_eq!(out.len(), base.ssz_len());
            out
        });
        let root = forks.iter().find(|fork| fork.parent.is_none()).unwrap();
        assert_eq!(base, ssz(&root.list), "seed {seed}");
    }
}
