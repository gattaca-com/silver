use std::collections::hash_map::Entry;

use rustc_hash::FxHashMap;
use silver_beacon_state_data::{B256, SLOTS_PER_EPOCH, Slot, SpecConfig, StateView, bls};
use silver_common::{
    ssz_view::{
        ProposerPreferencesView as Prefs, SIGNED_PROPOSER_PREFERENCES_SIZE,
        SignedProposerPreferencesView as SignedPrefs,
    },
    ticker::{MAXIMUM_GOSSIP_CLOCK_DISPARITY, SlotTicker},
};

use crate::feedback::Feedback;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProposerPreferences {
    pub fee_recipient: [u8; 20],
    pub target_gas_limit: u64,
}

struct SeenPreferences {
    preferences: ProposerPreferences,
    local: bool,
}

/// First valid preferences per `(proposal_slot, dependent_root)`.
#[derive(Default)]
pub struct SeenProposerPreferences(FxHashMap<(Slot, B256), SeenPreferences>);

impl SeenProposerPreferences {
    pub fn admit(
        &self,
        signed: &[u8; SIGNED_PROPOSER_PREFERENCES_SIZE],
        local: bool,
        lookahead_start: Slot,
        clock: &SlotTicker,
        spec: &SpecConfig,
    ) -> Result<(), Feedback> {
        let prefs = SignedPrefs::message(signed);
        let proposal_slot = Prefs::proposal_slot(prefs);
        // Local duplicates still need authentication before enabling payload
        // preparation.
        if !local && self.contains(proposal_slot, Prefs::dependent_root(prefs)) {
            return Err(Feedback::AlreadySeen);
        }
        let in_time = spec.gloas_active_at(proposal_slot / SLOTS_PER_EPOCH) &&
            !clock.is_past_slot(proposal_slot, MAXIMUM_GOSSIP_CLOCK_DISPARITY) &&
            !clock.is_future_slot(lookahead_start, MAXIMUM_GOSSIP_CLOCK_DISPARITY);
        if in_time { Ok(()) } else { Err(Feedback::Ignore) }
    }

    /// `lookahead` is the dependent root's state at `lookahead_start`.
    pub fn record(
        &mut self,
        signed: &[u8; SIGNED_PROPOSER_PREFERENCES_SIZE],
        local: bool,
        lookahead: &StateView<'_>,
        lookahead_start: Slot,
        spec: &SpecConfig,
    ) -> Feedback {
        let prefs = SignedPrefs::message(signed);
        let proposal_slot = Prefs::proposal_slot(prefs);
        let proposal_epoch = proposal_slot / SLOTS_PER_EPOCH;
        let validator_index = Prefs::validator_index(prefs);
        let lookahead_idx = (proposal_slot - lookahead_start) as usize;
        if lookahead.epoch.proposer_at(lookahead_idx) != Some(validator_index) {
            return Feedback::reject("proposer preferences wrong proposer");
        }

        let domain = bls::compute_domain(
            bls::DOMAIN_PROPOSER_PREFERENCES,
            spec.fork_version_at(proposal_epoch),
            &lookahead.imm.genesis_validators_root,
        );
        let signing_root = bls::compute_signing_root(&Prefs::hash_tree_root(prefs), &domain);
        let pubkey = lookahead.validators.pubkey_decompressed(validator_index as usize);
        if !bls::verify_one(pubkey, SignedPrefs::signature(signed), &signing_root) {
            return Feedback::reject("proposer preferences bad signature");
        }

        let seen = local && self.contains(proposal_slot, Prefs::dependent_root(prefs));
        let target_gas_limit = Prefs::target_gas_limit(prefs);
        let became_local = self.insert(
            proposal_slot,
            *Prefs::dependent_root(prefs),
            ProposerPreferences { fee_recipient: *Prefs::fee_recipient(prefs), target_gas_limit },
            local,
        );
        if became_local &&
            let Some(recommended) = spec.scheduled_gas_limit(proposal_epoch) &&
            target_gas_limit > recommended
        {
            silver_log::warn!(
                slot = proposal_slot,
                epoch = proposal_epoch,
                configured = target_gas_limit,
                recommended,
                "honouring a gas limit preference above the recommended maximum"
            );
        }
        if seen { Feedback::AlreadySeen } else { Feedback::Accept }
    }

    fn contains(&self, proposal_slot: Slot, dependent_root: &B256) -> bool {
        self.0.contains_key(&(proposal_slot, *dependent_root))
    }

    pub fn get(&self, proposal_slot: Slot, dependent_root: &B256) -> Option<&ProposerPreferences> {
        self.0.get(&(proposal_slot, *dependent_root)).map(|seen| &seen.preferences)
    }

    pub fn is_local(&self, proposal_slot: Slot, dependent_root: &B256) -> bool {
        self.0.get(&(proposal_slot, *dependent_root)).is_some_and(|seen| seen.local)
    }

    fn insert(
        &mut self,
        proposal_slot: Slot,
        dependent_root: B256,
        prefs: ProposerPreferences,
        local: bool,
    ) -> bool {
        match self.0.entry((proposal_slot, dependent_root)) {
            Entry::Occupied(mut entry) => {
                let seen = entry.get_mut();
                let promoted = local && !seen.local && seen.preferences == prefs;
                seen.local |= promoted;
                promoted
            }
            Entry::Vacant(entry) => {
                entry.insert(SeenPreferences { preferences: prefs, local });
                local
            }
        }
    }

    /// Bids for `slot` still read its preferences.
    pub fn on_slot(&mut self, slot: Slot) {
        self.0.retain(|&(proposal_slot, _), _| proposal_slot >= slot);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl SeenProposerPreferences {
        pub fn seed(&mut self, slot: Slot, root: B256, prefs: ProposerPreferences, local: bool) {
            self.insert(slot, root, prefs, local);
        }
    }

    fn prefs() -> ProposerPreferences {
        ProposerPreferences { fee_recipient: [1; 20], target_gas_limit: 30_000_000 }
    }

    #[test]
    fn keyed_by_slot_and_dependent_root() {
        let mut seen = SeenProposerPreferences::default();
        seen.insert(10, [1; 32], prefs(), false);
        assert!(seen.contains(10, &[1; 32]));
        assert_eq!(seen.get(10, &[1; 32]).map(|p| p.fee_recipient), Some([1; 20]));
        assert!(!seen.contains(10, &[2; 32]), "another dependent root");
        assert!(!seen.contains(11, &[1; 32]), "another slot");
    }

    #[test]
    fn a_new_slot_keeps_its_own_preferences() {
        let mut seen = SeenProposerPreferences::default();
        seen.insert(9, [1; 32], prefs(), false);
        seen.insert(10, [1; 32], prefs(), true);
        seen.on_slot(10);
        assert!(!seen.contains(9, &[1; 32]));
        assert!(seen.contains(10, &[1; 32]));
        assert!(seen.is_local(10, &[1; 32]));
    }

    #[test]
    fn local_submission_must_match_the_first_preferences() {
        let mut seen = SeenProposerPreferences::default();
        assert!(!seen.insert(10, [1; 32], prefs(), false));
        assert!(!seen.is_local(10, &[1; 32]));
        let other = ProposerPreferences { fee_recipient: [2; 20], ..prefs() };
        assert!(!seen.insert(10, [1; 32], other, true), "a conflict leaves the entry nonlocal");
        assert!(!seen.is_local(10, &[1; 32]));
        assert_eq!(seen.get(10, &[1; 32]).unwrap().fee_recipient, [1; 20]);
        assert!(seen.insert(10, [1; 32], prefs(), true), "a matching submission marks it local");
        assert!(seen.is_local(10, &[1; 32]));
        assert!(!seen.insert(10, [1; 32], prefs(), true), "a retry leaves the entry local");
    }
}
