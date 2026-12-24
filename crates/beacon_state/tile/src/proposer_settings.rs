use std::collections::hash_map::Entry;

use rustc_hash::FxHashMap;
use silver_beacon_state_data::{
    B256, Epoch, ExecutionAddress, ExecutionPayloadBid, SLOTS_PER_EPOCH, Slot, SpecConfig,
    StateView, bls,
};
use silver_common::{
    BeaconStateEvent, ProposerPreparation, hex32,
    ssz_view::{
        ProposerPreferencesView as Prefs, SIGNED_PROPOSER_PREFERENCES_SIZE,
        SignedProposerPreferencesView as SignedPrefs,
    },
    ticker::{MAXIMUM_GOSSIP_CLOCK_DISPARITY, SlotTicker},
};

use crate::{feedback::Feedback, stf::is_gas_limit_target_compatible};

mod validator_custody;
pub use validator_custody::ValidatorCustody;

const RETAINED_EPOCHS: Epoch = 2;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProposerPreferences {
    pub fee_recipient: [u8; 20],
    pub target_gas_limit: u64,
}

struct SeenPreferences {
    preferences: ProposerPreferences,
    local: bool,
}

struct Preparation {
    fee_recipient: ExecutionAddress,
    received_epoch: Epoch,
}

/// Why a payload is built, which decides who is paid when its proposer named
/// no one to us.
#[derive(Clone, Copy)]
pub enum PayloadPurpose {
    /// Ahead of any request, for our own proposers only.
    OwnProposer,
    Refresh,
    Request,
    /// Subscribers ignore who is paid, so zero may stand in.
    Announcement,
}

pub struct ProposerSettings {
    /// First valid preferences per `(proposal_slot, dependent_root)`.
    preferences: FxHashMap<(Slot, B256), SeenPreferences>,
    /// By index of the validators registered with us.
    preparations: FxHashMap<u64, Preparation>,
    custody: ValidatorCustody,
    default_fee_recipient: Option<ExecutionAddress>,
}

impl ProposerSettings {
    pub fn new(default_fee_recipient: Option<ExecutionAddress>, custody: ValidatorCustody) -> Self {
        Self {
            preferences: FxHashMap::default(),
            preparations: FxHashMap::default(),
            custody,
            default_fee_recipient,
        }
    }

    pub fn record_preparations(&mut self, encoded: &[u8], epoch: Epoch) {
        for ProposerPreparation { validator_index, fee_recipient } in
            ProposerPreparation::decode_all(encoded)
        {
            let preparation = Preparation { fee_recipient, received_epoch: epoch };
            if let Some(replaced) = self.preparations.insert(validator_index, preparation) &&
                replaced.fee_recipient != fee_recipient
            {
                silver_log::warn!(
                    validator_index,
                    from = hex32(&replaced.fee_recipient),
                    to = hex32(&fee_recipient),
                    "proposer fee recipient changed"
                );
            }
        }
    }

    pub fn admit_preferences(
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
    pub fn record_preferences(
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
        self.preferences.contains_key(&(proposal_slot, *dependent_root))
    }

    pub fn is_local(&self, proposal_slot: Slot, dependent_root: &B256) -> bool {
        self.preferences.get(&(proposal_slot, *dependent_root)).is_some_and(|seen| seen.local)
    }

    fn insert(
        &mut self,
        proposal_slot: Slot,
        dependent_root: B256,
        prefs: ProposerPreferences,
        local: bool,
    ) -> bool {
        match self.preferences.entry((proposal_slot, dependent_root)) {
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

    /// Whether `bid` pays whom its slot's proposer named and moves the gas
    /// limit towards the proposer's target. An unnamed proposer takes no bid.
    pub fn accepts_bid(
        &self,
        bid: &ExecutionPayloadBid,
        dependent_root: &B256,
        parent_gas_limit: u64,
    ) -> bool {
        let Some(seen) = self.preferences.get(&(bid.slot, *dependent_root)) else {
            return false;
        };
        let ProposerPreferences { fee_recipient, target_gas_limit } = seen.preferences;
        bid.fee_recipient == fee_recipient &&
            is_gas_limit_target_compatible(parent_gas_limit, bid.gas_limit, target_gas_limit)
    }

    /// Who `proposer`'s payload pays and its target gas limit, or `None` when
    /// there is no one to pay.
    pub fn for_payload(
        &self,
        purpose: PayloadPurpose,
        slot: Slot,
        proposer: u64,
        dependent_root: Option<B256>,
        head_gas_limit: u64,
        spec: &SpecConfig,
    ) -> Option<ProposerPreferences> {
        let seen = dependent_root.and_then(|root| self.preferences.get(&(slot, root)));
        let named = seen.map(|seen| seen.preferences.fee_recipient);
        let registered = self.preparations.get(&proposer).map(|own| own.fee_recipient);
        let fallback = match purpose {
            PayloadPurpose::OwnProposer => None,
            PayloadPurpose::Refresh => self.default_fee_recipient,
            PayloadPurpose::Request => named.or(self.default_fee_recipient),
            PayloadPurpose::Announcement => Some(self.default_fee_recipient.unwrap_or_default()),
        };
        // A proposer known only from the network is built for only on a fallback.
        let payable =
            registered.is_some() || seen.is_some_and(|seen| seen.local) || fallback.is_some();
        let target_gas_limit = match seen {
            _ if !spec.gloas_active_at_slot(slot) => 0,
            Some(seen) => seen.preferences.target_gas_limit,
            None => spec.scheduled_gas_limit(slot / SLOTS_PER_EPOCH).unwrap_or(head_gas_limit),
        };
        let fee_recipient = named.or(registered).or(fallback).filter(|_| payable)?;
        Some(ProposerPreferences { fee_recipient, target_gas_limit })
    }

    /// Returns the raised custody, once an epoch, when the registered
    /// validators' balances on `head` ask for more.
    pub fn on_slot(&mut self, slot: Slot, head: &StateView<'_>) -> Option<BeaconStateEvent> {
        // Bids for `slot` still read its preferences.
        self.preferences.retain(|&(proposal_slot, _), _| proposal_slot >= slot);
        if !slot.is_multiple_of(SLOTS_PER_EPOCH) {
            return None;
        }
        let finalized = head.validators.finalized();
        let balances = self
            .preparations
            .keys()
            .map(|&index| finalized.effective_balance(index as usize).unwrap_or(0));
        let raised = self.custody.raise(balances, slot + SLOTS_PER_EPOCH);
        let floor = (slot / SLOTS_PER_EPOCH).saturating_sub(RETAINED_EPOCHS);
        self.preparations.retain(|_, preparation| preparation.received_epoch >= floor);
        raised
    }
}

#[cfg(test)]
mod tests {
    use silver_beacon_state_data::BeaconState;
    use silver_common::NodeId;

    use super::*;

    const ROOT: B256 = [1; 32];

    impl ProposerSettings {
        pub fn seed_preferences(
            &mut self,
            slot: Slot,
            dependent_root: B256,
            preferences: ProposerPreferences,
            local: bool,
        ) {
            self.insert(slot, dependent_root, preferences, local);
        }

        pub fn has_preferences(&self, slot: Slot, dependent_root: &B256) -> bool {
            self.contains(slot, dependent_root)
        }

        pub fn set_default_fee_recipient(&mut self, fee_recipient: ExecutionAddress) {
            self.default_fee_recipient = Some(fee_recipient);
        }

        fn paid(&self, slot: Slot, purpose: PayloadPurpose) -> Option<ExecutionAddress> {
            let spec =
                SpecConfig { fulu_fork_epoch: 0, gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
            let asked = self.for_payload(purpose, slot, 0, Some(ROOT), 30, &spec);
            asked.map(|asked| asked.fee_recipient)
        }
    }

    fn settings() -> ProposerSettings {
        ProposerSettings::new(None, ValidatorCustody::new(NodeId::new(&[0; 32]), 8))
    }

    fn prefs() -> ProposerPreferences {
        ProposerPreferences { fee_recipient: [1; 20], target_gas_limit: 30_000_000 }
    }

    #[test]
    fn keyed_by_slot_and_dependent_root() {
        let mut seen = settings();
        seen.insert(10, [1; 32], prefs(), false);
        assert!(seen.contains(10, &[1; 32]));
        assert_eq!(seen.paid(10, PayloadPurpose::Request), Some([1; 20]));
        assert!(!seen.contains(10, &[2; 32]), "another dependent root");
        assert!(!seen.contains(11, &[1; 32]), "another slot");
    }

    #[test]
    fn a_new_slot_keeps_its_own_preferences() {
        let mut seen = settings();
        seen.insert(9, [1; 32], prefs(), false);
        seen.insert(10, [1; 32], prefs(), true);
        let mut state = BeaconState::empty_test(0);
        let head = state.roll_fresh();
        assert!(seen.on_slot(10, &state.read_view(head)).is_none());
        assert!(!seen.contains(9, &[1; 32]));
        assert!(seen.contains(10, &[1; 32]));
        assert!(seen.is_local(10, &[1; 32]));
    }

    #[test]
    fn local_submission_must_match_the_first_preferences() {
        let mut seen = settings();
        assert!(!seen.insert(10, [1; 32], prefs(), false));
        assert!(!seen.is_local(10, &[1; 32]));
        let other = ProposerPreferences { fee_recipient: [2; 20], ..prefs() };
        assert!(!seen.insert(10, [1; 32], other, true), "a conflict leaves the entry nonlocal");
        assert!(!seen.is_local(10, &[1; 32]));
        assert_eq!(seen.paid(10, PayloadPurpose::Request), Some([1; 20]));
        assert!(seen.insert(10, [1; 32], prefs(), true), "a matching submission marks it local");
        assert!(seen.is_local(10, &[1; 32]));
        assert!(!seen.insert(10, [1; 32], prefs(), true), "a retry leaves the entry local");
    }

    #[test]
    fn a_proposer_named_only_by_the_network_needs_a_fallback() {
        let mut settings = settings();
        settings.insert(1, ROOT, prefs(), false);
        assert_eq!(settings.paid(1, PayloadPurpose::OwnProposer), None);
        assert_eq!(settings.paid(1, PayloadPurpose::Refresh), None);
        assert_eq!(settings.paid(1, PayloadPurpose::Request), Some([1; 20]));
        assert_eq!(settings.paid(1, PayloadPurpose::Announcement), Some([1; 20]));

        settings.set_default_fee_recipient([8; 20]);
        assert_eq!(settings.paid(1, PayloadPurpose::OwnProposer), None);
        assert_eq!(settings.paid(1, PayloadPurpose::Refresh), Some([1; 20]));
    }
}
