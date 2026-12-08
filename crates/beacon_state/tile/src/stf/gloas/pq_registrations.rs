use silver_beacon_state_data::{
    BuilderPqRegistration, FAR_FUTURE_EPOCH, StateWriterView, ValidatorPqRegistration, XmssPubkey,
};
use silver_common::ssz_view::{
    BUILDER_PQ_REGISTRATION_REQUEST_SIZE, BuilderPqRegistrationRequestView,
    VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE, ValidatorPqRegistrationRequestView,
};

pub(super) fn process_validator_pq_registration_requests(view: &mut StateWriterView, data: &[u8]) {
    for request in data.chunks_exact(VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE) {
        let request = request.try_into().expect("VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE bytes");
        process_validator_pq_registration_request(view, request);
    }
}

fn process_validator_pq_registration_request(
    view: &mut StateWriterView,
    request: &[u8; VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE],
) {
    let pubkey = ValidatorPqRegistrationRequestView::validator_pubkey(request);
    let Some(validator_index) = view.validators.find_by_pubkey(pubkey) else {
        return;
    };
    if view.validators.exit_epoch(validator_index as usize) != FAR_FUTURE_EPOCH {
        return;
    }
    let credentials = *view.validators.credentials(validator_index as usize);
    if !credentials.has_compounding_credential() {
        return;
    }
    if credentials.execution_address() !=
        ValidatorPqRegistrationRequestView::source_address(request)
    {
        return;
    }
    let pq_data = *ValidatorPqRegistrationRequestView::pq_data(request);
    let xmss_pubkey: &XmssPubkey = pq_data[..32].try_into().expect("32 of 64 bytes");
    let validator_index = validator_index as u64;
    if view.pq_registrations.validators.is_xmss_pubkey_taken(xmss_pubkey, &validator_index) {
        return;
    }

    view.pq_registrations.validators.register(ValidatorPqRegistration { validator_index, pq_data });
}

pub(super) fn process_builder_pq_registration_requests(view: &mut StateWriterView, data: &[u8]) {
    for request in data.chunks_exact(BUILDER_PQ_REGISTRATION_REQUEST_SIZE) {
        let request = request.try_into().expect("BUILDER_PQ_REGISTRATION_REQUEST_SIZE bytes");
        process_builder_pq_registration_request(view, request);
    }
}

fn process_builder_pq_registration_request(
    view: &mut StateWriterView,
    request: &[u8; BUILDER_PQ_REGISTRATION_REQUEST_SIZE],
) {
    let builder_pubkey = *BuilderPqRegistrationRequestView::builder_pubkey(request);
    let builders = view.builders.reader();
    let Some(builder) =
        builders.find_by_pubkey(&builder_pubkey).and_then(|index| builders.get(index))
    else {
        return;
    };
    if builder.withdrawable_epoch != FAR_FUTURE_EPOCH {
        return;
    }
    if builder.execution_address != *BuilderPqRegistrationRequestView::source_address(request) {
        return;
    }
    let pq_data = *BuilderPqRegistrationRequestView::pq_data(request);
    if view.pq_registrations.builders.is_xmss_pubkey_taken(&pq_data, &builder_pubkey) {
        return;
    }

    view.pq_registrations.builders.register(BuilderPqRegistration { builder_pubkey, pq_data });
}

#[cfg(test)]
mod tests {
    use silver_beacon_state_data::{
        Builder, EpochStateFinalized, SpecConfig, ValSeed, Withdrawals,
    };

    use super::*;
    use crate::{
        stf::{gloas::builders::process_builder_exit_request, validator::initiate_validator_exit},
        test_state::TestState,
    };

    const ADDRESS: [u8; 20] = [0xAA; 20];

    fn compounding(address: &[u8; 20]) -> Withdrawals {
        let mut credentials = Withdrawals::eth1(address);
        credentials.0[0] = Withdrawals::COMPOUNDING_PREFIX;
        credentials
    }

    fn validator_request(source: [u8; 20], pubkey: u8, xmss: u8, vrf: u8) -> Vec<u8> {
        [&source[..], &[pubkey; 48], &[xmss; 32], &[vrf; 32]].concat()
    }

    fn builder_request(source: [u8; 20], pubkey: u8, xmss: u8) -> Vec<u8> {
        [&source[..], &[pubkey; 48], &[xmss; 32]].concat()
    }

    fn registered(view: &StateWriterView) -> Vec<(u64, u8, u8)> {
        let registrations = view.pq_registrations.validators.reader().iter();
        registrations.map(|r| (r.validator_index, r.pq_data[0], r.pq_data[63])).collect()
    }

    #[test]
    fn validator_registration_follows_the_request_rules() {
        let seed = |pubkey, withdrawal_credentials, exit_epoch| ValSeed {
            pubkey: [pubkey; 48],
            withdrawal_credentials,
            exit_epoch,
            ..ValSeed::default()
        };
        let mut state = TestState::new(EpochStateFinalized::default(), &[
            seed(1, compounding(&ADDRESS), FAR_FUTURE_EPOCH),
            seed(2, Withdrawals::eth1(&ADDRESS), FAR_FUTURE_EPOCH),
            seed(3, compounding(&ADDRESS), 5),
            seed(4, compounding(&ADDRESS), FAR_FUTURE_EPOCH),
        ]);
        let (mut view, ..) = state.view();
        let apply = |view: &mut StateWriterView, request: Vec<u8>| {
            process_validator_pq_registration_requests(view, &request);
            registered(view)
        };

        assert_eq!(apply(&mut view, validator_request(ADDRESS, 9, 10, 0)), [], "unknown pubkey");
        assert_eq!(apply(&mut view, validator_request(ADDRESS, 2, 10, 0)), [], "not compounding");
        assert_eq!(apply(&mut view, validator_request(ADDRESS, 3, 10, 0)), [], "exiting");
        assert_eq!(apply(&mut view, validator_request([0xBB; 20], 1, 10, 0)), [], "wrong source");

        assert_eq!(apply(&mut view, validator_request(ADDRESS, 1, 10, 0)), [(0, 10, 0)]);
        assert_eq!(
            apply(&mut view, validator_request(ADDRESS, 4, 10, 7)),
            [(0, 10, 0)],
            "key taken"
        );
        assert_eq!(
            apply(&mut view, validator_request(ADDRESS, 1, 10, 7)),
            [(0, 10, 7)],
            "own key, new second half"
        );
        assert_eq!(apply(&mut view, validator_request(ADDRESS, 4, 11, 0)), [
            (0, 10, 7),
            (3, 11, 0)
        ]);
        assert_eq!(
            apply(&mut view, validator_request(ADDRESS, 1, 12, 7)),
            [(0, 12, 7), (3, 11, 0)],
            "overwrites in place"
        );
        assert_eq!(
            apply(&mut view, validator_request(ADDRESS, 4, 10, 0)),
            [(0, 12, 7), (3, 10, 0)],
            "a replaced key is free again"
        );

        initiate_validator_exit(&SpecConfig::mainnet(), &mut view, 0, 0);
        assert_eq!(registered(&view), [(3, 10, 0)]);
    }

    #[test]
    fn builder_registration_follows_the_request_rules() {
        let mut state = TestState::new(EpochStateFinalized::default(), &[]);
        let (mut view, ..) = state.view();
        let builder = |pubkey, withdrawable_epoch| Builder {
            pubkey: [pubkey; 48],
            execution_address: ADDRESS,
            withdrawable_epoch,
            ..Builder::default()
        };
        view.builders.push(builder(1, FAR_FUTURE_EPOCH));
        view.builders.push(builder(2, 5));
        view.builders.push(builder(3, FAR_FUTURE_EPOCH));
        let registered = |view: &StateWriterView| -> Vec<_> {
            let registrations = view.pq_registrations.builders.reader().iter();
            registrations.map(|r| (r.builder_pubkey[0], r.pq_data[0])).collect()
        };
        let apply = |view: &mut StateWriterView, request: Vec<u8>| {
            process_builder_pq_registration_requests(view, &request);
            registered(view)
        };

        assert_eq!(apply(&mut view, builder_request(ADDRESS, 9, 10)), [], "unknown pubkey");
        assert_eq!(apply(&mut view, builder_request(ADDRESS, 2, 10)), [], "exiting");
        assert_eq!(apply(&mut view, builder_request([0xBB; 20], 1, 10)), [], "wrong source");

        assert_eq!(apply(&mut view, builder_request(ADDRESS, 1, 10)), [(1, 10)]);
        assert_eq!(apply(&mut view, builder_request(ADDRESS, 3, 10)), [(1, 10)], "key taken");
        assert_eq!(apply(&mut view, builder_request(ADDRESS, 3, 11)), [(1, 10), (3, 11)]);
        assert_eq!(apply(&mut view, builder_request(ADDRESS, 1, 12)), [(1, 12), (3, 11)]);

        let exit = [&ADDRESS[..], &[1; 48]].concat();
        process_builder_exit_request(&mut view, &SpecConfig::mainnet(), 1, &exit);
        assert_eq!(registered(&view), [(3, 11)]);
    }
}
