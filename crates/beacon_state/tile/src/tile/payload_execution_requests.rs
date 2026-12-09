use rustc_hash::FxHashMap;
use silver_beacon_state_data::{B256, Slot, SpecConfig};
use silver_common::{
    ssz_hash_gloas::{ExecutionRequestsView, RequestsLayout},
    ssz_view::BUILDER_EXIT_REQUEST_SIZE,
};

pub(super) fn requests_layout_at(spec: &SpecConfig, slot: Slot) -> RequestsLayout {
    RequestsLayout::for_fork(spec.fork_at_slot(slot).since_heze())
}

/// Execution requests of verified payloads, by block root, as the SSZ
/// `ExecutionRequests` the envelope carried. A child building on a payload
/// applies them; its block's post-state never does. Payloads without requests
/// have no entry.
#[derive(Default)]
pub(super) struct PayloadExecutionRequests(FxHashMap<B256, Box<[u8]>>);

impl PayloadExecutionRequests {
    /// `requests` passed `verify_execution_payload_envelope`, which bounds
    /// and roots them.
    pub fn insert(&mut self, block_root: B256, requests: &[u8]) {
        if ExecutionRequestsView::sections(requests).iter().any(|section| !section.is_empty()) {
            self.0.insert(block_root, requests.into());
        }
    }

    /// The requests of this payload, laid out as its envelope carried them.
    /// A payload without requests reads as the empty `layout` container.
    pub fn get(&self, block_root: &B256, layout: RequestsLayout) -> &[u8] {
        self.0.get(block_root).map_or(layout.empty(), |requests| requests)
    }

    pub fn builder_exits(
        &self,
        block_root: &B256,
    ) -> impl Iterator<Item = &[u8; BUILDER_EXIT_REQUEST_SIZE]> {
        let requests = self.get(block_root, RequestsLayout::Gloas);
        let [_, _, _, _, builder_exits, ..] = ExecutionRequestsView::sections(requests);
        builder_exits
            .chunks_exact(BUILDER_EXIT_REQUEST_SIZE)
            .map(|request| request.try_into().expect("BUILDER_EXIT_REQUEST_SIZE bytes"))
    }

    pub fn drop_outdated(&mut self, is_live: impl Fn(&B256) -> bool) {
        self.0.retain(|block_root, _| is_live(block_root));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One builder exit and nothing else: the first four sections empty.
    fn one_builder_exit(fill: u8) -> Vec<u8> {
        let mut ssz: Vec<u8> = [20u32; 5].iter().flat_map(|offset| offset.to_le_bytes()).collect();
        ssz.extend_from_slice(&[fill; BUILDER_EXIT_REQUEST_SIZE]);
        ssz
    }

    #[test]
    fn only_payloads_with_requests_are_held() {
        let mut requests = PayloadExecutionRequests::default();
        for layout in [RequestsLayout::Gloas, RequestsLayout::Heze] {
            requests.insert([1; 32], layout.empty());
            assert!(requests.0.is_empty());
            assert_eq!(requests.get(&[1; 32], layout), layout.empty());
        }
        assert_eq!(requests.builder_exits(&[1; 32]).count(), 0);

        let exit = one_builder_exit(7);
        requests.insert([2; 32], &exit);
        assert_eq!(requests.get(&[2; 32], RequestsLayout::Gloas), exit);
        assert_eq!(requests.builder_exits(&[2; 32]).collect::<Vec<_>>(), [
            &[7; BUILDER_EXIT_REQUEST_SIZE]
        ]);

        requests.drop_outdated(|root| *root != [2; 32]);
        assert_eq!(requests.get(&[2; 32], RequestsLayout::Gloas), RequestsLayout::Gloas.empty());
    }
}
