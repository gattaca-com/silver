use std::sync::LazyLock;

use flux_profiler::timed;

use crate::{
    merkle::{B256, FixedContainer, ZERO_HASH, hash_fixed_bytes, merkleize, uint64_chunk},
    progressive::{
        ProgressiveHasher, merkleize_progressive, mix_in_active_fields, packed_active_fields,
    },
    ssz_view::{
        BUILDER_DEPOSIT_REQUEST_SIZE, BUILDER_EXIT_REQUEST_SIZE,
        BUILDER_PQ_REGISTRATION_REQUEST_SIZE, BuilderDepositRequestView, BuilderExitRequestView,
        BuilderPqRegistrationRequestView, CONSOLIDATION_REQUEST_SIZE, ConsolidationRequestView,
        DEPOSIT_REQUEST_SIZE, DepositRequestView, MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD,
        MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD, MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
        MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD, MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
        MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD, VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE,
        ValidatorPqRegistrationRequestView, WITHDRAWAL_REQUEST_SIZE, WithdrawalRequestView,
        fixed_list_ok, offsets_ok,
    },
};

/// A request list longer than its `MAX_*_REQUESTS_PER_PAYLOAD` preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestCountOutOfBounds {
    pub kind: &'static str,
    pub count: usize,
    pub max: usize,
}

pub const MAX_REQUEST_LISTS: usize = 7;

struct RequestList {
    kind: &'static str,
    element_size: usize,
    max_per_payload: usize,
}

/// In `ExecutionRequests` field order, which is also EIP-7685 type-byte order.
/// EIP-7688 progressive lists carry no type-level bound, so the presets are
/// enforced from here; deposits are unbounded per consensus-specs #5436.
const REQUEST_LISTS: [RequestList; MAX_REQUEST_LISTS] = [
    RequestList {
        kind: "deposit",
        element_size: DEPOSIT_REQUEST_SIZE,
        max_per_payload: usize::MAX,
    },
    RequestList {
        kind: "withdrawal",
        element_size: WITHDRAWAL_REQUEST_SIZE,
        max_per_payload: MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD,
    },
    RequestList {
        kind: "consolidation",
        element_size: CONSOLIDATION_REQUEST_SIZE,
        max_per_payload: MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD,
    },
    RequestList {
        kind: "builder_deposit",
        element_size: BUILDER_DEPOSIT_REQUEST_SIZE,
        max_per_payload: MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD,
    },
    RequestList {
        kind: "builder_exit",
        element_size: BUILDER_EXIT_REQUEST_SIZE,
        max_per_payload: MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD,
    },
    RequestList {
        kind: "validator_pq_registration",
        element_size: VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE,
        max_per_payload: MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
    },
    RequestList {
        kind: "builder_pq_registration",
        element_size: BUILDER_PQ_REGISTRATION_REQUEST_SIZE,
        max_per_payload: MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
    },
];

/// Which `ExecutionRequests` container a serialization is. Heze (EIP-8483)
/// appends the two PQ registration lists to Gloas' five. The fixed part is one
/// offset per list, so canonical bytes name their own layout and every reader
/// here takes it from them. A consumer that knows the fork compares
/// [`RequestsLayout::of`] against it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestsLayout {
    Gloas,
    Heze,
}

impl RequestsLayout {
    pub const fn for_fork(since_heze: bool) -> Self {
        if since_heze { Self::Heze } else { Self::Gloas }
    }

    pub const fn list_count(self) -> usize {
        match self {
            Self::Gloas => 5,
            Self::Heze => MAX_REQUEST_LISTS,
        }
    }

    const fn fixed_len(self) -> usize {
        4 * self.list_count()
    }

    pub fn of(data: &[u8]) -> Option<Self> {
        let first_offset = u32::from_le_bytes(*data.first_chunk()?) as usize;
        [Self::Gloas, Self::Heze].into_iter().find(|layout| layout.fixed_len() == first_offset)
    }

    /// SSZ `ExecutionRequests()`.
    pub fn empty(self) -> &'static [u8] {
        match self {
            Self::Gloas => &EMPTY_EXECUTION_REQUESTS,
            Self::Heze => &EMPTY_EXECUTION_REQUESTS_HEZE,
        }
    }

    pub fn empty_root(self) -> B256 {
        match self {
            Self::Gloas => *EMPTY_EXECUTION_REQUESTS_ROOT,
            Self::Heze => *EMPTY_EXECUTION_REQUESTS_ROOT_HEZE,
        }
    }
}

/// Every offset points at the end of the fixed part.
const fn empty_execution_requests<const LEN: usize>() -> [u8; LEN] {
    let mut ssz = [0; LEN];
    let mut at = 0;
    while at < LEN {
        ssz[at] = LEN as u8;
        at += 4;
    }
    ssz
}

pub const EMPTY_EXECUTION_REQUESTS: [u8; 4 * 5] = empty_execution_requests();
pub const EMPTY_EXECUTION_REQUESTS_HEZE: [u8; 4 * MAX_REQUEST_LISTS] = empty_execution_requests();

/// `hash_tree_root(ExecutionRequests())` — a program constant (empty-parent
/// checks and the fork block's placeholder bid both compare against it).
pub static EMPTY_EXECUTION_REQUESTS_ROOT: LazyLock<B256> =
    LazyLock::new(|| ExecutionRequestsView::hash_tree_root(&EMPTY_EXECUTION_REQUESTS));
pub static EMPTY_EXECUTION_REQUESTS_ROOT_HEZE: LazyLock<B256> =
    LazyLock::new(|| ExecutionRequestsView::hash_tree_root(&EMPTY_EXECUTION_REQUESTS_HEZE));

/// `ExecutionRequests` (ProgressiveLists only) has no wire-view type; this unit
/// struct owns splitting the container into its list bodies and hashing them.
pub struct ExecutionRequestsView;

impl ExecutionRequestsView {
    /// Spec `verify_execution_requests_limits`.
    pub fn check_counts(data: &[u8]) -> Result<(), RequestCountOutOfBounds> {
        for (list, section) in REQUEST_LISTS.iter().zip(Self::sections(data)) {
            let count = section.len() / list.element_size;
            if count > list.max_per_payload {
                return Err(RequestCountOutOfBounds {
                    kind: list.kind,
                    count,
                    max: list.max_per_payload,
                });
            }
        }
        Ok(())
    }

    /// The list bodies: deposits, withdrawals, consolidations, builder
    /// deposits, builder exits, validator PQ registrations, builder PQ
    /// registrations. Lists the layout lacks are empty, and so is every list
    /// of bytes with no layout.
    pub fn sections(data: &[u8]) -> [&[u8]; MAX_REQUEST_LISTS] {
        let mut out: [&[u8]; MAX_REQUEST_LISTS] = [&[]; MAX_REQUEST_LISTS];
        let Some(layout) = RequestsLayout::of(data) else {
            return out;
        };
        let list_count = layout.list_count();
        if data.len() < layout.fixed_len() {
            return out;
        }
        let offset = |list: usize| {
            u32::from_le_bytes(data[4 * list..4 * list + 4].try_into().unwrap()) as usize
        };
        for (list, section) in out.iter_mut().enumerate().take(list_count) {
            let start = offset(list);
            let end = if list + 1 < list_count { offset(list + 1) } else { data.len() };
            if start <= end && end <= data.len() {
                *section = &data[start..end];
            }
        }
        out
    }

    pub fn check_canonical(data: &[u8]) -> bool {
        const OFFSETS: [usize; MAX_REQUEST_LISTS] = [0, 4, 8, 12, 16, 20, 24];
        let Some(layout) = RequestsLayout::of(data) else {
            return false;
        };
        data.len() >= layout.fixed_len() &&
            offsets_ok(data, &OFFSETS[..layout.list_count()], layout.fixed_len()) &&
            REQUEST_LISTS
                .iter()
                .zip(Self::sections(data))
                .all(|(list, section)| fixed_list_ok(section, list.element_size, usize::MAX))
    }

    /// The same requests serialized as `layout`. Lists `layout` lacks must be
    /// empty.
    pub fn to_layout(data: &[u8], layout: RequestsLayout) -> Box<[u8]> {
        let sections = Self::sections(data);
        let (kept, dropped) = sections.split_at(layout.list_count());
        debug_assert!(dropped.iter().all(|section| section.is_empty()));

        let len = layout.fixed_len() + kept.iter().map(|section| section.len()).sum::<usize>();
        let mut out = Vec::with_capacity(len);
        let mut offset = layout.fixed_len();
        for section in kept {
            out.extend_from_slice(&(offset as u32).to_le_bytes());
            offset += section.len();
        }
        for section in kept {
            out.extend_from_slice(section);
        }
        out.into()
    }

    /// Root under the container the bytes are laid out as.
    #[timed]
    pub fn hash_tree_root(data: &[u8]) -> B256 {
        let layout = RequestsLayout::of(data).unwrap_or(RequestsLayout::Gloas);
        Self::hash_tree_root_as(data, layout)
    }

    /// Root as `container`, whatever layout the bytes use. Lists `container`
    /// lacks are left out, so they must be empty for the root to commit to
    /// every request.
    pub fn hash_tree_root_as(data: &[u8], container: RequestsLayout) -> B256 {
        let [
            deposits,
            withdrawals,
            consolidations,
            builder_deposits,
            builder_exits,
            validator_pq_registrations,
            builder_pq_registrations,
        ] = Self::sections(data);
        let fields = [
            DepositRequestView::hash_list(ProgressiveHasher::new(), deposits),
            WithdrawalRequestView::hash_list(ProgressiveHasher::new(), withdrawals),
            ConsolidationRequestView::hash_list(ProgressiveHasher::new(), consolidations),
            BuilderDepositRequestView::hash_list(ProgressiveHasher::new(), builder_deposits),
            BuilderExitRequestView::hash_list(ProgressiveHasher::new(), builder_exits),
            ValidatorPqRegistrationRequestView::hash_list(
                ProgressiveHasher::new(),
                validator_pq_registrations,
            ),
            BuilderPqRegistrationRequestView::hash_list(
                ProgressiveHasher::new(),
                builder_pq_registrations,
            ),
        ];
        let list_count = container.list_count();
        mix_in_active_fields(
            &merkleize_progressive(&fields[..list_count]),
            &packed_active_fields(list_count),
        )
    }
}

impl FixedContainer for BuilderDepositRequestView {
    const SSZ_SIZE: usize = BUILDER_DEPOSIT_REQUEST_SIZE;

    #[timed]
    fn hash_tree_root(bytes: &[u8]) -> B256 {
        let d: &[u8; BUILDER_DEPOSIT_REQUEST_SIZE] = bytes.try_into().unwrap();
        merkleize(&[
            hash_fixed_bytes(Self::pubkey(d)),
            *Self::withdrawal_credentials(d),
            uint64_chunk(Self::amount(d)),
            hash_fixed_bytes(Self::signature(d)),
        ])
    }
}

impl FixedContainer for BuilderExitRequestView {
    const SSZ_SIZE: usize = BUILDER_EXIT_REQUEST_SIZE;

    #[timed]
    fn hash_tree_root(bytes: &[u8]) -> B256 {
        let d: &[u8; BUILDER_EXIT_REQUEST_SIZE] = bytes.try_into().unwrap();
        let mut addr = ZERO_HASH;
        addr[..20].copy_from_slice(Self::source_address(d));
        merkleize(&[addr, hash_fixed_bytes(Self::pubkey(d))])
    }
}

impl FixedContainer for ValidatorPqRegistrationRequestView {
    const SSZ_SIZE: usize = VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE;

    #[timed]
    fn hash_tree_root(bytes: &[u8]) -> B256 {
        let d: &[u8; VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE] = bytes.try_into().unwrap();
        let mut addr = ZERO_HASH;
        addr[..20].copy_from_slice(Self::source_address(d));
        merkleize(&[
            addr,
            hash_fixed_bytes(Self::validator_pubkey(d)),
            hash_fixed_bytes(Self::pq_data(d)),
            uint64_chunk(Self::sweep_threshold(d).into()),
        ])
    }
}

impl FixedContainer for BuilderPqRegistrationRequestView {
    const SSZ_SIZE: usize = BUILDER_PQ_REGISTRATION_REQUEST_SIZE;

    #[timed]
    fn hash_tree_root(bytes: &[u8]) -> B256 {
        let d: &[u8; BUILDER_PQ_REGISTRATION_REQUEST_SIZE] = bytes.try_into().unwrap();
        let mut addr = ZERO_HASH;
        addr[..20].copy_from_slice(Self::source_address(d));
        merkleize(&[
            addr,
            hash_fixed_bytes(Self::builder_pubkey(d)),
            hash_fixed_bytes(Self::pq_data(d)),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_b32(hex: &str) -> B256 {
        std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
    }

    fn serialize(lists: &[&[u8]]) -> Vec<u8> {
        let mut ssz = Vec::new();
        let mut offset = 4 * lists.len();
        for list in lists {
            ssz.extend_from_slice(&(offset as u32).to_le_bytes());
            offset += list.len();
        }
        lists.iter().for_each(|list| ssz.extend_from_slice(list));
        ssz
    }

    fn builder_exit() -> Vec<u8> {
        [[0x11; 20].as_slice(), &[0x22; 48]].concat()
    }

    fn validator_pq_registrations() -> Vec<u8> {
        (0..3u8)
            .flat_map(|i| {
                [[0x30 + i; 20].as_slice(), &[0x40 + i; 48], &[0x50 + i; 40], &[0x60 + i; 40], &[
                    0x68 + i,
                    0,
                ]]
                .concat()
            })
            .collect()
    }

    fn builder_pq_registration() -> Vec<u8> {
        [[0x70; 20].as_slice(), &[0x71; 48], &[0x72; 40]].concat()
    }

    /// Roots pinned from the consensus-specs reference implementation
    /// (eth-remerkleable 0.1.31), with the Heze containers transcribed from
    /// `specs/heze/beacon-chain.md`.
    #[test]
    fn remerkleable_pins() {
        assert_eq!(
            RequestsLayout::Gloas.empty_root(),
            hex_b32("87b69a306c8e430d0857f7c4ac5e27cecffa1108d43c2e5df7388056fea7a423"),
        );
        assert_eq!(
            RequestsLayout::Heze.empty_root(),
            hex_b32("0b80410cfa53bcf5287d3c0fe0a5aed81982300c242b365a7bb2ee5af2a5c661"),
        );
        assert_eq!(
            ValidatorPqRegistrationRequestView::hash_tree_root(
                &validator_pq_registrations()[..VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE]
            ),
            hex_b32("5357cac039fdee9996120e07dba699f110ec59df93b87b3f7313d7c1334b1efe"),
        );
        assert_eq!(
            BuilderPqRegistrationRequestView::hash_tree_root(&builder_pq_registration()),
            hex_b32("a697836756a4ef677e8c09477b61f1edfa9f48de0e0a8d6de3a07d0acdc10a28"),
        );

        let requests = serialize(&[
            &[],
            &[],
            &[],
            &[],
            &builder_exit(),
            &validator_pq_registrations(),
            &builder_pq_registration(),
        ]);
        assert!(ExecutionRequestsView::check_canonical(&requests));
        assert_eq!(
            ExecutionRequestsView::hash_tree_root(&requests),
            hex_b32("974dc0878d8c62fa2ab157eb57dc4bfe83ef982611f2685c743519ff6c5e0e0f"),
        );
    }

    #[test]
    fn bytes_name_their_layout() {
        assert_eq!(RequestsLayout::of(RequestsLayout::Gloas.empty()), Some(RequestsLayout::Gloas));
        assert_eq!(RequestsLayout::of(RequestsLayout::Heze.empty()), Some(RequestsLayout::Heze));
        assert_eq!(RequestsLayout::of(&[]), None);

        let six_lists = serialize(&[[].as_slice(); 6]);
        assert_eq!(RequestsLayout::of(&six_lists), None);
        assert!(!ExecutionRequestsView::check_canonical(&six_lists));
        assert!(ExecutionRequestsView::sections(&six_lists).iter().all(|list| list.is_empty()));
    }

    /// The first Heze block carries its Gloas parent's requests in the Heze
    /// layout, and they must still root to what the Gloas bid committed.
    #[test]
    fn widened_gloas_requests_keep_the_gloas_root() {
        let gloas = serialize(&[&[], &[], &[], &[], &builder_exit()]);
        let gloas_root =
            hex_b32("c87529b52ae6fe1c263e670f86f964ed58f7f97c73a4af40f194e55088cd9127");
        assert_eq!(ExecutionRequestsView::hash_tree_root(&gloas), gloas_root);

        let heze = ExecutionRequestsView::to_layout(&gloas, RequestsLayout::Heze);
        assert_eq!(*heze, *serialize(&[&[], &[], &[], &[], &builder_exit(), &[], &[]]));
        assert_eq!(
            ExecutionRequestsView::hash_tree_root(&heze),
            hex_b32("2e20992b46c7f2e6ef35b415259c87c1f4cac9b369cbf2ebd66322e2167a0c8a"),
        );
        assert_eq!(
            ExecutionRequestsView::hash_tree_root_as(&heze, RequestsLayout::Gloas),
            gloas_root
        );
        assert_eq!(*ExecutionRequestsView::to_layout(&heze, RequestsLayout::Gloas), *gloas);
    }

    #[test]
    fn pq_registration_counts_are_bounded() {
        let at_limit = vec![
            0;
            MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD *
                BUILDER_PQ_REGISTRATION_REQUEST_SIZE
        ];
        let requests = serialize(&[&[], &[], &[], &[], &[], &[], &at_limit]);
        assert_eq!(ExecutionRequestsView::check_counts(&requests), Ok(()));

        let over = [at_limit.as_slice(), &[0; BUILDER_PQ_REGISTRATION_REQUEST_SIZE]].concat();
        let requests = serialize(&[&[], &[], &[], &[], &[], &[], &over]);
        assert_eq!(
            ExecutionRequestsView::check_counts(&requests),
            Err(RequestCountOutOfBounds {
                kind: "builder_pq_registration",
                count: MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD + 1,
                max: MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
            })
        );
    }
}
