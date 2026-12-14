use crate::{
    B256, HashFormat, SszScalar, TreeSpec,
    flat_hashing::{
        format::{FormatKind, TreeFormat},
        list::ListTree,
        progressive_list::ProgressiveListTree,
        store::NodeStore,
    },
    storage::{PageAlloc, PageId, PageStore, PageTable},
};

pub enum FlatTree<C: TreeSpec> {
    List(ListTree<C>),
    ProgressiveList(ProgressiveListTree<C>),
}

impl<C: TreeSpec> Default for FlatTree<C> {
    fn default() -> Self {
        FlatTree::List(ListTree::default())
    }
}

impl<C: TreeSpec> FlatTree<C> {
    /// A full copy, for a shared list cloned with uncommitted writes. Not
    /// `Clone`, so a single-owner client cannot copy a tree by accident.
    #[cfg(feature = "multi-owner")]
    pub(crate) fn duplicate(&self) -> Self {
        match self {
            FlatTree::List(t) => FlatTree::List(t.clone()),
            FlatTree::ProgressiveList(t) => FlatTree::ProgressiveList(t.clone()),
        }
    }

    pub fn from_leaves(
        cap: usize,
        count: usize,
        leaves: impl Iterator<Item = B256>,
        format: HashFormat,
    ) -> Self {
        match format {
            HashFormat::Fixed => FlatTree::List(ListTree::new(cap, count, leaves)),
            HashFormat::Progressive => {
                FlatTree::ProgressiveList(ProgressiveListTree::from_leaves(cap, count, leaves))
            }
        }
    }

    pub fn migrate_to_progressive(&mut self) {
        let FlatTree::List(list) = self else { return };
        *self = FlatTree::ProgressiveList(ProgressiveListTree::from_list(list));
    }

    #[inline]
    fn store(&self) -> &NodeStore<C> {
        match self {
            FlatTree::List(t) => &t.store,
            FlatTree::ProgressiveList(t) => &t.store,
        }
    }

    #[inline]
    fn store_mut(&mut self) -> &mut NodeStore<C> {
        match self {
            FlatTree::List(t) => &mut t.store,
            FlatTree::ProgressiveList(t) => &mut t.store,
        }
    }

    #[inline]
    fn leaf_pos(&self, chunk: usize) -> usize {
        self.format().leaf_pos::<C>(chunk)
    }

    #[inline]
    pub(crate) fn format(&self) -> TreeFormat {
        match self {
            FlatTree::List(t) => t.format(),
            FlatTree::ProgressiveList(t) => t.format(),
        }
    }

    #[inline]
    pub(crate) fn count(&self) -> usize {
        self.store().count
    }

    #[inline]
    pub(super) fn node(&self, n: usize) -> &B256 {
        &self.store().nodes[n]
    }

    /// Load `target`'s content, switching tree variant if its format differs.
    /// `loaded` is the table our content already matches, so only mismatched
    /// or dirtied pages get copied.
    pub fn load(&mut self, pages: &impl PageStore, loaded: &PageTable, target: &PageTable) {
        let format = target.format();
        if self.format() != format {
            let store = std::mem::take(self.store_mut());
            *self = match format.kind() {
                FormatKind::Fixed { max_elements } => {
                    FlatTree::List(ListTree { store, max_elements })
                }
                FormatKind::Progressive { last_seg } => {
                    FlatTree::ProgressiveList(ProgressiveListTree { store, last_seg })
                }
            };
        }
        self.store_mut().load(pages, loaded, target);
    }

    pub fn commit(
        &mut self,
        alloc: &mut impl PageAlloc,
        dst: &mut PageTable,
        parent: Option<&PageTable>,
        allocated: Option<&mut Vec<(u32, PageId)>>,
    ) {
        let format = self.format();
        self.store_mut().commit(format, alloc, dst, parent, allocated);
    }

    pub fn copy_from<D>(&mut self, src: &FlatTree<D>)
    where
        D: TreeSpec<Val = C::Val, Page = C::Page>,
    {
        debug_assert_eq!(self.format(), src.format(), "rotate needs a same-format source");
        debug_assert_eq!(self.count(), src.count(), "rotate needs a same-length source");
        let store = self.store_mut();
        store.nodes.copy_from_slice(&src.store().nodes);
        store.writes.mark_all_hashed();
    }

    pub fn fill_zero(&mut self) {
        match self {
            FlatTree::List(t) => t.fill_zero(),
            FlatTree::ProgressiveList(t) => t.fill_zero(),
        }
        let writes = &mut self.store_mut().writes;
        writes.clear();
        writes.mark_all_hashed();
    }

    #[cfg(feature = "multi-owner")]
    #[inline]
    pub(crate) fn leaves(&self) -> &[B256] {
        let data_start = self.format().data_start::<C>();
        &self.store().nodes[data_start..data_start + self.count().div_ceil(C::VALS_PER_CHUNK)]
    }

    /// The values' SSZ bytes, read straight from the leaves.
    #[inline]
    pub(crate) fn ssz_bytes(&self) -> &[u8] {
        let data_start = self.format().data_start::<C>();
        &self.store().nodes[data_start..].as_flattened()[..self.count() * size_of::<C::Val>()]
    }

    pub fn iter_vals(&self) -> impl Iterator<Item = C::Val> + '_ {
        self.iter_vals_from(0)
    }

    pub fn iter_vals_from(&self, start: usize) -> impl Iterator<Item = C::Val> + '_ {
        let sz = size_of::<C::Val>();
        let count = self.count();
        let bytes = self.ssz_bytes();
        (start..count).map(move |i| {
            let mut out = [C::Val::default()];
            <C::Val>::read_ssz_slice(&mut out, &bytes[i * sz..i * sz + sz]);
            out[0]
        })
    }

    pub fn set_val(&mut self, idx: u32, v: C::Val) {
        let k = C::VALS_PER_CHUNK as u32;
        let chunk = (idx / k) as usize;
        let data_node = self.leaf_pos(chunk);
        {
            let store = self.store_mut();
            debug_assert!(data_node < store.nodes.len(), "index out of range");
            let leaf = &mut store.nodes[data_node];
            let lane = (idx % k) as usize;
            if <C::Val>::lane(leaf, lane) == v {
                return;
            }
            <C::Val>::set_lane(leaf, lane, v);
        }
        self.store_mut().writes.mark(chunk);
    }

    /// Written since the last load or commit.
    #[cfg(feature = "multi-owner")]
    #[inline]
    pub(crate) fn has_writes(&self) -> bool {
        !self.store().writes.is_empty()
    }

    #[inline]
    pub(super) fn has_pending_rehash(&self) -> bool {
        self.store().writes.has_unhashed()
    }

    pub fn rehash(&mut self) {
        match self {
            FlatTree::List(t) => t.rehash(),
            FlatTree::ProgressiveList(t) => t.rehash(),
        }
    }

    pub fn append_empty(&mut self) -> u32 {
        let idx = self.count() as u32;
        self.store_mut().count += 1;
        if self.count().div_ceil(C::VALS_PER_CHUNK) > self.format().data_capacity() {
            match self {
                FlatTree::List(t) => t.grow_one(),
                FlatTree::ProgressiveList(t) => t.grow_one(),
            }
        }

        let k = C::VALS_PER_CHUNK;
        let data_node = self.leaf_pos(idx as usize / k);
        debug_assert!(
            <C::Val>::lane(self.node(data_node), idx as usize % k) == C::Val::default(),
            "append over a non-zero leaf slot",
        );

        idx
    }
}

impl<C: TreeSpec<Val = u64>> FlatTree<C> {
    pub fn add_at(&mut self, idx: u32, delta: i64) {
        let k = C::VALS_PER_CHUNK as u32;
        let chunk = (idx / k) as usize;
        let data_node = self.leaf_pos(chunk);
        {
            let store = self.store_mut();
            debug_assert!(data_node < store.nodes.len(), "index out of range");
            let leaf = &mut store.nodes[data_node];
            let lane = (idx % k) as usize;
            let old = u64::lane(leaf, lane);
            let new = old.saturating_add_signed(delta);
            if new == old {
                return;
            }
            u64::set_lane(leaf, lane, new);
        }
        self.store_mut().writes.mark(chunk);
    }
}
