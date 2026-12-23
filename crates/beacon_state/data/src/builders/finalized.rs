use std::io::{self, Write};

use silver_state_memory::RetainedVec;

use crate::{
    DecomposeError,
    decompose::common::split_records,
    gloas::{BUILDER_REGISTRY_LIMIT, Builder, builder_capacity},
};

pub struct FinalizedBuilders {
    /// Its length is the builder count, so a racing reader's slice never
    /// covers slots its block has not filled.
    pub(super) builders: RetainedVec<Builder>,
}

impl Default for FinalizedBuilders {
    fn default() -> Self {
        Self::from_ssz(&[]).expect("empty builders registry is valid")
    }
}

impl FinalizedBuilders {
    pub(crate) fn from_ssz(bytes: &[u8]) -> Result<Self, DecomposeError> {
        let records = split_records("builders", bytes, Builder::SSZ_SIZE, BUILDER_REGISTRY_LIMIT)?;

        // One allocation: the capacity-sized registry, filled in place from the
        // SSZ bytes (no intermediate parsed buffer).
        let mut builders = RetainedVec::with_capacity(builder_capacity(records.len()));
        builders.extend(records.map(Builder::from_ssz));

        Ok(Self { builders })
    }

    pub(crate) fn ssz_len(&self) -> usize {
        self.len() * Builder::SSZ_SIZE
    }

    pub(crate) fn write_ssz<W: Write>(&self, w: &mut W) -> io::Result<()> {
        self.as_slice().iter().try_for_each(|builder| builder.write_ssz(w))
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.builders.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.builders.is_empty()
    }

    #[inline]
    pub(super) fn get(&self, i: usize) -> Option<&Builder> {
        self.builders.get(i)
    }

    #[inline]
    pub(super) fn as_slice(&self) -> &[Builder] {
        &self.builders
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.builders.capacity()
    }

    pub(super) fn ensure_capacity(&mut self, end: usize) {
        if end > self.builders.capacity() {
            self.builders.grow_to(builder_capacity(end));
        }
    }
}
