// This module is private to a single-writer pool. There is no public API that
// constructs spans or gives callers the ability to convert tickets into spans.
use std::{
    cell::UnsafeCell,
    collections::{BTreeMap, BTreeSet},
    slice,
};
pub(super) struct Region {
    data: Box<[UnsafeCell<u8>]>,
}

// SAFETY: Frame owns one disjoint span. Writers have exclusive access until
// commit. Claims share only read access. No spans can be reused before
// Control consumes the unique final return or rejects an unpublished frame.
// The owning Arc in the return path keeps this entire allocation alive.
unsafe impl Sync for Region {}
impl Region {
    pub(super) fn new(n: usize) -> Self {
        let data = vec![0u8; n].into_boxed_slice();
        // SAFETY: UnsafeCell has the same size and alignment as its inner
        // byte. Preserve allocation, slice metadata and sole ownership.
        let data = unsafe { Box::from_raw(Box::into_raw(data) as *mut [UnsafeCell<u8>]) };
        Self { data }
    }
    fn ptr(&self, s: &Span, len: usize) -> *mut u8 {
        assert!(len <= s.size && len <= self.data.len() && s.start <= self.data.len() - len);
        self.data.as_ptr().wrapping_add(s.start).cast_mut().cast::<u8>()
    }
    // SAFETY precondition for both accessors: span comes from the matching
    // allocator, which gave this frame unique ownership of its whole range.
    pub(super) unsafe fn read<'a>(&'a self, s: &'a Span, len: usize) -> &'a [u8] {
        // SAFETY: no mutation through a published frame, bounded by the claim.
        unsafe { slice::from_raw_parts(self.ptr(s, len), len) }
    }
    pub(super) unsafe fn write<'a>(&'a self, s: &'a mut Span, len: usize) -> &'a mut [u8] {
        // SAFETY: exclusive lease of this span. No reference to the whole
        // array of bytes is ever created while any range is live.
        unsafe { slice::from_raw_parts_mut(self.ptr(s, len), len) }
    }
}

pub(super) struct Span {
    start: usize,
    size: usize,
}

impl Span {
    pub(super) fn len(&self) -> usize {
        self.size
    }
}

const INLINE_HOLES: usize = 8;
const DEMOTE_HOLES: usize = 4;

struct Inline {
    holes: [(usize, usize); INLINE_HOLES],
    count: usize,
}

impl Inline {
    fn new(n: usize) -> Self {
        let mut holes = [(0, 0); INLINE_HOLES];
        holes[0] = (0, n);
        Self { holes, count: 1 }
    }
    fn largest(&self) -> usize {
        let mut max = 0;
        for i in 0..self.count {
            max = max.max(self.holes[i].1);
        }
        max
    }
    fn allocate(&mut self, size: usize) -> Option<Span> {
        let mut best = None;
        for i in 0..self.count {
            let (_, n) = self.holes[i];
            if n < size {
                continue;
            }
            if best.is_none_or(|b: usize| n < self.holes[b].1) {
                best = Some(i);
            }
        }
        let i = best?;
        let (start, n) = self.holes[i];
        if n == size {
            self.holes.copy_within(i + 1..self.count, i);
            self.count -= 1;
        } else {
            self.holes[i] = (start + size, n - size);
        }
        Some(Span { start, size })
    }
    fn try_release(&mut self, s: Span) -> bool {
        let p = (0..self.count).find(|&i| self.holes[i].0 > s.start).unwrap_or(self.count);
        if p > 0 {
            let (a, n) = self.holes[p - 1];
            assert!(a + n <= s.start);
        }
        let end0 = s.start + s.size;
        if p < self.count {
            let (a, _) = self.holes[p];
            assert!(end0 <= a);
        }
        let left_match = p > 0 && self.holes[p - 1].0 + self.holes[p - 1].1 == s.start;
        let right_match = p < self.count && self.holes[p].0 == end0;
        if !left_match && !right_match && self.count == INLINE_HOLES {
            return true;
        }
        let first = p - usize::from(left_match);
        let after = p + usize::from(right_match);
        let start = if left_match { self.holes[first].0 } else { s.start };
        let end = if right_match { end0 + self.holes[p].1 } else { end0 };
        // Replace the adjacent holes in first..after with one coalesced range.
        self.holes.copy_within(after..self.count, first + 1);
        self.holes[first] = (start, end - start);
        self.count = self.count - (after - first) + 1;
        false
    }
}

struct Indexed {
    by_address: BTreeMap<usize, usize>,
    by_size: BTreeSet<(usize, usize)>,
}

impl Indexed {
    fn new() -> Self {
        Self { by_address: BTreeMap::new(), by_size: BTreeSet::new() }
    }
    fn largest(&self) -> usize {
        self.by_size.last().map_or(0, |&(n, _)| n)
    }
    fn insert(&mut self, a: usize, n: usize) {
        assert!(self.by_address.insert(a, n).is_none());
        assert!(self.by_size.insert((n, a)));
    }
    fn remove(&mut self, a: usize) -> usize {
        let n = self.by_address.remove(&a).unwrap();
        assert!(self.by_size.remove(&(n, a)));
        n
    }
    fn allocate(&mut self, size: usize) -> Option<Span> {
        let &(n, start) = self.by_size.range((size, 0)..).next()?;
        self.remove(start);
        if n > size {
            self.insert(start + size, n - size);
        }
        Some(Span { start, size })
    }
    fn release(&mut self, s: Span) {
        let mut start = s.start;
        let mut end = start + s.size;
        if let Some((&a, &n)) = self.by_address.range(..start).next_back() {
            assert!(a + n <= start);
            if a + n == start {
                self.remove(a);
                start = a;
            }
        }
        if let Some((&a, _)) = self.by_address.range(start..).next() {
            assert!(end <= a);
            if a == end {
                end += self.remove(a);
            }
        }
        self.insert(start, end - start);
    }
}

enum Holes {
    Inline(Inline),
    Indexed(Indexed),
}

pub(super) struct Arena {
    holes: Holes,
}

impl Arena {
    pub(super) fn new(n: usize) -> Self {
        Self { holes: Holes::Inline(Inline::new(n)) }
    }
    pub(super) fn largest(&self) -> usize {
        match &self.holes {
            Holes::Inline(inline) => inline.largest(),
            Holes::Indexed(indexed) => indexed.largest(),
        }
    }
    fn promote(&mut self) {
        let Holes::Inline(inline) = &self.holes else {
            return;
        };
        let mut indexed = Indexed::new();
        for i in 0..inline.count {
            let (a, n) = inline.holes[i];
            indexed.insert(a, n);
        }
        self.holes = Holes::Indexed(indexed);
    }
    fn maybe_demote(&mut self) {
        let mut inline = Inline { holes: [(0, 0); INLINE_HOLES], count: 0 };
        {
            let Holes::Indexed(indexed) = &self.holes else {
                return;
            };
            if indexed.by_address.len() > DEMOTE_HOLES {
                return;
            }
            for (&a, &n) in &indexed.by_address {
                inline.holes[inline.count] = (a, n);
                inline.count += 1;
            }
        }
        self.holes = Holes::Inline(inline);
    }
    pub(super) fn allocate(&mut self, size: usize) -> Option<Span> {
        let span = match &mut self.holes {
            Holes::Inline(inline) => inline.allocate(size),
            Holes::Indexed(indexed) => indexed.allocate(size),
        };
        if span.is_some() {
            self.maybe_demote();
        }
        span
    }
    pub(super) fn release(&mut self, s: Span) {
        let start = s.start;
        let size = s.size;
        let needs_promotion = match &mut self.holes {
            Holes::Inline(inline) => inline.try_release(s),
            Holes::Indexed(indexed) => {
                indexed.release(s);
                false
            }
        };
        if needs_promotion {
            self.promote();
            let Holes::Indexed(indexed) = &mut self.holes else { unreachable!() };
            indexed.release(Span { start, size });
        }
        self.maybe_demote();
    }
}
