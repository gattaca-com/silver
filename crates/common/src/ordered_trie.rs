use sha3::{Digest, Keccak256};

use crate::{
    merkle::B256,
    rlp::{EMPTY_STRING, HEADER_ROOM, RlpList},
};

/// An extension's hex-prefix path and its child's 33-byte reference.
const EXTENSION_LIST: usize = HEADER_ROOM + 6 + 33;
/// A leaf's hex-prefix path and its value's header; the value stays apart.
const LEAF_LIST: usize = HEADER_ROOM + 6 + HEADER_ROOM;
/// 16 hashed children (`0xa0 ‖ hash`) and the empty value slot.
const BRANCH_LIST: usize = HEADER_ROOM + 16 * 33 + 1;

/// The Merkle-Patricia trie mapping `rlp(index)` to `value(index)`, as the
/// execution layer roots its transactions and withdrawals.
pub(crate) struct OrderedTrie<F> {
    count: usize,
    value: F,
}

impl<V: AsRef<[u8]>, F: Fn(usize) -> V> OrderedTrie<F> {
    pub(crate) fn new(count: usize, value: F) -> Self {
        assert!(count < 1 << 24, "rlp(index) keys fit in four bytes");
        Self { count, value }
    }

    pub(crate) fn root(&self) -> B256 {
        if self.count == 0 {
            return Node::of(&[&[EMPTY_STRING]]).hash();
        }
        self.node(0, self.count, 0).hash()
    }

    /// Keys sort as `rlp(1..=127)`, then `rlp(0) = 0x80`, then every index
    /// from 128 on in order, so the sorted order needs no sort.
    fn index_at(&self, position: usize) -> usize {
        let single_byte_keys = self.count.min(128);
        if position + 1 < single_byte_keys {
            position + 1
        } else if position + 1 == single_byte_keys {
            0
        } else {
            position
        }
    }

    fn key_at(&self, position: usize) -> Key {
        Key::of(self.index_at(position))
    }

    /// `rlp(index)` keys are whole bytes and prefix-free, so every key ends
    /// in a leaf and no branch holds a value.
    fn node(&self, lo: usize, hi: usize, depth: usize) -> Node {
        let first = self.key_at(lo);
        if hi - lo == 1 {
            return self.leaf(first, lo, depth);
        }
        let shared = first.shared_prefix(self.key_at(hi - 1));
        if shared == depth {
            return self.branch(lo, hi, depth);
        }
        let mut list = RlpList::<EXTENSION_LIST>::new();
        first.push_hex_prefix(depth, shared, false, &mut list);
        self.branch(lo, hi, shared).push_reference(&mut list);
        Node::of(&[list.finish()])
    }

    fn leaf(&self, key: Key, position: usize, depth: usize) -> Node {
        let value = (self.value)(self.index_at(position));
        let value = value.as_ref();
        let mut list = RlpList::<LEAF_LIST>::new();
        key.push_hex_prefix(depth, key.nibbles, true, &mut list);
        list.push_tail(value);
        Node::of(&[list.finish(), value])
    }

    fn branch(&self, lo: usize, hi: usize, depth: usize) -> Node {
        let mut list = RlpList::<BRANCH_LIST>::new();
        let mut start = lo;
        for nibble in 0..16 {
            let mut stop = start;
            while stop < hi && self.key_at(stop).nibble(depth) == nibble {
                stop += 1;
            }
            if stop == start {
                list.push(&[]);
            } else {
                self.node(start, stop, depth + 1).push_reference(&mut list);
            }
            start = stop;
        }
        debug_assert_eq!(start, hi, "keys sort by nibble");
        list.push(&[]);
        Node::of(&[list.finish()])
    }
}

/// `rlp(index)`, left-aligned in a `u32`.
#[derive(Clone, Copy)]
struct Key {
    packed: u32,
    nibbles: usize,
}

impl Key {
    fn of(index: usize) -> Self {
        match index {
            0 => Self { packed: u32::from(EMPTY_STRING) << 24, nibbles: 2 },
            1..=127 => Self { packed: (index as u32) << 24, nibbles: 2 },
            _ => {
                let value_len = (u32::BITS - (index as u32).leading_zeros()).div_ceil(8);
                let prefix = (u32::from(EMPTY_STRING) + value_len) << 24;
                let packed = prefix | ((index as u32) << (8 * (3 - value_len)));
                Self { packed, nibbles: 2 * (1 + value_len as usize) }
            }
        }
    }

    fn nibble(self, depth: usize) -> u8 {
        ((self.packed >> (28 - 4 * depth)) & 0x0f) as u8
    }

    fn shared_prefix(self, other: Key) -> usize {
        let differing = ((self.packed ^ other.packed).leading_zeros() / 4) as usize;
        differing.min(self.nibbles).min(other.nibbles)
    }

    /// Hex-prefix encoding of nibbles `from..to`, flagged leaf or extension.
    fn push_hex_prefix<const N: usize>(
        self,
        from: usize,
        to: usize,
        leaf: bool,
        list: &mut RlpList<N>,
    ) {
        let odd = (to - from) % 2 == 1;
        let flag = (u8::from(leaf) << 1) | u8::from(odd);
        let mut path = [0u8; 5];
        let mut at = from;
        path[0] = if odd {
            at += 1;
            (flag << 4) | self.nibble(from)
        } else {
            flag << 4
        };
        let mut len = 1;
        while at < to {
            path[len] = (self.nibble(at) << 4) | self.nibble(at + 1);
            at += 2;
            len += 1;
        }
        list.push(&path[..len]);
    }
}

/// Spec: a node whose encoding is under 32 bytes is embedded in its parent;
/// a larger one is referenced by its keccak hash.
enum Node {
    Inline { bytes: [u8; 32], len: usize },
    Hashed(B256),
}

impl Node {
    /// The node encoded as `parts` concatenated.
    fn of(parts: &[&[u8]]) -> Self {
        let len = parts.iter().map(|part| part.len()).sum();
        if len >= 32 {
            let mut hasher = Keccak256::new();
            parts.iter().for_each(|part| hasher.update(part));
            return Node::Hashed(hasher.finalize().into());
        }
        let mut bytes = [0u8; 32];
        let mut at = 0;
        for part in parts {
            bytes[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        Node::Inline { bytes, len }
    }

    fn hash(&self) -> B256 {
        match self {
            Node::Inline { bytes, len } => Keccak256::digest(&bytes[..*len]).into(),
            Node::Hashed(hash) => *hash,
        }
    }

    fn push_reference<const N: usize>(&self, list: &mut RlpList<N>) {
        match self {
            Node::Inline { bytes, len } => list.push_encoded(&bytes[..*len]),
            Node::Hashed(hash) => list.push(hash),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::OrderedTrie;

    fn hex(s: &str) -> [u8; 32] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn empty_trie_root() {
        let root = OrderedTrie::new(0, |_| [0u8; 0]).root();
        assert_eq!(root, hex("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"));
    }
}
