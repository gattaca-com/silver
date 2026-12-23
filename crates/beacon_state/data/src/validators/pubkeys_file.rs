use std::io::{self, Write};

use blst::min_pk::PublicKey;

use crate::encode::VALIDATORS_PER_CHUNK;

const MAGIC: [u8; 4] = *b"SVPK";
const VERSION: u32 = 1;
const KEY_SIZE: usize = 96;

/// The `<slot>.pubkeys` file beside `<slot>.ssz`: the magic, the version and
/// the validator count, then every decompressed pubkey. A load that has it
/// skips the decompression, which is most of its time.
#[derive(Clone, Copy)]
pub struct PubkeysFile<'a> {
    keys: &'a [[u8; KEY_SIZE]],
}

impl<'a> PubkeysFile<'a> {
    /// `None` for another format or a truncated file.
    pub fn parse(file: &'a [u8]) -> Option<Self> {
        let versioned = file.strip_prefix(&MAGIC)?;
        let (count, keys) = versioned.strip_prefix(&VERSION.to_le_bytes())?.split_first_chunk()?;
        let (keys, rest) = keys.as_chunks();
        (rest.is_empty() && keys.len() as u64 == u64::from_le_bytes(*count))
            .then_some(Self { keys })
    }

    pub fn count(&self) -> usize {
        self.keys.len()
    }

    /// `None` for bytes that are no curve point.
    pub(super) fn keys(self) -> impl Iterator<Item = Option<PublicKey>> + use<'a> {
        self.keys.iter().map(|key| PublicKey::deserialize(key).ok())
    }

    /// `true` once `chunk` is the last one.
    pub(crate) fn write_chunk<W: Write>(
        keys: &[PublicKey],
        chunk: usize,
        w: &mut W,
    ) -> io::Result<bool> {
        if chunk == 0 {
            w.write_all(&MAGIC)?;
            w.write_all(&VERSION.to_le_bytes())?;
            w.write_all(&(keys.len() as u64).to_le_bytes())?;
        }
        let mut chunks = keys.chunks(VALIDATORS_PER_CHUNK).skip(chunk);
        let keys = chunks.next().unwrap_or_default();
        keys.iter().try_for_each(|key| w.write_all(&key.serialize()))?;
        Ok(chunks.next().is_none())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `count × 96` wraps to 0 for this count, which once let an empty body
    /// through to a `Vec::with_capacity(count)` abort.
    #[test]
    fn a_count_that_overflows_is_rejected() {
        let mut file = MAGIC.to_vec();
        file.extend_from_slice(&VERSION.to_le_bytes());
        file.extend_from_slice(&(1u64 << 59).to_le_bytes());
        assert!(PubkeysFile::parse(&file).is_none());
    }
}
