pub(crate) const EMPTY_STRING: u8 = 0x80;
const EMPTY_LIST: u8 = 0xc0;
/// Room for any RLP header: a prefix byte and an eight-byte length.
pub(crate) const HEADER_ROOM: usize = 9;

/// An RLP list encoded in place, behind room for its header. `N` counts
/// that room.
pub(crate) struct RlpList<const N: usize> {
    bytes: [u8; N],
    start: usize,
    end: usize,
    /// Bytes of a last item the caller appends after the encoding.
    tail_len: usize,
}

impl<const N: usize> RlpList<N> {
    pub(crate) fn new() -> Self {
        Self { bytes: [0; N], start: HEADER_ROOM, end: HEADER_ROOM, tail_len: 0 }
    }

    pub(crate) fn push(&mut self, value: &[u8]) {
        self.push_string_header(value);
        self.push_encoded(value);
    }

    /// RLP integers are big-endian with no leading zeros; zero is empty.
    pub(crate) fn push_uint(&mut self, value: u64) {
        let skip = value.leading_zeros() as usize / 8;
        self.push(&value.to_be_bytes()[skip..]);
    }

    pub(crate) fn push_uint256_le(&mut self, value: &[u8; 32]) {
        let mut be = *value;
        be.reverse();
        let skip = be.iter().take_while(|&&byte| byte == 0).count();
        self.push(&be[skip..]);
    }

    pub(crate) fn push_encoded(&mut self, encoded: &[u8]) {
        debug_assert_eq!(self.tail_len, 0, "the tail is the last item");
        self.bytes[self.end..self.end + encoded.len()].copy_from_slice(encoded);
        self.end += encoded.len();
    }

    /// Counts `value` as the last item without copying it: the full encoding
    /// is `as_ref() ‖ value`.
    pub(crate) fn push_tail(&mut self, value: &[u8]) {
        self.push_string_header(value);
        self.tail_len = value.len();
    }

    /// None for a single byte below `0x80`, which encodes itself.
    fn push_string_header(&mut self, value: &[u8]) {
        if value.len() != 1 || value[0] >= EMPTY_STRING {
            self.push_encoded(Header::new(EMPTY_STRING, value.len()).as_bytes());
        }
    }

    /// Writes the list header and returns the whole encoding.
    pub(crate) fn finish(&mut self) -> &[u8] {
        let header = Header::new(EMPTY_LIST, self.end - HEADER_ROOM + self.tail_len);
        self.start = HEADER_ROOM - header.len;
        self.bytes[self.start..HEADER_ROOM].copy_from_slice(header.as_bytes());
        &self.bytes[self.start..self.end]
    }
}

impl<const N: usize> AsRef<[u8]> for RlpList<N> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[self.start..self.end]
    }
}

/// The header of a string or list whose payload is `len` bytes.
struct Header {
    bytes: [u8; HEADER_ROOM],
    len: usize,
}

impl Header {
    fn new(empty: u8, len: usize) -> Self {
        let mut bytes = [0; HEADER_ROOM];
        if len < 56 {
            bytes[0] = empty + len as u8;
            return Self { bytes, len: 1 };
        }
        let len_bytes = (usize::BITS - len.leading_zeros()).div_ceil(8) as usize;
        bytes[0] = empty + 55 + len_bytes as u8;
        bytes[1..=len_bytes].copy_from_slice(&len.to_be_bytes()[8 - len_bytes..]);
        Self { bytes, len: 1 + len_bytes }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}
