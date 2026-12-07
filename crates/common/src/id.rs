use std::{
    fmt,
    fs::OpenOptions,
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use flux::type_hash_derive::TypeHash;
use rand::RngCore;
use secp256k1::{
    SECP256K1, SecretKey,
    hashes::{Hash, sha256},
};

use crate::{Error, util::decode_varint};

/// libp2p peer identity (multihash-encoded).
#[derive(Clone, Copy, PartialEq, Eq, Hash, TypeHash)]
#[repr(C)]
pub struct PeerId {
    // Maximum id length is theoretically 44 bytes - pad out to 48.
    buffer: [u8; 48],
    length: usize,
}

impl Default for PeerId {
    fn default() -> Self {
        Self { buffer: [0u8; 48], length: 0 }
    }
}

impl PeerId {
    /// Derive from protobuf-encoded libp2p public key.
    /// secp256k1 compressed keys encode to 37 bytes, well under the
    /// 42-byte identity multihash threshold.
    pub fn from_protobuf_encoded(encoded: &[u8]) -> Self {
        debug_assert!(encoded.len() <= 42);
        let mut buffer = [0u8; 48];
        buffer[0] = 0x00; // identity hash function code
        buffer[1] = encoded.len() as u8;
        buffer[2..2 + encoded.len()].copy_from_slice(encoded);
        Self { buffer, length: encoded.len() + 2 }
    }

    /// Wrap raw multihash bytes (e.g. the value of a `/p2p/<peer-id>`
    /// multiaddr segment, or peer ids carried in libp2p PeerRecord
    /// envelopes). Returns `None` if the input doesn't fit the internal
    /// 48-byte buffer.
    pub fn from_multihash_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > 48 {
            return None;
        }
        let mut buffer = [0u8; 48];
        buffer[..bytes.len()].copy_from_slice(bytes);
        Some(Self { buffer, length: bytes.len() })
    }

    /// Construct from a 33-byte secp256k1 compressed public key — the form
    /// returned by `secp256k1::PublicKey::serialize` and stored in eth2 ENR
    /// records' `secp256k1` field. Wraps via the libp2p PublicKey protobuf
    /// then identity-multihashes (no allocation: builds the protobuf inline
    /// into the same fixed buffer).
    pub fn from_secp256k1_pubkey(compressed: &[u8; 33]) -> Self {
        // Same wire layout as `encode_secp256k1_protobuf`, just written
        // directly into the multihash buffer to skip the intermediate Vec.
        // libp2p PublicKey: { Type=1 varint, Data=2 length-delimited(33) }
        // = 4 header bytes + 33 key bytes = 37 bytes.
        let mut buffer = [0u8; 48];
        buffer[0] = 0x00; // identity multihash code
        buffer[1] = 37; // multihash length
        buffer[2] = 0x08; // field 1 tag (varint, KeyType)
        buffer[3] = 0x02; // KeyType::Secp256k1
        buffer[4] = 0x12; // field 2 tag (length-delimited, Data)
        buffer[5] = 33; // Data length
        buffer[6..6 + 33].copy_from_slice(compressed);
        Self { buffer, length: 2 + 37 }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buffer[..self.length]
    }

    /// Returns the secp256k1 pubket embedded in this id.
    pub fn pubkey(&self) -> &[u8] {
        debug_assert!(self.length == 39);
        self.buffer.get(6..self.length).unwrap_or(&[])
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId(")?;
        for b in self.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// secp256k1 keypair for libp2p node identity.
#[derive(Clone, Copy)]
pub struct Keypair {
    signing_key: SecretKey,
    compressed: [u8; 33],
}

impl Keypair {
    const FILE: &str = "node.key";

    /// Created once, so the peer id survives restarts.
    pub fn load_or_create(data_dir: &Path) -> Result<Self, Error> {
        let path = data_dir.join(Self::FILE);
        let mut secret = [0u8; 32];
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                hex::decode_to_slice(text.trim(), &mut secret).map_err(|e| {
                    Error::ConfigError(format!("{} is not a hex secret key: {e}", path.display()))
                })?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                rand::thread_rng().fill_bytes(&mut secret);
                std::fs::create_dir_all(data_dir)?;
                let mut file =
                    OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
                file.write_all(hex::encode(secret).as_bytes())?;
                silver_log::info!(path = %path.display(), "generated a new node key");
            }
            Err(e) => return Err(e.into()),
        }
        Self::from_secret(&secret)
    }

    /// Create from raw 32-byte secret key.
    pub fn from_secret(secret: &[u8; 32]) -> Result<Self, Error> {
        let signing_key = SecretKey::from_slice(secret).map_err(|_| Error::BadPrivateKey)?;
        let compressed = signing_key.public_key(SECP256K1).serialize();
        Ok(Self { signing_key, compressed })
    }

    pub fn public_key_compressed(&self) -> &[u8; 33] {
        &self.compressed
    }

    pub fn secret_key(&self) -> &SecretKey {
        &self.signing_key
    }

    pub fn peer_id(&self) -> PeerId {
        let encoded = encode_secp256k1_protobuf(&self.compressed);
        PeerId::from_protobuf_encoded(&encoded)
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let digest = sha256::Hash::hash(msg);
        let msg = secp256k1::Message::from_digest(digest.to_byte_array());
        let sig = SECP256K1.sign_ecdsa(&msg, &self.signing_key);
        sig.serialize_der().to_vec()
    }
}

/// Encode secp256k1 compressed pubkey as libp2p protobuf PublicKey.
///   message PublicKey { required KeyType Type = 1; required bytes Data = 2; }
pub fn encode_secp256k1_protobuf(compressed: &[u8; 33]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(37);
    buf.push(0x08); // field 1 tag (varint)
    buf.push(0x02); // KeyType::Secp256k1
    buf.push(0x12); // field 2 tag (length-delimited)
    buf.push(33);
    buf.extend_from_slice(compressed);
    buf
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, TypeHash)]
pub struct PeerConnectionId(usize);

impl PeerConnectionId {
    pub const fn new(index: usize, generation: u32) -> Self {
        Self(index | (generation as usize) << 32)
    }

    pub fn index(&self) -> usize {
        self.0 & 0xFFFFFFFF
    }

    pub fn generation(&self) -> u32 {
        (self.0 >> 32) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_secp256k1_pubkey_matches_keypair_peer_id() {
        // The factory's output must agree with the well-trodden path of
        // `Keypair::peer_id()` (which goes via the `Vec`-allocating
        // `encode_secp256k1_protobuf` + `from_protobuf_encoded`).
        let kp = Keypair::from_secret(&[7u8; 32]).unwrap();
        let from_kp = kp.peer_id();
        let from_pk = PeerId::from_secp256k1_pubkey(kp.public_key_compressed());
        assert_eq!(from_kp.as_bytes(), from_pk.as_bytes());
        assert_eq!(from_kp, from_pk);
    }

    #[test]
    fn from_secp256k1_pubkey_round_trips_pubkey_accessor() {
        let kp = Keypair::from_secret(&[42u8; 32]).unwrap();
        let pid = PeerId::from_secp256k1_pubkey(kp.public_key_compressed());
        // `pubkey()` returns the 33 compressed bytes embedded in the id.
        assert_eq!(pid.pubkey(), &kp.public_key_compressed()[..]);
    }

    #[test]
    fn the_node_key_is_created_once_and_reused() {
        let dir = tempfile::TempDir::new().unwrap();
        let first = Keypair::load_or_create(dir.path()).unwrap();
        let second = Keypair::load_or_create(dir.path()).unwrap();
        assert_eq!(first.peer_id(), second.peer_id());
        assert!(dir.path().join(Keypair::FILE).exists());
    }
}

/// Decode libp2p protobuf PublicKey. Returns (key_type, raw_key_bytes).
pub fn decode_protobuf_pubkey(data: &[u8]) -> Result<(u64, Vec<u8>), Error> {
    let mut pos = 0;
    let mut key_type = None;
    let mut key_data = None;

    while pos < data.len() {
        let tag = data[pos];
        pos += 1;
        let field = tag >> 3;
        let wire = tag & 0x07;

        match (field, wire) {
            // field 1, varint (KeyType)
            (1, 0) => {
                let (v, p) = decode_varint(data, pos)?;
                key_type = Some(v);
                pos = p;
            }
            // field 2, length-delimited (key bytes)
            (2, 2) => {
                let (len, p) = decode_varint(data, pos)?;
                let end = usize::try_from(len)
                    .ok()
                    .and_then(|len| len.checked_add(p))
                    .ok_or(Error::BadDer)?;
                key_data = Some(data.get(p..end).ok_or(Error::BadDer)?.to_vec());
                pos = end;
            }
            _ => return Err(Error::BadDer),
        }
    }

    Ok((key_type.ok_or(Error::BadDer)?, key_data.ok_or(Error::BadDer)?))
}
