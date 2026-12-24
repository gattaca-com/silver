use silver_beacon_state_data::{B256, bls::PublicKey};

/// A vote valid but for its signature.
pub struct Unverified<V> {
    pub vote: V,
    pub pubkey: PublicKey,
    pub signing_root: B256,
    pub signature: [u8; 96],
}

impl<V> Unverified<V> {
    pub fn map<W>(self, kind: impl FnOnce(V) -> W) -> Unverified<W> {
        let Self { vote, pubkey, signing_root, signature } = self;
        Unverified { vote: kind(vote), pubkey, signing_root, signature }
    }
}
