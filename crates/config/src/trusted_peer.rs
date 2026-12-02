use std::net::{SocketAddr, ToSocketAddrs};

use serde::{Deserialize, Deserializer, de::Error};
use silver_common::Enr;

/// `dial_addr` replaces the ENR's address: a peer can advertise a public IP
/// yet be reached over a private network. The name resolves once, at load.
#[derive(Debug, Clone)]
pub struct TrustedPeer {
    pub enr: Enr,
    pub dial_addr: Option<SocketAddr>,
}

impl<'de> Deserialize<'de> for TrustedPeer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WithDialAddress {
            enr: String,
            dial_address: String,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Entry {
            Enr(String),
            WithDialAddress(WithDialAddress),
        }

        let (enr, dial_address) = match Entry::deserialize(deserializer)? {
            Entry::Enr(enr) => (enr, None),
            Entry::WithDialAddress(entry) => (entry.enr, Some(entry.dial_address)),
        };
        let enr = enr.parse().map_err(D::Error::custom)?;
        let dial_addr = dial_address
            .map(|address| {
                address
                    .to_socket_addrs()
                    .map_err(|error| format!("dial_address {address}: {error}"))?
                    .next()
                    .ok_or_else(|| format!("dial_address {address} resolves to no address"))
            })
            .transpose()
            .map_err(D::Error::custom)?;
        Ok(Self { enr, dial_addr })
    }
}
