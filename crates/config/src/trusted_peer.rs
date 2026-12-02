use std::net::{SocketAddr, ToSocketAddrs};

use serde::{Deserialize, Deserializer, de::Error};
use silver_common::Enr;

#[derive(Debug, Clone)]
pub struct TrustedPeer {
    pub enr: Enr,
    pub dial_address: Option<DialAddress>,
}

/// Replaces the ENR's address: a peer can advertise a public IP yet be
/// reached over a private network. `addr` is `host` as resolved at load.
#[derive(Debug, Clone)]
pub struct DialAddress {
    pub host: String,
    pub addr: SocketAddr,
}

impl DialAddress {
    fn resolve(address: &str) -> Result<Self, String> {
        let (host, port) = address
            .rsplit_once(':')
            .and_then(|(host, port)| Some((host, port.parse::<u16>().ok()?)))
            .ok_or_else(|| format!("dial_address {address}: expected host:port"))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let addr = (host, port)
            .to_socket_addrs()
            .map_err(|error| format!("dial_address {address}: {error}"))?
            .next()
            .ok_or_else(|| format!("dial_address {address} resolves to no address"))?;
        Ok(Self { host: host.to_owned(), addr })
    }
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
        let dial_address = dial_address
            .map(|address| DialAddress::resolve(&address))
            .transpose()
            .map_err(D::Error::custom)?;
        Ok(Self { enr, dial_address })
    }
}
