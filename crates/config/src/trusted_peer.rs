use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

use serde::{Deserialize, Deserializer, de::Error};
use silver_common::Enr;

#[derive(Debug, Clone)]
pub struct TrustedPeer {
    pub enr: Enr,
    pub dial_address: Option<DialAddress>,
}

impl TrustedPeer {
    pub fn ip(&self) -> Option<IpAddr> {
        let advertised = || self.enr.ip4().map(IpAddr::from).or(self.enr.ip6().map(IpAddr::from));
        self.dial_address.as_ref().map(|dial| dial.addr.ip()).or_else(advertised)
    }
}

/// Replaces the ENR's address: a peer can advertise a public IP yet be
/// reached over a private network. `addr` is `host` as resolved at load.
/// IPv4 only, as the runtime re-resolution answers only `A` records.
#[derive(Debug, Clone)]
pub struct DialAddress {
    pub host: String,
    pub addr: SocketAddr,
}

impl DialAddress {
    fn resolve(address: &str) -> Result<Self, String> {
        let error = |reason: &str| format!("dial_address {address}: {reason}");
        let (host, _) = address.rsplit_once(':').ok_or_else(|| error("expected host:port"))?;
        let addr = address
            .to_socket_addrs()
            .map_err(|io| error(&io.to_string()))?
            .find(SocketAddr::is_ipv4)
            .ok_or_else(|| error("resolves to no IPv4 address"))?;
        Ok(Self { host: host.to_owned(), addr })
    }
}

impl<'de> Deserialize<'de> for TrustedPeer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged, deny_unknown_fields)]
        enum Entry {
            Enr(String),
            WithDialAddress { enr: String, dial_address: String },
        }

        let (enr, dial_address) = match Entry::deserialize(deserializer)? {
            Entry::Enr(enr) => (enr, None),
            Entry::WithDialAddress { enr, dial_address } => (enr, Some(dial_address)),
        };
        let enr = enr.parse().map_err(D::Error::custom)?;
        let dial_address = dial_address
            .map(|address| DialAddress::resolve(&address))
            .transpose()
            .map_err(D::Error::custom)?;
        Ok(Self { enr, dial_address })
    }
}
