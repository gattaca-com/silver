use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub use chain_config::{BootSource, ChainConfig, ChainOverrides};
pub use cluster_config::ClusterConfig;
pub use discovery_config::DiscoveryConfig;
pub use engine_config::EngineConfig;
pub use genesis::Genesis;
pub use network::Network;
pub use pbs_config::PbsConfig;
pub use peer_score_params::ScoreParams;
use serde::{Deserialize, Serialize};
pub use silver_common::cell_store::PartialColumnsMode;
use silver_common::{
    ATTESTATION_SUBNETS, DEFAULT_CONGESTION_DELAY_ROUNDS, DEFAULT_CONGESTION_DELAY_SCALE,
    DEFAULT_GOSSIP_BACKLOG_HIGH_MS, DEFAULT_GOSSIP_BACKLOG_LOW_MS,
    DEFAULT_GOSSIP_MAX_BYTES_PER_SECOND, Enr, Error, GossipTopic, Identify, Keypair,
    MAX_BLOBS_PER_BLOCK, PeerId, SAMPLES_PER_SLOT, SYNC_COMMITTEE_SUBNETS, StreamProtocol,
    rpc_rate_limit::DEFAULT_MAX_INBOUND_STREAMS_PER_SECOND,
};
pub use syncing_config::{PendingBounds, SyncingConfig};
pub use trusted_peer::{DialAddress, TrustedPeer};

mod chain_config;
mod cluster_config;
mod discovery_config;
mod engine_config;
mod genesis;
mod network;
mod pbs_config;
mod peer_score_params;
mod syncing_config;
mod trusted_peer;

const fn default_usize<const N: usize>() -> usize {
    N
}

const fn default_u8<const V: u8>() -> u8 {
    V
}

const fn default_u32<const V: u32>() -> u32 {
    V
}

const fn default_u64<const V: u64>() -> u64 {
    V
}

const fn default_bool<const V: bool>() -> bool {
    V
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncCommitteeSubnets {
    #[default]
    All,
    OnDemand,
}

impl SyncCommitteeSubnets {
    pub fn long_lived(self) -> u8 {
        match self {
            Self::All => (1 << SYNC_COMMITTEE_SUBNETS) - 1,
            Self::OnDemand => 0,
        }
    }
}

fn default_beacon_api_bind() -> Vec<String> {
    vec!["127.0.0.1:5051".into()]
}

fn default_supported_protocols() -> Vec<String> {
    vec![
        StreamProtocol::Identity.multiselect_string(),
        StreamProtocol::GossipSub.multiselect_string(),
        StreamProtocol::GossipSubV13.multiselect_string(),
        StreamProtocol::StatusV1.multiselect_string(),
        StreamProtocol::StatusV2.multiselect_string(),
        StreamProtocol::Ping.multiselect_string(),
        StreamProtocol::Goodbye.multiselect_string(),
        StreamProtocol::Metadata.multiselect_string(),
        StreamProtocol::BeaconBlocksByRange.multiselect_string(),
        StreamProtocol::DataColumnSidecarsByRange.multiselect_string(),
        StreamProtocol::BeaconBlocksByRoot.multiselect_string(),
        StreamProtocol::DataColumnSidecarsByRoot.multiselect_string(),
    ]
}

fn default_gossip_topics() -> Vec<String> {
    vec![
        GossipTopic::BeaconBlock.to_string(),
        GossipTopic::BeaconAggregateAndProof.to_string(),
        GossipTopic::VoluntaryExit.to_string(),
        GossipTopic::ProposerSlashing.to_string(),
        GossipTopic::AttesterSlashing.to_string(),
        GossipTopic::BlsToExecutionChange.to_string(),
        GossipTopic::SyncCommitteeContributionAndProof.to_string(),
    ]
}

const fn default_discovery_port() -> Option<u16> {
    Some(31133)
}

const fn default_quic_port() -> Option<u16> {
    Some(31123)
}

mod optional_address {
    use serde::{Deserialize, Deserializer, de::Error};

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 20]>, D::Error> {
        let Some(text) = Option::<String>::deserialize(deserializer)? else {
            return Ok(None);
        };
        let mut address = [0; 20];
        hex::decode_to_slice(text.strip_prefix("0x").unwrap_or(&text), &mut address)
            .map_err(|_| D::Error::custom(format!("{text} is not a 20-byte address")))?;
        Ok(Some(address))
    }
}

pub const MAX_SURROUND_EPOCHS: u8 = 16;

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct MetricsConfig {
    pub enabled: bool,
    pub bind: SocketAddr,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self { enabled: false, bind: ([127, 0, 0, 1], 5054).into() }
    }
}

#[derive(Debug, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub metrics: MetricsConfig,
    #[serde(default)]
    network: Network,
    #[serde(default)]
    external_ip_v4: Option<Ipv4Addr>,
    #[serde(default)]
    external_ip_v6: Option<Ipv6Addr>,
    #[serde(default = "default_discovery_port")]
    discovery_port: Option<u16>,
    #[serde(default = "default_quic_port")]
    quic_port: Option<u16>,
    // Floored at `SAMPLES_PER_SLOT` (8): silver custodies the full sample
    // set, so cgc < 8 is unsupported (see `custody_group_count`).
    #[serde(default = "default_u8::<8>")]
    data_column_custody_group_count: u8,
    #[serde(default = "default_u8::<2>")]
    attestation_subnet_count: u8,
    #[serde(default)]
    partial_columns: PartialColumnsMode,
    /// Round trips in a row a path's delay must stay over the congestion
    /// controller's threshold before its window steps down.
    #[serde(default = "default_u32::<DEFAULT_CONGESTION_DELAY_ROUNDS>")]
    congestion_delay_rounds: u32,
    /// Each such round trip after scales the window by the path's base delay
    /// over its smoothed delay. Off: it takes a fixed step off the window.
    #[serde(default = "default_bool::<DEFAULT_CONGESTION_DELAY_SCALE>")]
    congestion_delay_scale: bool,
    /// Follow each path's own part of the delay, separating the part common
    /// to the node's sending connections.
    #[serde(default)]
    congestion_delay_common: bool,
    /// A peer's send queue is behind once its oldest message has waited this
    /// long to be taken by the transport, in milliseconds.
    #[serde(default = "default_u64::<DEFAULT_GOSSIP_BACKLOG_HIGH_MS>")]
    gossip_backlog_high_ms: u64,
    /// The queue has caught up once no message has waited this long, in
    /// milliseconds. At most the high mark.
    #[serde(default = "default_u64::<DEFAULT_GOSSIP_BACKLOG_LOW_MS>")]
    gossip_backlog_low_ms: u64,
    #[serde(default)]
    sync_committee_subnets: SyncCommitteeSubnets,
    /// Full multiselect protocol strings.
    #[serde(default = "default_supported_protocols")]
    supported_protocols: Vec<String>,
    #[serde(default = "default_gossip_topics")]
    gossip_topics: Vec<String>,
    #[serde(default = "default_u64::<DEFAULT_GOSSIP_MAX_BYTES_PER_SECOND>")]
    gossip_max_bytes_per_second: u64,
    #[serde(default = "default_u64::<DEFAULT_MAX_INBOUND_STREAMS_PER_SECOND>")]
    max_inbound_streams_per_second: u64,
    #[serde(default)]
    chain_config: ChainOverrides,
    #[serde(default)]
    discovery_config: DiscoveryConfig,
    #[serde(default)]
    peer_score_params: ScoreParams,
    #[serde(default)]
    syncing: SyncingConfig,
    #[serde(default = "default_usize::<67108864>")] // 2 << 25
    incoming_gossip_tcache_size: usize,
    #[serde(default = "default_usize::<134217728>")] // 2 << 26
    outgoing_gossip_tcache_size: usize,
    /// Decompressed gossip SSZ. Parks handles too — see below, at tip volumes.
    #[serde(default = "default_usize::<67108864>")] // 2 << 25
    incoming_gossip_ssz_tcache_size: usize,
    /// Inbound RPC ring: block, column-sidecar and envelope chunks; the
    /// producer wraps when full. Beacon state parks its handles, so a block
    /// lapped while parked or staged is fetched again by root — symptom is
    /// `lapped in the tcache` in the beacon state log.
    ///
    /// Floor is the fetch window, `2 * BATCH` = 128 blocks (mainnet ~225 KB
    /// mean, ~476 KB max — see `crates/e2e/data/perf`). The rest is
    /// headroom for column traffic passing a parked block, which dominates
    /// and is why nothing asserts a static bound. Default is ~4× that
    /// floor.
    #[serde(default = "default_usize::<67108864>")] // 2 << 25
    incoming_rpc_tcache_size: usize,
    #[serde(default = "default_usize::<67108864>")] // 2 << 25
    outgoing_rpc_tcache_size: usize,
    /// Unset takes the network's default.
    #[serde(default)]
    data_storage_dir: Option<String>,
    #[serde(default)]
    engine_config: EngineConfig,
    /// Each entry is a TCP `addr:port` or a unix socket path; the API serves
    /// all of them at once. Loopback by default: the API has no authentication.
    #[serde(default = "default_beacon_api_bind")]
    beacon_api_bind: Vec<String>,
    /// `Host` names the API answers to. `localhost` and IP literals always
    /// pass, and `"*"` allows any name. A web page can point a name of its
    /// own at this node, so a name not listed here is refused.
    #[serde(default)]
    beacon_api_allowed_hosts: Vec<String>,
    /// Prysm holds a connection per in-flight request, and posts each sync
    /// committee message on its own: up to 512 at once in one slot.
    #[serde(default = "default_usize::<1024>")]
    beacon_api_max_connections: usize,
    /// Refreshed by any byte read or written, so a slow but progressing
    /// transfer never trips it.
    #[serde(default = "default_u64::<75>")]
    beacon_api_idle_timeout_secs: u64,
    /// The `X-Timeout-Ms` a proposal gives each builder it asks for a bid.
    #[serde(default = "default_u64::<600>")]
    builder_bid_timeout_ms: u64,
    /// How long into the slot a proposal asks builders, or the sidecar, for
    /// bids. The produced block waits for them. Unset asks as soon as the
    /// block is requested, as does a request that comes later than this.
    #[serde(default)]
    builder_bid_delay_ms: Option<u64>,
    /// Calls each builder's status endpoint shortly before a proposal its
    /// preferences were for, so the bid request finds a connection open.
    #[serde(default = "default_bool::<true>")]
    prewarm_builder_connections: bool,
    #[serde(default)]
    disable_weak_subjectivity_check: bool,
    /// Surround detection requires ~ 0.5GB of memory per epoch for 2.3M
    /// validators + another 0.5GB for the current epoch. Maximum is 16 epochs.
    /// Zero disables surround detection. Default is 1 epoch, i.e. ~ 1GB, when
    /// `attestation_subnet_count` or `gossip_topics` covers all 64 attestation
    /// subnets, and zero otherwise.
    #[serde(default)]
    surround_epochs: Option<u8>,
    #[serde(default)]
    trusted_peers: Vec<TrustedPeer>,
    #[serde(default)]
    cluster_config: Option<ClusterConfig>,
    #[serde(default, deserialize_with = "optional_address::deserialize")]
    suggested_fee_recipient: Option<[u8; 20]>,
    #[serde(default)]
    pbs: Option<PbsConfig>,
    #[serde(default)]
    tile_cores: Option<Vec<usize>>,
    #[serde(default)]
    background_core: Option<usize>,
}

impl Config {
    fn apply(&mut self, overrides: Overrides) {
        if let Some(network) = overrides.network {
            self.network = network;
        }
        if let Some(url) = overrides.execution_endpoint {
            self.engine_config.execution_endpoint = url;
        }
        if let Some(path) = overrides.jwt_secret {
            self.engine_config.jwt_secret = path;
        }
        self.engine_config.unsafe_no_el |= overrides.unsafe_no_el;
        if let Some(endpoint) = overrides.pbs_endpoint {
            match &mut self.pbs {
                Some(pbs) => pbs.endpoint = endpoint,
                None => self.pbs = Some(PbsConfig::new(endpoint)),
            }
        }
        if let Some(bind) = overrides.beacon_api_bind {
            self.beacon_api_bind = bind;
        }
    }
}

/// What the command line sets over the config file.
#[derive(Debug, Default)]
pub struct Overrides {
    pub network: Option<Network>,
    pub execution_endpoint: Option<String>,
    pub jwt_secret: Option<String>,
    pub unsafe_no_el: bool,
    pub pbs_endpoint: Option<String>,
    pub beacon_api_bind: Option<Vec<String>>,
}

impl Config {
    /// Every key is optional; an empty file is the mainnet node.
    pub fn load(file: Option<&str>, overrides: Overrides) -> Result<Self, Error> {
        let text = file.map(std::fs::read_to_string).transpose()?.unwrap_or_default();
        Self::from_toml(&text, overrides)
    }

    pub fn mainnet() -> Result<Self, Error> {
        Self::from_toml("", Overrides::default())
    }

    fn from_toml(text: &str, overrides: Overrides) -> Result<Self, Error> {
        let mut config: Self = toml::from_str(text)?;
        if config.gossip_max_bytes_per_second == 0 {
            return Err(Error::ConfigError("gossip_max_bytes_per_second must be positive".into()));
        }
        if config.gossip_backlog_high_ms == 0 ||
            config.gossip_backlog_low_ms > config.gossip_backlog_high_ms
        {
            return Err(Error::ConfigError(
                "gossip_backlog_high_ms must be positive and at least gossip_backlog_low_ms".into(),
            ));
        }
        if config.max_inbound_streams_per_second == 0 {
            return Err(Error::ConfigError(
                "max_inbound_streams_per_second must be positive".into(),
            ));
        }
        if let Some(cores) = &config.tile_cores {
            if cores.is_empty() {
                return Err(Error::ConfigError("tile_cores must list at least one core".into()));
            }
            if let Some(core) = cores
                .iter()
                .enumerate()
                .find_map(|(i, core)| cores[..i].contains(core).then_some(core))
            {
                return Err(Error::ConfigError(format!("tile_cores lists core {core} twice")));
            }
        }
        let params = &config.peer_score_params;
        if params.d_out > params.d_low || params.d_out > params.d / 2 {
            return Err(Error::ConfigError("d_out must not exceed d_low or d / 2".into()));
        }
        if let Some(surround_epochs) = config.surround_epochs &&
            surround_epochs > MAX_SURROUND_EPOCHS
        {
            return Err(Error::ConfigError(format!(
                "surround_epochs = {surround_epochs} exceeds the maximum of {MAX_SURROUND_EPOCHS}"
            )));
        }
        config.apply(overrides);
        Ok(config)
    }

    /// Reads a devnet's files, so resolve it once.
    pub fn chain(&self) -> Result<ChainConfig, Error> {
        let chain =
            ChainConfig::new(&self.network, &self.chain_config, self.data_storage_dir.as_deref())?;
        let spec = &chain.spec;
        silver_log::info!(
            network = %spec.network_name(),
            bootnodes = chain.bootstrap_enrs.len(),
            boot = ?chain.boot,
            data_dir = %chain.data_dir,
            attester_slashings_disabled_epoch = spec.attester_slashings_disabled_epoch,
            "resolved chain"
        );
        if let Some(network) = spec.misnamed_network() {
            silver_log::warn!(
                config_name = %spec.network_name(),
                genesis_fork_version = %hex::encode(spec.genesis_fork_version),
                network,
                "CONFIG_NAME disagrees with the network GENESIS_FORK_VERSION names"
            );
        }

        let max_blobs = spec.max_scheduled_blobs_per_block();
        if max_blobs > MAX_BLOBS_PER_BLOCK as u64 {
            return Err(Error::ConfigError(format!(
                "{} schedules {max_blobs} blobs per block; silver holds at most \
                 {MAX_BLOBS_PER_BLOCK} (raise MAX_BLOBS_PER_BLOCK)",
                spec.network_name()
            )));
        }
        let slot_ms = spec.slot_duration_ms();
        if self.builder_bid_delay_ms.is_some_and(|delay_ms| delay_ms >= slot_ms) {
            return Err(Error::ConfigError(format!(
                "builder_bid_delay_ms must be shorter than the {slot_ms} ms slot"
            )));
        }

        Ok(chain)
    }

    pub fn suggested_fee_recipient(&self) -> Option<[u8; 20]> {
        self.suggested_fee_recipient
    }

    pub fn pbs(&self) -> Option<&PbsConfig> {
        self.pbs.as_ref()
    }

    pub fn custody_group_count(&self) -> u64 {
        self.data_column_custody_group_count.max(SAMPLES_PER_SLOT) as u64
    }

    pub fn enr(
        &self,
        keypair: &Keypair,
        enr_fork_id: [u8; 16],
        custody_group_count: u64,
    ) -> Result<Enr, Error> {
        let mut builder = Enr::builder();
        // Remotes only replace a cached record on a strictly higher seq, and
        // the node key (= node_id) is stable across restarts — a constant
        // seed pins the network to whatever record it saw first, so record
        // changes (tcp, attnets) never propagate. Boot time is monotonic
        // across restarts; in-boot `set_*` bumps of +1 stay far below the
        // next boot's seed.
        let boot_seq =
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
        builder.seq(boot_seq);
        builder.eth2(enr_fork_id);
        builder.cgc(custody_group_count);

        if let Some(ip) = self.external_ip_v4 {
            builder.ip4(ip);
        }
        if let Some(ip) = self.external_ip_v6 {
            builder.ip6(ip);
        }
        if let Some(dp) = self.discovery_port {
            builder.udp4(dp).udp6(dp);
        }
        if let Some(qp) = self.quic_port {
            builder.quic4(qp).quic6(qp);
            // Not served: lighthouse's discovery predicate (v8.x
            // `start_query`) drops ENRs without a tcp port, so QUIC-only
            // nodes are never dialed by it. Its dialer tries the quic
            // address first, so advertising tcp gets us QUIC-dialed.
            builder.tcp4(qp).tcp6(qp);
        }
        Ok(builder.build(keypair.secret_key())?)
    }

    pub fn supported_protocols(&self) -> Result<Vec<StreamProtocol>, Error> {
        self.supported_protocols
            .iter()
            .map(String::as_str)
            .map(StreamProtocol::from_multiselect_str)
            .map(|opt| opt.ok_or(Error::InvalidStreamProtocol))
            .collect()
    }

    pub fn gossip_topics(&self) -> Result<Vec<GossipTopic>, Error> {
        self.gossip_topics.iter().map(|t| GossipTopic::try_from(t.as_str())).collect()
    }

    #[allow(clippy::field_reassign_with_default)]
    pub fn identify(&self, keypair: &Keypair) -> Result<Identify, Error> {
        let mut identify = Identify::default();
        identify.peer_id = Some(PeerId::from_secp256k1_pubkey(keypair.public_key_compressed()));
        identify.public_key = *keypair.public_key_compressed();
        for protocol in self.supported_protocols()? {
            identify.protocols |= 1 << protocol.ordinal();
        }
        if let Some(v4) = self.external_ip_v4 &&
            let Some(qp) = self.quic_port
        {
            identify.udp_ipv4 = Some(SocketAddr::V4(SocketAddrV4::new(v4, qp)));
        }
        if let Some(v6) = self.external_ip_v6 &&
            let Some(qp) = self.quic_port
        {
            identify.udp_ipv6 = Some(SocketAddr::V6(SocketAddrV6::new(v6, qp, 0, 0)));
        }
        Ok(identify)
    }

    pub fn discovery_config(&self) -> DiscoveryConfig {
        self.discovery_config.clone()
    }

    pub fn max_connections(&self) -> usize {
        self.peer_score_params.max_connections()
    }

    pub fn target_dialled_peers(&self) -> usize {
        self.peer_score_params.target_dialled_peers
    }

    pub fn gossip_max_bytes_per_second(&self) -> u64 {
        self.gossip_max_bytes_per_second
    }

    pub fn max_inbound_streams_per_second(&self) -> u64 {
        self.max_inbound_streams_per_second
    }

    pub fn peer_score_params(&self) -> ScoreParams {
        self.peer_score_params.clone()
    }

    pub fn syncing_config(&self) -> SyncingConfig {
        self.syncing.clone()
    }

    pub fn discovery_bind_addr(&self) -> Option<SocketAddr> {
        self.discovery_port.map(|port| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))
    }

    pub fn p2p_bind_addr(&self) -> Option<SocketAddr> {
        self.quic_port.map(|port| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))
    }

    pub fn incoming_gossip_tcache_size(&self) -> usize {
        self.incoming_gossip_tcache_size
    }

    pub fn outgoing_gossip_tcache_size(&self) -> usize {
        self.outgoing_gossip_tcache_size
    }

    pub fn incoming_gossip_ssz_tcache_size(&self) -> usize {
        self.incoming_gossip_ssz_tcache_size
    }

    pub fn incoming_rpc_tcache_size(&self) -> usize {
        self.incoming_rpc_tcache_size
    }

    pub fn outgoing_rpc_tcache_size(&self) -> usize {
        self.outgoing_rpc_tcache_size
    }

    pub fn engine_config(&self) -> EngineConfig {
        self.engine_config.clone()
    }

    pub fn log_warnings(&self) {
        if self.surround_epochs.is_some_and(|epochs| epochs > 0) &&
            !self.subscribes_all_attestation_subnets()
        {
            silver_log::warn!(
                surround_epochs = self.surround_epochs,
                "surround detection without all 64 attestation subnets is unreliable"
            );
        }
    }

    pub fn tile_cores(&self) -> Option<&[usize]> {
        self.tile_cores.as_deref()
    }

    pub fn background_core(&self) -> Option<usize> {
        self.background_core
    }

    pub fn beacon_api_bind(&self) -> &[String] {
        &self.beacon_api_bind
    }

    pub fn beacon_api_allowed_hosts(&self) -> &[String] {
        &self.beacon_api_allowed_hosts
    }

    pub fn beacon_api_max_connections(&self) -> usize {
        self.beacon_api_max_connections
    }

    pub fn beacon_api_idle_timeout(&self) -> Duration {
        Duration::from_secs(self.beacon_api_idle_timeout_secs)
    }

    pub fn builder_bid_timeout(&self) -> Duration {
        Duration::from_millis(self.builder_bid_timeout_ms)
    }

    pub fn builder_bid_delay(&self) -> Option<Duration> {
        self.builder_bid_delay_ms.map(Duration::from_millis)
    }

    pub fn prewarm_builder_connections(&self) -> bool {
        self.prewarm_builder_connections
    }

    pub fn disable_weak_subjectivity_check(&self) -> bool {
        self.disable_weak_subjectivity_check
    }

    pub fn surround_epochs(&self) -> u8 {
        self.surround_epochs.unwrap_or(u8::from(self.subscribes_all_attestation_subnets()))
    }

    fn subscribes_all_attestation_subnets(&self) -> bool {
        if usize::from(self.attestation_subnet_count) >= ATTESTATION_SUBNETS {
            return true;
        }
        let topics =
            self.gossip_topics.iter().filter_map(|t| GossipTopic::try_from(t.as_str()).ok());
        let subnets = topics.fold(0u64, |subnets, topic| match topic {
            GossipTopic::BeaconAttestation(subnet) => subnets | 1 << subnet,
            _ => subnets,
        });
        subnets == u64::MAX
    }

    pub fn attestation_subnet_count(&self) -> u8 {
        self.attestation_subnet_count
    }

    pub fn partial_columns(&self) -> PartialColumnsMode {
        self.partial_columns
    }

    pub fn congestion_delay_rounds(&self) -> u32 {
        self.congestion_delay_rounds
    }

    pub fn congestion_delay_scale(&self) -> bool {
        self.congestion_delay_scale
    }

    pub fn congestion_delay_common(&self) -> bool {
        self.congestion_delay_common
    }

    pub fn gossip_backlog_high(&self) -> Duration {
        Duration::from_millis(self.gossip_backlog_high_ms)
    }

    pub fn gossip_backlog_low(&self) -> Duration {
        Duration::from_millis(self.gossip_backlog_low_ms)
    }

    pub fn sync_committee_subnets(&self) -> SyncCommitteeSubnets {
        self.sync_committee_subnets
    }

    pub fn trusted_peers(&self) -> &[TrustedPeer] {
        &self.trusted_peers
    }

    pub fn cluster_config(&self) -> Option<&ClusterConfig> {
        self.cluster_config.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, ops::Range, path::Path};

    use silver_log::counts;
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn default_dir() {
        println!("{}", Config::mainnet().unwrap().chain().unwrap().data_dir);
    }

    #[test]
    fn minimal_toml_populates_defaults() {
        // The lists fall back to their defaults (else a file config silently
        // advertises zero protocols/topics).
        let cfg = Config::from_toml("", Overrides::default()).unwrap();
        assert_eq!(cfg.supported_protocols().unwrap().len(), 12);
        assert!(cfg.supported_protocols().unwrap().contains(&StreamProtocol::GossipSubV13));
        assert_eq!(cfg.gossip_topics().unwrap().len(), 7);
        assert!(!cfg.metrics.enabled);
        assert_eq!(cfg.metrics.bind.to_string(), "127.0.0.1:5054");
        assert_eq!(cfg.beacon_api_bind(), ["127.0.0.1:5051"]);
        assert!(cfg.beacon_api_allowed_hosts().is_empty());
        assert_eq!(cfg.beacon_api_max_connections(), 1024);
        assert_eq!(cfg.beacon_api_idle_timeout(), Duration::from_secs(75));
        assert!(cfg.prewarm_builder_connections());
        assert_eq!(cfg.builder_bid_delay(), None);
        assert_eq!(cfg.partial_columns(), PartialColumnsMode::Off);
        assert_eq!(cfg.gossip_max_bytes_per_second(), 50_000_000);
        assert_eq!(cfg.max_inbound_streams_per_second(), 50);
        assert_eq!(cfg.surround_epochs(), 0);
    }

    #[test]
    fn peer_score_params_allow_a_single_override() {
        let toml = "[peer_score_params]\ntarget_peers = 200";
        let params = Config::from_toml(toml, Overrides::default()).unwrap().peer_score_params();
        let defaults = ScoreParams::default();

        assert_eq!(params.target_peers, 200);
        assert_eq!(params.graylist_threshold, defaults.graylist_threshold);
        assert_eq!(params.heartbeat_interval, defaults.heartbeat_interval);
        assert_eq!(params.d_out, defaults.d_out);
    }

    #[test]
    fn surround_detection_defaults_on_only_with_all_attestation_subnets() {
        let config = |toml: &str| Config::from_toml(toml, Overrides::default()).unwrap();

        assert_eq!(config("attestation_subnet_count = 63").surround_epochs(), 0);
        assert_eq!(config("attestation_subnet_count = 64").surround_epochs(), 1);
        let listed = |subnets: Range<u64>| {
            let topics: Vec<_> = subnets.map(|s| format!("\"beacon_attestation_{s}\"")).collect();
            config(&format!("gossip_topics = [{}]", topics.join(", "))).surround_epochs()
        };
        assert_eq!(listed(0..64), 1);
        assert_eq!(listed(1..64), 0);
        let explicit = "surround_epochs = 0\nattestation_subnet_count = 64";
        assert_eq!(config(explicit).surround_epochs(), 0);
    }

    /// Counts the warning's callsite in a per-process log counters file, as
    /// `silver_log`'s own test does.
    #[test]
    fn surround_detection_warns_only_without_all_attestation_subnets() {
        let app = format!("silver-config-test-{}", std::process::id());
        counts::enable(&app).unwrap();
        let names = counts::LogName::read(&counts::names_path(&app)).unwrap();
        let site = names
            .iter()
            .position(|n| n.file == file!() && n.template.starts_with("surround detection"))
            .unwrap();
        let warnings = || {
            let counters = fs::read(counts::counters_path(&app)).unwrap();
            u64::from_le_bytes(counters[site * 8..site * 8 + 8].try_into().unwrap())
        };

        for (toml, warns) in [
            ("surround_epochs = 1\nattestation_subnet_count = 63", true),
            ("surround_epochs = 1\nattestation_subnet_count = 64", false),
            ("surround_epochs = 0\nattestation_subnet_count = 2", false),
            ("attestation_subnet_count = 2", false),
        ] {
            let before = warnings();
            Config::from_toml(toml, Overrides::default()).unwrap().log_warnings();
            assert_eq!(warnings() - before, u64::from(warns), "{toml}");
        }
        let explicit = "surround_epochs = 3\nattestation_subnet_count = 2";
        assert_eq!(Config::from_toml(explicit, Overrides::default()).unwrap().surround_epochs(), 3);

        let counters = counts::counters_path(&app);
        fs::remove_dir_all(counters.ancestors().find(|dir| dir.ends_with(&app)).unwrap()).unwrap();
    }

    #[test]
    fn surround_epochs_are_capped() {
        let config = |surround_epochs: u8| {
            let toml =
                format!("surround_epochs = {surround_epochs}\nattestation_subnet_count = 64");
            Config::from_toml(&toml, Overrides::default())
        };

        assert_eq!(config(MAX_SURROUND_EPOCHS).unwrap().surround_epochs(), MAX_SURROUND_EPOCHS);
        assert_eq!(config(0).unwrap().surround_epochs(), 0);
        assert!(config(MAX_SURROUND_EPOCHS + 1).is_err());
    }

    #[test]
    fn backlog_marks_are_configurable_and_ordered() {
        let mainnet = Config::mainnet().unwrap();
        assert_eq!(
            (mainnet.gossip_backlog_high(), mainnet.gossip_backlog_low()),
            (Duration::from_millis(100), Duration::from_millis(25)),
        );
        let text = "gossip_backlog_high_ms = 250\ngossip_backlog_low_ms = 50";
        let cfg = Config::from_toml(text, Overrides::default()).unwrap();
        assert_eq!(
            (cfg.gossip_backlog_high(), cfg.gossip_backlog_low()),
            (Duration::from_millis(250), Duration::from_millis(50)),
        );
        for text in ["gossip_backlog_high_ms = 0", "gossip_backlog_low_ms = 101"] {
            assert!(Config::from_toml(text, Overrides::default()).is_err(), "{text}");
        }
    }

    #[test]
    fn gossip_byte_rate_is_configurable_and_positive() {
        let cfg =
            Config::from_toml("gossip_max_bytes_per_second = 25_000_000", Overrides::default())
                .unwrap();
        assert_eq!(cfg.gossip_max_bytes_per_second(), 25_000_000);
        for value in ["0", "-1", "1.5", "\"10000000\""] {
            assert!(
                Config::from_toml(
                    &format!("gossip_max_bytes_per_second = {value}"),
                    Overrides::default()
                )
                .is_err()
            );
        }
    }

    #[test]
    fn inbound_stream_rate_is_configurable_and_positive() {
        let cfg =
            Config::from_toml("max_inbound_streams_per_second = 50", Overrides::default()).unwrap();
        assert_eq!(cfg.max_inbound_streams_per_second(), 50);
        assert!(
            Config::from_toml("max_inbound_streams_per_second = 0", Overrides::default()).is_err()
        );
    }

    #[test]
    fn builder_bid_delay_is_within_the_slot() {
        let chain = |delay_ms: u64| {
            let toml = format!("builder_bid_delay_ms = {delay_ms}");
            let cfg = Config::from_toml(&toml, Overrides::default()).unwrap();
            assert_eq!(cfg.builder_bid_delay(), Some(Duration::from_millis(delay_ms)));
            cfg.chain()
        };
        assert!(chain(500).is_ok());
        assert!(chain(12_000).is_err());
    }

    #[test]
    fn pbs_table_and_flag_set_the_endpoint() {
        assert!(Config::from_toml("", Overrides::default()).unwrap().pbs().is_none());

        let toml = "[pbs]\nendpoint = \"http://cb:18550\"\nget_header_timeout_ms = 900\n\
                    submit_blinded_block_timeout_ms = 4500\n";
        let cfg = Config::from_toml(toml, Overrides::default()).unwrap();
        let pbs = cfg.pbs().unwrap();
        assert_eq!(pbs.endpoint, "http://cb:18550");
        assert_eq!(pbs.get_header_timeout(), Duration::from_millis(900));
        assert_eq!(pbs.submit_blinded_block_timeout(), Duration::from_millis(4500));

        let flag = Overrides { pbs_endpoint: Some("http://flag:1".into()), ..Overrides::default() };
        let cfg = Config::from_toml(toml, flag).unwrap();
        assert_eq!(cfg.pbs().unwrap().endpoint, "http://flag:1");
        assert_eq!(cfg.pbs().unwrap().get_header_timeout(), Duration::from_millis(900));

        let flag = Overrides { pbs_endpoint: Some("http://flag:1".into()), ..Overrides::default() };
        let cfg = Config::from_toml("", flag).unwrap();
        assert_eq!(cfg.pbs().unwrap().get_header_timeout(), Duration::from_millis(1200));
        assert_eq!(cfg.pbs().unwrap().submit_blinded_block_timeout(), Duration::from_millis(5000));
    }

    #[test]
    fn beacon_api_bind_flag_overrides_the_file() {
        let toml = "beacon_api_bind = [\"127.0.0.1:6000\"]\n";
        let flag = Overrides {
            beacon_api_bind: Some(vec!["0.0.0.0:5051".into()]),
            ..Overrides::default()
        };
        assert_eq!(Config::from_toml(toml, flag).unwrap().beacon_api_bind(), ["0.0.0.0:5051"]);
    }

    #[test]
    fn partial_columns_modes_are_validated() {
        let cfg =
            Config::from_toml("partial_columns = \"send_only\"", Overrides::default()).unwrap();
        assert_eq!(cfg.partial_columns(), PartialColumnsMode::SendOnly);
        let cfg = Config::from_toml("partial_columns = \"enabled\"", Overrides::default()).unwrap();
        assert_eq!(cfg.partial_columns(), PartialColumnsMode::Enabled);
    }

    /// A devnet copying mainnet's `CONFIG_NAME` still runs — `from_file`
    /// warns about the contradiction rather than rejecting the file, since
    /// only the operator can say which half is the typo.
    #[test]
    fn a_config_name_contradicting_its_fork_version_still_loads() {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "config.yaml",
            "CONFIG_NAME: mainnet\nGENESIS_FORK_VERSION: 0x10000910\n",
        );
        std::fs::write(dir.path().join("genesis.ssz"), [0u8; 64]).unwrap();

        let devnet = Network::Devnet(dir.path().to_owned());
        let cfg = Config::load(None, Overrides { network: Some(devnet), ..Overrides::default() })
            .unwrap();

        let spec = cfg.chain().unwrap().spec;
        assert_eq!(spec.misnamed_network(), Some("hoodi"));
        assert_eq!(spec.network_name(), "mainnet");
    }

    #[test]
    fn beacon_api_bind_toml_array_keeps_every_entry() {
        let toml_str = r#"
            beacon_api_bind = ["0.0.0.0:5051", "127.0.0.1:5052", "/run/silver/beacon.sock"]
        "#;
        let cfg = Config::from_toml(toml_str, Overrides::default()).unwrap();
        assert_eq!(cfg.beacon_api_bind(), [
            "0.0.0.0:5051",
            "127.0.0.1:5052",
            "/run/silver/beacon.sock"
        ]);
    }

    /// discv5 peers silently drop records over 300 bytes — an oversized ENR
    /// makes the node invisible to discovery, not degraded.
    #[test]
    fn production_enr_fits_discv5_record_cap() {
        let key = Keypair::from_secret(&[1u8; 32]).unwrap();
        let toml = "external_ip_v4 = \"203.0.113.7\"\ndiscovery_port = 9000\nquic_port = 9001\n";
        let cfg = Config::from_toml(toml, Overrides::default()).unwrap();
        let mut enr = cfg.enr(&key, [0; 16], cfg.custody_group_count()).unwrap();
        enr.set_attnets([0xff; 8], key.secret_key()).unwrap();
        enr.set_syncnets(SyncCommitteeSubnets::All.long_lived(), key.secret_key()).unwrap();
        // Unpadded base64: 4 chars per 3 bytes.
        let bytes = enr.size();
        assert!(bytes <= 300, "ENR is {bytes} bytes, discv5 caps records at 300");
    }

    /// A `[u8; 32]` root and a `u64` genesis time at the head of an anchor
    /// state, which is all `Genesis` reads.
    fn write_anchor(dir: &std::path::Path, genesis_unix_secs: u64, gvr: [u8; 32]) -> String {
        let path = dir.join("anchor.ssz");
        let mut bytes = genesis_unix_secs.to_le_bytes().to_vec();
        bytes.extend_from_slice(&gvr);
        bytes.extend_from_slice(&[0u8; 64]);
        std::fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().to_owned()
    }

    fn write_file(dir: &std::path::Path, name: &str, body: &str) -> String {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        path.to_str().unwrap().to_owned()
    }

    /// The whole in-enclave contract: a config naming only the two files a
    /// network publishes resolves to the same digest a hand-written one
    /// spells out.
    #[test]
    fn spec_file_and_anchor_resolve_the_digest_and_genesis() {
        let dir = TempDir::new().unwrap();
        let gvr = [7u8; 32];
        let genesis = 1_600_000_000;
        let anchor = write_anchor(dir.path(), genesis, gvr);
        std::fs::copy(&anchor, dir.path().join("genesis.ssz")).unwrap();
        write_file(
            dir.path(),
            "config.yaml",
            "CONFIG_NAME: kurtosis\n\
             GENESIS_FORK_VERSION: 0x10000038\n\
             FULU_FORK_VERSION: 0x70000038\n\
             FULU_FORK_EPOCH: 0\n\
             ELECTRA_FORK_EPOCH: 0\n\
             MAX_BLOBS_PER_BLOCK_ELECTRA: 9\n\
             SECONDS_PER_SLOT: 12\n\
             GLOAS_FORK_EPOCH: 18446744073709551615\n",
        );
        let config_file = write_file(
            dir.path(),
            "silver.toml",
            &format!(
                "network = \"{}\"\n\
                 [chain_config]\n\
                 checkpoint_file = \"{anchor}\"\n",
                dir.path().display()
            ),
        );

        let cfg = Config::load(Some(&config_file), Overrides::default()).unwrap();
        let chain = cfg.chain().unwrap();
        assert_eq!(chain.spec.network_name(), "kurtosis", "the spec came from the YAML");
        assert_eq!(chain.spec.fulu_fork_version, [0x70, 0x00, 0x00, 0x38]);

        let state_genesis = Genesis::from_state_file(Path::new(&anchor)).unwrap();
        assert_eq!(state_genesis.unix_secs, genesis);
        let epoch = chain.wall_epoch(&state_genesis);
        assert_eq!(
            chain.fork_digest(&state_genesis).unwrap(),
            chain.spec.fork_digest_at(epoch, &gvr)
        );
    }

    /// silver has no pre-Fulu state transition, and an unstated
    /// FULU_FORK_EPOCH silently inherits mainnet's — which is how a
    /// Fulu-from-genesis devnet reads as Electra and derives a digest no peer
    /// gossips on.
    #[test]
    fn spec_reading_earlier_than_fulu_is_refused() {
        let dir = TempDir::new().unwrap();
        // A genesis an hour ago, like a devnet's: the wall epoch is then far
        // below mainnet's fulu_fork_epoch, which is the default in force here.
        let recent = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() - 3600;
        let anchor = write_anchor(dir.path(), recent, [7u8; 32]);
        std::fs::copy(&anchor, dir.path().join("genesis.ssz")).unwrap();
        write_file(
            dir.path(),
            "config.yaml",
            "FULU_FORK_VERSION: 0x70000038\nELECTRA_FORK_EPOCH: 0\n",
        );
        let config_file = write_file(
            dir.path(),
            "silver.toml",
            &format!(
                "network = \"{}\"\n\
                 [chain_config]\n\
                 checkpoint_file = \"{anchor}\"\n",
                dir.path().display()
            ),
        );

        let cfg = Config::load(Some(&config_file), Overrides::default()).unwrap();
        let genesis = Genesis::from_state_file(Path::new(&anchor)).unwrap();
        let err = cfg.chain().unwrap().fork_digest(&genesis).unwrap_err();
        let text = format!("{err}");
        assert!(text.contains("FULU_FORK_EPOCH"), "error should name the key: {text}");
    }

    #[test]
    fn mainnet_blob_schedule_fits_the_block_capacity() {
        let max_blobs = Network::Mainnet.spec().unwrap().max_scheduled_blobs_per_block();
        assert!(max_blobs <= MAX_BLOBS_PER_BLOCK as u64, "{max_blobs} > {MAX_BLOBS_PER_BLOCK}");
    }

    #[test]
    fn blob_schedule_past_the_block_capacity_is_refused() {
        let dir = TempDir::new().unwrap();
        let too_many = MAX_BLOBS_PER_BLOCK + 1;
        write_file(
            dir.path(),
            "config.yaml",
            &format!("BLOB_SCHEDULE:\n  - EPOCH: 0\n    MAX_BLOBS_PER_BLOCK: {too_many}\n"),
        );
        let mut genesis = vec![0u8; 8];
        genesis.extend_from_slice(&[0xab; 32]);
        std::fs::write(dir.path().join("genesis.ssz"), genesis).unwrap();

        let devnet = Network::Devnet(dir.path().to_owned());
        let cfg = Config::load(None, Overrides { network: Some(devnet), ..Overrides::default() })
            .unwrap();
        let err = cfg.chain().unwrap_err();
        assert!(format!("{err}").contains(&format!("schedules {too_many} blobs")), "{err}");
    }

    #[test]
    fn network_names_the_chain() {
        let named = "network = \"hoodi\"\n";
        let chain = Config::from_toml(named, Overrides::default()).unwrap().chain().unwrap();
        assert_eq!(chain.spec.network_name(), "hoodi");
        assert!(chain.data_dir.ends_with("/hoodi"));
        assert!(!chain.bootstrap_enrs.is_empty());

        let overridden = "network = \"hoodi\"\n[chain_config]\nbootstrap_enrs = []\n";
        let chain = Config::from_toml(overridden, Overrides::default()).unwrap().chain().unwrap();
        assert_eq!(chain.spec.network_name(), "hoodi");
        assert!(chain.bootstrap_enrs.is_empty());
        assert!(matches!(&chain.boot, BootSource::Providers(urls) if !urls.is_empty()));
    }

    #[test]
    fn attester_slashings_are_disabled_unless_allowed() {
        for (allowed, epoch) in [("", 148_672), ("allow_attester_slashings = true", u64::MAX)] {
            let toml = format!("network = \"hoodi\"\n[chain_config]\n{allowed}\n");
            let chain = Config::from_toml(&toml, Overrides::default()).unwrap().chain().unwrap();
            assert_eq!(chain.spec.attester_slashings_disabled_epoch, epoch, "{allowed}");
        }
    }

    /// A devnet gets nothing of mainnet's, not even as a default.
    #[test]
    fn devnet_dir_supplies_the_chain() {
        let dir = TempDir::new().unwrap();
        write_file(
            dir.path(),
            "config.yaml",
            "GENESIS_FORK_VERSION: 0x10000038\nSECONDS_PER_SLOT: 6\n",
        );
        let enr = Network::Mainnet.bootnodes().unwrap()[0].to_base64();
        write_file(dir.path(), "bootstrap_nodes.yaml", &format!("- \"{enr}\"\n"));
        let mut genesis = 1_700_000_000u64.to_le_bytes().to_vec();
        genesis.extend_from_slice(&[0xab; 32]);
        std::fs::write(dir.path().join("genesis.ssz"), genesis).unwrap();

        let cfg = Config::load(None, Overrides {
            network: Some(Network::Devnet(dir.path().to_owned())),
            ..Overrides::default()
        })
        .unwrap();
        let chain = cfg.chain().unwrap();
        assert_eq!(chain.spec.seconds_per_slot(), 6);
        assert_eq!(chain.bootstrap_enrs.len(), 1);
        assert_eq!(chain.boot, BootSource::Genesis(dir.path().join("genesis.ssz")));
        assert!(
            chain.data_dir.ends_with("/devnet-abababab-1700000000"),
            "named after the genesis root and time"
        );
    }
}
