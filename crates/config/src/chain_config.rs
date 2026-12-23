use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::Deserialize;
use silver_chain_spec::{ForkName, SpecConfig};
use silver_common::{Enr, Error, NodeChain, SLOTS_PER_EPOCH};
use silver_preset::PRESET_BASE;

use crate::{Genesis, Network};

/// The `[chain_config]` keys a config file may set. Unset ones take the
/// network's.
#[derive(Debug, Default, Deserialize)]
pub struct ChainOverrides {
    prepare_payload_lookahead_millis: Option<u64>,
    checkpoint_file: Option<String>,
    checkpoint_pubkeys_file: Option<String>,
    checkpoint_sync_urls: Option<Vec<String>>,
    bootstrap_enrs: Option<Vec<Enr>>,
    #[serde(default)]
    allow_attester_slashings: bool,
}

/// Where the node takes the state it boots on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootSource {
    /// `checkpoint_file`, booted from on every start.
    File { ssz: PathBuf, pubkeys: Option<PathBuf> },
    /// A devnet's `genesis.ssz`, booted from until a checkpoint is persisted.
    Genesis(PathBuf),
    /// The persisted checkpoint, downloaded from these Beacon API bases (e.g.
    /// checkpointz instances) when missing or far behind.
    Providers(Vec<String>),
}

#[derive(Clone, Debug)]
pub struct ChainConfig {
    pub prepare_payload_lookahead_millis: u64,
    pub boot: BootSource,
    pub bootstrap_enrs: Vec<Enr>,
    pub spec: SpecConfig,
    pub genesis_validators_root: [u8; 32],
    /// Known for a devnet only, from its `genesis.ssz`.
    pub genesis_unix_secs: Option<u64>,
    pub data_dir: String,
}

impl ChainConfig {
    /// An unset `data_dir` defaults to one per network.
    pub fn new(
        network: &Network,
        overrides: &ChainOverrides,
        data_dir: Option<&str>,
    ) -> Result<Self, Error> {
        let bootstrap_enrs = match &overrides.bootstrap_enrs {
            Some(enrs) => enrs.clone(),
            None => network.bootnodes()?,
        };
        let boot = match (&overrides.checkpoint_file, &overrides.checkpoint_sync_urls) {
            (Some(ssz), _) => BootSource::File {
                ssz: ssz.into(),
                pubkeys: overrides.checkpoint_pubkeys_file.as_ref().map(PathBuf::from),
            },
            (None, Some(urls)) => BootSource::Providers(urls.clone()),
            (None, None) => network.boot_source()?,
        };
        let mut spec = network.spec()?;
        if overrides.allow_attester_slashings {
            spec.attester_slashings_disabled_epoch = u64::MAX;
        }
        let genesis_validators_root = network.genesis_validators_root()?;
        let genesis_unix_secs = network.devnet_genesis()?.map(|genesis| genesis.unix_secs);
        let data_dir = match data_dir {
            Some(dir) => dir.to_owned(),
            None => default_data_dir(&network.data_dir_name(
                &spec,
                &genesis_validators_root,
                genesis_unix_secs,
            )),
        };
        Ok(Self {
            prepare_payload_lookahead_millis: overrides
                .prepare_payload_lookahead_millis
                .unwrap_or(4000),
            boot,
            bootstrap_enrs,
            spec,
            genesis_validators_root,
            genesis_unix_secs,
            data_dir,
        })
    }

    /// Zero before genesis.
    pub fn wall_epoch(&self, genesis: &Genesis) -> u64 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let since_genesis = now.as_millis().saturating_sub(genesis.unix_secs as u128 * 1000);
        (since_genesis / self.slot_duration().as_millis()) as u64 / SLOTS_PER_EPOCH
    }

    /// Refuses a spec that puts the wall epoch earlier than Fulu.
    pub fn fork_digest(&self, genesis: &Genesis) -> Result<[u8; 4], Error> {
        let epoch = self.wall_epoch(genesis);
        let fork = self.spec.fork_at(epoch);
        if fork < ForkName::Fulu {
            return Err(Error::ConfigError(format!(
                "chain_config.spec puts epoch {epoch} in {}; silver runs Fulu onward \
                 (check FULU_FORK_EPOCH)",
                fork.name()
            )));
        }
        Ok(self.spec.fork_digest_at(epoch, &genesis.validators_root))
    }

    /// Binds `data_dir` to the compiled preset on first use. Its states are
    /// laid out by preset, so a build for another one must not open them.
    pub fn claim_data_dir_preset(&self) -> Result<(), Error> {
        let dir = Path::new(&self.data_dir);
        let marker = dir.join("preset");
        let mut file = match File::open(&marker) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(dir)?;
                return Ok(fs::write(marker, PRESET_BASE)?);
            }
            Err(e) => return Err(e.into()),
        };
        let mut found = [0; 16];
        let len = file.read(&mut found)?;
        let found = found[..len].trim_ascii();
        if found == PRESET_BASE.as_bytes() {
            return Ok(());
        }
        Err(Error::ConfigError(format!(
            "{} holds data of the {} preset, but this silver is built for {PRESET_BASE}",
            dir.display(),
            String::from_utf8_lossy(found)
        )))
    }
    pub fn node_chain(&self, genesis: &Genesis) -> NodeChain {
        NodeChain {
            genesis_unix_secs: genesis.unix_secs,
            slot_ms: self.spec.slot_duration_ms(),
            network: self.spec.network_name(),
            gloas_fork_epoch: self.spec.gloas_fork_epoch,
        }
    }

    pub fn slot_duration(&self) -> Duration {
        Duration::from_millis(self.spec.slot_duration_ms())
    }

    pub fn playload_lookahead(&self) -> Duration {
        Duration::from_millis(self.prepare_payload_lookahead_millis)
    }
}

/// `~/.local/silver` for mainnet, a subdirectory of it for every other chain.
fn default_data_dir(network_name: &str) -> String {
    let base = std::env::home_dir()
        .map(|home| home.join(".local").join("silver"))
        .unwrap_or_else(|| "/tmp/silver".into());
    let dir = if network_name == "mainnet" { base } else { base.join(network_name) };
    dir.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain_config(data_dir: &Path) -> ChainConfig {
        ChainConfig {
            prepare_payload_lookahead_millis: 4000,
            boot: BootSource::Providers(Vec::new()),
            bootstrap_enrs: Vec::new(),
            spec: SpecConfig::reference(),
            genesis_validators_root: [0; 32],
            genesis_unix_secs: None,
            data_dir: data_dir.to_str().unwrap().to_owned(),
        }
    }

    #[test]
    fn data_dir_of_another_preset_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let config = chain_config(&dir.path().join("node"));
        config.claim_data_dir_preset().unwrap();
        config.claim_data_dir_preset().unwrap();

        fs::write(dir.path().join("node/preset"), "another").unwrap();
        let err = config.claim_data_dir_preset().unwrap_err();
        assert!(err.to_string().contains("another"), "{err}");
    }
}
