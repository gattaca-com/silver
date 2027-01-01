use serde::{Deserialize, Deserializer, Serialize};
use silver_preset::{PRESET_BASE, SLOTS_PER_EPOCH};
use silver_ssz::{
    body_offsets::BodyFork,
    merkle::{B256, sha256},
    ssz_hash::hash_tree_root_fork_data,
};
use type_hash_derive::TypeHash;

const fn default_u64<const V: u64>() -> u64 {
    V
}

/// Fork versions are written big-endian in every upstream config
/// (`0x06000000`), so the literal in a `#[serde(default)]` reads as the
/// config file does.
const fn default_fork_version<const V: u32>() -> [u8; 4] {
    V.to_be_bytes()
}

/// `FAR_FUTURE_EPOCH`: a fork with no scheduled activation.
const fn unscheduled() -> u64 {
    u64::MAX
}

/// A consensus-specs preset, as a config file's `PRESET_BASE` names it.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    #[default]
    Mainnet,
    Minimal,
}

impl Preset {
    pub fn name(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Minimal => "minimal",
        }
    }
}

/// Fulu `BLOB_SCHEDULE` entry (EIP-7892). Per-epoch override on
/// `max_blobs_per_block`. Network-specific.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub struct BlobParameters {
    pub epoch: u64,
    pub max_blobs_per_block: u64,
}

/// `GAS_LIMIT_SCHEDULE` entry (EIP-8261).
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub struct ScheduledGasLimit {
    pub epoch: u64,
    pub gas_limit: u64,
}

/// Every fork silver's config can name, in activation order. The set is
/// closed and minted upstream, so it is an enum rather than a table
/// (ADR-0003); forks past Gloas are added here as the spec schedules them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, TypeHash)]
pub enum ForkName {
    Phase0,
    Altair,
    Bellatrix,
    Capella,
    Deneb,
    Electra,
    Fulu,
    Gloas,
    Heze,
}

impl ForkName {
    /// Activation order: every cascade over the fork table walks it from the
    /// end, and the beacon-API fork schedule is served in this order.
    pub const ALL: [Self; 9] = [
        Self::Phase0,
        Self::Altair,
        Self::Bellatrix,
        Self::Capella,
        Self::Deneb,
        Self::Electra,
        Self::Fulu,
        Self::Gloas,
        Self::Heze,
    ];

    /// Lowercase spec spelling, as the wire wants it in
    /// `Eth-Consensus-Version` and in the `version` field of a beacon-API
    /// body.
    pub fn name(self) -> &'static str {
        match self {
            Self::Phase0 => "phase0",
            Self::Altair => "altair",
            Self::Bellatrix => "bellatrix",
            Self::Capella => "capella",
            Self::Deneb => "deneb",
            Self::Electra => "electra",
            Self::Fulu => "fulu",
            Self::Gloas => "gloas",
            Self::Heze => "heze",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|fork| fork.name() == name)
    }

    /// Later forks keep Gloas' message formats unless they change them.
    pub const fn since_gloas(self) -> bool {
        self as u8 >= Self::Gloas as u8
    }

    pub const fn since_heze(self) -> bool {
        self as u8 >= Self::Heze as u8
    }
}

impl From<ForkName> for BodyFork {
    fn from(fork: ForkName) -> Self {
        match fork {
            ForkName::Heze => Self::Heze,
            ForkName::Gloas => Self::Gloas,
            _ => Self::Fulu,
        }
    }
}

/// Per-network spec parameters that vary across mainnet / testnets / devnets.
///
/// Preset values (`SLOTS_PER_EPOCH`, `SYNC_COMMITTEE_SIZE`, …) are not here:
/// they size arrays, so `silver_preset` fixes them at compile time.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub struct SpecConfig {
    /// Upstream `CONFIG_NAME`, which the canonical mainnet/sepolia/hoodi
    /// configs all set and devnet files are the ones to omit. Teku's
    /// `--network auto` preloads the builtin config this names, and client
    /// test suites assert the key is present, so `network_name` derives one
    /// from `genesis_fork_version` rather than serving none.
    #[serde(default, deserialize_with = "name_unless_empty")]
    pub config_name: Option<String>,
    /// The preset this network runs. It must be the one silver was built
    /// with, since preset values size its types.
    #[serde(default)]
    pub preset_base: Preset,
    /// Genesis (phase-0) fork version. Used as the `current_version` in the
    /// genesis fork-data root, which is the domain mixed into deposit
    /// signatures (`DOMAIN_DEPOSIT`). 0x00000000 mainnet, 0x10000910 Hoodi.
    #[serde(default = "default_fork_version::<0x00000000>", with = "hex_0x")]
    pub genesis_fork_version: [u8; 4],
    /// Genesis generation parameters. Silver starts from a checkpoint and
    /// never derives a genesis state, so it reads none of these; they are
    /// carried so the config it serves describes the network a client joined.
    #[serde(default = "default_u64::<16_384>")]
    pub min_genesis_active_validator_count: u64,
    #[serde(default = "default_u64::<1_606_824_000>")]
    pub min_genesis_time: u64,
    #[serde(default = "default_u64::<604_800>")]
    pub genesis_delay: u64,
    /// Altair through Electra gate none of silver's own consensus — it runs
    /// Fulu and Gloas only. They are carried because a validator client
    /// derives signing domains for historical epochs from the fork schedule
    /// this node publishes.
    #[serde(default = "default_fork_version::<0x01000000>", with = "hex_0x")]
    pub altair_fork_version: [u8; 4],
    #[serde(default = "default_u64::<74240>")]
    pub altair_fork_epoch: u64,
    #[serde(default = "default_fork_version::<0x02000000>", with = "hex_0x")]
    pub bellatrix_fork_version: [u8; 4],
    #[serde(default = "default_u64::<144896>")]
    pub bellatrix_fork_epoch: u64,
    /// Merge transition parameters. Every network silver can join is already
    /// past its merge, so these gate nothing here; they are carried because a
    /// client that builds its whole runtime spec from the served config aborts
    /// on a missing key.
    #[serde(default = "default_terminal_total_difficulty", with = "quoted_u128")]
    pub terminal_total_difficulty: u128,
    #[serde(default, with = "hex_0x")]
    pub terminal_block_hash: [u8; 32],
    #[serde(default = "unscheduled")]
    pub terminal_block_hash_activation_epoch: u64,
    /// Capella fork version. Withdrawal-credential domain on Capella+.
    /// 0x03000000 mainnet, 0x40000910 Hoodi.
    #[serde(default = "default_fork_version::<0x03000000>", with = "hex_0x")]
    pub capella_fork_version: [u8; 4],
    #[serde(default = "default_u64::<194048>")]
    pub capella_fork_epoch: u64,
    #[serde(default = "default_fork_version::<0x04000000>", with = "hex_0x")]
    pub deneb_fork_version: [u8; 4],
    #[serde(default = "default_u64::<269568>")]
    pub deneb_fork_epoch: u64,
    #[serde(default = "default_fork_version::<0x05000000>", with = "hex_0x")]
    pub electra_fork_version: [u8; 4],
    /// Doubles as the epoch of the active blob params when no
    /// `blob_schedule` entry applies.
    #[serde(default = "default_u64::<364032>")]
    pub electra_fork_epoch: u64,
    /// Fulu fork version. Mixed into every Fulu
    /// fork digest.
    #[serde(default = "default_fork_version::<0x06000000>", with = "hex_0x")]
    pub fulu_fork_version: [u8; 4],
    #[serde(default = "default_u64::<411392>")]
    pub fulu_fork_epoch: u64,
    /// Gloas (EIP-7732) fork version, compared against
    /// `state.fork.current_version` to gate Gloas state logic.
    #[serde(default = "default_fork_version::<0x07000000>", with = "hex_0x")]
    pub gloas_fork_version: [u8; 4],
    /// Gloas activation epoch.
    #[serde(default = "unscheduled")]
    pub gloas_fork_epoch: u64,
    #[serde(default = "default_fork_version::<0x08000000>", with = "hex_0x")]
    pub heze_fork_version: [u8; 4],
    #[serde(default = "unscheduled")]
    pub heze_fork_epoch: u64,
    /// EIP-8560: from this epoch a block carrying attester slashings is
    /// invalid, and those received outside a block are ignored. The rule ends
    /// at Izar, which silver does not know yet.
    #[serde(default = "unscheduled")]
    pub attester_slashings_disabled_epoch: u64,
    /// Per-epoch override on `max_blobs_per_block` (EIP-7892). Sorted by
    /// `epoch`; the active entry is the highest-epoch entry whose epoch
    /// <= the queried epoch. Empty ⇒ always fall back to the Electra
    /// defaults (`electra_fork_epoch`, `max_blobs_per_block_electra`).
    #[serde(default = "default_blob_schedule")]
    pub blob_schedule: Vec<BlobParameters>,
    #[serde(default)]
    pub gas_limit_schedule: Vec<ScheduledGasLimit>,
    /// Blob count active between Electra
    /// activation and the first BPO upgrade. 9 mainnet.
    #[serde(default = "default_u64::<9>")]
    pub max_blobs_per_block_electra: u64,
    /// Blob-sidecar gossip and req/resp limits. Fulu replaced sidecars with
    /// data columns, so silver's own networking uses the column parameters
    /// instead; these describe the pre-Fulu topics a client may still ask
    /// about.
    #[serde(default = "default_u64::<6>")]
    pub blob_sidecar_subnet_count: u64,
    #[serde(default = "default_u64::<9>")]
    pub blob_sidecar_subnet_count_electra: u64,
    #[serde(default = "default_u64::<768>")]
    pub max_request_blob_sidecars: u64,
    #[serde(default = "default_u64::<1152>")]
    pub max_request_blob_sidecars_electra: u64,
    #[serde(default = "default_u64::<4096>")]
    pub min_epochs_for_blob_sidecars_requests: u64,
    #[serde(default = "default_u64::<4096>")]
    pub min_epochs_for_data_column_sidecars_requests: u64,
    /// Deposit contract identity. Silver follows no eth1 deposit stream, so
    /// nothing here is verified against; it is carried so the node can tell a
    /// validator client which contract the network it joined deposits to.
    #[serde(default = "default_u64::<1>")]
    pub deposit_chain_id: u64,
    #[serde(default = "default_u64::<1>")]
    pub deposit_network_id: u64,
    #[serde(default = "default_deposit_contract_address", with = "hex_0x")]
    pub deposit_contract_address: [u8; 20],
    /// Slot length, in whichever of the two spellings the network's config
    /// uses: `SECONDS_PER_SLOT` is the older one, `SLOT_DURATION_MS` the one
    /// ethereum-package now generates. Read them through `seconds_per_slot()`
    /// and `slot_duration_ms()`, which agree whichever was written.
    #[serde(default)]
    pub seconds_per_slot: Option<u64>,
    #[serde(default)]
    pub slot_duration_ms: Option<u64>,
    /// Eth1 following parameters. Silver follows no eth1 deposit stream, so
    /// nothing here is used; they are carried so a client can tell which eth1
    /// chain the network it joined votes on.
    #[serde(default = "default_u64::<14>")]
    pub seconds_per_eth1_block: u64,
    #[serde(default = "default_u64::<2048>")]
    pub eth1_follow_distance: u64,
    /// Minimum activation period before a validator may voluntarily exit.
    #[serde(default = "default_u64::<256>")]
    pub shard_committee_period: u64,
    /// Delay between exit_epoch and withdrawability.
    #[serde(default = "default_u64::<256>")]
    pub min_validator_withdrawability_delay: u64,
    /// Delay from a builder's exit to its balance becoming withdrawable.
    #[serde(default = "default_u64::<64>")]
    pub min_builder_withdrawability_delay: u64,
    /// Seed lookahead for shuffling / activation delay.
    #[serde(default = "default_u64::<4>")]
    pub max_seed_lookahead: u64,
    /// Pre-Electra churn floor, as a validator count. Only the
    /// weak-subjectivity period still reads it.
    #[serde(default = "default_u64::<4>")]
    pub min_per_epoch_churn_limit: u64,
    /// Deneb cap on per-epoch activations, as a validator count. Silver
    /// applies none; it is carried for clients.
    #[serde(default = "default_u64::<8>")]
    pub max_per_epoch_activation_churn_limit: u64,
    /// Floor on per-epoch consensus stake churn, in Gwei.
    #[serde(default = "default_u64::<128_000_000_000>")]
    pub min_per_epoch_churn_limit_electra: u64,
    /// Ceiling on per-epoch activation/exit churn, in Gwei.
    #[serde(default = "default_u64::<256_000_000_000>")]
    pub max_per_epoch_activation_exit_churn_limit: u64,
    /// Divisor: `churn = max(min_per_epoch_churn_limit_electra, total_stake /
    /// churn_limit_quotient)`. `1<<16` mainnet.
    #[serde(default = "default_u64::<65536>")]
    pub churn_limit_quotient: u64,
    /// EIP-8061: Gloas replaces `churn_limit_quotient` for the base churn
    /// (`1<<15`, double the Electra rate). Deposit/exit churn split off it.
    #[serde(default = "default_u64::<32768>")]
    pub churn_limit_quotient_gloas: u64,
    /// EIP-8061: Gloas consolidation churn is independently derived as
    /// `total_stake / this`, rounded. `1<<16` mainnet.
    #[serde(default = "default_u64::<65536>")]
    pub consolidation_churn_limit_quotient: u64,
    /// EIP-8061: Gloas cap on per-epoch *activation* (deposit) churn, in Gwei.
    /// Exit churn is uncapped in Gloas.
    #[serde(default = "default_u64::<256_000_000_000>")]
    pub max_per_epoch_activation_churn_limit_gloas: u64,
    /// Per-validator inactivity score increment for missed-target epochs.
    #[serde(default = "default_u64::<4>")]
    pub inactivity_score_bias: u64,
    /// Score recovery per epoch when participating.
    #[serde(default = "default_u64::<16>")]
    pub inactivity_score_recovery_rate: u64,
    /// Inactivity-leak penalty divisor (Bellatrix-onward, `1<<24` mainnet).
    /// Per-fork in spec; we only support Fulu so one scalar.
    #[serde(default = "default_u64::<16777216>")]
    pub inactivity_penalty_quotient: u64,
    /// Inactivity leak triggers after `previous_epoch - finalized_epoch >`
    /// this many epochs.
    #[serde(default = "default_u64::<4>")]
    pub min_epochs_to_inactivity_penalty: u64,
    /// Multiplier for slashed-validator penalty as a fraction of total
    /// slashed stake.
    #[serde(default = "default_u64::<3>")]
    pub proportional_slashing_multiplier: u64,
    /// Per-validator slashing penalty divisor.
    #[serde(default = "default_u64::<4096>")]
    pub min_slashing_penalty_quotient: u64,
    /// Effective-balance threshold at or below which an active validator is
    /// auto-ejected at the epoch boundary (`process_registry_updates`).
    /// 16 ETH = 16e9 Gwei on mainnet/Hoodi.
    #[serde(default = "default_u64::<16_000_000_000>")]
    pub ejection_balance: u64,
}

/// Mainnet's merge threshold, crossed 2022-09-15.
const fn default_terminal_total_difficulty() -> u128 {
    58_750_000_000_000_000_000_000
}

/// Mainnet deposit contract, live since 2020-11-04. Hoodi reuses the very
/// same address.
fn default_deposit_contract_address() -> [u8; 20] {
    [
        0x00, 0x00, 0x00, 0x00, 0x21, 0x9a, 0xb5, 0x40, 0x35, 0x6c, 0xbb, 0x83, 0x9c, 0xbe, 0x05,
        0x30, 0x3d, 0x77, 0x05, 0xfa,
    ]
}

fn default_blob_schedule() -> Vec<BlobParameters> {
    vec![BlobParameters { epoch: 412672, max_blobs_per_block: 15 }, BlobParameters {
        epoch: 419072,
        max_blobs_per_block: 21,
    }]
}

/// `CONFIG_NAME: ''` names no network, so it reads as a name absent rather
/// than as a network called "".
fn name_unless_empty<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.filter(|name| !name.is_empty()))
}

/// Serde adapter for `0x`-prefixed hex (`0x06000000`), which is the format
/// used by upstream `consensus-specs/configs/*.yaml` for fork versions and
/// the deposit contract address. The bare `hex::serde` adapter rejects the
/// prefix.
mod hex_0x {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<const N: usize, S: Serializer>(
        bytes: &[u8; N],
        s: S,
    ) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("0x{}", hex::encode(bytes)))
    }

    pub fn deserialize<'de, const N: usize, D: Deserializer<'de>>(
        d: D,
    ) -> Result<[u8; N], D::Error> {
        let s: String = Deserialize::deserialize(d)?;
        let body = s.strip_prefix("0x").unwrap_or(&s);
        let v = hex::decode(body).map_err(D::Error::custom)?;
        v.try_into().map_err(|_: Vec<u8>| D::Error::custom(format!("expected {N}-byte hex")))
    }
}

/// Serde adapter for a decimal too wide for the `i64` a TOML integer holds
/// (mainnet's `TERMINAL_TOTAL_DIFFICULTY` needs 76 bits), so it is written
/// quoted — as the beacon-API also serves it. A testnet's small value is
/// accepted either quoted or bare.
mod quoted_u128 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(value: &u128, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&value.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Written {
            Quoted(String),
            Bare(u64),
        }
        match Written::deserialize(d)? {
            Written::Quoted(text) => text.parse().map_err(D::Error::custom),
            Written::Bare(value) => Ok(value.into()),
        }
    }
}

impl SpecConfig {
    /// Active blob params when no `blob_schedule` entry covers `epoch`.
    /// Built from the Electra activation epoch + Electra-era blob count
    /// rather than carried as a standalone field, because upstream YAMLs
    /// only express these two scalars.
    pub fn default_blob_params(&self) -> BlobParameters {
        BlobParameters {
            epoch: self.electra_fork_epoch,
            max_blobs_per_block: self.max_blobs_per_block_electra,
        }
    }

    pub fn seconds_per_slot(&self) -> u64 {
        self.seconds_per_slot.unwrap_or_else(|| self.slot_duration_ms.unwrap_or(12_000) / 1000)
    }

    pub fn slot_duration_ms(&self) -> u64 {
        self.slot_duration_ms.unwrap_or_else(|| self.seconds_per_slot.unwrap_or(12) * 1000)
    }

    pub fn max_scheduled_blobs_per_block(&self) -> u64 {
        self.blob_schedule
            .iter()
            .filter(|entry| entry.epoch != unscheduled())
            .map(|entry| entry.max_blobs_per_block)
            .fold(self.max_blobs_per_block_electra, u64::max)
    }

    /// Spec `get_blob_parameters`.
    pub fn blob_params_at(&self, epoch: u64) -> BlobParameters {
        for entry in self.blob_schedule.iter().rev() {
            if epoch >= entry.epoch {
                return *entry;
            }
        }
        self.default_blob_params()
    }

    /// Spec `get_scheduled_gas_limit` (EIP-8261).
    pub fn scheduled_gas_limit(&self, epoch: u64) -> Option<u64> {
        if epoch < self.gloas_fork_epoch {
            return None;
        }
        // EIP-8261 takes the first entry on a tie. `max_by_key` takes the last.
        self.gas_limit_schedule
            .iter()
            .rev()
            .filter(|entry| entry.epoch <= epoch)
            .max_by_key(|entry| entry.epoch)
            .map(|entry| entry.gas_limit)
    }

    /// Spec `compute_fork_digest`, including the Fulu EIP-7892 mix of the
    /// active `BLOB_SCHEDULE` entry.
    pub fn fork_digest_at(&self, epoch: u64, genesis_validators_root: &B256) -> [u8; 4] {
        let base = hash_tree_root_fork_data(self.fork_version_at(epoch), genesis_validators_root);
        if self.fork_at(epoch) < ForkName::Fulu {
            return base[..4].try_into().unwrap();
        }

        let bp = self.blob_params_at(epoch);
        let mut input = [0u8; 16];
        input[..8].copy_from_slice(&bp.epoch.to_le_bytes());
        input[8..].copy_from_slice(&bp.max_blobs_per_block.to_le_bytes());
        let mix = sha256(&input);
        [base[0] ^ mix[0], base[1] ^ mix[1], base[2] ^ mix[2], base[3] ^ mix[3]]
    }

    pub fn fork_at(&self, epoch: u64) -> ForkName {
        if epoch >= self.heze_fork_epoch {
            ForkName::Heze
        } else if epoch >= self.gloas_fork_epoch {
            ForkName::Gloas
        } else if epoch >= self.fulu_fork_epoch {
            ForkName::Fulu
        } else if epoch >= self.electra_fork_epoch {
            ForkName::Electra
        } else if epoch >= self.deneb_fork_epoch {
            ForkName::Deneb
        } else if epoch >= self.capella_fork_epoch {
            ForkName::Capella
        } else if epoch >= self.bellatrix_fork_epoch {
            ForkName::Bellatrix
        } else if epoch >= self.altair_fork_epoch {
            ForkName::Altair
        } else {
            ForkName::Phase0
        }
    }

    #[inline]
    pub fn fork_at_slot(&self, slot: u64) -> ForkName {
        self.fork_at(slot / SLOTS_PER_EPOCH)
    }

    #[inline]
    pub fn body_fork_at_slot(&self, slot: u64) -> BodyFork {
        self.fork_at_slot(slot).into()
    }

    pub fn fork_version(&self, fork: ForkName) -> [u8; 4] {
        match fork {
            ForkName::Phase0 => self.genesis_fork_version,
            ForkName::Altair => self.altair_fork_version,
            ForkName::Bellatrix => self.bellatrix_fork_version,
            ForkName::Capella => self.capella_fork_version,
            ForkName::Deneb => self.deneb_fork_version,
            ForkName::Electra => self.electra_fork_version,
            ForkName::Fulu => self.fulu_fork_version,
            ForkName::Gloas => self.gloas_fork_version,
            ForkName::Heze => self.heze_fork_version,
        }
    }

    /// `u64::MAX` for a fork this network has not scheduled.
    pub fn fork_epoch(&self, fork: ForkName) -> u64 {
        match fork {
            ForkName::Phase0 => 0,
            ForkName::Altair => self.altair_fork_epoch,
            ForkName::Bellatrix => self.bellatrix_fork_epoch,
            ForkName::Capella => self.capella_fork_epoch,
            ForkName::Deneb => self.deneb_fork_epoch,
            ForkName::Electra => self.electra_fork_epoch,
            ForkName::Fulu => self.fulu_fork_epoch,
            ForkName::Gloas => self.gloas_fork_epoch,
            ForkName::Heze => self.heze_fork_epoch,
        }
    }

    /// Whether `epoch` is at or past the Gloas activation.
    #[inline]
    pub fn gloas_active_at(&self, epoch: u64) -> bool {
        epoch >= self.gloas_fork_epoch
    }

    #[inline]
    pub fn gloas_active_at_slot(&self, slot: u64) -> bool {
        self.gloas_active_at(slot / SLOTS_PER_EPOCH)
    }

    #[inline]
    pub fn is_gloas_activation_epoch(&self, epoch: u64) -> bool {
        epoch == self.gloas_fork_epoch
    }

    #[inline]
    pub fn is_heze_activation_epoch(&self, epoch: u64) -> bool {
        epoch == self.heze_fork_epoch
    }

    #[inline]
    pub fn attester_slashings_disabled_at(&self, epoch: u64) -> bool {
        epoch >= self.attester_slashings_disabled_epoch
    }

    /// First Gloas slot, or `u64::MAX` if Gloas isn't scheduled.
    #[inline]
    pub fn gloas_fork_slot(&self) -> u64 {
        self.gloas_fork_epoch.saturating_mul(SLOTS_PER_EPOCH)
    }

    pub fn data_column_retention_start_slot(&self, wall_slot: u64) -> u64 {
        (wall_slot / SLOTS_PER_EPOCH)
            .saturating_sub(self.min_epochs_for_data_column_sidecars_requests)
            .max(self.fulu_fork_epoch)
            .saturating_mul(SLOTS_PER_EPOCH)
    }

    #[inline]
    pub fn min_epochs_for_block_requests(&self, epoch: u64) -> u64 {
        let churn_limit_quotient = if self.gloas_active_at(epoch) {
            let exit = self.churn_limit_quotient_gloas;
            let consolidation = self.consolidation_churn_limit_quotient;
            3 * exit * consolidation / (2 * consolidation + 3 * exit)
        } else {
            self.churn_limit_quotient
        };
        self.min_validator_withdrawability_delay + churn_limit_quotient / 2
    }

    #[inline]
    pub fn fork_version_at(&self, epoch: u64) -> [u8; 4] {
        self.fork_version(self.fork_at(epoch))
    }

    /// `(next_fork_version, next_fork_epoch)` for the ENR `eth2` field at
    /// `epoch`. BPO forks count as forks, so the version can stay the current
    /// one while a later fork is planned.
    pub fn next_fork(&self, epoch: u64) -> ([u8; 4], u64) {
        let next_epoch = ForkName::ALL
            .iter()
            .map(|&fork| self.fork_epoch(fork))
            .chain(self.blob_schedule.iter().map(|entry| entry.epoch))
            .filter(|&fork_epoch| fork_epoch > epoch)
            .min()
            .unwrap_or(unscheduled());
        let version_epoch = if next_epoch == unscheduled() { epoch } else { next_epoch };
        (self.fork_version_at(version_epoch), next_epoch)
    }

    pub fn enr_fork_id(&self, epoch: u64, fork_digest: [u8; 4]) -> [u8; 16] {
        let (next_version, next_epoch) = self.next_fork(epoch);
        let mut eth2 = [0u8; 16];
        eth2[..4].copy_from_slice(&fork_digest);
        eth2[4..8].copy_from_slice(&next_version);
        eth2[8..].copy_from_slice(&next_epoch.to_le_bytes());
        eth2
    }

    /// What this node calls the network it runs: `CONFIG_NAME` when the
    /// config file names one, and the name its `genesis_fork_version` carries
    /// otherwise.
    pub fn network_name(&self) -> String {
        if let Some(name) = &self.config_name {
            return name.clone();
        }
        match self.known_network() {
            Some(name) => name.to_owned(),
            // go-eth2-client turns every `0x`-prefixed hex spec value into a
            // byte slice, so a devnet named after its bare fork version
            // would break its consumers reading `CONFIG_NAME` as a string.
            None => format!("devnet-{}", hex::encode(self.genesis_fork_version)),
        }
    }

    /// The network `genesis_fork_version` picks out, for the networks silver
    /// knows by name; `None` for a devnet.
    pub fn known_network(&self) -> Option<&'static str> {
        match self.genesis_fork_version {
            [0x00, 0x00, 0x00, 0x00] => Some("mainnet"),
            [0x90, 0x00, 0x00, 0x69] => Some("sepolia"),
            [0x10, 0x00, 0x09, 0x10] => Some("hoodi"),
            _ => None,
        }
    }

    /// The network `genesis_fork_version` picks out when an explicit
    /// `CONFIG_NAME` contradicts it — a misconfiguration, since a validator
    /// client trusts both. A devnet fork version picks out nothing, so it
    /// contradicts no name.
    pub fn misnamed_network(&self) -> Option<&'static str> {
        let known = self.known_network()?;
        (self.config_name.as_deref()? != known).then_some(known)
    }

    /// Hoodi testnet (launched 2025-03-17), transcribed from
    /// `eth-clients/hoodi/metadata/config.yaml` as of 2026-10-08. Preset
    /// dimensions, validator lifecycle, inactivity, slashing and churn
    /// scalars are all mainnet's; what differs is the `0xN0000910`
    /// fork-version pattern (N = fork ordinal), the fork epochs, genesis time
    /// and delay, `SECONDS_PER_ETH1_BLOCK`, a `TERMINAL_TOTAL_DIFFICULTY` of
    /// 0 (Hoodi merged at genesis), the deposit chain/network ids, and its own
    /// `BLOB_SCHEDULE`.
    pub fn hoodi() -> Self {
        Self {
            config_name: None,
            preset_base: Preset::Mainnet,
            // Hoodi fork-version pattern is `0xN0000910`.
            genesis_fork_version: default_fork_version::<0x10000910>(),
            min_genesis_active_validator_count: 16_384,
            min_genesis_time: 1_742_212_800,
            genesis_delay: 600,
            altair_fork_version: default_fork_version::<0x20000910>(),
            altair_fork_epoch: 0,
            bellatrix_fork_version: default_fork_version::<0x30000910>(),
            bellatrix_fork_epoch: 0,
            terminal_total_difficulty: 0,
            terminal_block_hash: [0; 32],
            terminal_block_hash_activation_epoch: unscheduled(),
            capella_fork_version: default_fork_version::<0x40000910>(),
            capella_fork_epoch: 0,
            deneb_fork_version: default_fork_version::<0x50000910>(),
            deneb_fork_epoch: 0,
            electra_fork_version: default_fork_version::<0x60000910>(),
            electra_fork_epoch: 2048,
            fulu_fork_version: default_fork_version::<0x70000910>(),
            fulu_fork_epoch: 50688,
            gloas_fork_version: default_fork_version::<0x80000910>(),
            gloas_fork_epoch: 143616,
            heze_fork_version: default_fork_version::<0x90000910>(),
            heze_fork_epoch: unscheduled(),
            attester_slashings_disabled_epoch: 148_672,
            blob_schedule: vec![
                BlobParameters { epoch: 52480, max_blobs_per_block: 15 },
                BlobParameters { epoch: 54016, max_blobs_per_block: 21 },
            ],
            gas_limit_schedule: vec![ScheduledGasLimit { epoch: 143616, gas_limit: 200_000_000 }],
            max_blobs_per_block_electra: 9,
            blob_sidecar_subnet_count: 6,
            blob_sidecar_subnet_count_electra: 9,
            max_request_blob_sidecars: 768,
            max_request_blob_sidecars_electra: 1152,
            min_epochs_for_blob_sidecars_requests: 4096,
            min_epochs_for_data_column_sidecars_requests: 4096,
            deposit_chain_id: 560048,
            deposit_network_id: 560048,
            deposit_contract_address: default_deposit_contract_address(),
            seconds_per_slot: None,
            slot_duration_ms: None,
            seconds_per_eth1_block: 12,
            eth1_follow_distance: 2048,
            // Identical to mainnet preset / config below this line.
            shard_committee_period: 256,
            min_validator_withdrawability_delay: 256,
            min_builder_withdrawability_delay: 64,
            max_seed_lookahead: 4,
            min_per_epoch_churn_limit: 4,
            max_per_epoch_activation_churn_limit: 8,
            min_per_epoch_churn_limit_electra: 128_000_000_000,
            max_per_epoch_activation_exit_churn_limit: 256_000_000_000,
            churn_limit_quotient: 1 << 16,
            churn_limit_quotient_gloas: 1 << 15,
            consolidation_churn_limit_quotient: 1 << 16,
            max_per_epoch_activation_churn_limit_gloas: 256_000_000_000,
            inactivity_score_bias: 4,
            inactivity_score_recovery_rate: 16,
            inactivity_penalty_quotient: 1 << 24,
            min_epochs_to_inactivity_penalty: 4,
            proportional_slashing_multiplier: 3,
            min_slashing_penalty_quotient: 4096,
            ejection_balance: 16_000_000_000,
        }
    }

    /// Sepolia testnet, transcribed from `eth-clients/sepolia/metadata/
    /// config.yaml` as of 2026-10-06. Like Hoodi, everything but the fork
    /// schedule, genesis, TTD, deposit contract and `BLOB_SCHEDULE` is
    /// mainnet's.
    pub fn sepolia() -> Self {
        Self {
            config_name: None,
            preset_base: Preset::Mainnet,
            // Sepolia fork-version pattern is `0x900000NN`.
            genesis_fork_version: default_fork_version::<0x90000069>(),
            min_genesis_active_validator_count: 1300,
            min_genesis_time: 1_655_647_200,
            genesis_delay: 86_400,
            altair_fork_version: default_fork_version::<0x90000070>(),
            altair_fork_epoch: 50,
            bellatrix_fork_version: default_fork_version::<0x90000071>(),
            bellatrix_fork_epoch: 100,
            terminal_total_difficulty: 17_000_000_000_000_000,
            terminal_block_hash: [0; 32],
            terminal_block_hash_activation_epoch: unscheduled(),
            capella_fork_version: default_fork_version::<0x90000072>(),
            capella_fork_epoch: 56832,
            deneb_fork_version: default_fork_version::<0x90000073>(),
            deneb_fork_epoch: 132608,
            electra_fork_version: default_fork_version::<0x90000074>(),
            electra_fork_epoch: 222464,
            fulu_fork_version: default_fork_version::<0x90000075>(),
            fulu_fork_epoch: 272640,
            gloas_fork_version: default_fork_version::<0x90000076>(),
            gloas_fork_epoch: 353024,
            heze_fork_version: default_fork_version::<0x90000077>(),
            heze_fork_epoch: unscheduled(),
            attester_slashings_disabled_epoch: 373_880,
            blob_schedule: vec![
                BlobParameters { epoch: 274176, max_blobs_per_block: 15 },
                BlobParameters { epoch: 275712, max_blobs_per_block: 21 },
            ],
            gas_limit_schedule: vec![ScheduledGasLimit { epoch: 353024, gas_limit: 200_000_000 }],
            max_blobs_per_block_electra: 9,
            blob_sidecar_subnet_count: 6,
            blob_sidecar_subnet_count_electra: 9,
            max_request_blob_sidecars: 768,
            max_request_blob_sidecars_electra: 1152,
            min_epochs_for_blob_sidecars_requests: 4096,
            min_epochs_for_data_column_sidecars_requests: 4096,
            deposit_chain_id: 11_155_111,
            deposit_network_id: 11_155_111,
            deposit_contract_address: [
                0x7f, 0x02, 0xc3, 0xe3, 0xc9, 0x8b, 0x13, 0x30, 0x55, 0xb8, 0xb3, 0x48, 0xb2, 0xac,
                0x62, 0x56, 0x69, 0xed, 0x29, 0x5d,
            ],
            seconds_per_slot: None,
            slot_duration_ms: None,
            seconds_per_eth1_block: 14,
            eth1_follow_distance: 2048,
            // Identical to mainnet preset / config below this line.
            shard_committee_period: 256,
            min_validator_withdrawability_delay: 256,
            min_builder_withdrawability_delay: 64,
            max_seed_lookahead: 4,
            min_per_epoch_churn_limit: 4,
            max_per_epoch_activation_churn_limit: 8,
            min_per_epoch_churn_limit_electra: 128_000_000_000,
            max_per_epoch_activation_exit_churn_limit: 256_000_000_000,
            churn_limit_quotient: 1 << 16,
            churn_limit_quotient_gloas: 1 << 15,
            consolidation_churn_limit_quotient: 1 << 16,
            max_per_epoch_activation_churn_limit_gloas: 256_000_000_000,
            inactivity_score_bias: 4,
            inactivity_score_recovery_rate: 16,
            inactivity_penalty_quotient: 1 << 24,
            min_epochs_to_inactivity_penalty: 4,
            proportional_slashing_multiplier: 3,
            min_slashing_penalty_quotient: 4096,
            ejection_balance: 16_000_000_000,
        }
    }

    pub fn mainnet() -> Self {
        Self {
            config_name: None,
            preset_base: Preset::Mainnet,
            genesis_fork_version: default_fork_version::<0x00000000>(),
            min_genesis_active_validator_count: 16_384,
            min_genesis_time: 1_606_824_000,
            genesis_delay: 604_800,
            altair_fork_version: default_fork_version::<0x01000000>(),
            altair_fork_epoch: 74240,
            bellatrix_fork_version: default_fork_version::<0x02000000>(),
            bellatrix_fork_epoch: 144896,
            terminal_total_difficulty: default_terminal_total_difficulty(),
            terminal_block_hash: [0; 32],
            terminal_block_hash_activation_epoch: unscheduled(),
            capella_fork_version: default_fork_version::<0x03000000>(),
            capella_fork_epoch: 194048,
            deneb_fork_version: default_fork_version::<0x04000000>(),
            deneb_fork_epoch: 269568,
            electra_fork_version: default_fork_version::<0x05000000>(),
            electra_fork_epoch: 364032,
            fulu_fork_version: default_fork_version::<0x06000000>(),
            fulu_fork_epoch: 411392,
            gloas_fork_version: default_fork_version::<0x07000000>(),
            gloas_fork_epoch: 505600,
            heze_fork_version: default_fork_version::<0x08000000>(),
            heze_fork_epoch: unscheduled(),
            attester_slashings_disabled_epoch: 501_248,
            blob_schedule: default_blob_schedule(),
            gas_limit_schedule: vec![ScheduledGasLimit { epoch: 505600, gas_limit: 200_000_000 }],
            max_blobs_per_block_electra: 9,
            blob_sidecar_subnet_count: 6,
            blob_sidecar_subnet_count_electra: 9,
            max_request_blob_sidecars: 768,
            max_request_blob_sidecars_electra: 1152,
            min_epochs_for_blob_sidecars_requests: 4096,
            min_epochs_for_data_column_sidecars_requests: 4096,
            deposit_chain_id: 1,
            deposit_network_id: 1,
            deposit_contract_address: default_deposit_contract_address(),
            seconds_per_slot: None,
            slot_duration_ms: None,
            seconds_per_eth1_block: 14,
            eth1_follow_distance: 2048,
            shard_committee_period: 256,
            min_validator_withdrawability_delay: 256,
            min_builder_withdrawability_delay: 64,
            max_seed_lookahead: 4,
            min_per_epoch_churn_limit: 4,
            max_per_epoch_activation_churn_limit: 8,
            min_per_epoch_churn_limit_electra: 128_000_000_000,
            max_per_epoch_activation_exit_churn_limit: 256_000_000_000,
            churn_limit_quotient: 1 << 16,
            churn_limit_quotient_gloas: 1 << 15,
            consolidation_churn_limit_quotient: 1 << 16,
            max_per_epoch_activation_churn_limit_gloas: 256_000_000_000,
            inactivity_score_bias: 4,
            inactivity_score_recovery_rate: 16,
            inactivity_penalty_quotient: 1 << 24,
            min_epochs_to_inactivity_penalty: 4,
            proportional_slashing_multiplier: 3,
            min_slashing_penalty_quotient: 4096,
            ejection_balance: 16_000_000_000,
        }
    }

    /// The consensus-specs config of the compiled preset: the one its EF
    /// vectors were generated under.
    pub fn reference() -> Self {
        match PRESET_BASE {
            "minimal" => Self::minimal(),
            _ => Self::mainnet(),
        }
    }

    /// `consensus-specs/configs/minimal.yaml`, the network every
    /// minimal-preset EF vector runs on. Its `TERMINAL_TOTAL_DIFFICULTY` of
    /// `2**256 - 2**10` overflows the field; no vector reads it.
    pub fn minimal() -> Self {
        let fork_version = |ordinal: u8| [ordinal, 0x00, 0x00, 0x01];
        Self {
            config_name: Some("minimal".to_owned()),
            preset_base: Preset::Minimal,
            genesis_fork_version: fork_version(0x00),
            min_genesis_active_validator_count: 64,
            min_genesis_time: 1_578_009_600,
            genesis_delay: 300,
            altair_fork_version: fork_version(0x01),
            altair_fork_epoch: unscheduled(),
            bellatrix_fork_version: fork_version(0x02),
            bellatrix_fork_epoch: unscheduled(),
            capella_fork_version: fork_version(0x03),
            capella_fork_epoch: unscheduled(),
            deneb_fork_version: fork_version(0x04),
            deneb_fork_epoch: unscheduled(),
            electra_fork_version: fork_version(0x05),
            electra_fork_epoch: unscheduled(),
            fulu_fork_version: fork_version(0x06),
            fulu_fork_epoch: unscheduled(),
            gloas_fork_version: fork_version(0x07),
            gloas_fork_epoch: unscheduled(),
            heze_fork_version: fork_version(0x08),
            heze_fork_epoch: unscheduled(),
            attester_slashings_disabled_epoch: unscheduled(),
            blob_schedule: Vec::new(),
            gas_limit_schedule: Vec::new(),
            deposit_chain_id: 5,
            deposit_network_id: 5,
            deposit_contract_address: [
                0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56, 0x78,
                0x90, 0x12, 0x34, 0x56, 0x78, 0x90,
            ],
            slot_duration_ms: Some(6000),
            eth1_follow_distance: 16,
            shard_committee_period: 64,
            min_builder_withdrawability_delay: 2,
            min_per_epoch_churn_limit: 2,
            max_per_epoch_activation_churn_limit: 4,
            min_per_epoch_churn_limit_electra: 64_000_000_000,
            max_per_epoch_activation_exit_churn_limit: 128_000_000_000,
            churn_limit_quotient: 32,
            churn_limit_quotient_gloas: 16,
            consolidation_churn_limit_quotient: 32,
            max_per_epoch_activation_churn_limit_gloas: 128_000_000_000,
            ..Self::mainnet()
        }
    }
}

impl Default for SpecConfig {
    fn default() -> Self {
        Self::mainnet()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every default is the mainnet value from
    /// `ethereum/consensus-specs` `configs/mainnet.yaml` (fork versions and
    /// epochs, `BLOB_SCHEDULE`, `DEPOSIT_CHAIN_ID` / `DEPOSIT_NETWORK_ID` /
    /// `DEPOSIT_CONTRACT_ADDRESS`), so a config file naming only its
    /// network's diffs still describes mainnet everywhere else. Gloas, its
    /// gas limit schedule and EIP-8560 are the exceptions: a network that sets
    /// no epoch never activates them.
    #[test]
    fn toml_defaults_are_mainnet() {
        let spec: SpecConfig = toml::from_str("").unwrap();
        assert_eq!(spec, SpecConfig {
            gloas_fork_epoch: u64::MAX,
            attester_slashings_disabled_epoch: u64::MAX,
            gas_limit_schedule: Vec::new(),
            ..SpecConfig::mainnet()
        });

        assert_eq!(spec.altair_fork_epoch, 74240);
        assert_eq!(spec.bellatrix_fork_epoch, 144896);
        assert_eq!(spec.capella_fork_epoch, 194048);
        assert_eq!(spec.deneb_fork_epoch, 269568);
        assert_eq!(spec.electra_fork_epoch, 364032);
        assert_eq!(spec.fulu_fork_epoch, 411392);
        assert_eq!(spec.gloas_fork_epoch, u64::MAX);
        assert_eq!(spec.deposit_chain_id, 1);
        assert_eq!(spec.deposit_network_id, 1);
        assert_eq!(spec.network_name(), "mainnet");
        assert_eq!(spec.min_genesis_time, 1_606_824_000);
        assert_eq!(spec.genesis_delay, 604_800);
        assert_eq!(spec.seconds_per_eth1_block, 14);
        assert_eq!(spec.terminal_total_difficulty, 58_750_000_000_000_000_000_000);
        assert_eq!(spec.terminal_block_hash, [0; 32]);
        assert_eq!(spec.terminal_block_hash_activation_epoch, u64::MAX);
    }

    /// `TERMINAL_TOTAL_DIFFICULTY` outgrows the `i64` a TOML integer holds, so
    /// the wide value has to survive being written as a string.
    #[test]
    fn terminal_total_difficulty_parses_quoted_or_bare() {
        let quoted: SpecConfig =
            toml::from_str(r#"TERMINAL_TOTAL_DIFFICULTY = "58750000000000000000000""#).unwrap();
        assert_eq!(quoted.terminal_total_difficulty, 58_750_000_000_000_000_000_000);

        let bare: SpecConfig = toml::from_str("TERMINAL_TOTAL_DIFFICULTY = 0").unwrap();
        assert_eq!(bare.terminal_total_difficulty, 0);
    }

    #[test]
    fn hoodi_matches_its_upstream_config_file() {
        let spec = SpecConfig::hoodi();
        assert_eq!(spec.network_name(), "hoodi");
        assert_eq!(spec.min_genesis_time, 1_742_212_800);
        assert_eq!(spec.genesis_delay, 600);
        assert_eq!(spec.seconds_per_eth1_block, 12);
        assert_eq!(spec.terminal_total_difficulty, 0);
        assert_eq!(spec.gloas_fork_epoch, 143616);
        // assert_eq!(spec.blob_schedule, [
        //     BlobParameters { epoch: 52480, max_blobs_per_block: 15 },
        //     BlobParameters { epoch: 54016, max_blobs_per_block: 21 },
        //]);
        assert_eq!(spec.min_genesis_active_validator_count, 16_384, "mainnet's value");
        assert_eq!(spec.eth1_follow_distance, 2048, "mainnet's value");
    }

    #[test]
    fn every_fork_field_is_overridable() {
        let spec: SpecConfig = toml::from_str(
            r#"
            ALTAIR_FORK_VERSION = "0x20000910"
            ALTAIR_FORK_EPOCH = 0
            FULU_FORK_EPOCH = 50688
            DEPOSIT_CHAIN_ID = 560048
            "#,
        )
        .unwrap();
        assert_eq!(spec.altair_fork_version, [0x20, 0x00, 0x09, 0x10]);
        assert_eq!(spec.altair_fork_epoch, 0);
        assert_eq!(spec.fulu_fork_epoch, 50688);
        assert_eq!(spec.deposit_chain_id, 560048);
        assert_eq!(spec.bellatrix_fork_epoch, 144896, "untouched fields keep the mainnet default");
    }

    /// Upstream config files carry both spellings, and the phase0 one is a
    /// validator count (4), not Gwei.
    #[test]
    fn churn_floor_reads_the_electra_key() {
        let spec: SpecConfig = toml::from_str(
            r#"
            MIN_PER_EPOCH_CHURN_LIMIT = 4
            MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA = 128000000000
            "#,
        )
        .unwrap();
        assert_eq!(spec.min_per_epoch_churn_limit_electra, 128_000_000_000);
    }

    /// Upstream writes the address checksummed (mixed case); `hex::decode`
    /// must not be handed it case-sensitively.
    #[test]
    fn deposit_contract_address_parses_checksummed_hex() {
        let spec: SpecConfig = toml::from_str(
            r#"DEPOSIT_CONTRACT_ADDRESS = "0x00000000219ab540356cBB839Cbe05303d7705Fa""#,
        )
        .unwrap();
        assert_eq!(spec.deposit_contract_address, SpecConfig::mainnet().deposit_contract_address);
        assert_eq!(spec.deposit_contract_address[4], 0x21);
    }

    #[test]
    fn scheduled_gas_limit_is_the_latest_entry_active_since_gloas() {
        let spec = SpecConfig {
            gloas_fork_epoch: 100,
            gas_limit_schedule: vec![
                ScheduledGasLimit { epoch: 200, gas_limit: 90_000_000 },
                ScheduledGasLimit { epoch: 50, gas_limit: 45_000_000 },
                ScheduledGasLimit { epoch: 150, gas_limit: 60_000_000 },
                ScheduledGasLimit { epoch: 200, gas_limit: 120_000_000 },
            ],
            ..SpecConfig::mainnet()
        };
        for (epoch, gas_limit) in [
            (99, None),
            (100, Some(45_000_000)),
            (149, Some(45_000_000)),
            (150, Some(60_000_000)),
            (175, Some(60_000_000)),
            (199, Some(60_000_000)),
            (u64::MAX, Some(90_000_000)),
        ] {
            assert_eq!(spec.scheduled_gas_limit(epoch), gas_limit, "epoch {epoch}");
        }
        assert_eq!(spec.scheduled_gas_limit(200), Some(90_000_000), "first entry at epoch 200");

        let spec = SpecConfig { gloas_fork_epoch: 0, ..spec };
        assert_eq!(spec.scheduled_gas_limit(49), None, "no entry is active yet");
        assert_eq!(spec.scheduled_gas_limit(50), Some(45_000_000));
    }

    #[test]
    fn public_networks_schedule_the_gas_limit_from_gloas() {
        for (spec, gloas_fork_epoch) in [
            (SpecConfig::hoodi(), 143616),
            (SpecConfig::sepolia(), 353024),
            (SpecConfig::mainnet(), 505600),
        ] {
            let network = spec.network_name();
            assert_eq!(spec.gloas_fork_epoch, gloas_fork_epoch, "{network}");
            assert_eq!(spec.scheduled_gas_limit(gloas_fork_epoch - 1), None, "{network}");
            assert_eq!(spec.scheduled_gas_limit(gloas_fork_epoch), Some(200_000_000), "{network}");
        }
    }

    #[test]
    fn fork_at_switches_on_each_activation_epoch() {
        let spec = SpecConfig::mainnet();
        assert_eq!(spec.fork_at(0), ForkName::Phase0);

        for (epoch, before, after) in [
            (spec.altair_fork_epoch, ForkName::Phase0, ForkName::Altair),
            (spec.bellatrix_fork_epoch, ForkName::Altair, ForkName::Bellatrix),
            (spec.capella_fork_epoch, ForkName::Bellatrix, ForkName::Capella),
            (spec.deneb_fork_epoch, ForkName::Capella, ForkName::Deneb),
            (spec.electra_fork_epoch, ForkName::Deneb, ForkName::Electra),
            (spec.fulu_fork_epoch, ForkName::Electra, ForkName::Fulu),
            (spec.gloas_fork_epoch, ForkName::Fulu, ForkName::Gloas),
        ] {
            assert_eq!(spec.fork_at(epoch - 1), before, "epoch {epoch} - 1");
            assert_eq!(spec.fork_at(epoch), after, "epoch {epoch}");
            assert_eq!(spec.fork_at(epoch + 1), after, "epoch {epoch} + 1");
        }

        assert_eq!(spec.fork_at(u64::MAX - 1), ForkName::Gloas, "Heze is unscheduled on mainnet");
    }

    #[test]
    fn fork_at_reaches_heze_after_gloas() {
        let spec =
            SpecConfig { gloas_fork_epoch: 100, heze_fork_epoch: 200, ..SpecConfig::mainnet() };
        assert_eq!(spec.fork_at(199), ForkName::Gloas);
        assert_eq!(spec.fork_at(200), ForkName::Heze);
        assert_eq!(spec.fork_version_at(200), [0x08, 0x00, 0x00, 0x00]);
        assert_eq!(spec.next_fork(150), (spec.heze_fork_version, 200));
    }

    /// A validator client derives signing domains for historical epochs from
    /// the versions this node reports, so every fork in the table — not just
    /// the two silver's own consensus runs — must map to its own version.
    #[test]
    fn fork_version_at_returns_the_version_of_the_fork_active_then() {
        let spec = SpecConfig::mainnet();
        for (epoch, version) in [
            (0, spec.genesis_fork_version),
            (spec.altair_fork_epoch, spec.altair_fork_version),
            (spec.bellatrix_fork_epoch, spec.bellatrix_fork_version),
            (spec.capella_fork_epoch, spec.capella_fork_version),
            (spec.deneb_fork_epoch, spec.deneb_fork_version),
            (spec.deneb_fork_epoch + 1, spec.deneb_fork_version),
            (spec.electra_fork_epoch - 1, spec.deneb_fork_version),
            (spec.electra_fork_epoch, spec.electra_fork_version),
            (spec.fulu_fork_epoch, spec.fulu_fork_version),
            (spec.gloas_fork_epoch - 1, spec.fulu_fork_version),
            (spec.gloas_fork_epoch, spec.gloas_fork_version),
            (u64::MAX - 1, spec.gloas_fork_version),
        ] {
            assert_eq!(spec.fork_version_at(epoch), version, "epoch {epoch}");
        }
    }

    /// Hoodi activates altair through deneb all at epoch 0, so the genesis
    /// version is never the active one and the cascade must report the
    /// highest fork sharing that epoch.
    #[test]
    fn fork_version_at_on_hoodi_reports_the_highest_fork_sharing_an_epoch() {
        let spec = SpecConfig::hoodi();
        for (epoch, version) in [
            (0, spec.deneb_fork_version),
            (spec.electra_fork_epoch - 1, spec.deneb_fork_version),
            (spec.electra_fork_epoch, spec.electra_fork_version),
            (spec.fulu_fork_epoch - 1, spec.electra_fork_version),
            (spec.fulu_fork_epoch, spec.fulu_fork_version),
            (spec.gloas_fork_epoch - 1, spec.fulu_fork_version),
            (spec.gloas_fork_epoch, spec.gloas_fork_version),
        ] {
            assert_eq!(spec.fork_version_at(epoch), version, "epoch {epoch}");
        }
    }

    #[test]
    fn every_fork_maps_to_its_own_version_and_epoch() {
        let spec = SpecConfig::mainnet();
        assert_eq!(ForkName::ALL.map(|fork| spec.fork_version(fork)), [
            spec.genesis_fork_version,
            spec.altair_fork_version,
            spec.bellatrix_fork_version,
            spec.capella_fork_version,
            spec.deneb_fork_version,
            spec.electra_fork_version,
            spec.fulu_fork_version,
            spec.gloas_fork_version,
            spec.heze_fork_version,
        ]);
        assert_eq!(ForkName::ALL.map(|fork| spec.fork_epoch(fork)), [
            0,
            spec.altair_fork_epoch,
            spec.bellatrix_fork_epoch,
            spec.capella_fork_epoch,
            spec.deneb_fork_epoch,
            spec.electra_fork_epoch,
            spec.fulu_fork_epoch,
            spec.gloas_fork_epoch,
            u64::MAX,
        ]);
        assert!(ForkName::ALL.is_sorted(), "ALL is in activation order");
    }

    #[test]
    fn next_fork_still_announces_the_scheduled_gloas_activation() {
        let scheduled = SpecConfig { gloas_fork_epoch: 500_000, ..SpecConfig::mainnet() };
        assert_eq!(scheduled.next_fork(499_999), (scheduled.gloas_fork_version, 500_000));
        assert_eq!(scheduled.next_fork(500_000), (scheduled.gloas_fork_version, u64::MAX));
    }

    #[test]
    fn next_fork_counts_bpo_forks_at_the_current_version() {
        let mainnet = SpecConfig::mainnet();
        let bpo1 = mainnet.blob_schedule[0].epoch;
        let bpo2 = mainnet.blob_schedule[1].epoch;
        assert!(mainnet.fulu_fork_epoch < bpo1);
        assert_eq!(mainnet.next_fork(mainnet.fulu_fork_epoch), (mainnet.fulu_fork_version, bpo1));
        assert_eq!(mainnet.next_fork(bpo1), (mainnet.fulu_fork_version, bpo2));
        assert_eq!(mainnet.next_fork(bpo2), (mainnet.gloas_fork_version, 505600));

        let gloas_after_bpo = SpecConfig { gloas_fork_epoch: bpo2 + 10, ..SpecConfig::mainnet() };
        assert_eq!(gloas_after_bpo.next_fork(bpo1), (gloas_after_bpo.fulu_fork_version, bpo2));
        assert_eq!(
            gloas_after_bpo.next_fork(bpo2),
            (gloas_after_bpo.gloas_fork_version, bpo2 + 10)
        );
    }

    #[test]
    fn fork_at_slot_switches_on_the_activation_epoch_boundary() {
        let spec = SpecConfig { gloas_fork_epoch: 500_000, ..SpecConfig::mainnet() };
        let first_gloas_slot = 500_000 * SLOTS_PER_EPOCH;
        assert_eq!(spec.fork_at_slot(first_gloas_slot - 1), ForkName::Fulu);
        assert_eq!(spec.fork_at_slot(first_gloas_slot), ForkName::Gloas);
    }

    /// These strings go on the wire in `Eth-Consensus-Version` and in the
    /// `version` field of every versioned beacon-API body.
    #[test]
    fn fork_names_match_the_wire_spelling() {
        assert_eq!(
            [
                ForkName::Phase0,
                ForkName::Altair,
                ForkName::Bellatrix,
                ForkName::Capella,
                ForkName::Deneb,
                ForkName::Electra,
                ForkName::Fulu,
                ForkName::Gloas,
            ]
            .map(ForkName::name),
            ["phase0", "altair", "bellatrix", "capella", "deneb", "electra", "fulu", "gloas"]
        );
    }

    /// The constructors and the lookup read `genesis_fork_version` from
    /// opposite ends; a typo in either shows up here.
    #[test]
    fn known_networks_are_named() {
        assert_eq!(SpecConfig::mainnet().network_name(), "mainnet");
        assert_eq!(SpecConfig::hoodi().network_name(), "hoodi");
    }

    /// A config file naming only a network's diffs still identifies it: the
    /// name follows `GENESIS_FORK_VERSION`, not the mainnet defaults filling
    /// in around it.
    #[test]
    fn a_nameless_config_is_named_by_its_fork_version() {
        let sepolia: SpecConfig = toml::from_str(r#"GENESIS_FORK_VERSION = "0x90000069""#).unwrap();
        assert_eq!(sepolia.config_name, None);
        assert_eq!(sepolia.network_name(), "sepolia");
    }

    /// go-eth2-client decodes any `0x`-prefixed hex spec value into a byte
    /// slice, so a devnet's name must not look like one.
    #[test]
    fn a_devnet_is_named_by_its_unprefixed_fork_version() {
        let devnet: SpecConfig = toml::from_str(r#"GENESIS_FORK_VERSION = "0x10000038""#).unwrap();
        assert_eq!(devnet.network_name(), "devnet-10000038");

        let literal =
            SpecConfig { genesis_fork_version: [0x10, 0x00, 0x00, 0x38], ..SpecConfig::mainnet() };
        assert_eq!(literal.network_name(), "devnet-10000038");
    }

    #[test]
    fn an_empty_config_name_is_no_name_at_all() {
        let spec: SpecConfig = toml::from_str(r#"CONFIG_NAME = """#).unwrap();
        assert_eq!(spec.config_name, None);
        assert_eq!(spec.network_name(), "mainnet");
    }

    #[test]
    fn an_explicit_config_name_wins_over_the_fork_version() {
        let spec: SpecConfig = toml::from_str(
            r#"
            CONFIG_NAME = "my-devnet"
            GENESIS_FORK_VERSION = "0x10000038"
            "#,
        )
        .unwrap();
        assert_eq!(spec.network_name(), "my-devnet");
    }

    #[test]
    fn only_a_named_network_can_be_misnamed() {
        let misnamed =
            SpecConfig { config_name: Some("mainnet".to_owned()), ..SpecConfig::hoodi() };
        assert_eq!(misnamed.misnamed_network(), Some("hoodi"));
        assert_eq!(misnamed.network_name(), "mainnet", "the explicit name is still served");

        let agreeing = SpecConfig { config_name: Some("hoodi".to_owned()), ..SpecConfig::hoodi() };
        assert_eq!(agreeing.misnamed_network(), None);

        assert_eq!(SpecConfig::hoodi().misnamed_network(), None, "nothing to disagree with");

        let devnet = SpecConfig {
            config_name: Some("mainnet".to_owned()),
            genesis_fork_version: [0x10, 0x00, 0x00, 0x38],
            ..SpecConfig::mainnet()
        };
        assert_eq!(devnet.misnamed_network(), None, "a devnet fork version names no network");
    }

    /// The comparison is deliberately exact: Teku looks its builtin config up
    /// by the name verbatim, and every upstream config spells it lowercase.
    #[test]
    fn a_miscased_name_still_disagrees_with_its_fork_version() {
        let spec = SpecConfig { config_name: Some("Mainnet".to_owned()), ..SpecConfig::mainnet() };
        assert_eq!(spec.misnamed_network(), Some("mainnet"));
    }

    /// EF `compute_fork_digest` vectors: the schedule entry active at each
    /// epoch mixes into the digest, so a BPO boundary changes it while the
    /// fork version stays put.
    #[test]
    fn ef_fork_digest_vectors() {
        let v6 = [0x06, 0x00, 0x00, 0x00];
        let v61 = [0x06, 0x00, 0x00, 0x01];
        let v7 = [0x07, 0x00, 0x00, 0x00];
        let v71 = [0x07, 0x00, 0x00, 0x01];

        let cases: &[(u64, [u8; 4], B256, [u8; 4])] = &[
            (9, v6, [0; 32], [0xab, 0x3a, 0xe6, 0xc8]),
            (10, v6, [0; 32], [0xab, 0x3a, 0xe6, 0xc8]),
            (11, v6, [0; 32], [0xab, 0x3a, 0xe6, 0xc8]),
            (99, v6, [0; 32], [0xab, 0x3a, 0xe6, 0xc8]),
            (100, v6, [0; 32], [0xdf, 0x67, 0x55, 0x7b]),
            (101, v6, [0; 32], [0xdf, 0x67, 0x55, 0x7b]),
            (150, v6, [0; 32], [0x8a, 0xb3, 0x8b, 0x59]),
            (199, v6, [0; 32], [0x8a, 0xb3, 0x8b, 0x59]),
            (200, v6, [0; 32], [0xd9, 0xb8, 0x14, 0x38]),
            (201, v6, [0; 32], [0xd9, 0xb8, 0x14, 0x38]),
            (250, v6, [0; 32], [0x4e, 0xf3, 0x2a, 0x62]),
            (299, v6, [0; 32], [0x4e, 0xf3, 0x2a, 0x62]),
            (300, v6, [0; 32], [0xca, 0x10, 0x0d, 0x64]),
            (301, v6, [0; 32], [0xca, 0x10, 0x0d, 0x64]),
            (9, v6, [1; 32], [0x89, 0x67, 0x11, 0x11]),
            (9, v6, [2; 32], [0xf4, 0x9b, 0x0e, 0x24]),
            (9, v6, [3; 32], [0x86, 0x54, 0x4e, 0x4f]),
            (100, v6, [1; 32], [0xfd, 0x3a, 0xa2, 0xa2]),
            (100, v6, [2; 32], [0x80, 0xc6, 0xbd, 0x97]),
            (100, v6, [3; 32], [0xf2, 0x09, 0xfd, 0xfc]),
            (9, v61, [0; 32], [0x30, 0xf8, 0xc2, 0x5b]),
            (9, v7, [0; 32], [0x04, 0x32, 0xf5, 0xa9]),
            (9, v71, [0; 32], [0x6e, 0x69, 0xa6, 0x71]),
            (100, v61, [0; 32], [0x44, 0xa5, 0x71, 0xe8]),
            (100, v7, [0; 32], [0x70, 0x6f, 0x46, 0x1a]),
            (100, v71, [0; 32], [0x1a, 0x34, 0x15, 0xc2]),
        ];

        for (epoch, fork_version, gvr, expected) in cases {
            let spec = SpecConfig {
                fulu_fork_epoch: 0,
                fulu_fork_version: *fork_version,
                gloas_fork_epoch: unscheduled(),
                blob_schedule: vec![
                    BlobParameters { epoch: 9, max_blobs_per_block: 9 },
                    BlobParameters { epoch: 100, max_blobs_per_block: 100 },
                    BlobParameters { epoch: 150, max_blobs_per_block: 175 },
                    BlobParameters { epoch: 200, max_blobs_per_block: 200 },
                    BlobParameters { epoch: 250, max_blobs_per_block: 275 },
                    BlobParameters { epoch: 300, max_blobs_per_block: 300 },
                ],
                ..SpecConfig::mainnet()
            };
            let got = spec.fork_digest_at(*epoch, gvr);
            assert_eq!(
                got, *expected,
                "epoch={epoch} fork_version={fork_version:02x?} gvr[0]={:#04x}",
                gvr[0]
            );
        }
    }

    const MAINNET_GVR: B256 = [
        0x4b, 0x36, 0x3d, 0xb9, 0x4e, 0x28, 0x61, 0x20, 0xd7, 0x6e, 0xb9, 0x05, 0x34, 0x0f, 0xdd,
        0x4e, 0x54, 0xbf, 0xe9, 0xf0, 0x6b, 0xf3, 0x3f, 0xf6, 0xcf, 0x5a, 0xd2, 0x7f, 0x51, 0x1b,
        0xfe, 0x95,
    ];

    #[test]
    fn mainnet_fulu_fork_digest_at_419072() {
        let spec = SpecConfig::mainnet();
        assert_eq!(spec.blob_params_at(419072), BlobParameters {
            epoch: 419072,
            max_blobs_per_block: 21
        });
        assert_eq!(spec.fork_digest_at(419072, &MAINNET_GVR), [0x8c, 0x9f, 0x62, 0xfe]);
    }

    #[test]
    fn min_epochs_for_block_requests_mainnet() {
        let spec = SpecConfig { gloas_fork_epoch: 10, ..SpecConfig::mainnet() };
        assert_eq!(spec.min_epochs_for_block_requests(9), 33_024);
        assert_eq!(spec.min_epochs_for_block_requests(10), 14_299);
    }

    #[test]
    fn data_column_retention_starts_at_an_epoch_boundary_from_fulu() {
        let spec = SpecConfig {
            fulu_fork_epoch: 10,
            min_epochs_for_data_column_sidecars_requests: 4,
            ..SpecConfig::mainnet()
        };
        assert_eq!(
            spec.data_column_retention_start_slot(13 * SLOTS_PER_EPOCH + 1),
            10 * SLOTS_PER_EPOCH
        );
        assert_eq!(
            spec.data_column_retention_start_slot(15 * SLOTS_PER_EPOCH + 1),
            11 * SLOTS_PER_EPOCH
        );
    }

    /// A range/root request spanning the Gloas boundary must tag pre- and
    /// post-fork chunks with different context digests.
    #[test]
    fn fork_digest_differs_across_the_gloas_boundary() {
        let spec = SpecConfig { gloas_fork_epoch: 10, ..SpecConfig::mainnet() };
        assert_ne!(spec.fork_digest_at(9, &MAINNET_GVR), spec.fork_digest_at(10, &MAINNET_GVR));
    }

    /// Pre-Fulu the digest is the plain fork-data root: EIP-7892's blob mix
    /// starts at Fulu, so no schedule entry may reach an earlier epoch.
    #[test]
    fn a_pre_fulu_digest_carries_no_blob_mix() {
        let spec = SpecConfig { fulu_fork_epoch: 100, ..SpecConfig::mainnet() };
        let epoch = 99;
        let expected: [u8; 4] = hash_tree_root_fork_data(spec.fork_version_at(epoch), &MAINNET_GVR)
            [..4]
            .try_into()
            .unwrap();
        assert_eq!(spec.fork_digest_at(epoch, &MAINNET_GVR), expected);
    }

    /// ethereum-package's generator writes `SLOT_DURATION_MS` and no
    /// `SECONDS_PER_SLOT`; older configs write only the latter. Both spellings
    /// have to reach the ticker, or a devnet's slot length silently becomes
    /// mainnet's.
    #[test]
    fn either_spelling_of_the_slot_length_is_read() {
        let ms: SpecConfig = toml::from_str("SLOT_DURATION_MS = 6000").unwrap();
        assert_eq!(ms.seconds_per_slot(), 6);
        assert_eq!(ms.slot_duration_ms(), 6000);

        let secs: SpecConfig = toml::from_str("SECONDS_PER_SLOT = 6").unwrap();
        assert_eq!(secs.seconds_per_slot(), 6);
        assert_eq!(secs.slot_duration_ms(), 6000);

        let neither: SpecConfig = toml::from_str("").unwrap();
        assert_eq!(neither.seconds_per_slot(), 12);
        assert_eq!(neither.slot_duration_ms(), 12_000);
    }

    /// A sub-second slot has no whole-second spelling, so the millisecond
    /// value is the one the ticker must use.
    #[test]
    fn a_sub_second_slot_survives_as_milliseconds() {
        let spec: SpecConfig = toml::from_str("SLOT_DURATION_MS = 500").unwrap();
        assert_eq!(spec.slot_duration_ms(), 500);
        assert_eq!(spec.seconds_per_slot(), 0, "no whole second to report");
    }
}
