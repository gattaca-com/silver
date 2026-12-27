use std::{
    error::Error,
    io,
    path::Path,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use clap::Parser;
use flux::utils::directories::shmem_dir_queues;
use mimalloc::MiMalloc;
use quinn_proto::{Endpoint, EndpointConfig};
use silver_application_boundary::ApplicationBoundaryTile;
use silver_beacon_state::{BeaconStateTile, SlotTicker, ValidatorCustody};
use silver_beacon_state_data::SLOTS_PER_EPOCH;
use silver_columns::tile::DataColumnsTile;
#[cfg(feature = "alloc-profile")]
use silver_common::metrics::CountingAllocator;
use silver_common::{
    APP_NAME, ClientVersion, GossipTopic, Keypair, MAX_BLOBS_PER_BLOCK, MAX_CLUSTER_MESSAGE_BYTES,
    PeerId, PersistedCustody, ProtoIdentify, RPC_COLUMNS_BYTES, SilverSpine, TCache, TCacheId,
    TCacheProducer, TCacheTable,
    cell_store::{CellStoreConfig, GOSSIP_DELIVERY_RETENTION},
    column_util::data_column_sidecar_len,
    profiler::enable_profiler,
    ssz_view::NUMBER_OF_COLUMNS,
    tracing::initialise_tracing_log_in_background,
    typed,
};
use silver_config::Genesis;
use silver_control::{Controller, sync_engine::SyncEngine};
use silver_discovery::{DiscV5, Discovery};
use silver_gossip::GossipHandler;
use silver_httpcore::Bind;
use silver_network::{
    BacklogMarks, ClusterNodes, Context, InboundLimits, NetworkTile, P2p, TolerantCubicConfig,
};
use silver_peer::PeerManager;
use silver_storage::tile::StorageTile;

use crate::{
    args::Args,
    checkpoint::BootCheckpoint,
    cluster::ClusterStartup,
    layout::{BackgroundCore, CpuSet, Tiles},
};

mod args;
mod checkpoint;
mod cluster;
mod cluster_admin;
mod layout;

#[cfg(not(feature = "alloc-profile"))]
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

#[cfg(feature = "alloc-profile")]
#[global_allocator]
static GLOBAL: CountingAllocator<MiMalloc> = CountingAllocator(MiMalloc);

/// Normal Raft protocol messages only.
const CLUSTER_MESSAGE_TCACHE_SIZE: usize = 1 << 22;

/// By-root request payloads: one root list per request.
const CONTROL_RPC_TCACHE_SIZE: usize = 1 << 20;

/// Attester shufflings, one `u32` per active validator: three epochs of a
/// two-million-validator set, so the two the validator API serves never wait
/// on the one being written.
const BEACON_STATE_TCACHE_SIZE: usize = 1 << 25;
/// Every column of a full block is about 6 MiB.
const PROPOSED_COLUMNS_TCACHE_SIZE: usize = 1 << 24;
const _: () = assert!(
    PROPOSED_COLUMNS_TCACHE_SIZE >=
        2 * NUMBER_OF_COLUMNS * data_column_sidecar_len(MAX_BLOBS_PER_BLOCK),
    "two held proposals must fit without wrapping"
);

/// The commit stays first: telemetry reads the first field as the commit.
const BUILD_INFO: &str = concat!(env!("SILVER_BUILD_COMMIT"), " · ", env!("SILVER_RELEASE_TAG"));

const CLIENT_VERSION: ClientVersion = ClientVersion::silver(env!("SILVER_BUILD_COMMIT"));

fn publish_build_info() -> io::Result<()> {
    let dir = shmem_dir_queues(APP_NAME);
    std::fs::create_dir_all(&dir)?;
    let started = humantime::format_rfc3339_seconds(SystemTime::now());
    std::fs::write(dir.join("build-info"), format!("{BUILD_INFO} · {started}"))
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = Args::parse();
    if let Some(command) = args.command.take() {
        if let Err(error) = command.run() {
            eprintln!("silver: {error}");
            std::process::exit(1);
        }
        return Ok(());
    }

    let config = args.config()?;
    let cpu_set = CpuSet::of_process()?;
    let tile_cores = cpu_set.tile_cores(config.tile_cores());
    cpu_set.check(tile_cores.iter().copied().chain(config.background_core()))?;
    let background = BackgroundCore::new(tile_cores, config.background_core());
    silver_log::set_background_core(background.core, background.shares_tiles);

    let build_info_log = format!("silver build info: {BUILD_INFO}");
    let _tracing = initialise_tracing_log_in_background(
        "silver",
        10,
        None,
        false,
        true,
        Some(&build_info_log),
    );
    if let Err(e) = silver_log::counts::enable(APP_NAME) {
        silver_log::error!(%e, "log counts disabled");
    }
    silver_log::debug!("start");
    silver_log::info!(?tile_cores, ?background, ?cpu_set, "cores");
    config.log_warnings();

    // `#[timed]` is inert until a process opts in.
    enable_profiler(APP_NAME);

    #[cfg(not(feature = "metrics"))]
    if config.metrics.enabled {
        return Err("metrics.enabled requires building silver with --features metrics".into());
    }
    let chain_config = config.chain()?;
    chain_config.claim_data_dir_preset()?;
    let io_worker_cores: &'static [usize] = Box::leak(Box::new([background.core]));

    let boot_checkpoint = BootCheckpoint::load(&chain_config)
        .inspect_err(|e| silver_log::error!(%e, "no boot checkpoint"))?;
    let booting_from_local_checkpoint = !boot_checkpoint.is_empty();
    silver_log::info!("booting from local checkpoint: {booting_from_local_checkpoint}");

    let genesis = Genesis::from_state(boot_checkpoint.ssz())?;

    let wall_epoch = chain_config.wall_epoch(&genesis);
    let fork_digest = chain_config.fork_digest(&genesis)?;
    silver_log::info!("loaded config with fork digest: {}", hex::encode(fork_digest));

    publish_build_info()?;
    chain_config.node_chain(&genesis).publish()?;

    // TCaches
    let network_ingress_producer =
        TCache::producer(TCacheId::NetworkIngress, config.incoming_gossip_tcache_size());
    let control_processing_producer =
        TCache::producer(TCacheId::ControlProcessing, config.incoming_gossip_ssz_tcache_size());
    let control_gossip_producer =
        TCache::producer(TCacheId::ControlGossip, config.outgoing_gossip_tcache_size());
    let network_processing_producer =
        TCache::producer(TCacheId::NetworkProcessing, config.incoming_rpc_tcache_size());
    let rpc_columns_producer = TCache::producer(TCacheId::RpcColumns, RPC_COLUMNS_BYTES);
    let boundary_processing_producer = TCache::producer(
        TCacheId::BoundaryProcessing,
        config.engine_config().incoming_engine_resp_tcache_size,
    );
    let cluster_cache_bytes = if config.cluster_config().is_some() {
        4 * MAX_CLUSTER_MESSAGE_BYTES
    } else {
        CLUSTER_MESSAGE_TCACHE_SIZE
    };
    let cluster_inbound_producer = TCache::producer(TCacheId::ClusterInbound, cluster_cache_bytes);
    let cluster_outbound_producer =
        TCache::producer(TCacheId::ClusterOutbound, cluster_cache_bytes);
    let control_rpc_producer = TCache::producer(TCacheId::ControlRpc, CONTROL_RPC_TCACHE_SIZE);
    let storage_delivery_producer =
        TCache::producer(TCacheId::StorageDelivery, config.outgoing_rpc_tcache_size());
    let beacon_state_handoff_producer =
        TCache::producer(TCacheId::BeaconStateHandoff, BEACON_STATE_TCACHE_SIZE);
    let proposed_columns_producer =
        TCache::producer(TCacheId::ProposedColumns, PROPOSED_COLUMNS_TCACHE_SIZE);

    // Tiles.
    let keypair = Keypair::load_or_create(Path::new(&chain_config.data_dir))?;
    let enr_fork_id = chain_config.spec.enr_fork_id(wall_epoch, fork_digest);
    let persisted_custody = PersistedCustody::new(Path::new(&chain_config.data_dir));
    let custody_group_count =
        persisted_custody.load()?.map_or(0, |raised| raised.custody_group_count);
    let custody_group_count = custody_group_count.max(config.custody_group_count());
    let mut local_enr = config.enr(&keypair, enr_fork_id, custody_group_count)?;

    let spec = Arc::new(chain_config.spec.clone());
    let ticker = SlotTicker::new(genesis.unix_secs, &spec, chain_config.playload_lookahead());

    // Long-lived subnets: advertised from boot (peer retention exempts us
    // from excess-peer pruning); the gossip subscriptions themselves
    // activate once Following — see `Controller::long_lived_pending`.
    let boot_wall_slot = ticker.current_slot();
    let boot_epoch = boot_wall_slot / SLOTS_PER_EPOCH;
    let attnet_count = config.attestation_subnet_count();
    let subnets = local_enr.node_id().attestation_subnets(boot_epoch, attnet_count);
    let mut gossip_topics = config.gossip_topics()?;
    let mut configured_attnets = 0;
    let mut long_lived_syncnets = config.sync_committee_subnets().long_lived();
    // Configured subnet topics subscribe at boot, so duties never leave them.
    for topic in &gossip_topics {
        match *topic {
            GossipTopic::BeaconAttestation(subnet) => configured_attnets |= 1 << subnet,
            GossipTopic::SyncCommittee(subnet) => long_lived_syncnets |= 1 << subnet,
            _ => {}
        }
    }
    let long_lived_attnets = u64::from_le_bytes(subnets) | configured_attnets;
    local_enr.set_attnets(long_lived_attnets.to_le_bytes(), keypair.secret_key())?;
    local_enr.set_syncnets(long_lived_syncnets, keypair.secret_key())?;
    silver_log::info!(enr = local_enr.to_base64(), "local ENR on startup");

    // Cluster configuration
    let data_dir = Path::new(&chain_config.data_dir);
    let cluster_startup = match config.cluster_config() {
        Some(cluster) => Some(ClusterStartup::new(cluster, &local_enr, data_dir)?),
        None => {
            ClusterStartup::warn_unused_journal(data_dir);
            None
        }
    };

    let discv5_addr = config.discovery_bind_addr().expect("no discovery port");
    let p2p_addr = config.p2p_bind_addr().expect("no p2p port");
    let mut discv5 =
        DiscV5::new(config.discovery_config(), *keypair.secret_key(), local_enr, fork_digest);

    let trusted_peers = config.trusted_peers().to_vec();
    let trusted_peer_ips = trusted_peers
        .iter()
        .filter_map(|peer| {
            Some((PeerId::from_secp256k1_pubkey(&peer.enr.public_key().serialize()), peer.ip()?))
        })
        .collect();

    let congestion = TolerantCubicConfig::new(
        config.congestion_delay_rounds(),
        config.congestion_delay_scale(),
        config.congestion_delay_common(),
    );
    let backlog_marks =
        BacklogMarks { high: config.gossip_backlog_high(), low: config.gossip_backlog_low() };
    let server_config = silver_network::create_server_config(&keypair, &congestion)?;
    let p2p_endpoint = P2p::new(
        keypair,
        Endpoint::new(
            Arc::new(EndpointConfig::default()),
            Some(Arc::new(server_config)),
            false,
            None,
        ),
        config.max_connections(),
        trusted_peer_ips,
        InboundLimits {
            gossip_bytes_per_second: config.gossip_max_bytes_per_second(),
            streams_per_second: config.max_inbound_streams_per_second(),
        },
        congestion,
        backlog_marks,
    )
    .with_dial_reserve(config.target_dialled_peers());
    let identify = config.identify(&keypair)?;

    let now = Instant::now();

    for enr in &chain_config.bootstrap_enrs {
        discv5.add_enr(enr, now);
    }

    let das_custody_groups = local_enr.node_id().custody_groups(custody_group_count as u8);
    for i in 0..128 {
        if das_custody_groups & (1 << i) != 0 {
            gossip_topics.push(GossipTopic::DataColumnSidecar(i));
        }
    }

    let partial_columns = config.partial_columns();

    let cell_config = CellStoreConfig::new(spec.clone(), u128::MAX, GOSSIP_DELIVERY_RETENTION)
        .map_err(|error| format!("cell store configuration: {error:?}"))?;
    let control_slot_producer =
        TCache::producer(TCacheId::ControlSlot, cell_config.cache_capacity());
    let (cell_slot, cell_slot_start) = ticker.current_slot_start();

    // Every tile opens the consumers it reads through in `try_init`.
    let tcaches = TCacheTable::from_iter([
        network_ingress_producer.cache_ref(),
        control_processing_producer.cache_ref(),
        control_gossip_producer.cache_ref(),
        network_processing_producer.cache_ref(),
        rpc_columns_producer.cache_ref(),
        boundary_processing_producer.cache_ref(),
        cluster_inbound_producer.cache_ref(),
        cluster_outbound_producer.cache_ref(),
        control_rpc_producer.cache_ref(),
        storage_delivery_producer.cache_ref(),
        beacon_state_handoff_producer.cache_ref(),
        control_slot_producer.cache_ref(),
        proposed_columns_producer.cache_ref(),
    ]);

    let p2p_context = Context {
        gossip_producer: network_ingress_producer,
        rpc_producer: network_processing_producer,
        rpc_columns_producer,
        identify: Some(ProtoIdentify::from((&identify, &keypair))),
        cluster_nodes: config.cluster_config().map(|_| ClusterNodes::default()),
        cluster_inbound_producer,
        evict_ingress: None,
        partial_columns: partial_columns.supports_sending(),
        reader: typed::Reader::new(tcaches),
    };
    p2p_context.assert_ingress_capacity();
    let network_tile = NetworkTile::new(discv5_addr, discv5, p2p_addr, p2p_endpoint, p2p_context)?;

    let checkpoint = boot_checkpoint.decompose(&chain_config.spec);
    let validator_count = checkpoint.state().validators.finalized().validator_count();
    let spine_config = silver_common::SilverSpineConfig::for_validators(validator_count);
    let gossip_handler = GossipHandler::new(
        tcaches,
        control_processing_producer,
        control_gossip_producer,
        Some(silver_common::GossipDomain::new(fork_digest, spec.fork_at_slot(boot_wall_slot))),
        Duration::from_millis(spec.slot_duration_ms()),
        validator_count,
    )?;

    let mut control_tile = Controller::new(
        PeerManager::new(
            keypair.peer_id(),
            trusted_peers,
            gossip_topics,
            config.peer_score_params(),
            config.syncing_config(),
            fork_digest,
            local_enr.into(),
            das_custody_groups,
        ),
        gossip_handler,
        control_rpc_producer,
        tcaches,
        cluster_outbound_producer,
        cluster_startup.as_ref().map(|cluster| cluster.config.clone()),
        SyncEngine::new(
            config.syncing_config(),
            booting_from_local_checkpoint,
            das_custody_groups,
            spec.clone(),
        ),
        spec.clone(),
        long_lived_attnets,
        long_lived_syncnets,
    )?;
    control_tile.set_attestation_subnet_assignment(
        local_enr.node_id(),
        attnet_count,
        configured_attnets,
    );
    control_tile = control_tile
        .with_io_worker_cores(io_worker_cores)
        .with_data_columns_cache(
            cell_config.clone(),
            das_custody_groups,
            control_slot_producer,
            cell_slot,
            cell_slot_start,
            partial_columns,
        )
        .map_err(|error| format!("cell store construction: {error:?}"))?;

    control_tile
        .set_gossip_clock(ticker.clone(), &checkpoint.state().immutable.genesis_validators_root);
    let beacon_state_tile = BeaconStateTile::new(
        ticker.clone(),
        spec.clone(),
        &config.syncing_config(),
        tcaches,
        beacon_state_handoff_producer,
        !config.disable_weak_subjectivity_check(),
        checkpoint,
        config.suggested_fee_recipient(),
        config.engine_config().get_payload_timeout(),
        config.builder_bid_delay(),
        ValidatorCustody::new(local_enr.node_id(), custody_group_count),
        config.surround_epochs(),
    );
    let state_reader = beacon_state_tile.reader();

    let storage_tile = StorageTile::new(
        tcaches,
        storage_delivery_producer,
        state_reader,
        das_custody_groups,
        spec.clone(),
        chain_config.data_dir.clone(),
        booting_from_local_checkpoint,
        io_worker_cores,
    )?;

    let state_reader = beacon_state_tile.reader();
    let data_columns_tile = DataColumnsTile::new(
        tcaches,
        state_reader,
        das_custody_groups,
        spec.clone(),
        SlotTicker::new(genesis.unix_secs, &spec, chain_config.playload_lookahead()),
        proposed_columns_producer,
    )
    .with_data_columns_cache(cell_config, das_custody_groups, cell_slot, cell_slot_start)
    .map_err(|error| format!("cell store construction: {error:?}"))?;

    let beacon_api_binds =
        config.beacon_api_bind().iter().map(String::as_str).map(Bind::parse).collect::<Vec<_>>();
    let application_boundary_tile = ApplicationBoundaryTile::new(
        &beacon_api_binds,
        config.beacon_api_allowed_hosts(),
        config.beacon_api_max_connections(),
        config.beacon_api_idle_timeout(),
        &keypair,
        local_enr,
        &identify,
        &spec,
        config.prewarm_builder_connections().then_some(ticker),
        beacon_state_tile.reader(),
        config.engine_config(),
        config.pbs(),
        config.builder_bid_timeout(),
        tcaches,
        boundary_processing_producer,
        CLIENT_VERSION,
    );

    #[cfg(feature = "metrics")]
    let application_boundary_tile = {
        let mut tile = application_boundary_tile;
        if config.metrics.enabled {
            let addr = tile.listen_metrics(config.metrics.bind, shmem_dir_queues(APP_NAME))?;
            silver_log::info!(%addr, "Prometheus metrics listening");
        }
        tile
    };

    let tiles = Tiles {
        network: network_tile,
        control: control_tile,
        beacon_state: beacon_state_tile,
        data_columns: data_columns_tile,
        storage: storage_tile,
        api: application_boundary_tile,
    };
    SilverSpine::new_with_config(None, spine_config).start(None, None, |spine| {
        tiles.attach(tile_cores, spine);
        // `start` pinned this thread to the CPU set's last core. Moved only
        // now: tile threads inherit its scheduling policy.
        silver_log::boot_in_background();
    });

    Ok(())
}
