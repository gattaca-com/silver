use std::time::{Duration, Instant};

use flux::spine::SpineAdapter;
use mio::{Events, Registry};
use silver_common::{
    ClientVersion, ELSyncStatus, EngineHealthEvent, EngineReq, SilverSpine, TCacheError, TCacheId,
    TCacheReader, TCacheTable, TProducer, TReadMode, TapeScratch, TileId,
};
use silver_config::EngineConfig;
use silver_httpcore::TokenRange;

use crate::{
    EngineClient,
    client::{
        HEALTHCHECK_OVERSHOOT, ReqKind, exchange_capabilities, get_client_version, get_sync_status,
    },
    req_handlers::{handle_request, handle_request_no_el},
    resp_handlers::*,
    types::FRAME_SLACK,
};

const HEALTHCHECK_INTERVAL: Duration = Duration::from_secs(10);

pub struct EngineApi {
    /// `None` in unsafe no-EL testing mode — see
    /// [`EngineConfig::unsafe_no_el`].
    pub client: Option<EngineClient>,
    reader: TCacheReader,
    scratch: TapeScratch,
    custody_columns: Option<u128>,

    first_run: bool,
    // The previous intake ran the request queue empty; licenses snapshots.
    drained: bool,
    healthcheck_pending: bool,
    healthcheck_deadline: Instant,
    sync_status: ELSyncStatus,
    version: ClientVersion,
    el_version: Option<ClientVersion>,
}

impl EngineApi {
    /// Sockets the pool can hold registered at once: one per pooled
    /// connection, plus the healthcheck's overshoot of the cap.
    pub const fn max_sockets(max_connections: usize) -> usize {
        max_connections + HEALTHCHECK_OVERSHOOT
    }

    pub fn new(
        registry: &Registry,
        tokens: TokenRange,
        config: EngineConfig,
        tcaches: TCacheTable,
        custody_columns: Option<u128>,
        version: ClientVersion,
    ) -> Self {
        let client = if config.unsafe_no_el {
            silver_log::warn!(
                "engine api in UNSAFE no-EL testing mode: answering all requests VALID"
            );
            None
        } else {
            Some(EngineClient::new(
                registry,
                tokens,
                &config.execution_endpoint,
                &config.jwt_secret,
                config.max_connections,
                Duration::from_secs(config.request_timeout_secs),
            ))
        };
        Self {
            client,
            reader: TCacheReader::new(tcaches),

            first_run: true,
            drained: true,
            healthcheck_pending: false,
            healthcheck_deadline: Instant::now(),
            sync_status: ELSyncStatus::Unknown,
            scratch: TapeScratch::new(FRAME_SLACK),
            custody_columns,
            version,
            el_version: None,
        }
    }

    pub fn grow_custody(&mut self, columns: u128) {
        if let Some(custody) = &mut self.custody_columns {
            assert!(*custody & !columns == 0, "custody only grows");
            *custody = columns;
        }
    }

    pub fn open_tcaches(&mut self) -> Result<(), TCacheError> {
        self.reader.open(
            TCacheId::ControlProcessing,
            "eng_control_processing",
            TReadMode::Sliding,
        )?;
        self.reader.open(
            TCacheId::NetworkProcessing,
            "eng_network_processing",
            TReadMode::Sliding,
        )?;
        self.reader.declare(TCacheId::ControlProcessing, &[TileId::BeaconState]);
        self.reader.declare(TCacheId::NetworkProcessing, &[TileId::BeaconState]);
        Ok(())
    }

    /// Last status the EL reported to `eth_syncing`; `Unknown` until the
    /// first healthcheck completes.
    pub fn sync_status(&self) -> ELSyncStatus {
        self.sync_status
    }

    pub fn el_version(&self) -> Option<ClientVersion> {
        self.el_version
    }

    pub fn intake(
        &mut self,
        adapter: &mut SpineAdapter<SilverSpine>,
        resp_producer: &mut TProducer,
    ) {
        if self.drained {
            self.reader.free();
        } else {
            self.reader.free_undrained();
        }

        if self.client.is_none() {
            // Unsafe no-EL testing mode: report healthy once so peers don't
            // gate on EL liveness, then answer every request with VALID.
            if self.first_run {
                adapter.produce(EngineHealthEvent { sync_status: ELSyncStatus::Synced });
                self.sync_status = ELSyncStatus::Synced;
                self.first_run = false;
            }
            adapter.consume(|req: EngineReq, producers| {
                handle_request_no_el(resp_producer, &req, producers)
            });
            self.drained = true;
            return;
        }
        // Requests stay queued on the spine while every connection is busy and
        // the pool is at max_connections; intake resumes as completions free
        // connections.
        self.drained = false;
        while self.client.as_ref().unwrap().has_capacity() {
            let consumed = adapter.consume_one(|req: EngineReq, producers| {
                handle_request(
                    self.client.as_mut().unwrap(),
                    &mut self.reader,
                    &req,
                    self.custody_columns,
                    producers,
                );
            });
            if !consumed {
                self.drained = true;
                break;
            }
        }
    }

    pub fn spin(
        &mut self,
        adapter: &mut SpineAdapter<SilverSpine>,
        events: &Events,
        resp_producer: &mut TProducer,
    ) {
        {
            let Self {
                client,
                scratch,
                first_run,
                healthcheck_pending,
                healthcheck_deadline,
                sync_status,
                version,
                el_version,
                ..
            } = self;
            let Some(client) = client.as_mut() else { return };

            if !*healthcheck_pending &&
                Instant::now() >= *healthcheck_deadline &&
                client.has_capacity()
            {
                run_healthcheck(
                    client,
                    version,
                    first_run,
                    healthcheck_pending,
                    healthcheck_deadline,
                );
            }

            let mut out = Responses::new(adapter, resp_producer, scratch);
            client.dispatch(events, |req_kind, response| match req_kind {
                ReqKind::Capabilities => handle_capabilities_response(response),
                ReqKind::ClientVersion => *el_version = handle_client_version_response(response),
                ReqKind::Syncing => out.syncing(response, sync_status, healthcheck_pending),
                ReqKind::Fcu(block_root) => out.fcu(block_root, response),
                ReqKind::PreparePayload(spine_id) => out.prepare_payload(spine_id, response),
                ReqKind::NewPayload(block_root) => out.new_payload(block_root, response),
                ReqKind::GetPayloadFetch { spine_id, is_gloas, is_heze } => {
                    out.get_payload(spine_id, is_gloas, is_heze, response)
                }
                ReqKind::GetBlobs { block_root, slot } => out.get_blobs(block_root, slot, response),
            });
        }
    }
}

fn run_healthcheck(
    client: &mut EngineClient,
    version: &ClientVersion,
    first_run: &mut bool,
    healthcheck_pending: &mut bool,
    healthcheck_deadline: &mut Instant,
) {
    if *first_run {
        exchange_capabilities(client);
        get_client_version(client, version);
        *first_run = false;
    }

    get_sync_status(client);
    *healthcheck_deadline = Instant::now() + HEALTHCHECK_INTERVAL;
    *healthcheck_pending = true;
}
