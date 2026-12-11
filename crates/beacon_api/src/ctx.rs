#[cfg(test)]
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[cfg(test)]
use silver_beacon_state_data::BeaconStateOwner;
use silver_beacon_state_data::{
    B256, BeaconStateReader, Epoch, PinnedState, SLOTS_PER_EPOCH, SpecConfig, StateReadView, bls,
};
#[cfg(test)]
use silver_common::SyncUpdate;
use silver_common::{ClientVersion, Enr, ForkName, Identify, Keypair};

use crate::{
    NodeStatus,
    beacon::{
        block_submission::ProducedBody, blocks::GenesisBlock, pools::OperationPools,
        proposer_preferences::ProposerPreferences,
    },
    config::spec_body,
    http::{
        ids::is_recognized_id,
        json::{Json, ReadFlags, deposit_contract_body, fork_schedule_body, version_body},
        response::Response,
        router::Request,
    },
    node::{identity::Identity, peers::PeerTable},
    validator::{graffiti::Graffiti, shufflings::PostedShufflings},
};

pub(crate) struct ApiCtx {
    pub(crate) statics: StaticBodies,
    pub(crate) identity: Identity,
    pub(crate) spec: SpecConfig,
    pub(crate) state: BeaconStateReader,
    pub(crate) node_status: NodeStatus,
    pub(crate) peers: PeerTable,
    pub(crate) shufflings: PostedShufflings,
    pub(crate) has_sidecar: bool,
    pub(crate) pools: OperationPools,
    pub(crate) proposer_preferences: ProposerPreferences,
    pub(crate) downloads: usize,
    genesis_validators_root: B256,
    pub(crate) produced_body: ProducedBody,
    pub(crate) genesis_block: Option<GenesisBlock>,
    pub(crate) graffiti: Graffiti,
}

impl ApiCtx {
    pub(crate) fn new(
        keypair: &Keypair,
        local_enr: &Enr,
        identify: &Identify,
        spec: &SpecConfig,
        state: BeaconStateReader,
        has_sidecar: bool,
        version: ClientVersion,
    ) -> Self {
        let (anchor_header, anchor_root, anchor_epoch, genesis_validators_root) = state
            .read(|view: StateReadView<'_>| {
                let slot = view.slot.state();
                (
                    slot.latest_block_header,
                    slot.latest_block_root,
                    slot.slot / SLOTS_PER_EPOCH,
                    view.imm.genesis_validators_root,
                )
            })
            .expect("beacon api needs the anchor state published");
        Self {
            statics: StaticBodies::new(spec),
            identity: Identity::new(keypair, local_enr, identify),
            spec: spec.clone(),
            state,
            node_status: NodeStatus::at_anchor(anchor_header.slot, anchor_root, anchor_epoch),
            peers: PeerTable::new(),
            shufflings: PostedShufflings::default(),
            has_sidecar,
            pools: OperationPools::default(),
            proposer_preferences: ProposerPreferences::default(),
            downloads: 0,
            genesis_validators_root,
            produced_body: ProducedBody::default(),
            genesis_block: GenesisBlock::at_anchor(anchor_root, anchor_header),
            graffiti: Graffiti::new(version),
        }
    }

    pub(crate) fn wall_fork(&self) -> ForkName {
        self.spec.fork_at_slot(self.node_status.wall_slot)
    }

    pub(crate) fn domain(&self, domain_type: u32, epoch: Epoch) -> B256 {
        let fork_version = self.spec.fork_version_at(epoch);
        bls::compute_domain(domain_type, fork_version, &self.genesis_validators_root)
    }

    pub(crate) fn read_state<R>(&self, read: impl FnMut(StateReadView<'_>) -> R) -> R {
        self.state.read(read).expect("beacon api needs the anchor state published")
    }

    /// Resolves `{state_id}` and reads from the state it names, alongside the
    /// flags those schemas require beside `data`. `read` runs under the seqlock
    /// and is re-run whole on retry, so it lifts out what the body needs and
    /// rendering happens afterwards.
    pub(crate) fn state_read<R>(
        &self,
        req: &Request<'_>,
        resp: &mut Response<'_>,
        mut read: impl FnMut(StateReadView<'_>) -> R,
    ) -> Option<StateRead<R>> {
        if !self.serves_state(req, resp) {
            return None;
        }
        let node_status = self.node_status;
        let read = |view: StateReadView<'_>| StateRead {
            flags: read_flags(node_status, &view),
            data: read(view),
        };
        Some(self.read_state(read))
    }

    /// A `{state_id}` read whose body is the envelope around `render`, written
    /// under the read straight into the response. `render` runs again from an
    /// empty body on retry.
    pub(crate) fn state_response(
        &self,
        req: &Request<'_>,
        resp: &mut Response<'_>,
        mut render: impl FnMut(&StateReadView<'_>, &mut Json<'_>),
    ) {
        if !self.serves_state(req, resp) {
            return;
        }
        let node_status = self.node_status;
        resp.json_body(|json| {
            self.read_state(|view| {
                json.restart();
                json.flagged_envelope(read_flags(node_status, &view), |json| render(&view, json));
            });
        });
    }

    /// Resolves `{state_id}` to a state that stays readable through
    /// `BeaconStateReader::read_pinned` until the next finalize, for a body
    /// too large to render under one read.
    pub(crate) fn pin_state(
        &self,
        req: &Request<'_>,
        resp: &mut Response<'_>,
    ) -> Option<PinnedState> {
        if !self.serves_state(req, resp) {
            return None;
        }
        Some(self.state.pin().expect("beacon api needs the anchor state published"))
    }

    /// [`Self::state_response`] whose `render` may refuse the read; the
    /// refusal answers with its code in place of the body.
    pub(crate) fn try_state_response(
        &self,
        req: &Request<'_>,
        resp: &mut Response<'_>,
        mut render: impl FnMut(&StateReadView<'_>, &mut Json<'_>) -> Result<(), (u16, &'static str)>,
    ) {
        if !self.serves_state(req, resp) {
            return;
        }
        let node_status = self.node_status;
        let result = resp.try_json_body(|json| {
            self.read_state(|view| {
                json.restart();
                let mut result = Ok(());
                json.flagged_envelope(read_flags(node_status, &view), |json| {
                    result = render(&view, json);
                });
                result
            })
        });
        if let Err((code, message)) = result {
            resp.error(code, message);
        }
    }

    pub(crate) fn follows_chain(&self, resp: &mut Response<'_>) -> bool {
        if self.node_status.is_following() {
            return true;
        }
        resp.error(503, "api unavailable while the node is syncing");
        false
    }

    /// Whether `{state_id}` names the one state silver serves, having answered
    /// the request when it does not.
    fn serves_state(&self, req: &Request<'_>, resp: &mut Response<'_>) -> bool {
        let state_id = req.params.get("state_id").expect("{state_id} in the route pattern");
        if state_id == "head" {
            return true;
        }
        if is_recognized_id(state_id) {
            resp.error(404, "state not found");
        } else {
            resp.error(400, "invalid state_id");
        }
        false
    }
}

/// One state read: the flags describe the snapshot `data` came from.
pub(crate) struct StateRead<R> {
    pub(crate) flags: ReadFlags,
    pub(crate) data: R,
}

pub(crate) fn read_flags(node_status: NodeStatus, view: &StateReadView<'_>) -> ReadFlags {
    ReadFlags {
        execution_optimistic: node_status.execution_optimistic(),
        finalized: node_status.is_finalized(view.slot.state().latest_block_header.slot),
    }
}

pub(crate) struct StaticBodies {
    pub(crate) version: Vec<u8>,
    pub(crate) spec: Vec<u8>,
    pub(crate) fork_schedule: Vec<u8>,
    pub(crate) deposit_contract: Vec<u8>,
}

impl StaticBodies {
    pub(crate) fn new(spec: &SpecConfig) -> Self {
        Self {
            version: version_body(),
            spec: spec_body(spec),
            fork_schedule: fork_schedule_body(spec),
            deposit_contract: deposit_contract_body(spec),
        }
    }
}

/// A node right after bootstrap: an empty anchor published at slot 0.
#[cfg(test)]
pub(crate) fn anchor_ctx() -> ApiCtx {
    test_ctx(&SpecConfig::mainnet(), BeaconStateOwner::published_empty_test(0).reader())
}

#[cfg(test)]
pub(crate) fn test_ctx(spec: &SpecConfig, state: BeaconStateReader) -> ApiCtx {
    let keypair = Keypair::from_secret(&[1u8; 32]).unwrap();
    let enr = Enr::builder().build(keypair.secret_key()).unwrap();
    let mut identify = Identify::default();
    identify.tcp_ipv4 = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 9000));
    let mut ctx =
        ApiCtx::new(&keypair, &enr, &identify, spec, state, false, ClientVersion::silver(""));
    ctx.node_status.target = Some(SyncUpdate::Following);
    ctx
}
