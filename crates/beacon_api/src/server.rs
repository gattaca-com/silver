use std::{
    collections::HashMap,
    io::{self, Read, Write},
    mem,
    time::{Duration, Instant},
};

use mio::{Events, Interest, Registry, Token, event::Event};
use silver_beacon_state_data::{B256, BeaconStateReader, SpecConfig};
use silver_common::{
    BeaconApiRequest, BeaconApiResponse, BeaconStateEvent, BlockStage, ClientVersion,
    DataColumnsEvent, ELSyncStatus, EngineResp, Enr, ForkName, GossipTopic, HeadChange, Identify,
    Keypair, LocalGossipFailure, LocalGossipResult, PayloadValidationStatus, PeerEvent,
    PreparedPayloadAttributes, SyncUpdate, TCacheError, TCacheProducer, TCacheRead, TCacheTable,
    TProducer, block_root,
    column_util::kzg_commitments_from_sidecar,
    routes,
    ssz_view::{
        ProposerPreferencesView, SignedBeaconBlockView, SignedProposerPreferencesView, StatusView,
    },
    typed,
};
use silver_httpcore::{
    AfterResponse, Bind, ChunkedResponse, ClientResponse, Closed, Listener, ParsedRequest,
    ServerConnection, Stream, TokenRange,
};
use silver_pbs::{BuilderConfig, PreferenceFailures, PreferencesBody, SidecarCall};

use crate::{
    HeadStatus, NodeStatus,
    beacon::blocks::Kind,
    ctx::ApiCtx,
    entry_signatures::EntrySignatures,
    events::{
        self, Channel, ChannelSet, HeadEvent, finalized_checkpoint::FinalizedCheckpoints,
        head_verdict::HeadVerdict,
    },
    http::{
        allowed_hosts::AllowedHosts,
        json::Json,
        response::{Batch, DownloadBody, Response},
        router::{Outcome, Router},
    },
    node::peers::Peer,
    routes::{ROUTES, SERVED_WHILE_SYNCING},
    submission::{
        AcceptedEntry, BuilderForward, Integration, MAX_SUBMISSION_ENTRIES, RecentImports,
        Submission, SubmissionFailure, failure_message,
    },
    validator::{
        aggregate_attestation::AggregateRequest, execution_payload_envelope::EnvelopeRequest,
        produce_block::ProduceBlockRequest, sync_contribution::SyncCommitteeContributionRequest,
    },
};

const MAX_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

// A body at the read cap needs about 2.2 Mbit/s to arrive in time. Bodies
// that matter, such as blocks, are useless after one 12 s slot anyway.
const REQUEST_DEADLINE: Duration = Duration::from_secs(60);

/// Two of the largest bodies at once: half the `beacon_api_requests` queue,
/// leaving the rest to the blocks and requests that share it.
const MAX_OUTSTANDING_SUBMISSIONS: usize = 2 * MAX_SUBMISSION_ENTRIES;

/// nginx's `lingering_close` caps: how long a connection that has already
/// answered may wait between the peer's bytes, and how long the whole drain
/// may run before the slot is taken back.
struct Linger {
    idle: Duration,
    total: Duration,
}

impl Default for Linger {
    fn default() -> Self {
        Self { idle: Duration::from_secs(5), total: Duration::from_secs(30) }
    }
}

/// Quiet subscriptions must survive the request idle timeout. Keep-alive
/// comments also exercise the write path when no events are published.
struct StreamLimits {
    send_deadline: Duration,
    keep_alive_every: Duration,
}

impl Default for StreamLimits {
    fn default() -> Self {
        Self { send_deadline: Duration::from_secs(30), keep_alive_every: Duration::from_secs(15) }
    }
}

struct Connection {
    stream: Stream,
    state: State,
}

enum State {
    Requests(Requests),
    Subscription(Subscription),
    Download(Download),
}

struct Requests {
    http: ServerConnection,
    last_activity: Instant,
    receiving_since: Option<Instant>,
    linger_since: Option<Instant>,
    pending: Option<Pending>,
}

enum Pending {
    Block { request_id: u64, kind: Kind },
    Aggregate { request_id: u64, request: AggregateRequest },
    Contribution { request_id: u64, request: SyncCommitteeContributionRequest },
    ProducedBlock { request_id: u64, request: Box<ProduceBlockRequest> },
    Envelope { request_id: u64, request: EnvelopeRequest },
    Submission(PendingSubmission),
    BlindedBlockLock { request_id: u64, ssz: TCacheRead },
    SidecarResponse { request_id: u64, call_path: SidecarCall },
    BuilderPreferences { request_id: u64 },
}

/// Request ids span the whole body from `first_id`, one per entry, so an
/// answer's offset is its entry's index; entries that failed before
/// validation are never asked about.
struct PendingSubmission {
    first_id: u64,
    body_len: usize,
    unanswered: usize,
    failures: Vec<SubmissionFailure>,
    forward: Option<BuilderForward>,
    integration: Integration,
}

impl PendingSubmission {
    fn body_index(&self, request_id: u64) -> Option<usize> {
        let offset = usize::try_from(request_id.checked_sub(self.first_id)?).ok()?;
        (offset < self.body_len).then_some(offset)
    }

    fn awaits(&self, request_id: u64) -> bool {
        self.body_index(request_id).is_some()
    }

    /// Returns the builder forward once every entry is broadcast: the builder
    /// releases the payload on the block, not on its import.
    fn record(
        &mut self,
        request_id: u64,
        result: LocalGossipResult,
        block_root: Option<B256>,
        imports: &RecentImports,
    ) -> Option<BuilderForward> {
        let body_index = self.body_index(request_id).expect("awaited");
        self.unanswered -= 1;
        match result {
            Ok(()) if self.integration.awaits_import() => {
                self.integration.on_published(block_root);
                self.integration.update(imports, Instant::now());
            }
            Ok(()) => {}
            Err(failure) => {
                if !self.failures.iter().any(|failed| failed.body_index == body_index) {
                    let message = failure_message(failure);
                    self.failures.push(SubmissionFailure { body_index, message });
                }
            }
        }
        let published = self.unanswered == 0 && self.failures.is_empty();
        if published { self.forward.take() } else { None }
    }

    fn settled(&self) -> bool {
        let integration_known =
            matches!(self.integration, Integration::Integrated | Integration::BroadcastOnly);
        self.unanswered == 0 && (!self.failures.is_empty() || integration_known)
    }

    fn respond(&self, resp: &mut Response<'_>) {
        if !self.failures.is_empty() {
            resp.indexed_failures(&self.failures);
        } else if self.integration == Integration::BroadcastOnly {
            resp.status_only(202);
        } else {
            resp.status_only(200);
        }
    }
}

impl Pending {
    /// Emits the requests `outcome` waits on, numbered from `first_id`, and
    /// returns how many ids they took.
    fn defer(
        outcome: Outcome,
        first_id: u64,
        emit: &mut impl FnMut(BeaconApiRequest),
    ) -> (Self, u64) {
        match outcome {
            Outcome::AwaitingBlock(block) => {
                emit(block.storage_request(first_id));
                (Self::Block { request_id: first_id, kind: block.kind }, 1)
            }
            Outcome::AwaitingAggregate(request) => {
                emit(request.state_request(first_id));
                (Self::Aggregate { request_id: first_id, request }, 1)
            }
            Outcome::AwaitingContribution(request) => {
                emit(request.state_request(first_id));
                (Self::Contribution { request_id: first_id, request }, 1)
            }
            Outcome::AwaitingProducedBlock(request) => {
                emit(request.state_request(first_id));
                (Self::ProducedBlock { request_id: first_id, request: Box::new(request) }, 1)
            }
            Outcome::AwaitingEnvelope(request) => {
                emit(request.state_request(first_id));
                (Self::Envelope { request_id: first_id, request }, 1)
            }
            Outcome::AwaitingVerdicts(submission) => {
                for &AcceptedEntry { body_index, topic, ssz } in &submission.accepted {
                    let request_id = first_id + body_index as u64;
                    let validation = submission.validation;
                    emit(match (submission.envelope, submission.block) {
                        (Some(publication), _) => BeaconApiRequest::PublishPayloadEnvelope {
                            request_id,
                            ssz,
                            blob_data_included: publication.blob_data_included,
                            validation,
                        },
                        (None, Some(block)) => BeaconApiRequest::PublishBlock {
                            request_id,
                            ssz,
                            validation,
                            block_root: block.root,
                            hashed_body: block.hashed_body,
                        },
                        (None, None) => {
                            BeaconApiRequest::LocalGossip { request_id, topic, ssz, validation }
                        }
                    });
                }
                let body_len = submission.body_len();
                let pending = PendingSubmission {
                    first_id,
                    body_len,
                    unanswered: submission.accepted.len(),
                    failures: submission.failures,
                    forward: submission.forward,
                    integration: submission.integration,
                };
                (Self::Submission(pending), body_len as u64)
            }
            Outcome::AwaitingSidecarResponse(call_path) => {
                (Self::SidecarResponse { request_id: first_id, call_path }, 1)
            }
            Outcome::AwaitingBuilderPreferences { .. } => {
                (Self::BuilderPreferences { request_id: first_id }, 1)
            }
            Outcome::AwaitingBlindedBlockLock { ssz, block_root } => {
                emit(BeaconApiRequest::LockBlindedBlock { request_id: first_id, ssz, block_root });
                (Self::BlindedBlockLock { request_id: first_id, ssz }, 1)
            }
            Outcome::Response(_) | Outcome::Stream(_) | Outcome::Download(_) => {
                unreachable!("answered without deferring")
            }
        }
    }

    fn awaits(&self, request_id: u64) -> bool {
        match self {
            Self::Block { request_id: awaited, .. } |
            Self::Aggregate { request_id: awaited, .. } |
            Self::Contribution { request_id: awaited, .. } |
            Self::ProducedBlock { request_id: awaited, .. } |
            Self::Envelope { request_id: awaited, .. } |
            Self::BlindedBlockLock { request_id: awaited, .. } |
            Self::SidecarResponse { request_id: awaited, .. } |
            Self::BuilderPreferences { request_id: awaited } => *awaited == request_id,
            Self::Submission(pending) => pending.awaits(request_id),
        }
    }
}

struct Subscription {
    body: ChunkedResponse,
    channels: ChannelSet,
}

/// The pump renders the next batch once the last has left the buffer, so a
/// client reading slowly holds back only its own body.
struct Download {
    body: ChunkedResponse,
    source: DownloadBody,
    rendered_all: bool,
}

impl Connection {
    fn new(stream: Stream, now: Instant) -> Self {
        Self { stream, state: State::Requests(Requests::new(now)) }
    }

    fn requests_mut(&mut self) -> Option<&mut Requests> {
        match &mut self.state {
            State::Requests(requests) => Some(requests),
            State::Subscription(_) | State::Download(_) => None,
        }
    }

    fn pending(&self) -> Option<&Pending> {
        match &self.state {
            State::Requests(requests) => requests.pending.as_ref(),
            State::Subscription(_) | State::Download(_) => None,
        }
    }

    fn awaits(&self, request_id: u64) -> bool {
        self.pending().is_some_and(|pending| pending.awaits(request_id))
    }

    /// Buffered requests behind the subscription are abandoned; subsequent
    /// inbound bytes are discarded.
    fn subscribed(self, channels: ChannelSet, now: Instant) -> Self {
        let State::Requests(requests) = self.state else {
            unreachable!("only a request handler begins a stream")
        };
        let body = requests.http.into_stream(now);
        Self { stream: self.stream, state: State::Subscription(Subscription { body, channels }) }
    }

    fn downloading(self, source: DownloadBody, now: Instant) -> Self {
        let State::Requests(requests) = self.state else {
            unreachable!("only a request handler begins a download")
        };
        let body = requests.http.into_stream(now);
        let download = Download { body, source, rendered_all: false };
        Self { stream: self.stream, state: State::Download(download) }
    }

    fn expired(
        &self,
        now: Instant,
        idle_timeout: Duration,
        linger: &Linger,
        streams: &StreamLimits,
    ) -> bool {
        match &self.state {
            State::Requests(requests) => requests.expired(now, idle_timeout, linger),
            State::Subscription(subscription) => {
                subscription.body.stalled(now, streams.send_deadline)
            }
            State::Download(download) => download.body.stalled(now, streams.send_deadline),
        }
    }

    fn handle_event<F: FnMut(&ParsedRequest<'_>, &mut Vec<u8>)>(
        &mut self,
        registry: &Registry,
        event: &Event,
        now: Instant,
        request_handler: &mut F,
    ) -> io::Result<bool> {
        match &mut self.state {
            State::Requests(requests) => {
                requests.handle_event(&mut self.stream, registry, event, now, request_handler)
            }
            State::Subscription(subscription) => {
                subscription.handle_event(&mut self.stream, registry, event, now)
            }
            State::Download(download) => {
                download.handle_event(&mut self.stream, registry, event, now)
            }
        }
    }
}

impl Requests {
    fn new(now: Instant) -> Self {
        Self {
            http: ServerConnection::new(),
            last_activity: now,
            receiving_since: None,
            linger_since: None,
            pending: None,
        }
    }

    fn overdue(&self, now: Instant, deadline: Duration) -> bool {
        self.receiving_since.is_some_and(|since| now.duration_since(since) > deadline)
    }

    /// A 408 can always be framed: the deadline runs only while a request is
    /// arriving, before anything is framed for it.
    fn time_out(
        &mut self,
        stream: &mut Stream,
        registry: &Registry,
        token: Token,
    ) -> io::Result<()> {
        debug_assert!(self.pending.is_none(), "an answered request is not arriving");
        self.receiving_since = None;
        self.http.reject_timed_out();
        registry.reregister(stream, token, Interest::WRITABLE)
    }

    /// A lingering connection has answered already, so it lives by the linger
    /// caps rather than by the idle deadline that holds a served connection
    /// open for its client's next request.
    fn expired(&self, now: Instant, idle_timeout: Duration, linger: &Linger) -> bool {
        let quiet_for = now.duration_since(self.last_activity);
        match self.linger_since {
            Some(since) => quiet_for > linger.idle || now.duration_since(since) > linger.total,
            None => quiet_for > idle_timeout,
        }
    }

    /// Draining unread input before closing avoids a TCP reset that could
    /// prevent the peer from receiving the response.
    fn drain(&mut self, stream: &mut Stream, now: Instant) -> bool {
        match drop_inbound(stream, self.http.discard_space()) {
            None => true,
            Some(0) => false,
            Some(_) => {
                self.last_activity = now;
                false
            }
        }
    }

    fn handle_event<F: FnMut(&ParsedRequest<'_>, &mut Vec<u8>)>(
        &mut self,
        stream: &mut Stream,
        registry: &Registry,
        event: &Event,
        now: Instant,
        request_handler: &mut F,
    ) -> io::Result<bool> {
        if self.linger_since.is_some() {
            return Ok(self.drain(stream, now));
        }

        if event.is_readable() {
            // A full buffer always leaves something to answer with: a body
            // declared past the cap is answered from headers already buffered,
            // and a head past its limit is answered 431 long before the cap.
            // The answer, not the exhaustion, is what ends the connection.
            loop {
                let Ok(space) = self.http.read_space() else { break };
                match stream.read(space) {
                    Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                    Ok(n) => {
                        self.last_activity = now;
                        self.receiving_since.get_or_insert(now);
                        self.http.commit_read(n);
                    }
                    Err(e) if would_block(&e) => break,
                    Err(e) if interrupted(&e) => continue,
                    Err(e) => return Err(e),
                }
            }

            if self.http.dispatch(request_handler) {
                self.receiving_since = None;
                registry.reregister(stream, event.token(), Interest::WRITABLE)?;
            }
            return Ok(false);
        }

        if event.is_writable() {
            if !self.http.pending_write().is_empty() {
                loop {
                    match stream.write(self.http.pending_write()) {
                        Ok(0) => {
                            return Err(io::Error::new(io::ErrorKind::WriteZero, "write returned 0"))
                        }
                        Ok(n) => {
                            self.last_activity = now;
                            self.http.commit_write(n);
                            if self.http.pending_write().is_empty() {
                                break;
                            }
                        }
                        Err(e) if would_block(&e) => return Ok(false),
                        Err(e) if interrupted(&e) => continue,
                        Err(e) => return Err(e),
                    }
                }
                match self.http.after_response(request_handler) {
                    AfterResponse::Close => return Ok(true),
                    AfterResponse::Linger => {
                        // The FIN tells the peer its answer is whole while the
                        // socket stays readable, so a body still on its way is
                        // drained instead of resetting the connection that
                        // carried the answer.
                        stream.shutdown_write()?;
                        self.linger_since = Some(now);
                        registry.reregister(stream, event.token(), Interest::READABLE)?;
                        return Ok(self.drain(stream, now));
                    }
                    AfterResponse::ResponsePending => {
                        registry.reregister(stream, event.token(), Interest::WRITABLE)?
                    }
                    AfterResponse::AwaitRequest => {
                        registry.reregister(stream, event.token(), Interest::READABLE)?
                    }
                }
            }
            return Ok(false);
        }

        Ok(false)
    }
}

impl Subscription {
    /// `false` once the subscriber is gone, its registration dropped.
    fn deliver(
        &mut self,
        stream: &mut Stream,
        registry: &Registry,
        token: Token,
        chunk: &[u8],
        now: Instant,
    ) -> bool {
        let outcome = self.body.deliver(stream, chunk, now).and_then(|interest| match interest {
            Some(interest) => registry.reregister(stream, token, interest).map_err(Closed::Lost),
            None => Ok(()),
        });
        match outcome {
            Ok(()) => true,
            Err(Closed::AtCap { pending }) => {
                silver_log::warn!(
                    "beacon api subscriber would exceed send cap with {pending} bytes already pending, closing"
                );
                let _ = registry.deregister(stream);
                false
            }
            Err(Closed::Lost(e)) => {
                silver_log::warn!("beacon api subscriber lost: {e}");
                let _ = registry.deregister(stream);
                false
            }
        }
    }

    fn handle_event(
        &mut self,
        stream: &mut Stream,
        registry: &Registry,
        event: &Event,
        now: Instant,
    ) -> io::Result<bool> {
        if event.is_readable() && drop_inbound(stream, self.body.discard_space()).is_none() {
            return Ok(true);
        }

        if event.is_writable() && self.body.drain_into(stream, now)? {
            registry.reregister(stream, event.token(), Interest::READABLE)?;
        }

        Ok(false)
    }
}

impl Download {
    /// `Ok(true)` once the whole body has left.
    fn handle_event(
        &mut self,
        stream: &mut Stream,
        registry: &Registry,
        event: &Event,
        now: Instant,
    ) -> io::Result<bool> {
        if event.is_readable() && drop_inbound(stream, self.body.discard_space()).is_none() {
            return Ok(true);
        }
        if event.is_writable() && self.body.drain_into(stream, now)? {
            if self.rendered_all {
                return Ok(true);
            }
            registry.reregister(stream, event.token(), Interest::READABLE)?;
        }
        Ok(false)
    }

    /// Renders and sends the next batch if the last one has left. `Ok(true)`
    /// once the whole body has left.
    fn advance(
        &mut self,
        stream: &mut Stream,
        registry: &Registry,
        token: Token,
        ctx: &ApiCtx,
        now: Instant,
    ) -> io::Result<bool> {
        if !self.body.pending_write().is_empty() {
            return Ok(false);
        }
        let mut batch = Batch::Superseded;
        let fits = self.body.push_rendered(now, |out| batch = self.source.render_next(ctx, out));
        assert!(fits, "a batch fits the send cap");
        // The torn batch is never written: the connection closes first.
        if batch == Batch::Superseded {
            return Err(io::Error::other("a finalize superseded the pinned state"));
        }
        if batch == Batch::Last {
            assert!(self.body.push_last(now), "the last chunk fits behind a batch");
            self.rendered_all = true;
        }
        if self.body.drain_into(stream, now)? {
            return Ok(self.rendered_all);
        }
        registry.reregister(stream, token, Interest::READABLE | Interest::WRITABLE)?;
        Ok(false)
    }
}

/// Returns the bytes discarded before `WouldBlock`, or `None` on EOF or
/// an unrecoverable read error.
fn drop_inbound(stream: &mut Stream, scratch: &mut [u8]) -> Option<usize> {
    let mut dropped = 0;
    loop {
        match stream.read(scratch) {
            Ok(0) => return None,
            Ok(n) => dropped += n,
            Err(e) if would_block(&e) => return Some(dropped),
            Err(e) if interrupted(&e) => continue,
            Err(_) => return None,
        }
    }
}

/// Schedules the idle scan so that `pump` walks the connection map at most
/// once per `interval` instead of on every busy-poll iteration.
struct IdleSweep {
    timeout: Duration,
    interval: Duration,
    next: Instant,
}

impl IdleSweep {
    fn new(timeout: Duration) -> Self {
        let interval = MAX_SWEEP_INTERVAL.min(timeout / 4);
        Self { timeout, interval, next: Instant::now() + interval }
    }

    fn due(&mut self, now: Instant) -> bool {
        if now < self.next {
            return false;
        }
        self.next = now + self.interval;
        true
    }
}

pub struct BeaconApi {
    registry: Registry,
    tokens: TokenRange,
    listeners: Vec<Listener>,
    max_connections: usize,
    idle: IdleSweep,
    request_deadline: Duration,
    linger: Linger,
    streams: StreamLimits,
    last_keep_alive: Instant,
    next_connection_offset: usize,
    connections: HashMap<Token, Connection>,
    downloads: Vec<Token>,
    frame: Vec<u8>,
    allowed_hosts: AllowedHosts,
    router: Router,
    ctx: ApiCtx,
    next_request_id: u64,
    head_verdict: HeadVerdict,
    reader: typed::Reader<routes::BeaconApi>,
    payload_attributes_wanted: bool,
    latest_payload_attributes: LatestPayloadAttributes,
    /// Connections whose published block still awaits its import.
    awaiting_import: Vec<Token>,
    recent_imports: RecentImports,
    entry_signatures: EntrySignatures,
    finalized_checkpoints: FinalizedCheckpoints,
}

impl BeaconApi {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        registry: &Registry,
        tokens: TokenRange,
        binds: &[Bind],
        allowed_hosts: &[String],
        max_connections: usize,
        idle_timeout: Duration,
        keypair: &Keypair,
        local_enr: Enr,
        identify: &Identify,
        spec: &SpecConfig,
        state: BeaconStateReader,
        has_sidecar: bool,
        tcaches: TCacheTable,
        version: ClientVersion,
    ) -> Self {
        assert!(!binds.is_empty(), "beacon api needs at least one bind");
        let tokens_needed = binds.len().checked_add(max_connections);
        assert!(
            tokens_needed.is_some_and(|needed| needed <= tokens.span()),
            "beacon api needs a token per listener and per connection: {} listeners plus a cap \
             of {max_connections} does not fit a span of {}",
            binds.len(),
            tokens.span()
        );

        let registry = registry.try_clone().expect("mio Registry::try_clone failed");
        let listeners = binds
            .iter()
            .enumerate()
            .map(|(index, bind)| {
                let mut listener = Listener::bind(bind)
                    .unwrap_or_else(|e| panic!("beacon api bind {bind:?}: {e}"));
                registry.register(&mut listener, tokens.at(index), Interest::READABLE).unwrap();
                listener
            })
            .collect::<Vec<_>>();

        let finalized_checkpoints = state
            .read(|view| FinalizedCheckpoints::at_anchor(&view))
            .expect("beacon api needs the anchor state published");
        Self {
            registry,
            tokens,
            max_connections,
            idle: IdleSweep::new(idle_timeout),
            request_deadline: REQUEST_DEADLINE,
            linger: Linger::default(),
            streams: StreamLimits::default(),
            last_keep_alive: Instant::now(),
            next_connection_offset: listeners.len(),
            listeners,
            connections: HashMap::new(),
            downloads: Vec::new(),
            frame: Vec::new(),
            allowed_hosts: AllowedHosts::new(allowed_hosts),
            router: Router::new(ROUTES, SERVED_WHILE_SYNCING),
            ctx: ApiCtx::new(keypair, &local_enr, identify, spec, state, has_sidecar, version),
            next_request_id: 0,
            head_verdict: HeadVerdict::default(),
            reader: typed::Reader::new(tcaches),
            payload_attributes_wanted: false,
            latest_payload_attributes: LatestPayloadAttributes::default(),
            awaiting_import: Vec::new(),
            recent_imports: RecentImports::default(),
            entry_signatures: EntrySignatures::new(),
            finalized_checkpoints,
        }
    }

    pub fn open_tcaches(&mut self) -> Result<(), TCacheError> {
        self.reader.open()
    }

    pub fn local_addrs(&self) -> Vec<Bind> {
        self.listeners.iter().map(Listener::local_addr).collect()
    }

    pub fn node_status(&self) -> &NodeStatus {
        &self.ctx.node_status
    }

    pub fn handle_beacon_state_event(&mut self, event: BeaconStateEvent) {
        match event {
            BeaconStateEvent::Status {
                ssz,
                latest_block_slot,
                wall_slot,
                head_optimistic,
                head_roots,
                head_payload,
                head_ptc,
                build_on_full,
                head_change,
                epoch_transition,
                ..
            } => {
                let block_root = *StatusView::head_root(&ssz);
                // The tile recomputes its head on the same verdict; the
                // replacement Status is already on its way.
                let verdict = self.head_verdict.verdict(&block_root);
                if verdict == Some(PayloadValidationStatus::Invalid) {
                    return;
                }
                let optimistic = head_optimistic && verdict.is_none();
                self.ctx.node_status.head = HeadStatus { slot: latest_block_slot, optimistic };
                self.ctx.node_status.head_root = block_root;
                if let Some(roots) = head_roots {
                    self.ctx.node_status.head_state_root = roots.state_root;
                }
                self.ctx.node_status.head_payload = head_payload;
                self.ctx.node_status.head_ptc = head_ptc;
                self.ctx.node_status.build_on_full = build_on_full;
                self.ctx.node_status.wall_slot = wall_slot;
                self.ctx.proposer_preferences.on_slot(wall_slot);
                self.ctx.node_status.finalized_epoch = StatusView::finalized_epoch(&ssz);
                if let Some(genesis) = &mut self.ctx.genesis_block {
                    genesis.learn_state_root(&self.ctx.state);
                }
                self.publish_finalized_checkpoint();
                if head_change == HeadChange::None || !self.ctx.node_status.is_following() {
                    return;
                }
                let Some(roots) = head_roots else {
                    return;
                };

                let head = HeadEvent {
                    slot: StatusView::head_slot(&ssz),
                    block_root,
                    roots,
                    payload: head_payload,
                    epoch_transition,
                    execution_optimistic: optimistic,
                };
                if let Some(head) = self.head_verdict.on_head(head) {
                    self.publish_head(&head);
                }
                self.publish_head_v2(&head);
            }
            BeaconStateEvent::BlockReceived {
                slot,
                block_root,
                stage: BlockStage::Applied,
                ..
            } => {
                if let Some(imports) = self.watched_imports() {
                    imports.on_imported(&block_root);
                }
                self.publish_block(slot, &block_root)
            }
            BeaconStateEvent::BlockReceived {
                block_root, stage: BlockStage::AlreadyKnown, ..
            } => {
                if let Some(imports) = self.watched_imports() {
                    imports.on_already_known(&block_root);
                }
            }
            BeaconStateEvent::BlockRejected { block_root, .. } => {
                if let Some(imports) = self.watched_imports() {
                    imports.on_rejected(&block_root);
                }
            }
            BeaconStateEvent::AttestersShuffling { id, indices } => {
                let posted = self.reader.acquire_in::<routes::BeaconStateHandoff>(indices);
                match posted.buffer() {
                    Ok((bytes, _)) => self.ctx.shufflings.record(id, bytes),
                    Err(e) => {
                        silver_log::warn!(?e, epoch = id.epoch, "posted shuffling unavailable")
                    }
                }
            }
            BeaconStateEvent::PoolChange(change) => {
                let reader = &mut self.reader;
                self.ctx.pools.apply(change, |ssz| {
                    let handed_off = reader.acquire_in::<routes::BeaconStateHandoff>(ssz);
                    match handed_off.buffer() {
                        Ok((bytes, _)) => Some(bytes.into()),
                        Err(e) => {
                            silver_log::warn!(?e, "pooled slashing overwritten before mirroring");
                            None
                        }
                    }
                })
            }
            BeaconStateEvent::PayloadAttributes(attributes) => {
                self.publish_payload_attributes(&attributes)
            }
            BeaconStateEvent::EnvelopeAvailable {
                slot, block_root, newly_verified: true, ..
            } => self.publish_execution_payload_available(slot, &block_root),
            _ => {}
        }
    }

    /// Rendered with no subscriber too, for one that arrives before the next
    /// announcement.
    fn publish_payload_attributes(&mut self, attributes: &PreparedPayloadAttributes) {
        let acquired = attributes
            .withdrawals
            .map(|ssz| self.reader.acquire_in::<routes::BeaconStateHandoff>(ssz));
        let withdrawals = match acquired.as_ref().map(|acquired| acquired.buffer()) {
            None => &[][..],
            Some(Ok((withdrawals, _))) => withdrawals,
            Some(Err(e)) => {
                silver_log::warn!(
                    ?e,
                    slot = attributes.proposal_slot,
                    "prepared withdrawals unavailable to payload_attributes"
                );
                return;
            }
        };
        let fork = self.ctx.spec.fork_at_slot(attributes.proposal_slot);
        let gloas = fork >= ForkName::Gloas;
        let mut frame = mem::take(&mut self.latest_payload_attributes.frame);
        frame_event(&mut frame, "payload_attributes", |json| {
            json.versioned_envelope(fork.name(), |json| {
                json.payload_attributes_event(attributes, withdrawals, gloas)
            })
        });
        self.fan_out(Some(Channel::PayloadAttributes), &frame, Instant::now());
        self.latest_payload_attributes =
            LatestPayloadAttributes { proposal_slot: attributes.proposal_slot, frame };
    }

    fn replay_payload_attributes(&mut self, token: Token, now: Instant) {
        let Self { latest_payload_attributes: latest, connections, registry, ctx, .. } = self;
        if latest.frame.is_empty() || latest.proposal_slot < ctx.node_status.wall_slot {
            return;
        }
        let Some(Connection { stream, state: State::Subscription(subscription) }) =
            connections.get_mut(&token)
        else {
            return;
        };
        if !subscription.deliver(stream, registry, token, &latest.frame, now) {
            connections.remove(&token);
        }
    }

    pub fn handle_engine_resp(&mut self, resp: EngineResp) {
        let EngineResp::NewPayload(r) = resp else { return };
        if let Some(imports) = self.watched_imports() {
            imports.on_execution(&r.block_root, r.status);
        }
        let gloas_head = self.ctx.spec.gloas_active_at_slot(self.ctx.node_status.head.slot);
        if !self.ctx.node_status.is_following() || gloas_head {
            return;
        }
        let Some(head) = self.head_verdict.on_verdict(r.block_root, r.status) else { return };
        self.ctx.node_status.head.optimistic = false;
        self.publish_head(&head);
    }

    /// Imports are recorded only while a published block awaits its own.
    fn watched_imports(&mut self) -> Option<&mut RecentImports> {
        (!self.awaiting_import.is_empty()).then_some(&mut self.recent_imports)
    }

    /// Answers published blocks whose import settled or ran out of time.
    fn settle_imports(&mut self, submissions: &mut TProducer, now: Instant) -> bool {
        let mut answered = false;
        let mut i = 0;
        while let Some(&token) = self.awaiting_import.get(i) {
            let requests = self.connections.get_mut(&token).and_then(Connection::requests_mut);
            if let Some(requests) = requests &&
                let Some(Pending::Submission(pending)) = &mut requests.pending
            {
                pending.integration.update(&self.recent_imports, now);
                if pending.settled() {
                    pending.respond(&mut Response::new(requests.http.write_buf_mut(), submissions));
                    requests.pending = None;
                    self.resume_writing(token);
                    answered = true;
                } else if pending.integration.awaits_import() {
                    i += 1;
                    continue;
                }
            }
            self.awaiting_import.swap_remove(i);
        }
        answered
    }

    pub fn handle_sync_update(&mut self, update: SyncUpdate) {
        self.ctx.node_status.target = Some(update);
    }

    pub fn set_el_sync_status(&mut self, el: ELSyncStatus) {
        self.ctx.node_status.el = el;
    }

    pub fn set_el_version(&mut self, el: Option<ClientVersion>) {
        self.ctx.graffiti.el = el;
    }

    pub fn handle_peer_event(&mut self, event: PeerEvent) {
        match event {
            PeerEvent::P2pNewConnection { p2p_peer_id, peer_id_full, ip, port, local_dial } => {
                let peer = Peer { id: peer_id_full, ip, port, inbound: !local_dial };
                self.ctx.peers.insert(p2p_peer_id, peer);
            }
            PeerEvent::P2pDisconnect { p2p_peer, peer_id } => {
                self.ctx.peers.remove(peer_id, p2p_peer)
            }
            PeerEvent::LocalEnr { enr } => self.ctx.identity.set_enr(&enr),
            PeerEvent::SendGossip { topic: GossipTopic::BeaconBlock, ssz, .. } => {
                self.publish_relayed_block(ssz)
            }
            PeerEvent::SendGossip { topic: GossipTopic::BeaconAttestation(_), ssz, .. } => {
                self.publish_relayed_attestation(ssz)
            }
            PeerEvent::SendGossip { topic: GossipTopic::ProposerPreferences, ssz, .. } => {
                self.publish_relayed_proposer_preferences(ssz)
            }
            _ => {}
        }
    }

    /// Attestations arrive at thousands per slot, so the tcache read and
    /// render are skipped unless someone listens.
    fn publish_relayed_attestation(&mut self, ssz: TCacheRead) {
        if !self.has_subscriber(Channel::SingleAttestation) {
            return;
        }
        let attestation = self.reader.acquire_in::<routes::PersistCaches>(ssz);
        match attestation.buffer() {
            Ok((buf, _)) => match buf.try_into() {
                Ok(buf) => self.publish(Channel::SingleAttestation, "single_attestation", |json| {
                    json.single_attestation_event(buf)
                }),
                Err(_) => silver_log::warn!(len = buf.len(), "relayed attestation is misframed"),
            },
            Err(e) => {
                silver_log::warn!(?e, "relayed attestation unavailable to single_attestation")
            }
        }
    }

    fn publish_relayed_proposer_preferences(&mut self, ssz: TCacheRead) {
        let preferences = self.reader.acquire_in::<routes::PersistCaches>(ssz);
        match preferences.buffer() {
            Ok((buf, _)) => match buf.try_into() {
                Ok(buf) => {
                    if self.ctx.proposer_preferences.record(buf, self.ctx.node_status.wall_slot) &&
                        self.has_subscriber(Channel::ProposerPreferences)
                    {
                        let slot = ProposerPreferencesView::proposal_slot(
                            SignedProposerPreferencesView::message(buf),
                        );
                        let version = self.ctx.spec.fork_at_slot(slot).name();
                        self.publish(
                            Channel::ProposerPreferences,
                            "proposer_preferences",
                            |json| {
                                json.versioned_envelope(version, |json| {
                                    json.signed_proposer_preferences(buf)
                                })
                            },
                        );
                    }
                }
                Err(_) => {
                    silver_log::warn!(len = buf.len(), "relayed proposer preferences are misframed")
                }
            },
            Err(e) => {
                silver_log::warn!(?e, "relayed proposer preferences unavailable to beacon api")
            }
        }
    }

    fn want_payload_attributes(&mut self, wanted: bool, emit: &mut impl FnMut(BeaconApiRequest)) {
        if wanted != self.payload_attributes_wanted {
            self.payload_attributes_wanted = wanted;
            emit(BeaconApiRequest::PayloadAttributesWanted(wanted));
        }
    }

    fn has_subscriber(&self, channel: Channel) -> bool {
        self.connections.values().any(|conn| match &conn.state {
            State::Subscription(subscription) => subscription.channels.contains(channel),
            State::Requests(_) | State::Download(_) => false,
        })
    }

    fn publish_relayed_block(&mut self, ssz: TCacheRead) {
        if !self.has_subscriber(Channel::BlockGossip) {
            return;
        }
        let block = self.reader.acquire_in::<routes::PersistCaches>(ssz);
        match block.buffer() {
            Ok((buf, _)) => {
                let slot = SignedBeaconBlockView::slot(buf);
                let root = block_root(buf, self.ctx.spec.body_fork_at_slot(slot));
                self.publish_block_gossip(slot, &root);
            }
            Err(e) => silver_log::warn!(?e, "relayed block unavailable to block_gossip"),
        }
    }

    pub fn handle_data_columns_event(&mut self, event: DataColumnsEvent) {
        if let DataColumnsEvent::Validated { block_root, column_index, slot, ssz, .. } = event {
            let sidecar = ssz.acquire(&mut self.reader);
            match sidecar.buffer() {
                Ok((bytes, _)) => self.publish_data_column_sidecar(
                    &block_root,
                    column_index,
                    slot,
                    kzg_commitments_from_sidecar(bytes),
                ),
                Err(e) => {
                    silver_log::warn!(?e, "validated sidecar unavailable to data_column_sidecar")
                }
            }
        }
    }

    /// Import notifications can precede payload validation, so events are
    /// marked optimistic without consulting the current verdict. Repeated
    /// notifications are not deduplicated.
    pub fn publish_block(&mut self, slot: u64, block_root: &[u8; 32]) {
        self.publish(Channel::Block, "block", |json| json.block_event(slot, block_root, true));
    }

    fn publish_head(&mut self, head: &HeadEvent) {
        self.publish(Channel::Head, "head", |json| json.head_event(head));
    }

    fn publish_head_v2(&mut self, head: &HeadEvent) {
        let fork_name = self.ctx.spec.fork_at_slot(head.slot).name();
        self.publish(Channel::HeadV2, "head_v2", |json| json.head_v2_event(head, fork_name));
    }

    fn publish_finalized_checkpoint(&mut self) {
        let Some(event) = self.finalized_checkpoints.advance(&self.ctx.state) else { return };
        let optimistic = self.ctx.node_status.execution_optimistic();
        self.publish(Channel::FinalizedCheckpoint, "finalized_checkpoint", |json| {
            json.finalized_checkpoint_event(&event, optimistic)
        });
    }

    fn publish_execution_payload_available(&mut self, slot: u64, block_root: &B256) {
        if !self.ctx.node_status.is_following() {
            return;
        }
        self.publish(Channel::ExecutionPayloadAvailable, "execution_payload_available", |json| {
            json.execution_payload_available_event(slot, block_root)
        });
    }

    /// Repeated roots are not deduplicated.
    pub fn publish_block_gossip(&mut self, slot: u64, block_root: &[u8; 32]) {
        self.publish(Channel::BlockGossip, "block_gossip", |json| {
            json.block_gossip_event(slot, block_root)
        });
    }

    pub fn publish_data_column_sidecar(
        &mut self,
        block_root: &[u8; 32],
        column_index: u64,
        slot: u64,
        kzg_commitments: Option<&[u8]>,
    ) {
        self.publish(Channel::DataColumnSidecar, "data_column_sidecar", |json| {
            json.data_column_sidecar_event(block_root, column_index, slot, kzg_commitments)
        });
    }

    fn publish(&mut self, channel: Channel, event: &str, render: impl FnOnce(&mut Json<'_>)) {
        let mut frame = mem::take(&mut self.frame);
        frame_event(&mut frame, event, render);
        self.fan_out(Some(channel), &frame, Instant::now());
        self.frame = frame;
    }

    /// Returns whether any output was queued, so the pump can report work.
    fn fan_out(&mut self, channel: Option<Channel>, chunk: &[u8], now: Instant) -> bool {
        let Self { connections, registry, .. } = self;
        let mut pushed = false;
        connections.retain(|token, conn| {
            let Connection { stream, state: State::Subscription(subscription) } = conn else {
                return true;
            };
            if channel.is_some_and(|channel| !subscription.channels.contains(channel)) {
                return true;
            }
            let open = subscription.deliver(stream, registry, *token, chunk, now);
            pushed |= open;
            open
        });
        pushed
    }

    /// What a handler deferred to another tile: framed into the waiting
    /// connection once everything it awaits has answered, or dropped if that
    /// connection closed meanwhile.
    /// `submissions` is where handlers publish; framing a deferred answer
    /// publishes nothing.
    /// A blinded block whose lock is held goes to the sidecar through
    /// `to_sidecar`, and its request waits on the sidecar's answer.
    /// `to_builder` gets a published block and the URL of the builder whose
    /// bid it commits to.
    pub fn handle_response(
        &mut self,
        response: BeaconApiResponse,
        submissions: &mut TProducer,
        to_sidecar: &mut impl FnMut(u64, SidecarCall, &[u8]),
        to_builder: &mut impl FnMut(&str, &[u8]),
    ) {
        let request_id = response.request_id();
        let Some(token) = self.token_awaiting(request_id) else {
            silver_log::debug!(request_id, "answer for a connection already closed");
            return;
        };

        let Self { connections, reader, ctx, recent_imports, .. } = self;
        let requests = connections
            .get_mut(&token)
            .and_then(Connection::requests_mut)
            .expect("found awaiting above");

        if let (
            BeaconApiResponse::LocalGossipResponse { response: Ok(()), .. },
            Some(Pending::BlindedBlockLock { ssz, .. }),
        ) = (&response, &requests.pending) &&
            let Ok(block) = submissions.read_buffer(*ssz)
        {
            to_sidecar(request_id, SidecarCall::SubmitBlindedBlock, block);
            requests.pending = Some(Pending::SidecarResponse {
                request_id,
                call_path: SidecarCall::SubmitBlindedBlock,
            });
            return;
        }

        let mut forward = None;
        let mut resp = Response::new(requests.http.write_buf_mut(), submissions);
        let settled = match (response, requests.pending.as_mut().expect("found awaiting above")) {
            (BeaconApiResponse::Block { block, .. }, Pending::Block { kind, .. }) => {
                kind.respond(&mut resp, block, reader, ctx);
                true
            }
            (
                BeaconApiResponse::AggregateAttestation { ssz, .. },
                Pending::Aggregate { request, .. },
            ) => {
                request.respond(&mut resp, ssz, reader, &ctx.spec);
                true
            }
            (
                BeaconApiResponse::SyncCommitteeContribution { ssz, .. },
                Pending::Contribution { request, .. },
            ) => {
                request.respond(&mut resp, ssz, reader);
                true
            }
            (
                BeaconApiResponse::ProducedBlock { block, .. },
                Pending::ProducedBlock { request, .. },
            ) => {
                if let Ok(produced) = &block {
                    let slot_duration = Duration::from_millis(ctx.spec.slot_duration_ms());
                    ctx.produced_body.hold(*produced, reader, Instant::now() + slot_duration);
                }
                request.respond(&mut resp, block, reader, &ctx.spec);
                true
            }
            (
                BeaconApiResponse::ExecutionPayloadEnvelope { envelope, .. },
                Pending::Envelope { request, .. },
            ) => {
                request.respond(&mut resp, envelope, reader, &ctx.spec);
                true
            }
            (
                BeaconApiResponse::LocalGossipResponse { response, .. },
                Pending::BlindedBlockLock { .. },
            ) => {
                match response {
                    Ok(()) => resp.error(500, "the block could not be read"),
                    Err(failure) => {
                        resp.error(lock_failure_code(failure), failure_message(failure))
                    }
                }
                true
            }
            (
                BeaconApiResponse::LocalGossipResponse { response, block_root, .. },
                Pending::Submission(pending),
            ) => {
                forward = pending.record(request_id, response, block_root, recent_imports);
                let settled = pending.settled();
                if settled {
                    pending.respond(&mut resp);
                }
                settled
            }
            _ => unreachable!("a request id is answered by the tile it was sent to"),
        };
        // Read once `resp` releases `submissions`.
        if let Some(BuilderForward { url, ssz }) = forward {
            match submissions.read_buffer(ssz) {
                Ok(block) => to_builder(&url, block),
                Err(error) => {
                    silver_log::warn!(?error, url = &*url, "published block gone; not forwarded")
                }
            }
        }
        if settled {
            requests.pending = None;
            self.resume_writing(token);
        }
    }

    pub fn handle_sidecar_response(
        &mut self,
        request_id: u64,
        answer: Result<ClientResponse<'_>, &str>,
        submissions: &mut TProducer,
    ) {
        let answered = self.answer_awaiting(request_id, submissions, |pending, response| {
            let Pending::SidecarResponse { call_path, .. } = pending else {
                unreachable!("awaiting a sidecar answer");
            };
            response.sidecar_response(call_path, answer);
        });
        if !answered {
            silver_log::debug!(request_id, "sidecar answer for a connection already closed");
        }
    }

    pub fn handle_builder_preferences_response(
        &mut self,
        request_id: u64,
        failures: PreferenceFailures<'_>,
        submissions: &mut TProducer,
    ) {
        let answered = self.answer_awaiting(request_id, submissions, |pending, response| {
            let Pending::BuilderPreferences { .. } = pending else {
                unreachable!("awaiting builder answers");
            };
            response.builder_preferences_response(failures);
        });
        if !answered {
            silver_log::debug!(request_id, "builder answers for a connection already closed");
        }
    }

    /// `false` when the connection awaiting `request_id` has closed.
    fn answer_awaiting(
        &mut self,
        request_id: u64,
        submissions: &mut TProducer,
        answer: impl FnOnce(Pending, &mut Response<'_>),
    ) -> bool {
        let Some(token) = self.token_awaiting(request_id) else { return false };
        let requests = self
            .connections
            .get_mut(&token)
            .and_then(Connection::requests_mut)
            .expect("found awaiting above");
        let pending = requests.pending.take().expect("found awaiting above");
        answer(pending, &mut Response::new(requests.http.write_buf_mut(), submissions));
        self.resume_writing(token);
        true
    }

    /// The builders a block request still waiting on `request_id` names.
    pub fn builder_config(&self, request_id: u64) -> Option<BuilderConfig<'_>> {
        self.connections.values().find_map(|conn| match conn.pending()? {
            Pending::ProducedBlock { request_id: awaited, request } if *awaited == request_id => {
                request.builder_config()
            }
            _ => None,
        })
    }

    fn token_awaiting(&self, request_id: u64) -> Option<Token> {
        self.connections.iter().find_map(|(token, conn)| conn.awaits(request_id).then_some(*token))
    }

    fn resume_writing(&mut self, token: Token) {
        let conn = self.connections.get_mut(&token).expect("connection exists");
        if let Err(e) = self.registry.reregister(&mut conn.stream, token, Interest::WRITABLE) {
            silver_log::warn!("beacon api connection lost: {e}");
            let _ = self.registry.deregister(&mut conn.stream);
            self.connections.remove(&token);
        }
    }

    pub fn pump(
        &mut self,
        events: &Events,
        submissions: &mut TProducer,
        emit: &mut impl FnMut(BeaconApiRequest),
        to_sidecar: &mut impl FnMut(u64, SidecarCall, &[u8]),
        to_builders: &mut impl FnMut(u64, PreferencesBody<'_>),
    ) -> bool {
        let now = Instant::now();
        self.ctx.produced_body.release_expired(now);
        self.reader.free();

        let mut did_work = false;
        for event in events.iter() {
            // The batch is the whole loop's; only tokens inside this server's
            // range are its own sockets.
            let Some(offset) = self.tokens.offset_of(event.token()) else { continue };
            did_work |= if offset < self.listeners.len() {
                self.accept_all(offset, now)
            } else {
                self.serve(event, now, submissions, emit, to_sidecar, to_builders)
            };
        }

        did_work |= self.advance_downloads(now);
        if !self.awaiting_import.is_empty() {
            did_work |= self.settle_imports(submissions, now);
        }

        if self.idle.due(now) {
            did_work |= self.time_out_requests(now);
            did_work |= self.close_expired(now);
            // Subscribers also leave on failed writes and reads, so the
            // last one is noticed here, within a sweep interval.
            let wanted = self.has_subscriber(Channel::PayloadAttributes);
            self.want_payload_attributes(wanted, emit);
        }
        if now.duration_since(self.last_keep_alive) >= self.streams.keep_alive_every {
            self.last_keep_alive = now;
            did_work |= self.fan_out(None, events::KEEP_ALIVE, now);
        }

        did_work
    }

    /// One batch per download per pump, so a download shares the tile with
    /// everything else it serves.
    fn advance_downloads(&mut self, now: Instant) -> bool {
        let Self { downloads, connections, registry, ctx, .. } = self;
        let mut rendered = false;
        downloads.retain(|token| {
            let Some(conn) = connections.get_mut(token) else { return false };
            let State::Download(download) = &mut conn.state else { return false };
            rendered |= download.body.pending_write().is_empty();
            let finished = match download.advance(&mut conn.stream, registry, *token, ctx, now) {
                Ok(finished) => finished,
                Err(e) => {
                    silver_log::warn!("beacon api download cut short: {e}");
                    true
                }
            };
            if finished {
                let _ = registry.deregister(&mut conn.stream);
                connections.remove(token);
            }
            !finished
        });
        ctx.downloads = downloads.len();
        rendered
    }

    fn accept_all(&mut self, listener_index: usize, now: Instant) -> bool {
        let mut did_work = false;
        loop {
            let mut stream = match self.listeners[listener_index].accept() {
                Ok(stream) => stream,
                Err(e) if would_block(&e) => break,
                Err(e) => {
                    silver_log::warn!("accept failed: {e}");
                    break;
                }
            };

            did_work = true;
            // Accept-and-close at the cap: with edge-triggered registration,
            // leaving the stream in the backlog would go silent until the next
            // SYN retriggers the listener.
            if self.connections.len() >= self.max_connections {
                silver_log::warn!(
                    "beacon api connection cap {} reached, dropping new connection",
                    self.max_connections
                );
                continue;
            }
            let token = self.take_connection_token();
            self.registry.register(&mut stream, token, Interest::READABLE).unwrap();
            self.connections.insert(token, Connection::new(stream, now));
        }
        did_work
    }

    fn serve(
        &mut self,
        event: &Event,
        now: Instant,
        submissions: &mut TProducer,
        emit: &mut impl FnMut(BeaconApiRequest),
        forward_to_sidecar: &mut impl FnMut(u64, SidecarCall, &[u8]),
        to_builders: &mut impl FnMut(u64, PreferencesBody<'_>),
    ) -> bool {
        let token = event.token();
        let Some(conn) = self.connections.get_mut(&token) else { return false };
        let mut dispatched = Outcome::Response(None);
        let Self {
            registry, allowed_hosts, router, ctx, next_request_id, entry_signatures, ..
        } = self;
        let outcome = conn.handle_event(registry, event, now, &mut |req, out| {
            dispatched = if allowed_hosts.allows(req.host) {
                router.dispatch(req, ctx, submissions, entry_signatures, out)
            } else {
                silver_log::warn!(host = req.host, "request for a host not allowed refused");
                Response::new(out, submissions).error(403, "host not allowed");
                Outcome::Response(None)
            };
            // The body is borrowed only here; `Pending::defer` below numbers
            // the wait with the same id.
            match dispatched {
                Outcome::AwaitingSidecarResponse(call_path) => {
                    forward_to_sidecar(*next_request_id, call_path, req.body)
                }
                Outcome::AwaitingBuilderPreferences { is_json } => {
                    let body = if is_json {
                        PreferencesBody::Json(req.body)
                    } else {
                        PreferencesBody::Ssz(req.body)
                    };
                    to_builders(*next_request_id, body);
                }
                _ => {}
            }
        });
        if let Outcome::Response(Some(request)) = dispatched {
            emit(request);
        }
        match outcome {
            Ok(false) => match dispatched {
                Outcome::Response(_) => {}
                Outcome::Download(source) => {
                    let conn = self.connections.remove(&token).expect("looked up above");
                    self.connections.insert(token, conn.downloading(source, now));
                    // A closed download's token may be reused before the pump
                    // prunes it.
                    if !self.downloads.contains(&token) {
                        self.downloads.push(token);
                    }
                    self.ctx.downloads = self.downloads.len();
                }
                Outcome::Stream(channels) => {
                    let conn = self.connections.remove(&token).expect("looked up above");
                    self.connections.insert(token, conn.subscribed(channels, now));
                    // Beacon State announces the next slot to a first
                    // subscriber; a later one hears the latest announcement.
                    if channels.contains(Channel::PayloadAttributes) {
                        if self.payload_attributes_wanted {
                            self.replay_payload_attributes(token, now);
                        }
                        self.want_payload_attributes(true, emit);
                    }
                }
                Outcome::AwaitingVerdicts(submission) if !self.admits(&submission) => {
                    silver_log::warn!(
                        entries = submission.accepted.len(),
                        "submission refused: too many entries awaiting their verdicts"
                    );
                    let requests = self.deferring(token);
                    let mut resp = Response::new(requests.http.write_buf_mut(), submissions);
                    resp.error(503, "too many submissions awaiting publication, retry shortly");
                    self.resume_writing(token);
                }
                deferred => {
                    let (pending, ids_used) = Pending::defer(deferred, self.next_request_id, emit);
                    self.next_request_id += ids_used;
                    if matches!(&pending, Pending::Submission(p) if p.integration.awaits_import()) {
                        self.awaiting_import.push(token);
                    }
                    self.deferring(token).pending = Some(pending);
                }
            },
            Ok(true) => {
                let _ = self.registry.deregister(&mut conn.stream);
                self.connections.remove(&token);
            }
            Err(e) => {
                silver_log::warn!("connection error: {e}");
                let _ = self.registry.deregister(&mut conn.stream);
                self.connections.remove(&token);
            }
        };
        true
    }

    fn deferring(&mut self, token: Token) -> &mut Requests {
        self.connections
            .get_mut(&token)
            .and_then(Connection::requests_mut)
            .expect("only a request handler defers")
    }

    /// A body of one entry is admitted past the budget: the connection cap
    /// bounds those, and a refused block would cost its proposal.
    fn admits(&self, submission: &Submission) -> bool {
        submission.body_len() == 1 ||
            self.outstanding_submissions() + submission.accepted.len() <=
                MAX_OUTSTANDING_SUBMISSIONS
    }

    /// Counted from the connections' own waits, so a connection that closes
    /// or times out gives its share back with it.
    fn outstanding_submissions(&self) -> usize {
        self.connections
            .values()
            .filter_map(|conn| match conn.pending()? {
                Pending::Submission(pending) => Some(pending.unanswered),
                _ => None,
            })
            .sum()
    }

    /// Connections close in any order while the cursor only advances, so the
    /// offset it lands on may still be held. The range holds every socket the
    /// server can register at once, so probing forward ends on a free one.
    fn take_connection_token(&mut self) -> Token {
        assert!(
            self.connections.len() < self.max_connections,
            "beacon api connection cap {} must gate every token taken",
            self.max_connections
        );
        loop {
            let offset = self.next_connection_offset;
            self.next_connection_offset =
                if offset + 1 >= self.tokens.span() { self.listeners.len() } else { offset + 1 };
            let token = self.tokens.at(offset);
            if !self.connections.contains_key(&token) {
                return token;
            }
        }
    }

    /// Any byte refreshes the idle deadline, so only this bounds a request
    /// that keeps arriving a little at a time.
    fn time_out_requests(&mut self, now: Instant) -> bool {
        let Self { connections, registry, request_deadline, .. } = self;
        let mut timed_out = false;
        connections.retain(|token, conn| {
            let State::Requests(requests) = &mut conn.state else { return true };
            if !requests.overdue(now, *request_deadline) {
                return true;
            }
            timed_out = true;
            silver_log::warn!(
                "beacon api request still incomplete after {request_deadline:?}, answering 408"
            );
            if let Err(e) = requests.time_out(&mut conn.stream, registry, *token) {
                silver_log::warn!("beacon api 408 could not be queued, closing: {e}");
                let _ = registry.deregister(&mut conn.stream);
                return false;
            }
            true
        });
        timed_out
    }

    fn close_expired(&mut self, now: Instant) -> bool {
        let Self { connections, registry, idle, linger, streams, .. } = self;
        let before = connections.len();
        connections.retain(|_, conn| {
            if !conn.expired(now, idle.timeout, linger, streams) {
                return true;
            }
            match &conn.state {
                State::Subscription(subscription) => silver_log::warn!(
                    "beacon api subscriber made no write progress for over {:?} with {} bytes pending, closing",
                    streams.send_deadline,
                    subscription.body.pending_write().len()
                ),
                State::Download(download) => silver_log::warn!(
                    "beacon api download made no write progress for over {:?} with {} bytes pending, closing",
                    streams.send_deadline,
                    download.body.pending_write().len()
                ),
                State::Requests(Requests { linger_since: Some(since), .. }) => silver_log::warn!(
                    "beacon api connection still sending {:?} after its answer, closing",
                    now.duration_since(*since)
                ),
                State::Requests(requests) => silver_log::warn!(
                    "beacon api connection idle for {:?}, closing",
                    now.duration_since(requests.last_activity)
                ),
            }
            let _ = registry.deregister(&mut conn.stream);
            false
        });
        connections.len() != before
    }
}

/// The last `payload_attributes` event, for a subscriber that arrives after
/// it was sent.
#[derive(Default)]
struct LatestPayloadAttributes {
    proposal_slot: u64,
    frame: Vec<u8>,
}

fn frame_event(frame: &mut Vec<u8>, event: &str, render: impl FnOnce(&mut Json<'_>)) {
    frame.clear();
    write!(frame, "event: {event}\ndata: ").unwrap();
    let data_start = frame.len();
    render(&mut Json::new(frame));
    debug_assert!(
        !frame[data_start..].contains(&b'\n'),
        "a multi-line body needs one data: line per line"
    );
    frame.extend_from_slice(b"\n\n");
}

fn would_block(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::WouldBlock
}

fn interrupted(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::Interrupted
}

fn lock_failure_code(failure: LocalGossipFailure) -> u16 {
    match failure {
        LocalGossipFailure::NotSynced => 503,
        LocalGossipFailure::TimedOut |
        LocalGossipFailure::LockPending |
        LocalGossipFailure::Internal => 500,
        _ => 400,
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{BufRead, BufReader},
        net::{SocketAddr, TcpStream},
        os::unix::net::UnixStream,
        path::Path,
        sync::LazyLock,
        thread::JoinHandle,
        time::Instant,
    };

    use serde_json::Value;
    use silver_beacon_state_data::{
        BeaconState, BeaconStateOwner, BodyFork, EpochStateFinalized, FAR_FUTURE_EPOCH,
        SLOTS_PER_EPOCH, ValSeed,
    };
    use silver_common::{
        BlockLookup, BlockSource, ColumnOrigin, EngineNewPayloadResp, ForkName, GossipDomain,
        HeadRoots, LOCAL_GOSSIP_STREAM_ID, LocalGossipFailure, MessageId, Nanos, P2pStreamId,
        PayloadFrame, PayloadResolution, PeerConnectionId, ProduceBlockFailure, ProducedBlock,
        ServedBlock, SszCache, StreamProtocol, TCache, TCacheId, TCacheProducer, TProducer,
        TReadMode, TileId,
        block_body::{BeaconBlockBodyFulu, EMPTY_SYNC_AGGREGATE},
        body_root,
        ssz_view::{
            ATTESTATION_FIXED, BEACON_BLOCK_BODY_FIXED, BYTES_PER_BLOB, BYTES_PER_KZG_COMMITMENT,
            DATA_COLUMN_SIDECAR_GLOAS_MIN, DATA_COLUMN_SIDECAR_MIN, EXECUTION_PAYLOAD_FIXED,
            SIGNED_BEACON_BLOCK_MIN, SINGLE_ATT_SIZE, STATUS_V2_SIZE,
            SYNC_COMMITTEE_CONTRIBUTION_SIZE,
        },
        test_util::{TestReader, empty_signed_envelope},
    };
    use silver_httpcore::Readiness;

    use super::*;
    use crate::{
        beacon::{
            block_submission::tests::{blinded_block, gloas_block},
            operations::tests::{entry, entry_targeting, signature as attestation_signature},
            proposer_preferences::tests as preferences,
        },
        submission::{Submission, tests as submission},
        testing::{answer, dispatch_into, json, posting, request, submissions},
    };

    /// Longer than any test's 10 s spin deadline: the idle sweep never reaps.
    const LONG_TIMEOUT: Duration = Duration::from_secs(60);

    /// The sole tenant of its readiness loop, which the tile owns in
    /// production and every test here owns for itself.
    struct Server {
        readiness: Readiness,
        api: BeaconApi,
        /// Stands in for the `outgoing_rpc` tcache storage serves from.
        served: TProducer,
        handoff: TProducer,
        /// Stands in for the `beacon_api_requests` queue.
        requests: Vec<BeaconApiRequest>,
        /// Stands in for the boundary tile's producer handlers publish into.
        submissions: TProducer,
        /// Stands in for the PBS client: each request id, path and body
        /// handed to it.
        sidecar: Vec<(u64, SidecarCall, Vec<u8>)>,
        /// Each builder url and the block forwarded to it.
        forwarded: Vec<(String, Vec<u8>)>,
        /// Each `builder_preferences` request id and its body.
        preferences: Vec<(u64, Vec<u8>)>,
    }

    impl Server {
        fn new(
            tokens: TokenRange,
            binds: &[Bind],
            max_connections: usize,
            idle_timeout: Duration,
        ) -> Self {
            let readiness = Readiness::new(1024);
            let keypair = Keypair::from_secret(&[1u8; 32]).unwrap();
            let local_enr = Enr::empty(keypair.secret_key()).unwrap();
            let cache = TCache::producer(TCacheId::StorageDelivery, 1 << 16);
            let handoff = TCache::producer(TCacheId::BeaconStateHandoff, 1 << 16);
            let submissions = TCache::producer(TCacheId::BoundaryProcessing, 1 << 20);
            let tcaches = TCacheTable::from_iter(
                [
                    TCacheId::ControlProcessing,
                    TCacheId::NetworkProcessing,
                    TCacheId::ControlSlot,
                    TCacheId::RpcColumns,
                ]
                .map(|id| TCache::producer(id, 1 << 16).cache_ref())
                .into_iter()
                .chain([
                    cache.cache_ref(),
                    submissions.cache_ref(),
                    handoff.cache_ref(),
                ]),
            );
            let mut api = BeaconApi::new(
                readiness.registry(),
                tokens,
                binds,
                &["x".to_owned()],
                max_connections,
                idle_timeout,
                &keypair,
                local_enr,
                &Identify::default(),
                &SpecConfig::mainnet(),
                submission::signing_state(0).reader(),
                false,
                tcaches,
                ClientVersion::silver(""),
            );
            api.open_tcaches().unwrap();
            api.ctx.node_status.target = Some(SyncUpdate::Following);
            Self {
                readiness,
                api,
                served: cache,
                handoff,
                requests: Vec::new(),
                submissions,
                sidecar: Vec::new(),
                forwarded: Vec::new(),
                preferences: Vec::new(),
            }
        }

        /// A finalized, canonical block; empty `bytes` answer the facts alone.
        fn serve_block(&mut self, request_id: u64, slot: u64, root: [u8; 32], bytes: &[u8]) {
            let ssz = (!bytes.is_empty()).then(|| {
                self.served.write_with(bytes.len(), |out| out.copy_from_slice(bytes)).unwrap()
            });
            let block = Some(ServedBlock { slot, root, finalized: true, canonical: true, ssz });
            self.answer(BeaconApiResponse::Block { request_id, block });
        }

        fn answer(&mut self, response: BeaconApiResponse) {
            let Self { api, submissions, sidecar, forwarded, .. } = self;
            api.handle_response(
                response,
                submissions,
                &mut |request_id, call_path, body| {
                    sidecar.push((request_id, call_path, body.to_vec()))
                },
                &mut |url, block| forwarded.push((url.to_owned(), block.to_vec())),
            );
        }

        fn state_bytes(&mut self, bytes: &[u8]) -> TCacheRead {
            self.handoff.write_with(bytes.len(), |out| out.copy_from_slice(bytes)).unwrap()
        }

        fn pump(&mut self) -> bool {
            self.readiness.wait(Duration::ZERO);
            let Self { readiness, api, requests, submissions, sidecar, preferences, .. } = self;
            api.pump(
                readiness.events(),
                submissions,
                &mut |request| requests.push(request),
                &mut |request_id, call_path, body| {
                    sidecar.push((request_id, call_path, body.to_vec()))
                },
                &mut |request_id, body| {
                    let (PreferencesBody::Ssz(bytes) | PreferencesBody::Json(bytes)) = body;
                    preferences.push((request_id, bytes.to_vec()))
                },
            )
        }
    }

    fn server_bound_to(binds: &[Bind], max_connections: usize, idle_timeout: Duration) -> Server {
        Server::new(TokenRange::whole(), binds, max_connections, idle_timeout)
    }

    fn server_with(max_connections: usize, idle_timeout: Duration) -> Server {
        server_bound_to(&[Bind::parse("127.0.0.1:0")], max_connections, idle_timeout)
    }

    fn tcp_addrs(server: &Server) -> Vec<SocketAddr> {
        server
            .api
            .local_addrs()
            .into_iter()
            .map(|bind| {
                let Bind::Tcp(addr) = bind else { panic!("expected tcp bind") };
                addr
            })
            .collect()
    }

    fn tcp_addr(server: &Server) -> SocketAddr {
        tcp_addrs(server)[0]
    }

    fn pump_until(server: &mut Server, msg: &str, mut done: impl FnMut(&Server) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done(server) {
            assert!(Instant::now() < deadline, "timeout: {msg}");
            server.pump();
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn serve<T>(server: &mut Server, client: JoinHandle<T>, msg: &str) -> T {
        pump_until(server, msg, |_| client.is_finished());
        client.join().unwrap()
    }

    fn serve_both<T>(
        server: &mut Server,
        first: JoinHandle<T>,
        second: JoinHandle<T>,
        msg: &str,
    ) -> (T, T) {
        pump_until(server, msg, |_| first.is_finished() && second.is_finished());
        (first.join().unwrap(), second.join().unwrap())
    }

    /// Connection tokens must stay inside this server's share of the loop and
    /// above its listener offsets: a wrap that lands on a listener would have
    /// the server answering an accept socket as if it were a connection, and
    /// one that leaves the range would collide with another tenant.
    #[test]
    fn connection_tokens_wrap_inside_the_range_above_the_listeners() {
        let span = 8;
        let tokens = TokenRange::new(64, span);
        let binds = [Bind::parse("127.0.0.1:0"), Bind::parse("127.0.0.1:0")];
        let mut server = Server::new(tokens, &binds, span - binds.len(), LONG_TIMEOUT);

        let assigned = std::iter::repeat_with(|| server.api.take_connection_token())
            .take(2 * span)
            .collect::<Vec<_>>();

        assert_eq!(assigned[0], Token(64 + binds.len()), "the first token clears the listeners");
        for token in &assigned {
            let offset = tokens.offset_of(*token).expect("token inside the server's range");
            assert!(offset >= binds.len(), "{token:?} aliases a listener");
        }
        assert_eq!(assigned[span - binds.len()], assigned[0], "the wrap lands where it started");
    }

    /// A range with no room for every socket at once has nowhere for the
    /// connection allocator to probe to, so it is refused at construction.
    #[test]
    #[should_panic(expected = "does not fit a span")]
    fn range_too_small_for_the_connection_cap_is_rejected() {
        Server::new(TokenRange::new(0, 8), &[Bind::parse("127.0.0.1:0")], 64, LONG_TIMEOUT);
    }

    /// Connections close in any order while the cursor only advances, so the
    /// offset it wraps onto can still belong to a connection that outlived a
    /// later one. Handing that offset out again replaces the map entry, which
    /// drops the older connection and closes its socket unannounced.
    #[test]
    fn recycled_offset_skips_the_connection_still_holding_it() {
        let span = 3;
        let tokens = TokenRange::new(64, span);
        let binds = [Bind::parse("127.0.0.1:0")];
        let mut server = Server::new(tokens, &binds, span - binds.len(), LONG_TIMEOUT);
        let addr = tcp_addr(&server);

        let long_lived = connect(addr);
        long_lived.set_nonblocking(true).unwrap();
        pump_until(&mut server, "long-lived connection accepted", |server| {
            server.api.connections.len() == 1
        });
        let held = *server.api.connections.keys().next().expect("one connection");
        assert_eq!(held, tokens.at(binds.len()), "the first connection clears the listeners");

        // Takes the last offset of the range and gives it straight back,
        // leaving the cursor wrapped onto the offset still held above.
        drop(connect(addr));
        pump_until(&mut server, "short-lived connection accepted and reaped", |server| {
            server.api.connections.len() == 1 && server.api.next_connection_offset == binds.len()
        });

        let _newcomer = connect(addr);
        let mut probe = [0u8; 1];
        pump_until(&mut server, "newcomer accepted", |server| {
            server.api.connections.len() == 2 || matches!((&long_lived).read(&mut probe), Ok(0))
        });
        assert_eq!(
            server.api.connections.len(),
            2,
            "the newcomer took the offset a live connection holds"
        );
        assert!(
            matches!((&long_lived).read(&mut probe), Err(e) if would_block(&e)),
            "the long-lived connection lost the socket its offset was handed away with"
        );
    }

    fn connect(addr: SocketAddr) -> TcpStream {
        let stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        stream
    }

    fn connect_uds(path: &Path) -> UnixStream {
        let stream = UnixStream::connect(path).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        stream
    }

    fn get_identity(mut stream: impl Read + Write) -> Vec<u8> {
        write!(
            stream,
            "GET /eth/v1/node/identity HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        response
    }

    fn assert_identity_ok(response: &[u8]) {
        let text = String::from_utf8_lossy(response);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected response: {text}");
        assert!(text.contains("\"peer_id\""), "identity body missing: {text}");
    }

    fn read_to_eof(mut stream: impl Read) -> Vec<u8> {
        let mut received = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => return received,
                Ok(n) => received.extend_from_slice(&chunk[..n]),
                Err(e) => panic!("client read: {e}"),
            }
        }
    }

    const PAYLOAD_TOO_LARGE: &[u8] =
        b"HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

    /// go-eth2-client and Prysm post a whole validator set unchunked, so the
    /// declared length is on the wire long before the body is.
    fn declare_oversized_body(stream: &mut impl Write) {
        write!(
            stream,
            "POST /eth/v1/validator/register_validator HTTP/1.1\r\nHost: x\r\n\
             Content-Length: {}\r\n\r\n",
            64 << 20
        )
        .unwrap();
    }

    /// Keeps the body coming after the answer must already have been framed,
    /// slowly enough that the server is answering mid-stream rather than after
    /// the last byte. Every write and the final read has to succeed: a peer
    /// that hangs up on the unread body breaks the send long before the answer
    /// can be read back.
    fn stream_body_past_the_answer(mut stream: impl Read + Write) -> io::Result<Vec<u8>> {
        declare_oversized_body(&mut stream);
        let chunk = vec![b'b'; 64 << 10];
        for _ in 0..64 {
            stream.write_all(&chunk)?;
            std::thread::sleep(Duration::from_millis(1));
        }
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer)?;
        Ok(answer)
    }

    #[test]
    fn every_tcp_listener_serves_the_api() {
        let mut server = server_bound_to(
            &[Bind::parse("127.0.0.1:0"), Bind::parse("127.0.0.1:0")],
            64,
            LONG_TIMEOUT,
        );

        let addrs = tcp_addrs(&server);
        assert_eq!(addrs.len(), 2, "one resolved address per bind");
        assert_ne!(addrs[0], addrs[1], "each bind resolves to its own port");
        assert!(addrs.iter().all(|addr| addr.port() != 0), "port-0 binds resolve: {addrs:?}");

        let (first_addr, second_addr) = (addrs[0], addrs[1]);
        let (first, second) = serve_both(
            &mut server,
            std::thread::spawn(move || get_identity(connect(first_addr))),
            std::thread::spawn(move || get_identity(connect(second_addr))),
            "both tcp listeners served",
        );
        assert_identity_ok(&first);
        assert_identity_ok(&second);
    }

    #[test]
    fn tcp_and_uds_listeners_serve_side_by_side() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let mut server = server_bound_to(
            &[Bind::parse("127.0.0.1:0"), Bind::Unix(socket.clone())],
            64,
            LONG_TIMEOUT,
        );

        let addrs = server.api.local_addrs();
        let [Bind::Tcp(tcp_addr), Bind::Unix(uds_path)] = &addrs[..] else {
            panic!("expected a tcp bind and a uds bind: {addrs:?}")
        };
        assert_eq!(uds_path, &socket);

        let tcp_addr = *tcp_addr;
        let (over_tcp, over_uds) = serve_both(
            &mut server,
            std::thread::spawn(move || get_identity(connect(tcp_addr))),
            std::thread::spawn(move || get_identity(connect_uds(&socket))),
            "tcp and uds listeners served",
        );
        assert_identity_ok(&over_tcp);
        assert_identity_ok(&over_uds);
    }

    #[test]
    fn request_for_an_unlisted_host_gets_403() {
        let mut server = server_bound_to(&[Bind::parse("127.0.0.1:0")], 64, LONG_TIMEOUT);
        let addr = tcp_addrs(&server)[0];
        let get_as_unlisted_host = move || {
            let mut stream = connect(addr);
            write!(
                stream,
                "GET /eth/v1/node/identity HTTP/1.1\r\nHost: attacker.example\r\n\
                 Connection: close\r\n\r\n"
            )
            .unwrap();
            read_to_eof(stream)
        };
        let (listed, unlisted) = serve_both(
            &mut server,
            std::thread::spawn(move || get_identity(connect(addr))),
            std::thread::spawn(get_as_unlisted_host),
            "both hosts answered",
        );
        assert_identity_ok(&listed);
        assert!(unlisted.starts_with(b"HTTP/1.1 403 Forbidden\r\n"));
    }

    /// The cap counts connections, not listeners: a slot held through one
    /// listener refuses clients arriving on any other.
    #[test]
    fn connection_cap_is_shared_across_listeners() {
        let mut server = server_bound_to(
            &[Bind::parse("127.0.0.1:0"), Bind::parse("127.0.0.1:0")],
            1,
            LONG_TIMEOUT,
        );
        let addrs = tcp_addrs(&server);
        let (held, other) = (addrs[0], addrs[1]);

        let held_open = serve(
            &mut server,
            std::thread::spawn(move || {
                let mut stream = connect(held);
                write!(stream, "GET /eth/v1/node/version HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
                let mut response = Vec::new();
                let mut chunk = [0u8; 1024];
                while !response.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut chunk).unwrap();
                    assert!(n > 0, "server closed the held connection");
                    response.extend_from_slice(&chunk[..n]);
                }
                stream
            }),
            "first listener's client took the only slot",
        );

        assert_eq!(server.api.connections.len(), 1);
        assert!(
            server.api.connections.keys().all(|token| token.0 >= 2),
            "connection tokens must clear the listener range: {:?}",
            server.api.connections.keys().collect::<Vec<_>>()
        );

        let denied = serve(
            &mut server,
            std::thread::spawn(move || {
                let mut stream = connect(other);
                let _ = write!(stream, "GET /eth/v1/node/version HTTP/1.1\r\nHost: x\r\n\r\n");
                let mut chunk = [0u8; 1024];
                stream.read(&mut chunk)
            }),
            "second listener's client refused at the cap",
        );
        assert!(
            !matches!(denied, Ok(n) if n > 0),
            "a slot held on one listener must refuse the other: {denied:?}"
        );

        drop(held_open);
        pump_until(&mut server, "closed connection reaped", |server| {
            server.api.connections.is_empty()
        });

        let response = serve(
            &mut server,
            std::thread::spawn(move || get_identity(connect(other))),
            "second listener served once the slot freed",
        );
        assert_identity_ok(&response);
    }

    /// A head with no end declares no length to answer from, so passing the
    /// head limit is the verdict: a 431, delivered like every other reject,
    /// where dropping the socket mid-send would be the reset that costs a
    /// client its node.
    #[test]
    fn head_past_its_limit_is_answered_with_431() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let addr = tcp_addr(&server);

        let received = serve(
            &mut server,
            std::thread::spawn(move || {
                let mut stream = connect(addr);
                write!(stream, "GET /eth/v1/node/health HTTP/1.1\r\nHost: x\r\nCookie: ")?;
                let chunk = vec![b'c'; 1 << 20];
                for _ in 0..17 {
                    stream.write_all(&chunk)?;
                }
                Ok::<_, io::Error>(read_to_eof(stream))
            }),
            "unending head absorbed and answered",
        );

        let received = received.expect("the head must be absorbed, not reset under the sender");
        let text = String::from_utf8_lossy(&received);
        assert!(text.starts_with("HTTP/1.1 431 Request Header Fields Too Large\r\n"), "{text}");
        pump_until(&mut server, "lingering connection closed once the peer went away", |server| {
            server.api.connections.is_empty()
        });
    }

    /// The reason the answer outlives the request: a client still pushing a
    /// body the server has already refused must be left to finish and read the
    /// whole status. A connection broken under it is a transport error to its
    /// caller and costs the node its place in the rotation, where a 413 costs
    /// nothing.
    #[test]
    fn client_still_streaming_when_the_413_is_framed_reads_all_of_it() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let addr = tcp_addr(&server);

        let received = serve(
            &mut server,
            std::thread::spawn(move || stream_body_past_the_answer(connect(addr))),
            "413 delivered to a client still sending",
        );

        assert_answer_survived(received);
        pump_until(&mut server, "lingering connection closed once the peer went away", |server| {
            server.api.connections.is_empty()
        });
    }

    /// Unix sockets take the same half-close, so the drain ends on the peer's
    /// own close there too rather than running to the linger cap.
    #[test]
    fn client_still_streaming_over_uds_reads_all_of_the_413() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let mut server = server_bound_to(&[Bind::Unix(socket.clone())], 64, LONG_TIMEOUT);

        let received = serve(
            &mut server,
            std::thread::spawn(move || stream_body_past_the_answer(connect_uds(&socket))),
            "413 delivered over uds to a client still sending",
        );

        assert_answer_survived(received);
        pump_until(
            &mut server,
            "lingering uds connection closed once the peer went away",
            |server| server.api.connections.is_empty(),
        );
    }

    fn assert_answer_survived(received: io::Result<Vec<u8>>) {
        match received {
            Ok(answer) => {
                assert_eq!(answer, PAYLOAD_TOO_LARGE, "{}", String::from_utf8_lossy(&answer))
            }
            Err(e) => panic!("the client's connection did not survive its answer: {e}"),
        }
    }

    /// Draining an answered connection is bounded: one client cannot hold a
    /// slot for as long as it cares to keep sending.
    #[test]
    fn client_that_never_stops_sending_is_dropped_at_the_linger_cap() {
        let mut server = server_with(64, Duration::from_millis(800));
        // A peer that never pauses keeps the wait between reads at zero, so the
        // total cap is the only one that can end it.
        server.api.linger =
            Linger { idle: Duration::from_millis(400), total: Duration::from_millis(200) };
        let addr = tcp_addr(&server);

        let flooding = std::thread::spawn(move || {
            let mut stream = connect(addr);
            declare_oversized_body(&mut stream);
            let chunk = vec![b'b'; 64 << 10];
            let deadline = Instant::now() + Duration::from_secs(9);
            while Instant::now() < deadline {
                if stream.write_all(&chunk).is_err() {
                    return true;
                }
            }
            false
        });

        let midway = Instant::now() + Duration::from_millis(100);
        pump_until(&mut server, "server pumped past the answer", |_| Instant::now() >= midway);
        assert_eq!(
            server.api.connections.len(),
            1,
            "the answered connection must drain, not close"
        );

        pump_until(&mut server, "flooding client dropped at the linger cap", |server| {
            server.api.connections.is_empty()
        });
        assert!(flooding.join().unwrap(), "the server must be the one to end it");
    }

    /// A peer that neither sends nor closes after its answer holds a slot for
    /// the wait between reads, not for the whole draining window — and not for
    /// the far longer deadline that keeps a served connection available.
    #[test]
    fn lingering_connection_that_goes_quiet_is_dropped_at_the_idle_cap() {
        let idle_timeout = Duration::from_secs(2);
        let mut server = server_with(64, idle_timeout);
        server.api.linger =
            Linger { idle: Duration::from_millis(100), total: Duration::from_secs(30) };
        let addr = tcp_addr(&server);

        let (release, on_release) = std::sync::mpsc::channel::<()>();
        let holding = std::thread::spawn(move || {
            let mut stream = connect(addr);
            declare_oversized_body(&mut stream);
            let answer = read_to_eof(&mut stream);
            let _ = on_release.recv();
            answer
        });

        pump_until(&mut server, "oversized declaration accepted", |server| {
            server.api.connections.len() == 1
        });
        let answered = Instant::now();
        pump_until(&mut server, "quiet lingering connection dropped at the idle cap", |server| {
            server.api.connections.is_empty()
        });
        let held_for = answered.elapsed();
        assert!(held_for < idle_timeout / 2, "held for {held_for:?}, as if it were still serving");

        release.send(()).unwrap();
        assert_eq!(holding.join().unwrap(), PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn idle_keep_alive_connection_is_reaped_after_the_idle_deadline() {
        let idle_timeout = Duration::from_millis(200);
        let mut server = server_with(64, idle_timeout);
        let addr = tcp_addr(&server);

        let (received, alive_for) = serve(
            &mut server,
            std::thread::spawn(move || {
                let mut stream = connect(addr);
                // Timed from before the request: the server's activity stamp
                // cannot predate it, so the deadline it enforces is at least
                // this long.
                let sent_at = Instant::now();
                write!(stream, "GET /eth/v1/node/version HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
                (read_to_eof(stream), sent_at.elapsed())
            }),
            "idle keep-alive connection reaped",
        );

        assert!(received.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(alive_for >= idle_timeout, "closed before the deadline, after {alive_for:?}");
        assert!(server.api.connections.is_empty(), "reaped connection must leave the map");
    }

    #[test]
    fn traffic_refreshes_the_idle_deadline() {
        let idle_timeout = Duration::from_millis(400);
        let mut server = server_with(64, idle_timeout);
        let addr = tcp_addr(&server);

        // Five requests spaced a quarter of the deadline apart run well past it
        // in total; each read/write must push the deadline out.
        let _still_open = serve(
            &mut server,
            std::thread::spawn(move || {
                let mut stream = connect(addr);
                let mut chunk = [0u8; 1024];
                for i in 0..5 {
                    write!(stream, "GET /eth/v1/node/version HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
                    let n = stream.read(&mut chunk).unwrap();
                    assert!(n > 0, "server closed a connection that kept transferring (#{i})");
                    std::thread::sleep(idle_timeout / 4);
                }
                stream
            }),
            "keep-alive client kept alive by its own traffic",
        );

        assert_eq!(server.api.connections.len(), 1, "an active connection must survive the sweep");
    }

    /// Each byte refreshes the idle deadline, so only the request deadline
    /// can end this request.
    #[test]
    fn request_still_arriving_at_its_deadline_is_answered_408() {
        let mut server = server_with(64, Duration::from_millis(400));
        let deadline = Duration::from_millis(300);
        server.api.request_deadline = deadline;
        let addr = tcp_addr(&server);

        let (received, sending_for) = serve(
            &mut server,
            std::thread::spawn(move || {
                let mut stream = connect(addr);
                stream.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
                let started = Instant::now();
                write!(
                    stream,
                    "POST /eth/v1/beacon/pool/attestations HTTP/1.1\r\nHost: x\r\n\
                     Content-Length: 4096\r\n\r\n"
                )
                .unwrap();
                let mut received = Vec::new();
                let mut chunk = [0u8; 1024];
                while started.elapsed() < Duration::from_secs(5) {
                    if stream.write_all(b" ").is_err() {
                        break;
                    }
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => received.extend_from_slice(&chunk[..n]),
                        Err(e) if would_block(&e) => {}
                        Err(_) => break,
                    }
                }
                (received, started.elapsed())
            }),
            "request answered at its deadline",
        );

        assert_eq!(
            received,
            b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            "{}",
            String::from_utf8_lossy(&received)
        );
        assert!(sending_for >= deadline, "answered after {sending_for:?}");
        pump_until(&mut server, "timed out connection closed", |server| {
            server.api.connections.is_empty()
        });
    }

    #[test]
    fn keep_alive_wait_between_requests_is_not_held_to_the_request_deadline() {
        let mut server = server_with(64, Duration::from_secs(2));
        server.api.request_deadline = Duration::from_millis(100);
        let addr = tcp_addr(&server);

        let _still_open = serve(
            &mut server,
            std::thread::spawn(move || {
                let mut stream = connect(addr);
                let mut chunk = [0u8; 1024];
                for i in 0..2 {
                    write!(stream, "GET /eth/v1/node/version HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
                    let n = stream.read(&mut chunk).unwrap();
                    assert!(chunk[..n].starts_with(b"HTTP/1.1 200 OK\r\n"), "request #{i}");
                    std::thread::sleep(Duration::from_millis(600));
                }
                stream
            }),
            "keep-alive client served across a wait past the request deadline",
        );

        assert_eq!(server.api.connections.len(), 1);
    }

    /// Connection exhaustion scenario end to end: a hung client owns the only
    /// slot, so every other client is refused until the sweep frees it.
    #[test]
    fn idle_sweep_frees_a_slot_held_at_the_cap() {
        let mut server = server_with(1, Duration::from_millis(800));
        let addr = tcp_addr(&server);

        let hung = std::thread::spawn(move || {
            let mut stream = connect(addr);
            write!(stream, "GET /eth/v1/node/version HTTP/1.1\r\nHost: x\r\n").unwrap();
            read_to_eof(stream)
        });
        pump_until(&mut server, "hung client holds the only slot", |server| {
            server.api.connections.len() == 1
        });

        let denied = serve(
            &mut server,
            std::thread::spawn(move || {
                let mut stream = connect(addr);
                let _ = write!(stream, "GET /eth/v1/node/version HTTP/1.1\r\nHost: x\r\n\r\n");
                let mut chunk = [0u8; 1024];
                stream.read(&mut chunk)
            }),
            "second client refused while the slot is held",
        );
        assert!(
            !matches!(denied, Ok(n) if n > 0),
            "the held slot must refuse other clients: {denied:?}"
        );

        assert!(serve(&mut server, hung, "hung client reaped").is_empty());

        let response = serve(
            &mut server,
            std::thread::spawn(move || {
                let mut stream = connect(addr);
                write!(
                    stream,
                    "GET /eth/v1/node/version HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
                let mut response = Vec::new();
                stream.read_to_end(&mut response).unwrap();
                response
            }),
            "fresh client served once the sweep freed the slot",
        );
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    }

    const SSE_HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nX-Accel-Buffering: no\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";

    fn subscribe(stream: &mut impl Write, topics: &str) {
        write!(
            stream,
            "GET /eth/v1/events?topics={topics} HTTP/1.1\r\nHost: x\r\nAccept: text/event-stream\r\n\r\n"
        )
        .unwrap();
    }

    fn subscribers(server: &Server) -> usize {
        server
            .api
            .connections
            .values()
            .filter(|conn| matches!(conn.state, State::Subscription(_)))
            .count()
    }

    fn bytes_waiting_for_subscribers(server: &Server) -> usize {
        server
            .api
            .connections
            .values()
            .map(|conn| match &conn.state {
                State::Subscription(subscription) => subscription.body.pending_write().len(),
                State::Requests(_) | State::Download(_) => 0,
            })
            .sum()
    }

    fn chunk(payload: &[u8]) -> Vec<u8> {
        let mut out = format!("{:x}\r\n", payload.len()).into_bytes();
        out.extend_from_slice(payload);
        out.extend_from_slice(b"\r\n");
        out
    }

    fn block_frame(slot: u64, block_root: &[u8; 32]) -> Vec<u8> {
        let data = format!(
            "event: block\ndata: {{\"slot\":\"{slot}\",\"block\":\"0x{}\",\"execution_optimistic\":true}}\n\n",
            hex::encode(block_root)
        );
        chunk(data.as_bytes())
    }

    fn read_exactly(mut stream: impl Read + Send + 'static, n: usize) -> JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let mut got = vec![0; n];
            stream.read_exact(&mut got).unwrap();
            got
        })
    }

    fn assert_same_bytes(got: &[u8], expected: &[u8]) {
        assert!(
            got == expected,
            "\n     got: {:?}\nexpected: {:?}",
            String::from_utf8_lossy(got),
            String::from_utf8_lossy(expected)
        );
    }

    #[test]
    fn subscriber_gets_the_head_then_every_block_published_on_its_channel() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let mut client = connect(tcp_addr(&server));
        subscribe(&mut client, "block");
        pump_until(&mut server, "subscribed", |server| subscribers(server) == 1);

        server.api.publish_block(10, &[0xab; 32]);
        server.api.publish_block(11, &[0xcd; 32]);

        let expected =
            [SSE_HEAD, &block_frame(10, &[0xab; 32]), &block_frame(11, &[0xcd; 32])].concat();
        let got = serve(&mut server, read_exactly(client, expected.len()), "two block frames");
        assert_same_bytes(&got, &expected);
        assert_eq!(subscribers(&server), 1, "delivery keeps the subscription");
    }

    fn head_event(slot: u64, block_root: &[u8; 32], execution_optimistic: bool) -> HeadEvent {
        HeadEvent {
            slot,
            block_root: *block_root,
            roots: HeadRoots {
                state_root: [0x60; 32],
                previous_duty_dependent_root: [0x5e; 32],
                current_duty_dependent_root: [0x91; 32],
            },
            payload: PayloadResolution::Full,
            epoch_transition: false,
            execution_optimistic,
        }
    }

    fn status(slot: u64, root: u8, optimistic: bool) -> BeaconStateEvent {
        let head = head_event(slot, &[root; 32], optimistic);
        let mut ssz = [0u8; STATUS_V2_SIZE];
        ssz[44..76].copy_from_slice(&head.block_root);
        ssz[76..84].copy_from_slice(&slot.to_le_bytes());
        BeaconStateEvent::Status {
            ssz,
            latest_block_slot: slot,
            sync_ancestor: None,
            wall_slot: slot,
            head_optimistic: optimistic,
            enr_fork_id: [0; 16],
            head_roots: Some(head.roots),
            head_payload: head.payload,
            head_ptc: Default::default(),
            build_on_full: true,
            head_change: HeadChange::Head,
            epoch_transition: false,
        }
    }

    struct SseEvent {
        topic: String,
        data: Value,
    }

    fn read_events_until_marker(stream: TcpStream) -> JoinHandle<Vec<SseEvent>> {
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line.split_whitespace().nth(1), Some("200"));
            let mut headers = HashMap::new();
            loop {
                line.clear();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                let (name, value) = line.trim_end().split_once(':').unwrap();
                headers.insert(name.to_ascii_lowercase(), value.trim().to_string());
            }
            assert_eq!(headers["content-type"], "text/event-stream");
            assert_eq!(headers["transfer-encoding"], "chunked");

            let mut events = Vec::new();
            loop {
                line.clear();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                let size =
                    usize::from_str_radix(line.trim().split(';').next().unwrap(), 16).unwrap();
                assert!(size > 0, "subscription ended before the marker");
                let mut chunk = vec![0; size];
                reader.read_exact(&mut chunk).unwrap();
                let mut end = [0; 2];
                reader.read_exact(&mut end).unwrap();
                assert_eq!(end, *b"\r\n");
                let frame = std::str::from_utf8(&chunk).unwrap().strip_suffix("\n\n").unwrap();
                if frame.starts_with(':') {
                    continue;
                }
                let (topic, data) =
                    frame.strip_prefix("event: ").unwrap().split_once("\ndata: ").unwrap();
                let data = serde_json::from_str(data).unwrap();
                if topic == "test_end" {
                    return events;
                }
                events.push(SseEvent { topic: topic.to_string(), data });
            }
        })
    }

    // Queued after every publication, so readers can detect leaked or repeated
    // frames without relying on a quiet socket or cross-topic ordering.
    fn finish_events(server: &mut Server) {
        server.api.fan_out(None, b"event: test_end\ndata: {}\n\n", Instant::now());
    }

    #[test]
    fn validated_columns_read_commitments_from_each_source_cache() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let mut sources = [
            (
                SszCache::Gossip,
                ColumnOrigin::Gossip,
                TCache::producer(TCacheId::ControlProcessing, 1 << 16),
            ),
            (SszCache::Rpc, ColumnOrigin::Rpc, TCache::producer(TCacheId::RpcColumns, 1 << 16)),
            (
                SszCache::DataColumns,
                ColumnOrigin::Assembly,
                TCache::producer(TCacheId::ControlSlot, 1 << 16),
            ),
        ];
        let outgoing_rpc = TCache::producer(TCacheId::StorageDelivery, 1 << 16);
        let beacon_state = TCache::producer(TCacheId::BeaconStateHandoff, 1 << 16);
        let network = TCache::producer(TCacheId::NetworkProcessing, 1 << 16);
        server.api.reader = typed::Reader::new(TCacheTable::from_iter(
            sources.iter().map(|(_, _, producer)| producer.cache_ref()).chain([
                outgoing_rpc.cache_ref(),
                beacon_state.cache_ref(),
                network.cache_ref(),
                server.submissions.cache_ref(),
            ]),
        ));
        server.api.open_tcaches().unwrap();
        let mut client = connect(tcp_addr(&server));
        subscribe(&mut client, "data_column_sidecar");
        let reader = read_events_until_marker(client);
        pump_until(&mut server, "subscribed", |server| subscribers(server) == 1);

        let mut columns =
            silver_common::test_util::column_forwarder(&[&sources[0].2, &sources[1].2]);
        let mut expected = Vec::new();
        for (index, (cache, origin, producer)) in sources.iter_mut().enumerate() {
            let byte = index as u8 + 1;
            let commitments =
                [[byte; BYTES_PER_KZG_COMMITMENT], [!byte; BYTES_PER_KZG_COMMITMENT]].concat();
            for fulu in [true, false] {
                // Field extraction fixtures; consensus validation belongs to the producer.
                let mut bytes = if fulu {
                    let mut bytes = vec![0; DATA_COLUMN_SIDECAR_MIN];
                    for offset in [8, 12] {
                        bytes[offset..offset + 4]
                            .copy_from_slice(&(DATA_COLUMN_SIDECAR_MIN as u32).to_le_bytes());
                    }
                    bytes[16..20].copy_from_slice(
                        &((DATA_COLUMN_SIDECAR_MIN + commitments.len()) as u32).to_le_bytes(),
                    );
                    bytes.extend_from_slice(&commitments);
                    bytes
                } else {
                    let mut bytes = vec![0; DATA_COLUMN_SIDECAR_GLOAS_MIN];
                    for offset in [8, 12] {
                        bytes[offset..offset + 4]
                            .copy_from_slice(&(DATA_COLUMN_SIDECAR_GLOAS_MIN as u32).to_le_bytes());
                    }
                    bytes
                };
                bytes[..8].copy_from_slice(&(index as u64).to_le_bytes());
                let mut reservation = producer.reserve(bytes.len(), true).unwrap();
                reservation.write_all(&bytes).unwrap();
                reservation.flush().unwrap();
                let ssz = match cache {
                    SszCache::DataColumns => silver_common::ValidatedColumn::Assembled(
                        typed::Read::produced(reservation.read()),
                    ),
                    SszCache::Gossip => silver_common::ValidatedColumn::Gossip(
                        columns.acquire(typed::Read::produced(reservation.read())).to_read(),
                    ),
                    SszCache::Rpc => silver_common::ValidatedColumn::Rpc(
                        columns.acquire(typed::Read::produced(reservation.read())).to_read(),
                    ),
                    _ => unreachable!(),
                };
                let block_root = [byte; 32];
                let slot = 40 + index as u64;
                server
                    .api
                    .handle_data_columns_event(DataColumnsEvent::Available { block_root, slot });
                server.api.handle_data_columns_event(DataColumnsEvent::Persist {
                    block_root,
                    column_index: index as u64,
                    slot,
                    origin: *origin,
                    ssz: silver_common::PersistColumn::Validated(ssz),
                    domain: None,
                });
                server.api.handle_data_columns_event(DataColumnsEvent::Validated {
                    block_root,
                    column_index: index as u64,
                    slot,
                    origin: *origin,
                    ssz,
                });
                expected.push((
                    block_root,
                    slot,
                    index,
                    fulu.then(|| {
                        commitments
                            .chunks_exact(BYTES_PER_KZG_COMMITMENT)
                            .map(|value| format!("0x{}", hex::encode(value)))
                            .collect::<Vec<_>>()
                    }),
                ));
            }
        }
        finish_events(&mut server);
        let events = serve(&mut server, reader, "column events and marker");
        assert_eq!(events.len(), expected.len(), "only validation receipts produce events");
        for (event, (root, slot, index, commitments)) in events.iter().zip(expected) {
            assert_eq!(event.topic, "data_column_sidecar");
            assert_eq!(event.data["block_root"], format!("0x{}", hex::encode(root)));
            assert_eq!(event.data["slot"], slot.to_string());
            assert_eq!(event.data["index"], index.to_string());
            match commitments {
                Some(list) => assert_eq!(event.data["kzg_commitments"], serde_json::json!(list)),
                None => assert!(event.data.get("kzg_commitments").is_none()),
            }
        }
    }

    fn single_attestation_ssz(attester_index: u64, committee_index: u64) -> [u8; SINGLE_ATT_SIZE] {
        let mut ssz = [0; SINGLE_ATT_SIZE];
        ssz[0..8].copy_from_slice(&committee_index.to_le_bytes());
        ssz[8..16].copy_from_slice(&attester_index.to_le_bytes());
        ssz[16..24].copy_from_slice(&submission::SLOT.to_le_bytes());
        ssz[32..64].fill(0x11);
        ssz[64..72].copy_from_slice(&298u64.to_le_bytes());
        ssz[72..104].fill(0x22);
        ssz[104..112].copy_from_slice(&300u64.to_le_bytes());
        ssz[112..144].fill(0x33);
        ssz[144..240].copy_from_slice(&attestation_signature(attester_index));
        ssz
    }

    fn relayed(topic: GossipTopic, ssz: TCacheRead) -> PeerEvent {
        PeerEvent::SendGossip {
            originator_stream_id: P2pStreamId::new(
                PeerConnectionId::new(0, 0),
                0,
                StreamProtocol::GossipSub,
                false,
            ),
            topic,
            domain: GossipDomain::new([0; 4], ForkName::Fulu),
            ssz_cache: SszCache::Gossip,
            msg_hash: MessageId { id: [0; 20] },
            recv_ts: Nanos::now(),
            protobuf: silver_common::RelayTicket { instance: 0, index: 0, serial: 0 }.into(),
            ssz,
        }
    }

    #[test]
    fn local_gloas_block_relay_reads_control_forwarded_boundary_cache() {
        let mut server = server_with(64, LONG_TIMEOUT);
        server.api.ctx.spec.gloas_fork_epoch = 0;
        let mut control = TestReader::new(*server.api.reader.table());
        control
            .open_forwarder(TileId::Control, TCacheId::BoundaryProcessing, TReadMode::Sliding)
            .unwrap();
        let mut client = connect(tcp_addr(&server));
        subscribe(&mut client, "block_gossip");
        let reader = read_events_until_marker(client);
        pump_until(&mut server, "subscribed", |server| subscribers(server) == 1);

        let bytes = gloas_block();
        let root = block_root(&bytes, BodyFork::Gloas);
        let ssz = server.submissions.write_with(bytes.len(), |out| out.copy_from_slice(&bytes));
        let block = control.acquire(ssz.unwrap());
        server.api.handle_peer_event(relayed(GossipTopic::BeaconBlock, block.to_read()));

        finish_events(&mut server);
        let events = serve(&mut server, reader, "local block gossip event");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].topic, "block_gossip");
        assert_eq!(events[0].data["slot"], (submission::SLOT + 1).to_string());
        assert_eq!(events[0].data["block"], format!("0x{}", hex::encode(root)));
    }

    #[test]
    fn available_envelope_is_announced_once_per_block() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let mut client = connect(tcp_addr(&server));
        subscribe(&mut client, "execution_payload_available");
        let reader = read_events_until_marker(client);
        pump_until(&mut server, "subscribed", |server| subscribers(server) == 1);

        let mut gossip = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
        let mut state =
            typed::Reader::<routes::BeaconState>::new(TCacheTable::from_iter([gossip.cache_ref()]));
        state
            .dynamic()
            .open_forwarder(TileId::BeaconState, TCacheId::ControlProcessing, TReadMode::Sliding)
            .unwrap();
        let ssz = state
            .acquire_in::<routes::PayloadCaches>(gossip.write_with(1, |out| out[0] = 0).unwrap())
            .to_read();
        for (slot, block_root, newly_verified) in
            [(10, [0xab; 32], true), (11, [0xcd; 32], true), (10, [0xab; 32], false)]
        {
            server.api.handle_beacon_state_event(BeaconStateEvent::EnvelopeAvailable {
                ssz,
                source: BlockSource::Gossip,
                slot,
                block_root,
                newly_verified,
            });
        }

        finish_events(&mut server);
        let events = serve(&mut server, reader, "execution_payload_available events");
        let announced: Vec<_> = events
            .iter()
            .map(|event| {
                (event.topic.as_str(), event.data["slot"].clone(), event.data["block_root"].clone())
            })
            .collect();
        assert_eq!(announced, [
            (
                "execution_payload_available",
                "10".into(),
                format!("0x{}", hex::encode([0xab; 32])).into()
            ),
            (
                "execution_payload_available",
                "11".into(),
                format!("0x{}", hex::encode([0xcd; 32])).into()
            ),
        ]);
    }

    #[test]
    fn relayed_attestations_render_as_the_posted_json() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let mut gossip = TCache::producer(TCacheId::ControlProcessing, 1 << 16);
        server.api.reader = typed::Reader::new(TCacheTable::from_iter([gossip.cache_ref()]));
        server
            .api
            .reader
            .dynamic()
            .open(TCacheId::ControlProcessing, "api_test", TReadMode::Sliding)
            .unwrap();
        let mut client = connect(tcp_addr(&server));
        subscribe(&mut client, "single_attestation");
        let reader = read_events_until_marker(client);
        pump_until(&mut server, "subscribed", |server| subscribers(server) == 1);

        let attesters = [(2, 0), (7, 3)];
        for (attester_index, committee_index) in attesters {
            let ssz = single_attestation_ssz(attester_index, committee_index);
            let mut reservation = gossip.reserve(ssz.len(), true).unwrap();
            reservation.write_all(&ssz).unwrap();
            reservation.flush().unwrap();
            let ssz = reservation.read();
            server.api.handle_peer_event(relayed(GossipTopic::BeaconAttestation(5), ssz));
        }
        finish_events(&mut server);

        let events = serve(&mut server, reader, "attestation events and marker");
        assert_eq!(events.len(), attesters.len());
        for (event, (attester_index, committee_index)) in events.iter().zip(attesters) {
            assert_eq!(event.topic, "single_attestation");
            let posted: Value =
                serde_json::from_str(&entry(attester_index, committee_index)).unwrap();
            assert_eq!(event.data, posted);
        }
    }

    fn wanted_signals(server: &mut Server) -> Vec<bool> {
        let mut signals = Vec::new();
        server.requests.retain(|request| match request {
            BeaconApiRequest::PayloadAttributesWanted(wanted) => {
                signals.push(*wanted);
                false
            }
            _ => true,
        });
        signals
    }

    #[test]
    fn first_payload_attributes_subscriber_and_last_one_leaving_are_signalled() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let mut head = connect(tcp_addr(&server));
        subscribe(&mut head, "head");
        pump_until(&mut server, "head subscribed", |server| subscribers(server) == 1);
        assert!(wanted_signals(&mut server).is_empty(), "other topics want nothing");

        let mut first = connect(tcp_addr(&server));
        subscribe(&mut first, "head,payload_attributes");
        let mut second = connect(tcp_addr(&server));
        subscribe(&mut second, "payload_attributes");
        pump_until(&mut server, "all subscribed", |server| subscribers(server) == 3);
        assert_eq!(wanted_signals(&mut server), [true]);

        drop(first);
        pump_until(&mut server, "first left", |server| subscribers(server) == 2);
        drop(second);
        pump_until(&mut server, "last left", |server| {
            server
                .requests
                .iter()
                .any(|r| matches!(r, BeaconApiRequest::PayloadAttributesWanted(_)))
        });
        assert_eq!(wanted_signals(&mut server), [false]);
        assert_eq!(subscribers(&server), 1, "the head subscriber stays");
    }

    /// One reconnecting before the sweep notices it left hears the latest
    /// announcement; the subscriber already there hears it once.
    #[test]
    fn later_subscriber_alone_hears_the_latest_payload_attributes() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let mut first = connect(tcp_addr(&server));
        subscribe(&mut first, "payload_attributes");
        let first = read_events_until_marker(first);
        pump_until(&mut server, "first subscribed", |server| subscribers(server) == 1);
        let attributes = PreparedPayloadAttributes {
            proposal_slot: server.api.ctx.node_status.wall_slot + 1,
            proposer_index: 7,
            parent_block_root: [1; 32],
            parent_block_hash: [2; 32],
            parent_block_number: Some(100),
            timestamp: 1_000,
            prev_randao: [3; 32],
            fee_recipient: [6; 20],
            target_gas_limit: 0,
            withdrawals: None,
        };
        server.api.handle_beacon_state_event(BeaconStateEvent::PayloadAttributes(attributes));

        let mut second = connect(tcp_addr(&server));
        subscribe(&mut second, "payload_attributes");
        let second = read_events_until_marker(second);
        pump_until(&mut server, "second subscribed", |server| subscribers(server) == 2);
        assert_eq!(wanted_signals(&mut server), [true], "only the first is signalled");
        finish_events(&mut server);

        let (first, second) = serve_both(&mut server, first, second, "both hear the marker");
        assert_eq!(first.len(), 1);
        assert_eq!(second.len(), 1);
        assert_eq!(first[0].data, second[0].data);
    }

    #[test]
    fn payload_attributes_render_per_fork() {
        let mut server = server_with(64, LONG_TIMEOUT);
        server.api.ctx.spec.fulu_fork_epoch = 0;
        server.api.ctx.spec.gloas_fork_epoch = 2;
        let mut handoff = TCache::producer(TCacheId::BeaconStateHandoff, 1 << 16);
        server.api.reader = typed::Reader::new(TCacheTable::from_iter([handoff.cache_ref()]));
        server
            .api
            .reader
            .dynamic()
            .open(TCacheId::BeaconStateHandoff, "api_test", TReadMode::Sliding)
            .unwrap();
        let mut client = connect(tcp_addr(&server));
        subscribe(&mut client, "payload_attributes");
        let reader = read_events_until_marker(client);
        pump_until(&mut server, "subscribed", |server| subscribers(server) == 1);

        let mut withdrawal = Vec::new();
        withdrawal.extend_from_slice(&9u64.to_le_bytes());
        withdrawal.extend_from_slice(&3u64.to_le_bytes());
        withdrawal.extend_from_slice(&[4; 20]);
        withdrawal.extend_from_slice(&5u64.to_le_bytes());
        let withdrawals =
            handoff.write_with(withdrawal.len(), |out| out.copy_from_slice(&withdrawal)).unwrap();
        let fulu = PreparedPayloadAttributes {
            proposal_slot: 33,
            proposer_index: 7,
            parent_block_root: [1; 32],
            parent_block_hash: [2; 32],
            parent_block_number: Some(100),
            timestamp: 1_000,
            prev_randao: [3; 32],
            fee_recipient: [6; 20],
            target_gas_limit: 0,
            withdrawals: Some(withdrawals),
        };
        let gloas = PreparedPayloadAttributes {
            proposal_slot: 64,
            parent_block_number: None,
            target_gas_limit: 60_000_000,
            withdrawals: None,
            ..fulu
        };
        for attributes in [fulu, gloas] {
            server.api.handle_beacon_state_event(BeaconStateEvent::PayloadAttributes(attributes));
        }
        finish_events(&mut server);

        let events = serve(&mut server, reader, "payload_attributes events and marker");
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|event| event.topic == "payload_attributes"));
        let hex = |byte: u8, len: usize| format!("0x{}", hex::encode(vec![byte; len]));
        assert_eq!(
            events[1].data,
            serde_json::json!({
                "version": "gloas",
                "data": {
                    "proposer_index": "7",
                    "proposal_slot": "64",
                    "parent_block_root": hex(1, 32),
                    "parent_block_hash": hex(2, 32),
                    "payload_attributes": {
                        "timestamp": "1000",
                        "prev_randao": hex(3, 32),
                        "suggested_fee_recipient": hex(6, 20),
                        "withdrawals": [],
                        "parent_beacon_block_root": hex(1, 32),
                        "slot_number": "64",
                        "target_gas_limit": "60000000",
                    },
                },
            })
        );
        assert_eq!(
            events[0].data,
            serde_json::json!({
                "version": "fulu",
                "data": {
                    "proposer_index": "7",
                    "proposal_slot": "33",
                    "parent_block_number": "100",
                    "parent_block_root": hex(1, 32),
                    "parent_block_hash": hex(2, 32),
                    "payload_attributes": {
                        "timestamp": "1000",
                        "prev_randao": hex(3, 32),
                        "suggested_fee_recipient": hex(6, 20),
                        "withdrawals": [{
                            "index": "9",
                            "validator_index": "3",
                            "address": hex(4, 20),
                            "amount": "5",
                        }],
                        "parent_beacon_block_root": hex(1, 32),
                    },
                },
            })
        );
    }

    fn relayed_preferences(ssz: TCacheRead, local: bool) -> PeerEvent {
        let mut event = relayed(GossipTopic::ProposerPreferences, ssz);
        if let PeerEvent::SendGossip { domain, originator_stream_id, .. } = &mut event {
            *domain = GossipDomain::new([0; 4], ForkName::Gloas);
            if local {
                *originator_stream_id = LOCAL_GOSSIP_STREAM_ID;
            }
        }
        event
    }

    #[test]
    fn relayed_preferences_are_cached_without_subscribers_and_emitted_once() {
        for cache in [TCacheId::ControlProcessing, TCacheId::NetworkProcessing] {
            let mut server = server_with(64, LONG_TIMEOUT);
            server.api.ctx.spec.gloas_fork_epoch = 1;
            server.api.handle_beacon_state_event(status(31, 0xab, false));
            let mut gossip = TCache::producer(cache, 1 << 16);
            server.api.reader = typed::Reader::new(TCacheTable::from_iter([gossip.cache_ref()]));
            server.api.reader.dynamic().open(cache, "api_test", TReadMode::Sliding).unwrap();

            let bytes = preferences::signed_preferences(32, 0x11);
            let early = gossip.write_with(bytes.len(), |out| out.copy_from_slice(&bytes)).unwrap();
            server.api.handle_peer_event(relayed_preferences(early, false));
            let get = request("GET", preferences::PATH);
            assert_eq!(
                json(&answer(&server.api.ctx, &get))["data"],
                serde_json::json!([preferences::preferences_json(32, 0x11)])
            );

            let mut client = connect(tcp_addr(&server));
            subscribe(&mut client, "proposer_preferences");
            let reader = read_events_until_marker(client);
            pump_until(&mut server, "subscribed", |server| subscribers(server) == 1);
            server.api.handle_peer_event(relayed_preferences(early, false));

            let bytes = preferences::signed_preferences(33, 0x22);
            let later = gossip.write_with(bytes.len(), |out| out.copy_from_slice(&bytes)).unwrap();
            server.api.handle_peer_event(relayed_preferences(later, false));
            server.api.handle_peer_event(relayed_preferences(later, false));
            let malformed = gossip.write_with(1, |out| out[0] = 0).unwrap();
            server.api.handle_peer_event(relayed_preferences(malformed, false));
            server.api.handle_beacon_state_event(status(33, 0xab, false));
            server.api.handle_peer_event(relayed_preferences(early, false));

            let expected = preferences::preferences_json(33, 0x22);
            assert_eq!(json(&answer(&server.api.ctx, &get))["data"], serde_json::json!([expected]));
            finish_events(&mut server);
            let events = serve(&mut server, reader, "preferences event and marker");
            assert_eq!(events.len(), 1, "{cache:?}");
            assert_eq!(events[0].topic, "proposer_preferences");
            assert_eq!(events[0].data, serde_json::json!({ "version": "gloas", "data": expected }));

            server.api.handle_beacon_state_event(status(34, 0xab, false));
            assert_eq!(json(&answer(&server.api.ctx, &get))["data"], serde_json::json!([]));
        }
    }

    #[test]
    fn posted_preferences_become_queryable_and_emit_after_validation_relay() {
        let mut server = server_with(64, LONG_TIMEOUT);
        server.api.ctx.spec.gloas_fork_epoch = 1;
        server.api.handle_sync_update(SyncUpdate::Following);
        server.api.handle_beacon_state_event(status(31, 0xab, false));
        let mut control = TestReader::new(*server.api.reader.table());
        control
            .open_forwarder(TileId::Control, TCacheId::BoundaryProcessing, TReadMode::Sliding)
            .unwrap();
        let mut client = connect(tcp_addr(&server));
        subscribe(&mut client, "proposer_preferences");
        let reader = read_events_until_marker(client);
        pump_until(&mut server, "subscribed", |server| subscribers(server) == 1);

        let expected = preferences::preferences_json(32, 0x11);
        let body = serde_json::json!([expected]).to_string();
        let posted = ParsedRequest {
            eth_consensus_version: Some("gloas"),
            ..posting("/eth/v1/validator/proposer_preferences", &body)
        };
        let Outcome::AwaitingVerdicts(submission) =
            dispatch_into(&server.api.ctx, &posted, &mut server.submissions).0
        else {
            panic!("preferences await validation")
        };
        let [entry] = submission.accepted.as_slice() else { panic!("one preference") };
        assert_eq!(entry.topic, GossipTopic::ProposerPreferences);
        let get = request("GET", preferences::PATH);
        assert_eq!(json(&answer(&server.api.ctx, &get))["data"], serde_json::json!([]));

        let signed = control.acquire(entry.ssz);
        server.api.handle_peer_event(relayed_preferences(signed.to_read(), true));
        assert_eq!(json(&answer(&server.api.ctx, &get))["data"], serde_json::json!([expected]));
        finish_events(&mut server);
        let events = serve(&mut server, reader, "local preferences event");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].topic, "proposer_preferences");
        assert_eq!(events[0].data, serde_json::json!({ "version": "gloas", "data": expected }));
    }

    #[test]
    fn head_v2_names_the_fork_at_the_head_slot() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let mut client = connect(tcp_addr(&server));
        subscribe(&mut client, "head_v2");
        let reader = read_events_until_marker(client);
        pump_until(&mut server, "subscribed", |server| subscribers(server) == 1);

        let fulu = SpecConfig::mainnet().fulu_fork_epoch * SLOTS_PER_EPOCH;
        let expected =
            [(fulu - 1, "electra"), (fulu, "fulu"), (fulu + 1, "fulu"), (fulu - 1, "electra")];
        for (slot, _) in expected {
            server.api.publish_head_v2(&head_event(slot, &[0xab; 32], false));
        }
        finish_events(&mut server);
        let events = serve(&mut server, reader, "versioned frames and marker");
        assert_eq!(events.len(), expected.len());
        for (event, (slot, version)) in events.iter().zip(expected) {
            assert_eq!(event.topic, "head_v2");
            assert_eq!(event.data["version"], version);
            assert_eq!(event.data["data"]["slot"], slot.to_string());
            assert_eq!(event.data["data"]["payload_status"], "full");
        }
    }

    #[test]
    fn el_valid_emits_legacy_head() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let mut client = connect(tcp_addr(&server));
        subscribe(&mut client, "head");
        let reader = read_events_until_marker(client);
        pump_until(&mut server, "subscribed", |server| subscribers(server) == 1);

        server.api.handle_sync_update(SyncUpdate::Following);
        server.api.handle_beacon_state_event(status(10, 0xab, true));
        server.api.handle_engine_resp(EngineResp::NewPayload(EngineNewPayloadResp {
            block_root: [0xab; 32],
            status: PayloadValidationStatus::Valid,
            latest_valid_hash: None,
        }));
        assert!(!server.api.node_status().head.optimistic);

        server.api.handle_beacon_state_event(status(10, 0xab, false));
        finish_events(&mut server);
        let events = serve(&mut server, reader, "overlay frame and marker");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].topic, "head");
        assert_eq!(events[0].data["slot"], "10");
        assert_eq!(events[0].data["execution_optimistic"], false);
    }

    #[test]
    fn el_valid_before_status_emits_legacy_head() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let mut client = connect(tcp_addr(&server));
        subscribe(&mut client, "head");
        let reader = read_events_until_marker(client);
        pump_until(&mut server, "subscribed", |server| subscribers(server) == 1);

        server.api.handle_sync_update(SyncUpdate::Following);
        server.api.handle_engine_resp(EngineResp::NewPayload(EngineNewPayloadResp {
            block_root: [0xab; 32],
            status: PayloadValidationStatus::Valid,
            latest_valid_hash: None,
        }));
        server.api.handle_beacon_state_event(status(10, 0xab, true));
        assert!(!server.api.node_status().head.optimistic);

        finish_events(&mut server);
        let events = serve(&mut server, reader, "overlay frame and marker");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data["execution_optimistic"], false);
    }

    #[test]
    fn el_invalid_before_status_drops_the_stale_head() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let mut client = connect(tcp_addr(&server));
        subscribe(&mut client, "head_v2");
        let reader = read_events_until_marker(client);
        pump_until(&mut server, "subscribed", |server| subscribers(server) == 1);

        server.api.handle_sync_update(SyncUpdate::Following);
        server.api.handle_beacon_state_event(status(9, 0xaa, false));
        server.api.handle_engine_resp(EngineResp::NewPayload(EngineNewPayloadResp {
            block_root: [0xab; 32],
            status: PayloadValidationStatus::Invalid,
            latest_valid_hash: None,
        }));
        server.api.handle_beacon_state_event(status(10, 0xab, true));
        assert_eq!(server.api.node_status().head.slot, 9);

        finish_events(&mut server);
        let events = serve(&mut server, reader, "one frame and marker");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data["data"]["slot"], "9");
    }

    #[test]
    fn topic_silver_does_not_serve_is_refused_on_an_ordinary_connection() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let addr = tcp_addr(&server);
        let client = std::thread::spawn(move || {
            let mut stream = connect(addr);
            write!(
                stream,
                "GET /eth/v1/events?topics=chain_reorg HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            read_to_eof(stream)
        });

        let got = serve(&mut server, client, "400 for an unserved topic");
        assert_same_bytes(
            &got,
            b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 54\r\n\r\n{\"code\":400,\"message\":\"unknown topic \\\"chain_reorg\\\"\"}",
        );
        assert_eq!(subscribers(&server), 0);
    }

    #[test]
    fn keep_alive_comments_reach_a_subscriber_nothing_is_published_to() {
        let mut server = server_with(64, LONG_TIMEOUT);
        server.api.streams.keep_alive_every = Duration::from_millis(20);
        let mut client = connect(tcp_addr(&server));
        subscribe(&mut client, "block");

        let expected = [SSE_HEAD, &chunk(events::KEEP_ALIVE), &chunk(events::KEEP_ALIVE)].concat();
        let got =
            serve(&mut server, read_exactly(client, expected.len()), "two keep-alive comments");
        assert_same_bytes(&got, &expected);
    }

    fn burst_frame(index: usize, len: usize) -> Vec<u8> {
        let mut frame = format!("event: burst\ndata: {index:02}").into_bytes();
        frame.resize(len - 2, b'c');
        frame.extend_from_slice(b"\n\n");
        frame
    }

    /// The burst fits in the application buffer even if the socket initially
    /// accepts no bytes. Delivery therefore does not require a particular
    /// kernel send-buffer capacity. The frames approximate one block's column
    /// events with commitments; any unsent remainder drains through the
    /// readiness loop.
    #[test]
    fn burst_reaches_a_reading_subscriber_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let mut server = server_bound_to(&[Bind::Unix(socket.clone())], 64, LONG_TIMEOUT);
        let mut client = connect_uds(&socket);
        subscribe(&mut client, "block");
        pump_until(&mut server, "subscribed and head sent", |server| {
            subscribers(server) == 1 && bytes_waiting_for_subscribers(server) == 0
        });

        let frames: Vec<_> = (0..128).map(|index| burst_frame(index, 2300)).collect();
        let mut expected = SSE_HEAD.to_vec();
        frames.iter().for_each(|frame| expected.extend(chunk(frame)));
        let now = Instant::now();
        for frame in &frames {
            assert!(server.api.fan_out(None, frame, now), "queued for the subscriber");
        }
        assert_eq!(subscribers(&server), 1);

        let got = serve(&mut server, read_exactly(client, expected.len()), "the burst");
        assert_same_bytes(&got, &expected);
    }

    /// On Linux, registering `WRITABLE` on a writable socket queues an epoll
    /// event. The small frame keeps this probe independent of burst capacity.
    #[cfg(target_os = "linux")]
    #[test]
    fn frame_written_whole_to_an_idle_subscriber_leaves_nothing_to_report() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let mut client = connect(tcp_addr(&server));
        subscribe(&mut client, "block");
        pump_until(&mut server, "subscribed and head sent", |server| {
            subscribers(server) == 1 && bytes_waiting_for_subscribers(server) == 0
        });

        server.api.publish_block(7, &[0x77; 32]);
        assert_eq!(bytes_waiting_for_subscribers(&server), 0, "the socket took the frame");
        server.readiness.wait(Duration::ZERO);
        assert_eq!(server.readiness.events().iter().count(), 0);
        drop(client);
    }

    /// The queued response head leaves `WRITABLE` registered. On Linux, a
    /// publish that drains the head must remove that interest before polling
    /// and retain interest in inbound bytes.
    #[cfg(target_os = "linux")]
    #[test]
    fn publish_that_drains_the_unsent_head_leaves_nothing_to_report() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let mut server = server_bound_to(&[Bind::Unix(socket.clone())], 64, LONG_TIMEOUT);
        let mut client = connect_uds(&socket);
        subscribe(&mut client, "block");
        pump_until(&mut server, "subscribed", |server| subscribers(server) == 1);
        assert!(bytes_waiting_for_subscribers(&server) > 0, "the head is still queued");

        server.api.publish_block(5, &[0x55; 32]);
        assert_eq!(bytes_waiting_for_subscribers(&server), 0, "the publish drained the head");
        server.readiness.wait(Duration::ZERO);
        assert_eq!(server.readiness.events().iter().count(), 0, "no writable event remains");

        client.write_all(b"GET /eth/v1/node/version HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert!(server.pump(), "inbound bytes produce a readable event");
        assert_eq!(
            subscribers(&server),
            1,
            "a request behind the subscribe is dropped, not answered"
        );

        drop(client);
        pump_until(&mut server, "hung-up subscriber removed", |server| {
            server.api.connections.is_empty()
        });
    }

    #[test]
    fn subscriber_that_stops_reading_is_closed_at_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let mut server = server_bound_to(&[Bind::Unix(socket.clone())], 64, LONG_TIMEOUT);
        let mut client = connect_uds(&socket);
        subscribe(&mut client, "block");
        pump_until(&mut server, "subscribed", |server| subscribers(server) == 1);

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut published = 0;
        while subscribers(&server) == 1 {
            assert!(Instant::now() < deadline, "timeout: subscriber closed at the cap");
            server.api.publish_block(published, &[0x11; 32]);
            published += 1;
            server.pump();
        }
        assert!(server.api.connections.is_empty(), "closed, not demoted");
        assert!(published > 64, "the cap is bytes, not frames: {published} frames");
        drop(client);
    }

    #[test]
    fn subscriber_that_takes_nothing_for_the_send_deadline_is_closed() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("api.sock");
        let mut server = server_bound_to(&[Bind::Unix(socket.clone())], 64, LONG_TIMEOUT);
        server.api.streams.send_deadline = Duration::from_millis(100);
        let mut client = connect_uds(&socket);
        subscribe(&mut client, "block");
        pump_until(&mut server, "subscribed and head sent", |server| {
            subscribers(server) == 1 && bytes_waiting_for_subscribers(server) == 0
        });

        let deadline = Instant::now() + Duration::from_secs(10);
        while bytes_waiting_for_subscribers(&server) == 0 {
            assert!(Instant::now() < deadline, "timeout: the kernel buffer never filled");
            server.api.publish_block(1, &[0x22; 32]);
            server.pump();
        }
        assert_eq!(subscribers(&server), 1, "bytes waiting is not yet a stall");

        pump_until(&mut server, "stalled subscriber closed", |server| {
            server.api.connections.is_empty()
        });
        drop(client);
    }

    fn get(mut stream: impl Write, path: &str) {
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: x\r\n\
             Accept: application/octet-stream\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
    }

    fn root_hex(byte: u8) -> String {
        format!("0x{}", hex::encode([byte; 32]))
    }

    /// Passes the layout check; `byte` fills the state root.
    fn block_bytes(slot: u64, byte: u8) -> Vec<u8> {
        let mut block = vec![0u8; SIGNED_BEACON_BLOCK_MIN];
        block[0..4].copy_from_slice(&100u32.to_le_bytes());
        block[100..108].copy_from_slice(&slot.to_le_bytes());
        block[108..116].copy_from_slice(&7u64.to_le_bytes());
        block[148..180].copy_from_slice(&[byte; 32]);
        block[180..184].copy_from_slice(&84u32.to_le_bytes());
        block.extend_from_slice(&[0u8; BEACON_BLOCK_BODY_FIXED]);
        block
    }

    fn body(response: &[u8]) -> &[u8] {
        let blank = response.windows(4).position(|w| w == b"\r\n\r\n").expect("a head");
        &response[blank + 4..]
    }

    fn deferred_request(server: &mut Server) -> BeaconApiRequest {
        pump_until(server, "the block request was deferred", |s| !s.requests.is_empty());
        server.requests.remove(0)
    }

    fn request_id(request: &BeaconApiRequest) -> u64 {
        match request {
            BeaconApiRequest::Block { request_id, .. } |
            BeaconApiRequest::StoredEnvelope { request_id, .. } |
            BeaconApiRequest::PublishPayloadEnvelope { request_id, .. } |
            BeaconApiRequest::LocalGossip { request_id, .. } |
            BeaconApiRequest::PublishBlock { request_id, .. } |
            BeaconApiRequest::AggregateAttestation { request_id, .. } |
            BeaconApiRequest::SyncCommitteeContribution { request_id, .. } |
            BeaconApiRequest::ProduceBlock { request_id, .. } |
            BeaconApiRequest::ExecutionPayloadEnvelope { request_id, .. } |
            BeaconApiRequest::LockBlindedBlock { request_id, .. } => *request_id,
            BeaconApiRequest::BeaconCommitteeSubscriptions { .. } |
            BeaconApiRequest::SyncCommitteeSubscriptions { .. } |
            BeaconApiRequest::ProposerPreparations { .. } |
            BeaconApiRequest::PayloadAttributesWanted(_) => unreachable!("never answered"),
        }
    }

    /// One `BuilderPreferencesEntry` for `url`, in a list of one.
    fn builder_preferences_ssz(url: &str) -> Vec<u8> {
        let fixed = 48 + 4 + 4 + 8;
        let mut auth = 100u32.to_le_bytes().to_vec();
        auth.extend_from_slice(&[0xAA; 96]);
        auth.extend_from_slice(&12u32.to_le_bytes());
        auth.extend_from_slice(&9u64.to_le_bytes());
        auth.extend_from_slice(b"builder.example");
        let mut ssz = 4u32.to_le_bytes().to_vec();
        ssz.extend_from_slice(&[1; 48]);
        ssz.extend_from_slice(&(fixed as u32).to_le_bytes());
        ssz.extend_from_slice(&((fixed + url.len()) as u32).to_le_bytes());
        ssz.extend_from_slice(&7u64.to_le_bytes());
        ssz.extend_from_slice(url.as_bytes());
        ssz.extend_from_slice(&auth);
        ssz
    }

    fn post_builder_preferences(
        mut stream: impl Write,
        content_type: &str,
        version: &str,
        body: &[u8],
    ) {
        write!(
            stream,
            "POST /eth/v1/validator/builder_preferences HTTP/1.1\r\nHost: x\r\n\
             Content-Type: {content_type}\r\nEth-Consensus-Version: {version}\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        stream.write_all(body).unwrap();
    }

    #[test]
    fn json_builder_preferences_reach_the_builders_as_sent() {
        let mut server = server_with(4, Duration::from_secs(5));
        let json = format!(
            r#"[{{"proposer_pubkey":"0x{}","url":"https://builder.example","auth":{{"message":{{"data":"0x{}","slot":"9"}},"signature":"0x{}"}},"max_execution_payment":"7"}}]"#,
            "01".repeat(48),
            "6275696c6465722e6578616d706c65",
            "aa".repeat(96),
        );
        let client = connect(tcp_addr(&server));
        post_builder_preferences(&client, "application/json", "gloas", json.as_bytes());
        pump_until(&mut server, "preferences handed on", |server| !server.preferences.is_empty());
        let (_, sent) = server.preferences.remove(0);
        assert_eq!(sent, json.into_bytes());
    }

    /// The validator client waits on its builders and hears which entries
    /// they refused.
    #[test]
    fn builder_preferences_wait_on_the_builders_answers() {
        let refused = [(0, "slot has already passed")];
        for (failures, expected) in [(&[][..], "HTTP/1.1 200 OK"), (&refused[..], "HTTP/1.1 400")] {
            let mut server = server_with(4, Duration::from_secs(5));
            let body = builder_preferences_ssz("https://builder.example");
            let client = connect(tcp_addr(&server));
            post_builder_preferences(&client, "application/octet-stream", "gloas", &body);
            pump_until(&mut server, "preferences handed on", |server| {
                !server.preferences.is_empty()
            });
            let (request_id, sent) = server.preferences.remove(0);
            assert_eq!(sent, body);
            assert!(server.requests.is_empty(), "nothing goes to the spine");

            let mut frame = Vec::new();
            for (index, message) in failures {
                PreferenceFailures::write(&mut frame, *index, format_args!("{message}"));
            }
            let failures = PreferenceFailures::new(&frame);
            server.api.handle_builder_preferences_response(
                request_id,
                failures,
                &mut server.submissions,
            );
            let reader = std::thread::spawn(move || read_to_eof(client));
            let response = String::from_utf8(serve(&mut server, reader, "answer")).unwrap();
            assert!(response.starts_with(expected), "{response}");
            if !failures.is_empty() {
                let (_, body) = response.split_once("\r\n\r\n").unwrap();
                let body: serde_json::Value = serde_json::from_str(body).unwrap();
                assert_eq!(body["failures"][0]["index"], 0);
                assert_eq!(body["failures"][0]["message"], "slot has already passed");
            }
        }
    }

    #[test]
    fn builder_preferences_refused_before_any_builder() {
        let ssz = builder_preferences_ssz("https://builder.example");
        let cases: [(&str, &str, &[u8], &str); 4] = [
            ("text/plain", "gloas", b"[]", "HTTP/1.1 415"),
            ("application/json", "gloas", b"[{}]", "HTTP/1.1 400"),
            ("application/octet-stream", "fulu", &ssz, "HTTP/1.1 400"),
            ("application/octet-stream", "gloas", &ssz[..ssz.len() - 120], "HTTP/1.1 400"),
        ];
        for (content_type, version, body, expected) in cases {
            let mut server = server_with(4, Duration::from_secs(5));
            let client = connect(tcp_addr(&server));
            post_builder_preferences(&client, content_type, version, body);
            let reader = std::thread::spawn(move || read_to_eof(client));
            let response = String::from_utf8(serve(&mut server, reader, "answer")).unwrap();
            assert!(response.starts_with(expected), "{content_type} {version}: {response}");
            assert!(server.preferences.is_empty(), "no builder is asked");
        }
    }

    /// The validator client waits on the sidecar and hears its verdict.
    fn register_through_sidecar(server: &mut Server, answer: Result<(u16, &str), &str>) -> String {
        server.api.ctx.has_sidecar = true;
        let body = format!(
            "[{{\"message\":{{\"fee_recipient\":\"0x{}\",\"gas_limit\":\"30000000\",\
             \"timestamp\":\"1\",\"pubkey\":\"0x{}\"}},\"signature\":\"0x{}\"}}]",
            "ab".repeat(20),
            "cd".repeat(48),
            "ef".repeat(96),
        );
        let client = connect(tcp_addr(server));
        post(&client, "/eth/v1/validator/register_validator", &body);
        pump_until(server, "registration handed on", |server| !server.sidecar.is_empty());
        let (request_id, call_path, sent) = server.sidecar.remove(0);
        assert_eq!((call_path, sent), (SidecarCall::RegisterValidators, body.into_bytes()));
        assert!(server.requests.is_empty(), "nothing goes to the spine");

        let mut sidecar_body = Vec::new();
        let answer = answer.map(|(status, body)| {
            sidecar_body.extend_from_slice(body.as_bytes());
            ClientResponse { status, headers: &[], body: &mut sidecar_body }
        });
        server.api.handle_sidecar_response(request_id, answer, &mut server.submissions);
        let reader = std::thread::spawn(move || read_to_eof(client));
        String::from_utf8(serve(server, reader, "registration answer")).unwrap()
    }

    /// The blinded block reaches the sidecar only once the control tile holds
    /// its proposer's slot lock.
    fn submit_blinded_block(server: &mut Server, lock: LocalGossipResult) -> TcpStream {
        server.api.ctx = submission::ctx();
        server.api.ctx.has_sidecar = true;
        let block = blinded_block();
        let fork = server.api.ctx.spec.fork_at_slot(SignedBeaconBlockView::slot(&block)).name();
        let mut client = connect(tcp_addr(server));
        write!(
            client,
            "POST /eth/v2/beacon/blinded_blocks HTTP/1.1\r\nHost: x\r\n\
             Content-Type: application/octet-stream\r\nEth-Consensus-Version: {fork}\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n",
            block.len()
        )
        .unwrap();
        client.write_all(&block).unwrap();
        let BeaconApiRequest::LockBlindedBlock { request_id, ssz, .. } = deferred_request(server)
        else {
            panic!("the block is locked first")
        };
        assert_eq!(server.submissions.read_buffer(ssz).unwrap(), block);
        assert!(server.sidecar.is_empty(), "nothing reaches the sidecar before the lock");
        server.answer(BeaconApiResponse::LocalGossipResponse {
            request_id,
            response: lock,
            block_root: None,
        });
        client
    }

    /// The builder gets the block at its verdict, and not when it is refused.
    /// The answer waits on the import the verdict names, which may come first:
    /// 200 once imported, 202 once broadcast but not integrated.
    #[test]
    fn published_gloas_block_is_forwarded_to_its_builder() {
        let block = gloas_block();
        let root = block_root(&block, BodyFork::Gloas);
        let received = BeaconStateEvent::BlockReceived {
            slot: SignedBeaconBlockView::slot(&block),
            block_root: root,
            stage: BlockStage::Applied,
            source: BlockSource::Gossip,
            parent_root: *SignedBeaconBlockView::parent_root(&block),
            parent_slot: None,
            parent_empty: false,
        };
        let rejected =
            BeaconStateEvent::BlockRejected { block_root: root, source: BlockSource::Gossip };
        let refused_by_el = EngineResp::NewPayload(EngineNewPayloadResp {
            block_root: root,
            status: PayloadValidationStatus::Invalid,
            latest_valid_hash: None,
        });
        let refused = Err(LocalGossipFailure::ConflictingProposal);
        for (verdict, block_root, import, import_first, status) in [
            (Ok(()), Some(root), Some(Ok(received)), false, "200 OK"),
            (Ok(()), Some(root), Some(Ok(received)), true, "200 OK"),
            (Ok(()), Some(root), Some(Ok(rejected)), false, "202 Accepted"),
            (Ok(()), Some(root), Some(Err(refused_by_el)), true, "202 Accepted"),
            (Ok(()), None, None, false, "202 Accepted"),
            (refused, None, None, false, "400 Bad Request"),
        ] {
            let mut server = server_with(64, LONG_TIMEOUT);
            server.api.ctx = submission::ctx();
            server.api.ctx.spec.gloas_fork_epoch = 0;
            let mut client = connect(tcp_addr(&server));
            write!(
                client,
                "POST /eth/v2/beacon/blocks HTTP/1.1\r\nHost: x\r\n\
                 Content-Type: application/octet-stream\r\nEth-Consensus-Version: gloas\r\n\
                 Eth-Builder-Url: http://b:18550\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                block.len()
            )
            .unwrap();
            client.write_all(&block).unwrap();
            let BeaconApiRequest::PublishBlock {
                request_id,
                hashed_body,
                block_root: locked_root,
                ..
            } = deferred_request(&mut server)
            else {
                panic!("the block is published locally")
            };
            assert!(hashed_body.is_some(), "Beacon State need not hash the body again");
            assert_eq!(locked_root, root, "Control locks the proposal on its root");
            let deliver = |server: &mut Server| match import {
                Some(Ok(event)) => server.api.handle_beacon_state_event(event),
                Some(Err(resp)) => server.api.handle_engine_resp(resp),
                None => {}
            };
            if import_first {
                deliver(&mut server);
            }
            assert!(server.forwarded.is_empty(), "nothing is forwarded before the verdict");
            server.answer(BeaconApiResponse::LocalGossipResponse {
                request_id,
                response: verdict,
                block_root,
            });
            let expected = verdict.is_ok().then(|| ("http://b:18550".to_owned(), block.clone()));
            assert_eq!(server.forwarded, Vec::from_iter(expected), "{verdict:?}");
            if import.is_some() && !import_first {
                server.pump();
                let token = server.api.awaiting_import[0];
                assert!(server.api.connections[&token].pending().is_some(), "awaits the import");
                deliver(&mut server);
            }
            let reader = std::thread::spawn(move || read_to_eof(client));
            let response = String::from_utf8(serve(&mut server, reader, "verdict")).unwrap();
            let status = format!("HTTP/1.1 {status}\r\n");
            assert!(response.starts_with(&status), "{verdict:?}: {response}");
            assert!(server.api.awaiting_import.is_empty());
        }
    }

    /// The v2 endpoint accepts with 202 only.
    #[test]
    fn locked_blinded_block_is_revealed_through_the_sidecar() {
        for (status, line) in
            [(202, "HTTP/1.1 200 OK\r\n"), (200, "HTTP/1.1 500 Internal Server Error\r\n")]
        {
            let mut server = server_with(64, LONG_TIMEOUT);
            let client = submit_blinded_block(&mut server, Ok(()));
            let [(request_id, call_path, sent)] = &server.sidecar[..] else {
                panic!("one forward")
            };
            assert_eq!(*call_path, SidecarCall::SubmitBlindedBlock);
            assert_eq!(*sent, blinded_block());

            let request_id = *request_id;
            let mut body = Vec::new();
            let answer = Ok(ClientResponse { status, headers: &[], body: &mut body });
            server.api.handle_sidecar_response(request_id, answer, &mut server.submissions);
            let reader = std::thread::spawn(move || read_to_eof(client));
            let response = String::from_utf8(serve(&mut server, reader, "reveal answer")).unwrap();
            assert!(response.starts_with(line), "{status}: {response}");
        }
    }

    #[test]
    fn blinded_block_without_its_lock_never_reaches_the_sidecar() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let client =
            submit_blinded_block(&mut server, Err(LocalGossipFailure::ConflictingProposal));
        assert!(server.sidecar.is_empty());
        let reader = std::thread::spawn(move || read_to_eof(client));
        let response = String::from_utf8(serve(&mut server, reader, "refusal")).unwrap();
        assert!(response.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{response}");
        assert!(response.contains("already proposed a block for the slot"), "{response}");
    }

    #[test]
    fn registrations_answer_with_the_sidecar_verdict() {
        for (answer, line, message) in [
            (Ok((200, "")), "HTTP/1.1 200 OK\r\n", ""),
            (Ok((202, "")), "HTTP/1.1 200 OK\r\n", ""),
            (Ok((204, "")), "HTTP/1.1 200 OK\r\n", ""),
            (
                Ok((400, r#"{"code":400,"message":"invalid signature"}"#)),
                "HTTP/1.1 400 Bad Request\r\n",
                "invalid signature",
            ),
            (
                Ok((502, "no response from relays")),
                "HTTP/1.1 500 Internal Server Error\r\n",
                "no response from relays",
            ),
            (Ok((500, "")), "HTTP/1.1 500 Internal Server Error\r\n", "sidecar rejected"),
            (
                Err("request timed out"),
                "HTTP/1.1 500 Internal Server Error\r\n",
                "sidecar unavailable: request timed out",
            ),
        ] {
            let mut server = server_with(64, LONG_TIMEOUT);
            let response = register_through_sidecar(&mut server, answer);
            assert!(response.starts_with(line), "{answer:?}: {response}");
            assert!(response.contains(message), "{answer:?}: {response}");
        }
    }

    fn post(mut stream: impl Write, path: &str, body: &str) {
        write!(
            stream,
            "POST {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    }

    /// Every attestation of one submission is locked and validated on its own,
    /// and the body is answered once the last of them has been.
    fn submit_two(server: &mut Server, results: [LocalGossipResult; 2]) -> Vec<u8> {
        server.api.ctx = submission::ctx();
        let client = connect(tcp_addr(server));
        let body = format!("[{},{}]", entry(1, 0), entry(2, 0));
        post(&client, "/eth/v2/beacon/pool/attestations", &body);

        pump_until(server, "both attestations were submitted", |s| s.requests.len() == 2);
        let submitted: Vec<_> = server.requests.drain(..).collect();
        for (request, response) in submitted.iter().zip(results) {
            server.answer(BeaconApiResponse::LocalGossipResponse {
                request_id: request_id(request),
                response,
                block_root: None,
            });
        }

        let reader = std::thread::spawn(move || read_to_eof(client));
        serve(server, reader, "submission answer")
    }

    #[test]
    fn submission_answers_200_once_every_attestation_is_published() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let response = submit_two(&mut server, [Ok(()), Ok(())]);
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"), "{response:?}");
    }

    /// A body that publishes in part answers the 400 naming what did not, by
    /// its place in the submitted array.
    #[test]
    fn submission_answers_400_naming_the_attestation_that_failed() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let response =
            submit_two(&mut server, [Ok(()), Err(LocalGossipFailure::ConflictingAttestation)]);
        assert!(response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"), "{response:?}");
        assert_eq!(
            std::str::from_utf8(body(&response)).unwrap(),
            "{\"code\":400,\"message\":\"some entries were not published\",\"failures\":\
             [{\"index\":1,\"message\":\"this validator already attested to another block \
             for the slot\"}]}"
        );
    }

    const ATTESTATIONS: &str = "/eth/v2/beacon/pool/attestations";

    /// A body holds one entry per validator and epoch, and the test state has
    /// few validators, so the entries differ by target epoch.
    static DISTINCT_ATTESTATIONS: LazyLock<Vec<String>> = LazyLock::new(|| {
        (0..MAX_SUBMISSION_ENTRIES as u64).map(|i| entry_targeting(300 + i, 1, 0, 1)).collect()
    });

    fn post_attestations(server: &mut Server, count: usize) -> TcpStream {
        let client = connect(tcp_addr(server));
        let body = format!("[{}]", DISTINCT_ATTESTATIONS[..count].join(","));
        let writer = client.try_clone().unwrap();
        std::thread::spawn(move || post(writer, ATTESTATIONS, &body));
        client
    }

    fn submitted_after(server: &mut Server, count: usize, msg: &str) {
        pump_until(server, msg, |s| s.requests.len() == count);
    }

    fn refused(server: &mut Server, count: usize) -> Vec<u8> {
        let client = post_attestations(server, count);
        let response = serve(server, std::thread::spawn(move || read_to_eof(client)), "refusal");
        assert!(response.starts_with(b"HTTP/1.1 503 Service Unavailable\r\n"), "{response:?}");
        response
    }

    /// A body's share of the budget comes back when its entries are answered
    /// or when its connection is reaped.
    #[test]
    fn submissions_past_the_outstanding_budget_are_answered_503() {
        let mut server = server_with(64, LONG_TIMEOUT);
        server.api.ctx = submission::ctx();
        server.submissions = TCache::producer(TCacheId::BoundaryProcessing, 1 << 24);

        let first = post_attestations(&mut server, MAX_SUBMISSION_ENTRIES);
        submitted_after(&mut server, MAX_SUBMISSION_ENTRIES, "the first body");
        let second = post_attestations(&mut server, MAX_SUBMISSION_ENTRIES);
        submitted_after(&mut server, MAX_OUTSTANDING_SUBMISSIONS, "the second body");

        let response = refused(&mut server, 2);
        assert!(body(&response).starts_with(b"{\"code\":503,"));
        assert_eq!(server.requests.len(), MAX_OUTSTANDING_SUBMISSIONS, "none of it was sent");

        let _lone = post_attestations(&mut server, 1);
        submitted_after(&mut server, MAX_OUTSTANDING_SUBMISSIONS + 1, "a body of one entry");

        let first_ids: Vec<_> =
            server.requests.drain(..MAX_SUBMISSION_ENTRIES).map(|r| request_id(&r)).collect();
        for request_id in first_ids {
            server.answer(BeaconApiResponse::LocalGossipResponse {
                request_id,
                response: Ok(()),
                block_root: None,
            });
        }
        let response = serve(&mut server, std::thread::spawn(move || read_to_eof(first)), "200");
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"), "{response:?}");
        let _admitted = post_attestations(&mut server, 2);
        submitted_after(&mut server, MAX_SUBMISSION_ENTRIES + 3, "a body within the budget");

        refused(&mut server, MAX_SUBMISSION_ENTRIES);
        drop(second);
        server.api.idle.timeout = Duration::ZERO;
        pump_until(&mut server, "idle connections reaped", |s| s.api.connections.is_empty());
        server.api.idle.timeout = LONG_TIMEOUT;
        let _largest = post_attestations(&mut server, MAX_SUBMISSION_ENTRIES);
        submitted_after(&mut server, 2 * MAX_SUBMISSION_ENTRIES + 3, "the largest body");
    }

    #[test]
    fn entry_published_on_several_topics_takes_one_request_id() {
        let ssz = submissions().write_with(1, |_| {}).unwrap();
        let accepted = [(0, 0), (0, 1), (1, 2)]
            .map(|(body_index, subnet)| AcceptedEntry {
                body_index,
                topic: GossipTopic::SyncCommittee(subnet),
                ssz,
            })
            .into();
        let failures = vec![SubmissionFailure { body_index: 2, message: "refused" }];
        let mut ids = Vec::new();
        let (_, ids_used) = Pending::defer(
            Outcome::AwaitingVerdicts(Submission { accepted, failures, ..Submission::default() }),
            10,
            &mut |request| ids.push(request_id(&request)),
        );
        assert_eq!(ids, [10, 10, 11]);
        assert_eq!(ids_used, 3);
    }

    #[test]
    fn block_by_root_waits_for_storage_then_answers_ssz() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let mut client = connect(tcp_addr(&server));
        get(&mut client, &format!("/eth/v2/beacon/blocks/{}", root_hex(0xab)));
        let BeaconApiRequest::Block { request_id, lookup, with_bytes: true } =
            deferred_request(&mut server)
        else {
            panic!("the body needs the bytes");
        };
        assert_eq!(lookup, BlockLookup::Root([0xab; 32]));
        client.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let mut probe = [0u8; 1];
        assert!(
            matches!(client.read(&mut probe), Err(e) if would_block(&e)),
            "nothing is written before storage answers"
        );

        let block = block_bytes(0, 0xab);
        server.serve_block(request_id, 0, [0xab; 32], &block);
        client.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let reader = std::thread::spawn(move || read_to_eof(client));
        let response = serve(&mut server, reader, "block response");
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
             Eth-Consensus-Version: phase0\r\nContent-Length: {}\r\n\r\n",
            block.len()
        );
        assert!(response.starts_with(head.as_bytes()), "{}", String::from_utf8_lossy(&response));
        assert_eq!(body(&response), block);
    }

    #[test]
    fn block_root_and_header_answer_json_from_the_served_bytes() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let root_client = connect(tcp_addr(&server));
        get(&root_client, &format!("/eth/v1/beacon/blocks/{}/root", root_hex(0xcd)));
        let BeaconApiRequest::Block { request_id: root_id, with_bytes: false, .. } =
            deferred_request(&mut server)
        else {
            panic!("the root needs no bytes");
        };
        let header_client = connect(tcp_addr(&server));
        get(&header_client, &format!("/eth/v1/beacon/headers/{}", root_hex(0xcd)));
        let BeaconApiRequest::Block { request_id: header_id, with_bytes: true, .. } =
            deferred_request(&mut server)
        else {
            panic!("the header needs the bytes");
        };

        let block = block_bytes(10, 0xef);
        server.serve_block(root_id, 10, [0xcd; 32], &[]);
        server.serve_block(header_id, 10, [0xcd; 32], &block);
        let root_reader = std::thread::spawn(move || read_to_eof(root_client));
        let header_reader = std::thread::spawn(move || read_to_eof(header_client));
        let (root_response, header_response) =
            serve_both(&mut server, root_reader, header_reader, "json block answers");

        assert!(
            root_response.starts_with(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n")
        );
        assert_eq!(
            std::str::from_utf8(body(&root_response)).unwrap(),
            format!(
                "{{\"execution_optimistic\":false,\"finalized\":true,\"data\":{{\"root\":\"{}\"}}}}",
                root_hex(0xcd)
            )
        );

        assert!(
            header_response.starts_with(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n")
        );
        let body_root = hex::encode(body_root(&block[SIGNED_BEACON_BLOCK_MIN..]));
        assert_eq!(
            std::str::from_utf8(body(&header_response)).unwrap(),
            format!(
                "{{\"execution_optimistic\":false,\"finalized\":true,\"data\":{{\"root\":\"{}\",\
                 \"canonical\":true,\"header\":{{\"message\":{{\"slot\":\"10\",\"proposer_index\":\"7\",\
                 \"parent_root\":\"{}\",\"state_root\":\"{}\",\"body_root\":\"0x{body_root}\"}},\
                 \"signature\":\"0x{}\"}}}}}}",
                root_hex(0xcd),
                root_hex(0x00),
                root_hex(0xef),
                "00".repeat(96)
            )
        );
    }

    #[test]
    fn block_attestations_render_the_list_in_the_served_body() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let client = connect(tcp_addr(&server));
        get(&client, &format!("/eth/v2/beacon/blocks/{}/attestations", root_hex(0xcd)));
        let BeaconApiRequest::Block { request_id, with_bytes: true, .. } =
            deferred_request(&mut server)
        else {
            panic!("the attestations need the bytes");
        };

        // One attestation: offset, data, signature, committee bits, then a
        // one-bit aggregation bitlist.
        let mut attestation = 236u32.to_le_bytes().to_vec();
        attestation.extend_from_slice(&[0u8; 128]);
        attestation.extend_from_slice(&[0x55; 96]);
        attestation.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
        attestation.push(0x03);
        let mut list = 4u32.to_le_bytes().to_vec();
        list.extend_from_slice(&attestation);

        // A payload of its fixed part alone: empty extra data, transactions
        // and withdrawals.
        let mut payload = [0u8; EXECUTION_PAYLOAD_FIXED];
        for at in [436, 504, 508] {
            payload[at..at + 4].copy_from_slice(&(EXECUTION_PAYLOAD_FIXED as u32).to_le_bytes());
        }
        let block_body = BeaconBlockBodyFulu {
            randao_reveal: &[0; 96],
            eth1_data: &[0; 72],
            graffiti: &[0; 32],
            proposer_slashings: &[],
            attester_slashings: &[],
            attestations: &list,
            deposits: &[],
            voluntary_exits: &[],
            sync_aggregate: &EMPTY_SYNC_AGGREGATE,
            execution_payload: &payload,
            bls_to_execution_changes: &[],
            blob_kzg_commitments: &[],
            execution_requests: &[],
        };
        let mut block = block_bytes(10, 0xef);
        block.truncate(SIGNED_BEACON_BLOCK_MIN);
        let at = block.len();
        block.resize(at + block_body.ssz_len(), 0);
        block_body.encode(&mut block[at..]);
        server.serve_block(request_id, 10, [0xcd; 32], &block);
        let reader = std::thread::spawn(move || read_to_eof(client));
        let response = serve(&mut server, reader, "attestations response");

        let text = std::str::from_utf8(&response).unwrap();
        assert!(text.contains("Eth-Consensus-Version: phase0\r\n"), "{text}");
        let json: serde_json::Value = serde_json::from_slice(body(&response)).unwrap();
        assert_eq!(json["version"], "phase0");
        assert_eq!(json["finalized"], true);
        let data = json["data"].as_array().unwrap();
        assert_eq!(data.len(), 1);
        assert_eq!(data[0]["aggregation_bits"], "0x03");
        assert_eq!(data[0]["committee_bits"], "0x0100000000000000");
        assert_eq!(data[0]["signature"], format!("0x{}", "55".repeat(96)));
    }

    /// `head` resolves in the API from the last `Status`; a slot is resolved
    /// by storage, which names the root it found.
    #[test]
    fn head_and_slot_ids_resolve_to_the_block_they_name() {
        let mut server = server_with(64, LONG_TIMEOUT);
        server.api.ctx.node_status.head_root = [0x77; 32];
        let head_client = connect(tcp_addr(&server));
        get(&head_client, "/eth/v1/beacon/headers/head");
        let BeaconApiRequest::Block { request_id: head_id, lookup, with_bytes: true } =
            deferred_request(&mut server)
        else {
            panic!("the header needs the bytes");
        };
        assert_eq!(lookup, BlockLookup::Root([0x77; 32]));

        let slot_client = connect(tcp_addr(&server));
        get(&slot_client, "/eth/v1/beacon/blocks/10/root");
        let BeaconApiRequest::Block { request_id: slot_id, lookup, with_bytes: false } =
            deferred_request(&mut server)
        else {
            panic!("the root needs no bytes");
        };
        assert_eq!(lookup, BlockLookup::Slot(10));

        server.serve_block(head_id, 10, [0x77; 32], &block_bytes(10, 0xef));
        server.serve_block(slot_id, 10, [0x99; 32], &[]);
        let head_reader = std::thread::spawn(move || read_to_eof(head_client));
        let slot_reader = std::thread::spawn(move || read_to_eof(slot_client));
        let (head_response, slot_response) =
            serve_both(&mut server, head_reader, slot_reader, "resolved id answers");

        let head_body = std::str::from_utf8(body(&head_response)).unwrap();
        assert!(head_body.contains(&format!("\"root\":\"{}\"", root_hex(0x77))), "{head_body}");
        assert_eq!(
            std::str::from_utf8(body(&slot_response)).unwrap(),
            format!(
                "{{\"execution_optimistic\":false,\"finalized\":true,\"data\":{{\"root\":\"{}\"}}}}",
                root_hex(0x99)
            )
        );
    }

    #[test]
    fn filterless_header_list_answers_the_head_as_its_only_entry() {
        let mut server = server_with(64, LONG_TIMEOUT);
        server.api.ctx.node_status.head_root = [0x77; 32];
        let client = connect(tcp_addr(&server));
        get(&client, "/eth/v1/beacon/headers");
        let request_id = request_id(&deferred_request(&mut server));
        server.serve_block(request_id, 10, [0x77; 32], &block_bytes(10, 0xef));
        let reader = std::thread::spawn(move || read_to_eof(client));
        let response = serve(&mut server, reader, "header list answer");

        let list: serde_json::Value = serde_json::from_slice(body(&response)).unwrap();
        let headers = list["data"].as_array().unwrap();
        assert_eq!(headers.len(), 1, "{list}");
        assert_eq!(headers[0]["root"], root_hex(0x77));
        assert_eq!(headers[0]["header"]["message"]["slot"], "10");
    }

    #[test]
    fn block_storage_does_not_hold_is_a_404() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let client = connect(tcp_addr(&server));
        get(&client, &format!("/eth/v2/beacon/blocks/{}", root_hex(0xcd)));
        let request_id = request_id(&deferred_request(&mut server));
        server.answer(BeaconApiResponse::Block { request_id, block: None });
        let reader = std::thread::spawn(move || read_to_eof(client));
        let response = serve(&mut server, reader, "404 response");
        assert!(response.starts_with(b"HTTP/1.1 404 Not Found\r\n"), "{response:?}");
    }

    /// An Electra `Attestation` over one committee, as the pool serializes it.
    fn aggregate_bytes(slot: u64) -> Vec<u8> {
        let mut aggregate = vec![0u8; ATTESTATION_FIXED + 1];
        aggregate[0..4].copy_from_slice(&(ATTESTATION_FIXED as u32).to_le_bytes());
        aggregate[4..12].copy_from_slice(&slot.to_le_bytes());
        aggregate[132..228].fill(0x44);
        aggregate[228] = 0b0000_0100;
        aggregate[ATTESTATION_FIXED] = 0b0001_1010;
        aggregate
    }

    fn get_aggregate(server: &mut Server, client: &TcpStream) -> u64 {
        server.api.ctx = submission::ctx();
        get(
            client,
            &format!(
                "/eth/v2/validator/aggregate_attestation?slot={}&attestation_data_root={}\
                 &committee_index=0",
                submission::SLOT,
                root_hex(0xab)
            ),
        );
        let BeaconApiRequest::AggregateAttestation { request_id, slot, committee_index, data_root } =
            deferred_request(server)
        else {
            panic!("the aggregate is asked of the state tile")
        };
        assert_eq!((slot, committee_index, data_root), (submission::SLOT, 0, [0xab; 32]));
        request_id
    }

    #[test]
    fn aggregate_waits_for_the_state_tile_then_answers_versioned_json() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let client = connect(tcp_addr(&server));
        let request_id = get_aggregate(&mut server, &client);
        server.api.ctx.spec = SpecConfig { electra_fork_epoch: 0, ..SpecConfig::mainnet() };

        let ssz = server.state_bytes(&aggregate_bytes(submission::SLOT));
        server.answer(BeaconApiResponse::AggregateAttestation { request_id, ssz: Some(ssz) });
        let reader = std::thread::spawn(move || read_to_eof(client));
        let response = serve(&mut server, reader, "aggregate response");
        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                    Eth-Consensus-Version: electra\r\n";
        assert!(response.starts_with(head.as_bytes()), "{}", String::from_utf8_lossy(&response));
        let parsed: serde_json::Value = serde_json::from_slice(body(&response)).unwrap();
        assert_eq!(parsed["version"], "electra");
        let data = &parsed["data"];
        assert_eq!(data["aggregation_bits"], "0x1a");
        assert_eq!(data["committee_bits"], "0x0400000000000000");
        assert_eq!(data["signature"], format!("0x{}", "44".repeat(96)));
        assert_eq!(data["data"]["slot"], submission::SLOT.to_string());
    }

    fn get_produced_block(server: &mut Server, client: &TcpStream) -> u64 {
        server.api.ctx = submission::ctx();
        server.api.ctx.spec = SpecConfig { fulu_fork_epoch: 0, ..SpecConfig::mainnet() };
        let slot = submission::SLOT + 1;
        get(
            client,
            &format!("/eth/v3/validator/blocks/{slot}?randao_reveal=0x{}", "11".repeat(96)),
        );
        let BeaconApiRequest::ProduceBlock { request_id, slot: asked, .. } =
            deferred_request(server)
        else {
            panic!("the block is asked of the state tile")
        };
        assert_eq!(asked, slot);
        request_id
    }

    #[test]
    fn produced_block_is_served_as_ssz_with_the_v3_headers() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let client = connect(tcp_addr(&server));
        let request_id = get_produced_block(&mut server, &client);

        let header = server.state_bytes(b"up to the payload|bls changes");
        let after_payload = [
            [0x33; BYTES_PER_KZG_COMMITMENT].as_slice(),
            &[0x11; PayloadFrame::CELL_PROOFS_PER_BLOB_LEN],
            &[0x22; BYTES_PER_BLOB],
        ]
        .concat();
        let mut frame = vec![0; PayloadFrame::HEADER_LEN];
        PayloadFrame::write_header(&mut frame, b"payload|".len(), 0, 1, false, &[0; 32]);
        frame.extend_from_slice(b"payload|");
        frame.extend_from_slice(&after_payload);
        let payload = server.submissions.write_with(frame.len(), |out| out.copy_from_slice(&frame));
        let mut execution_payload_value = [0; 32];
        execution_payload_value[0] = 7;
        let mut consensus_block_value = [0; 32];
        consensus_block_value[0] = 9;
        server.answer(BeaconApiResponse::ProducedBlock {
            request_id,
            block: Ok(ProducedBlock {
                header,
                payload_at: b"up to the payload|".len() as u32,
                payload: Some(payload.unwrap()),
                envelope_header: None,
                execution_payload_value,
                consensus_block_value,
                builder_entry: None,
                body_root: [0; 32],
            }),
        });
        let reader = std::thread::spawn(move || read_to_eof(client));
        let response = serve(&mut server, reader, "produced block");
        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                    Eth-Consensus-Version: fulu\r\nEth-Execution-Payload-Blinded: false\r\n\
                    Eth-Execution-Payload-Value: 7\r\nEth-Consensus-Block-Value: 9\r\n";
        assert!(response.starts_with(head.as_bytes()), "{}", String::from_utf8_lossy(&response));
        let spliced =
            [b"up to the payload|payload|bls changes".as_slice(), &after_payload].concat();
        assert_eq!(body(&response), spliced, "the payload goes before the bls changes");
    }

    #[test]
    fn gloas_include_payload_selects_contents_or_the_bare_block() {
        for include_payload in [false, true] {
            let mut server = server_with(64, LONG_TIMEOUT);
            server.api.ctx = submission::ctx();
            server.api.ctx.spec =
                SpecConfig { fulu_fork_epoch: 0, gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
            let mut client = connect(tcp_addr(&server));
            let slot = submission::SLOT + 1;
            let config =
                [&0u64.to_le_bytes()[..], &100u64.to_le_bytes(), &20u32.to_le_bytes()].concat();
            write!(client, "POST /eth/v4/validator/blocks/{slot}?randao_reveal=0x{}&include_payload={include_payload} HTTP/1.1\r\nHost: localhost\r\nAccept: application/octet-stream\r\nContent-Type: application/octet-stream\r\nEth-Consensus-Version: gloas\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", "11".repeat(96), config.len()).unwrap();
            client.write_all(&config).unwrap();
            let request_id = request_id(&deferred_request(&mut server));
            let block = b"beacon block";
            let payload = b"execution payload";
            let requests = b"execution requests";
            let proofs = vec![0x44; PayloadFrame::CELL_PROOFS_PER_BLOB_LEN];
            let blobs = vec![0x55; BYTES_PER_BLOB];
            let mut frame = vec![0; PayloadFrame::HEADER_LEN];
            PayloadFrame::write_header(
                &mut frame,
                payload.len(),
                requests.len(),
                1,
                false,
                &[0; 32],
            );
            for part in [&payload[..], &[0x33; 48], requests, &proofs, &blobs] {
                frame.extend_from_slice(part);
            }
            let envelope_header =
                PayloadFrame::parse(&frame).unwrap().self_build_envelope_header([7; 32], [8; 32]);
            let frame = server
                .submissions
                .write_with(frame.len(), |out| out.copy_from_slice(&frame))
                .unwrap();
            let header = server.state_bytes(block);
            server.answer(BeaconApiResponse::ProducedBlock {
                request_id,
                block: Ok(ProducedBlock {
                    header,
                    payload_at: block.len() as u32,
                    payload: Some(frame),
                    envelope_header: Some(envelope_header),
                    execution_payload_value: [0; 32],
                    consensus_block_value: [0; 32],
                    builder_entry: None,
                    body_root: [0; 32],
                }),
            });
            let reader = std::thread::spawn(move || read_to_eof(client));
            let response = serve(&mut server, reader, "Gloas block response");
            let text = String::from_utf8_lossy(&response);
            assert!(text.starts_with("HTTP/1.1 200 OK"));
            assert!(
                text.contains(&format!("Eth-Execution-Payload-Included: {include_payload}\r\n"))
            );
            assert!(!text.contains("Eth-Execution-Payload-Blinded"));
            assert!(!text.contains("Eth-Builder-Url"));
            if !include_payload {
                assert_eq!(body(&response), block);
                continue;
            }
            let body = body(&response);
            let offsets: Vec<_> = body[..16]
                .chunks_exact(4)
                .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()) as usize)
                .collect();
            assert_eq!(offsets[0], 16);
            assert_eq!(&body[offsets[0]..offsets[1]], block);
            assert_eq!(
                &body[offsets[1]..offsets[2]],
                [&envelope_header[..], payload, requests].concat()
            );
            assert_eq!(&body[offsets[2]..offsets[3]], proofs);
            assert_eq!(&body[offsets[3]..], blobs);
        }
    }

    #[test]
    fn envelope_get_serves_the_cached_unsigned_envelope_or_404() {
        use silver_common::ProducedEnvelope;

        for present in [true, false] {
            let mut server = server_with(64, LONG_TIMEOUT);
            server.api.ctx.spec.gloas_fork_epoch = 0;
            let client = connect(tcp_addr(&server));
            get(
                &client,
                &format!("/eth/v1/validator/execution_payload_envelopes/42/{}", root_hex(7)),
            );
            let request = deferred_request(&mut server);
            let BeaconApiRequest::ExecutionPayloadEnvelope { request_id, slot, beacon_block_root } =
                request
            else {
                panic!("envelope request");
            };
            assert_eq!((slot, beacon_block_root), (42, [7; 32]));
            let payload = b"payload";
            let requests = b"requests";
            let mut frame = vec![0; PayloadFrame::HEADER_LEN];
            PayloadFrame::write_header(
                &mut frame,
                payload.len(),
                requests.len(),
                0,
                false,
                &[0; 32],
            );
            frame.extend_from_slice(payload);
            frame.extend_from_slice(requests);
            let header =
                PayloadFrame::parse(&frame).unwrap().self_build_envelope_header([7; 32], [8; 32]);
            let frame = server
                .submissions
                .write_with(frame.len(), |out| out.copy_from_slice(&frame))
                .unwrap();
            let envelope = present.then_some(ProducedEnvelope { header, payload: frame });
            server.answer(BeaconApiResponse::ExecutionPayloadEnvelope { request_id, envelope });
            let reader = std::thread::spawn(move || read_to_eof(client));
            let response = serve(&mut server, reader, "cached envelope response");
            if present {
                assert!(response.starts_with(b"HTTP/1.1 200 OK"));
                assert!(
                    String::from_utf8_lossy(&response).contains("Eth-Consensus-Version: gloas\r\n")
                );
                assert_eq!(body(&response), [&header[..], payload, requests].concat());
            } else {
                assert!(response.starts_with(b"HTTP/1.1 404 Not Found"));
            }
        }
    }

    /// A block without a payload is the whole SSZ block: blinded on Fulu, a
    /// bid-committing `BeaconBlock` from Gloas. The slot's fork picks the
    /// header that says which.
    #[test]
    fn produced_block_without_a_payload_is_served_whole() {
        for (gloas_fork_epoch, fork, payload_header) in [
            (u64::MAX, "fulu", "Eth-Execution-Payload-Blinded: true"),
            (0, "gloas", "Eth-Execution-Payload-Included: false"),
        ] {
            let mut server = server_with(64, LONG_TIMEOUT);
            let client = connect(tcp_addr(&server));
            let request_id = get_produced_block(&mut server, &client);
            server.api.ctx.spec.gloas_fork_epoch = gloas_fork_epoch;

            let beacon_block = b"a whole beacon block";
            let header = server.state_bytes(beacon_block);
            let mut execution_payload_value = [0; 32];
            execution_payload_value[0] = 7;
            let mut consensus_block_value = [0; 32];
            consensus_block_value[0] = 9;
            server.answer(BeaconApiResponse::ProducedBlock {
                request_id,
                block: Ok(ProducedBlock {
                    header,
                    payload_at: beacon_block.len() as u32,
                    payload: None,
                    envelope_header: None,
                    execution_payload_value,
                    consensus_block_value,
                    builder_entry: None,
                    body_root: [0; 32],
                }),
            });
            let reader = std::thread::spawn(move || read_to_eof(client));
            let response = serve(&mut server, reader, "produced block");
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                 Eth-Consensus-Version: {fork}\r\n{payload_header}\r\n\
                 Eth-Execution-Payload-Value: 7\r\nEth-Consensus-Block-Value: 9\r\n"
            );
            assert!(
                response.starts_with(head.as_bytes()),
                "{}",
                String::from_utf8_lossy(&response)
            );
            assert_eq!(body(&response), beacon_block);
        }
    }

    #[test]
    fn block_for_an_unprepared_proposer_is_a_400() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let client = connect(tcp_addr(&server));
        let request_id = get_produced_block(&mut server, &client);
        server.answer(BeaconApiResponse::ProducedBlock {
            request_id,
            block: Err(ProduceBlockFailure::NoFeeRecipient),
        });
        let reader = std::thread::spawn(move || read_to_eof(client));
        let response = serve(&mut server, reader, "400 response");
        assert!(response.starts_with(b"HTTP/1.1 400 Bad Request\r\n"), "{response:?}");
    }

    #[test]
    fn aggregate_the_pool_does_not_hold_is_a_404() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let client = connect(tcp_addr(&server));
        let request_id = get_aggregate(&mut server, &client);
        server.answer(BeaconApiResponse::AggregateAttestation { request_id, ssz: None });
        let reader = std::thread::spawn(move || read_to_eof(client));
        let response = serve(&mut server, reader, "404 response");
        assert!(response.starts_with(b"HTTP/1.1 404 Not Found\r\n"), "{response:?}");
    }

    fn get_contribution(server: &mut Server, client: &TcpStream) -> u64 {
        server.api.ctx = submission::ctx();
        get(
            client,
            &format!(
                "/eth/v1/validator/sync_committee_contribution?slot={}&subcommittee_index=1\
                 &beacon_block_root={}",
                submission::SLOT,
                root_hex(0xab)
            ),
        );
        let BeaconApiRequest::SyncCommitteeContribution {
            request_id,
            slot,
            subcommittee_index,
            beacon_block_root,
        } = deferred_request(server)
        else {
            panic!("the contribution is asked of the state tile")
        };
        assert_eq!(
            (slot, subcommittee_index, beacon_block_root),
            (submission::SLOT, 1, [0xab; 32])
        );
        request_id
    }

    #[test]
    fn contribution_waits_for_the_state_tile_then_answers_json() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let client = connect(tcp_addr(&server));
        let request_id = get_contribution(&mut server, &client);

        let mut contribution = [0u8; SYNC_COMMITTEE_CONTRIBUTION_SIZE];
        contribution[0..8].copy_from_slice(&submission::SLOT.to_le_bytes());
        contribution[8..40].fill(0xab);
        contribution[40..48].copy_from_slice(&1u64.to_le_bytes());
        contribution[48] = 0b0000_0101;
        contribution[64..].fill(0x44);
        let ssz = server.state_bytes(&contribution);
        server.answer(BeaconApiResponse::SyncCommitteeContribution { request_id, ssz: Some(ssz) });
        let reader = std::thread::spawn(move || read_to_eof(client));
        let response = serve(&mut server, reader, "contribution response");
        assert!(
            response.starts_with(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"),
            "{}",
            String::from_utf8_lossy(&response)
        );
        let parsed: serde_json::Value = serde_json::from_slice(body(&response)).unwrap();
        let data = &parsed["data"];
        assert_eq!(data["slot"], submission::SLOT.to_string());
        assert_eq!(data["beacon_block_root"], root_hex(0xab));
        assert_eq!(data["subcommittee_index"], "1");
        assert_eq!(data["aggregation_bits"], format!("0x05{}", "00".repeat(15)));
        assert_eq!(data["signature"], format!("0x{}", "44".repeat(96)));
    }

    #[test]
    fn contribution_the_pool_does_not_hold_is_a_404() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let client = connect(tcp_addr(&server));
        let request_id = get_contribution(&mut server, &client);
        server.answer(BeaconApiResponse::SyncCommitteeContribution { request_id, ssz: None });
        let reader = std::thread::spawn(move || read_to_eof(client));
        let response = serve(&mut server, reader, "404 response");
        assert!(response.starts_with(b"HTTP/1.1 404 Not Found\r\n"), "{response:?}");
    }

    #[test]
    fn block_for_a_closed_connection_is_dropped() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let client = connect(tcp_addr(&server));
        get(&client, &format!("/eth/v2/beacon/blocks/{}", root_hex(0xef)));
        let request_id = request_id(&deferred_request(&mut server));
        drop(client);
        server.api.idle.timeout = Duration::ZERO;
        pump_until(&mut server, "idle connection reaped", |s| s.api.connections.is_empty());

        let other = connect(tcp_addr(&server));
        pump_until(&mut server, "other accepted", |s| s.api.connections.len() == 1);
        server.serve_block(request_id, 0, [0x01; 32], &block_bytes(0, 0x01));
        assert!(
            server.api.connections.values().all(|conn| matches!(
                &conn.state,
                State::Requests(requests) if requests.http.pending_write().is_empty()
            )),
            "a late answer must not land on the connection that took the token"
        );
        drop(other);
    }

    #[test]
    fn quiet_subscriber_outlives_the_idle_timeout() {
        let idle_timeout = Duration::from_millis(100);
        let mut server = server_with(64, idle_timeout);
        let mut client = connect(tcp_addr(&server));
        subscribe(&mut client, "block");
        pump_until(&mut server, "subscribed", |server| subscribers(server) == 1);

        let until = Instant::now() + idle_timeout * 4;
        pump_until(&mut server, "clock", |_| Instant::now() >= until);
        assert_eq!(subscribers(&server), 1);
    }

    #[test]
    fn subscriber_that_hangs_up_is_forgotten() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let mut client = connect(tcp_addr(&server));
        subscribe(&mut client, "block");
        pump_until(&mut server, "subscribed", |server| subscribers(server) == 1);

        drop(client);
        pump_until(&mut server, "hung-up subscriber removed", |server| {
            server.api.connections.is_empty()
        });
    }

    #[test]
    fn request_pipelined_behind_the_subscribe_is_never_answered() {
        let mut server = server_with(64, LONG_TIMEOUT);
        let mut client = connect(tcp_addr(&server));
        write!(
            client,
            "GET /eth/v1/events?topics=block HTTP/1.1\r\nHost: x\r\n\r\nGET /eth/v1/node/version HTTP/1.1\r\nHost: x\r\n\r\n"
        )
        .unwrap();
        pump_until(&mut server, "subscribed and head sent", |server| {
            subscribers(server) == 1 && bytes_waiting_for_subscribers(server) == 0
        });

        server.api.publish_block(3, &[0x33; 32]);
        let expected = [SSE_HEAD, &block_frame(3, &[0x33; 32])].concat();
        let got = serve(&mut server, read_exactly(client, expected.len()), "only the stream");
        assert_same_bytes(&got, &expected);
    }
    #[test]
    fn payload_publication_answers_once_broadcast() {
        let mut server = server_with(64, LONG_TIMEOUT);
        server.api.ctx = submission::ctx();
        server.api.ctx.spec.gloas_fork_epoch = 0;
        let signed = empty_signed_envelope(submission::SLOT, [3; 32]);
        let mut client = connect(tcp_addr(&server));
        write!(
            client,
            "POST /eth/v1/beacon/execution_payload_envelopes HTTP/1.1\r\nHost: x\r\n\
            Content-Type: application/octet-stream\r\nEth-Consensus-Version: gloas\r\n\
            Eth-Blob-Data-Included: false\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            signed.len()
        )
        .unwrap();
        client.write_all(&signed).unwrap();
        let BeaconApiRequest::PublishPayloadEnvelope {
            request_id, ssz, blob_data_included, ..
        } = deferred_request(&mut server)
        else {
            panic!("await envelope publication")
        };
        assert!(!blob_data_included);
        assert_eq!(server.submissions.read_buffer(ssz).unwrap(), signed);
        assert!(server.api.connections.values().any(|connection| connection.awaits(request_id)));
        server.answer(BeaconApiResponse::LocalGossipResponse {
            request_id,
            response: Ok(()),
            block_root: None,
        });
        let reader = std::thread::spawn(move || read_to_eof(client));
        let response = serve(&mut server, reader, "payload publication response");
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    }

    /// The body spans several batches, each its own chunk, and ends with the
    /// last chunk before the server closes the connection.
    #[test]
    fn whole_registry_downloads_in_chunks_and_closes() {
        const VALIDATORS: u64 = 1500;
        let seeds: Vec<_> = (0..VALIDATORS)
            .map(|i| ValSeed {
                pubkey: [i as u8; 48],
                effective_balance: 32_000_000_000,
                balance: 32_000_000_000,
                activation_epoch: i % 2,
                exit_epoch: FAR_FUTURE_EPOCH,
                ..ValSeed::default()
            })
            .collect();
        let state = BeaconState::for_test(EpochStateFinalized::default(), &seeds, 0);
        let mut owner = BeaconStateOwner::new(state);
        let anchor = owner.roll_fresh();
        owner.publish_state_id(anchor);
        let mut server = server_with(4, LONG_TIMEOUT);
        server.api.ctx.state = owner.reader();
        let addr = tcp_addr(&server);

        let client = std::thread::spawn(move || {
            let mut stream = connect(addr);
            stream
                .write_all(
                    b"GET /eth/v1/beacon/states/head/validators?status=active HTTP/1.1\r\n\
                      Host: x\r\n\r\n",
                )
                .unwrap();
            read_to_eof(stream)
        });
        let response = serve(&mut server, client, "registry downloaded");

        let at = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert!(
            response[..at].ends_with(b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
        );
        let mut chunks = &response[at..];
        let mut body = Vec::new();
        let mut chunk_count = 0;
        loop {
            let line_end = chunks.windows(2).position(|w| w == b"\r\n").unwrap();
            let len = usize::from_str_radix(std::str::from_utf8(&chunks[..line_end]).unwrap(), 16);
            let len = len.unwrap();
            chunks = &chunks[line_end + 2..];
            if len == 0 {
                assert_eq!(chunks, b"\r\n");
                break;
            }
            body.extend_from_slice(&chunks[..len]);
            chunks = &chunks[len + 2..];
            chunk_count += 1;
        }
        assert!(chunk_count > 2, "{chunk_count} chunks");
        let body: Value = serde_json::from_slice(&body).unwrap();
        let indices: Vec<_> = body["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|record| record["index"].as_str().unwrap().parse::<u64>().unwrap())
            .collect();
        assert_eq!(indices, (0..VALIDATORS).step_by(2).collect::<Vec<_>>());
        assert!(server.api.connections.is_empty() && server.api.downloads.is_empty());
    }
}
