use std::{
    collections::VecDeque,
    io::{BufRead, BufWriter, Write},
    net::{IpAddr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

use alloy_rlp::{Decodable, Encodable, decode_exact};
use flux::utils::ArrayVec;
use rand::RngCore as _;
use rustc_hash::{FxHashMap, FxHashSet};
use secp256k1::{SECP256K1, SecretKey};
use silver_common::{Enr, NodeId};
use silver_config::DiscoveryConfig;
use silver_log::{debug, info, trace, warn};

use crate::{
    crypto::{
        SessionCipher, decrypt_message, ecdh_and_derive_keys_responder, ecdh_generate_and_derive,
        encrypt_message, make_cipher, sign_id_nonce, verify_id_nonce_sig,
    },
    discovery::{Discovery, DiscoveryEvent, DiscoveryMetrics},
    findnode_requests::{FINDNODE_TIMEOUT, FindNodeRequests},
    ip_votes::IpVotes,
    kbucket::{FailureReason, InsertResult, KBucketsTable, Key, MAX_NODES_PER_BUCKET},
    message::{
        Distances, ENR_RECORD_MAX, MAX_MESSAGE_PLAINTEXT, Message, MessageKind,
        NODES_MESSAGE_OVERHEAD, NUM_DISTANCES_TO_REQUEST, Packet, RequestId,
    },
};

const NONCE_RING_SIZE: usize = 64;
const MAX_PROBES_PER_LOOKUP: usize = 32;
// Ping and FindNode per session: burst 8, then 8/s.
const SESSION_REQUEST_BURST: u32 = 8;
const SESSION_REQUEST_INTERVAL: Duration = Duration::from_millis(125);
/// A WHOAREYOU comes back a full round trip after the request it answers,
/// so this must exceed any realistic round trip, unlike `request_timeout`.
const REQUEST_NONCE_TTL: Duration = Duration::from_secs(2);
const PENDING_PROBES_CAPACITY: usize = 64;
const BANNED_NODES_CAPACITY: usize = 32;
const MAX_CANDIDATES: usize = 256;
const CANDIDATES_PER_SOURCE: usize = 16;
const CANDIDATE_TTL: Duration = Duration::from_secs(60);
const CANDIDATE_PROBE_INTERVAL: Duration = Duration::from_secs(1);

const MAX_LOGGED_FORK_DIGESTS: usize = 20;
/// Any signed ENR in a NODES reply adds a digest, so the tally is bounded.
const MAX_TRACKED_FORK_DIGESTS: usize = 64;
const TABLE_LOG_INTERVAL: Duration = Duration::from_secs(12);

fn fork_digest_hex(d: &[u8; 4]) -> String {
    format!("0x{:02x}{:02x}{:02x}{:02x}", d[0], d[1], d[2], d[3])
}

pub struct DiscV5 {
    config: DiscoveryConfig,
    local_key: SecretKey,
    local_id: NodeId,
    local_enr: Enr,
    local_enr_raw: ArrayVec<u8, ENR_RECORD_MAX>,
    fork_digest: [u8; 4],
    previous_fork_digest: Option<[u8; 4]>,

    kbuckets: KBucketsTable<NodeEntry>,
    candidates: VecDeque<Candidate>,
    last_candidate_probe: Option<Instant>,

    sessions: FxHashMap<NodeId, Session>,
    /// Initiating a session derives keys before the remote has authenticated.
    outbound_sessions: FxHashMap<(NodeId, SocketAddr), Session>,

    challenges: FxHashMap<(NodeId, SocketAddr), PendingChallenge>,
    /// FINDNODE to send once a session with the given peer is established.
    pending_findnodes: FxHashMap<NodeId, PendingFindNode>,
    request_nonces: RequestNonces,
    findnode_requests: FindNodeRequests,
    pending_pings: FxHashMap<RequestId, (NodeId, Instant)>,
    event_queue: Vec<DiscoveryEvent>,

    ip_votes: IpVotes,

    banned_nodes: FxHashSet<NodeId>,

    seen_fork_digests: FxHashMap<[u8; 4], u64>,

    seen_scratch: Vec<(String, u64, &'static str)>,

    whoareyou_per_ip: FxHashMap<IpAddr, (u32, Instant)>,
    whoareyou_global: (u32, Instant),
    /// Challenges to table nodes at their recorded address: spoofed senders
    /// do not spend it.
    whoareyou_known: (u32, Instant),

    next_request_id: u64,
    last_ping: Instant,
    last_lookup: Instant,
    last_cleanup: Instant,
    last_table_log: Instant,

    ping_cursor: usize,
    lookup_requested: bool,

    metrics: DiscoveryMetrics,
}

impl DiscV5 {
    pub fn new(
        config: DiscoveryConfig,
        local_key: SecretKey,
        local_enr: Enr,
        fork_digest: [u8; 4],
    ) -> Self {
        let local_id = NodeId::from(local_key.public_key(SECP256K1));
        let kbuckets = KBucketsTable::new(
            Key::from(local_id),
            config.kbucket_pending_timeout().max(FINDNODE_TIMEOUT),
        );
        let local_enr_raw = {
            let mut buf: ArrayVec<u8, ENR_RECORD_MAX> = ArrayVec::new();
            local_enr.encode(&mut buf);
            buf
        };
        let target = config.target_sessions;
        let mut disc = Self {
            config,
            local_key,
            local_id,
            local_enr,
            local_enr_raw,
            fork_digest,
            previous_fork_digest: None,
            kbuckets,
            candidates: VecDeque::new(),
            last_candidate_probe: None,
            sessions: FxHashMap::with_capacity_and_hasher(target, Default::default()),
            outbound_sessions: FxHashMap::default(),
            challenges: FxHashMap::with_capacity_and_hasher(target, Default::default()),
            pending_findnodes: FxHashMap::with_capacity_and_hasher(
                PENDING_PROBES_CAPACITY,
                Default::default(),
            ),
            request_nonces: RequestNonces::default(),
            findnode_requests: FindNodeRequests::default(),
            pending_pings: FxHashMap::with_capacity_and_hasher(target, Default::default()),
            event_queue: Vec::with_capacity(target),
            ip_votes: IpVotes::default(),
            banned_nodes: FxHashSet::with_capacity_and_hasher(
                BANNED_NODES_CAPACITY,
                Default::default(),
            ),
            seen_fork_digests: FxHashMap::with_capacity_and_hasher(
                MAX_TRACKED_FORK_DIGESTS,
                Default::default(),
            ),
            seen_scratch: Vec::with_capacity(128),
            whoareyou_per_ip: FxHashMap::with_capacity_and_hasher(target, Default::default()),
            whoareyou_global: (0, Instant::now()),
            whoareyou_known: (0, Instant::now()),
            next_request_id: 0,
            last_ping: Instant::now(),
            last_lookup: Instant::now(),
            last_cleanup: Instant::now(),
            last_table_log: Instant::now()
                .checked_sub(TABLE_LOG_INTERVAL)
                .unwrap_or_else(Instant::now),
            ping_cursor: 0,
            // An empty table is below target from the start; waiting out a
            // first `lookup_interval` delays the node's first peers by it.
            lookup_requested: true,
            metrics: Default::default(),
        };

        disc.load_persisted(Instant::now());
        disc
    }

    fn is_banned(banned_nodes: &mut FxHashSet<NodeId>, id: &NodeId) -> bool {
        if banned_nodes.contains(id) {
            return true;
        }
        false
    }

    fn next_id(&mut self) -> u64 {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1);
        id
    }

    fn flush_pending_findnode(&mut self, node_id: NodeId, dest_addr: SocketAddr) {
        if self.pending_findnodes.get(&node_id).is_some_and(|p| p.addr == dest_addr) &&
            let Some(PendingFindNode { rid, distances, .. }) =
                self.pending_findnodes.remove(&node_id)
        {
            self.send_findnode(node_id, dest_addr, RequestId::from(rid), distances);
        }
    }

    fn send_findnode(
        &mut self,
        node_id: NodeId,
        dest_addr: SocketAddr,
        request_id: RequestId,
        distances: Distances,
    ) {
        self.findnode_requests.record(request_id, node_id, dest_addr, distances, Instant::now());
        self.send_request(node_id, dest_addr, Message::FindNode { request_id, distances });
    }

    fn send_request(&mut self, node_id: NodeId, dest_addr: SocketAddr, msg: Message) {
        let Some(s) = self.sessions.get(&node_id).filter(|s| s.addr == dest_addr) else { return };
        let nonce = rand::random();
        if let Some(data) =
            Packet::encode_message_with_nonce(self.local_id, node_id, &s.enc, nonce, msg)
        {
            self.request_nonces.record(nonce, node_id, dest_addr, Instant::now());
            self.event_queue.push(DiscoveryEvent::SendMessage { to: dest_addr, data });
        }
    }

    fn probe_findnode(&mut self, id: NodeId, addr: SocketAddr, distances: Distances, now: Instant) {
        let rid = self.next_id();
        self.pending_findnodes.insert(id, PendingFindNode { rid, addr, distances, sent_at: now });
        self.send_probe(id, addr);
    }

    /// Send a Message packet encrypted with a random key. The remote can't
    /// decrypt it and will respond with WhoAreYou, initiating the handshake.
    /// The probe nonce is recorded so we can verify the WhoAreYou echoes it.
    // todo @nina: pre-generate random material at idle time?
    fn send_probe(&mut self, dest_id: NodeId, dest_addr: SocketAddr) {
        let mut rng_buf = [0u8; 44];
        rand::thread_rng().fill_bytes(&mut rng_buf);

        let nonce: [u8; 12] = rng_buf[..12].try_into().unwrap();
        let iv: u128 = u128::from_be_bytes(rng_buf[12..28].try_into().unwrap());
        let cipher = make_cipher(&rng_buf[28..].try_into().unwrap());

        let mut plain: ArrayVec<u8, 128> = ArrayVec::new();
        Message::Ping { request_id: RequestId::from(0u64), enr_seq: 0 }.encode(&mut plain);

        let tmp =
            Packet { iv, src_id: self.local_id, nonce, kind: MessageKind::Message, message: &[] };
        let aad = tmp.authenticated_data();

        if let Some(ct) = encrypt_message(&cipher, &nonce, &aad, &plain) {
            let data = Packet {
                iv,
                src_id: self.local_id,
                nonce,
                kind: MessageKind::Message,
                message: &ct,
            }
            .encode(&dest_id);

            self.request_nonces.record(nonce, dest_id, dest_addr, Instant::now());
            self.event_queue.push(DiscoveryEvent::SendMessage { to: dest_addr, data });
        }
    }

    fn send_whoareyou(
        &mut self,
        src_id: NodeId,
        src_addr: SocketAddr,
        nonce: [u8; 12],
        now: Instant,
    ) {
        if self.challenges.contains_key(&(src_id, src_addr)) {
            return;
        }

        let whoareyou_window = self.config.whoareyou_window();
        let known_seq = self
            .kbuckets
            .get(&Key::from(src_id))
            .filter(|n| n.value.verifies(src_addr))
            .map(|n| n.value.enr_seq);
        let known_enr_seq = match known_seq {
            Some(enr_seq) => {
                if now.duration_since(self.whoareyou_known.1) >= whoareyou_window {
                    self.whoareyou_known = (0, now);
                }
                if self.whoareyou_known.0 >= self.config.whoareyou_known_limit {
                    self.metrics.whoareyou_limit_hits += 1;
                    return;
                }
                self.whoareyou_known.0 += 1;
                enr_seq
            }
            None if self.spend_unknown_whoareyou(src_addr, whoareyou_window, now) => 0,
            _ => {
                self.metrics.whoareyou_limit_hits += 1;
                return;
            }
        };

        let rng_buf: [u8; 32] = rand::random();
        let id_nonce: [u8; 16] = rng_buf[..16].try_into().unwrap();
        let iv: u128 = u128::from_be_bytes(rng_buf[16..].try_into().unwrap());

        let wru = Packet {
            iv,
            src_id: NodeId::new(&[0; 32]),
            nonce,
            kind: MessageKind::WhoAreYou { id_nonce, enr_seq: known_enr_seq },
            message: &[],
        };
        let aad_arr = wru.authenticated_data();

        let Ok(data) = <[u8; 63]>::try_from(aad_arr.as_slice()) else {
            warn!(len = aad_arr.len(), "unexpected whoareyou challenge data length");
            return;
        };

        let wire = wru.encode(&src_id);

        self.challenges.insert((src_id, src_addr), PendingChallenge { data, sent_at: now });
        self.event_queue.push(DiscoveryEvent::SendMessage { to: src_addr, data: wire });
    }

    /// The global and per-IP budgets of challenges to senders not in the
    /// table at that address. `false` if either is spent.
    fn spend_unknown_whoareyou(
        &mut self,
        src_addr: SocketAddr,
        whoareyou_window: Duration,
        now: Instant,
    ) -> bool {
        // Global first: spoofed sources must not grow the per-IP map once the
        // global budget is spent.
        if now.duration_since(self.whoareyou_global.1) >= whoareyou_window {
            self.whoareyou_global = (0, now);
        }
        if self.whoareyou_global.0 >= self.config.whoareyou_global_limit {
            return false;
        }

        let ip = rate_limit_key(src_addr.ip());
        let entry = self.whoareyou_per_ip.entry(ip).or_insert((0, now));
        if now.duration_since(entry.1) > whoareyou_window {
            *entry = (0, now);
        }
        if entry.0 >= self.config.whoareyou_per_ip_limit {
            return false;
        }

        entry.0 += 1;
        self.whoareyou_global.0 += 1;
        true
    }

    fn on_ping(
        &mut self,
        src_id: NodeId,
        src_addr: SocketAddr,
        request_id: RequestId,
        enr_seq: u64,
        stored_enr_seq: Option<u64>,
    ) {
        let Some(s) = self.sessions.get(&src_id) else { return };

        let pong = Message::Pong {
            request_id,
            enr_seq: self.local_enr.seq(),
            ip: src_addr.ip(),
            port: src_addr.port(),
        };
        if let Some(data) = Packet::encode_message(self.local_id, src_id, &s.enc, pong) {
            self.event_queue.push(DiscoveryEvent::SendMessage { to: src_addr, data });
        }

        // If the peer's ENR is newer than what we have, request it. One
        // request at a time, since the peer controls how often it PINGs.
        if stored_enr_seq.is_some_and(|stored| enr_seq > stored) &&
            !self.findnode_requests.is_outstanding_to(&src_id)
        {
            let rid = self.next_id();
            let mut distances = Distances::new();
            distances.push(0);
            self.send_findnode(src_id, src_addr, RequestId::from(rid), distances);
        }
    }

    fn on_pong(
        &mut self,
        src_id: NodeId,
        src_addr: SocketAddr,
        request_id: RequestId,
        ip: IpAddr,
        port: u16,
        now: Instant,
    ) {
        if self.pending_pings.get(&request_id).is_none_or(|(expected, _)| *expected != src_id) {
            return;
        }
        self.pending_pings.remove(&request_id);

        // A peer sees only the address family it reached us on.
        let socket = SocketAddr::new(ip, port);
        let source = src_addr.ip().to_canonical();
        if ip.is_ipv4() != source.is_ipv4() || !relay_addr_allowed(source, socket) {
            return;
        }

        self.ip_votes.cast(src_id, vote_source(src_addr), socket, now);
        if !self.ip_votes.has_majority(socket, self.config.ip_vote_threshold, now) {
            return;
        }

        let changed = match ip {
            IpAddr::V4(a) => self.local_enr.ip4() != Some(a),
            IpAddr::V6(a) => self.local_enr.ip6() != Some(a),
        };

        if changed {
            if let Ok(seq) = self.local_enr.set_udp_socket(socket, &self.local_key) {
                self.reencode_local_enr();
                self.event_queue.push(DiscoveryEvent::ExternalAddrChanged(socket, seq));
            }
        }
    }

    fn reencode_local_enr(&mut self) {
        let mut raw: ArrayVec<u8, ENR_RECORD_MAX> = ArrayVec::new();
        self.local_enr.encode(&mut raw);
        self.local_enr_raw = raw;
        self.event_queue.push(DiscoveryEvent::LocalEnrChanged(self.local_enr));
    }

    fn on_nodes(
        &mut self,
        src_id: NodeId,
        src_addr: SocketAddr,
        nodes: ArrayVec<ArrayVec<u8, ENR_RECORD_MAX>, 8>,
        distances: &Distances,
        now: Instant,
    ) {
        let src_key = Key::from(src_id);
        for raw in nodes.iter() {
            let Ok(enr) = decode_exact::<Enr>(raw.as_slice()) else { continue };
            if self.banned_nodes.contains(&enr.node_id()) {
                continue;
            }
            let distance = src_key.distance(&Key::from(enr.node_id())).log2();
            if !distances.contains(&distance) {
                debug!(%src_id, distance, "NODES entry at an unrequested distance");
                continue;
            }
            self.record_fork_digest(&enr);

            if enr.node_id() == src_id && enr_advertises(&enr, src_addr) {
                self.admit_verified(enr, *raw, src_addr, now);
            } else {
                self.queue_enr(&enr, Some(src_addr.ip()), false, now);
            }
        }
    }

    fn admit_verified(
        &mut self,
        enr: Enr,
        raw: ArrayVec<u8, ENR_RECORD_MAX>,
        addr: SocketAddr,
        now: Instant,
    ) {
        let id = enr.node_id();
        if id == self.local_id ||
            self.banned_nodes.contains(&id) ||
            !enr_advertises(&enr, addr) ||
            !relay_addr_allowed(addr.ip(), addr)
        {
            return;
        }
        let key = Key::from(id);
        let previous = self.kbuckets.get_with_pending(&key).map(|n| n.value);
        if previous.is_some_and(|entry| {
            enr.seq() < entry.enr_seq || (enr.seq() == entry.enr_seq && entry.enr_raw != Some(raw))
        }) {
            return;
        }
        self.candidates.retain(|c| c.id != id || (c.addr != addr && !c.bootstrap));
        if let Some(entry) =
            previous.filter(|entry| entry.enr_raw == Some(raw) && entry.verifies(addr))
        {
            self.kbuckets.insert_or_update(&key, entry, now);
            return;
        }
        let other_addr = previous
            .into_iter()
            .flat_map(|entry| [Some(entry.addr), entry.other_addr])
            .flatten()
            .find(|&old| old != addr && enr_advertises(&enr, old));
        let relayable = other_addr.is_some_and(|other| other.is_ipv4() != addr.is_ipv4()) ||
            enr.ip4().is_none() ||
            enr.ip6().is_none();
        let entry = NodeEntry {
            addr,
            other_addr,
            relayable,
            enr_seq: enr.seq(),
            pubkey: enr.public_key().serialize(),
            enr_raw: Some(raw),
        };
        let result = self.kbuckets.insert_or_update(&key, entry, now);
        match result {
            InsertResult::Inserted | InsertResult::Updated => {
                self.log_table_state(now);
                self.metrics.nodes_discovered += 1;
            }
            InsertResult::Pending { oldest } => {
                let incumbent = self.kbuckets.get(&oldest).unwrap().value;
                let id = *oldest.preimage();
                if let Some(session) = self.sessions.get(&id).filter(|s| incumbent.verifies(s.addr))
                {
                    let addr = session.addr;
                    let rid = RequestId::from(self.next_id());
                    self.send_findnode(id, addr, rid, self_distance());
                } else {
                    self.probe_findnode(id, incumbent.addr, self_distance(), now);
                }
            }
            InsertResult::PendingUpdated | InsertResult::Failed(FailureReason::BucketFull) => {}
            InsertResult::Failed(FailureReason::SelfUpdate) => return,
        }
        if !matches!(result, InsertResult::Failed(_)) {
            self.queue_enr(&enr, Some(addr.ip()), false, now);
        }
        // A verified dial target does not need a routing-table slot.
        self.emit_node_found(enr, entry);
    }

    fn send_nodes_response(
        &mut self,
        dst_id: NodeId,
        dst_addr: SocketAddr,
        request_id: RequestId,
        distances: &Distances,
    ) {
        let mut enrs: ArrayVec<ArrayVec<u8, ENR_RECORD_MAX>, 16> = ArrayVec::new();
        if distances.iter().any(|&d| d == 0) {
            enrs.push(self.local_enr_raw);
        }

        let node_ids = self.kbuckets.nodes_by_distances(distances.as_slice(), MAX_NODES_PER_BUCKET);
        for id in node_ids {
            if enrs.is_full() {
                break;
            }
            if let Some(node) = self.kbuckets.get(&Key::from(id)) &&
                node.value.relayable &&
                relay_addr_allowed(dst_addr.ip(), node.value.addr) &&
                node.value.other_addr.is_none_or(|addr| relay_addr_allowed(dst_addr.ip(), addr)) &&
                let Some(raw) = node.value.enr_raw
            {
                enrs.push(raw);
            }
        }

        let s = match self.sessions.get(&dst_id).filter(|s| s.addr == dst_addr) {
            Some(s) => s,
            None => return,
        };

        const BUDGET: usize = MAX_MESSAGE_PLAINTEXT - NODES_MESSAGE_OVERHEAD;

        let mut total: u8 = 1;
        let mut acc: usize = 0;
        for enr in enrs.iter() {
            if acc > 0 && acc + enr.len() > BUDGET {
                total = total.saturating_add(1);
                acc = 0;
            }
            acc += enr.len();
        }

        let mut batch: ArrayVec<ArrayVec<u8, ENR_RECORD_MAX>, 8> = ArrayVec::new();
        let batch_bytes = |b: &ArrayVec<ArrayVec<u8, ENR_RECORD_MAX>, 8>| -> usize {
            b.iter().map(|e| e.len()).sum()
        };

        for enr in enrs {
            if batch_bytes(&batch) + enr.len() > BUDGET {
                if let Some(data) =
                    Packet::encode_message(self.local_id, dst_id, &s.enc, Message::Nodes {
                        request_id,
                        total,
                        nodes: batch,
                    })
                {
                    self.event_queue.push(DiscoveryEvent::SendMessage { to: dst_addr, data });
                }
                batch = ArrayVec::new();
            }
            if !batch.is_full() {
                batch.push(enr);
            }
        }

        if let Some(data) = Packet::encode_message(self.local_id, dst_id, &s.enc, Message::Nodes {
            request_id,
            total,
            nodes: batch,
        }) {
            self.event_queue.push(DiscoveryEvent::SendMessage { to: dst_addr, data });
        }
    }

    fn emit_node_found(&mut self, enr: Enr, entry: NodeEntry) {
        if !self.emit_to_pm(&enr) {
            return;
        }
        let dial_addr = [enr.quic4_socket(), enr.quic6_socket()]
            .into_iter()
            .flatten()
            .find(|addr| addr.port() != 0 && entry.verifies_ip(addr.ip()));
        self.event_queue.push(DiscoveryEvent::NodeFound { enr, dial_addr });
    }

    /// At the cap, the least recently active session goes. A linear scan,
    /// at most once per handshake.
    fn insert_session(&mut self, id: NodeId, session: Session) {
        if self.sessions.len() >= self.config.max_sessions && !self.sessions.contains_key(&id) {
            let oldest = self.sessions.iter().min_by_key(|(_, s)| s.last_active).map(|(id, _)| *id);
            if let Some(oldest) = oldest {
                self.sessions.remove(&oldest);
                self.metrics.sessions_evicted += 1;
            }
        }
        self.sessions.insert(id, session);
    }

    /// Drop all per-peer state for a node evicted from the routing table so it
    /// does not outlive its kbuckets entry.
    fn evict_peer(&mut self, id: NodeId) {
        if self.sessions.remove(&id).is_some() {
            debug!(%id, "evicted live peer from routing table");
        }
        self.pending_findnodes.remove(&id);
        self.outbound_sessions.retain(|(peer, _), _| *peer != id);
        self.request_nonces.forget(&id);
        self.findnode_requests.forget(&id);
        self.ip_votes.remove(&id);
        self.challenges.retain(|(nid, _), _| *nid != id);
        self.pending_pings.retain(|_, (nid, _)| *nid != id);
    }

    fn handle_message(&mut self, src_id: NodeId, src_addr: SocketAddr, bytes: &[u8], now: Instant) {
        let msg = match Message::decode(bytes) {
            Some(o) => o,
            None => {
                warn!(%src_id, %src_addr, msg_type = ?bytes.first(), len = bytes.len(), "failed to decode message payload");
                return;
            }
        };

        if matches!(msg, Message::Ping { .. } | Message::FindNode { .. }) &&
            self.sessions.get_mut(&src_id).is_some_and(|s| !s.admit_request(now))
        {
            self.metrics.request_limit_hits += 1;
            return;
        }

        // A session peer may be outside the table: its ENR does not advertise
        // the address it talks from, or its bucket is full. It still gets
        // answers, which is how a node behind NAT learns its external address.
        let existing = self.kbuckets.get_with_pending(&Key::from(src_id)).map(|n| n.value);

        if let Some(existing) = existing.filter(|entry| entry.verifies(src_addr)) {
            self.kbuckets.insert_or_update(&Key::from(src_id), existing, now);
        }

        match msg {
            Message::Ping { request_id, enr_seq } => {
                let stored_enr_seq = existing.map(|e| e.enr_seq);
                self.on_ping(src_id, src_addr, request_id, enr_seq, stored_enr_seq);
            }
            Message::Pong { request_id, ip, port, .. } => {
                self.on_pong(src_id, src_addr, request_id, ip, port, now);
            }
            Message::FindNode { request_id, distances } => {
                self.send_nodes_response(src_id, src_addr, request_id, &distances);
            }
            Message::Nodes { request_id, total, nodes } => {
                let Some(distances) = self.findnode_requests.accept_response(
                    &request_id,
                    &src_id,
                    src_addr,
                    total,
                    now,
                ) else {
                    debug!(%src_id, %src_addr, "NODES matches no outstanding FINDNODE");
                    return;
                };
                self.on_nodes(src_id, src_addr, nodes, &distances, now);
            }
        }
    }

    fn handle_whoareyou(
        &mut self,
        request_nonce: [u8; 12],
        src_addr: SocketAddr,
        aad: &[u8],
        peer_enr_seq: u64,
        now: Instant,
    ) {
        let Some(remote_id) = self.request_nonces.take(&request_nonce, src_addr) else {
            debug!(%src_addr, peer_enr_seq, "WhoAreYou matches no recent request");
            return;
        };
        if self.outbound_sessions.len() >= PENDING_PROBES_CAPACITY &&
            !self.outbound_sessions.contains_key(&(remote_id, src_addr))
        {
            return;
        }

        let Some(remote_pubkey) = self
            .kbuckets
            .get_with_pending(&Key::from(remote_id))
            .filter(|n| n.value.verifies(src_addr))
            .map(|n| n.value.pubkey)
            .or_else(|| {
                self.candidates
                    .iter()
                    .find(|c| c.id == remote_id && c.addr == src_addr)
                    .map(|c| c.pubkey)
            })
        else {
            debug!(%remote_id, %src_addr, peer_enr_seq, "WhoAreYou from peer with no kbuckets entry");
            return;
        };

        // TODO @nina: pre-generate ephemeral keypairs at idle time?
        let (ephem_pk_bytes, enc_key, dec_key) = match ecdh_generate_and_derive(
            &remote_pubkey,
            &self.local_id,
            &remote_id,
            aad,
        ) {
            Some(v) => v,
            None => {
                warn!(%remote_id, %src_addr, "ECDH key derivation failed during WhoAreYou handling");
                return;
            }
        };

        let sig_bytes = match sign_id_nonce(&self.local_key, aad, &ephem_pk_bytes, &remote_id) {
            Some(s) => s,
            None => {
                warn!(%remote_id, %src_addr, "id-nonce signing failed during WhoAreYou handling");
                return;
            }
        };

        let rng_buf: [u8; 28] = rand::random();
        let handshake_nonce: [u8; 12] = rng_buf[..12].try_into().unwrap();
        let iv: u128 = u128::from_be_bytes(rng_buf[12..].try_into().unwrap());

        // Include our ENR if the peer doesn't have it or has a stale version.
        let enr_record = if peer_enr_seq == 0 || peer_enr_seq < self.local_enr.seq() {
            Some(self.local_enr_raw)
        } else {
            None
        };

        let kind = MessageKind::Handshake {
            id_nonce_sig: sig_bytes,
            ephem_pubkey: ephem_pk_bytes,
            enr_record,
        };

        // Compute the handshake AAD (doesn't include the message body).
        let hs_aad = Packet {
            iv,
            src_id: self.local_id,
            nonce: handshake_nonce,
            kind: kind.clone(),
            message: &[],
        }
        .authenticated_data();

        let enc_cipher = make_cipher(&enc_key);
        let request = if self.pending_findnodes.get(&remote_id).is_some_and(|p| p.addr == src_addr) &&
            let Some(PendingFindNode { rid, distances: dists, .. }) =
                self.pending_findnodes.remove(&remote_id)
        {
            let request_id = RequestId::from(rid);
            self.findnode_requests.record(request_id, remote_id, src_addr, dists, now);
            Message::FindNode { request_id, distances: dists }
        } else {
            let request_id = RequestId::from(self.next_id());
            self.pending_pings.insert(request_id, (remote_id, now));
            Message::Ping { request_id, enr_seq: self.local_enr.seq() }
        };
        let mut plain: ArrayVec<u8, 128> = ArrayVec::new();
        request.encode(&mut plain);
        let Some(ciphertext) = encrypt_message(&enc_cipher, &handshake_nonce, &hs_aad, &plain)
        else {
            return;
        };

        let wire = Packet {
            iv,
            src_id: self.local_id,
            nonce: handshake_nonce,
            kind,
            message: ciphertext.as_slice(),
        }
        .encode(&remote_id);

        self.outbound_sessions
            .insert((remote_id, src_addr), Session::new(enc_key, dec_key, src_addr, now));

        self.event_queue.push(DiscoveryEvent::SendMessage { to: src_addr, data: wire });
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_handshake(
        &mut self,
        src_id: NodeId,
        src_addr: SocketAddr,
        nonce: [u8; 12],
        aad: &[u8],
        id_nonce_sig: [u8; 64],
        ephem_pubkey: [u8; 33],
        enr_record: Option<ArrayVec<u8, ENR_RECORD_MAX>>,
        message: &[u8],
        now: Instant,
    ) {
        let challenge = match self.challenges.remove(&(src_id, src_addr)) {
            Some(c) => c,
            None => {
                warn!(%src_id, %src_addr, "handshake from peer with no pending challenge");
                return;
            }
        };

        if now.saturating_duration_since(challenge.sent_at) >= self.config.challenge_ttl() {
            return;
        }
        let existing = self.kbuckets.get_with_pending(&Key::from(src_id)).map(|n| n.value);
        let provided = if let Some(raw) = enr_record {
            let Ok(enr) = decode_exact::<Enr>(raw.as_slice()) else {
                warn!(%src_id, %src_addr, "handshake contains invalid ENR");
                self.metrics.failed_nodes += 1;
                return;
            };
            if enr.node_id() != src_id || src_id == self.local_id {
                warn!(%src_id, %src_addr, "handshake ENR node-id mismatch");
                self.metrics.failed_nodes += 1;
                return;
            }
            Some((enr, raw))
        } else {
            None
        };
        let Some(remote_pubkey) = existing
            .map(|entry| entry.pubkey)
            .or_else(|| provided.as_ref().map(|(enr, _)| enr.public_key().serialize()))
        else {
            warn!(%src_id, %src_addr, "handshake missing ENR for unknown peer");
            return;
        };

        if !verify_id_nonce_sig(
            &remote_pubkey,
            &challenge.data,
            &ephem_pubkey,
            &self.local_id,
            &id_nonce_sig,
        ) {
            warn!(%src_id, %src_addr, "handshake id-nonce signature verification failed");
            self.metrics.failed_nodes += 1;
            return;
        }

        let (initiator_key, recipient_key) = match ecdh_and_derive_keys_responder(
            &self.local_key,
            &ephem_pubkey,
            &src_id,
            &self.local_id,
            &challenge.data,
        ) {
            Some(v) => v,
            None => {
                warn!(%src_id, %src_addr, "ECDH key derivation failed during handshake");
                return;
            }
        };

        let session = Session::new(recipient_key, initiator_key, src_addr, now);

        let plaintext = if message.is_empty() {
            None
        } else if let Some(bytes) = decrypt_message(&session.dec, &nonce, aad, message) {
            Some(bytes)
        } else {
            warn!(%src_id, %src_addr, msg_len = message.len(), "handshake message decryption failed");
            self.metrics.failed_nodes += 1;
            return;
        };

        self.outbound_sessions.remove(&(src_id, src_addr));
        self.insert_session(src_id, session);
        self.request_nonces.forget(&src_id);

        if let Some((enr, raw)) = provided {
            self.admit_verified(enr, raw, src_addr, now);
        } else if let Some(entry) = existing {
            if entry.verifies(src_addr) {
                self.kbuckets.insert_or_update(&Key::from(src_id), entry, now);
            } else if let Some(raw) = entry.enr_raw &&
                let Ok(enr) = decode_exact::<Enr>(raw.as_slice())
            {
                self.admit_verified(enr, raw, src_addr, now);
            }
        }
        if let Some(bytes) = plaintext {
            self.handle_message(src_id, src_addr, &bytes, now);
        }
        self.flush_pending_findnode(src_id, src_addr);
    }

    fn record_fork_digest(&mut self, enr: &Enr) {
        let Some(eth2) = enr.eth2() else {
            return;
        };
        let digest: [u8; 4] = eth2[..4].try_into().expect("eth2 field >= 4 bytes");
        if let Some(count) = self.seen_fork_digests.get_mut(&digest) {
            *count += 1;
        } else if self.seen_fork_digests.len() < MAX_TRACKED_FORK_DIGESTS {
            self.seen_fork_digests.insert(digest, 1);
        }
    }

    fn log_table_state(&mut self, now: Instant) {
        if now.saturating_duration_since(self.last_table_log) < TABLE_LOG_INTERVAL {
            return;
        }
        self.last_table_log = now;
        // Disjoint field borrows so the scratch buffer can be filled from the
        // tally without re-borrowing `self`.
        let Self { seen_fork_digests, seen_scratch, fork_digest, kbuckets, sessions, .. } = self;
        seen_scratch.clear();

        for (d, n) in seen_fork_digests.iter() {
            // "current" = peered with; "other" = kept for routing only.
            let label = if *d == *fork_digest { "current" } else { "other" };
            seen_scratch.push((fork_digest_hex(d), *n, label));
        }

        // Highest counts first, capped to avoid log spam.
        seen_scratch.sort_unstable_by(|a, b| b.1.cmp(&a.1));
        seen_scratch.truncate(MAX_LOGGED_FORK_DIGESTS);
        info!(
            buckets = ?kbuckets.bucket_sizes(),
            sessions = sessions.len(),
            fork_digests_total = seen_fork_digests.len(),
            seen_fork_digests = ?seen_scratch,
            "kbuckets insertion",
        );
    }

    /// A node without `eth2` is no beacon node (e.g. a discv5-only bootnode):
    /// it stays for routing, but the peer manager would ban it, and a ban
    /// evicts it from the table.
    fn emit_to_pm(&self, enr: &Enr) -> bool {
        let Some(eth2) = enr.eth2() else {
            return false;
        };
        eth2[..4] == self.fork_digest ||
            self.previous_fork_digest.is_some_and(|previous| eth2[..4] == previous)
    }

    fn random_distances(n: usize, include_self: bool) -> Distances {
        let n = n.min(NUM_DISTANCES_TO_REQUEST);
        let mut distances = Distances::new();
        if include_self {
            distances.push(0);
        }
        while distances.len() < n {
            let d = rand::random::<u8>() as u64 + 1; // 1..=256
            if !distances.iter().any(|&x| x == d) {
                distances.push(d);
            }
        }
        distances
    }

    /// The local peer cache is trusted for redial only. Keep the discovery
    /// bans and address scope checks, without probing or relaying the record.
    pub fn saved_peer_addr(&self, enr: &Enr) -> Option<SocketAddr> {
        let id = enr.node_id();
        if id == self.local_id || self.banned_nodes.contains(&id) || !self.emit_to_pm(enr) {
            return None;
        }
        [enr.quic4_socket(), enr.quic6_socket()]
            .into_iter()
            .flatten()
            .find(|&addr| relay_addr_allowed(self.local_ip_for(addr), addr))
    }

    fn local_ip_for(&self, addr: SocketAddr) -> IpAddr {
        match addr {
            SocketAddr::V4(_) => self.local_enr.ip4().map(IpAddr::V4),
            SocketAddr::V6(_) => self.local_enr.ip6().map(IpAddr::V6),
        }
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    }

    fn queue_enr(&mut self, enr: &Enr, source: Option<IpAddr>, bootstrap: bool, now: Instant) {
        let id = enr.node_id();
        if id == self.local_id || self.banned_nodes.contains(&id) {
            return;
        }
        let known = self.kbuckets.get_with_pending(&Key::from(id));
        if known.is_some_and(|node| enr.seq() < node.value.enr_seq) {
            return;
        }
        for addr in [enr.udp4_socket().map(SocketAddr::V4), enr.udp6_socket().map(SocketAddr::V6)]
            .into_iter()
            .flatten()
        {
            let scope = if bootstrap {
                addr.ip()
            } else {
                source.unwrap_or_else(|| self.local_ip_for(addr))
            };
            if !relay_addr_allowed(scope, addr) ||
                known.is_some_and(|node| {
                    node.value.verifies(addr) && enr.seq() == node.value.enr_seq
                })
            {
                continue;
            }
            if let Some(index) = self.candidates.iter().position(|c| c.id == id && c.addr == addr) {
                if bootstrap && !self.candidates[index].bootstrap {
                    let mut candidate = self.candidates.remove(index).unwrap();
                    candidate.source = None;
                    candidate.bootstrap = true;
                    candidate.next_probe = now;
                    let at = self.candidates.partition_point(|c| c.bootstrap);
                    self.candidates.insert(at, candidate);
                }
                continue;
            }
            if !bootstrap && self.candidates.len() >= MAX_CANDIDATES {
                break;
            }
            let source = source.map(|ip| rate_limit_key(ip.to_canonical()));
            if source.is_some() &&
                self.candidates.iter().filter(|c| c.source == source).count() >=
                    CANDIDATES_PER_SOURCE
            {
                break;
            }
            let candidate = Candidate {
                id,
                addr,
                pubkey: enr.public_key().serialize(),
                source,
                bootstrap,
                expires_at: now + CANDIDATE_TTL,
                next_probe: now,
            };
            if bootstrap {
                if self.candidates.len() == MAX_CANDIDATES {
                    self.candidates.pop_back();
                }
                let at = self.candidates.partition_point(|c| c.bootstrap);
                self.candidates.insert(at, candidate);
            } else {
                self.candidates.push_back(candidate);
            }
        }
    }

    fn probe_candidates(&mut self, now: Instant) {
        if self.candidates.is_empty() ||
            self.last_candidate_probe.is_some_and(|last| {
                now.saturating_duration_since(last) < CANDIDATE_PROBE_INTERVAL
            })
        {
            return;
        }
        self.last_candidate_probe = Some(now);
        self.candidates.retain(|c| c.bootstrap || c.expires_at > now);
        let mut probes: ArrayVec<(NodeId, SocketAddr, bool), MAX_PROBES_PER_LOOKUP> =
            ArrayVec::new();
        let limit = self.config.probes_per_lookup.min(MAX_PROBES_PER_LOOKUP);
        for c in &mut self.candidates {
            if probes.len() == limit {
                break;
            }
            if c.next_probe > now ||
                self.pending_findnodes.contains_key(&c.id) ||
                self.findnode_requests.is_outstanding_to(&c.id) ||
                probes.iter().any(|(id, addr, _)| {
                    *id == c.id || probe_subnet(addr.ip()) == probe_subnet(c.addr.ip())
                })
            {
                continue;
            }
            if c.bootstrap {
                c.next_probe = now + self.config.lookup_interval().max(FINDNODE_TIMEOUT);
            } else {
                c.expires_at = now + FINDNODE_TIMEOUT;
                c.next_probe = c.expires_at;
            }
            probes.push((c.id, c.addr, c.bootstrap));
        }
        for (id, addr, bootstrap) in probes {
            let distances = if bootstrap {
                Self::random_distances(self.config.lookup_distances, true)
            } else {
                self_distance()
            };
            self.probe_findnode(id, addr, distances, now);
        }
    }

    fn do_lookup(&mut self, now: Instant) {
        let peers: ArrayVec<(NodeId, SocketAddr), MAX_PROBES_PER_LOOKUP> = self
            .kbuckets
            .iter_ref()
            .filter_map(|n| {
                let id = n.key.preimage();
                let session = self.sessions.get(id)?;
                n.value.verifies(session.addr).then_some((*id, session.addr))
            })
            .take(MAX_PROBES_PER_LOOKUP)
            .collect();
        if !peers.is_empty() {
            let (id, addr) = peers[rand::random::<usize>() % peers.len()];
            let rid = RequestId::from(self.next_id());
            let distances = Self::random_distances(self.config.lookup_distances, false);
            self.send_findnode(id, addr, rid, distances);
            return;
        }

        let without_session: ArrayVec<(NodeId, SocketAddr), MAX_PROBES_PER_LOOKUP> = self
            .kbuckets
            .iter_ref()
            .filter(|n| {
                !self.pending_findnodes.contains_key(n.key.preimage()) &&
                    !self.findnode_requests.is_outstanding_to(n.key.preimage())
            })
            .take(self.config.probes_per_lookup.min(MAX_PROBES_PER_LOOKUP))
            .map(|n| (*n.key.preimage(), n.value.addr))
            .collect();
        for (id, addr) in without_session {
            self.probe_findnode(
                id,
                addr,
                Self::random_distances(self.config.lookup_distances, true),
                now,
            );
        }
    }

    fn load_persisted(&mut self, now: Instant) {
        // Load bans before kbuckets: `add_enr` skips banned nodes, so the ban
        // set must be populated first or a persisted-banned node could be
        // re-added to the routing table.
        if let Some(path) = self.config.persisted_banned_nodes_path.clone() {
            if let Ok(file) = std::fs::File::open(&path) {
                let mut i = 0usize;
                for line in std::io::BufReader::new(file).lines() {
                    let Ok(line) = line else { continue };
                    let line = line.trim();
                    if line.is_empty() {
                        continue;
                    }

                    let mut parts = line.split_whitespace();
                    let (Some(kind), Some(key), _) = (parts.next(), parts.next(), parts.next())
                    else {
                        continue;
                    };

                    match kind {
                        "node" => {
                            let Ok(id_bytes) = hex::decode(key) else { continue };
                            let Ok(arr) = <[u8; 32]>::try_from(id_bytes.as_slice()) else {
                                continue;
                            };
                            self.banned_nodes.insert(NodeId::new(&arr));
                        }
                        _ => continue,
                    }
                    i += 1;
                }

                info!("loaded {i} banned nodes from {}", path.display());
            }
        }

        if let Some(path) = self.config.persisted_kbuckets_path.clone() {
            if let Ok(file) = std::fs::File::open(&path) {
                let mut i = 0usize;
                for line in std::io::BufReader::new(file).lines() {
                    let Ok(line) = line else { continue };
                    let line = line.trim();
                    if line.is_empty() {
                        continue;
                    }

                    if let Ok(enr) = Enr::from_base64(line, false) {
                        self.add_saved_enr(&enr, now);
                        i += 1;
                    }
                }

                info!("loaded {i} persisted kbuckets from {}", path.display());
            }
        }
    }

    fn persist_kbuckets(&self) {
        let Some(path) = &self.config.persisted_kbuckets_path else { return };
        let Ok(file) = std::fs::File::create(path) else {
            warn!(path = %path.display(), "failed to create kbuckets file");
            return;
        };

        let mut w = BufWriter::new(file);
        for node in self.kbuckets.iter_ref() {
            if let Some(raw) = &node.value.enr_raw {
                if let Ok(enr) = Enr::decode(&mut raw.as_slice()) {
                    let _ = writeln!(w, "{}", enr.to_base64());
                }
            }
        }
    }

    fn persist_banned_nodes(&self) {
        let Some(path) = &self.config.persisted_banned_nodes_path else { return };
        let Ok(file) = std::fs::File::create(path) else {
            warn!(path = %path.display(), "failed to open banned nodes file");
            return;
        };

        let mut w = BufWriter::new(file);
        for id in &self.banned_nodes {
            let _ = writeln!(w, "node {} 0", hex::encode(id.raw()));
        }
    }

    fn cleanup(&mut self) {
        let now = Instant::now();
        self.last_cleanup = now;

        let challenge_ttl = self.config.challenge_ttl();
        self.challenges.retain(|_, c| c.sent_at.elapsed() < challenge_ttl);

        let session_timeout = self.config.session_timeout();
        self.sessions.retain(|_, s| s.last_active.elapsed() < session_timeout);

        let request_timeout = self.config.request_timeout();
        self.pending_pings.retain(|_, (_, sent_at)| sent_at.elapsed() < request_timeout);
        self.request_nonces.expire(REQUEST_NONCE_TTL);
        self.findnode_requests.expire(now);
        self.pending_findnodes.retain(|_, p| p.sent_at.elapsed() < FINDNODE_TIMEOUT);
        self.outbound_sessions
            .retain(|_, session| session.last_active.elapsed() < FINDNODE_TIMEOUT);
        self.kbuckets.apply_pending(now);
        self.ip_votes.expire(now);

        let whoareyou_window = self.config.whoareyou_window();
        self.whoareyou_per_ip.retain(|_, (_, t)| t.elapsed() < whoareyou_window);

        self.metrics.active_sessions = self.sessions.len();
        self.metrics.pending_challenges = self.challenges.len();
        self.metrics.routing_table_nodes = self.kbuckets.iter_ref().count();
    }
}

impl Discovery for DiscV5 {
    fn local_id(&self) -> NodeId {
        self.local_id
    }

    fn add_enr(&mut self, enr: &Enr, now: Instant) {
        self.record_fork_digest(enr);
        self.queue_enr(enr, None, true, now);
    }

    fn add_saved_enr(&mut self, enr: &Enr, now: Instant) {
        self.queue_enr(enr, None, false, now);
    }

    fn find_nodes(&mut self) {
        self.lookup_requested = true;
    }

    fn update_enr_fork_id(&mut self, eth2: [u8; 16]) {
        if self.local_enr.eth2() == Some(eth2) {
            return;
        }
        let digest: [u8; 4] = eth2[..4].try_into().expect("slice is 4 bytes");
        if digest != self.fork_digest {
            self.previous_fork_digest = Some(self.fork_digest);
            self.fork_digest = digest;
        }

        if let Err(e) = self.local_enr.set_eth2(eth2, &self.local_key) {
            silver_log::error!(?e, "failed to update local ENR eth2 field");
            return;
        }
        self.reencode_local_enr();
        silver_log::info!(
            "advanced local ENR fork digest to {}",
            fork_digest_hex(&self.fork_digest)
        );
    }

    fn update_enr_attnets(&mut self, attnets: [u8; 8]) {
        if self.local_enr.attnets() == Some(attnets) {
            return;
        }
        if let Err(e) = self.local_enr.set_attnets(attnets, &self.local_key) {
            silver_log::error!(?e, "failed to update local ENR attnets field");
            return;
        }
        self.reencode_local_enr();
    }

    fn update_enr_syncnets(&mut self, syncnets: u8) {
        if self.local_enr.syncnets() == Some(syncnets) {
            return;
        }
        if let Err(e) = self.local_enr.set_syncnets(syncnets, &self.local_key) {
            silver_log::error!(?e, "failed to update local ENR syncnets field");
            return;
        }
        self.reencode_local_enr();
        silver_log::info!(syncnets = format_args!("{syncnets:#06b}"), "updated local ENR syncnets");
    }

    fn update_enr_cgc(&mut self, custody_group_count: u64) {
        if let Err(e) = self.local_enr.set_cgc(custody_group_count, &self.local_key) {
            silver_log::error!(?e, "failed to update local ENR custody group count");
            return;
        }
        self.reencode_local_enr();
        silver_log::info!(custody_group_count, "updated local ENR custody group count");
    }

    fn ban_node(&mut self, id: NodeId) {
        self.banned_nodes.insert(id);
        self.kbuckets.remove(&Key::from(id));
        self.candidates.retain(|c| c.id != id);
        self.evict_peer(id);
    }

    fn unban_node(&mut self, id: NodeId) {
        self.banned_nodes.remove(&id);
    }

    fn teardown(&self) {
        self.persist_kbuckets();
        self.persist_banned_nodes();
    }

    fn poll<F>(&mut self, mut f: F)
    where
        F: FnMut(DiscoveryEvent),
    {
        if self.last_cleanup.elapsed() >= self.config.cleanup_interval() {
            self.cleanup();
        }

        while let Some(applied) = self.kbuckets.take_applied_pending() {
            self.metrics.nodes_discovered += 1;
            if let Some(evicted) = &applied.evicted {
                self.evict_peer(*evicted.key.preimage());
            }
        }

        if self.last_ping.elapsed() >= self.config.ping_frequency() {
            let mut sent = 0usize;
            let mut visited = 0usize;
            let mut rid = self.next_request_id;

            for node in self.kbuckets.iter_ref().skip(self.ping_cursor) {
                if sent >= self.config.pings_per_poll {
                    break;
                }
                visited += 1;
                let node_id = *node.key.preimage();
                if Self::is_banned(&mut self.banned_nodes, &node_id) {
                    continue;
                }
                let nonce = rand::random();
                if let Some(s) = self.sessions.get(&node_id).filter(|s| node.value.verifies(s.addr)) &&
                    let Some(data) = Packet::encode_message_with_nonce(
                        self.local_id,
                        node_id,
                        &s.enc,
                        nonce,
                        Message::Ping {
                            request_id: RequestId::from(rid),
                            enr_seq: self.local_enr.seq(),
                        },
                    )
                {
                    let addr = s.addr;
                    let now = Instant::now();
                    self.pending_pings.insert(RequestId::from(rid), (node_id, now));
                    self.request_nonces.record(nonce, node_id, addr, now);
                    rid = rid.wrapping_add(1);
                    f(DiscoveryEvent::SendMessage { to: addr, data });
                    sent += 1;
                }
            }

            self.next_request_id = rid;
            self.ping_cursor += visited;

            if sent < self.config.pings_per_poll {
                // Iterator exhausted — wrap cursor, wait for next cycle.
                self.ping_cursor = 0;
                self.last_ping = Instant::now();
            }
        }

        let now = Instant::now();
        self.probe_candidates(now);
        let do_lookup = self.lookup_requested ||
            (self.last_lookup.elapsed() >= self.config.lookup_interval() &&
                self.sessions.len() < self.config.target_sessions);
        if do_lookup {
            self.lookup_requested = false;
            self.last_lookup = now;

            self.do_lookup(now);
        }

        for event in self.event_queue.drain(..) {
            f(event);
        }
    }

    fn handle(&mut self, src_addr: SocketAddr, data: &[u8], now: Instant) {
        let (packet, aad) = match Packet::decode(&self.local_id, data) {
            Ok(v) => v,
            Err(e) => {
                trace!(%src_addr, %e, len = data.len(), "packet decode failed");
                return;
            }
        };

        let src_id = packet.src_id;
        let nonce = packet.nonce;

        if Self::is_banned(&mut self.banned_nodes, &src_id) {
            trace!(
                "dropping message from the banned node with node_id = {} and ip = {}",
                src_id,
                src_addr.ip()
            );
            return;
        }

        match packet.kind {
            MessageKind::Message => {
                let endpoint = (src_id, src_addr);
                if let Some(s) = self.outbound_sessions.get(&endpoint) &&
                    !s.seen_nonces.contains(&nonce) &&
                    let Some(bytes) = decrypt_message(&s.dec, &nonce, &aad, packet.message)
                {
                    let mut session = self.outbound_sessions.remove(&endpoint).unwrap();
                    let has_other_session =
                        self.sessions.get(&src_id).is_some_and(|s| s.addr != src_addr);
                    if has_other_session &&
                        !self
                            .kbuckets
                            .get_with_pending(&Key::from(src_id))
                            .is_some_and(|n| n.value.verifies(src_addr))
                    {
                        if matches!(Message::decode(&bytes), Some(Message::Nodes { .. })) {
                            self.handle_message(src_id, src_addr, &bytes, now);
                        }
                        if self
                            .kbuckets
                            .get_with_pending(&Key::from(src_id))
                            .is_some_and(|n| n.value.verifies(src_addr))
                        {
                            session.record_authenticated(nonce, now);
                            self.insert_session(src_id, session);
                        } else {
                            session.seen_nonces.push(nonce);
                            self.outbound_sessions.insert(endpoint, session);
                        }
                    } else {
                        session.record_authenticated(nonce, now);
                        self.insert_session(src_id, session);
                        self.handle_message(src_id, src_addr, &bytes, now);
                    }
                    return;
                }
                if let Some(s) = self.sessions.get_mut(&src_id) {
                    if s.seen_nonces.contains(&nonce) {
                        warn!(%src_id, %src_addr, ?nonce, "replayed nonce, dropping message");
                        self.metrics.failed_nodes += 1;
                        return;
                    }

                    let plain = decrypt_message(&s.dec, &nonce, &aad, packet.message);
                    let addr_matches = s.addr == src_addr;

                    match (plain, addr_matches) {
                        (Some(bytes), true) => {
                            s.record_authenticated(nonce, now);
                            self.handle_message(src_id, src_addr, &bytes, now);
                        }
                        (Some(_), false) => {
                            // The endpoint changed, or the packet is a replay
                            // from elsewhere: the session stands until a
                            // handshake from the new address replaces it.
                            self.send_whoareyou(src_id, src_addr, nonce, now);
                        }
                        (None, _) => {
                            // Stale session or decryption failure; re-challenge.
                            self.send_whoareyou(src_id, src_addr, nonce, now);
                        }
                    }
                } else {
                    self.send_whoareyou(src_id, src_addr, nonce, now);
                }
            }

            MessageKind::WhoAreYou { enr_seq, .. } => {
                self.handle_whoareyou(nonce, src_addr, &aad, enr_seq, now);
            }

            MessageKind::Handshake { id_nonce_sig, ephem_pubkey, enr_record } => {
                self.handle_handshake(
                    src_id,
                    src_addr,
                    nonce,
                    &aad,
                    id_nonce_sig,
                    ephem_pubkey,
                    enr_record,
                    packet.message,
                    now,
                );
            }
        }
    }
}

fn self_distance() -> Distances {
    let mut distances = Distances::new();
    distances.push(0);
    distances
}

/// Local-scope referrals stay inside the scope of the authenticated sender.
fn relay_addr_allowed(source: IpAddr, addr: SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    let source = source.to_canonical();
    match addr.ip().to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            if ip.is_loopback() {
                return source.is_loopback();
            }
            if ip.is_private() {
                return matches!(source, IpAddr::V4(src) if src.is_private());
            }
            if a == 100 && (64..=127).contains(&b) {
                return matches!(source, IpAddr::V4(src)
                    if matches!(src.octets(), [100, 64..=127, ..]));
            }
            !matches!(
                (a, b, c),
                (0 | 224..=255, _, _) |
                    (169, 254, _) |
                    (192, 0, 0 | 2) |
                    (192, 88, 99) |
                    (198, 18 | 19, _) |
                    (198, 51, 100) |
                    (203, 0, 113)
            )
        }
        IpAddr::V6(ip) => {
            if ip.is_loopback() {
                return source.is_loopback();
            }
            if ip.is_unique_local() {
                return matches!(source, IpAddr::V6(src) if src.is_unique_local());
            }
            let [a, b, ..] = ip.segments();
            matches!(a, 0x2000..=0x3ffe) &&
                a != 0x2002 &&
                (a != 0x2001 || (b >= 0x200 && b != 0x0db8))
        }
    }
}

fn probe_subnet(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(ip) => IpAddr::V4((u32::from(ip) & 0xffff_ff00).into()),
        ip => rate_limit_key(ip),
    }
}

/// Compares ip and port only: a received IPv6 address may carry a flowinfo or
/// scope id that an ENR never has.
fn enr_advertises(enr: &Enr, addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(ip) => enr.ip4() == Some(ip) && enr.udp4() == Some(addr.port()),
        IpAddr::V6(ip) => enr.ip6() == Some(ip) && enr.udp6() == Some(addr.port()),
    }
}

/// One IPv6 holder usually controls a whole /64.
fn rate_limit_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & !(u64::MAX as u128))),
    }
}

/// Local multi-node setups share the loopback address.
fn vote_source(src_addr: SocketAddr) -> SocketAddr {
    let ip = src_addr.ip().to_canonical();
    if ip.is_loopback() { src_addr } else { SocketAddr::new(rate_limit_key(ip), 0) }
}

struct SentRequest {
    to_id: NodeId,
    to_addr: SocketAddr,
    sent_at: Instant,
}

/// Nonces of requests we sent recently. Per the wire spec, a WHOAREYOU must
/// echo one of them.
#[derive(Default)]
struct RequestNonces(FxHashMap<[u8; 12], SentRequest>);

impl RequestNonces {
    fn record(&mut self, nonce: [u8; 12], to_id: NodeId, to_addr: SocketAddr, sent_at: Instant) {
        self.0.insert(nonce, SentRequest { to_id, to_addr, sent_at });
    }

    /// Leaves the entry in place on an address mismatch, so a WHOAREYOU from
    /// another address cannot cancel the matching one.
    fn take(&mut self, nonce: &[u8; 12], from: SocketAddr) -> Option<NodeId> {
        if self.0.get(nonce)?.to_addr != from {
            return None;
        }
        self.0.remove(nonce).map(|r| r.to_id)
    }

    fn forget(&mut self, id: &NodeId) {
        self.0.retain(|_, r| r.to_id != *id);
    }

    fn expire(&mut self, ttl: Duration) {
        self.0.retain(|_, r| r.sent_at.elapsed() < ttl);
    }
}

struct NonceRing {
    buf: [[u8; 12]; NONCE_RING_SIZE],
    head: usize,
    len: usize,
}

impl NonceRing {
    fn new() -> Self {
        Self { buf: [[0u8; 12]; NONCE_RING_SIZE], head: 0, len: 0 }
    }

    fn contains(&self, nonce: &[u8; 12]) -> bool {
        self.buf[..self.len].contains(nonce)
    }

    fn push(&mut self, nonce: [u8; 12]) {
        self.buf[self.head] = nonce;
        self.head = (self.head + 1) % NONCE_RING_SIZE;
        if self.len < NONCE_RING_SIZE {
            self.len += 1;
        }
    }
}

struct Session {
    enc: SessionCipher,
    dec: SessionCipher,
    seen_nonces: NonceRing,
    addr: SocketAddr,
    last_active: Instant,
    request_tokens: u32,
    refilled_at: Instant,
}

impl Session {
    fn new(enc_key: [u8; 16], dec_key: [u8; 16], addr: SocketAddr, now: Instant) -> Self {
        Session {
            enc: make_cipher(&enc_key),
            dec: make_cipher(&dec_key),
            seen_nonces: NonceRing::new(),
            addr,
            last_active: now,
            request_tokens: SESSION_REQUEST_BURST,
            refilled_at: now,
        }
    }

    fn admit_request(&mut self, now: Instant) -> bool {
        let earned = now.saturating_duration_since(self.refilled_at).as_nanos() /
            SESSION_REQUEST_INTERVAL.as_nanos();
        if earned > 0 {
            let tokens = u128::from(self.request_tokens) + earned;
            if tokens >= u128::from(SESSION_REQUEST_BURST) {
                self.request_tokens = SESSION_REQUEST_BURST;
                self.refilled_at = now;
            } else {
                // Below the burst, so `earned` fits in u32.
                self.request_tokens = tokens as u32;
                self.refilled_at += SESSION_REQUEST_INTERVAL * earned as u32;
            }
        }
        if self.request_tokens == 0 {
            return false;
        }
        self.request_tokens -= 1;
        true
    }

    fn record_authenticated(&mut self, nonce: [u8; 12], now: Instant) {
        self.seen_nonces.push(nonce);
        self.last_active = now;
    }
}

struct PendingFindNode {
    rid: u64,
    addr: SocketAddr,
    distances: Distances,
    sent_at: Instant,
}

struct Candidate {
    id: NodeId,
    addr: SocketAddr,
    pubkey: [u8; 33],
    source: Option<IpAddr>,
    bootstrap: bool,
    expires_at: Instant,
    next_probe: Instant,
}

/// Challenge data: `iv(16) || static_header(23) || auth_data(24)`
struct PendingChallenge {
    data: [u8; 63],
    sent_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeEntry {
    pub addr: SocketAddr,
    other_addr: Option<SocketAddr>,
    relayable: bool,
    pub enr_seq: u64,
    /// Compressed secp256k1 public key. Required for ECDH during
    /// WhoAreYou response.
    pub pubkey: [u8; 33],
    /// Raw RLP-encoded ENR record, if known.
    pub enr_raw: Option<ArrayVec<u8, ENR_RECORD_MAX>>,
}

impl NodeEntry {
    fn verifies(&self, addr: SocketAddr) -> bool {
        self.addr == addr || self.other_addr == Some(addr)
    }

    fn verifies_ip(&self, ip: IpAddr) -> bool {
        self.addr.ip() == ip || self.other_addr.is_some_and(|addr| addr.ip() == ip)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        time::{Duration, Instant},
    };

    use silver_common::{Enr, NodeId};

    use super::*;
    use crate::{
        discovery::{Discovery, DiscoveryEvent},
        message::{Message, Packet},
    };

    fn make_node(port: u16) -> (DiscV5, SocketAddr) {
        let sk = SecretKey::new(&mut rand::thread_rng());
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let enr = Enr::builder().ip4(Ipv4Addr::LOCALHOST).udp4(port).build(&sk).unwrap();
        let disco = DiscV5::new(DiscoveryConfig::default(), sk, enr, [0u8; 4]);
        (disco, addr)
    }

    fn collect_sends(node: &mut DiscV5) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut out = Vec::new();
        node.poll(|e| {
            if let DiscoveryEvent::SendMessage { to, data } = e {
                out.push((to, data.to_vec()));
            }
        });
        out
    }

    fn collect_events(node: &mut DiscV5) -> Vec<DiscoveryEvent> {
        let mut out = Vec::new();
        node.poll(|e| out.push(e));
        out
    }

    fn inject_message(
        from: &mut DiscV5,
        to: &mut DiscV5,
        from_addr: SocketAddr,
        msg: Message,
        now: Instant,
    ) {
        let to_id = to.local_id;
        let data = {
            let s = from.sessions.get(&to_id).expect("no session from->to");
            Packet::encode_message(from.local_id, to_id, &s.enc, msg).expect("encode failed")
        };
        to.handle(from_addr, &data, now);
    }

    fn send_findnode(
        from: &mut DiscV5,
        to: &mut DiscV5,
        from_addr: SocketAddr,
        request_id: u64,
        distances: Distances,
        now: Instant,
    ) {
        let request_id = RequestId::from(request_id);
        from.findnode_requests.record(
            request_id,
            to.local_id,
            from.sessions[&to.local_id].addr,
            distances,
            now,
        );
        inject_message(from, to, from_addr, Message::FindNode { request_id, distances }, now);
    }

    /// Drive the probe → WhoAreYou → Handshake exchange between two nodes.
    /// After return both nodes have an established session.
    fn do_handshake(
        a: &mut DiscV5,
        a_addr: SocketAddr,
        b: &mut DiscV5,
        b_addr: SocketAddr,
        now: Instant,
    ) {
        a.add_enr(&b.local_enr, now);
        a.last_candidate_probe = None;
        a.find_nodes();

        // A → probe
        let a_sends = collect_sends(a);
        let probe = a_sends.iter().find(|(to, _)| *to == b_addr).map(|(_, d)| d.clone()).unwrap();

        // B → WhoAreYou
        b.handle(a_addr, &probe, now);
        let b_sends = collect_sends(b);
        let wru = b_sends.iter().find(|(to, _)| *to == a_addr).map(|(_, d)| d.clone()).unwrap();

        // A handles WhoAreYou → queues Handshake + FindNode
        a.handle(b_addr, &wru, now);
        let a_sends = collect_sends(a);

        // Route all A→B packets (Handshake first, then FindNode)
        for (to, data) in &a_sends {
            if *to == b_addr {
                b.handle(a_addr, data, now);
            }
        }
        for (to, data) in collect_sends(b) {
            if to == a_addr {
                a.handle(b_addr, &data, now);
            }
        }
    }

    #[test]
    fn first_poll_probes_the_bootnodes() {
        let (mut a, _) = make_node(19021);
        let (b, b_addr) = make_node(19022);
        let (c, _) = make_node(19023);
        let now = Instant::now();
        let boot = Enr::builder()
            .ip4(Ipv4Addr::LOCALHOST)
            .udp4(b_addr.port())
            .ip6(Ipv6Addr::LOCALHOST)
            .udp6(b_addr.port())
            .build(&b.local_key)
            .unwrap();
        a.add_enr(&boot, now);
        a.add_enr(&c.local_enr, now);

        let sends = collect_sends(&mut a);
        assert_eq!(sends[0].0, b_addr, "the first bootnode's IPv4 socket should go first");
        assert!(!sends.iter().any(|(to, _)| to.is_ipv6()));

        a.admit_verified(boot, raw_enr(&boot), b_addr, now);
        let alternate = a.candidates.iter().find(|candidate| candidate.id == b.local_id).unwrap();
        assert!(alternate.addr.is_ipv6());
        assert!(!alternate.bootstrap, "the second address should expire like other referrals");
    }

    #[test]
    fn test_session_establishment() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19001);
        let (mut b, b_addr) = make_node(19002);

        do_handshake(&mut a, a_addr, &mut b, b_addr, now);

        assert!(a.sessions.contains_key(&b.local_id), "A missing session for B");
        assert!(b.sessions.contains_key(&a.local_id), "B missing session for A");
        assert!(!b.challenges.contains_key(&(a.local_id, a_addr)), "B still has challenge for A");
    }

    #[test]
    fn test_ping_pong_roundtrip() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19011);
        let (mut b, b_addr) = make_node(19012);

        do_handshake(&mut a, a_addr, &mut b, b_addr, now);

        assert!(!a.ip_votes.has_majority(a_addr, 1, now));

        // A sends Ping; B replies with Pong. Register the pending ping so A
        // accepts the PONG.
        a.pending_pings.insert(RequestId::from(1u64), (b.local_id, now));
        inject_message(
            &mut a,
            &mut b,
            a_addr,
            Message::Ping { request_id: RequestId::from(1u64), enr_seq: 0 },
            now,
        );
        let b_sends = collect_sends(&mut b);
        for (to, data) in &b_sends {
            if *to == a_addr {
                a.handle(b_addr, data, now);
            }
        }
        collect_events(&mut a);

        assert!(a.ip_votes.has_majority(a_addr, 1, now), "ip_votes not updated after Pong");
    }

    #[test]
    fn test_findnode_distance_zero_returns_own_enr() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19021);
        let (mut b, b_addr) = make_node(19022);

        do_handshake(&mut a, a_addr, &mut b, b_addr, now);

        // B sends FindNode(distance=0) to A.
        let mut distances = Distances::new();
        distances.push(0);
        send_findnode(&mut b, &mut a, b_addr, 10, distances, now);
        let a_sends = collect_sends(&mut a);

        // Route A's Nodes reply to B.
        for (to, data) in &a_sends {
            if *to == b_addr {
                b.handle(a_addr, data, now);
            }
        }
        collect_events(&mut b);

        // A's ENR should now be stored in B's kbuckets.
        let has_a_enr = b
            .kbuckets
            .iter_ref()
            .any(|n| *n.key.preimage() == a.local_id && n.value.enr_raw.is_some());
        assert!(has_a_enr, "B should have A's ENR after distance-0 FindNode");
    }

    #[test]
    fn findnode_referral_requires_an_authenticated_endpoint_reply() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19031);
        let (mut b, b_addr) = make_node(19032);
        // C is a third node known to A with a full ENR.
        let (mut c, c_addr) = make_node(19033);
        c.local_enr = Enr::builder()
            .ip4(Ipv4Addr::LOCALHOST)
            .udp4(c_addr.port())
            .quic4(19133)
            .eth2([0; 16])
            .build(&c.local_key)
            .unwrap();
        c.local_enr_raw = raw_enr(&c.local_enr);
        let c_id = c.local_id;

        // Pre-populate A's kbuckets with C's ENR.
        a.admit_verified(c.local_enr, c.local_enr_raw, c_addr, now);

        do_handshake(&mut a, a_addr, &mut b, b_addr, now);

        // B sends FindNode for C's exact bucket distance from A.
        let mut distances = Distances::new();
        distances.push(Key::from(a.local_id).distance(&Key::from(c_id)).log2());
        send_findnode(&mut b, &mut a, b_addr, 11, distances, now);
        let a_sends = collect_sends(&mut a);

        for (to, data) in &a_sends {
            if *to == b_addr {
                b.handle(a_addr, data, now);
            }
        }
        assert!(b.candidates.iter().any(|c| c.id == c_id));
        assert!(b.kbuckets.get(&Key::from(c_id)).is_none());
        assert!(!b.event_queue.iter().any(|e| matches!(e,
            DiscoveryEvent::NodeFound { enr, .. } if enr.node_id() == c_id
        )));

        b.last_candidate_probe = None;
        for (to, packet) in collect_sends(&mut b) {
            if to == c_addr {
                c.handle(b_addr, &packet, now);
            }
        }
        for (_, packet) in collect_sends(&mut c) {
            b.handle(c_addr, &packet, now);
        }
        assert!(b.kbuckets.get(&Key::from(c_id)).is_none(), "WHOAREYOU is not proof");
        for (to, packet) in collect_sends(&mut b) {
            if to == c_addr {
                c.handle(b_addr, &packet, now);
            }
        }
        for (_, packet) in collect_sends(&mut c) {
            b.handle(c_addr, &packet, now);
        }
        assert!(b.kbuckets.get(&Key::from(c_id)).is_some());
        assert!(collect_events(&mut b).iter().any(|e| matches!(e,
            DiscoveryEvent::NodeFound { enr, dial_addr: Some(addr) }
                if enr.node_id() == c_id && *addr == "127.0.0.1:19133".parse().unwrap()
        )));
    }

    #[test]
    fn test_pong_ipv6_vote_updates_enr() {
        let now = Instant::now();
        // A has no IP so every Pong-observed address is "new".
        let sk = SecretKey::new(&mut rand::thread_rng());
        // A peer reports an IPv6 address only over IPv6.
        let ipv6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let a_addr = SocketAddr::new(ipv6, 19041);
        let enr = Enr::builder().build(&sk).unwrap();
        let mut a = DiscV5::new(DiscoveryConfig::default(), sk, enr, [0u8; 4]);

        // Need 3 distinct peers to cross IP_VOTE_THRESHOLD (one vote per source).
        let make_node6 = |port: u16| {
            let sk = SecretKey::new(&mut rand::thread_rng());
            let enr = Enr::builder().ip6(Ipv6Addr::LOCALHOST).udp6(port).build(&sk).unwrap();
            let disco = DiscV5::new(DiscoveryConfig::default(), sk, enr, [0u8; 4]);
            (disco, SocketAddr::new(ipv6, port))
        };
        let (mut b, b_addr) = make_node6(19042);
        let (mut c, c_addr) = make_node6(19043);
        let (mut d, d_addr) = make_node6(19044);
        do_handshake(&mut a, a_addr, &mut b, b_addr, now);
        do_handshake(&mut a, a_addr, &mut c, c_addr, now);
        do_handshake(&mut a, a_addr, &mut d, d_addr, now);

        let port = 19041u16;

        a.pending_pings.insert(RequestId::from(100u64), (b.local_id, now));
        a.pending_pings.insert(RequestId::from(101u64), (c.local_id, now));
        a.pending_pings.insert(RequestId::from(102u64), (d.local_id, now));

        inject_message(
            &mut b,
            &mut a,
            b_addr,
            Message::Pong { request_id: RequestId::from(100u64), enr_seq: 0, ip: ipv6, port },
            now,
        );
        inject_message(
            &mut c,
            &mut a,
            c_addr,
            Message::Pong { request_id: RequestId::from(101u64), enr_seq: 0, ip: ipv6, port },
            now,
        );
        inject_message(
            &mut d,
            &mut a,
            d_addr,
            Message::Pong { request_id: RequestId::from(102u64), enr_seq: 0, ip: ipv6, port },
            now,
        );

        let events = collect_events(&mut a);
        assert!(
            events.iter().any(
                |e| matches!(e, DiscoveryEvent::ExternalAddrChanged(sa, seq) if sa.ip() == ipv6 && *seq == 2)
            ),
            "expected ExternalAddrChanged with IPv6 address {events:?}"
        );
    }

    #[test]
    fn update_enr_fork_id_rewrites_enr_and_filter() {
        let old = [0x01, 0x02, 0x03, 0x04u8];
        let sk = SecretKey::new(&mut rand::thread_rng());
        let mut old_eth2 = [0u8; 16];
        old_eth2[..4].copy_from_slice(&old);
        let mut enr = Enr::builder().ip4(Ipv4Addr::LOCALHOST).udp4(20000u16).build(&sk).unwrap();
        enr.set_eth2(old_eth2, &sk).unwrap();
        let mut d = DiscV5::new(DiscoveryConfig::default(), sk, enr, old);

        // Ready-made ENRForkID for the new fork: digest + next-fork fields.
        let mut new_eth2 = [0u8; 16];
        new_eth2[..4].copy_from_slice(&[0x0a, 0x0b, 0x0c, 0x0du8]);
        new_eth2[4..8].copy_from_slice(&[0x0a, 0x0b, 0x0c, 0x0du8]);
        new_eth2[8..].copy_from_slice(&u64::MAX.to_le_bytes());

        let seq_before = d.local_enr.seq();
        d.update_enr_fork_id(new_eth2);

        assert_eq!(&d.fork_digest, &new_eth2[..4], "peer-filter digest advanced");
        assert_eq!(d.local_enr.eth2().unwrap(), new_eth2, "full ENRForkID installed");
        assert!(d.local_enr.seq() > seq_before, "seq bumped so peers refresh");
        assert!(d.local_enr.verify(), "re-signed");
        assert!(!d.local_enr_raw.is_empty(), "raw re-encoded");

        // A peer record left on the digest we advertised before the fork is
        // still dialable: it is a snapshot taken before the boundary.
        let mut stale = Enr::builder().ip4(Ipv4Addr::LOCALHOST).udp4(20001u16).build(&sk).unwrap();
        let mut stale_eth2 = [0u8; 16];
        stale_eth2[..4].copy_from_slice(&old);
        stale_eth2[4..8].copy_from_slice(&new_eth2[4..8]);
        stale_eth2[8..].copy_from_slice(&7u64.to_le_bytes());
        stale.set_eth2(stale_eth2, &sk).unwrap();
        assert!(d.emit_to_pm(&stale), "the digest we left: dial it");

        // A network that shares our fork version but not our genesis — a
        // sibling devnet — has a digest we have never advertised, and loses.
        let mut sibling =
            Enr::builder().ip4(Ipv4Addr::LOCALHOST).udp4(20002u16).build(&sk).unwrap();
        let mut sibling_eth2 = [0u8; 16];
        sibling_eth2[..4].copy_from_slice(&[0xf0, 0xf1, 0xf2, 0xf3]);
        sibling_eth2[4..8].copy_from_slice(&new_eth2[4..8]);
        sibling_eth2[8..].copy_from_slice(&u64::MAX.to_le_bytes());
        sibling.set_eth2(sibling_eth2, &sk).unwrap();
        assert!(!d.emit_to_pm(&sibling), "our fork version, another genesis: not a dial target");

        // Same ENRForkID is a no-op (no seq churn).
        let seq_after = d.local_enr.seq();
        d.update_enr_fork_id(new_eth2);
        assert_eq!(d.local_enr.seq(), seq_after);
    }

    #[test]
    fn update_enr_attnets_preserves_width_and_signature() {
        let sk = SecretKey::new(&mut rand::thread_rng());
        let enr = Enr::builder().ip4(Ipv4Addr::LOCALHOST).udp4(20000u16).build(&sk).unwrap();
        let mut d = DiscV5::new(DiscoveryConfig::default(), sk, enr, [0; 4]);
        let attnets = 0x8001u64.to_le_bytes();
        d.update_enr_attnets(attnets);
        assert_eq!(d.local_enr.attnets(), Some(attnets));
        assert!(d.local_enr.verify());
        let seq = d.local_enr.seq();
        d.update_enr_attnets(attnets);
        assert_eq!(d.local_enr.seq(), seq);
    }

    #[test]
    fn update_enr_syncnets_rewrites_enr_once() {
        let sk = SecretKey::new(&mut rand::thread_rng());
        let enr = Enr::builder().ip4(Ipv4Addr::LOCALHOST).udp4(20000u16).build(&sk).unwrap();
        let mut d = DiscV5::new(DiscoveryConfig::default(), sk, enr, [0; 4]);

        let seq_before = d.local_enr.seq();
        d.update_enr_syncnets(0b0101);
        assert_eq!(d.local_enr.syncnets(), Some(0b0101));
        assert!(d.local_enr.seq() > seq_before);
        assert!(d.local_enr.verify());

        let seq_after = d.local_enr.seq();
        d.update_enr_syncnets(0b0101);
        assert_eq!(d.local_enr.seq(), seq_after);
    }

    #[test]
    fn update_enr_cgc_publishes_the_record() {
        let sk = SecretKey::new(&mut rand::thread_rng());
        let enr = Enr::builder().udp4(20000u16).cgc(8).build(&sk).unwrap();
        let mut d = DiscV5::new(DiscoveryConfig::default(), sk, enr, [0; 4]);

        let seq_before = d.local_enr.seq();
        d.update_enr_cgc(32);
        assert_eq!(d.local_enr.cgc(), Some(32));
        assert_eq!(d.local_enr.seq(), seq_before + 1);
        assert!(d.local_enr.verify());
        let published: Vec<_> = collect_events(&mut d)
            .into_iter()
            .filter_map(|event| match event {
                DiscoveryEvent::LocalEnrChanged(enr) => Some(enr),
                _ => None,
            })
            .collect();
        assert_eq!(published, [d.local_enr]);
    }

    #[test]
    fn test_nodes_fork_digest_filter() {
        let now = Instant::now();
        let fork_digest = [0x01, 0x02, 0x03, 0x04u8];
        let sk_a = SecretKey::new(&mut rand::thread_rng());
        let enr_a = Enr::builder().ip4(Ipv4Addr::LOCALHOST).udp4(19051u16).build(&sk_a).unwrap();
        let mut a = DiscV5::new(DiscoveryConfig::default(), sk_a, enr_a, fork_digest);

        // - good: our fork digest (surfaced to PM)
        // - bad: another fork digest (kept for routing, not surfaced)
        // - boot: no eth2, a discv5-only bootnode (kept for routing, not surfaced)
        let sk_good = SecretKey::new(&mut rand::thread_rng());
        let mut enr_good =
            Enr::builder().ip4(Ipv4Addr::new(10, 0, 0, 1)).udp4(19053u16).build(&sk_good).unwrap();
        let mut good_eth2 = [0u8; 16];
        good_eth2[..4].copy_from_slice(&fork_digest);
        enr_good.set_eth2(good_eth2, &sk_good).unwrap();
        let id_good = enr_good.node_id();

        let sk_bad = SecretKey::new(&mut rand::thread_rng());
        let mut enr_bad =
            Enr::builder().ip4(Ipv4Addr::new(10, 0, 0, 2)).udp4(19054u16).build(&sk_bad).unwrap();
        enr_bad.set_eth2([0u8; 16], &sk_bad).unwrap();
        let id_bad = enr_bad.node_id();

        let sk_boot = SecretKey::new(&mut rand::thread_rng());
        let enr_boot =
            Enr::builder().ip4(Ipv4Addr::new(10, 0, 0, 3)).udp4(19055u16).build(&sk_boot).unwrap();
        let id_boot = enr_boot.node_id();

        for enr in [enr_bad, enr_good, enr_boot] {
            a.admit_verified(enr, raw_enr(&enr), enr.udp4_socket().unwrap().into(), now);
        }
        let events = collect_events(&mut a);

        // Fork-agnostic routing: every node is kept in the table.
        for (id, name) in [(id_good, "good"), (id_bad, "bad"), (id_boot, "boot")] {
            assert!(
                a.kbuckets.iter_ref().any(|n| *n.key.preimage() == id),
                "{name} node should be in kbuckets"
            );
        }

        // PM gating happens at NodeFound emission: only the matching-fork node.
        let surfaced = |id| {
            events
                .iter()
                .any(|e| matches!(e, DiscoveryEvent::NodeFound { enr, .. } if enr.node_id() == id))
        };
        assert!(surfaced(id_good), "good node should be surfaced to PM");
        assert!(!surfaced(id_bad), "bad (wrong fork_digest) node should not be surfaced to PM");
        assert!(!surfaced(id_boot), "boot (no eth2) node should not be surfaced to PM");
    }

    #[test]
    fn ban_evicts_from_kbuckets_and_blocks_readd() {
        let now = Instant::now();
        let (mut a, _) = make_node(19071);
        let (b, b_addr) = make_node(19072);

        a.admit_verified(b.local_enr, b.local_enr_raw, b_addr, now);
        assert!(a.kbuckets.get(&Key::from(b.local_id)).is_some(), "node added to kbuckets");

        a.ban_node(b.local_id);
        assert!(a.kbuckets.get(&Key::from(b.local_id)).is_none(), "ban should evict from kbuckets");

        // A banned node must not be re-added by a later add_enr / NODES response.
        a.add_enr(&b.local_enr, now);
        assert!(!a.candidates.iter().any(|c| c.id == b.local_id));
        assert!(
            a.kbuckets.get(&Key::from(b.local_id)).is_none(),
            "banned node should not be re-added"
        );
    }

    #[test]
    fn test_nodes_response_splits_across_packets() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19081);
        let (mut b, b_addr) = make_node(19082);

        do_handshake(&mut a, a_addr, &mut b, b_addr, now);

        // Populate A's kbuckets with 8 peers whose ENRs include CL fields
        // to push each record to ~180 bytes, forcing multi-packet responses.
        let mut peer_ids: Vec<NodeId> = Vec::new();
        for i in 0u16..8 {
            let sk = SecretKey::new(&mut rand::thread_rng());
            let port = 20000 + i;
            let mut enr = Enr::builder()
                .ip4(Ipv4Addr::new(127, 1, 0, (i + 1) as u8))
                .udp4(port)
                .build(&sk)
                .unwrap();
            // fork_digest [0;4] matches B's fork_digest from make_node.
            enr.set_eth2([0u8; 16], &sk).unwrap();
            enr.set_attnets([0xFF; 8], &sk).unwrap();
            enr.set_syncnets(0x0F, &sk).unwrap();
            let p_id = enr.node_id();
            let p_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 1, 0, (i + 1) as u8)), port);
            let p_pubkey = sk.public_key(SECP256K1).serialize();
            let mut raw: ArrayVec<u8, ENR_RECORD_MAX> = ArrayVec::new();
            enr.encode(&mut raw);
            let _ = a.kbuckets.insert_or_update(
                &Key::from(p_id),
                NodeEntry {
                    addr: p_addr,
                    other_addr: None,
                    relayable: true,
                    enr_seq: enr.seq(),
                    pubkey: p_pubkey,
                    enr_raw: Some(raw),
                },
                now,
            );
            peer_ids.push(p_id);
        }

        // Request all distances so A returns as many peers as possible.
        let mut distances = Distances::new();
        for d in 241u64..=256 {
            distances.push(d);
        }
        send_findnode(&mut b, &mut a, b_addr, 50, distances, now);

        // Collect raw packets A sends to B.
        let a_sends = collect_sends(&mut a);
        let packets_to_b: Vec<_> = a_sends.iter().filter(|(to, _)| *to == b_addr).collect();

        assert!(
            packets_to_b.len() > 1,
            "expected multiple Nodes packets, got {}",
            packets_to_b.len()
        );

        // Deliver all packets to B and verify peers entered the candidate queue.
        for (_, data) in &packets_to_b {
            b.handle(a_addr, data, now);
        }
        collect_events(&mut b);

        // Verify B has learned all the candidates.
        let found: Vec<_> =
            peer_ids.iter().filter(|id| b.candidates.iter().any(|c| &c.id == *id)).collect();
        assert_eq!(found.len(), peer_ids.len(), "B should have discovered all peers");

        // Decrypt each packet and verify the `total` field matches the actual count.
        let n_packets = packets_to_b.len();
        for (_, wire) in &packets_to_b {
            let (pkt, aad) = Packet::decode(&b.local_id, wire).unwrap();
            let s = b.sessions.get(&a.local_id).unwrap();
            let plain =
                crate::crypto::decrypt_message(&s.dec, &pkt.nonce, &aad, pkt.message).unwrap();
            let msg = Message::decode(&plain).unwrap();
            match msg {
                Message::Nodes { total, .. } => {
                    assert_eq!(
                        total as usize, n_packets,
                        "total field ({total}) must match packet count ({n_packets})"
                    );
                }
                other => panic!("expected Nodes, got {other:?}"),
            }
        }
    }

    #[test]
    fn test_nodes_response_empty_distances() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19091);
        let (mut b, b_addr) = make_node(19092);

        do_handshake(&mut a, a_addr, &mut b, b_addr, now);

        // Request distance 1 — extremely unlikely any random peer lands there.
        let mut distances = Distances::new();
        distances.push(1);
        send_findnode(&mut b, &mut a, b_addr, 60, distances, now);

        let a_sends = collect_sends(&mut a);
        let packets_to_b: Vec<_> = a_sends.iter().filter(|(to, _)| *to == b_addr).collect();

        // Should still get exactly one Nodes message (with empty list).
        assert_eq!(packets_to_b.len(), 1, "expected 1 empty Nodes response");
    }

    #[test]
    fn test_challenge_inserted_before_handshake_complete() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19061);
        let (mut b, b_addr) = make_node(19062);

        // Add B to A's kbuckets and trigger a probe to generate a challenge in B.
        a.add_enr(&b.local_enr, now);
        a.find_nodes();
        let a_sends = collect_sends(&mut a);
        let probe = a_sends.iter().find(|(to, _)| *to == b_addr).map(|(_, d)| d.clone()).unwrap();

        b.handle(a_addr, &probe, now);
        collect_sends(&mut b); // drain WhoAreYou

        // Challenge was recorded in B.
        assert!(b.challenges.contains_key(&(a.local_id, a_addr)), "challenge should be present");
        // Session is not yet established (handshake not completed).
        assert!(!b.sessions.contains_key(&a.local_id));
    }

    #[test]
    fn test_nonce_replay_rejected() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19071);
        let (mut b, b_addr) = make_node(19072);
        do_handshake(&mut a, a_addr, &mut b, b_addr, now);

        let wire = {
            let s = a.sessions.get(&b.local_id).expect("no session a→b");
            Packet::encode_message(a.local_id, b.local_id, &s.enc, Message::Ping {
                request_id: RequestId::from(42u64),
                enr_seq: 0,
            })
            .expect("encode")
        };

        // First delivery succeeds (Pong produced).
        b.handle(a_addr, &wire, now);
        let sends1 = collect_sends(&mut b);
        assert!(!sends1.is_empty(), "first Ping should produce Pong");

        // Replay identical bytes — nonce ring rejects, no response.
        b.handle(a_addr, &wire, now);
        let sends2 = collect_sends(&mut b);
        assert!(sends2.is_empty(), "replayed packet must be dropped");
    }

    #[test]
    fn test_session_expiry_on_poll() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19111);
        let (mut b, b_addr) = make_node(19112);
        do_handshake(&mut a, a_addr, &mut b, b_addr, now);
        assert!(b.sessions.contains_key(&a.local_id));

        b.sessions.get_mut(&a.local_id).unwrap().last_active = Instant::now()
            .checked_sub(b.config.session_timeout() + Duration::from_secs(1))
            .expect("system uptime > session_timeout");

        b.cleanup();
        assert!(!b.sessions.contains_key(&a.local_id), "expired session should be removed");
    }

    #[test]
    fn test_challenge_ttl_expiry() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19121);
        let (mut b, b_addr) = make_node(19122);

        a.add_enr(&b.local_enr, now);
        a.find_nodes();
        let a_sends = collect_sends(&mut a);
        let probe = a_sends.iter().find(|(to, _)| *to == b_addr).unwrap().1.clone();

        b.handle(a_addr, &probe, now);
        collect_sends(&mut b);
        assert!(b.challenges.contains_key(&(a.local_id, a_addr)));

        b.challenges.get_mut(&(a.local_id, a_addr)).unwrap().sent_at = Instant::now()
            .checked_sub(b.config.challenge_ttl() + Duration::from_secs(1))
            .expect("system uptime > challenge_ttl");

        b.cleanup();
        assert!(
            !b.challenges.contains_key(&(a.local_id, a_addr)),
            "expired challenge should be removed"
        );
    }

    #[test]
    fn test_ping_with_newer_enr_seq_triggers_enr_refresh() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19101);
        let (mut b, b_addr) = make_node(19102);

        do_handshake(&mut a, a_addr, &mut b, b_addr, now);

        a.findnode_requests.forget(&b.local_id);
        let stored = a.kbuckets.get(&Key::from(b.local_id)).unwrap().value.enr_seq;

        // B bumps its ENR seq by setting a new field.
        b.local_enr.set_eth2([0u8; 16], &b.local_key).unwrap();
        b.local_enr_raw = {
            let mut buf = ArrayVec::new();
            b.local_enr.encode(&mut buf);
            buf
        };
        let new_seq = b.local_enr.seq();
        assert!(new_seq > stored, "B's ENR seq should have increased");

        // B sends Ping to A with the new enr_seq.
        inject_message(
            &mut b,
            &mut a,
            b_addr,
            Message::Ping { request_id: RequestId::from(100u64), enr_seq: new_seq },
            now,
        );

        // A should reply with Pong AND send FindNode(distance=0) to fetch B's
        // updated ENR.
        let a_sends = collect_sends(&mut a);
        let packets_to_b: Vec<_> = a_sends.iter().filter(|(to, _)| *to == b_addr).collect();

        // Expect at least 2 packets: Pong + FindNode.
        assert!(
            packets_to_b.len() >= 2,
            "expected Pong + FindNode, got {} packets",
            packets_to_b.len()
        );

        // Deliver all to B; B responds with Nodes containing its own ENR.
        for (_, data) in &packets_to_b {
            b.handle(a_addr, data, now);
        }
        let b_sends = collect_sends(&mut b);

        // Route B's Nodes response back to A.
        for (to, data) in &b_sends {
            if *to == a_addr {
                a.handle(b_addr, data, now);
            }
        }
        let a_ev = collect_events(&mut a);

        // A should now have B's updated ENR and emit NodeFound.
        assert!(
            a_ev.iter().any(
                |e| matches!(e, DiscoveryEvent::NodeFound { enr, .. } if enr.node_id() == b.local_id)
            ),
            "A should emit NodeFound with B's refreshed ENR"
        );

        // Verify the stored enr_seq was updated.
        let updated_seq = a.kbuckets.get(&Key::from(b.local_id)).unwrap().value.enr_seq;
        assert_eq!(updated_seq, new_seq, "A's stored enr_seq for B should match B's new seq");
    }

    #[test]
    fn test_ban_node_drops_messages() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19111);
        let (mut b, b_addr) = make_node(19112);

        do_handshake(&mut a, a_addr, &mut b, b_addr, now);

        // Ban B by node ID (permanent).
        a.ban_node(b.local_id);

        // Session should have been removed.
        assert!(!a.sessions.contains_key(&b.local_id), "session should be cleared on ban");

        // B sends a Ping — A should silently drop it.
        let rid = b.next_id();
        let data = {
            // B still has its session with A, re-create one for encoding.
            let s = b.sessions.get(&a.local_id).unwrap();
            Packet::encode_message(b.local_id, a.local_id, &s.enc, Message::Ping {
                request_id: RequestId::from(rid),
                enr_seq: 1,
            })
            .unwrap()
        };
        a.handle(b_addr, &data, now);

        // A should produce no events toward B.
        let a_sends = collect_sends(&mut a);
        let to_b: Vec<_> = a_sends.iter().filter(|(to, _)| *to == b_addr).collect();
        assert!(to_b.is_empty(), "banned node's messages should be dropped");
    }

    #[test]
    fn test_ban_skips_ping() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19131);
        let (mut b, b_addr) = make_node(19132);

        do_handshake(&mut a, a_addr, &mut b, b_addr, now);

        // Ban B, but keep the session to verify the ping loop skips it.
        // (Normally ban_node removes the session, so insert a fresh ban
        //  without going through ban_node.)
        a.banned_nodes.insert(b.local_id);

        // Force a ping round.
        a.last_ping = Instant::now() - a.config.ping_frequency() - Duration::from_secs(1);
        let a_sends = collect_sends(&mut a);

        let to_b: Vec<_> = a_sends.iter().filter(|(to, _)| *to == b_addr).collect();
        assert!(to_b.is_empty(), "banned node should not receive pings");
    }

    #[test]
    fn test_whoareyou_per_ip_rate_limit() {
        let now = Instant::now();
        let (mut a, _) = make_node(19151);

        // Simulate messages from unknown nodes at the same IP, each triggering
        // a WhoAreYou. After the per-IP limit, further ones are dropped.
        let limit = a.config.whoareyou_per_ip_limit;
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        for i in 0..(limit + 3) {
            let port = 30000 + i as u16;
            let src_addr = SocketAddr::new(ip, port);
            let sk = SecretKey::new(&mut rand::thread_rng());
            let src_id = NodeId::from(sk.public_key(SECP256K1));
            // Craft a minimal Message packet that A can't decrypt → triggers WhoAreYou.
            let garbage_key = crate::crypto::make_cipher(&[0xAA; 16]);
            if let Some(data) =
                Packet::encode_message(src_id, a.local_id, &garbage_key, Message::Ping {
                    request_id: RequestId::from(i as u64),
                    enr_seq: 0,
                })
            {
                a.handle(src_addr, &data, now);
            }
        }

        let events = collect_sends(&mut a);
        let whoareyou_count = events.iter().filter(|(to, _)| to.ip() == ip).count();
        assert_eq!(whoareyou_count, limit as usize, "should cap WhoAreYou at per-IP limit");
    }

    #[test]
    fn test_whoareyou_global_rate_limit() {
        let now = Instant::now();
        let (mut a, _) = make_node(19161);

        // Send from distinct IPs to bypass per-IP limit, hit global limit.
        let limit = a.config.whoareyou_global_limit;
        let count = limit + 10;
        for i in 0..count {
            let octets = [10, (i >> 16) as u8, (i >> 8) as u8, i as u8];
            let src_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 30000);
            let sk = SecretKey::new(&mut rand::thread_rng());
            let src_id = NodeId::from(sk.public_key(SECP256K1));
            let garbage_key = crate::crypto::make_cipher(&[0xBB; 16]);
            if let Some(data) =
                Packet::encode_message(src_id, a.local_id, &garbage_key, Message::Ping {
                    request_id: RequestId::from(i as u64),
                    enr_seq: 0,
                })
            {
                a.handle(src_addr, &data, now);
            }
        }

        let events = collect_sends(&mut a);
        let whoareyou_count = events.len();
        assert_eq!(whoareyou_count, limit as usize, "should cap WhoAreYou at global limit");
    }

    /// A packet that decrypts but comes from another address, as a replay
    /// does, leaves the session in place and asks the sender to handshake.
    #[test]
    fn test_packet_from_new_address_keeps_session() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19171);
        let (mut b, b_addr) = make_node(19172);
        do_handshake(&mut a, a_addr, &mut b, b_addr, now);

        let elsewhere = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9)), 40000);
        let ping = Message::Ping { request_id: RequestId::from(7u64), enr_seq: 0 };
        inject_message(&mut a, &mut b, elsewhere, ping, now);

        let session = b.sessions.get(&a.local_id).expect("session kept");
        assert_eq!(session.addr, a_addr);
        let sends = collect_sends(&mut b);
        assert_eq!(sends.len(), 1, "one WHOAREYOU, no PONG");
        assert_eq!(sends[0].0, elsewhere);
        assert!(b.challenges.contains_key(&(a.local_id, elsewhere)));
    }

    /// At the cap a new session replaces the least recently active one.
    #[test]
    fn test_session_table_is_capped() {
        let now = Instant::now();
        let (mut a, _) = make_node(19181);
        a.config.max_sessions = 4;
        let ids: Vec<NodeId> = (0..6)
            .map(|_| NodeId::from(SecretKey::new(&mut rand::thread_rng()).public_key(SECP256K1)))
            .collect();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40001);
        for (at, id) in ids.iter().enumerate() {
            let at = now + Duration::from_secs(at as u64);
            a.insert_session(*id, Session::new([1; 16], [2; 16], addr, at));
        }
        assert_eq!(a.sessions.len(), 4);
        assert!(!a.sessions.contains_key(&ids[0]) && !a.sessions.contains_key(&ids[1]));
        assert!(ids[2..].iter().all(|id| a.sessions.contains_key(id)));
        assert_eq!(a.metrics.sessions_evicted, 2);
    }

    /// Spoofed senders spend the global budget, not the one of table nodes
    /// at their recorded address.
    #[test]
    fn test_unknown_whoareyou_flood_spares_table_nodes() {
        let now = Instant::now();
        let (mut a, _) = make_node(19191);
        let (b, b_addr) = make_node(19192);
        a.admit_verified(b.local_enr, b.local_enr_raw, b_addr, now);
        collect_sends(&mut a);

        let local_id = a.local_id;
        let garbage = |src_id: NodeId, request: u64| {
            let key = crate::crypto::make_cipher(&[0xCC; 16]);
            let ping = Message::Ping { request_id: RequestId::from(request), enr_seq: 0 };
            Packet::encode_message(src_id, local_id, &key, ping).unwrap()
        };
        for i in 0..a.config.whoareyou_global_limit + 10 {
            let octets = [10, 1, (i >> 8) as u8, i as u8];
            let src_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 30000);
            let src_id =
                NodeId::from(SecretKey::new(&mut rand::thread_rng()).public_key(SECP256K1));
            let data = garbage(src_id, i as u64);
            a.handle(src_addr, &data, now);
        }
        assert_eq!(collect_sends(&mut a).len(), a.config.whoareyou_global_limit as usize);

        let data = garbage(b.local_id, 1_000);
        a.handle(b_addr, &data, now);
        let sends = collect_sends(&mut a);
        assert_eq!(sends.len(), 1, "the table node is challenged");
        assert_eq!(sends[0].0, b_addr);
    }

    #[test]
    fn test_handshake_bad_signature_does_not_mutate_table() {
        // An unknown peer must not be admitted to the routing table (and must not
        // evict an incumbent) until its id-nonce signature verifies. Tamper B's
        // stored challenge so A's otherwise-valid handshake fails verification.
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19171);
        let (mut b, b_addr) = make_node(19172);

        // A learns B and probes it; B replies WhoAreYou and records a challenge.
        a.add_enr(&b.local_enr, now);
        a.find_nodes();
        let a_sends = collect_sends(&mut a);
        let probe = a_sends.iter().find(|(to, _)| *to == b_addr).map(|(_, d)| d.clone()).unwrap();

        b.handle(a_addr, &probe, now);
        let b_sends = collect_sends(&mut b);
        let wru = b_sends.iter().find(|(to, _)| *to == a_addr).map(|(_, d)| d.clone()).unwrap();
        assert!(
            b.kbuckets.get(&Key::from(a.local_id)).is_none(),
            "B must not know A pre-handshake"
        );

        // Corrupt B's stored challenge: A signs over the original nonce, so
        // verification against the tampered copy fails.
        b.challenges.get_mut(&(a.local_id, a_addr)).unwrap().data[0] ^= 0xff;

        // A produces a validly-signed Handshake in response to the WhoAreYou.
        a.handle(b_addr, &wru, now);
        let a_sends = collect_sends(&mut a);
        let failed_before = b.metrics.failed_nodes;
        for (to, data) in &a_sends {
            if *to == b_addr {
                b.handle(a_addr, data, now);
            }
        }

        assert!(
            b.metrics.failed_nodes > failed_before,
            "signature verification should have failed"
        );
        assert!(
            b.kbuckets.get(&Key::from(a.local_id)).is_none(),
            "unverified handshake must not insert into kbuckets"
        );
        assert!(!b.sessions.contains_key(&a.local_id), "no session for unverified peer");
    }

    fn whoareyou_packet(to: NodeId, nonce: [u8; 12]) -> Vec<u8> {
        Packet {
            iv: rand::random(),
            src_id: NodeId::new(&[0; 32]),
            nonce,
            kind: MessageKind::WhoAreYou { id_nonce: rand::random(), enr_seq: 0 },
            message: &[],
        }
        .encode(&to)
        .to_vec()
    }

    #[test]
    fn whoareyou_on_live_session_without_matching_request_is_ignored() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19191);
        let (mut b, b_addr) = make_node(19192);
        do_handshake(&mut a, a_addr, &mut b, b_addr, now);
        collect_sends(&mut a);

        a.handle(b_addr, &whoareyou_packet(a.local_id, rand::random()), now);
        assert!(collect_sends(&mut a).is_empty(), "stray WhoAreYou must not trigger a handshake");

        // The original session still carries traffic both ways.
        inject_message(
            &mut a,
            &mut b,
            a_addr,
            Message::Ping { request_id: RequestId::from(7u64), enr_seq: 0 },
            now,
        );
        let pong = collect_sends(&mut b);
        assert_eq!(pong.len(), 1);
        a.handle(b_addr, &pong[0].1, now);
        assert!(collect_sends(&mut a).is_empty(), "A decrypted the Pong without re-challenging");
    }

    #[test]
    fn whoareyou_with_wrong_nonce_keeps_pending_probe() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19193);
        let (mut b, b_addr) = make_node(19194);

        a.add_enr(&b.local_enr, now);
        a.find_nodes();
        let probe = collect_sends(&mut a).into_iter().find(|(to, _)| *to == b_addr).unwrap().1;
        b.handle(a_addr, &probe, now);
        let wru = collect_sends(&mut b).into_iter().find(|(to, _)| *to == a_addr).unwrap().1;

        a.handle(b_addr, &whoareyou_packet(a.local_id, rand::random()), now);
        assert!(collect_sends(&mut a).is_empty());
        assert!(!a.sessions.contains_key(&b.local_id));

        a.handle(b_addr, &wru, now);
        assert!(
            a.outbound_sessions.contains_key(&(b.local_id, b_addr)),
            "genuine WhoAreYou still starts the handshake"
        );
    }

    #[test]
    fn whoareyou_from_other_address_keeps_pending_probe() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19195);
        let (mut b, b_addr) = make_node(19196);
        let other_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9)), 19196);

        a.add_enr(&b.local_enr, now);
        a.find_nodes();
        let probe = collect_sends(&mut a).into_iter().find(|(to, _)| *to == b_addr).unwrap().1;
        b.handle(a_addr, &probe, now);
        let wru = collect_sends(&mut b).into_iter().find(|(to, _)| *to == a_addr).unwrap().1;

        a.handle(other_addr, &wru, now);
        assert!(collect_sends(&mut a).is_empty());

        a.handle(b_addr, &wru, now);
        assert!(a.outbound_sessions.contains_key(&(b.local_id, b_addr)));
    }

    #[test]
    fn whoareyou_for_recent_ping_re_establishes_session() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19197);
        let (mut b, b_addr) = make_node(19198);
        do_handshake(&mut a, a_addr, &mut b, b_addr, now);
        collect_sends(&mut a);

        // B forgets the session, so it challenges A's next Ping.
        b.sessions.remove(&a.local_id);
        a.last_ping = Instant::now() - a.config.ping_frequency() - Duration::from_secs(1);
        for (to, data) in collect_sends(&mut a) {
            if to == b_addr {
                b.handle(a_addr, &data, now);
            }
        }
        let wru = collect_sends(&mut b).into_iter().find(|(to, _)| *to == a_addr).unwrap().1;

        a.handle(b_addr, &wru, now);
        for (to, data) in collect_sends(&mut a) {
            if to == b_addr {
                b.handle(a_addr, &data, now);
            }
        }
        assert!(b.sessions.contains_key(&a.local_id), "B re-established the session with A");
    }

    #[test]
    fn whoareyou_slower_than_request_timeout_re_establishes_session() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19199);
        let (mut b, b_addr) = make_node(19200);
        do_handshake(&mut a, a_addr, &mut b, b_addr, now);
        collect_sends(&mut a);

        b.sessions.remove(&a.local_id);
        a.last_ping = Instant::now() - a.config.ping_frequency() - Duration::from_secs(1);
        for (to, data) in collect_sends(&mut a) {
            if to == b_addr {
                b.handle(a_addr, &data, now);
            }
        }
        let wru = collect_sends(&mut b).into_iter().find(|(to, _)| *to == a_addr).unwrap().1;

        let round_trip = a.config.request_timeout() + Duration::from_millis(500);
        assert!(round_trip < REQUEST_NONCE_TTL);
        for request in a.request_nonces.0.values_mut() {
            request.sent_at -= round_trip;
        }
        a.cleanup();

        a.handle(b_addr, &wru, now);
        for (to, data) in collect_sends(&mut a) {
            if to == b_addr {
                b.handle(a_addr, &data, now);
            }
        }
        assert!(b.sessions.contains_key(&a.local_id), "B re-established the session with A");
    }

    /// Each vote comes from its own source, in the scope of the voted address.
    fn pong_vote(node: &mut DiscV5, voter: NodeId, addr: SocketAddr, now: Instant) {
        let id = node.next_id();
        let source = if addr.ip().is_loopback() {
            SocketAddr::new(addr.ip(), 20000 + id as u16)
        } else {
            SocketAddr::new(Ipv4Addr::new(10, 0, 0, id as u8).into(), 9000)
        };
        pong_vote_from(node, voter, source, addr, now);
    }

    fn pong_vote_from(
        node: &mut DiscV5,
        voter: NodeId,
        source: SocketAddr,
        addr: SocketAddr,
        now: Instant,
    ) {
        let rid = RequestId::from(node.next_id());
        node.pending_pings.insert(rid, (voter, now));
        node.on_pong(voter, source, rid, addr.ip(), addr.port(), now);
    }

    fn external_addr_changed(node: &mut DiscV5) -> bool {
        collect_events(node).iter().any(|e| matches!(e, DiscoveryEvent::ExternalAddrChanged(..)))
    }

    #[test]
    fn ip_vote_minority_cannot_move_external_addr() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19201);
        let voted_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 6, 6, 6)), 1);

        for _ in 0..4 {
            pong_vote(&mut a, NodeId::random(), a_addr, now);
        }
        for _ in 0..3 {
            pong_vote(&mut a, NodeId::random(), voted_addr, now);
        }
        assert!(!external_addr_changed(&mut a));
        assert_eq!(a.local_enr.ip4(), Some(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn ip_vote_expires() {
        let now = Instant::now();
        let (mut a, _) = make_node(19202);
        let new_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 6, 6, 6)), 1);

        pong_vote(&mut a, NodeId::random(), new_addr, now);
        pong_vote(&mut a, NodeId::random(), new_addr, now);
        let much_later = now + Duration::from_secs(2 * 60 * 60);
        pong_vote(&mut a, NodeId::random(), new_addr, much_later);
        assert!(!external_addr_changed(&mut a));
    }

    #[test]
    fn ip_vote_dropped_on_ban_and_evict() {
        let now = Instant::now();
        let (mut a, _) = make_node(19203);
        let new_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 6, 6, 6)), 1);
        let (banned, evicted) = (NodeId::random(), NodeId::random());

        pong_vote(&mut a, banned, new_addr, now);
        pong_vote(&mut a, evicted, new_addr, now);
        a.ban_node(banned);
        a.evict_peer(evicted);
        pong_vote(&mut a, NodeId::random(), new_addr, now);
        assert!(!external_addr_changed(&mut a));

        pong_vote(&mut a, NodeId::random(), new_addr, now);
        pong_vote(&mut a, NodeId::random(), new_addr, now);
        assert!(external_addr_changed(&mut a), "three live votes still move the address");
    }

    #[test]
    fn identities_on_one_host_cannot_move_external_addr() {
        let now = Instant::now();
        let (mut a, _) = make_node(19204);
        let new_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 6, 6, 6)), 1);

        for port in 9000..9003 {
            let source = SocketAddr::new(Ipv4Addr::new(10, 0, 0, 1).into(), port);
            pong_vote_from(&mut a, NodeId::random(), source, new_addr, now);
        }
        assert!(!external_addr_changed(&mut a));
    }

    #[test]
    fn pong_vote_outside_the_source_family_or_scope_is_ignored() {
        let now = Instant::now();
        let (mut a, _) = make_node(19205);
        let public = |last| SocketAddr::new(Ipv4Addr::new(8, 8, 8, last).into(), 9000);
        let voted = [
            SocketAddr::new("2001:4860::1".parse().unwrap(), 9000),
            SocketAddr::new(Ipv4Addr::new(9, 9, 9, 9).into(), 0),
            SocketAddr::new(Ipv4Addr::new(224, 0, 0, 1).into(), 9000),
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 9000),
            SocketAddr::new(Ipv4Addr::new(10, 6, 6, 6).into(), 9000),
        ];

        for addr in voted {
            for last in 1..4 {
                pong_vote_from(&mut a, NodeId::random(), public(last), addr, now);
            }
            assert!(!external_addr_changed(&mut a), "{addr} moved the address");
        }
        assert_eq!(a.local_enr.ip6(), None);
    }

    #[test]
    fn pong_from_another_peer_keeps_the_pending_ping() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19206);
        let (pinged, other) = (NodeId::random(), NodeId::random());
        let rid = RequestId::from(7u64);
        a.pending_pings.insert(rid, (pinged, now));

        a.on_pong(other, a_addr, rid, a_addr.ip(), a_addr.port(), now);
        assert!(a.pending_pings.contains_key(&rid));

        a.on_pong(pinged, a_addr, rid, a_addr.ip(), a_addr.port(), now);
        assert!(!a.pending_pings.contains_key(&rid));
    }

    #[test]
    fn seen_fork_digests_is_bounded() {
        let (mut a, _) = make_node(19211);
        let sk = SecretKey::new(&mut rand::thread_rng());
        for i in 0..MAX_TRACKED_FORK_DIGESTS as u32 + 10 {
            let mut eth2 = [0u8; 16];
            eth2[..4].copy_from_slice(&i.to_be_bytes());
            let mut enr = Enr::builder().build(&sk).unwrap();
            enr.set_eth2(eth2, &sk).unwrap();
            a.record_fork_digest(&enr);
        }
        assert_eq!(a.seen_fork_digests.len(), MAX_TRACKED_FORK_DIGESTS);
    }

    #[test]
    fn unauthenticated_packet_neither_burns_nonce_nor_refreshes_session() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19221);
        let (mut b, b_addr) = make_node(19222);
        do_handshake(&mut a, a_addr, &mut b, b_addr, now);

        let stale = now.checked_sub(Duration::from_secs(60)).unwrap();
        b.sessions.get_mut(&a.local_id).unwrap().last_active = stale;

        let nonce = rand::random();
        let ping = Message::Ping { request_id: RequestId::from(1u64), enr_seq: 0 };
        let unauthenticated = Packet::encode_message_with_nonce(
            a.local_id,
            b.local_id,
            &make_cipher(&[0xAA; 16]),
            nonce,
            ping.clone(),
        )
        .unwrap();
        b.handle(a_addr, &unauthenticated, now);
        collect_sends(&mut b);
        assert_eq!(b.sessions[&a.local_id].last_active, stale, "invalid packet refreshed session");

        let genuine = Packet::encode_message_with_nonce(
            a.local_id,
            b.local_id,
            &a.sessions[&b.local_id].enc,
            nonce,
            ping,
        )
        .unwrap();
        b.handle(a_addr, &genuine, now);
        assert_eq!(collect_sends(&mut b).len(), 1, "genuine Ping answered with a Pong");
        assert_eq!(b.sessions[&a.local_id].last_active, now);
    }

    #[test]
    fn handshake_enr_with_trailing_bytes_is_rejected() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19231);
        let (mut b, b_addr) = make_node(19232);
        a.local_enr_raw.extend([0xc1, 0x80]);

        do_handshake(&mut a, a_addr, &mut b, b_addr, now);

        assert!(b.kbuckets.get(&Key::from(a.local_id)).is_none(), "padded ENR stored");
        assert!(!b.sessions.contains_key(&a.local_id));
    }

    fn undecryptable_message(src_id: NodeId, dst_id: NodeId) -> Vec<u8> {
        let ping = Message::Ping { request_id: RequestId::from(1u64), enr_seq: 0 };
        Packet::encode_message(src_id, dst_id, &make_cipher(&[0xAA; 16]), ping).unwrap().to_vec()
    }

    #[test]
    fn challenge_for_other_address_does_not_block_peer() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19241);
        let (mut b, b_addr) = make_node(19242);
        let other_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 6, 6, 6)), 1);

        b.handle(other_addr, &undecryptable_message(a.local_id, b.local_id), now);
        collect_sends(&mut b);

        do_handshake(&mut a, a_addr, &mut b, b_addr, now);
        assert!(b.sessions.contains_key(&a.local_id), "peer handshake was suppressed");
    }

    #[test]
    fn handshake_from_other_address_keeps_peer_challenge() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19243);
        let (mut b, b_addr) = make_node(19244);
        let other_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 6, 6, 6)), 1);

        a.add_enr(&b.local_enr, now);
        a.find_nodes();
        let probe = collect_sends(&mut a).into_iter().find(|(to, _)| *to == b_addr).unwrap().1;
        b.handle(a_addr, &probe, now);
        let wru = collect_sends(&mut b).into_iter().find(|(to, _)| *to == a_addr).unwrap().1;

        let bogus = Packet {
            iv: rand::random(),
            src_id: a.local_id,
            nonce: rand::random(),
            kind: MessageKind::Handshake {
                id_nonce_sig: [1; 64],
                ephem_pubkey: [2; 33],
                enr_record: None,
            },
            message: &[],
        }
        .encode(&b.local_id);
        b.handle(other_addr, &bogus, now);

        a.handle(b_addr, &wru, now);
        for (to, data) in collect_sends(&mut a) {
            if to == b_addr {
                b.handle(a_addr, &data, now);
            }
        }
        assert!(b.sessions.contains_key(&a.local_id), "peer challenge was cancelled");
    }

    #[test]
    fn whoareyou_per_ip_limit_groups_ipv6_by_64() {
        let now = Instant::now();
        let (mut a, _) = make_node(19245);
        let limit = a.config.whoareyou_per_ip_limit;
        let prefix = 0x2001_0db8_0000_0001_u128 << 64;
        for i in 0..limit + 3 {
            let ip = IpAddr::V6(Ipv6Addr::from_bits(prefix | (i as u128 + 1)));
            let src_id = NodeId::random();
            a.handle(SocketAddr::new(ip, 30000), &undecryptable_message(src_id, a.local_id), now);
        }
        assert_eq!(collect_sends(&mut a).len(), limit as usize);
    }

    #[test]
    fn handshake_from_unadvertised_address_gets_session_but_not_table_slot() {
        let now = Instant::now();
        let (mut a, _) = make_node(19251);
        let (mut b, b_addr) = make_node(19252);
        let nat_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40_000);

        do_handshake(&mut a, nat_addr, &mut b, b_addr, now);
        assert!(b.sessions.contains_key(&a.local_id));
        assert!(b.kbuckets.get(&Key::from(a.local_id)).is_none(), "unverified address in table");

        inject_message(
            &mut a,
            &mut b,
            nat_addr,
            Message::Ping { request_id: RequestId::from(1u64), enr_seq: 0 },
            now,
        );
        let replies = collect_sends(&mut b);
        assert!(replies.iter().any(|(to, _)| *to == nat_addr), "peer outside table got no Pong");
    }

    #[test]
    fn handshake_into_full_bucket_does_not_evict_live_peer() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19253);
        let (mut b, b_addr) = make_node(19254);
        let b_key = Key::from(b.local_id);
        let a_bucket = b_key.distance(&Key::from(a.local_id)).log2();
        let alternate = "[::1]:30000".parse().unwrap();

        let mut incumbents = Vec::new();
        while incumbents.len() < MAX_NODES_PER_BUCKET {
            let id = NodeId::random();
            if b_key.distance(&Key::from(id)).log2() != a_bucket {
                continue;
            }
            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 30_000);
            let entry = NodeEntry {
                addr,
                other_addr: incumbents.is_empty().then_some(alternate),
                relayable: false,
                enr_seq: 1,
                pubkey: [2; 33],
                enr_raw: None,
            };
            b.kbuckets.insert_or_update(&Key::from(id), entry, now);
            incumbents.push(id);
        }
        let lru = incumbents[0];
        b.sessions.insert(lru, Session::new([1; 16], [2; 16], alternate, now));

        a.local_enr = Enr::builder()
            .ip4(Ipv4Addr::LOCALHOST)
            .udp4(a_addr.port())
            .quic4(a_addr.port())
            .ip6(Ipv6Addr::LOCALHOST)
            .udp6(a_addr.port())
            .quic6(a_addr.port())
            .eth2([0; 16])
            .build(&a.local_key)
            .unwrap();
        a.local_enr_raw = raw_enr(&a.local_enr);
        let key = Key::from(a.local_id);
        b.admit_verified(a.local_enr, a.local_enr_raw, a_addr, now);
        assert!(b.kbuckets.get(&key).is_none());
        assert!(matches!(b.event_queue.as_slice(), [
            DiscoveryEvent::SendMessage { to, .. },
            DiscoveryEvent::NodeFound { dial_addr: Some(dial_addr), .. },
        ] if *to == alternate && *dial_addr == a_addr));
        assert!(
            !b.pending_findnodes.contains_key(&lru),
            "incumbent already has a verified session"
        );

        let v6 = a.local_enr.udp6_socket().unwrap().into();
        b.admit_verified(a.local_enr, a.local_enr_raw, v6, now);
        let pending = b.kbuckets.get_with_pending(&key).unwrap();
        assert!(pending.value.verifies(a_addr) && pending.value.verifies(v6));

        do_handshake(&mut a, a_addr, &mut b, b_addr, now);
        assert!(b.sessions.contains_key(&a.local_id));
        assert!(b.kbuckets.get(&Key::from(lru)).is_some(), "live LRU evicted");
        assert!(b.sessions.contains_key(&lru), "live LRU session dropped");
    }

    #[test]
    fn inbound_handshake_verifies_a_known_peers_other_address() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19255);
        let (mut b, b_addr) = make_node(19256);
        a.local_enr = Enr::builder()
            .ip4(Ipv4Addr::LOCALHOST)
            .udp4(a_addr.port())
            .ip6(Ipv6Addr::LOCALHOST)
            .udp6(a_addr.port())
            .build(&a.local_key)
            .unwrap();
        a.local_enr_raw = raw_enr(&a.local_enr);
        let v6 = a.local_enr.udp6_socket().unwrap().into();
        let key = Key::from(a.local_id);
        b.admit_verified(a.local_enr, a.local_enr_raw, a_addr, now);
        assert!(!b.kbuckets.get(&key).unwrap().value.verifies(v6));

        do_handshake(&mut a, v6, &mut b, b_addr, now);
        let entry = b.kbuckets.get(&key).unwrap().value;
        assert!(entry.verifies(a_addr) && entry.verifies(v6) && entry.relayable);
        assert_eq!(b.sessions[&a.local_id].addr, v6);
    }

    fn raw_enr(enr: &Enr) -> ArrayVec<u8, ENR_RECORD_MAX> {
        let mut raw = ArrayVec::new();
        enr.encode(&mut raw);
        raw
    }

    fn nodes_from(
        from: &mut DiscV5,
        to: &mut DiscV5,
        from_addr: SocketAddr,
        request_id: u64,
        enrs: &[&Enr],
        now: Instant,
    ) {
        let mut nodes = ArrayVec::new();
        for enr in enrs {
            nodes.push(raw_enr(enr));
        }
        let msg = Message::Nodes { request_id: RequestId::from(request_id), total: 1, nodes };
        inject_message(from, to, from_addr, msg, now);
    }

    #[test]
    fn unsolicited_nodes_are_dropped() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19261);
        let (mut b, b_addr) = make_node(19262);
        let (c, _) = make_node(19263);
        do_handshake(&mut a, a_addr, &mut b, b_addr, now);

        nodes_from(&mut b, &mut a, b_addr, 777, &[&c.local_enr], now);
        assert!(a.kbuckets.get(&Key::from(c.local_id)).is_none());
    }

    #[test]
    fn nodes_at_unrequested_distance_are_dropped() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19264);
        let (mut b, b_addr) = make_node(19265);
        let (c, _) = make_node(19266);
        do_handshake(&mut a, a_addr, &mut b, b_addr, now);

        let mut distances = Distances::new();
        distances.push(0);
        a.findnode_requests.record(RequestId::from(778u64), b.local_id, b_addr, distances, now);
        nodes_from(&mut b, &mut a, b_addr, 778, &[&c.local_enr], now);
        assert!(a.kbuckets.get(&Key::from(c.local_id)).is_none());
    }

    #[test]
    fn nodes_do_not_roll_back_enr_seq() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19267);
        let (mut b, b_addr) = make_node(19268);
        let (mut c, c_addr) = make_node(19269);
        do_handshake(&mut a, a_addr, &mut b, b_addr, now);

        let old_enr = c.local_enr;
        c.local_enr.set_eth2([0u8; 16], &c.local_key).unwrap();
        a.admit_verified(c.local_enr, raw_enr(&c.local_enr), c_addr, now);
        let newer_seq = c.local_enr.seq();

        let mut distances = Distances::new();
        distances.push(Key::from(b.local_id).distance(&Key::from(c.local_id)).log2());
        a.findnode_requests.record(RequestId::from(779u64), b.local_id, b_addr, distances, now);
        nodes_from(&mut b, &mut a, b_addr, 779, &[&old_enr], now);

        let stored = a.kbuckets.get(&Key::from(c.local_id)).unwrap().value;
        assert_eq!(stored.enr_seq, newer_seq);
        assert_eq!(stored.enr_raw, Some(raw_enr(&c.local_enr)));
    }

    #[test]
    fn dual_stack_enr_uses_only_verified_families() {
        let now = Instant::now();
        let (mut a, _) = make_node(19281);
        let sk = SecretKey::new(&mut rand::thread_rng());
        let enr = Enr::builder()
            .ip4(Ipv4Addr::LOCALHOST)
            .udp4(19282)
            .quic4(19382)
            .ip6(Ipv6Addr::LOCALHOST)
            .udp6(19283)
            .quic6(19383)
            .eth2([0; 16])
            .build(&sk)
            .unwrap();
        let v6 = enr.udp6_socket().unwrap().into();
        let key = Key::from(enr.node_id());
        a.admit_verified(enr, raw_enr(&enr), v6, now);
        assert!(!a.kbuckets.get(&key).unwrap().value.relayable);
        assert!(matches!(
            a.event_queue.pop(),
            Some(DiscoveryEvent::NodeFound { dial_addr, .. }) if dial_addr == enr.quic6_socket()
        ));

        a.admit_verified(enr, raw_enr(&enr), enr.udp4_socket().unwrap().into(), now);
        assert!(a.kbuckets.get(&key).unwrap().value.relayable);
        assert!(matches!(
            a.event_queue.pop(),
            Some(DiscoveryEvent::NodeFound { dial_addr, .. }) if dial_addr == enr.quic4_socket()
        ));
    }

    #[test]
    fn saved_peer_respects_bans_fork_and_address_scope() {
        let (mut a, _) = make_node(19284);
        let key = SecretKey::new(&mut rand::thread_rng());
        let peer =
            |ip, port, eth2| Enr::builder().ip4(ip).quic4(port).eth2(eth2).build(&key).unwrap();
        let enr = peer(Ipv4Addr::LOCALHOST, 9001, [0; 16]);
        assert_eq!(a.saved_peer_addr(&enr), enr.quic4_socket());
        assert_eq!(a.saved_peer_addr(&peer(Ipv4Addr::LOCALHOST, 0, [0; 16])), None);
        assert_eq!(a.saved_peer_addr(&peer(Ipv4Addr::LOCALHOST, 9001, [1; 16])), None);
        assert_eq!(a.saved_peer_addr(&peer(Ipv4Addr::new(10, 0, 0, 1), 9001, [0; 16])), None);
        let own = Enr::builder()
            .ip4(Ipv4Addr::LOCALHOST)
            .quic4(9001)
            .eth2([0; 16])
            .build(&a.local_key)
            .unwrap();
        assert_eq!(a.saved_peer_addr(&own), None);
        a.ban_node(enr.node_id());
        assert_eq!(a.saved_peer_addr(&enr), None);
    }

    #[test]
    fn saved_peer_prefers_usable_ipv4_and_falls_back_to_ipv6() {
        let (a, _) = make_node(19284);
        let key = SecretKey::new(&mut rand::thread_rng());
        let dual = |port| {
            Enr::builder()
                .ip4(Ipv4Addr::LOCALHOST)
                .quic4(port)
                .ip6("2606:4700::1".parse().unwrap())
                .quic6(9001)
                .eth2([0; 16])
                .build(&key)
                .unwrap()
        };
        let both = dual(9000);
        assert_eq!(a.saved_peer_addr(&both), both.quic4_socket());
        let v6 = dual(0);
        assert_eq!(a.saved_peer_addr(&v6), v6.quic6_socket());
    }

    #[test]
    fn remote_referrals_respect_address_scope_and_expiry() {
        let now = Instant::now();
        let (mut a, _) = make_node(19284);
        let (b, b_addr) = make_node(19285);
        let public = "1.1.1.1".parse().unwrap();
        a.queue_enr(&b.local_enr, Some(public), false, now);
        assert!(a.candidates.is_empty());

        a.add_saved_enr(&b.local_enr, now);
        assert_eq!(a.candidates.len(), 1);
        a.probe_candidates(now);
        assert!(
            matches!(a.event_queue.pop(), Some(DiscoveryEvent::SendMessage { to, .. }) if to == b_addr)
        );
        a.probe_candidates(now + FINDNODE_TIMEOUT);
        assert!(a.candidates.is_empty());
        assert!(a.kbuckets.get(&Key::from(b.local_id)).is_none());
    }

    #[test]
    fn test_evict_and_ban_drop_pending_pings() {
        let now = Instant::now();
        let (mut a, _) = make_node(19181);
        let (b, _) = make_node(19182);
        let (c, _) = make_node(19183);
        let (bid, cid) = (b.local_id, c.local_id);

        // Two in-flight pings for b, one for c (an unrelated node).
        a.pending_pings.insert(RequestId::from(1u64), (bid, now));
        a.pending_pings.insert(RequestId::from(2u64), (bid, now));
        a.pending_pings.insert(RequestId::from(3u64), (cid, now));

        a.evict_peer(bid);
        assert!(!a.pending_pings.values().any(|(id, _)| *id == bid), "evict left pings for b");
        assert!(a.pending_pings.values().any(|(id, _)| *id == cid), "evict dropped unrelated ping");

        a.ban_node(cid);
        assert!(!a.pending_pings.values().any(|(id, _)| *id == cid), "ban left pings for c");
    }

    #[test]
    fn session_requests_are_limited_per_session() {
        let now = Instant::now();
        let (mut a, a_addr) = make_node(19401);
        let (mut b, b_addr) = make_node(19402);
        do_handshake(&mut a, a_addr, &mut b, b_addr, now);
        let session = b.sessions.get_mut(&a.local_id).unwrap();
        session.request_tokens = SESSION_REQUEST_BURST;
        session.refilled_at = now;

        let mut ping = |b: &mut DiscV5, rid: u64, at: Instant| {
            let msg = Message::Ping { request_id: RequestId::from(rid), enr_seq: 0 };
            inject_message(&mut a, b, a_addr, msg, at);
            collect_sends(b).iter().filter(|(to, _)| *to == a_addr).count()
        };

        let burst = SESSION_REQUEST_BURST as u64;
        let answered: usize = (0..burst + 4).map(|rid| ping(&mut b, rid, now)).sum();
        assert_eq!(answered, burst as usize);
        assert_eq!(b.metrics.request_limit_hits, 4);

        let later = now + SESSION_REQUEST_INTERVAL;
        assert_eq!(ping(&mut b, 100, later), 1, "one interval refills one request");
        assert_eq!(ping(&mut b, 101, later), 0);
    }

    #[test]
    fn spent_global_whoareyou_budget_does_not_grow_the_per_ip_map() {
        let now = Instant::now();
        let (mut a, _) = make_node(19403);
        let limit = a.config.whoareyou_global_limit;
        for i in 0..limit + 50 {
            let octets = [10, (i >> 16) as u8, (i >> 8) as u8, i as u8];
            let src_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), 30000);
            let sk = SecretKey::new(&mut rand::thread_rng());
            let src_id = NodeId::from(sk.public_key(SECP256K1));
            let garbage_key = crate::crypto::make_cipher(&[0xBB; 16]);
            let msg = Message::Ping { request_id: RequestId::from(u64::from(i)), enr_seq: 0 };
            let data = Packet::encode_message(src_id, a.local_id, &garbage_key, msg).unwrap();
            a.handle(src_addr, &data, now);
        }
        assert_eq!(a.whoareyou_per_ip.len(), limit as usize);
    }

    #[test]
    fn unanswered_probe_expires_so_the_node_can_be_reprobed() {
        let (mut a, _) = make_node(19404);
        let id = NodeId::random();
        let sent_at = Instant::now().checked_sub(FINDNODE_TIMEOUT).unwrap();
        let distances = Distances::new();
        a.pending_findnodes.insert(id, PendingFindNode {
            rid: 1,
            addr: "127.0.0.1:19000".parse().unwrap(),
            distances,
            sent_at,
        });
        a.cleanup();
        assert!(a.pending_findnodes.is_empty());
    }
}
