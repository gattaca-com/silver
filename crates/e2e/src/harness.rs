//! Two-stack harness: publisher + echo in one process.

use std::{
    io,
    time::{Duration, Instant},
};

use flux::tile::Tile;
use silver_common::{GossipTopic, PeerConnectionId, PeerEvent, test_util::ShmemDir};

use crate::{
    inject::{InjectError, snappy_compress},
    stack::{EchoStack, PublisherStack, keypair_from_seed, on_free_loopback_ports},
};

pub struct TwoStackHarness {
    // Each stack contains several full Spine adapters. Keep the two-stack
    // fixture off the small default test-thread stack.
    pub publisher: Box<PublisherStack>,
    pub echo: Box<EchoStack>,
    pub fork_digest_hex: String,

    /// Publisher's connection-handle for echo, discovered via
    /// `PeerEvent::P2pNewConnection` after QUIC handshake completes.
    publisher_echo_handle: Option<PeerConnectionId>,

    /// Kept alive so tempdir is retained.
    _tempdir: ShmemDir,
}

impl TwoStackHarness {
    /// Defaults: loopback addresses on high random ports, deterministic
    /// keypairs from seeds 1 (publisher) and 2 (echo).
    pub fn new(fork_digest_hex: impl Into<String>) -> io::Result<Self> {
        let fork_digest_hex: String = fork_digest_hex.into();
        let tempdir = ShmemDir::new()?;

        let publisher_kp = keypair_from_seed(1);
        let echo_kp = keypair_from_seed(2);

        let publisher = on_free_loopback_ports(|addr, disc_addr| {
            PublisherStack::new_on_fork(
                tempdir.path(),
                "_pub",
                addr,
                disc_addr,
                publisher_kp,
                &fork_digest_hex,
            )
            .map(Box::new)
        })?;
        let echo = on_free_loopback_ports(|addr, disc_addr| {
            EchoStack::new(
                tempdir.path(),
                "_echo",
                addr,
                disc_addr,
                echo_kp,
                fork_digest_hex.clone(),
            )
            .map(Box::new)
        })?;

        Ok(Self {
            publisher,
            echo,
            fork_digest_hex,
            publisher_echo_handle: None,
            _tempdir: tempdir,
        })
    }

    /// Publisher dials echo. Returns immediately — call `spin_until_ready` to
    /// wait for handshake completion.
    pub fn connect(&mut self) {
        let echo_peer_id = self.echo.peer_id;
        let echo_addr = self.echo.addr;
        self.publisher.network.p2p_mut().connect(echo_peer_id, echo_addr, Instant::now()).unwrap();
    }

    /// True when publisher has observed a `PeerConnected` with the echo's
    /// peer_id.
    pub fn is_connected(&self) -> bool {
        self.publisher_echo_handle.is_some()
    }

    /// Single pass: tick both stacks' `loop_body`, then drain peer events
    /// into harness state + stats.
    pub fn spin_once(&mut self) {
        // Publisher: network + controller (no compression).
        self.publisher.network.loop_body(&mut self.publisher.network_adapter);
        self.publisher.controller.loop_body(&mut self.publisher.controller_adapter);

        // Echo: network + compression + controller.
        self.echo.network.loop_body(&mut self.echo.network_adapter);
        self.echo.controller.loop_body(&mut self.echo.controller_adapter);

        // Drain publisher-side peer events to discover echo's connection handle.
        let handle = &mut self.publisher_echo_handle;
        let echo_peer_id = self.echo.peer_id;
        self.publisher.injector_adapter.consume::<PeerEvent, _>(|event, _p| match event {
            PeerEvent::P2pNewConnection { p2p_peer_id, peer_id_full, .. }
                if peer_id_full == echo_peer_id =>
            {
                *handle = Some(p2p_peer_id);
            }
            PeerEvent::P2pDisconnect { p2p_peer, .. } if *handle == Some(p2p_peer) => {
                *handle = None;
            }
            _ => {}
        });

        self.echo.drain_stats();
    }

    /// Repeatedly `spin_once` until `cond` returns true or `timeout` elapses.
    /// Returns true on success, false on timeout.
    pub fn spin_until<F: FnMut(&Self) -> bool>(&mut self, mut cond: F, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if cond(self) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            self.spin_once();
        }
    }

    /// Inject one synthetic gossip message to the echo connection. Fails if
    /// disconnected or the local publication pool refuses the frame.
    pub fn publish_synthetic(
        &mut self,
        topic: GossipTopic,
        ssz_payload: &[u8],
    ) -> Result<(), InjectError> {
        let handle = self.publisher_echo_handle.ok_or(InjectError::Disconnected)?;
        let wire_topic = topic.to_wire(&self.fork_digest_hex);
        self.publisher.publish(handle, topic, &wire_topic, &snappy_compress(ssz_payload))
    }

    /// Replay the retained publication against the current connection, even
    /// after a reconnect. Returns false if disconnected or nothing was sent.
    pub fn republish_last(&mut self) -> bool {
        self.publisher_echo_handle.is_some_and(|peer| self.publisher.republish_last(peer))
    }
}
