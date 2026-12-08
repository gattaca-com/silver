use std::{io::Error, sync::Arc, time::Duration};

use quinn_proto::{
    AckFrequencyConfig, ClientConfig, Endpoint, EndpointConfig, ServerConfig, VarInt,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use silver_common::{Keypair, P2pSend, PeerId};

use super::tls;

mod congestion;
mod gossip_frame;
mod leased;
mod peer;
mod stream;

pub use congestion::TolerantCubicConfig;
pub(crate) use gossip_frame::{OutboundGossip, SegmentedGossipLimits, SegmentedWriter};
pub(crate) use leased::Leased;
#[cfg(test)]
pub(crate) use leased::OutboundLeaseWheel;
pub use peer::BacklogMarks;
pub(crate) use peer::Peer;
pub(crate) use stream::StreamWriter;

/// Create an endpoint that uses a self-signed server certificate.
pub fn create_endpoint(server_config: Option<Arc<ServerConfig>>) -> Result<Endpoint, Error> {
    let endpoint_config = Arc::new(EndpointConfig::default());
    let endpoint = Endpoint::new(endpoint_config, server_config, false, None);
    Ok(endpoint)
}

/// Quinn defaults are 10s idle with keep-alive off: quieter than 10s —
/// e.g. a connection holding no mesh slots — died `TimedOut`, since both
/// our 17s app ping and libp2p's typical 15s keep-alive are slower.
/// 30s idle matches the libp2p ecosystem; the transport-level keep-alive
/// makes quiet connections self-sustaining.
fn transport_config(congestion: &TolerantCubicConfig) -> Arc<quinn_proto::TransportConfig> {
    let mut tc = quinn_proto::TransportConfig::default();
    tc.max_idle_timeout(Some(quinn_proto::IdleTimeout::try_from(IDLE_TIMEOUT).unwrap()));
    tc.keep_alive_interval(Some(KEEP_ALIVE_INTERVAL));
    tc.receive_window(CONNECTION_RECEIVE_WINDOW);
    tc.max_concurrent_uni_streams(VarInt::from_u32(0));
    // Each inbound RPC stream holds a codec (~150 KiB). Matches Lighthouse's
    // `MAX_INBOUND_SUBSTREAMS`.
    tc.max_concurrent_bidi_streams(VarInt::from_u32(32));
    tc.datagram_receive_buffer_size(None);
    tc.packet_threshold(REORDER_PACKET_THRESHOLD);
    tc.time_threshold(REORDER_TIME_THRESHOLD);
    tc.congestion_controller_factory(Arc::new(congestion.clone()));

    let mut ack_config = AckFrequencyConfig::default();
    ack_config.ack_eliciting_threshold(VarInt::from_u32(16));
    ack_config.max_ack_delay(Some(Duration::from_millis(4)));
    ack_config.reordering_threshold(VarInt::from_u32(4));
    tc.ack_frequency_config(Some(ack_config));

    Arc::new(tc)
}

/// Reordering tolerated before a packet is declared lost, in packets and as a
/// factor of the RTT; either one tripping declares the loss. Quinn's defaults
/// (3 and 9/8) take reordering within a burst for loss, and each such loss
/// cuts the congestion window. The cost of more tolerance is a real loss
/// found later, by at most the time threshold.
const REORDER_PACKET_THRESHOLD: u32 = 32;
const REORDER_TIME_THRESHOLD: f32 = 1.5;
const IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const KEEP_ALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);
/// Quinn's default is unbounded. Throughput caps at window / RTT, so this
/// must stay above the bandwidth-delay product.
const CONNECTION_RECEIVE_WINDOW: VarInt = VarInt::from_u32(16 * 1024 * 1024);

/// QUIC client config with libp2p TLS authentication.
pub fn create_client_config(
    keypair: &Keypair,
    remote_peer_id: Option<PeerId>,
    congestion: &TolerantCubicConfig,
) -> Result<ClientConfig, Error> {
    let rustls_cfg = tls::make_client_config(keypair, remote_peer_id).map_err(Error::other)?;
    let mut config =
        ClientConfig::new(Arc::new(QuicClientConfig::try_from(rustls_cfg).map_err(Error::other)?));
    config.transport_config(transport_config(congestion));
    Ok(config)
}

/// QUIC server config with libp2p TLS authentication.
pub fn create_server_config(
    keypair: &Keypair,
    congestion: &TolerantCubicConfig,
) -> Result<ServerConfig, Error> {
    let rustls_cfg = tls::make_server_config(keypair).map_err(Error::other)?;
    let mut config = ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(rustls_cfg).map_err(Error::other)?,
    ));
    config.transport_config(transport_config(congestion));
    Ok(config)
}

#[derive(Clone, Copy, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum SendResult<T = P2pSend> {
    Ok,
    StreamCreationError,
    /// RPC response targeted a stream no longer in the map (closed/reset
    /// before the response was enqueued).
    StreamGone,
    /// Evicting an older message does not reject the newly enqueued message.
    Dropped(Option<T>),
    UnknownPeer,
    /// Connection is closing/draining: nothing sent on it can be delivered,
    /// and opening a stream would misreport as credit exhaustion.
    ConnectionClosing,
}

impl<T> SendResult<T> {
    pub(crate) fn map_dropped<U>(self, map: impl FnOnce(Option<T>) -> U) -> SendResult<U> {
        match self {
            Self::Ok => SendResult::Ok,
            Self::StreamCreationError => SendResult::StreamCreationError,
            Self::StreamGone => SendResult::StreamGone,
            Self::Dropped(msg) => SendResult::Dropped(Some(map(msg))),
            Self::UnknownPeer => SendResult::UnknownPeer,
            Self::ConnectionClosing => SendResult::ConnectionClosing,
        }
    }
}
