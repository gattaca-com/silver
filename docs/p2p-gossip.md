# P2P networking and gossip

The Network tile owns the sockets. The Control tile hosts both `GossipHandler` and `PeerManager`. Follow a full gossip message from a remote peer through validation and back out to the mesh.

![Gossip flows from Network through Control to Beacon State and Data Columns. Relay requests return through Control to Network.](p2p-gossip.svg)

Discovery and connection events reach Control on `peer_events`. The peer manager asks Network to discover, dial or disconnect peers on `peer_control`. Inside Control, the gossip handler passes subscriptions and mesh events to the peer manager and encodes its outbound control frames. [Tile wiring](../crates/bin/src/main.rs) · [Spine queues](../crates/common/src/spine.rs) · [Peer management](../crates/peer/src/manager/mod.rs)

- **Receive.** Network puts the framed GossipSub bytes in `NetworkIngress`. Control checks the topic and fork, decompresses the Snappy payload, and detects duplicates. A new publication carries a handle to its SSZ bytes and, when available, a frame for relay. [Network ingress](../crates/network/src/p2p/streams/gossip_in.rs) · [Gossip decoding](../crates/gossip/src/message.rs)
- **Validate and relay.** Both validation tiles read the same `new_gossip` broadcast and select by topic. Data Columns also reads blocks for sidecar validation. An accepted message with a relay frame produces `PeerEvent::SendGossip`. Control caches the frame and selects eligible peers in the topic’s fork-specific mesh, skipping the sender. [Beacon State](../crates/beacon_state/tile/src/tile/gossip.rs) · [Data Columns](../crates/columns/src/tile.rs) · [Control](../crates/control/src/tile.rs) · [Recipient selection](../crates/peer/src/manager/promises.rs)
- **Publish locally.** A Beacon API submission such as an attestation enters Control as `BeaconApiRequest::LocalGossip`. Control injects it into the same validation path. A local publication can also reach eligible subscribers when the mesh is short. [Local submissions](../crates/control/src/tile/local_gossip.rs) · [Local injection](../crates/gossip/src/handler.rs)
- **Request data from a peer.** Beacon req/resp uses separate QUIC streams. Network broadcasts `rpc_inbound` to Control, Beacon State, Data Columns and Storage. Outbound requests and responses use `p2p_send`. [Network dispatch](../crates/network/src/tile.rs) · [Sync architecture](syncing-architecture.md)

## Inside the Network tile

Follow inbound gossip down the left side, from the peer to `gossip_in`. Follow outbound gossip up the right side, from `p2p_send` to the peer.

![Inbound and outbound gossip through the Network tile’s UDP socket, QUIC connections, stream reader and writer, TCache and Spine queues.](network-tile-gossip.svg)

- **Stream setup.** A new QUIC stream uses multistream-select to negotiate GossipSub. The negotiated stream then keeps its read and write state across frames. [Negotiation](../crates/network/src/p2p/streams/negotiate.rs) · [Stream state](../crates/network/src/p2p/streams/state.rs)
- **Inbound framing.** The reader consumes the wire length prefix and stores the stream ID followed by the encoded GossipSub body in `NetworkIngress`. When the complete body is available, `NetworkTile` publishes its handle on `gossip_in`. Control decodes the frame from that handle. [Stream reader](../crates/network/src/p2p/streams/gossip_in.rs) · [Tile dispatch](../crates/network/src/tile.rs) · [Control’s gossip handler](../crates/gossip/src/handler.rs)
- **Outbound framing.** Both contiguous and segmented frames enter the same outbound stream queue for the selected peer. The writer retains its position across partial writes. The QUIC connection produces datagrams, which the socket batches and flushes. [Peer queue](../crates/network/src/p2p/quic/peer.rs) · [Stream writer](../crates/network/src/p2p/streams/gossip_out.rs) · [QUIC polling](../crates/network/src/p2p/mod.rs) · [UDP socket](../crates/network/src/socket/mod.rs)

## Inside the gossip handler

![Decoding, two duplicate checks, SSZ and relay TCache writes, and mcache insertion after validation.](gossip-handler-caches.svg)

- **Decode.** `GossipHandler` follows the `gossip_in` handle into `NetworkIngress`, reads the stream ID, checks the protobuf field budget and decodes an `RPCView`. It handles subscriptions and control fields separately, then processes each admitted `publish` entry. [Handler dispatch](../crates/gossip/src/handler.rs)
- **Deduplicate and decompress.** The first check looks up a keyed hash of the wire topic and compressed bytes across the fast buckets. On a miss, the handler decompresses into one TCache reservation. Full column sidecars try `ControlSlot` first. Other topics and sidecars needing a fallback use `ControlProcessing`. [Publication handling](../crates/gossip/src/message.rs) · [TCache wiring](../crates/bin/src/main.rs)
- **Check the decoded content.** The canonical ID is a 20-byte truncated SHA-256 digest over the valid-Snappy domain, topic length, wire topic and SSZ bytes. Different Snappy encodings of the same content on the same topic produce the same ID. `DedupCache::insert` records the fast-hash mapping and tests the ID in the current canonical bucket. A repeat there aborts the SSZ reservation before a relay frame is written. [Message ID](../crates/common/src/gossip/hash.rs) · [DedupCache](../crates/gossip/src/dedup.rs)
- **Hand off for validation.** A new ID gets a relay frame in `ControlGossip` if space permits. The handler copies the original compressed payload into that frame. It flushes the SSZ reservation and emits `NewGossipMsg` with the SSZ handle and optional frame handle. For eligible publications, it can also write a separate `IDONTWANT` control frame to `ControlGossip`. [Frame construction](../crates/gossip/src/message.rs) · [Spine message](../crates/common/src/spine/messages.rs)
- **Index after acceptance.** On `PeerEvent::SendGossip`, Control passes the relay handle to `GossipHandler.mcache`. The mcache holds an acquired read of the existing frame, keyed by message ID. It also groups recent IDs by topic and fork for `IHAVE` announcements and supplies frame handles for `IWANT` requests. [Acceptance callback](../crates/control/src/tile.rs) · [MessageCache](../crates/gossip/src/mcache.rs) · [IWANT handling](../crates/gossip/src/control.rs)
