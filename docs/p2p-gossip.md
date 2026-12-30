# P2P networking and gossip

The Network tile owns the sockets. The Control tile hosts both `GossipHandler` and `PeerManager`. Follow a full gossip message from a remote peer through validation and back out to the mesh.

![Gossip flows from Network through Control to Beacon State and Data Columns. Relay requests return through Control to Network.](p2p-gossip.svg)

Discovery and connection events reach Control on `peer_events`. The peer manager asks Network to discover, dial or disconnect peers on `peer_control`. Inside Control, the gossip handler passes subscriptions and mesh events to the peer manager and encodes its outbound control frames. [Tile wiring](../crates/bin/src/main.rs) · [Spine queues](../crates/common/src/spine.rs) · [Peer management](../crates/peer/src/manager/mod.rs)

- **Receive.** Network puts the framed GossipSub bytes in `NetworkIngress`. Control checks the topic and fork, decompresses the Snappy payload, and detects duplicates. A new publication carries a handle to its SSZ bytes and, when available, a frame for relay. [Network ingress](../crates/network/src/p2p/streams/gossip_in.rs) · [Gossip decoding](../crates/gossip/src/message.rs)
- **Validate and relay.** Control publishes directly to a [spine queue per message kind](../crates/common/src/spine/gossip_queues.rs). All subnets and fork digests for a kind share one FIFO. Beacon State reads every kind except sidecars. Data Columns reads blocks and sidecars. An accepted message with a relay frame produces `PeerEvent::SendGossip`. Control caches the frame and selects eligible peers in the topic’s fork-specific mesh, skipping the sender. [Beacon State](../crates/beacon_state/tile/src/tile/gossip.rs) · [Data Columns](../crates/columns/src/tile.rs) · [Control](../crates/control/src/tile.rs) · [Recipient selection](../crates/peer/src/manager/promises.rs)
- **Publish locally.** A Beacon API submission such as an attestation enters Control as `BeaconApiRequest::LocalGossip`. Control injects it into the same validation path. A local publication can also reach eligible subscribers when the mesh is short. [Local submissions](../crates/control/src/tile/local_gossip.rs) · [Local injection](../crates/gossip/src/handler.rs)
- **Request data from a peer.** Beacon req/resp uses separate QUIC streams. Network broadcasts `rpc_inbound` to Control, Beacon State, Data Columns and Storage. Outbound requests and responses use `p2p_send`. [Network dispatch](../crates/network/src/tile.rs) · [Sync architecture](syncing-architecture.md)

## Scheduling and overload

Beacon State visits each subscribed queue once per pass. Blocks and payloads run first. Attestations can fill a 1,024-vote batch each pass. The tile returns to ticks and duties between passes. Each independently drained queue has a [separate TCache floor](../crates/common/src/spine/tcache/bounds.rs). A queue that used its entire budget must observe an empty read on a later pass before it can advance from an idle snapshot.

Control [samples free space](../crates/gossip/src/admission.rs) for blocks, payloads and local submissions. It spends the sampled capacity across publications, including local ones. While a local request awaits validation, the queue stays protected through its deadline. Other queues allow newer traffic to overwrite older entries under sustained overload.

Control counts fresh candidates after fast deduplication and before decompression. Each peer shares its allowance across connections and same-slot reconnects. Each topic, including each subnet, has an independent counter that resets on first use in a new wall slot. The first excess candidate costs one application score point. Further excess candidates are dropped without another penalty.

| Topic | Candidates per peer per slot |
| --- | ---: |
| Block, execution payload | 3 each |
| Data column sidecar | 8 per subnet |
| Attestation | 4 × expected votes per subnet, at least 512 |
| Aggregate and proof | 2,048 |
| Sync committee message | 256 per subnet |
| Sync contribution and proof | 128 |
| Payload attestation | 1,024 |
| Other topics | 64 each |

Beacon State and Data Columns each report the first rejection per peer and topic in a slot and skip subsequent queued messages from that sender on that topic. Control applies the invalid-delivery penalty and stops admitting more messages for that topic until the slot changes. Late feedback cannot renew a ban. Local submissions bypass peer limits and bans.

Admission drops leave the deduplication cache untouched. A message already queued when a ban takes effect has passed deduplication, so another peer's copy can still be suppressed even if the validator skips the queued message. This also applies to blocks and execution payloads.

## When a missing IWANT reply affects the peer score

Control counts advertised IDs against the peer's IHAVE budget. It requests unseen IDs only on subscribed topics it can decode and tracks each IWANT by connection generation and a monotonic Control send ID. [Network](../crates/network/src/p2p/streams/gossip_out.rs) reports when QUIC accepts the last byte of the frame. This confirms a local write. Remote delivery is still unknown.

1. **Queued.** A local send drop cancels that frame. A request without a write notification expires silently after one `iwant_followup` interval (three seconds by default).
2. **Written.** The write notification starts a fresh interval for the reply. A new or duplicate copy from any peer fulfils the ID for everyone, even before validation or before the write notification arrives. If several requests for an ID are queued, the first complete write sets its deadline. Further writes cannot extend it.
3. **Subscription ends.** Leaving a subnet or retiring a fork digest cancels only the waits for that wire topic. Other IDs in the same frame keep their deadlines.
4. **Due.** [PeerManager](../crates/peer/src/manager/promises.rs) checks how far [Control](../crates/gossip/src/handler.rs) has read through `gossip_in`. A pass that consumes all 256 frames can prove progress only through its last frame. If a timely reply could still be waiting, PeerManager allows one more interval for catch-up. It discards waits that remain uncertain. Confirmed misses add one P7 behaviour unit per connection per heartbeat, regardless of the number of missing IDs.

If `gossip_in` fills, [Network](../crates/network/src/tile.rs) preserves unread frames and reports the sender of each newly dropped frame at most once per pass. Ingress allocation stalls, evicted bodies, unreadable frames and local capacity failures before ID recognition also make outstanding requests on that connection uncertain. Control retires those requests without affecting other connections or future requests. A full relay cache still permits ID recognition. Malformed input and peer rate limits retain their own penalties.

## Inside the Network tile

Follow inbound gossip down the left side, from the peer to `gossip_in`. Follow outbound gossip up the right side, from `p2p_send` to the peer.

![Inbound and outbound gossip through the Network tile’s UDP socket, QUIC connections, stream reader and writer, TCache and Spine queues.](network-tile-gossip.svg)

- **Stream setup.** A new QUIC stream uses multistream-select to negotiate GossipSub. The negotiated stream then keeps its read and write state across frames. [Negotiation](../crates/network/src/p2p/streams/negotiate.rs) · [Stream state](../crates/network/src/p2p/streams/state.rs)
- **Inbound framing.** The reader consumes the wire length prefix and stores the stream ID followed by the encoded GossipSub body in `NetworkIngress`. When the complete body is available, `NetworkTile` publishes its handle on `gossip_in`. Control decodes the frame from that handle. [Stream reader](../crates/network/src/p2p/streams/gossip_in.rs) · [Tile dispatch](../crates/network/src/tile.rs) · [Control’s gossip handler](../crates/gossip/src/handler.rs)
- **Outbound framing.** Both contiguous and segmented frames enter the same outbound stream queue for the selected peer. The writer retains its position across partial writes. The QUIC connection produces datagrams, which the socket batches and flushes. [Peer queue](../crates/network/src/p2p/quic/peer.rs) · [Stream writer](../crates/network/src/p2p/streams/gossip_out.rs) · [QUIC polling](../crates/network/src/p2p/mod.rs) · [UDP socket](../crates/network/src/socket/mod.rs)

## Inside the gossip handler

Control uses [three separate pools](relay-pool/relay-pool.v2.md) for incoming relays, local publications and transient controls. By default these reserve 128, 112 and 16 MiB of payload capacity respectively. Local sends can borrow unused relay capacity. Control messages and segmented descriptors keep their own budget. See the [pool contract](../crates/relay_pool/README.md) for configuration, expiry and queue lifetimes.

![Decoding, two duplicate checks, SSZ storage, relay pool staging and message cache insertion after validation.](gossip-handler-caches.svg)

- **Decode.** `GossipHandler` follows the `gossip_in` handle into `NetworkIngress`, reads the stream ID, checks the protobuf field budget and decodes an `RPCView`. It handles subscriptions and control fields separately, then processes each admitted `publish` entry. [Handler dispatch](../crates/gossip/src/handler.rs)
- **Deduplicate and decompress.** The first check looks up a keyed hash of the wire topic and compressed bytes across the fast buckets. On a miss, the handler decompresses into one TCache reservation. Full column sidecars try `ControlSlot` first. Other topics and sidecars needing a fallback use `ControlProcessing`. [Publication handling](../crates/gossip/src/message.rs) · [TCache wiring](../crates/bin/src/main.rs)
- **Check the decoded content.** The canonical ID is a 20-byte truncated SHA-256 digest over the valid-Snappy domain, topic length, wire topic and SSZ bytes. Different Snappy encodings of the same content on the same topic produce the same ID. `DedupCache::insert` records the fast-hash mapping and tests the ID in the current canonical bucket. A repeat there aborts the SSZ reservation before a relay frame is written. [Message ID](../crates/common/src/gossip/hash.rs) · [DedupCache](../crates/gossip/src/dedup.rs)
- **Hand off for validation.** A new ID gets an allocation in the relay pool if space permits. The handler copies the original compressed payload into that frame. It flushes the SSZ reservation and immediately emits a typed `NewGossipMsg` with the SSZ handle and optional relay ticket. For eligible publications, it can also write a separate `IDONTWANT` frame to the control pool. [Frame construction](../crates/gossip/src/message.rs) · [Spine message](../crates/common/src/spine/messages.rs)
- **Index after acceptance.** The deciding validator returns a ticket on `PeerEvent::SendGossip`. Control moves the original allocation into `GossipHandler.mcache` without copying its contents. A rejection returns the ticket on `relay_rejected`. A parked message keeps its ticket and returns it when it is dropped. The first sweep after 60 seconds reclaims unresolved tickets. The cache groups recent IDs by topic and fork for `IHAVE` announcements and supplies tickets for mesh sends and `IWANT` responses. An expired relay never prevents validation. [Acceptance callback](../crates/control/src/tile.rs) · [MessageCache](../crates/gossip/src/mcache.rs) · [IWANT handling](../crates/gossip/src/control.rs)

## When a peer is slow

A cache eviction or replacement preserves the old frame until Network reaches the end of `p2p_send` at that pass. Network publishes progress after claiming or declining the sends in a batch. Each successful claim stays alive through the transport’s final release. A delayed send holds only its own allocation. Control can immediately reuse the space from a rejected message elsewhere in the same pool.

Network detects overwritten queue entries from their slot epochs. A skipped ticket owns no bytes. Lost IWANTs expire if no write confirmation arrives, and Control retries uncertain partial responses after 100 ms without refunding the peer’s budget. [Control publication](../crates/control/src/tile.rs) · [Network progress](../crates/network/src/tile.rs) · [Retirement](../crates/relay_pool/src/gossip.rs)
