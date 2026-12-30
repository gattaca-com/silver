# Independent storage for outgoing gossip

This inventory describes unshipped changes in the Silver checkout relative to commit `558f039e`. This checkout uses the pools in every build. Paths below are relative to Silver.

In the diagrams, orange marks changes and overrides the normal green write and blue reference colours. Arrows into an arena are writes, and dotted arrows out are claims on the referenced bytes. Of the Spine queues shown, only `relay_rejected` is new. Existing queues carry new payloads where marked. The shared progress cursor, gap flag and private return channels are process-local.

## PRs
| PR | Purpose | Views |
| --- | --- | --- |
| Local change | Replace ControlGossip for all outgoing gossip and preserve queued sends through cache rotation. | L0, L1-CTL, L1-NET |

## Parts
| Id | Role | Level | Part | Kind | Status | Owner | Source | Guard |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| — | submits local gossip | L0 | Local API requests through the Beacon API tile | external | existing | — | — | — |
| Network | sends frames to peers | L0 | NetworkTile | tile | existing | spine | crates/network/src/tile.rs | — |
| — | holds incoming bytes | L0 | NetworkIngress | tcache | existing | Network | crates/common/src/spine/tcache/id.rs | — |
| Control | encodes outgoing frames | L0 | Controller and PeerManager | tile | existing | spine | crates/control/src/tile.rs | — |
| Beacon state | validates blocks and other messages | L0 | BeaconStateTile | tile | existing | spine | crates/beacon_state/tile/src/tile.rs | — |
| — | validates column sidecars | L0 | Data columns (DataColumnsTile) | tile | existing | spine | crates/columns/src/tile.rs | — |
| ControlGossip | held outgoing frames | L0 | Existing FIFO storage | tcache | removed | Control | Replace outgoing ring, baseline crates/bin/src/main.rs | — |
| Relay pool | holds inbound relays | L0 | Inbound arena and slot table | state | proposed | Control | Keep the original allocation through approval, crates/relay_pool/src/gossip.rs | — |
| Local pool | protects local publications | L0 | Local arena and slot table | state | proposed | Control | Isolate local traffic, crates/relay_pool/src/gossip.rs | — |
| Control pool | stores controls and descriptors | L0 | Transient arena and slot table | state | proposed | Control | Keep control traffic independent, crates/relay_pool/src/gossip.rs | — |
| Send claim | protects bytes during delivery | L0 | One live count per peer send | state | proposed | Network | Preserve existing sends, crates/network/src/p2p/mod.rs | — |
| Encoder | decodes blocks and stages relays | L1 | GossipTx | subcomponent | proposed | Control | Reuse the compressed payload, crates/gossip/src/tx.rs | — |
| Pending relays | holds frames awaiting validation | L1 | Staged relay and local allocations, oldest first | subcomponent | proposed | Control | Bound pending lifetime, crates/relay_pool/src/gossip.rs | — |
| Verdict | resolves a pending ticket once | L1 | Terminal validation callback | subcomponent | proposed | Control | Accept one decision, crates/gossip/src/handler.rs | — |
| Message cache | retains frames for later requests | L1 | Twelve rotating buckets of approved frames | subcomponent | proposed | Control | Keep the staged frame for IWANT, crates/gossip/src/mcache.rs | — |
| Transient frames | skips the message cache | L1 | Uncached controls and segmented descriptors | subcomponent | proposed | Control | Send without validation, crates/relay_pool/src/gossip.rs | — |
| Queued owners | protects outstanding tickets | L1 | Retired owners with the queue end of the pass that retired them | state | proposed | Control | Preserve queued access, crates/relay_pool/src/gossip.rs | — |
| Lookup | claims a live frame | L1 | GossipDeliveries and Deliveries::claim_owner | subcomponent | proposed | Network | Check identity under a claim, crates/relay_pool/src/lib.rs | — |
| Final release | returns the allocation | L1 | Last owner release can also run on Control | subcomponent | proposed | Network | Return a published allocation exactly once, crates/relay_pool/src/returns.rs | — |
| Queue progress | reports processed sends | L1 | One Network consumer cursor and a gap flag | subcomponent | proposed | Network | Report after handling sends, crates/network/src/tile.rs | — |
| Peer queue | queues one send | L1 | Queued outbound gossip with a delivery lease | subcomponent | proposed | Network | Keep individual deadlines, crates/network/src/p2p/quic/leased.rs | — |
| Stream | writes shared bytes | L1 | Silver gossip stream and Quinn | subcomponent | proposed | Network | Hold bytes through delivery, crates/network/src/p2p/streams/gossip_out.rs | — |
| — | — | L1 | RelayTicket stores pool instance, serial and slot index | type | proposed | common | Non-owning identity, crates/common/src/spine/relay.rs | — |
| — | — | L1 | RelayPin is the deciding validator's drop guard | type | proposed | common | Resolve discarded messages, crates/common/src/spine/relay.rs | — |
| RelayFrame | identifies a frame and send | L1 | Ticket and independent transient send ID | type | proposed | common | Track requests across reuse, crates/common/src/spine/relay.rs | — |
| ControlSlot | holds partial column data | L0 | Shared source for segmented responses | tcache | existing | Control | crates/common/src/spine/tcache/cache_frame.rs | — |

## Interfaces
| From | To | Via | Carries | Variants | Status | Guard |
| --- | --- | --- | --- | --- | --- | --- |
| Local API | Control | local request | local message | BeaconApiRequest::LocalGossip | existing | — |
| Control | ControlGossip | write | — | local and control frames | removed | — |
| ControlGossip | Network | ref | — | TCacheRead | removed | — |
| Control | Relay pool | write | — | incoming relay or local overflow | proposed | — |
| Relay pool | Network | ref | — | claimed bytes | proposed | — |
| Control | Local pool | write | — | local message | proposed | — |
| Local pool | Network | ref | — | claimed bytes | proposed | — |
| Control | Control pool | write | — | control or segmented descriptor | proposed | — |
| Control pool | Network | ref | — | claimed bytes | proposed | — |
| ControlSlot | Network | ref | — | pinned source ranges | existing | — |
| Network | NetworkIngress | write | — | inbound RPC | existing | — |
| NetworkIngress | Control | ref | — | TCacheRead | existing | — |
| Network | Control | `gossip_in` | inbound reference | GossipMsgIn | existing | — |
| Control | Beacon state | `gossip_blocks` | SSZ, optional ticket | NewGossipMsg with SSZ read and optional RelayFrame | proposed | — |
| Control | Data columns | `gossip_sidecars` | SSZ, optional ticket | NewGossipMsg for a sidecar | proposed | — |
| Beacon state, Data columns | Control | `peer_events` | approved ticket | SendGossip | proposed | — |
| Beacon state, Data columns | Control | `relay_rejected` | declined ticket | RelayRejected | proposed | — |
| Control | Network | `p2p_send` | peer and ticket | P2pSend::Gossip or P2pSend::SegmentedGossip | proposed | — |
| Network | Control | `peer_events` | request written | P2pIWantWritten with peer and send ID | existing | — |
| Network | Control | shared progress | end and gap | atomic cursor and loss signal | proposed | — |
| Network | Control | `private returns` | released allocation | one bounded in-process return channel per arena, also used by Control | proposed | — |

## Replaces
| Removed | Replacement | Effect |
| --- | --- | --- |
| ControlGossip | Relay pool, Local pool and Control pool | Independent lifetimes replace the shared outgoing ring. |
| Control writes ControlGossip | GossipWriter stages or publishes one allocation. | Rejection makes a pending span reusable immediately. |
| Network reads ControlGossip | Network claims an open ticket for each peer. | Retirement closes new claims and preserves existing sends. |

## Ownership

| Item | Held by | Effect |
| --- | --- | --- |
| Ticket | Validators, Spine messages and Control | Identifies one pool, slot and reservation generation. Copying a ticket gives no ownership. |
| Pending allocation | Control | Holds an unpublished frame until one approval, rejection or expiry. Network cannot claim it. |
| Published owner | Control | Keeps the frame open for lookup. It starts in the message cache or, for transient frames, with the queued owners. |
| Send claim | Network and the transport | Keeps one peer’s bytes alive even after Control closes lookup. Slices share the claim until the final reference drops. |
| Send ID | Control and Network | A monotonic number for each control or segmented frame. The peer and ID identify a request. Topic payloads use zero. |
| Queue position | Control and Network | Flux assigns a position per recipient. Control reads the end of the queue once per pass. Network reports the first position it still needs to handle. |

## Lifecycle
1. Network writes incoming data into NetworkIngress. Control receives a read on `gossip_in`, decompresses the message into separate SSZ storage and checks duplicates. It encodes the compressed payload into an inbound allocation when available. A full relay pool still permits SSZ validation. Without a ticket, the validator has no relay decision to return and Silver cannot forward the frame.
2. A local API submission checks validation capacity and reserves local storage first, borrowing from inbound only if the local reservation fails. Failure rolls back any new duplicate marker. Failure to flush the SSZ also rejects the staged ticket. An already validated local column enters the message cache immediately. API validation success gives no guarantee of remote delivery.
3. Pending allocations have a 60-second deadline on Control's clock, independent of the API timeout. Only the deciding validator takes a guard. It forwards approval once. The guard stays with a parked message, so eviction or expiry of that message also posts a rejection. Observers never vote. Control releases pending bytes on rejection or a deadline sweep. After the first terminal action, a duplicate or late verdict has no effect.
4. Approval gives the cache a unique owner of the same encoded bytes. A later request for the same message, called IWANT, can reuse that allocation. Twelve buckets rotate at 700 ms intervals. Rotation or replacement ends cache access and moves the old owner to the queued owners. Control publishes transient controls and segmented descriptors immediately and places their owners directly with the queued owners.
5. For each recipient, Control enqueues a ticket on `p2p_send`. No send of a retired frame can follow the pass that retired it.
6. At pass end, Control records the end of `p2p_send` with every frame retired in that pass. Queue ends only grow, so these owners wait in one FIFO. For example, a frame retired in a pass that ends at 48 waits for progress of 48. It can wait for unrelated sends of the same pass. An unsent frame closes at once if Network has already reached the end.
7. Network declines unknown peers and stale tickets. For each valid peer, Network takes an independent claim on an open slot. It checks the full ticket under that claim before reading the payload. A segmented send has a pooled descriptor with framing bytes and ranges in ControlSlot. ControlSlot stores retained column data. Network rejects an expired descriptor before lookup. After validation and budget checks, it pins the source ranges. Later expiry cannot revoke those pins.
8. Network advances its shared cursor after processing a batch of claims or refusals. On confirmed overrun, Network resynchronizes, advances past overwritten entries and raises a gap flag even if no later gossip arrives. Neither progress nor a gap confirms a successful write. Control checks the cursor again on subsequent passes, including idle passes. Once progress reaches a frame’s recorded queue end, Control can drop its retired owner and close new lookups. A stalled Network can delay retirement and fill a pool.
9. A gap leaves outstanding IWANT requests intact. Surviving requests and writes whose confirmations were already in flight still match by peer and send ID. Network emits `P2pIWantWritten` after the final request byte enters the stream. Unconfirmed requests expire normally without a peer penalty. Control retries uncertain partial column sends after 100 ms using the latest remote requirements. The original sends stay charged against quota.
10. A peer queue eviction releases that send’s claim immediately. For a submitted send, the delivery lease follows the bytes through Quinn, Silver’s QUIC transport. The ten-second delivery deadline rounds up to the next one-second tick. Expiry triggers disconnection. Quinn may still hold references until acknowledgement or teardown. The final owner can be Control closing lookup or Network releasing the last claim. Only that owner posts the allocation to its pool’s private channel, which Control drains before reuse.

## Facts
- `crates/bin/src/main.rs` passes the `GossipDeliveries` of the single `GossipWriter` to `P2p::new`. `crates/common/src/spine/relay.rs` defines the ticket: pool instance, slot index and increasing reservation serial. A slot index alone can refer to a later frame.
- `GossipWriter` gives each transient frame a separate monotonic send ID, shared across its recipients. Topic frames use zero. IWANT tracking and partial response ranges use send IDs. Queue progress uses a third number, the position on `p2p_send`.
- `crates/gossip/src/handler.rs` handles validated locals, API submissions, approval, rotation, rejection and expiry. Columns decides on sidecars and Beacon state decides on other relays.
- `Controller` passes the producer count of `p2p_send` to `GossipWriter::finish_pass` after its last enqueue.
- `NetworkTile` obtains an exact position from the consumed slot and epoch, or resynchronizes after a gap, then publishes completion. An empty poll or the producer count alone cannot prove completion.
- `crates/network/src/p2p/streams/gossip_out.rs` emits the write event. `crates/peer/src/manager/promises.rs` handles confirmation and expiry. `crates/control/src/partial_exchange.rs` schedules conservative retries.
- `crates/common/src/spine/tcache/cache_frame.rs` validates pooled descriptors. `crates/network/src/p2p/quic/gossip_frame.rs` enforces frame, byte, owner and peer limits and leases the acquired ranges. The source bytes stay in ControlSlot.
- `crates/relay_pool/src/lib.rs` implements publication, claims and final release. The return channel holds one return per descriptor. Rejection of a pending frame bypasses this channel.
- `Controller` reports occupancy and refusals in the `control` counters, see [Telemetry counters](../telemetry-counters.md).

## Not drawn
- L0 omits the NetworkIngress and SSZ storage paths, separate from all three outgoing pools. The reverse arrow carries a reference to incoming gossip independently of outbound delivery. Storage can also publish unrelated RPCs on p2p_send.
- L1-CTL follows one inbound block. Other validation queues and the local paths follow steps 2 and 3. Control can also send transient frames without validation or caching.
- L1-NET shows a peer send. Progress is shared atomic state. The return arrow follows a final peer release. Control can also post to the same channel if it drops the last owner. Segmented sends additionally pin the ControlSlot ranges listed in the descriptor.

## Decisions
- Version 2 implements the request to remove ControlGossip entirely and keep the original relay allocation through approval. Original means the encoded frame in Control. Network ingress and decoded SSZ remain separate. Network also writes its own stream announcement directly. The three pools cover the outgoing gossip frames that Control supplies.
- The implementation allocates twice `gossip_pool_budget_size` in payload space plus metadata. The default is set in crates/config/src/lib.rs. The old `outgoing_gossip_tcache_size` config key remains an alias. The minimum is 1,024 bytes per budget. At the default 128 MiB, inbound gets 128 MiB and local and controls get 112 and 16 MiB respectively. Controls receive one eighth rounded down to 128 bytes. Local gets the remainder of the second budget. Only local may borrow from inbound.
- Each descriptor can wait for retirement only once. The list of owners retiring this pass and the queue of owners waiting on Network reserve space for all descriptors across all pools. The inbound pool budgets 32,768 descriptors plus one slot of votes, based on the checkpoint validator count. Local and control pools each allow up to 16,384 descriptors. Each pool limits descriptors to one per 128 bytes of capacity. A full table, insufficient bytes or a lack of contiguous space can each cause refusal. The split and limits are implementation choices.
- The queue and all three lookup tables share one lifetime and one Network consumer. Recreate them together on restart. Old tickets cannot move to another pool. Matching Spine schemas are required across participants.

## Open questions
- Production refusal rates, fragmentation, extra resident memory, queue lag and delivery latency under real peer delays remain unmeasured.

## Versions
| v | Change | Why |
| --- | --- | --- |
| 1 | Add an optional pool for inbound gossip alongside ControlGossip. | A slow relay pinned the ring even after newer arrivals were rejected. |
| 2 | Replace the outgoing ring with three pools and protect queued sends through Network processing. | Local traffic and controls need reserved space, and cache eviction can precede a queued peer's lookup. |
