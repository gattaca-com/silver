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
| Network | sends frames to peers | L0 | NetworkTile | tile | existing | spine | crates/network/src/tile.rs:134 | — |
| — | holds incoming bytes | L0 | NetworkIngress | tcache | existing | Network | crates/common/src/spine/tcache/id.rs:6 | — |
| Control | encodes outgoing frames | L0 | Controller and PeerManager | tile | existing | spine | crates/control/src/tile.rs:56 | — |
| Beacon state | validates blocks and other messages | L0 | BeaconStateTile | tile | existing | spine | crates/beacon_state/tile/src/tile.rs:230 | — |
| — | validates column sidecars | L0 | Data columns (DataColumnsTile) | tile | existing | spine | crates/columns/src/tile.rs:65 | — |
| ControlGossip | held outgoing frames | L0 | Existing FIFO storage | tcache | removed | Control | Replace outgoing ring, baseline crates/bin/src/main.rs:156 | — |
| Relay pool | holds inbound relays | L0 | Inbound arena and slot table | state | proposed | Control | Keep the original allocation through approval, crates/relay_pool/src/gossip.rs:86 | — |
| Local pool | protects local publications | L0 | Local arena and slot table | state | proposed | Control | Isolate local traffic, crates/relay_pool/src/gossip.rs:137 | — |
| Control pool | stores controls and descriptors | L0 | Transient arena and slot table | state | proposed | Control | Keep control traffic independent, crates/relay_pool/src/gossip.rs:176 | — |
| Send claim | protects bytes during delivery | L0 | One live count per peer send | state | proposed | Network | Preserve existing sends, crates/network/src/p2p/mod.rs:605 | — |
| Encoder | decodes blocks and stages relays | L1 | GossipTx | subcomponent | proposed | Control | Reuse the compressed payload, crates/gossip/src/tx.rs:45 | — |
| Pending relays | holds frames awaiting validation | L1 | Deadlines on pending relay and local allocations | subcomponent | proposed | Control | Bound pending lifetime, crates/relay_pool/src/gossip.rs:170 | — |
| Verdict | resolves a pending ticket once | L1 | Terminal validation callback | subcomponent | proposed | Control | Accept one decision, crates/gossip/src/handler.rs:387 | — |
| Message cache | retains frames for later requests | L1 | Twelve rotating buckets of approved frames | subcomponent | proposed | Control | Keep the staged frame for IWANT, crates/gossip/src/mcache.rs:32 | — |
| Transient frames | skips the message cache | L1 | Uncached controls and segmented descriptors | subcomponent | proposed | Control | Send without validation, crates/relay_pool/src/gossip.rs:185 | — |
| Queued owners | protects outstanding tickets | L1 | One retained owner per frame, ordered by its last queued recipient | state | proposed | Control | Preserve queued access, crates/relay_pool/src/gossip.rs:228 | — |
| Lookup | claims a live frame | L1 | GossipDeliveries and Deliveries::claim_owner | subcomponent | proposed | Network | Check identity under a claim, crates/relay_pool/src/lib.rs:301 | — |
| Final release | returns the allocation | L1 | Last owner release can also run on Control | subcomponent | proposed | Network | Return a published allocation exactly once, crates/relay_pool/src/returns.rs:24 | — |
| Queue progress | reports processed sends | L1 | One Network consumer cursor and a gap flag | subcomponent | proposed | Network | Report after handling sends, crates/network/src/tile.rs:522 | — |
| Peer queue | queues one send | L1 | Queued outbound gossip with a delivery lease | subcomponent | proposed | Network | Keep individual deadlines, crates/network/src/p2p/quic/leased.rs:14 | — |
| Stream | writes shared bytes | L1 | Silver gossip stream and Quinn | subcomponent | proposed | Network | Hold bytes through delivery, crates/network/src/p2p/streams/gossip_out.rs:60 | — |
| — | — | L1 | RelayTicket stores pool instance, serial and slot index | type | proposed | common | Non-owning identity, crates/common/src/spine/relay.rs:16 | — |
| — | — | L1 | RelayPin is the deciding validator's drop guard | type | proposed | common | Resolve discarded messages, crates/common/src/spine/relay.rs:63 | — |
| RelayFrame | identifies a frame and send | L1 | Ticket and independent transient send ID | type | proposed | common | Track requests across reuse, crates/common/src/spine/relay.rs:34 | — |
| ControlSlot | holds partial column data | L0 | Shared source for segmented responses | tcache | existing | Control | crates/common/src/spine/tcache/cache_frame.rs:263 | — |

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
| Queue position | Control and Network | Flux assigns a position per recipient. Network reports the first position it still needs to handle. |

## Lifecycle
1. Network writes incoming data into NetworkIngress. Control receives a read on `gossip_in`, decompresses the message into separate SSZ storage and checks duplicates. It encodes the compressed payload into an inbound allocation when available. A full relay pool still permits SSZ validation. Without a ticket, the validator has no relay decision to return and Silver cannot forward the frame.
2. A local API submission checks validation capacity and reserves local storage first, borrowing from inbound only if the local reservation fails. Failure rolls back any new duplicate marker. Failure to flush the SSZ also rejects the staged ticket. An already validated local column enters the message cache immediately. API validation success gives no guarantee of remote delivery.
3. Pending allocations have a 60-second deadline on Control's clock, independent of the API timeout. Only the deciding validator takes a guard. It forwards approval once, defers while parked or posts a rejection on guard drop. Observers never vote. Control releases pending bytes on rejection or a deadline sweep. After the first terminal action, a duplicate or late verdict has no effect.
4. Approval gives the cache a unique owner of the same encoded bytes. A later request for the same message, called IWANT, can reuse that allocation. Twelve buckets rotate at 700 ms intervals. Rotation or replacement ends cache access and moves the old owner to the queued owners. Control publishes transient controls and segmented descriptors immediately and places their owners directly with the queued owners.
5. For each recipient, Control enqueues a ticket on `p2p_send` and records the position Flux returned plus one. The largest of these values follows the frame across repeated sends and later IWANT replies. Control checks the ticket generation when updating that position. New sends for unrelated frames cannot extend the wait.
6. At pass end, Control checks Network’s progress for each retiring frame. It closes lookup immediately for unsent frames and frames that Network has already processed. Others wait in order of their last send position, independent of their eviction order. For example, a frame at positions 40 and 47 waits for progress of 48. An unrelated RPC at position 48 cannot hold it up.
7. Network declines unknown peers and stale tickets. For each valid peer, Network takes an independent claim on an open slot. It checks the full ticket under that claim before reading the payload. A segmented send has a pooled descriptor with framing bytes and ranges in ControlSlot. ControlSlot stores retained column data. Network rejects an expired descriptor before lookup. After validation and budget checks, it pins the source ranges. Later expiry cannot revoke those pins.
8. Network advances its shared cursor after processing a batch of claims or refusals. On confirmed overrun, Network resynchronizes, advances past overwritten entries and raises a gap flag even if no later gossip arrives. Neither progress nor a gap confirms a successful write. Control checks the cursor again on subsequent passes, including idle passes. Once progress reaches a frame’s recorded end, Control can drop its retired owner and close new lookups. A stalled Network can delay retirement and fill a pool.
9. A gap leaves outstanding IWANT requests intact. Surviving requests and writes whose confirmations were already in flight still match by peer and send ID. Network emits `P2pIWantWritten` after the final request byte enters the stream. Unconfirmed requests expire normally without a peer penalty. Control retries uncertain partial column sends after 100 ms using the latest remote requirements. The original sends stay charged against quota.
10. A peer queue eviction releases that send’s claim immediately. For a submitted send, the delivery lease follows the bytes through Quinn, Silver’s QUIC transport. The ten-second delivery deadline rounds up to the next one-second tick. Expiry triggers disconnection. Quinn may still hold references until acknowledgement or teardown. The final owner can be Control closing lookup or Network releasing the last claim. Only that owner posts the allocation to its pool’s private channel, which Control drains before reuse.

## Facts
The source scan and manual checks cover generated queue dispatch, pool calls and callbacks that the extractor could not resolve.
- crates/bin/src/main.rs:262 connects a single GossipWriter with Network's matching GossipDeliveries. crates/common/src/spine.rs:31 and crates/common/src/spine/gossip_queues.rs define gossip and validation queues. crates/common/src/spine/relay.rs:16 records the pool instance, slot index and monotonically increasing reservation serial. The serial identifies the generation within a pool. A slot index alone can refer to a later frame.
- crates/common/src/spine/relay.rs:34 and crates/relay_pool/src/gossip.rs:185 give each transient frame a separate monotonic send ID, shared across its recipients. Topic frames use zero. IWANT write and drop tracking and partial response ranges use send IDs. Queue progress uses a third number, the position on p2p_send.
- crates/gossip/src/handler.rs:212 handles validated locals. The API path at line 260 dispatches validation. Lines 387 and 427 handle approval, replacement, rotation, rejection and expiry. crates/gossip/src/tx.rs:54 sets the deadline. Columns decides on sidecars and Beacon state decides on other relays.
- crates/control/src/tile.rs:1134 records each recipient’s actual Flux position. Line 1091 calls `finish_pass(0)`. The zero selects exact recorded positions. The writer also accepts a conservative upper bound for callers that lack these positions.
- crates/relay_pool/src/gossip.rs:216 records each send and checks the generation. Lines 228, 241 and 269 retire the owner, check for early completion and drain completed handoffs.
- crates/network/src/tile.rs:409 obtains an exact position from the consumed slot and epoch or resynchronizes after a gap. Line 522 publishes completion. crates/control/src/tile.rs:698 handles loss. An empty poll or the producer count alone cannot prove completion.
- crates/network/src/p2p/streams/gossip_out.rs:104 emits the write event. crates/peer/src/manager/promises.rs:148 and line 491 handle confirmation and expiry. crates/control/src/partial_exchange.rs:335 schedules conservative retries, and line 34 sets the backoff.
- crates/common/src/spine/tcache/cache_frame.rs:210 validates pooled descriptors. The descriptor owns framing bytes and identifies ControlSlot ranges. crates/network/src/p2p/quic/gossip_frame.rs:84 enforces frame, byte, owner and peer limits and leases the acquired ranges. The source bytes stay in ControlSlot.
- crates/relay_pool/src/lib.rs:194 publishes a slot. Lines 270, 301 and 346 implement last release, claim and retirement. crates/relay_pool/src/returns.rs:17 sizes the return channel for one return per descriptor. Ordinary pending rejection bypasses this channel.
- crates/relay_pool/tests/gossip.rs:4 covers the final recipient, unsent frames, reuse and stale position updates. Its second test checks all three capacity limits and local borrowing. crates/gossip/src/mcache.rs:186 exercises ownership across rotation and queue completion. crates/network/src/p2p/streams/gossip_out.rs:221 checks blocked sends and the IWANT write signal.

## Not drawn
- L0 omits the NetworkIngress and SSZ storage paths, separate from all three outgoing pools. The reverse arrow carries a reference to incoming gossip independently of outbound delivery. Storage can also publish unrelated RPCs on p2p_send.
- L1-CTL follows one inbound block. Other validation queues and the local paths follow steps 2 and 3. Control can also send transient frames without validation or caching.
- L1-NET shows a peer send. Progress is shared atomic state. The return arrow follows a final peer release. Control can also post to the same channel if it drops the last owner. Segmented sends additionally pin the ControlSlot ranges listed in the descriptor.

## Decisions
- Version 2 implements the request to remove ControlGossip entirely and keep the original relay allocation through approval. Original means the encoded frame in Control. Network ingress and decoded SSZ remain separate. Network also writes its own stream announcement directly. The three pools cover the outgoing gossip frames that Control supplies.
- The implementation allocates twice `gossip_pool_size` in payload space plus metadata. The default is set in crates/config/src/lib.rs:211. The old `outgoing_gossip_tcache_size` config key remains an alias. The minimum is 1,024 bytes per budget. At the default 128 MiB, inbound gets 128 MiB and local and controls get 112 and 16 MiB respectively. Controls receive one eighth rounded down to 128 bytes. Local gets the remainder of the second budget. Only local may borrow from inbound.
- Each descriptor can wait for retirement only once. A fixed table records the latest send per descriptor. The list of owners retiring this pass and the min-heap of owners waiting on Network reserve space for all descriptors across all pools. The inbound pool budgets 32,768 descriptors plus one slot of votes, based on the checkpoint validator count. Local and control pools each allow up to 16,384 descriptors. Each pool limits descriptors to one per 128 bytes of capacity. A full table, insufficient bytes or a lack of contiguous space can each cause refusal. The split and limits are implementation choices.
- The queue and all three lookup tables share one lifetime and one Network consumer. Recreate them together on restart. Old tickets cannot move to another pool. Matching Spine schemas are required across participants.

## Open questions
- Production refusal rates, fragmentation, extra resident memory, queue lag and delivery latency under real peer delays remain unmeasured.

## Versions
| v | Change | Why |
| --- | --- | --- |
| 1 | Add an optional pool for inbound gossip alongside ControlGossip. | A slow relay pinned the ring even after newer arrivals were rejected. |
| 2 | Replace the outgoing ring with three pools and protect queued sends through Network processing. | Local traffic and controls need reserved space, and cache eviction can precede a queued peer's lookup. |
