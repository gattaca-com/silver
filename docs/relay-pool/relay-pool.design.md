# Independent lifetimes for inbound gossip relays

This historical design describes the first inbound relay experiment on Silver 558f039e. The `relay-pool` Cargo feature selected the orange paths. The default build still used ControlGossip. [Version 2](./relay-pool.v2.design.md) covers the current implementation. Paths below are relative to Silver.

## PRs
| PR | Purpose | Views |
| --- | --- | --- |
| Local change | Isolate inbound gossip relays and verify their lifetime through QUIC. No pull request opened. | L0, L1-CTL, L1-NET |

## Parts
| Id | Role | Level | Part | Kind | Status | Owner | Source | Guard |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| — | submits local gossip | L0 | Local API requests through the Beacon API tile | external | existing | — | — | — |
| Network | sends frames to peers | L0 | NetworkTile | tile | existing | spine | crates/network/src/tile.rs:359 | — |
| — | holds incoming bytes | L0 | NetworkIngress | tcache | existing | Network | crates/common/src/spine/tcache/id.rs:6 | — |
| Control | encodes outgoing frames | L0 | Controller and PeerManager | tile | existing | spine | crates/control/src/tile.rs:673 | — |
| Beacon state | validates blocks and other messages | L0 | BeaconStateTile | tile | existing | spine | crates/beacon_state/tile/src/tile.rs:1217 | — |
| — | validates column sidecars | L0 | Data columns (DataColumnsTile) | tile | existing | spine | crates/columns/src/tile.rs:726 | — |
| ControlGossip | stores local sends and controls | L0 | Existing FIFO storage | tcache | existing | Control | crates/bin/src/main.rs:156 | — |
| Relay pool | holds inbound relays | L0 | Pin8 arena with a bounded slot table | state | proposed | Control | Keep original allocation through approval, crates/bin/src/main.rs:266 | — |
| Send claim | protects bytes during delivery | L0 | One live count per peer send | state | proposed | Network | Per-peer lease, crates/network/src/p2p/mod.rs:596 | — |
| Encoder | decodes blocks and stages relays | L1 | GossipTx | subcomponent | proposed | Control | Original compressed payload, crates/gossip/src/tx.rs:33 | — |
| Pending relays | holds frames awaiting validation | L1 | Deadline index and unpublished slots | subcomponent | proposed | Control | Bounded pending lifetime, crates/gossip/src/mcache/relay.rs:23 | — |
| Verdict | resolves a pending ticket once | L1 | Terminal validation callback | subcomponent | proposed | Control | Exact verdict, crates/gossip/src/handler.rs:384 | — |
| Message cache | retains frames for later requests | L1 | Twelve rotating buckets for local and pooled frames | subcomponent | proposed | Control | Keep the staged frame for IWANT, crates/gossip/src/mcache.rs:132 | — |
| Lookup | claims a live frame | L1 | Deliveries::claim_owner | subcomponent | proposed | Network | Claim at dequeue, crates/relay_pool/src/lib.rs:335 | — |
| Peer queue | queues one send | L1 | Queued outbound gossip with a delivery lease | subcomponent | proposed | Network | Preserve per-peer timeout, crates/network/src/p2p/quic/peer.rs:336 | — |
| Stream | writes shared bytes | L1 | Silver gossip stream and Quinn | subcomponent | proposed | Network | Hold bytes through delivery, crates/network/src/p2p/streams/gossip_out.rs:102 | — |
| — | — | L1 | RelayTicket stores pool instance, serial and slot index | type | proposed | common | Non-owning identity, crates/common/src/spine/relay.rs:18 | — |
| — | — | L1 | RelayPin is the deciding validator's drop guard | type | proposed | common | Resolve discarded messages, crates/common/src/spine/relay.rs:75 | — |

## Interfaces
| From | To | Via | Carries | Variants | Status | Guard |
| --- | --- | --- | --- | --- | --- | --- |
| Local API | Control | local request | local message | BeaconApiRequest::LocalGossip | existing | — |
| Control | ControlGossip | write | — | local and control frames | existing | — |
| ControlGossip | Network | ref | — | TCacheRead | existing | — |
| Control | Relay pool | write | — | incoming relay | proposed | — |
| Relay pool | Network | ref | — | claimed bytes | proposed | — |
| Network | NetworkIngress | write | — | inbound RPC | existing | — |
| NetworkIngress | Control | ref | — | TCacheRead | existing | — |
| Network | Control | `gossip_in` | inbound reference | GossipMsgIn | existing | — |
| Control | Beacon state | `gossip_blocks` | SSZ read, ticket | NewGossipMsg with SSZ read and optional RelayFrame | proposed | — |
| Control | Data columns | `gossip_sidecars` | SSZ read, ticket | NewGossipMsg for a sidecar | proposed | — |
| Beacon state, Data columns | Control | `peer_events` | approved ticket | SendGossip | proposed | — |
| Beacon state, Data columns | Control | `relay_rejected` | declined ticket | RelayRejected | proposed | — |
| Control | Network | `p2p_send` | peer and ticket | P2pSend::Relay alongside existing variants | proposed | — |
| Network | Control | `private returns` | released allocation | bounded in-process return channel, also used by Control | proposed | — |

## Lifecycle
- Network writes each incoming RPC into NetworkIngress and gives Control the read on gossip_in. After decompression and duplicate checks, Control encodes the original compressed bytes directly in a reserved span. Control sends validation a separate SSZ read and an optional ticket.
- Free → reserved → pending. A cancelled writer returns its span. A refused reservation leaves the message eligible for validation with no relay. Rejection and expiry release pending capacity directly on Control.
- The deciding validator either forwards the ticket once, disarms its guard during a park, or posts a negative verdict on guard drop. A later replay creates a fresh guard. A non-deciding observer never votes. An abandoned park or a lost verdict costs capacity until Control sweeps the pending deadline.
- Pending → approved creates a unique cache owner. Only the first terminal action for this ticket succeeds. An early or duplicate decision cannot approve a different generation. Control retains the exact encoded allocation through immediate sends and later IWANT replies.
- A queued peer and ticket own no bytes. Network checks the peer, increments an open slot count, then checks the full identity under the count. A stale claim drops the temporary count. A valid peer gets a delivery lease. Queue eviction reports the evicted variant and releases only its own claim.
- Rotation → closed to new claims. Quinn can still own the leased bytes after it writes the stream. Once the cache and all sends release their owners, the last drop transfers the span to the return channel. Control drains on its next pass or allocation. It can reuse the slot only after this transfer.

## Facts
The inventory combines before and after scans with a manual check of the generated queue calls. These sites resolve the paths in the diagrams.
- crates/common/src/spine.rs:31-85 and crates/common/src/spine/gossip_queues.rs:23-67 define the queue families and the generated producer and consumer dispatch. crates/gossip/src/handler.rs:430-465 drains rejections and decodes inbound frames. crates/control/src/tile.rs:501 publishes validation messages.
- crates/beacon_state/tile/src/tile/gossip.rs:2598 and crates/columns/src/tile.rs:728 forward eligible decisions. crates/common/src/spine/relay.rs:110-140 handles deferral, forwarding and best-effort negatives. Pending aggregates trigger a block request only for the third distinct reporter. The earlier reports still park.
- crates/control/src/tile.rs:869-876 approves before mesh selection. crates/peer/src/manager/promises.rs:193 and :414 route IWANT and normal sends. crates/network/src/tile.rs:359 consumes one send per peer.
- crates/relay_pool/src/lib.rs:228-256 publishes with Release and claims with Acquire. The last count uses Release and an Acquire fence before moving the allocation. The publication keeps its slot table alive. crates/relay_pool/src/returns.rs:24-32 posts once per outstanding descriptor.
- crates/relay_pool/src/direct.rs:239-265 tracks up to eight holes inline, promotes to ordered indexes, and coalesces adjacent ranges. The allocation charge rounds up to 128 bytes. Neither a leaked owner nor fragmented free space is cured by a deadline on pending validations.
- crates/control/src/tile/tests/relay.rs and crates/network/src/p2p/quic/peer.rs exercise negative callbacks, replay, stale tickets, fanout, IWANT, eviction and a real Quinn transfer.

## Not drawn
- L0 shows the two outbound stores. The reverse direction starts at a peer and uses NetworkIngress. Other consumers of SSZ and the unrelated RPC queues are outside this path.
- L1-CTL uses gossip_blocks for the example. Other topics have distinct queues. Columns decides sidecar relays, Beacon state decides the rest. The cache also serves local ring frames and periodic advertisements.
- L1-NET shows the send lifetime. Final release may run on either tile. This private return channel is independent of the best-effort relay_rejected Spine queue.

## Decisions
- User direction was to retain the original allocation through approval. This begins at Control's encoded relay, after Network ingress. Silver still decodes SSZ for validation.
- The build flag, 32,768 slots and the 60-second fallback are implementation choices. The initial 24,576-slot test ran out of slots on 26,000 simultaneous tiny frames. The new pool adds the configured outgoing ring size plus metadata to the existing ring. A matching Spine schema is required on restart.
- A callback may arrive before the deadline sweep. The first terminal operation succeeds. No later timeout can close an approved frame. The reliable channel is sized for one return per descriptor, with no reuse before drain.

## Open questions
- Production refusal rates, time spent parked, extra resident memory and tail latency under real peer delays remain unmeasured. This change leaves the feature disabled by default.
