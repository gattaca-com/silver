# Silver · Independent storage for outgoing gossip

This unshipped change replaces the outgoing gossip ring used in Silver at commit `558f039e`. The [design inventory](./relay-pool.v2.design.md) records the source locations, ownership rules and limits.

Orange marks changes, overriding the usual green for writes and blue for reads. Solid arrows into a pool show writes. Dotted arrows out show claims on stored bytes. Only `relay_rejected` is a new Spine queue. Orange on an existing queue marks a change to what it carries. The shared cursor and private returns stay inside this process.

## Goals

| Goal | Problem | Decision |
| --- | --- | --- |
| **1 · Availability** | In a test, one slow peer kept a send alive at the start of the outgoing ring. Silver rejected newer messages but could not reuse the space behind that send. The ring filled and a local publish failed. | Control replaces the ring with three pools so it can free rejected messages independently and protect capacity for local publications and controls. |

<details open>
<summary><strong>L0 · SYSTEM · three pools for outgoing gossip</strong></summary>

| Problem | Decision |
| --- | --- |
| One slow send in the `ControlGossip` ring could block local publications and even small subscription requests. | Separate pools for incoming relays, local publications and control messages replace `ControlGossip` in every build of this checkout. |
| Incoming traffic could consume a shared pool before a local block arrives. | Local publications may borrow unused relay space, while incoming traffic can use only the relay pool. |
| When Silver sends a block to eight peers, each delivery can finish at a different time. | All eight peers share one encoded payload. Control queues a `RelayFrame` per peer with the same ticket. Each ticket identifies the bytes without owning them. |

**Expected outcome for goal 1**

A full relay pool leaves local and control capacity intact, although any pool can run out of slots or contiguous space.

![Control writes each frame into one of three pools and queues a ticket per peer. Network claims its bytes. The reverse arrow carries independent incoming messages.](./relay-pool.v2.L0.svg)

[Open L0 at full size](./relay-pool.v2.L0.svg)

| Part | Responsibility |
| --- | --- |
| **Control** | The default setting allocates two 128 MiB budgets, totalling 256 MiB of payload storage plus metadata. Opens in L1 · CONTROL. |
| **Relay pool** | Incoming relays get 128 MiB by default. Silver budgets 32,768 descriptors plus one slot of votes, based on the checkpoint validator count. |
| **Local pool** | Local publications get seven eighths of the second budget, normally 112 MiB, and up to 16,384 slots. |
| **Control pool** | Subscriptions, requests and segmented descriptors get the remaining eighth, normally 16 MiB, and up to 16,384 slots. |
| **Network** | Network claims bytes per peer while Control’s owner keeps lookup open, and existing claims stay valid after it closes. Opens in L1 · NETWORK. |

</details>

<details open>
<summary><strong>L1 · CONTROL · validation, eviction and queued sends</strong></summary>

| Problem | Decision |
| --- | --- |
| A full relay pool could keep a valid incoming block from reaching validation. | Beacon state still validates the decoded SSZ block, but Silver cannot relay that block without a ticket. |
| A parked block or lost verdict could occupy a slot indefinitely. | Control frees pending bytes on rejection or at the first sweep after 60 seconds and ignores later verdicts. |
| Another peer may request the same block after the first send finishes. | Approval keeps the original encoded bytes in the message cache for about eight seconds to answer later requests (IWANT). |
| A ticket could be waiting in the queue when its frame leaves the cache. | Control retains evicted frames and uncached controls until Network reaches the end of the send queue at the pass that retired them. |

**Expected outcome for goal 1**

At the end of each pass, Control closes new claims on transient controls and evicted frames that Network has passed. Frames awaiting validation keep their own deadline.

![Beacon state validates the decoded block even without a ticket. Evicted frames and uncached controls keep an owner until Network passes the queue end of their retiring pass.](./relay-pool.v2.L1-CTL.svg)

[Open L1-CTL at full size](./relay-pool.v2.L1-CTL.svg)

This view expands **Control** in L0 · SYSTEM.

| Part | Responsibility |
| --- | --- |
| **Encoder** | Control receives a block on `gossip_in` and includes a ticket only when it can store the encoded frame. |
| **Beacon state** | Beacon state decides block relays, Columns decides sidecars and observers of the decoded data send no verdict. |
| **Verdict** | Validators send approvals on `peer_events` and best-effort rejections on `relay_rejected` only when they have a ticket. |
| **Pending relays** | A parked message keeps its ticket guard. Dropping the message rejects the ticket, and the deadline still applies. |
| **Message cache** | Local submissions enter after validation, and already validated local columns enter immediately. |
| **Transient frames** | Control numbers requests, other controls and segmented responses with one monotonic send counter, while topic frames use zero. |
| **Network** | With recipients queued at positions 40 and 47 in a pass that ends at 48, progress of 48 covers both sends. |
| **Queued owners** | Control records the queue end once per pass for the frames it retired and compares it with Network’s published progress. |

</details>

<details open>
<summary><strong>L1 · NETWORK · queue progress and final release</strong></summary>

| Problem | Decision |
| --- | --- |
| A delayed ticket may name a slot that now holds another frame. | Network claims an open slot and checks the ticket’s pool instance, slot index and generation number before reading bytes. |
| An empty queue can hide an unfinished lookup. | Network reports progress only after handling each send in the batch, so Control can close retired frames to new claims. |
| An overrun can erase a request (IWANT) while another survives or has a write confirmation in flight. | Surviving requests still match by peer and send ID after Network reports a gap, while unconfirmed requests expire without peer penalties. |
| A retransmission may need column data long after a segmented response leaves the queue. | Network checks descriptor expiry before pinning the referenced ranges in `ControlSlot`, a separate store for retained column data. |

**Expected outcome for goal 1**

Queue progress permits retirement, while the final owner’s release permits storage reuse.

![Network handles each ticket before advancing a shared cursor. The last owner on either tile returns the allocation through a private channel.](./relay-pool.v2.L1-NET.svg)

[Open L1-NET at full size](./relay-pool.v2.L1-NET.svg)

This view expands **Network** in L0 · SYSTEM.

| Part | Responsibility |
| --- | --- |
| **Lookup** | A pooled descriptor holds framing bytes and lists column ranges, and expiry blocks new sends without revoking existing pins. |
| **Peer queue** | Eviction drops one queued claim, while expiry of a ten-second delivery lease triggers peer disconnection. |
| **Stream** | After writing the final request byte, Network emits `P2pIWantWritten` with the peer and send ID on `peer_events`. Quinn can keep the bytes for retransmission until a QUIC acknowledgement arrives or the connection closes. |
| **Queue progress** | During resynchronization, Network reports a gap and advances past overwritten entries without confirming any skipped write. |
| **Control** | Control keeps existing requests and retries uncertain partial responses after 100 ms without refunding quota. |
| **Final release** | The last owner on Network or Control returns storage through a private channel that Control drains even while idle. |

</details>
