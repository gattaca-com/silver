# Silver relay pool

The pool keeps a contiguous relay frame in its original allocation through validation,
cache retention and delivery. Control encodes the frame once. Approval changes ownership
without another payload copy.

Silver uses the pool for all outgoing gossip. Restart Spine readers and writers together with matching
message layouts. Tickets and progress belong to one process and queue lifetime.

The [lifecycle diagrams](../../docs/relay-pool/relay-pool.v2.md) and
[design inventory](../../docs/relay-pool/relay-pool.v2.design.md) trace the
handoff between Control, validators and Network.

## Live storage budgets

`GossipWriter` owns three independent arenas. The configuration setting
`gossip_pool_budget_size` defaults to 128 MiB and accepts the old
`outgoing_gossip_tcache_size` key as an alias. Set only one of the two.
Total payload capacity is twice that value, or 256 MiB by default.
This uses 128 MiB more payload capacity than the original outgoing ring.

| Traffic | Default payload budget | Maximum descriptors |
| --- | ---: | ---: |
| Incoming messages staged for relay | 128 MiB | 32,768 plus one slot of votes |
| Local publications | 112 MiB | 16,384 |
| Transient controls and segmented descriptors | 16 MiB | 16,384 |

At boot, Silver divides the checkpoint validator count by the slots per epoch
and rounds up. The inbound table adds this many descriptors for nodes that
subscribe to every attestation subnet, including through temporary duties.
Every node reserves these descriptors. They cost metadata outside the payload
budget. Each arena caps its descriptors at one per 128 payload bytes.

The control pool gets one eighth of the second budget rounded down to a
128-byte boundary. The local pool gets the rest. Only local publications
can borrow unused inbound capacity. A burst of local messages can therefore
reduce relay admission. Neither class can borrow control capacity. The SSZ
data and column ranges referenced by a segmented send keep their existing
storage and lifetimes.

## Integration

1. Control owns a `RelayPool`. Use `write_with` for a synchronous encoder, or
   `reserve` and `commit` when a write must outlive the call. Dropping an unfinished
   writer cancels it. The pool cannot revoke a writer that still has mutable access.
2. Send a non-owning `Ticket` to validation. Track its age if a verdict can be lost.
   Control calls `reject` or retains the result of `approve` in the message cache.
   Only the first terminal verdict has an effect.
3. Network uses `Deliveries::claim_owner` for each send, including a later IWANT
   reply. Wrap each claim in its own delivery lease.
4. Dropping `Retained` stops new claims. A previously admitted send can outlive
   the cache. The final owner returns the storage to Control.
   Drive `expire_pending` and `reclaim` on idle ticks too.

## Control and Network

A Spine ticket carries the pool instance, slot index and reservation serial.
It confers no ownership. The deciding validator returns the ticket on
`PeerEvent::SendGossip` or sends `RelayRejected` when its guard drops. An
observer of a shared SSZ read has no verdict to return. Control expires pending
allocations on the first sweep after 60 seconds, including lost callbacks.
A parked message keeps its guard, so its eviction also returns the ticket.
Approval after expiry skips forwarding. Inbound SSZ validation can still
proceed when there was no room to stage the compressed frame.

The same frame can serve a fanout and later IWANT replies. On cache
replacement or rotation, Control calls `retire`. Transient frames enter this
state at publication. After the last enqueue in a pass, Control calls
`finish_pass` with the end of `p2p_send`. A frame retired in that pass closes
to new claims once Network reaches this end. It can wait for unrelated sends
of the same pass.

There is one Network consumer. It claims each peer's frame or declines the
send before publishing `complete_through` once per pass. A confirmed overrun
advances past lost slots and triggers a conservative partial-column retry.
IWANTs without a write notification expire without a peer penalty. Queue
progress alone says nothing about delivery.

Network gives each send its own lease. For segmented sends it claims the
pooled descriptor and obtains independent pins on the referenced column
ranges. Existing claims and slices survive retirement. The last owner on
either tile returns storage through a private bounded channel with one slot
per descriptor. Control calls `reclaim` even while idle. A send queue entry
lost before lookup never acquired a claim and needs no return message.

## Capacity

Each `RelayPool::new(capacity, descriptors)` preallocates one contiguous payload
arena and a fixed descriptor table. Each allocation charges its rounded length
and one descriptor, including while pending or awaiting reclamation. A request
can fail if no contiguous free range is large enough. Budget separately for
metadata, timers, allocator overhead and peer leases. The arena tracks up to eight free ranges
inline and switches to ordered indexes when more holes appear. The slot table
is preallocated. Approval opens a slot with one owner. A claim increments the
count before it checks the ticket identity, which prevents reuse during the check.
Dropping the cache owner closes the slot to new claims. Only the last drop
can return it. The retirement queue is sized at construction. A fragmented arena can allocate
index nodes once it exceeds eight free ranges.

## Metrics

Control exports three gauges per pool: charged bytes, charged descriptors and
the largest free range. It also counts refused frames by the budget that ran
out. It logs an error when refusals start, not one per frame. See
[Telemetry counters](../../docs/telemetry-counters.md).

## Checks

```sh
cargo test --locked -p silver_relay_pool
cargo test --locked -p silver_relay_pool --example relay_replay
cargo test --locked -p silver_gossip
cargo test --locked -p silver_control -p silver_network --lib
cargo test --locked -p silver_e2e --test send_failures --test gossip_oneway
cargo bench --locked -p silver_relay_pool --bench relay
```

The benchmark isolates ownership operations on one thread. Both the benchmark
and replay use Silver's mimalloc configuration. The library leaves allocator
selection to the application. See the
[trace replay](examples/relay_replay/README.md) for a reproducible comparison
with the former ControlGossip TCache under a long send and rejected traffic.
