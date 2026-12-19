# Relay retention experiment

The replay compares a shared ring with a relay arena at the same payload
budget. Local probes deliberately compete with incoming frames in each
store. The ring reproduces the former gossip policy on a private TCache
using the `ControlProcessing` ID. A sliding validator forwards to a sliding
message cache with manual release. Network takes a strict pin for each send.
The replay uses its own readers and forwarding bounds, independent of the
node's current routes.

## Reproduce one blocked local publish

From the workspace root, run

```sh
cargo build --release --locked -p silver_relay_pool --example relay_replay
for store in ring arena; do
  VERIFY_ALL=1 target/release/examples/relay_replay "$store" 4194304 crates/relay_pool/examples/relay_replay/pinned.csv
done
```

A 240-byte frame stays in flight for 11 seconds. Six rejected 768 KiB frames arrive one at a time.
The 4 MiB ring refuses one local publish before the send ends. The arena admits both local requests.

Run the regression tests with

```sh
cargo test --locked -p silver_relay_pool --example relay_replay --test relay_pool
cargo test --locked -p silver_gossip
```

## Workload and limits

The CSV contains unsigned integers in nanoseconds. The columns are `ns,kind,bytes,verdict_ns,strict_until_ns,end_ns`.
All per-kind arrays use the following order.

| Kind | Action | Lifetime |
|---|---|---|
| 0 | Accepted peer frame | Cache expires 8 s after verdict. The send ends at the later of verdict plus 1 ms and the strict deadline. |
| 1 | Rejected peer frame | Release at verdict. |
| 2 | Local publish | Release after 1 ms. |
| 3 | Incomplete reservation | Abort at the given end time. |

For kind 0, set `end_ns` to the later of cache expiry and the strict deadline.
Use zero for unused verdicts and strict deadlines. Use `u64::MAX` for a hold until the final drain.
At identical timestamps the replay processes send releases, expiries, aborts, verdicts and arrivals in that order.
There are no retries. Both local and inbound frames compete for the selected store.
Use one process per trace because TCache producers have process lifetime.

- The optional fourth argument sets the pool descriptor count, default 24,576.
- The pool charges payload sizes rounded up to 128 bytes. Its byte budget excludes metadata, allocator overhead and transport owners.
- `VERDICT_TIMEOUT_MS` sets the pending callback deadline, default 12,000. A late approval is a miss.
- `VERIFY_ALL=1` verifies every byte on successful send, final send release and retained-cache lookup. Address checks always run.

`refused` counts admission failures. `expired` counts successful insertions unavailable at expiry.
`retained` counts entries still readable at expiry, independently of delivery.
`peak_charged`, `peak_descriptors` and hole statistics apply only to the arena.
`elapsed_ns` measures the single-threaded event loop, including checks, hashing, deadlines and owner release.
It excludes input parsing, event sorting, the live validator, Spine transport and QUIC I/O.

## Ownership contract

Control stores a complete protobuf frame and sends a non-owning ticket to validation.
A negative verdict or timeout recycles the pending allocation. Approval moves ownership into the message cache.
A send ticket queued past cache expiry can miss. A successful Network claim remains valid through the last clone or slice.
Wrap `claim_owner` in the peer's delivery lease before creating `Bytes`. The final owner returns one extent to Control.
Each outstanding extent keeps its descriptor until Control drains the return, bounding the queue by the descriptor count.
Tickets only identify pools in the current process. The experiment does not provide a cross-process restart protocol.
