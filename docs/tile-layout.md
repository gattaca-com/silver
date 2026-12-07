# Tile layout

How silver's six tiles map onto threads and cores, and what tile code must do now that tiles can share a thread.

## Threads and stacks

Each thread is pinned to one core.
With six or more cores, each tile has its own thread.
With fewer, several tiles share a thread as a **stack** (flux `TileStack`).

- A stack's loop runs each member's `loop_body` once per round, in a fixed order.
- Members run producer before consumer, so a message from one member to a later one lands in the same round.
- Each member keeps its own spine adapter and `tilemetrics-<tile>`. The stack adds `tilemetrics-<stack>` for the whole round.
- Logs from a member's `loop_body` carry the stack's name, not the tile's. Entering a span per member per round costs ~100 ns once two stacks contend.
- A stack cannot preempt a member. One long turn delays every member of its stack.

## Layouts

`tile_cores` in the config lists the cores, one thread per core. Its length picks the layout.
The single source is `threads` in [`crates/bin/src/layout.rs`](../crates/bin/src/layout.rs). `attach` builds the threads from it and fails at startup if the two disagree.

| Cores | Threads, in core order | Why this split |
|---|---|---|
| 1 | `Silver`: Network, Controller, BeaconState, DataColumns, Storage, ApplicationBoundary | No choice. An epoch transition (~250 ms on mainnet) delays every tile. |
| 2 | `StateStorage`: BeaconState, Storage · `NetCtlDcApi`: Network, Controller, DataColumns, ApplicationBoundary | An epoch transition delays only Storage, which no hot path waits on. |
| 3 | `StateStorage` · DataColumns · `NetCtlApi`: Network, Controller, ApplicationBoundary | DataColumns alone: its KZG batches no longer wait behind the API's `get_blobs` parse. |
| 4 | BeaconState · Network · DataColumns · `CtlStApi`: Controller, Storage, ApplicationBoundary | The long turns (BeaconState, DataColumns) and the busiest tile (Network) alone. Controller with DataColumns would stall both under supernode load. |
| 5 | BeaconState · Network · DataColumns · Controller · `StApi`: Storage, ApplicationBoundary | Controller alone: gossip no longer waits behind Storage serving or API encoding. |
| 6+ | Controller · Network · BeaconState · Storage · ApplicationBoundary · DataColumns | One tile per core. Later cores stay unused. |

Unset, `tile_cores` takes up to six cores of the process's CPU set, in order.
With more than six it skips the set's first core, where the kernel and IRQs tend to land.
On a whole host that is `[1, 2, 3, 4, 5, 6]`, the six-core layout.
In a container with a smaller cpuset, the cpuset's size picks the layout.
The splits come from replaying recorded mainnet turn times: a split is good when no latency-critical span waits behind another member's long turn.

## Threads that are not tiles

The log writer, DNS lookups (`http-resolve`), io_uring workers and the main thread share one background core:
`background_core` in the config, else Storage's core, the tile furthest from block import, attesting and proposing.
Unset, silver uses no core that `tile_cores` leaves out.

`main` picks it after loading the config and before any thread starts. On mainnet these threads use ~0.05% of a core in steady state. Their cost is bursts: io workers during backfill, log flushes.

On a core that runs tiles the log writer, DNS and main threads run under `SCHED_IDLE`, so they never preempt a tile's turn and run only while the stack sleeps.
io_uring workers are the exception. The kernel creates them on demand with the policy of the thread that submits, here the stack itself, so they still compete with tiles on equal terms.

## Waiting and waking

Tiles from `TileConfig::new` park when a whole round did no work.
The runner then waits in one `ppoll` on the thread's eventfd, the fds every member reports, and the earliest deadline any member reports.
It wakes on:

- a produce on any spine queue (only parked threads are signalled, so a produce between busy tiles costs no syscall);
- one of the reported fds turning readable;
- the earliest reported deadline. Tile threads run with 1 ns timer slack, so a deadline wakes ~3 µs after it passes instead of ~50 µs.

## Rules for tile code

- **Never block in `loop_body`.** In a stack it stalls every member. Poll sockets with a zero timeout.
- **Report every fd and every timer in `wait_sources`.** A source it leaves out is not watched while the thread sleeps. Return `Instant::now() + TILE_IDLE_WAIT` (10 ms) as a cap when unsure. Flush queued submissions there (Storage submits its io_uring entries).
- **Call `adapter.mark_work()` for work `consume` and `produce` do not see**, or the runner may park while work remains.
- **Keep turns short.** A turn delays every member of its stack. Split long work into pieces across turns.

## One core: stack vs kernel scheduling

Mainnet, 15 min each. The stack is the one-core layout. The comparison is six tile threads time-sliced by the kernel on one core (an older build, no EL, fewer peers, all of which favour it):

| | Six threads, kernel scheduling | One stack |
|---|---|---|
| API p50 / p90 / p99 | 3.2 / 12 / 31 ms | 0.20 / 0.41 / 1.4 ms |
| API max | 109 ms | 237 ms |
| Wakes/s | 6 200 | 930 |
| Involuntary switches/s | 1 200 | ~2 |
| CPU, % of a core | 5.4 | 6.6 |

The stack wins every percentile but the maximum, which is BeaconState's epoch turn: the kernel can slice it, a stack cannot.
