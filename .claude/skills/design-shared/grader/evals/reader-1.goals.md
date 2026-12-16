# Goal scores: reader 1

The score rules are in [README.md](../README.md).
These scores were converted from one reader's first labels: clear 10, clear with notes 8, partly 6, unclear 3.
`*` after a score marks one copied from a label that named the whole goal, not this side.
Neither a `*` score nor a score on the reader's own design counts towards the targets: see the README.

## PR #643

### 643-1 · load control

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | Peers can send attestations faster than the node checks them. A block can then wait behind tens of thousands of attestations. | 8 | Why does a block wait behind attestations? I guess they share one queue. |
| Decision | Controller queues messages by kind and limits released work until the validating tile reports completing its first pass. At most 4 blocks, 64 sidecars, 2,048 votes shared across three kinds and 512 aggregates can be outstanding from peers. | 8 | How does Controller separate messages and where does it keep them? I guess a local buffer per kind. |

### 643-2 · fairness

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | One peer could fill a new block queue with distinct blocks. A block from another peer would then be dropped. | 10 |  |
| Decision | Except for blocks, each peer gets at most a quarter of a waiting queue, rounded down with a minimum of one. A peer may occupy 3 of the 8 waiting block slots, independent of the 4 released blocks. | 3 | Unclear. |

### 643-3 · topic filtering

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | A peer can publish on a topic the node never subscribed to. The node still decompresses and checks for duplicates although no tile needs the message. | 10 |  |
| Decision | Controller checks the subscription before reserving space. Each such message uses 0 bytes for decompressed SSZ or relay copies. | 8 | I don't know what "relay copies" is. |

### 643-4 · scheduling

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | Under sustained traffic, Controller can keep reading frames while peer actions wait. Beacon State can keep reading gossip past a slot tick or a validator request. | 3 | Lots of networking terms I have no mental model of. |
| Decision | Both return to other work with gossip still queued. Per pass, Controller reads up to 256 frames, each potentially carrying several publications, and Beacon State reads up to 256 messages. | 3* |  |

## PR #639

### 639-1 · Validation

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | Forged aggregates stalled validation. Signature checks for missing blocks consumed time needed for other votes, even though failures went unpenalised. | 3 | "Forged aggregates stalled validation": what is forged, validation of which part. I don't know the word "forged". |
| Decision | Wait for the block before checking signatures. While that block is missing, its aggregates add 0 signatures to the verification batch. | 3* |  |

### 639-2 · Bounded waiting

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | An honest aggregate can arrive before its block. Dropping it loses a vote, while retaining every message could exhaust memory. | 10 |  |
| Decision | Keep a fixed table of 16 block roots. On mainnet each root’s ring keeps the newest 2,048 unpinned message descriptors. | 3 | Unclear. |

## PR #630

### 630-1 · Earlier handoff

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | A decoded publication waited in Control while the handler read the remaining gossip frames. Validation could not start during that wait. | 6* | I guess Control does not publish the decoded message while it reads new data. |
| Decision | Publish the handle to the committed SSZ bytes during decoding. The validation tile can pick it up while Control reads the next frame. | 6* | I guess we now send the message right after decoding, so the other tile starts earlier. |

### 630-2 · Reply order

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | A peer subscribed to a topic and advertised unseen messages in one RPC. Control queued the request for those messages before its reply to the subscription. | 3 | Lots of networking terms I have no mental model of. |
| Decision | Queue each reply when its field is handled. For an eligible subscription, the mesh join reaches the send queue before the message request. | 3* |  |

### 630-3 · Accurate scoring

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | Control recorded a delivery deadline before checking whether the request fit in the outbound cache. A peer could lose score for missing an unsent request. | 6* | I guess we set a deadline for the peer's response but can lose the message before sending, as the tcache may lack space. |
| Decision | Record a promise only after queueing the request. A missed deadline can then count against the peer only for IDs in a queued request. | 6* | I guess we now set the deadline only after adding it to the tcache. |

## PR #627

The reader wrote this design.

### 627-1 · size

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | pq-silver PR 93 landed at net +877 production lines against an agreed +500, while the user expected about +300. One goal alone cost about +410, and nobody showed that price before agreement. | 10 |  |
| Decision | Each mechanism gets a price counted from comparable code, with its cheapest alternative, and the reply sums the prices per goal. The target is actual over agreed size at most 1.25, against 1.75 on PR 93. | 6 | Not super clear. I remember the decision as: show expected lines of code when agreeing the design. |

### 627-2 · control

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | On PR 93 the cost of moving parts between tiles was found only after agreement, and one implementer logged 129 open calls. Nobody reviews a log that long. | 3 | Unclear what "open calls" is. |
| Decision | A plan splits the agreed design into pieces with frozen interfaces and budgets, each built by a fresh implementer. A plan over budget stops before any code, and the target is fewer than 30 logged calls per PR. | 6* | I remember it as: a step splits work into pieces with frozen interfaces, so implementers get more precise work. |

## PR #624

The reader wrote this design.

### 624-1 · accuracy

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | A silver design's tiles, queues and tcaches were typed by hand from a grep script's lists. That script found 79% of tile edges at 90% precision, in 2.5 s. | 10 |  |
| Decision | `design-drafter draw-from-code` now reads them through ast-grep. It finds 98.6% of edges at 100% precision in 0.34 s, and writes 164 inventory rows. | 8 | I don't know what "writes 164 inventory rows" is. |

### 624-2 · coverage

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | `drift --git` compared names only, so a tile that starts reading a queue went unreported. It caught 3 of 11 seeded changes. | 6* | I guess the previous parser did not find every queue dependency between components. |
| Decision | It now also lists each tile edge the design does not name: 11 of 11 caught, 0 false alarms. | 6* | I guess the new one does it correctly. |

## PR #619

The reader wrote this design.

### 619-1 · clarity

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | On PR #557 the reviewer could not follow one Problem line. It described every waiting block and envelope at once, and never said which envelope was dropped. | 6 | Too specific to the PR we tried to fix. It gives the text of the issue and misses what the understanding problem was. |
| Decision | The rules both skills share now ask each Problem to tell one case, in nouns the reader already has. A newcomer Reader retells each Problem, and a step it guesses or the code contradicts is rewritten before the reviewer reads it. | 10* |  |

### 619-2 · focus

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | Each goal was one paragraph, so the reviewer could not tell where the complaint ended. | 10 |  |
| Decision | Goals now render as a Problem and Decision table, and each Problem says what the reviewer saw. The reviewer then finds their own complaint in each goal's first cell. | 10 |  |

## PR #557

The reader wrote this design.

### 557-1 · speed

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | a node catching up on Gloas fetches blocks, envelopes and data columns in batches of slots. Pending envelopes and data columns, waiting for earlier blocks, are not reported to sync, so it fetches the same batch again every 2 s. That limits range sync to about 31 slots/s (estimate). | 8 | "not reported to sync": better to say the sync engine tile. Could say data we hold locally but have not applied was not reported, so it was requested again. |
| Decision | With this design, tiles report each pending envelope and data column once stored, and sync moves on: about 60 slots/s (estimate). | 8 |  |

### 557-2 · liveness

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | after a restart the node stalled for 15 minutes. Column data it was holding got overwritten, and nothing fetched it again. | 8 | Better to say that data can be overwritten in the tcache, so we must track it and request it again. |
| Decision | With this design, each tile reports what it lost, and sync fetches just that by root. A lost column then costs 1 extra request instead of a 15-minute stall. | 8 |  |

### 557-3 · unification

| Side | Text | Score | Note |
| --- | --- | --- | --- |
| Problem | blocks, envelopes and columns that wait for a block sit in 6 separate maps, each with its own clean-up code. Only one of them notices when its data was overwritten. | 10 |  |
| Decision | One shared type holds all three, and unblocking hands back what was lost. The 6 maps become 3 instances of one type. | 10 |  |
