# Goal scores: reader 1

The score rules are in [README.md](../README.md).
The reader labelled each goal in words. The label is kept as written under each goal, and the two scores were set from it: clear 10, clear with notes 8, partly 6, unclear 3.
A score is rough: the reader may be 2 points off either way.

## PR #643

### 643-1 · load control

| Side | Text | Score |
| --- | --- | --- |
| Problem | Peers can send attestations faster than the node checks them. A block can then wait behind tens of thousands of attestations. | 8 |
| Decision | Controller queues messages by kind and limits released work until the validating tile reports completing its first pass. At most 4 blocks, 64 sidecars, 2,048 votes shared across three kinds and 512 aggregates can be outstanding from peers. | 8 |

Reader:

> clear
>
> Potential unclear places:
> * unclear why block wait attestations (I guess it is because they share same queue and we need to process all of them before reach the block)
> * How controller separate messages and where it keep results as we receiving more and more data. (I guess number of types help with understanding here, so probably controller create local buffer with storing all messages in them and track how many messages currently in queue, when processing tile somehow notify controller and it put more messages from its local buffer to queues)
>
> An ideal decision, written by the reader later:
>
> Controller add separate queues for each gossip type before putting into shared queue. It limits how many messages of single type go to queue per call, so blocks not limited on attestations spikes

### 643-2 · fairness

| Side | Text | Score |
| --- | --- | --- |
| Problem | One peer could fill a new block queue with distinct blocks. A block from another peer would then be dropped. | 10 |
| Decision | Except for blocks, each peer gets at most a quarter of a waiting queue, rounded down with a minimum of one. A peer may occupy 3 of the 8 waiting block slots, independent of the 4 released blocks. | 3 |

Reader:

> clear problem, unclear decision
>
> An ideal decision, written by the reader later:
>
> `Controller` limit how many messages per type from a peer can be in a queue, so capacity of the queue have room for multiple peers even with spam from a single one

### 643-3 · topic filtering

| Side | Text | Score |
| --- | --- | --- |
| Problem | A peer can publish on a topic the node never subscribed to. The node still decompresses and checks for duplicates although no tile needs the message. | 10 |
| Decision | Controller checks the subscription before reserving space. Each such message uses 0 bytes for decompressed SSZ or relay copies. | 8 |

Reader:

> clear
>
> Potential unclear places:
> * I don't know what is "relay copies"

### 643-4 · scheduling

| Side | Text | Score |
| --- | --- | --- |
| Problem | Under sustained traffic, Controller can keep reading frames while peer actions wait. Beacon State can keep reading gossip past a slot tick or a validator request. | 3 |
| Decision | Both return to other work with gossip still queued. Per pass, Controller reads up to 256 frames, each potentially carrying several publications, and Beacon State reads up to 256 messages. | 3 |

Reader:

> unclear
>
> I just didnt understand what not clear for me there lots of networking terms which I don't have mental model of
>
> A rewritten decision the reader found clear:
>
> `Controller` and `Beacon State` each limit how much gossip they read in one pass. At the limit, each tile stops reading gossip and does its other work, so peer actions, slot ticks and validator requests no longer wait.
>
> The reader on it: "it is clear for me, probably the issue in the problem description which I understand not well and good score also rely on quality of the problem"

## PR #639

### 639-1 · Validation

| Side | Text | Score |
| --- | --- | --- |
| Problem | Forged aggregates stalled validation. Signature checks for missing blocks consumed time needed for other votes, even though failures went unpenalised. | 3 |
| Decision | Wait for the block before checking signatures. While that block is missing, its aggregates add 0 signatures to the verification batch. | 4 |

Reader:

> unclear
>
> "forged aggregates stalled validation": what is forged, validation of which part. "forged" I don't know that word.

### 639-2 · Bounded waiting

| Side | Text | Score |
| --- | --- | --- |
| Problem | An honest aggregate can arrive before its block. Dropping it loses a vote, while retaining every message could exhaust memory. | 10 |
| Decision | Keep a fixed table of 16 block roots. On mainnet each root’s ring keeps the newest 2,048 unpinned message descriptors. | 3 |

Reader:

> problem clear, decision unclear

## PR #630

### 630-1 · Earlier handoff

| Side | Text | Score |
| --- | --- | --- |
| Problem | A decoded publication waited in Control while the handler read the remaining gossip frames. Validation could not start during that wait. | 6 |
| Decision | Publish the handle to the committed SSZ bytes during decoding. The validation tile can pick it up while Control reads the next frame. | 6 |

Reader:

> partially clear (I guess problem is that Control doesnt publish decoded message to queue while reading new data for decoding and now we immidiatly send message after decoding, so better utilisation of pipelining as other tile can start it work earlier)
>
> An ideal problem, written by the reader later:
>
> `Control` read all waiting gossip frames before it sent any decoded message to validation. So validation of the first message delayed until the last frame and we spend more wall time for end to end processing

### 630-2 · Reply order

| Side | Text | Score |
| --- | --- | --- |
| Problem | A peer subscribed to a topic and advertised unseen messages in one RPC. Control queued the request for those messages before its reply to the subscription. | 3 |
| Decision | Queue each reply when its field is handled. For an eligible subscription, the mesh join reaches the send queue before the message request. | 3 |

Reader:

> unclear
>
> I just didnt understand what not clear for me there lots of networking terms which I don't have mental model of

### 630-3 · Accurate scoring

| Side | Text | Score |
| --- | --- | --- |
| Problem | Control recorded a delivery deadline before checking whether the request fit in the outbound cache. A peer could lose score for missing an unsent request. | 6 |
| Decision | Record a promise only after queueing the request. A missed deadline can then count against the peer only for IDs in a queued request. | 6 |

Reader:

> partially clear (I guess problem is we set deadline for response from the peer but can lose message before even sending it as TCache can have not enough space, now we set deadline only after added it to tcache)

## PR #627

### 627-1 · size

| Side | Text | Score |
| --- | --- | --- |
| Problem | pq-silver PR 93 landed at net +877 production lines against an agreed +500, while the user expected about +300. One goal alone cost about +410, and nobody showed that price before agreement. | 10 |
| Decision | Each mechanism gets a price counted from comparable code, with its cheapest alternative, and the reply sums the prices per goal. The target is actual over agreed size at most 1.25, against 1.75 on PR 93. | 6 |

Reader:

> problem clear, decision not super clear (from what I remember decision was to show to show expected lines of code when agreeing design)

### 627-2 · control

| Side | Text | Score |
| --- | --- | --- |
| Problem | On PR 93 the cost of moving parts between tiles was found only after agreement, and one implementer logged 129 open calls. Nobody reviews a log that long. | 3 |
| Decision | A plan splits the agreed design into pieces with frozen interfaces and budgets, each built by a fresh implementer. A plan over budget stops before any code, and the target is fewer than 30 logged calls per PR. | 5 |

Reader:

> unclear what is open calls (from what I remember idea was to have step which split work into peaces with freezed interfaces, so implementers get more precised work and give better quality of implementation because of that)

## PR #624

### 624-1 · accuracy

| Side | Text | Score |
| --- | --- | --- |
| Problem | A silver design's tiles, queues and tcaches were typed by hand from a grep script's lists. That script found 79% of tile edges at 90% precision, in 2.5 s. | 10 |
| Decision | `design-drafter draw-from-code` now reads them through ast-grep. It finds 98.6% of edges at 100% precision in 0.34 s, and writes 164 inventory rows. | 8 |

Reader:

> clear
>
> Potential unclear places:
> * I don't know what is "writes 164 inventory rows"

### 624-2 · coverage

| Side | Text | Score |
| --- | --- | --- |
| Problem | `drift --git` compared names only, so a tile that starts reading a queue went unreported. It caught 3 of 11 seeded changes. | 7 |
| Decision | It now also lists each tile edge the design does not name: 11 of 11 caught, 0 false alarms. | 7 |

Reader:

> partially clear (I guess problem was that prev parser didn't find all queue dependency between components and new one does it correctly)

## PR #619

### 619-1 · clarity

| Side | Text | Score |
| --- | --- | --- |
| Problem | On PR #557 the reviewer could not follow one Problem line. It described every waiting block and envelope at once, and never said which envelope was dropped. | 6 |
| Decision | The rules both skills share now ask each Problem to tell one case, in nouns the reader already has. A newcomer Reader retells each Problem, and a step it guesses or the code contradicts is rewritten before the reviewer reads it. | 10 |

Reader:

> partially clear ("It described every waiting block and envelope at once, and never said which envelope was dropped." this is to specific for pr we are tried to fix and miss information what was the problem in uderstanding part, but included details of what was the text of the issue)

### 619-2 · focus

| Side | Text | Score |
| --- | --- | --- |
| Problem | Each goal was one paragraph, so the reviewer could not tell where the complaint ended. | 10 |
| Decision | Goals now render as a Problem and Decision table, and each Problem says what the reviewer saw. The reviewer then finds their own complaint in each goal's first cell. | 10 |

Reader:

> clear

## PR #557

### 557-1 · speed

| Side | Text | Score |
| --- | --- | --- |
| Problem | a node catching up on Gloas fetches blocks, envelopes and data columns in batches of slots. Pending envelopes and data columns, waiting for earlier blocks, are not reported to sync, so it fetches the same batch again every 2 s. That limits range sync to about 31 slots/s (estimate). | 8 |
| Decision | With this design, tiles report each pending envelope and data column once stored, and sync moves on: about 60 slots/s (estimate). | 8 |

Reader:

> clear
>
> Potential unclear places:
> * "not reported to sync" probably better to say about sync engine tile
> * Also we can say that received data that we already have locally, but not applied yet wasnt reported to sync engine, so it rerequested same data again

### 557-2 · liveness

| Side | Text | Score |
| --- | --- | --- |
| Problem | after a restart the node stalled for 15 minutes. Column data it was holding got overwritten, and nothing fetched it again. | 8 |
| Decision | With this design, each tile reports what it lost, and sync fetches just that by root. A lost column then costs 1 extra request instead of a 15-minute stall. | 8 |

Reader:

> clear
>
> Potential unclear places:
> * better to say that not applied (or applied also?) data can be overriten in tcache and because of that we should track it and rerequest

### 557-3 · unification

| Side | Text | Score |
| --- | --- | --- |
| Problem | blocks, envelopes and columns that wait for a block sit in 6 separate maps, each with its own clean-up code. Only one of them notices when its data was overwritten. | 10 |
| Decision | One shared type holds all three, and unblocking hands back what was lost. The 6 maps become 3 instances of one type. | 10 |

Reader:

> clear

