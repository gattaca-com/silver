# Diagram rules

Each rule has one owner, shown as a tag.

| Tag | Owner | What you do |
| --- | --- | --- |
| **R** | the renderer, `dv render` | Nothing. The rule holds in every generated view. It is one line here, for reading a picture and for `kind: raw`. |
| **C** | `dv check` | Fix the spec or the inventory when the finding appears. |
| **L** | you | Judge it. `dv` cannot see it. |

[example/bprime.v4.md](example/bprime.v4.md) and its SVGs apply every rule below. They are built from the specs beside them.

## BUDGET — what makes a diagram calm

Clutter comes from too many codes and from text that floats between boxes. A view is too thin when a box or an arrow does not say what it is for.
So text sits in fixed slots, each slot is short, and the slots that explain are never empty.

| Slot | Where | Limit | Rule |
| --- | --- | --- | --- |
| name | top of a box | the code name, or a plain name | `SHAPE/*` |
| role | under the name | one line, six words | `SHAPE/ROLE`, required |
| cargo | beside a queue chip | three words | `LINK/CARRIES`, required |
| label | on an arrow | four words | `LINK/LABEL` |
| note | inside an area | ten words, three per view | `BUDGET/NOTES` |

- **[L] BUDGET/ONE_QUESTION.** One question per picture. A PR plan, sizes or a timeline go in the inventory or in a second picture.
- **[C] BUDGET/TWO_VIEWS.** A full design has at least two views in one doc. The system view shows structure: tiles, tcaches, queues. A change of behaviour, such as a new event or state, belongs in the L1 `focus` view of the tile that owns it: its wait chains and areas show the behaviour, and its pairs say what changed. A system view alone shows only structural PRs. `dv check` asks for a `focus` view when the inventory has a proposed state or event.
- **[L] BUDGET/FOCUS.** When a change lives inside one tile, draw a `focus` view instead of the system view ([example/bprime.v4.L1-BS.svg](example/bprime.v4.L1-BS.svg)). Other tiles do not appear. What the proposal replaces is named in the Problem or Decision line.
  - **[R]** The tile is the canvas, with its name, its role and a `TILE` label inside its top edge. Subcomponents are areas, each with its role. Inputs enter on the left, outputs leave on the right as stubs. Inputs of the same kinds join once, then fork.
  - **[R]** An input that is no queue, such as a file, is a dashed box on the left edge. A write into a tcache leaves as a thick line ending in a flat chip.
- **[C] BUDGET/FULL_DESIGN.** A design is one markdown doc of layers: a one-line `#` title, the goals (`GOAL/*`), then the views top-down by level, each tagged with the goal it serves. It has no PR cards: the PR mapping lives in the inventory. Every part with an `Id` appears in a view (`INV/HOME`). Every goal is named by the Expected line of at least one view.
- **[R] BUDGET/LINES.** At most three line styles: message, write, ring reference.
- **[R] BUDGET/COLOUR.** One accent per primitive (tcache blue, write teal) plus orange for "proposed", by colour alone.
- **[R] BUDGET/NESTING.** At most two levels: tile, then owned-state rows or areas.
- **[C] BUDGET/TEXT.** Per view, legend excluded: at most 50 text runs and 100 words, roles and cargo included. A tile has its name, its kind label, its role and at most two owned-state rows. An area has its name, its role and at most one note. A wait chip has its name only. `dv check` prints the words spent on roles and on cargo.
  - The limit was 45 runs and 80 words before roles and cargo became required. A system view of 10 boxes and 7 queues needs 47 runs and 97 words. Every other view built so far stays under the old limit.
- **[C] BUDGET/NOTES.** A note is a sentence on the picture that is not a name, a kind label, an arrow label, a far end or a legend entry. A view has at most three. Each is one line of at most ten words. A fourth note means the view asks two questions (`BUDGET/ONE_QUESTION`): split the view, or move the note into the layer text (pairs and Expected) or the inventory.
- **[C] BUDGET/BOXES.** At most 12 boxes and at most 10 queue chips. Split a busier view.

## GOAL — the goals under the title

A goal is read first, by people who know the least. It says why the work is worth doing, in words a newcomer can follow.

- **[C] GOAL/TITLE.** A goal's title is its direction in one or two words: `speed`, `liveness`, `unification`, `simplicity`, `safety`, `load testing`, `comparison`.
- **[L] GOAL/WHY.** A goal starts from what the team or the node cannot do today, and what that costs. Use the user's own words when they gave them. The mechanism, meaning which state, queue or type causes it, goes to the layer's Problem line (`LEVEL/DECISION`), not to the goal.
  - Before: "every PQ vote is XMSS-verified on the beacon-state thread before the aggregator sees it, in batches of up to 1,024. At mainnet vote rates that verification delays votes …"
  - After: "**load testing:** today PQ aggregation is tested only on a devnet, where load is low and each new scenario waits for a devnet update. Extreme cases, such as mainnet-size committees of about 1,400 votes instead of 164, are never tried. An end-to-end replay plays recorded or generated votes through the real beacon-state tile on one machine. Any load scenario then runs in minutes and shows how long votes wait and how many reach each aggregate."
- **[L] GOAL/CHAIN.** The description is a chain: what cannot be done today → what that costs → what the design does → what someone gets. Keep every step the reader needs to see why the next one follows. The third step names the change in one plain sentence; it does not walk the mechanism. Name the concrete items the goal is about (blocks, envelopes, data columns), and use the design's own word for their state ("pending"), not a generic verb ("holds", "stored"): "fetches batches of slots it already holds" was too vague; "pending envelopes and data columns are not reported to sync, so it fetches the same batch again" says what is meant.
- **[C+L] GOAL/FLOW.** Write two or three short sentences, one per step, that read aloud smoothly. A fourth sentence is allowed when `TEXT/SENTENCE` would otherwise drop a step. Never pack the chain into one sentence joined by "but", "so" and ";". When asked for shorter, cut words, never steps. **[C]** `dv check` counts two to four sentences.
- **[C+L] GOAL/GAIN.** A goal's last sentence says what someone gets: a number with its unit and what it measures, or an effect a person can observe. Give the before and the after when both exist. Mark estimates. **[C]** `dv check` looks at the last sentence only. It passes when the sentence holds a digit, or when the goal is marked `gain: effect`. It fails "little", "faster", "better", "at scale" and their like without a digit. **[L]** Whether a marked effect can really be observed is yours to judge.
- **[C+L] GOAL/FIRST_USE.** The reader is expected to know two sets of terms, and these need no definition: spec terms (XMSS, attestation, aggregate, data column, envelope) and repo terms (tile, tcache, spine queue). Any other jargon is said in plain words where it first appears, or replaced: "in steps called merges", not a bare "the merge planner". The doc has no glossary and no "what this is" section (`DOC/PR`). **[C]** `dv check` tests two things in the goals and the layer lines. A code name in backticks must be drawn in a picture, or be an inventory `Id` or queue. An acronym outside the expected list (`EL`, `SSZ`, `KZG`, `XMSS`, `RPC`, `HTTP`, `API`, `CPU` and a few more) must carry a gloss in parentheses. **[L]** Plain-word jargon is yours to catch.
- **[L] GOAL/EXAMPLE.** "**speed:** a node catching up on Gloas fetches batches of slots it already holds, again every 2 s. That holds range sync to about 31 slots/s (estimate). Tiles tell sync what they have stored as soon as they store it. Sync then moves on: about 60 slots/s (estimate)."

## SHAPE — the four system primitives

Silver is built from tiles, subcomponents, tcaches and spine queues. Each has one shape.

- **[R+C+L] SHAPE/ROLE.** Every box has two slots: its name, and under it one role line saying what it does. **[L]** The role starts with a verb, has at most six words, and uses plain words: "releases each one at its time", never "gossip, duties, reads". A box that holds data may start with "holds". **[R]** The role comes from the `Role` cell of the part's inventory row, so a part has one role in every view. A box with no row takes `role:` in the spec. **[C]** `dv check` fails a box with no role, a role of over six words, a role that only restates the name, and a spec role that differs from the inventory's.
  - Boxes are tiles, tcaches, externals, areas, and a type and its owners. A wait, key, item or outcome chip is exempt: its name is the event or condition it stands for. If the newcomer reader cannot say what a chip means, rename the chip.
- **[R] SHAPE/TILE.** A tile is a card rectangle with a muted border, its name top left, a `TILE` label top right and its role under the name.
- **[R] SHAPE/SUBCOMPONENT.** State a tile owns is a text row with a 3 px left bar, muted or orange; never a box at L0.
- **[R] SHAPE/TCACHE.** A tcache is a flat-cornered tinted rectangle with a strip of 10 slot cells, its name, `TCACHE · size` and its role. As the far end of a write in a focus view it is a flat chip with its name.
- **[R] SHAPE/QUEUE.** A spine queue is a 16 px chip centred on its message line, holding the `SilverSpine` field name in mono. One chip per line. What it carries sits next to it (`LINK/CARRIES`).
- **[R] SHAPE/EXTERNAL.** Something outside the process is a small dashed outline with its name, an `EXTERNAL` label and its role.
- **[C] SHAPE/OWNER.** Every owned-state row sits in exactly one tile. Every tcache shows its writer through a write line.

## LINK — three styles

| ID | Meaning | Style |
| --- | --- | --- |
| **[R] LINK/MESSAGE** | a spine message between tiles; always through a queue chip | solid, foreground, thin |
| **[R] LINK/WRITE** | a tile writes into a tcache | solid, teal, thicker |
| **[R] LINK/REF** | a tile holds or reads a reference into a tcache | dotted, tcache blue |

- **[R+C+L] LINK/CARRIES.** Every queue says what moves over it, in at most three plain words: `new_gossip` + "votes, blocks". **[R]** In a system view the cargo sits under the chip on a horizontal line, and beside it on a vertical one. On an output stub it starts the far line: `votes, blocks → BeaconStateTile`. On an input it sits under the chip, or on the arrow where it enters. **[R]** The cargo comes from the spec's `carries`, else from the `Carries` cell of the matching Interfaces row. **[C]** `dv check` fails a queue with no cargo, and a cargo of over three words.
  - Exempt, because something beside the line already says it: a write or a ring reference (the tcache's role); a line out of an external (its role); a queue that releases a wait (the wait's name); a flow between two areas of one tile (the source's role).
- **[R] LINK/PROPOSED.** A proposed link keeps its style and turns orange. A queue that exists is proposed when the design adds its producer or its consumer.
- **[C] LINK/TRIGGER.** Readers learn about tcache bytes only from a queue message carrying a `TCacheRead`. Every ring-reference line needs the message line that delivers its reference; a reference with no trigger is a gap in the diagram.
- **[R] LINK/MARKERS.** Arrowheads are `<marker>` elements; `fill: none` is scoped to the line classes.
- **[C] LINK/LABEL.** An arrow has at most one label, of at most four words. A label is all in backticks or all plain: mixed, the halo of one part clips the other. **[R]** Its halo takes the fill it sits on.

## LAYOUT — the canvas

- **[R] LAYOUT/VIEWBOX.** The `viewBox` is 830 wide with about 20 px of margin. **[C]** A view that needs more is a finding: shorten a name, a note or a label.
- **[R] LAYOUT/GRID.** Boxes sit in columns in flow order. In a `system` view the renderer picks every cell (`SYSTEM/*`). In a `focus` grid you give `col` and `row`.
- **[R] LAYOUT/GUTTER.** A gutter that a queue line crosses has room for its chip.
- **[R] LAYOUT/NO_BUS.** Each message is a direct line from producer to consumer, never a shared bus band. A trunk carries one queue from one producer or to one consumer, joined at dots.
- **[L] LAYOUT/FOLD.** Fold off-question parts into a muted row or the inventory.
- **[C] FOCUS/FIT.** The renderer refuses a focus spec its two layouts cannot hold, and names this rule:
  - the areas all hold wait chains, or all sit in a grid;
  - in a chain view a queue releases only a wait in the bottom area;
  - in a grid a flow goes to the right neighbour, straight down, or down and across;
  - in a grid an output leaves from the last column, and a second producer joins it from that column or from the bottom row;
  - in a grid an input from the left edge reaches an area with no area left of it in its row;
  - in a chain view the release that comes down into a lower area clears that area's role, so the role is short.
- **[R+L] FOCUS/WAITS.** **[R]** A wait is a round-cornered chip with a pause mark, named after the one event it waits for; a chain of waits is chips joined left to right. The pause mark is never orange, so a wait reads as a wait whether or not it is proposed. The event that releases a wait enters its chip vertically. A wait that some items never need has a muted skip path around it, labelled with the condition in at most four words (`no blobs`). The legend says once that a wait is skipped when its event is recorded; that bypass is not drawn per wait. **[L]** Which waits exist is yours: draw an `&` of needs only for a true join whose needs are all known when the item parks; otherwise the drawing hides what happens when an event comes early. A wait chip has no sub-line.
- **[C] FOCUS/COUNT.** About four waits per area, and at most five. More means the chain should be split (design-review `STATE/FEW_STATES`).
- **[C] TYPE/FIT.** The renderer refuses a type spec with more than three outcomes, with a loop back from an outcome that is not the first, or with a label that does not fit before its queue chip.

## SYSTEM — the lanes of an L0 view

A system view reads like an L1 view: one direction, one role per side, one line per broadcast.

- **[R] SYSTEM/LOOP.** The body reads left to right in four columns: source, writer, tcaches, readers. The band on top is the way back and reads right to left. Without a band tile, the one queue that answers the writer runs over the top as a single line.
- **[R] SYSTEM/LANE.** Each tcache has a lane: its write, the tcache and its ring reference lie on one straight line. The trigger runs straight under the tcache. A second queue from the writer to the same reader runs under the trigger.
- **[R] SYSTEM/STACK.** Readers form one column. A lane's row belongs to the reader its writer triggers; a reader told second-hand sits above that row. A tile that reads no tcache sits next to the reader it exchanges a message with: above it when declared before it.
- **[R] SYSTEM/SIDES.** A side of a box carries one role: reports leave on the right, references enter on the left, reader-to-reader messages use top and bottom.
- **[R] SYSTEM/BUNDLE.** A broadcast is one line with one chip. References fan out from one dot, reports join one spine. A trunk is orange when any branch is. Lane triggers are never bundled.
- **[R] SYSTEM/COMPACT.** A tile with no owned-state row is 44 px tall: its name and its role.
- **[C] SYSTEM/FIT.** The renderer refuses a design that the lanes cannot hold, and names this rule. The extra relation then becomes a row or stays in the inventory (`LAYOUT/FOLD`). Lanes fit when all of these hold:
  - one writer tile, and one write line per tcache;
  - at most one band tile, with one report queue and one command queue; without one, at most one queue from the reader column back to the writer;
  - each reader reads one tcache;
  - each tcache has exactly one reader that its writer triggers;
  - a tile that reads no tcache exchanges a message with a reader;
  - a gap between two readers holds one message, so the answer of a request and response pair stays in the inventory;
  - a rail passes only compact tiles that send no report;
  - the roles, rows and cargo fit the 830 px canvas.
- **[C] SYSTEM/CALM.** Counted on the finished SVG, also for a hand-drawn system view:
  - 0 crossings;
  - 0 sides with both an entry and an exit;
  - 0 parallel runs (two lines 24 px apart or less, for 60 px or more);
  - at most 1 line with two or more bends;
  - at most 50 px of detour, the way back without a band tile excepted;
  - at most 24 px of leftward travel per line outside the band and that way back;
  - no chip repeats, except one lane trigger per lane.

## ROUTE — clean connections

- **[R] ROUTE/ORTHOGONAL.** Lines have right angles (`H`/`V`), never free curves.
- **[R] ROUTE/PORTS.** A line leaves and enters a box at the middle of a side, or at an even split of it. In a system view `SYSTEM/SIDES` decides.
- **[R] ROUTE/CORRIDOR.** Long lines run through empty corridors between rows, never through boxes. **[C]** Checked on every SVG.
- **[C] ROUTE/ONE_PER_PAIR.** One line per ordered pair of boxes and queue. A broadcast is one line with an arrowhead per consumer.
- **[C] ROUTE/NO_CROSS.** Zero crossings. If a link would cross others, write it as a row in the box instead.

## GEOM — what a preview would show

- **[C] GEOM/CLIP.** No text is wider than the box it sits in, and nothing leaves the canvas. Widths come from a glyph table of the fonts used.
- **[C] GEOM/OVERLAP.** No text lies on other text, no line runs through text, and no two boxes overlap.
- **[C] GEOM/METRICS.** With Chrome present, no text run is more than 3 px wider than the glyph table says. A finding means the machine's fonts differ.

## TEXT — sizes and wording

- **[R] TEXT/SIZES.** Four sizes: 13 px semibold for names; 11 px semibold for wait and key names; 10 px for roles, cargo, rows, labels, notes, far ends and chip text; 9 px caps for kind labels. Text is never orange. Backticks in a spec make mono.
- **[C] TEXT/NO_FOOTNOTE.** Outside its boxes a view carries only the legend, one far-end line per output stub (`LEVEL/STUBS`) and the notes `BUDGET/NOTES` allows. No header row such as `IN · SPINE QUEUES`: position says it. No asterisks: a condition is the label of the skip path it controls.
- **[C] TEXT/SENTENCE.** A sentence in a goal or a layer line has at most 25 words.
- **[L] TEXT/EARN.** Text enters a picture in this order: names; roles (`SHAPE/ROLE`); cargo (`LINK/CARRIES`); labels on arrows whose trigger is not the name of the box they enter; notes. Keep a note only when a reader would guess wrong without it. A fact the reader would merely not know stays in the inventory, except what a box does and what a queue carries.
- **[C+L] TEXT/NO_ECHO.** No run restates the name beside it: `ParentImported` over "parent imports"; "EL verdict" on an arrow into `Verdict`. No run restates the layer's Problem, Decision or Expected. Test: delete the run; if the picture still says it, the run stays deleted. A role adds at least one word the name lacks: `ColumnTracker` · "tracks columns" fails, "counts custody columns per block" passes. `dv check` catches an echo whose word stems repeat; an echo in other words is yours to catch.
- **[C+L] TEXT/ONCE.** An explanation is drawn once, in the view that owns it. Type parameters and signatures belong to L2. A state inside one tile is explained in that tile's L1 view. Other views use the bare name. A role and a cargo are labels, not explanations: they repeat wherever their box or queue is drawn, always in the same words. `dv check` catches a note or label repeated word for word in two views.
- **[L] TEXT/PLAIN.** Write the problem and bullets in plain words that say what physically happens: "asks only after the last block it applied", not "restarts at the import tip"; "overwritten in the shared buffer", not "lapped in the ring". Code names (types, queues, states) stay exact and in mono; any other jargon or metaphor is replaced. Name the concrete thing ("a block or envelope"), not an abstraction ("an item", "a holder"), and say what the node does ("only logs it and never fetches it again"), not what can happen in general ("can vanish"). Read each line aloud: it should sound like an engineer explaining it, not like a spec. A row inside a box says what the tile does, not the name of the module that does it: "re-gossips columns fetched by RPC", not "cell ingress — reads RpcColumns"; "column fetch limit: RpcColumns size", not "column fetch ceiling: fits RpcColumns".
- **[R] TEXT/LEGEND.** The legend is one row of at most six entries: the codes this view uses that carry no kind label, then an orange outline and line labelled "orange = proposed", right-aligned. No other swatch is orange, also when every instance in the view is proposed: a swatch shows the shape, and colour stays the one code for "proposed". A skeleton keeps the legend. **[L]** An entry may state the one rule its shape always obeys, such as "waits for this event; skipped if recorded".

## READ — time to understand

- **[R] READ/ENTRY.** A view has one entry: the left edge, where the item the view follows comes in. The main path runs left to right. A second chain sits below the first, with its first chip on the same left edge.
- **[L] READ/TRACE.** The main path is readable from names and arrows alone. If a note is needed to pick the next arrow, change the structure in the spec; do not annotate it.
- **[C] READ/HALF.** At half width box names stay legible and the main path can still be traced. `dv check` writes `<view>.430.png`; you judge it.
- **[C+L] READ/NEWCOMER.** The doc is optimised for time to understand. Its reader is a consensus engineer who knows the Ethereum specs and silver's basic vocabulary (tiles, tcaches, spine queues), but not this design. **[L]** Before a new or changed doc is shown, one fresh reader agent with that brief reads the finished doc and its pictures, and nothing else. It explains the design back and lists what it guessed ([visualise.md](visualise.md) step 6). A wrong statement is fixed in the specs: a role, a cargo, a goal, a line or the structure, never an extra note or an added explanation section. **[C]** `dv check` prints `READER NOT RUN`, with the views concerned, until `dv explained` records the read. Any change to what a reader sees makes the record stale: the title, the goals, a caption, the layer text (pairs and Expected), or a picture. 
- **[C+L] READ/CHECK.** Before showing a view:
  1. **[C]** `dv check` prints the trace from the entry, names only. **[L]** Compare it with the inventory's `Lifecycle` or `Interfaces`.
  2. **[L]** Delete test for each note and label (`TEXT/EARN`).
  3. **[C+L]** Echo test for each run (`TEXT/NO_ECHO`, `TEXT/ONCE`).
  4. **[L]** One look at each changed view's PNGs: light, dark and 430 px (`READ/HALF`).
  5. **[C]** `dv check` exits 0.
  6. **[C+L]** The newcomer read is recorded, and `dv check` no longer prints `READER NOT RUN`.

## LEVEL — where a view sits in the zoom tree

- **[C] LEVEL/CAPTION.** A view's caption starts with its level, then its node and parent, such as `L1 · BEACON STATE · in system`.
- **[C+L] LEVEL/DECISION.** Under each heading, write the layer's pairs and one **Expected** line. A pair is one **Problem** (what is wrong at this layer today) and the one **Decision** that answers it (what this layer changes, in the design's terms). Expected says what improves, with a tag naming the goals it serves.
  **[R]** A layer with one decision writes `problem` and `decision` as plain strings, and the doc renders a **Problem** line and a **Decision** line. A layer with two to four writes `pairs`, and the doc renders a two-column table, `Problem | Decision`, one row per pair. The row is the link: a decision never appears apart from its problem.
  **[C]** In `pairs`, each `problem` and each `decision` is one sentence within `TEXT/SENTENCE`, with no `;` outside code spans. The pairs of one layer total at most 100 words. `dv check` fails a spec that has both forms or neither, `pairs` with fewer than two or more than four items, and a `decision` repeated word for word in two views. A fifth pair means the view asks two questions (`BUDGET/ONE_QUESTION`): split the view. The single form keeps its limits: each line at most three sentences and 45 words, and a Decision of one sentence.
  **[L]** One pair holds one problem and one change. A sentence that needs `;` or "and also" holds two: write two pairs. Two problems with one cause are one pair, and its Problem names the cause.
  **[L]** The decisions across layers read top to bottom as the design's high-level choices. Never narrate the view, and never repeat a decision from a higher layer. A layer's Problem says the goal's cause in that layer's own terms (its states, queues, types), not the goal's words again: Control's L1 says "a stored envelope or column set stays owed in sync's window until earlier blocks import, so sync fetches its batch again every 2 s". The Decision states the choice; the picture shows the mechanism. A sentence that walks the picture's arrows in order is deleted. Every tile whose behaviour the design changes at this level is named in the Decision with what it now does: a new Control behaviour ("Control asks only for the columns not stored") belongs there, not only in a lower layer or the inventory.
- **[R] LEVEL/ONE_NODE.** A view draws the children of exactly one node. Siblings of that node stay collapsed.
- **[R] LEVEL/STUBS.** An output stub is the chip plus its far line: the cargo, then the far end, as in `newPayload → Boundary`. The two parts stack as two lines when one line would widen the canvas. An input stub is the chip, with its cargo under it or on its arrow. **[L]** Other variants and sources stay in the inventory.
- **[C] LEVEL/ORDER.** A full-design doc orders views top-down by level.

## DOC — the markdown doc and its SVGs

`dv doc` writes `<design>.v<N>.md`, and `dv render` one `<design>.v<N>.<view>.svg` per view. Nobody edits them. The user reads the doc in the T3 side viewer and folds each layer, by clicking its title, once it is settled. The doc carries no instructions to the reader and no inventory pointer; the revision lives in the inventory.

- **[L] DOC/PR.** The doc can go into a pull request as it is. It explains itself through its goals, layer lines, role lines and cargo. It has no "what this is" paragraph and no glossary: a term that needs one is fixed where it is used (`GOAL/FIRST_USE`).
- **[R] DOC/SECTION.** The doc has the `#` title, `## Goals`, then one `<details open>` block per view in level order: a `<summary><strong>caption</strong></summary>`, the layer text (pairs and Expected) and the image; an L2 view adds one Rust block with the type's signatures under its image. **[L]** A folded block hides its layer, so each block must stand on its own: no "see above".
- **[L] DOC/NO_DETAILS.** A view has no Details list and the doc has no explanation section: it must read on its own, so it can go into a PR as is. A fact the reader needs goes in the picture (a role, a cargo, a note) or the layer text (pairs and Expected); anything else stays in the inventory.
- **[R] DOC/STANDALONE_SVG.** Each SVG carries its own theme tokens, the style rules it uses, its markers, `xmlns`, `width` and `height`. **[C]** An SVG that differs from its spec is a finding.
- **[R] DOC/ESCAPE.** In a table cell, `|` becomes `\|`. `<` and `>` outside code spans become entities; inside `<summary>` a code span becomes `<code>`.
- **[R] DOC/REUSE.** A new version links an unchanged view's SVG from the earlier version, rather than copying it.
- **[C+L] DOC/VERSION.** Versions count from v1 per design; the inventory's `Versions` table lists them, and the doc's version is the inventory version. `dv bump` starts a version and keeps the earlier sources in `<design>-history/v<N>/`. **[C]** A `Versions` row left as a stub is a finding. **[L]** Only a change to what the design does bumps it: a part, interface, state or behaviour added, removed or changed. A rename, a wording, layout or drawing fix rebuilds the current doc in place, without a new revision, so the user keeps one file open. A rename the user decided goes under the inventory's `Decisions`. Redrawing the same design another way, such as a pipeline as a set of needs, is a drawing change. When unsure, update in place and ask before bumping. An earlier revision's doc is never overwritten.

## INV — the inventory

[inventory.md](inventory.md) states `INV/SOURCE`, `INV/STATUS`, `INV/COVERAGE` and `INV/HOME`. All four are **[C]**. Its `Role` and `Carries` columns feed `SHAPE/ROLE` and `LINK/CARRIES`.

## IMPL — from design to pull request

- **[C+L] IMPL/CONTRACT.** The implementer's brief holds `dv contract` output. **[L]** Anything it does not list that is `pub`, crosses a tile or adds a spine variant is asked before coding, and the answer goes into the inventory.
- **[C] IMPL/CONFORM.** `dv conform` lists what the diff adds that the inventory never names. **[L]** Before the PR, each line is removed or recorded with its reason.
- **[C+L] IMPL/PR.** `dv pr` writes the PR body from the doc, with pictures as attachments of the description. **[L]** Pictures never go into the PR's branch: they are description attachments, or else live on an images-only orphan branch linked by commit sha.

