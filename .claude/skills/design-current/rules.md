# Diagram rules

Each rule has one owner, shown as a tag.

| Tag | Owner | What you do |
| --- | --- | --- |
| **R** | the renderer, `design-drafter build` | Nothing. The rule holds in every generated view. It is one line here, for reading a picture and for `kind: raw`. |
| **C** | `design-drafter check` | Fix the spec or the inventory when the finding appears. |
| **L** | you | Judge it. `design-drafter` cannot see it. A suffix names who checks your judgment: `L·reader`, `L·reviewer` or `L·user`. |

These rules draw both a current design and a diff. The scope, goals, layer lines, orange and versions are design-diff's ([rules.md](../design-diff/rules.md)).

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
| purpose | the list under the picture, for a box that opens, and for at most two more components at L0 of a current design | one sentence, 20 words; 16 at L0 of a current design | `DOC/PARTS`, required in a current design |

- **[L·reader] BUDGET/ONE_QUESTION.** One question per picture. A PR plan, sizes or a timeline go in the inventory or in a second picture.
- **[L·reader] BUDGET/FOCUS.** When a change lives inside one tile, draw a `focus` view instead of the system view ([example/bprime.v4.L1-BS.svg](example/bprime.v4.L1-BS.svg)). Other tiles do not appear. What the proposal replaces is named in the Problem or Decision line.
  - **[R]** The tile is the canvas, with its name, its role and a `TILE` label inside its top edge. Subcomponents are areas, each with its role. Inputs enter on the left, outputs leave on the right as stubs. Inputs of the same kinds join once, then fork.
  - **[R]** An input that is no queue, such as a file, is a dashed box on the left edge. A write into a tcache leaves as a thick line ending in a flat chip.
- **[R] BUDGET/LINES.** At most three line styles: message, write, ring reference.
- **[R] BUDGET/COLOUR.** One accent per primitive (tcache blue, write teal) plus orange for "proposed", by colour alone. A kind label is muted text, never an accent.
- **[R] BUDGET/NESTING.** At most two levels: tile, then owned-state rows or areas.
- **[C] BUDGET/TEXT.** Per view, legend excluded: at most 50 text runs and 100 words, roles and cargo included. A kind label counts as a run, not as words: it is a mark read at a glance (`GUARD/KIND`). A tile has its name, its kind label, its role and at most two owned-state rows. An area has its name, its role and at most one note. A wait chip has its name only. `design-drafter check` prints the words spent on roles and on cargo.
  - The limit was 45 runs and 80 words before roles and cargo became required. A system view of 10 boxes and 7 queues needs 47 runs and 97 words. Every other view built so far stays under the old limit.
- **[C] BUDGET/NOTES.** A note is a sentence on the picture that is not a name, a kind label, an arrow label, a far end or a legend entry. A view has at most three. Each is one line of at most ten words. A fourth note means the view asks two questions (`BUDGET/ONE_QUESTION`): split the view, or move the note into the layer text (pairs and Expected) or the inventory.
- **[C] BUDGET/BOXES.** At most 12 boxes and at most 10 queue chips. Split a busier view.

## SHAPE — the four system primitives

Silver is built from tiles, subcomponents, tcaches and spine queues. Each has one shape.

- **[R+C+L·reader] SHAPE/ROLE.** Every box has two slots: its name, and under it one role line saying what the box adds. **[L]** The role starts with a verb, has at most six words, and uses plain words: "releases each one at its time", never "gossip, duties, reads". A box that holds data may start with "holds". The role names what the box adds: what would be missing without it. It never names who does the work: "reads parts and links from code", never "has design-drafter read the code". The stub beside the box says who. Where a reader could assume a side effect the box lacks, the role denies it: "draws today's code, changes none". **[R]** The role comes from the `Role` cell of the part's inventory row, so a part has one role in every view. A box with no row takes `role:` in the spec. **[C]** `design-drafter check` fails a box with no role, a role of over six words, a role that only restates the name, and a spec role that differs from the inventory's. It fails a role whose words name the far end of one of the box's own stubs.
  - The role is the short label in the picture. What the box is for is its sentence in the list under the picture (`DOC/PARTS`). Neither uses a word the doc does not define (`TEXT/TERMS`): "adds what code cannot say", never "fills roles, cargo and shows". A box that opens no deeper view has no such sentence, so its role carries what it is for.
  - Boxes are tiles, tcaches, externals, areas, and a type and its owners. A wait, key, item or outcome chip is exempt: its name is the event or condition it stands for. If the newcomer reader cannot say what a chip means, rename the chip.
- **[R] SHAPE/TILE.** A tile is a card rectangle with a muted border, its name top left, a `TILE` label top right and its role under the name.
- **[R] SHAPE/SUBCOMPONENT.** State a tile owns is a text row with a 3 px left bar, muted or orange; never a box at L0.
- **[R] SHAPE/TCACHE.** A tcache is a flat-cornered tinted rectangle with a strip of 10 slot cells, its name, `TCACHE · size` and its role. As the far end of a write in a focus view it is a flat chip with its name.
- **[R] SHAPE/QUEUE.** A spine queue is a 16 px chip centred on its message line, holding the `SilverSpine` field name in mono. One chip per line. What it carries sits next to it (`LINK/CARRIES`).
- **[R] SHAPE/EXTERNAL.** Something outside the process is a small dashed outline with its name, an `EXTERNAL` label and its role. In a focus view the label is drawn when the spec gives one, such as `PERSON`.
- **[C] SHAPE/OWNER.** Every owned-state row sits in exactly one tile. Every tcache shows its writer through a write line. A second writer of a store is folded and named. The lane's writer is the one that does not read the store.

## LINK — three styles

| ID | Meaning | Style |
| --- | --- | --- |
| **[R] LINK/MESSAGE** | a spine message between tiles; always through a queue chip | solid, foreground, thin |
| **[R] LINK/WRITE** | a tile writes into a tcache | solid, teal, thicker |
| **[R] LINK/REF** | a tile holds or reads a reference into a tcache | dotted, tcache blue |

- **[R+C+L·reader] LINK/CARRIES.** Every queue says what moves over it, in at most three plain words: `new_gossip` + "votes, blocks". **[R]** In a system view the cargo sits under the chip on a horizontal line, and beside it on a vertical one. On an output stub it starts the far line above the arrow: `votes, blocks → BeaconStateTile`. On an input it sits under the chip, or on the arrow where it enters. **[R]** The cargo comes from the spec's `carries`, else from the `Carries` cell of the matching Interfaces row. **[C]** `design-drafter check` fails a queue with no cargo, and a cargo of over three words.
  - Exempt, because something beside the line already says it: a write or a ring reference (the tcache's role); a line out of an external (its role); a queue that releases a wait (the wait's name); a flow between two areas of one tile (the source's role); a user's request, whose chip is the event's name; a command, whose chip is the request.
  - **[L·reader]** The cargo is what is sent, never what comes back. What a call returns is its `←` line below the arrow (`LINK/PAIR`).
  - **[R]** A write stub's cargo names the files written: one file's suffix in mono, else the notes' words, keyed `write:<step id>`. Never a count.
- **[R+L·reader] LINK/OWN.** A stub is shared only where the channel is one object with one cargo: a queue with two producers, a ring, a topic. A call, such as a command, a prompt or a request, belongs to its caller: one stub per caller. A write whose content differs per box is one stub per box. **[R]** `design-drafter draw-from-code` never joins the stubs of a step view, and the step layout refuses a stub that leaves two steps. **[L]** In a hand-written view, join only real queues.
- **[R+C] LINK/PAIR.** A request and its answer are one line. The chip names the request. Above the arrow goes what is sent, and below it what comes back: a call has a `←` line below its arrow, such as `← doc, failed checks`. A one-way send, such as a spine queue, has nothing below. An input's `← User` sits below too, since it comes in. So the left edge of a step view holds only what starts a step. **[R]** `design-drafter draw-from-code` pairs an answer with its request's stub, as `answer`. A call with no answer channel, such as a command, takes its words from the notes' `reply:<channel id>`. **[C]** In a current design, `design-drafter check` fails an input chip whose channel is an answer. **[C]** In a current design, `design-drafter check` fails a call whose stub draws no reply, and a one-way send that draws one. **[R]** At L0 two components share one line too: it points the way of the request, and the answer follows `←` as its last cargo line, from the edge's `back`. **[C]** In a current design's system view, `design-drafter check` fails two lines that join the same two components.
- **[R] LINK/ANSWERED.** A line whose answer comes back on it has an arrowhead at each end, in every layout. A true one-way send keeps one head. The key reads "asks and gets an answer" for two heads, and "sends" for one. Each entry shows only when its kind is drawn. **[R]** A stub with `answer`, a system edge with `back`, and `answered: true` on a focus grid's external, flow or output draw it. A system view's key adds no entry for it: its `←` line says what comes back. Once a focus view draws anything below a stub, its key's line entry reads "→ above: sent, ← below: received" in place of "sends". A branch of a two-way tree has one head, at its target.
- **[C] LINK/TRIGGER.** Readers learn about tcache bytes only from a queue message carrying a `TCacheRead`. Every ring-reference line needs the message line that delivers its reference; a reference with no trigger is a gap in the diagram. An external reader needs no trigger.
- **[R] LINK/MARKERS.** Arrowheads are `<marker>` elements; `fill: none` is scoped to the line classes.
- **[C] LINK/LABEL.** An arrow has at most one label, of at most four words. A label is all in backticks or all plain: mixed, the halo of one part clips the other. **[R]** Its halo takes the fill it sits on.

## LAYOUT — the canvas

- **[R] LAYOUT/VIEWBOX.** The `viewBox` is 830 wide with about 20 px of margin. A focus view grows up to 920 so its stubs' text fits after the chips; a system view stays 830. **[C]** A view wider than 920 is a finding: shorten a name, a note or a label.
- **[R] LAYOUT/GRID.** Boxes sit in columns in flow order. In a `system` view the renderer picks every cell (`SYSTEM/*`). In a `focus` grid you give `col` and `row`.
- **[R] LAYOUT/GUTTER.** A gutter that a queue line crosses has room for its chip.
- **[R] LAYOUT/NO_BUS.** No shared bus band: lines share a run only as a tree (`ROUTE/ENDS`).
- **[C] LAYOUT/SCREEN.** A picture is at most 730 px tall in its `viewBox`: 640 px at 728 px width, one screen with its caption and three lines of parts. The finding names what to shorten.
- **[L·reader] LAYOUT/FOLD.** Fold off-question parts into a muted row or the inventory.
- **[C] FOCUS/FIT.** The renderer refuses a focus spec its two layouts cannot hold, and names this rule:
  - the areas all hold wait chains, or all sit in a grid;
  - in a chain view a queue releases only a wait in the bottom area;
  - in a grid a flow goes to the right neighbour, straight down, or down and across, unless it is a feedback flow;
  - in a grid no area sits below a feedback flow's writer or target, in the way of its line;
  - in a grid an output leaves from the last column, and only a second producer outside that column takes a label;
  - in a grid a second producer's line reaches the output without cutting a feedback line;
  - in a grid an input from the left edge reaches an area with no area left of it in its row;
  - in a chain view the release that comes down into a lower area clears that area's role, so the role is short;
  - in a grid at most two trees run across the gap under one row;
  - in a step view a forward flow goes to the next step, a way back goes up, and a stub leaves one step;
  - in a step view two ways back nest or stay apart, and no entry reaches a step inside a way back's span;
  - in a step view no box is drawn outside the skill, so a person is the far end of a chip (`LEVEL/BOX`).
- **[R+L·reviewer] FOCUS/WAITS.** **[R]** A wait is a round-cornered chip with a pause mark, named after the one event it waits for; a chain of waits is chips joined left to right. The pause mark is never orange, so a wait reads as a wait whether or not it is proposed. The event that releases a wait enters its chip vertically. A wait that some items never need has a muted skip path around it, labelled with the condition in at most four words (`no blobs`). The legend says once that a wait is skipped when its event is recorded; that bypass is not drawn per wait. **[L]** Which waits exist is yours: draw an `&` of needs only for a true join whose needs are all known when the item parks; otherwise the drawing hides what happens when an event comes early. A wait chip has no sub-line.
- **[R+L·reader] FOCUS/FEEDBACK.** **[R]** A later area that updates an earlier one is a feedback flow. It is dashed, routed under the last row, and enters the target's bottom. Its label sits on the run under the last row. **[R]** In a step view a feedback flow leaves the writer's left side and runs up a lane left of the column. It enters the target's left side, below its entries. The narrower loop takes the inner lane. Its label sits in the gap above the writer, and the column widens to hold it. **[L]** Draw such an update as a feedback flow, not a note.
- **[R] FOCUS/JOIN.** A second producer of a grid output joins its line at a dot right of the tile. From the last column it leaves the area's right side. From the bottom row it runs under the last row, above the feedback lanes. Elsewhere, or when that run would cut a feedback line, it runs just above its own row. Its label, such as `REJECT`, sits on that run.
- **[C] FOCUS/COUNT.** About four waits per area, and at most five. More means the chain should be split (design-review `STATE/FEW_STATES`).
- **[C] TYPE/FIT.** The renderer refuses a type spec with more than three outcomes, with a loop back from an outcome that is not the first, or with a label that does not fit before its queue chip.

## SYSTEM — the lanes of an L0 view

L0 draws what runs alone and what crosses between them, and nothing else.
A current design's L0 is the who-view (`CURRENT/CUT`). The lanes below draw a diff's L0, and a current L0 the who-view refuses.
So the reason for a split is readable from the boundary: who writes, who reads, through what, and what runs each side.
The picture reads like an L1 view: one direction, one role per side, one line per broadcast.

| System | Component | Shared store | Row |
| --- | --- | --- | --- |
| silver | tile, external peer | tcache | groups a tile owns, hosted crates |
| a skill | agent, program, person | group of file types | files only the program uses; helper agents |
| other | process, service, person | table, topic, file, bucket | private state |

- **[R+C+L·reader] SYSTEM/BOX.** A box of a system view is a component or a shared store. A component runs alone, owns alone, and talks only through named channels. A shared store has a writer and a reader that differ. **[R]** `design-drafter draw-from-code` never draws a fact that has an owner, and lifts each relation of a part to its top owner. **[C]** `design-drafter check` fails a system-view node whose inventory `Level` is not `L0`. **[L]** For a hand-written current design, you apply the session test and the three-part test.
  - The session test: whatever runs in its own session, with its own context, is a component. It gets its own box, and owns what it produces.
  - Instructions an agent follows in its own session, such as skills, are part of that agent. They appear only when its box opens at L1.
  - In silver, a tile on its own thread is a component. A hosted crate inside it is part of that tile.
  - A part with an owner, such as a skill, a module, a step or a hosted crate, belongs to its owner's L1 view.
  - A store only its writer reads, or nobody reads, is an owned-state row of its writer.
  - A queue, a command or a prompt is a chip on its line. An answer rides its request's line (`LINK/PAIR`).
- **[R+C] SYSTEM/BOUNDARY.** A system view draws every crossing between two components, or names its fold. Each store shows its writer and its readers. File types with the same writers and the same readers are one box. A store only its writer reads is an owned-state row. A store its reader also writes shows that write. A store is whatever one component writes and another reads, inside the design's folder or not: the code tree is one. A store that nothing in the system writes is an input, named in a row of its first reader. **[C]** In a current design, `design-drafter check` fails two store boxes with the same writer and the same readers.
- **[R+C] SYSTEM/GUARD.** In a system that mixes programs and agents, every component has its kind label, such as `PROGRAM` or `AGENT`. It means the same as on a step (`GUARD/KIND`), and the key of each picture that draws it defines it (`TEXT/LEGEND`). **[R]** `design-drafter draw-from-code` takes the label from the extractor's vocabulary. **[C]** `design-drafter check` fails a component with no kind label in a system whose labels differ. It also fails two components of one inventory `Kind` with different labels.
- **[R] SYSTEM/LOOP.** The body reads left to right in four columns: source, writers, tcaches, readers. The band on top is the way back and reads right to left. Without a band tile, the one queue that answers the top writer runs over the top as a single line. So does a reader's write into its own lane, from the reader's top into the store's top.
  - The way out lies under the body and reads right to left: a store the last reader writes for an external. Its write leaves the bottom of the last reader. Its reference ends on the external. An external that only reads sits in the source column on its row.
- **[R] SYSTEM/LANE.** Each tcache has a lane: its write, the tcache and its ring reference lie on one straight line. The trigger runs straight under the tcache. A second queue from the writer to the same reader runs under the trigger. One trigger serves a writer and reader pair, under the last lane they share. A lane whose writer sends its reader nothing has no trigger.
- **[R] SYSTEM/STACK.** Writers form one column, in lane order, each spanning its lanes. A message between two neighbouring writers is a hop down that column. Readers form one column. A lane's row belongs to the reader its writer triggers, and that reader spans every lane it is triggered for. A reader told second-hand sits above that row. A tile that reads no tcache sits next to the reader it exchanges a message with: above it when declared before it.
- **[R] SYSTEM/SIDES.** A side of a box carries one role: reports leave on the right, references enter on the left, reader-to-reader messages use top and bottom.
- **[R] SYSTEM/BUNDLE.** A broadcast is one line with one chip. References fan out from one dot, reports join one spine. A trunk is orange when any branch is. Lane triggers are never bundled.
- **[R] SYSTEM/COMPACT.** A tile with no owned-state row is 44 px tall: its name and its role.
- **[C] SYSTEM/FIT.** The renderer refuses a design that the lanes cannot hold, and names this rule. The extra relation then becomes a row or stays in the inventory (`LAYOUT/FOLD`). Lanes fit when all of these hold:
  - one write line per tcache, plus at most one from its reader in the whole view, and each writer's lanes are next to each other;
  - at most one band tile, with one report queue and one command queue; without one, at most one queue from the reader column back to the top writer;
  - a reader's lanes are next to each other; a reader told second-hand reads one tcache;
  - each tcache has at most one reader that its writer triggers; with none, it has exactly one reader;
  - a message between two writers joins neighbours in the column, one per gap;
  - at most one way out: the last reader writes it, and one external reads it;
  - a tile that reads no tcache exchanges a message with a reader;
  - a gap between two readers holds one message, so the answer of a request and response pair rides its request's line as `back`;
  - a rail passes only compact tiles that send no report;
  - the roles, rows and cargo fit the 830 px canvas.
- **[C] SYSTEM/CALM.** Counted on the finished SVG, also for a hand-drawn system view:
  - 0 crossings;
  - 0 sides with both an entry and an exit;
  - 0 parallel runs (two lines 24 px apart or less, for 60 px or more);
  - at most 1 line with two or more bends;
  - at most 50 px of detour, the way back without a band tile excepted;
  - at most 24 px of leftward travel per line outside the band, that way back and the way out;
  - no chip repeats, except one lane trigger per lane.

## ROUTE — clean connections

- **[R] ROUTE/ORTHOGONAL.** Lines have right angles (`H`/`V`), never free curves.
- **[R] ROUTE/PORTS.** A line leaves and enters a box at the middle of a side, or at an even split of it. In a system view `SYSTEM/SIDES` decides.
- **[R] ROUTE/CORRIDOR.** Long lines run through empty corridors between rows, never through boxes. **[C]** Checked on every SVG.
- **[C] ROUTE/ONE_PER_PAIR.** One line per ordered pair of boxes and queue. A broadcast is one line with an arrowhead per consumer.
- **[C] ROUTE/NO_CROSS.** Zero crossings. If a link would cross others, write it as a row in the box instead.
- **[R+C] ROUTE/ENDS.** Every line has one source and one target that a reader can trace. Lines share a run only as a tree: one end is single, each branch leaves at a dot, and every branch means the same thing. A run where lines both merge and fork is never drawn. **[R]** In a grid, the flows of one box into the next row leave from one port, as one tree. A branch has its trunk's class, so a write joins a write in green. Two trees whose runs overlap in one corridor take lanes 12 px apart; a third is refused (`FOCUS/FIT`). A tree whose port meets the other's drop takes the upper lane. When no order avoids that, the view is refused. **[C]** On every SVG, `design-drafter check` fails two lines that run along each other for over 3 px. It fails a line that ends inside another with no dot, and a branch of another kind than its trunk. A tap keeps its own kind, and a line that ends where another starts continues it.

## GEOM — what a preview would show

- **[C] GEOM/CLIP.** No text is wider than the box it sits in, and nothing leaves the canvas. Widths come from a glyph table of the fonts used.
- **[C] GEOM/OVERLAP.** No text lies on other text, no line runs through text, and no two boxes overlap.
- **[R+C] GEOM/NEAR.** A stub's text hugs its own line, about 2.5 px off it, so each text reads as that line's. **[R]** Any other line keeps three times the gap to the own line. Another stub's chip or text keeps three times that gap too. **[C]** `design-drafter check` measures each block of far lines or cargo on one side of its line. It fails a block nearer another line than that, such as a stub's line, a hand-over or an input. It also fails a block nearer another stub's chip or text than that.
- **[C] GEOM/METRICS.** With Chrome present, no text run is more than 3 px wider than the glyph table says. A finding means the machine's fonts differ.

## TEXT — sizes and wording

- **[R] TEXT/SIZES.** Four sizes: 13 px semibold for names; 11 px semibold for wait and key names; 10 px for roles, cargo, rows, labels, notes, far ends and chip text; 9 px caps for kind labels. Text is never orange. Backticks in a spec make mono.
- **[C] TEXT/NO_FOOTNOTE.** Outside its boxes a view carries only the legend, one far-end line per output stub (`LEVEL/STUBS`) and the notes `BUDGET/NOTES` allows. No header row such as `IN · SPINE QUEUES`: position says it. No asterisks: a condition is the label of the skip path it controls.
- **[C] TEXT/SENTENCE.** A sentence in a goal, a layer line, an overview, a purpose or a term has at most 25 words.
- **[C] TEXT/NO_RULE_ID.** No doc cites a rule ID. Its reader does not know the rules, so the text says in plain words what a rule does.
- **[C+L·reader] TEXT/TERMS.** A word the reader may not know is defined where the reader first meets it. **[L]** Where a word of the system must stay, such as a step's name, define it under `terms` in the notes, in one sentence. Keep the list to about six terms. **[R]** A term matches only as a word: `facts.py` names a file and does not use the term `facts`. The doc head defines nothing: a definition sits beside what it defines. Prefer a role, a cargo or a `shows` line that says what the word means where it first appears. Every term left goes into one collapsed **Terms** section that ends the doc. A closed view's **Legend** line also holds the terms only that view uses, so the view stands on its own once opened. **[C]** `design-drafter check` fails a term that nothing else in the doc uses, and a definition of two sentences. It fails a kind label drawn in a current design with no meaning. `TILE`, `TCACHE`, `EXTERNAL` and `SYSTEM` are exempt: the reader knows them (`READ/NEWCOMER`).
- **[L·reader] TEXT/EARN.** Text enters a picture in this order: names; roles (`SHAPE/ROLE`); cargo (`LINK/CARRIES`); labels on arrows whose trigger is not the name of the box they enter; notes. Keep a note only when a reader would guess wrong without it. A fact the reader would merely not know stays in the inventory, except what a box does, what a queue carries, and what a box is for (`DOC/PARTS`).
- **[C+L·reader] TEXT/NO_ECHO.** No run restates the name beside it: `ParentImported` over "parent imports"; "EL verdict" on an arrow into `Verdict`. No run restates the layer's Problem, Decision or Expected. Test: delete the run; if the picture still says it, the run stays deleted. A role adds at least one word the name lacks: `ColumnTracker` · "tracks columns" fails, "counts custody columns per block" passes. `design-drafter check` catches an echo whose word stems repeat; an echo in other words is yours to catch.
- **[C+L·reader] TEXT/ONCE.** An explanation is drawn once, in the view that owns it. Type parameters and signatures belong to L2. A state inside one tile is explained in that tile's L1 view. Other views use the bare name. A role and a cargo are labels, not explanations: they repeat wherever their box or queue is drawn, always in the same words. `design-drafter check` catches a note or label repeated word for word in two views.
- **[L·reader] TEXT/PLAIN.** Write so a newcomer understands each line on first read. Three principles, for every goal, layer line, role and purpose:
  1. **Tell one case, never the category.** A Problem is one sequence a reader could watch: who acts, on what, and what someone then sees. A sentence that covers several cases is split, one case per layer pair. The goal keeps only the shared symptom and its measured result.
  2. **Use only nouns the reader already has:** a spec term, a basic silver term, a name drawn in this view, or a word an earlier line introduced. The author's own shorthand is none of these.
  3. **The retell is the test, and the code is the judge.** The newcomer retells each Problem as a case ([show.md](show.md) question 11). A guessed step goes back to principle 1. A retell the code contradicts is a wrong statement.
  - Before: "Blocks shared one `Waiting` holder and envelopes another, one cap each, so one wait could fill the next one's room."
  - After: "Envelopes waiting for their block, for the EL verdict or for their columns shared one `Waiting` map with one size limit. Envelopes in the first and last wait could fill it, so an envelope arriving for the verdict was dropped."
  - The lines of [example/bprime.v4.md](example/bprime.v4.md) follow all three. Code names stay exact and in mono. A row inside a box says what the tile does, not the name of the module that does it.
- **[R] TEXT/LEGEND.** The legend is one row of at most six entries: the codes this view uses that carry no kind label, then an orange outline and line labelled "orange = proposed", right-aligned. No other swatch is orange, also when every instance in the view is proposed: a swatch shows the shape, and colour stays the one code for "proposed". A skeleton keeps the legend. In a current design, each kind label the picture draws adds an entry with its meaning, such as `AGENT: an AI model following instructions`. These entries take a second row when the first is full, and do not count toward the six. A current design has no "proposed" entry, so it may hold six others. A view that draws a stub's `←` line holds "→ above: sent, ← below: received" (`LINK/PAIR`). **[L]** An entry may state the one rule its shape always obeys, such as "waits for this event; skipped if recorded".

## READ — time to understand

- **[R] READ/ENTRY.** A view has one entry: the left edge, where the item the view follows comes in. The main path runs left to right. A second chain sits below the first, with its first chip on the same left edge.
- **[L·reader] READ/TRACE.** The main path is readable from names and arrows alone. If a note is needed to pick the next arrow, change the structure in the spec; do not annotate it.
- **[C+L·reader] READ/HALF.** At half width box names stay legible and the main path can still be traced. `design-drafter check` writes `<view>.430.png`; you judge it.
- **[C+L·user] READ/NEWCOMER.** The doc is optimised for time to understand. Its reader is a consensus engineer who knows the Ethereum specs and silver's basic vocabulary (tiles, tcaches, spine queues), but not this design. **[L]** Before a new or changed doc is shown, one fresh reader agent with that brief reads the finished doc and its pictures, and nothing else. It explains the design back and lists what it guessed ([show.md](show.md) step 3). A wrong statement is fixed in its slot: a role, a purpose, a cargo, a goal, a line, a term or the structure, never an extra note or a new section. **[C]** `design-drafter check` prints `READER NOT RUN`, with the views concerned, until `design-drafter explained` records the read. Any change to what a reader sees makes the record stale: the title, the goals, a caption, the layer text (pairs and Expected), or a picture. **[C]** `design-drafter agree` and `design-drafter pr` refuse a doc whose read is stale (`FLOW/STATE`). The reply's first line is the reader's result.


## GUARD — what makes a step hold

A design of an agentic system mixes steps a command enforces with steps only an agent's judgment guards. A reader must see which is which.
These rules apply to a design whose inventory has a `Guard` column.

- **[R+C] GUARD/KIND.** Every step has one guard. `deterministic`: a command is the step. `checked`: an agent works, and a command stops the flow until the result is right. `agent-only`: only rules guard it. **[R]** A step has no kind label: the owner of the canvas does every step, and the key says so once. A checked step's call to its gate command ends in "until it passes", unless the gate is an earlier step's command (`GUARD/RETRY`). A gate the step does not call stays in the inventory's `Guard` column. A flow takes the guard of the step it leaves. **[R]** `design-drafter draw-from-code` reads the guard from the step: a `Gate:` line and a first sentence "Run `design-drafter …`" make it deterministic; a `Gate:` line alone makes it checked. **[C]** `design-drafter check` fails a `Guard` cell outside the three, and a spec `guard` that differs from the inventory's. Outside a step view, it fails a box with no kind label in a view whose boxes have different ones. In a current design, it fails any such box with no kind label, also when all labels match. At L0 a component takes the kind label of what runs it (`SYSTEM/GUARD`).
- **[L·reader] GUARD/NAMED.** Each agent-only guard names its rule ID and who checks the judgment: a reader, a reviewer or the user. In a skill's file the step cites the rule, and the rule's tag names the checker.
- **[C] GUARD/BARE.** `design-drafter check` fails an agent-only step or transition whose `Guard` cell names no rule ID or no checker. `design-drafter draw-from-code` prints `BARE` for a step that cites no rule, `UNKNOWN RULE` for an ID no rules file defines, and `UNKNOWN GATE` for a command `design-drafter` lacks.
- **[L·reader] GUARD/ONE.** A step is a command or a judgment, never both. Split a step that runs a gate and then asks for an unchecked judgment.
- **[L] GUARD/FORMAT.** Every file an agent writes for a program has a named format. The command that reads it validates it. It refuses with the rule ID, the key and the fix. The command run before the agent's step prints the format.
- **[R] GUARD/RETRY.** A checked step whose gate is an earlier deterministic step's command reruns that step. It draws as a way back to that step, not as a call. The earlier step's flows carry the program's verdicts in brackets: `[gaps]` into the checked step, `[no gaps]` on its hand-over. You word them as `fail:<step id>` and `pass:<step id>`. The key says "[ ] a program checked this". The files the checked step writes and the program reads draw as a read into the earlier step.

## LEVEL — where a view sits in the zoom tree

- **[R+L·reader] LEVEL/ADDS.** A view adds one kind of thing to the view above. So going down is a zoom: L0 says who runs and who asks whom, and nothing else.

  | Level | Adds | In a skill | In silver |
  | --- | --- | --- | --- |
  | L0 | who runs, one responsibility each, who asks whom | person, agents, program | tiles, externals |
  | L1 | one box opened: its parts, and its L0 lines by name | skills; requests, replies, prompts | subcomponents; spine queues, tcaches |
  | L2 | one part opened: its order | steps; commands, files | a type's states |

  - Silver's L0 is decided with its first current design: tiles only, or the lanes view.
- **[R+C] LEVEL/CARRY.** Every line that touches a box is a named end in the view that opens the box. **[R]** A line every box of the view shares is drawn once, from the canvas's edge. When a box has more stubs than it may hold, a stub whose far end no other line names stays first. Below L1, a fold names the deeper view that draws it. **[C]** In a current design, `design-drafter check` fails an L0 line of the opened box whose other end the L1 view names nowhere.
- **[C] LEVEL/CAPTION.** A view's caption starts with its level, then its node and parent, such as `L1 · BEACON STATE · in system`.
- **[R] LEVEL/ONE_NODE.** A view draws the children of exactly one node. Siblings of that node stay collapsed.
- **[R] LEVEL/STUBS.** An output stub is the chip plus its far line, which starts after the chip just above the arrow: the cargo, then the far end, as in `newPayload → Boundary`. A stub with no chip, such as a hand-over, starts its text where a chip would sit. The stub grows first: the two parts stack as two lines only when one line would widen the canvas past 920 (`LAYOUT/VIEWBOX`). Just below the arrow sits only what comes back (`LINK/PAIR`), then how often a step calls (`GUARD/KIND`). A system view keeps its cargo under the chip on a lane, and beside it on a vertical line. The text of one stub never reaches the next. An input stub is the chip, with its cargo under it or on its arrow. **[R]** From its arrow on, a far line takes the foreground colour, so the box at the far end stands out from the cargo. **[L]** Other variants and sources stay in the inventory.
- **[C] LEVEL/ORDER.** A full-design doc orders views top-down by level.

One idea carries the L0 rules down: a view draws the children of one box, and everything else is a named end.

| View | Canvas | Box | Split by | Ends (never boxes) |
| --- | --- | --- | --- | --- |
| who | the system | component | who runs it | externals |
| tile focus | the tile | subcomponent, wait holder | what it holds or waits for | queues, tcaches |
| module graph | the program, or a module | module | import | the command that enters |
| skills | the agent | skill | kind of request | the user's requests, a program every skill calls |
| steps | the skill | step | order | commands, prompts, stores, sibling skills |
| type | the type | state, outcome | lifecycle | queues |

- **[R+C+L·reader] LEVEL/BOX.** A view after the first opens one box. Its canvas is that box, and its boxes are the box's direct children, all of one kind. Anything else is the far end of a stub, never a box. **[R]** `design-drafter draw-from-code` names the canvas after the opened box. **[C]** In a current design, `design-drafter check` fails a canvas whose name differs from its caption's node, at L0 excepted. It fails an `external` box below L0. It fails an area whose inventory `Owner` is not the canvas, unless its `Level` names this view. **[L]** In a hand-written view, you apply the same test.
- **[C+L·reader] LEVEL/APART.** A view says once what its boxes are split by: its `shows` line names it, and the legend names the kind of box. Swap test, at every level: exchange two sibling roles; if the picture still reads right, both are too thin. **[C]** `design-drafter check` fails two boxes of one view whose roles have the same word stems.
- **[C] LEVEL/SPAN.** In a current design, a view below L0 has at most 9 boxes, 10 chips and 2 stubs per box. A step view's hand-over through the bottom is no stub. The finding names the next fold: a subtree to its own view, a shared base to the fold row, or a re-entry to the view above.
  - 9 is the densest module graph a newcomer read without a complaint. `BUDGET/BOXES` keeps 12 for a hand-written view.
- **[R+C] LEVEL/WHOLE.** In a current design, every child of the opened box is a box, or the canvas names it in its fold row. A child drawn inside a deeper view's box counts as drawn. **[R]** The fold row is one muted line inside the canvas's bottom edge: "not drawn: `design.py`, `svg.py`, which most modules import". It counts as a note (`BUDGET/NOTES`). **[C]** `design-drafter check` fails a child that is neither a box nor named in the fold row.
- No store gets a purpose line. Its role at L0 explains it once (`TEXT/ONCE`). Below L0 it is a far end, and its stub says which files a step writes (`LINK/CARRIES`).

## FLOW — ways back, hand-overs and entries in a picture

- **[R+C+L·reader] FLOW/LOOP.** A way back is drawn as a feedback flow. Its label says what sends the item back, in at most four words. The label names who causes the way back, in the active voice: "user sends one back", never "after a fix". A cause outside the system says so: "others edit the code", never "the code changed". A flow that waits for someone's word carries that word as its label. **[R]** `design-drafter draw-from-code` reads a way back from the `Flow` table and from a step's "repeat step N". **[C]** In a current design with a `Flow` table, every event is a chip, a label, or a line under `Not drawn`. `design-drafter check` fails any other event. **[L]** A loop is never a note, and never the word "until" in a `shows` line alone. A retry inside one step is no way back: its call ends in "until it passes" (`GUARD/KIND`). A retry that reruns an earlier step is one, named for who causes it: "Agent filled the gaps" (`GUARD/RETRY`).
- **[R+C] FLOW/ENTRY.** In a current design, every box of a view that has flows or stubs is reached. A flow enters it, an entry stub names who starts it, or its note names its caller. A module view's canvas imports each of its boxes, so it needs none. **[C]** `design-drafter check` fails a box with none of the three.
- **[R+C] FLOW/HANDOVER.** A hand-over between two siblings shows at three places, in the same words. The parent view draws a flow between the two boxes. A hand-over on the user's word shows in the parent view as that request entering the receiver. The giver's view draws a stub with no chip, whose far end names the receiver. The receiver's view draws an entry stub. A hand-over on someone's word carries that word. **[R]** The hand-over out of the last step leaves through the canvas's bottom: the chain goes on elsewhere. A tail skill, which no user's request enters, draws no hand-over out: its callers draw the way back. **[C]** In a current design, `design-drafter check` fails a hand-over whose far end the parent view does not draw as a box.
  - A stub with no chip is a hand-over. A stub with a chip is a call. The legend needs no extra entry.
- **[R] FLOW/FOLD.** When a step view is refused or over budget, `design-drafter draw-from-code` folds in this order. It names each fold in `Not drawn`, with its home view:
  1. a re-entry from a sibling into a middle step, which the parent view draws;
  2. a second entry event of the first step;
  3. a second way back into one step with the same label.
  - Never folded: a way back inside the view, the entry of the first step, a write, a prompt to another agent. A step keeps at most two stubs on its right: a hand-over first, then a prompt, then a write, then a command.

## DOC — the markdown doc and its SVGs

`design-drafter build` writes `<design>.v<N>.md` and one `<design>.v<N>.<view>.svg` per view. Nobody edits them. The user reads the doc in the T3 side viewer and folds each layer, by clicking its title, once it is settled. The doc carries no inventory pointer; the revision lives in the inventory. Only a current-design doc opens with an overview (`DOC/OVERVIEW`), and only a current-design doc closes its deeper views (`DOC/OPEN`).

- **[R] DOC/SECTION.** The doc has the `#` title, then `## Goals` in a diff or the overview in a current design (`DOC/OVERVIEW`). A diff's goals are a table, one row per goal (`GOAL/FLOW`). Then comes one `<details>` block per view in level order: a `<summary>` with the caption, the layer text and the image. Under the image sit the zoom lines (`DOC/ZOOM`) and the parts list (`DOC/PARTS`). An L2 view adds one Rust block with the type's signatures. A current design ends with a collapsed **Terms** block (`TEXT/TERMS`). **[L]** A folded block hides its layer, so each block must stand on its own: no "see above".
- **[L·reader] DOC/NO_DETAILS.** A view has no free-form Details list. What a reader needs has a slot: the picture (a role, a cargo, a note), the layer text, the parts list, and in a current design the overview. Anything else stays in the inventory. A diff doc has no overview and no word list: its goals do that job, so it can go into a PR as is ([design-diff](../design-diff/rules.md), `DOC/PR`).
  - Before, this rule forbade any explanation outside the picture and the layer text. Four newcomer reads of the self-design then met roles they could not decode and codes nobody explained.
- **[R+C+L·reader] DOC/OVERVIEW.** A current-design doc opens with an overview, because its reader may know nothing of the system. **[L]** You write `overview` in the notes: two to five plain sentences that say what the system is for and name its main parts. **[R]** Nothing follows it but the views: no list of pictures, since each view's summary says what it holds. The head holds no legend: each picture's key defines its kind labels (`TEXT/LEGEND`), and the doc ends with the **Terms** (`TEXT/TERMS`). No section says how to read a picture: its own legend does. The facts hash sits in the comment that ends the doc. **[C]** `design-drafter check` fails a current design with no overview, and an overview outside two to five sentences.
- **[R] DOC/OPEN.** A current-design doc opens only its L0 view. Every deeper view is closed: one line with its caption and what it shows (`CURRENT/LINES`). So the reader gets the whole system in about one screen, and opens a deeper view only on demand. A diff doc and a drift doc keep every view open.
- **[C] DOC/BUDGET.** The first screen holds the head and the L0 picture: `3.3 × head words + 30 + picture height × 728/830` is at most 1,000 px. The head is everything before the first view's block. Any one view holds at most 120 words beside its picture. `design-drafter check` prints the three terms.
  - One screen is 1,000 px at 728 px width, with 16 px text. There a head word costs about 3.3 px, measured once on a head with lists.
  - A word budget alone cannot see the picture: 250 words passed while the open part ended near 1,250 px.
  - A tall L0 pays with a shorter head: bprime's L0 leaves about 107 head words.
  - 120 words is the text of a view with four boxes that open. What the doc leaves out stays in the inventory: every purpose, the `Flow` table and the `Not drawn` list.
- **[R+C+L·reader] DOC/PARTS.** Under a current-design picture a list has one line per box that a deeper view opens: its name and what it is for. Any other box has its role, and gets no line. **[L]** The purpose is one sentence of at most 20 plain words. It says why the box exists or what someone gets from it, not how it works: "catches mistakes before a person sees them", not "runs every mechanical rule". It adds to the role and never repeats it. **[R]** In a current design the purpose comes from the box's entry in the notes. The inventory's `Purpose` column keeps the purpose of every box. A name that no view draws as a box gets its line in the views where an arrow ends on it. At L0 of a current design, at most two more components get a line, of at most 16 words. Each gives a reason the role lacks, and you mark it `apart: true` in the notes. A lanes L0 gives every component a line. A store and an external have none: the role says it. A diff view may give `parts` rows in its spec, and its list is drawn the same way. **[C]** `design-drafter check` fails a current-design box that opens and has no row, over two more rows at L0, a component with no row in a lanes L0, a current-design row for another box that does not open, a row that names nothing its view draws, a purpose of over 20 words or two sentences, and a purpose that only restates the name and the role.
- **[R+C+L] DOC/CLOSED.** In a current design, the reader sees which boxes open and why the others do not. **[R]** A box that opens carries no mark: its view is nested under the picture. Under the picture, **Boxes without a deeper picture** gives one line per reason. Each line starts with a bold label, then the boxes, then the explanation. **[L]** You word the reason as `closed` on its role in the notes: a short label, then one sentence. Example: "Nothing deeper to show. Each starts fresh with one brief, a written task, and returns one answer." Keep each reason to one kind: planned work, or nothing inside. Define any term the label leans on. **[C]** Every component or part a view draws as a box opens a deeper view or has a reason. A step and a state are leaves: below them is code. `design-drafter draw-from-code` prints `MISSING` for a box with neither. `design-drafter check` fails it, in a hand-written current design too.
- **[R+C] DOC/ZOOM.** A reader moves between levels by name. A view is named by the level and node of its caption, such as ``L2 · `diff` ``. **[R]** A view opens the box its caption names, when a view of a higher level draws a box of that name. In a diff, such a view has an **Inside** line: the box it opens and the view that draws it. A diff's parts list names that view after `Opens in`. A box that opens and has no line is named in a **Zoom in** line. A current-design view has none of these lines. It sits inside the `<details>` of the view whose box it opens, so opening a box zooms in. **[C]** In a current design, `design-drafter check` fails a view after the first whose caption names a box that no higher view draws.
- **[R] DOC/STANDALONE_SVG.** Each SVG carries its own theme tokens, the style rules it uses, its markers, `xmlns`, `width` and `height`. **[C]** An SVG that differs from its spec is a finding.
- **[R] DOC/ESCAPE.** In a table cell, `|` becomes `\|`. `<` and `>` outside code spans become entities; inside `<summary>` a code span becomes `<code>`.
## CURRENT — the current design, from facts

A current design draws what exists. Its facts come from a tool, its wording from notes, and its drawing from the same hand-tuned kinds as a design.

- **[R] CURRENT/CUT.** `design-drafter draw-from-code` writes specs in the existing kinds, never a new layout. L0 is a who-view: a `focus` grid whose canvas is the system. Its boxes are the components, by the session test (`SYSTEM/BOX`). An external enters on the left. One line joins each pair that talks, with two heads when the answer comes back (`LINK/ANSWERED`). A line has no chip and no cargo, and no store is drawn. When the grid refuses the graph, L0 is the `system` lanes view, cut by `SYSTEM/BOX` and `SYSTEM/BOUNDARY`. A program is a leaf: its modules are rows of the inventory, drawn nowhere. A skill's steps are a step view (`layout: steps`): one column, in their written order. A skill's ways back, hand-overs and entries come from the `Flow` table and the "repeat step" lines (`FLOW/LOOP`). The skills view is the path of one request. Each box carries the kind label `SKILL`. Each user's request enters its skill on the left; a second one into the same skill goes to `Not drawn`. Replies to an external and prompts to another component leave on the right, two per skill. A program the agent calls leaves from the canvas's edge (`LEVEL/CARRY`). A skill that only hands over sits in column 1; the others sit in the last column. The skill folders' `## Flow` tables become the inventory's `Flow` section; the doc does not show them (`DOC/BUDGET`).
- **[R] CURRENT/FOLD.** In a lanes L0 only two things fold, in this order: a helper with its lines, and a further reader of the way out. A message or a write between two drawn boxes never folds. If the lanes refuse one, `design-drafter draw-from-code` fails with `SYSTEM/FIT` and names it.
  - A helper is a component that exchanges messages with one component and writes no shared store. When its messages fold, it is named in one row of that component, such as "starts Reader, Reviewer". The row is text with no bar: the words say it starts other components, while a bar means owned state. A step view folds by `FLOW/FOLD`. `design-drafter draw-from-code` prints each `FOLD` with the rule. The inventory's `Not drawn` section lists every fold under its view, and names the views that draw it. The doc does not repeat them (`DOC/BUDGET`). A width refusal is fixed in the notes; only structure stays folded.
- **[R] CURRENT/RUN.** A step's command is one it runs, not one whose output it quotes: `` `design-drafter check` prints `` is no call.
- **[R+C] CURRENT/LINES.** A current-design view says what it shows in at most two sentences. **[L]** The first sentence opens with what someone gets once the opened box is done, and why they can rely on it. The second says who or what starts each way back, and what the box never touches. Never retell the boxes in order. Name a box only for when it repeats. Use the boxes' names exactly, never a synonym, since every new word costs the reader a lookup. Good: "You get pictures of today's code you can trust: structure is read from the code, and only the words come from the Agent. Nothing here changes the code; when someone else edits it, Draw runs again." Bad: "Your request picks one of four instruction sets", which renames skills and lists them. You word it as `shows`, and `design-drafter` puts it in the view's summary line, after the caption. So a closed view says what opening it gives. Its caption names the box the view opens (`DOC/ZOOM`). A current-design view has no problem, decision, Expected or goal: those belong to a diff. **[C]** `design-drafter check` fails a `shows` of three sentences or more, and a `shows` that opens with a box name of its view.
- **[C] CURRENT/EXTRACTOR.** `design-drafter draw-from-code` refuses a folder no extractor reads. Two extractors exist: one reads a skill folder, one a silver checkout. Reading silver needs `ast-grep`; without it the command refuses and names the install. A skill's files table states readers in a `Read by` column; a table without one has `design-drafter` read the files you write.
- **[L·user] CURRENT/HAND.** Silver's L0 parts and interfaces come from `design-drafter draw-from-code`. Only the doc spec, the views, and L1 and deeper rows are written by hand, from the `ast-grep` rules in `facts.yml`. They follow the current-design format, and the `source` line says so.
- **[R] CURRENT/SILVER.** On a silver checkout, `design-drafter draw-from-code` reads L0 from production code only. Tests, benches, examples, inline test modules and `crates/e2e/` are left out. A tile is a type with `impl Tile<SilverSpine>`. A call site belongs to the tile in its file, else to the one tile of its crate. A hosted crate's site belongs to each tile whose crate depends on it and whose tile file names it. A site's spine queue comes from its receiver's queue field, else the message type its text names, else a bare identifier's binding. A tcache read is an `open` of a `TCacheId`. A tcache write is a `TCache::producer` that `main.rs` hands to a tile. A site the text does not settle is listed as `UNRESOLVED`, never guessed.
- **[C] CURRENT/EXISTING.** Every part of a current design exists. A proposal is a separate design whose inventory starts from the current design's.
- **[C+L·reader] CURRENT/NOTES.** The wording lives in `<design>.notes.yaml`: the `overview`, the `terms`, and per fact id a role with its purpose, a cargo and a `shows` line. The key `system` holds the role of the whole system, drawn on L0. `names` holds one name per store group, keyed `group:<writers>><readers>`, and the row text of each component's own files, keyed `own:<component>`; an empty one gives no row. One name on two groups of one writer merges them into one box; a store box's role and purpose sit under `roles`, keyed `box:<name>`. An input store's row is keyed `in:<store>`. Under `cargo`, an event may be worded as `channel:<event>`, a way back as `back:<step id>`, a write of several files as `write:<step id>`, and what a call with no answer channel returns as `reply:<channel id>` (`LINK/PAIR`). A program's verdicts are worded as `fail:<step id>` and `pass:<step id>` (`GUARD/RETRY`). Hand-offs between agents are read from the step text. **[C]** Each worded entry keeps a `seen` hash of its fact; `design-drafter draw-from-code` prints `STALE` when the code changed and `MISSING` when no entry exists. A `MISSING` line prints the field's format (`GUARD/FORMAT`). Both are gaps, so the command exits 1. Inside `design-drafter drift` a `STALE` line does not fail. **[L]** The wording follows `DOC/OVERVIEW`, `TEXT/TERMS`, `SHAPE/ROLE`, `DOC/PARTS` and `LINK/CARRIES`.
- **[C] NOTES/KEY.** `design-drafter draw-from-code` reads every key of the notes. A section it does not know prints `UNKNOWN SECTION`. An id that no view reads and no fact has prints `ORPHAN`, such as a mistyped key. Both are gaps: the command exits 1 and keeps the entry.

## INV — the inventory

[inventory.md](inventory.md) states `INV/SOURCE` and `INV/HOME`. Both are **[C]**. Its `Role` and `Carries` columns feed `SHAPE/ROLE` and `LINK/CARRIES`.
