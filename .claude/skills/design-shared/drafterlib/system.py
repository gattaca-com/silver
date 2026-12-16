"""The `system` kind (L0) under the `SYSTEM/*` rules: one lane per tcache, a port side per edge role, one line per broadcast.

The spec lists nodes and edges only. Roles, reader order, sizes, ports and routes are derived, with no search.
"""
from .svg import WIDTH, Refusal, Svg, chip_width, even, num, text_width

MARGIN = 20
LANE_H, RING_H = 110, 78
TRIGGER_DROP = RING_H + 16          # the trigger runs in the corridor under its ring
EXTRA_PITCH = 36                    # a second queue from the writer to a lane's reader runs this far under the trigger
CARGO_DROP = 21                     # baseline of the cargo under a chip on a horizontal line
CHIP_GAP, PLAIN_GAP = 52, 14
CHIP_OFFSET = 20                    # a chip on a vertical line sits by its producer, so the arrowhead stays clear
HOP_INSET = 16                      # reader column's left edge to the widest chip on a line between two readers
SPINE_GAP = 18                      # reader column to the report spine
RAIL_INSET, RAIL_CLEAR = 56, 22     # a rail runs inside the reader column, beside the tiles it passes
CHIP_ROOM = 28                      # line left visible around a chip
ENTRY_ROOM = 16                     # the same around a chip on an entry line, whose gutter costs every lane its width
MIN_FREE = 80                       # the two gaps of a lane: writer to tcache, tcache to reader
OUT_GAP = 30                        # last reader to the way out under it
BACK_PITCH = 12                     # `LINK/PAIR`: the answer is one more cargo line, just under the request's
OVER_RISE = 24                      # a reader's write into its own lane runs this far over the top row


def one(items, what):
    items = list(items)
    if len(items) != 1:
        raise Refusal("SYSTEM/FIT", f"{what}: found {len(items)}; fold the extra relation into a row or the inventory")
    return items[0]


class Node:
    def __init__(self, spec, design):
        self.name, self.kind, self.proposed = spec["name"], spec["kind"], design.proposed(spec)
        self.role = design.role(spec)
        self.rows = [(row["text"], design.proposed(row, ""), row.get("kind")) for row in spec.get("rows", [])]
        self.size, self.fill = spec.get("size", ""), spec.get("fill", 5)
        self.label, self.cells = spec.get("label"), spec.get("cells", True)
        self.x = self.y = self.w = self.h = 0

    @property
    def compact(self):
        return self.kind == "tile" and not self.rows

    @property
    def right(self):
        return self.x + self.w

    @property
    def bottom(self):
        return self.y + self.h

    @property
    def cx(self):
        return self.x + self.w / 2

    @property
    def cy(self):
        return self.y + self.h / 2

    @property
    def kind_label(self):
        if self.kind == "tcache":
            label = self.label or "TCACHE"
            return f"{label} · {self.size}" if self.size else label
        return self.label or self.kind.upper()

    def natural_width(self):
        role = text_width(self.role or "", "role")
        if self.kind == "external":
            return even(max(72, text_width(self.name, "name") + 20, role + 20))
        if self.kind == "tcache":
            return max(160, even(max(text_width(self.name, "name"), text_width(self.kind_label, "kind"), role) + 24))
        header = text_width(self.name, "name") + text_width(self.kind_label, "kind") + 44
        return even(max([header, role + 28] + [text_width(text, "row") + (28 if kind == "helper" else 37) for text, _, kind in self.rows]))

    def natural_height(self):
        if self.kind == "external":
            return 62
        return 44 + (18 * len(self.rows) + 4 if self.rows else 0)

    def draw(self, s):
        if self.kind == "external":
            s.rect("extP" if self.proposed else "ext", self.x, self.y, self.w, self.h, 8)
            s.text("name", self.cx, self.y + 21, self.name, anchor="middle")
            s.text("kind", self.cx, self.y + 35, self.kind_label, anchor="middle")
            if self.role:
                s.text("role", self.cx, self.y + 50, self.role, anchor="middle")
        elif self.kind == "tcache":
            colour = "var(--warning)" if self.proposed else "var(--chart-1)"
            s.rect("ringP" if self.proposed else "ring", self.x, self.y, self.w, self.h, 2)
            cell, top = (self.w - 16) / 10, 0 if self.cells else -9
            for k in range(10 if self.cells else 0):
                s.boxes.append(f'<rect x="{num(round(self.x + 8 + k * cell, 1))}" y="{num(self.y + 7)}" width="{num(round(cell - 2, 1))}" height="10" rx="1.5" '
                               f'fill="{colour}" fill-opacity="{".55" if k < self.fill else "0"}" stroke="{colour}" stroke-width=".8"/>')
            s.text("name", self.x + 10, self.y + 37 + top, self.name)
            s.text("kind", self.x + 10, self.y + 52 + top, self.kind_label)
            if self.role:
                s.text("role", self.x + 10, self.y + 67 + top, self.role)
        else:
            s.rect("tileP" if self.proposed else "tile", self.x, self.y, self.w, self.h, 9)
            s.text("name", self.x + 14, self.y + 20, self.name)
            s.text("kind", self.right - 14, self.y + 20, self.kind_label, anchor="end")
            if self.role:
                s.text("role", self.x + 14, self.y + 34, self.role)
            for k, (text, proposed, kind) in enumerate(self.rows):
                top = self.y + 43 + 18 * k
                if kind == "helper":        # `CURRENT/FOLD`: the words say it starts other components; the tick means owned state
                    s.text("row", self.x + 14, top + 10, text)
                    continue
                s.rect("barP" if proposed else "bar", self.x + 14, top, 3, 13, 0)
                s.text("row", self.x + 23, top + 10, text)


class Edge:
    def __init__(self, spec, nodes, design):
        for end in ("from", "to"):
            if spec[end] not in nodes:
                raise Refusal("SYSTEM/FIT", f"the edge {spec['from']} → {spec['to']} names {spec[end]!r}, which is not a node")
        self.source, self.target = nodes[spec["from"]], nodes[spec["to"]]
        self.queue, self.link = spec.get("queue"), spec.get("link", "msg")
        self.proposed = design.link_proposed(spec, spec["from"], spec["to"], self.queue or self.link)
        self.carries = design.cargo(spec, spec["from"], spec["to"], self.queue) if self.queue else None
        self.back = spec.get("back")

    def style(self, base):
        """`LINK/ANSWERED`: a message whose answer rides it as `back` has a head at each end."""
        base = "duo" if base == "msg" and self.back else base
        return base + "P" if self.proposed else base

    @property
    def gap(self):
        """A two-way line keeps its start head off the box."""
        return 2 if self.back else 0


def cargo_of(edges):
    """One chip shows one cargo: the first that an edge of the bundle gives."""
    return next((e.carries for e in edges if e.carries), None)


class Lane:
    """One tcache: its write, the reader its writer triggers, and the readers told second-hand.

    A writer that sends its only reader nothing leaves the lane without a trigger, so the lane is one ring tall.
    A reader may write its own lane too: that write runs over the top (`over`).
    """

    def __init__(self, ring, edges):
        self.ring = ring
        self.refs = [e for e in edges if e.link == "ref" and e.source is ring]
        readers = [e.target for e in self.refs]
        writes = [e for e in edges if e.link == "write" and e.target is ring]
        self.write = one((e for e in writes if e.source not in readers), f"one write line into {ring.name} (SHAPE/OWNER)")
        self.over = next((e for e in writes if e.source in readers), None)
        self.writer = self.write.source
        told = [e for e in edges if e.queue and e.source is self.writer and e.target in readers]
        if not told and len(readers) == 1:
            self.primary, self.trigger, self.extra = readers[0], None, []
        else:
            self.primary = one({id(e.target): e.target for e in told}.values(), f"one reader of {ring.name} is triggered by its writer")
            self.trigger, self.extra = told[0], told[1:]
        self.second_hand = [r for r in readers if r is not self.primary]
        self.y = 0

    @property
    def height(self):
        if not self.trigger:
            return max(RING_H, self.writer.natural_height())
        return LANE_H + EXTRA_PITCH * len(self.extra) + (BACK_PITCH if self.trigger.back else 0)

    def ref_to(self, reader):
        return next(e for e in self.refs if e.target is reader)


class Out:
    """`SYSTEM/LOOP`: the way out, the store the last reader writes for an external, under the body, read right to left."""

    def __init__(self, ring, edges):
        self.ring = ring
        self.write = one((e for e in edges if e.link == "write" and e.target is ring), f"one write line into {ring.name} (SHAPE/OWNER)")
        self.ref = one((e for e in edges if e.link == "ref" and e.source is ring), f"one reader of the way out {ring.name}")
        if self.ref.target.kind != "external":
            raise Refusal("SYSTEM/FIT", f"{self.ref.target.name} reads the way out {ring.name}; only an external reads it, so fold that reference")
        self.beside = False         # the external only reads: it sits on the out row, and its reference is straight


class Rail:
    """One broadcast from a reader to readers that are not all next to it: a line beside the tiles it passes."""

    def __init__(self, edges, readers):
        self.source, self.queue = edges[0].source, edges[0].queue
        index = readers.index
        self.edges = sorted(edges, key=lambda e: abs(index(e.target) - index(self.source)))
        self.up = index(self.edges[0].target) < index(self.source)
        if any((index(e.target) < index(self.source)) != self.up for e in self.edges):
            raise Refusal("SYSTEM/FIT", f"{self.queue} from {self.source.name} reaches readers on both sides of it")
        lo, hi = sorted((index(self.source), index(self.edges[-1].target)))
        self.passed = readers[lo + 1:hi]
        self.gap = index(self.source) - 1 if self.up else index(self.source)


class SystemView:
    def __init__(self, spec, design, skeleton=False):
        self.spec, p = spec, spec["picture"]
        self.svg = Svg(skeleton, design.orange, design.kind_meanings)
        nodes = {n["name"]: Node(n, design) for n in p["nodes"]}
        self.nodes = list(nodes.values())
        self.edges = [Edge(e, nodes, design) for e in p["edges"]]
        self.legend_labels = p.get("legend", {})
        self.assign_roles()
        self.order_readers()
        self.plan_reader_messages()
        self.place()

    def assign_roles(self):
        targets = [e.target for e in self.edges if e.link == "ref"]
        reads = lambda reader, ring: any(e.link == "ref" and e.source is ring and e.target is reader for e in self.edges)
        outs = [n for n in self.nodes if n.kind == "tcache" and any(e.link == "write" and e.target is n and e.source in targets and not reads(e.source, n) for e in self.edges)]
        if len(outs) > 1:
            raise Refusal("SYSTEM/FIT", f"{len(outs)} stores are written by a reader; at most one way out, so fold the others into the inventory")
        self.out = Out(outs[0], self.edges) if outs else None
        self.lanes = [Lane(n, self.edges) for n in self.nodes if n.kind == "tcache" and n not in outs]
        if not self.lanes:
            raise Refusal("SYSTEM/FIT", "a system view needs at least one tcache; without one, draw a focus view")
        overs = [lane for lane in self.lanes if lane.over]
        if len(overs) > 1 or overs and overs[0].over.source is not overs[0].primary:
            raise Refusal("SYSTEM/FIT", "one write over the top, from the triggered reader of its own lane; fold the others into the inventory")
        self.over = overs[0] if overs else None
        self.writers = list({id(lane.writer): lane.writer for lane in self.lanes}.values())
        self.top_writer = self.writers[0]
        for side, of in (("writer", lambda lane: lane.writer), ("reader", lambda lane: lane.primary)):
            owners = [id(of(lane)) for lane in self.lanes]
            for lane in self.lanes:
                rows = [k for k, owner in enumerate(owners) if owner == id(of(lane))]
                if rows[-1] - rows[0] + 1 != len(rows):
                    raise Refusal("SYSTEM/FIT", f"the tcaches of the {side} {of(lane).name} are not next to each other; declare them together")
        for lane, below in zip(self.lanes, self.lanes[1:]):       # `SYSTEM/LANE`: one trigger per writer and reader pair, under their last lane
            if lane.writer is below.writer and lane.primary is below.primary:
                lane.trigger, lane.extra = None, []
        primaries = list({id(lane.primary): lane.primary for lane in self.lanes}.values())
        told = [r for lane in self.lanes for r in lane.second_hand]
        if len(set(map(id, told))) != len(told) or any(r in primaries for r in told):
            raise Refusal("SYSTEM/FIT", "each reader reads one tcache; draw its second tcache as a row or in the inventory")
        for lane in self.lanes:
            if lane.second_hand and lane is not next(other for other in self.lanes if other.primary is lane.primary):
                raise Refusal("SYSTEM/FIT", f"{lane.second_hand[0].name} is told about {lane.ring.name}, a later tcache of {lane.primary.name}; fold it into a row or the inventory")
        lane_readers = primaries + told
        if any(w in lane_readers for w in self.writers):
            raise Refusal("SYSTEM/FIT", f"{next(w for w in self.writers if w in lane_readers).name} both writes a lane and reads one; fold one relation into a row or the inventory")
        others = [n for n in self.nodes if n.kind == "tile" and n not in self.writers and n not in lane_readers]
        commanders = [n for n in others if any(e.queue and e.source is n and e.target is self.top_writer for e in self.edges)]
        if len(commanders) > 1:
            raise Refusal("SYSTEM/FIT", f"one band tile sends commands to the writer: found {len(commanders)}; fold one into a row or the inventory")
        self.sink = commanders[0] if commanders else None
        self.peers = [n for n in others if n is not self.sink]
        column = lane_readers + self.peers
        self.entries = [e for e in self.edges if e.source.kind == "external" and e.target in self.writers]
        self.command, self.reports, self.reply = None, [], None
        back = [e for e in self.edges if e.queue and e.source in column and e.target in self.writers]
        lower = next((e for e in back if e.target is not self.top_writer), None)
        if lower:
            raise Refusal("SYSTEM/FIT", f"{lower.queue} answers {lower.target.name}; the way back enters the top writer {self.top_writer.name}")
        if self.sink:
            self.command = one((e for e in self.edges if e.queue and e.source is self.sink and e.target is self.top_writer),
                               "one command queue from the band tile to the writer")
            self.reports = [e for e in self.edges if e.queue and e.source in column and e.target is self.sink]
            one({e.queue for e in self.reports}, "one report queue into the band tile")
            if back:
                raise Refusal("SYSTEM/FIT", f"{back[0].queue} answers the writer past the band tile; the way back runs through {self.sink.name}")
        elif back:
            self.reply = one(back, "one queue on the way back to the writer")
        if self.over and (self.sink or self.reply):
            raise Refusal("SYSTEM/FIT", f"{self.over.over.source.name} writes {self.over.ring.name} over the top, where the way back runs; pair the answer with its request")
        self.reader_messages = [e for e in self.edges if e.queue and e.source in column and e.target in column]
        self.writer_hops = [e for e in self.edges if e.queue and e.source in self.writers and e.target in self.writers]
        index = self.writers.index
        for e in self.writer_hops:
            if abs(index(e.source) - index(e.target)) != 1:
                raise Refusal("SYSTEM/FIT", f"{e.queue} joins the writers {e.source.name} and {e.target.name}, which are not neighbours; fold it into the inventory")
        gaps = [min(index(e.source), index(e.target)) for e in self.writer_hops]
        if len(set(gaps)) != len(gaps):
            raise Refusal("SYSTEM/FIT", "two messages share one gap between writers; fold the answer into the inventory")
        self.hop_below = {id(self.writers[k]) for k in gaps}
        placed = self.entries + self.reports + self.reader_messages + self.writer_hops + [e for e in (self.command, self.reply) if e]
        placed += [self.out.write, self.out.ref] if self.out else []
        placed += [e for lane in self.lanes for e in [lane.write] + ([lane.trigger] if lane.trigger else []) + lane.extra + lane.refs + ([lane.over] if lane.over else [])]
        for e in self.edges:
            if e not in placed:
                raise Refusal("SYSTEM/FIT", f"no role for the edge {e.source.name} → {e.target.name}; fold it into a row or the inventory")

    def order_readers(self):
        """`SYSTEM/STACK`: second-hand readers stack above their lane's reader, and the one an earlier lane messages goes on top.

        A peer reads no tcache. It sits next to the lane reader it exchanges messages with: above when declared before it.
        """
        self.readers, primaries, declared = [], [], self.nodes.index
        talks = lambda a, b: any({e.source, e.target} == {a, b} for e in self.reader_messages)
        homeless = list(self.peers)
        for lane in self.lanes:
            if lane.primary in primaries:
                continue
            told_from_above = lambda r: any(e.target is r and e.source in primaries for e in self.reader_messages)
            mine = [p for p in homeless if talks(p, lane.primary)]
            homeless = [p for p in homeless if p not in mine]
            above = [p for p in mine if declared(p) < declared(lane.primary)]
            self.readers += sorted(lane.second_hand, key=lambda r: (not told_from_above(r), declared(r))) + above + [lane.primary]
            self.readers += [p for p in mine if p not in above]
            primaries.append(lane.primary)
        if homeless:
            raise Refusal("SYSTEM/FIT", f"{homeless[0].name} exchanges no message with a tcache reader; fold it into a row or the inventory")
        if self.out and self.out.write.source is not self.readers[-1]:
            raise Refusal("SYSTEM/FIT", f"{self.out.write.source.name} writes the way out {self.out.ring.name} and is not the last reader; fold that write into the inventory")
        self.primaries = primaries

    def plan_reader_messages(self):
        index, groups = self.readers.index, {}
        for e in self.reader_messages:
            groups.setdefault((e.queue, e.source.name), []).append(e)
        self.hops, self.rails = [], []
        for edges in groups.values():
            if len(edges) == 1 and abs(index(edges[0].target) - index(edges[0].source)) == 1:
                self.hops.append(edges[0])
            else:
                self.rails.append(Rail(edges, self.readers))
        self.narrow = {id(r) for rail in self.rails for r in rail.passed}
        reporters = {id(e.source) for e in self.reports}
        for rail in self.rails:
            for r in rail.passed:
                if not r.compact or id(r) in reporters:
                    raise Refusal("SYSTEM/FIT", f"{rail.queue} cannot pass {r.name}: a rail passes only compact tiles that send no report")
        self.chip_gaps = [min(index(e.source), index(e.target)) for e in self.hops] + [rail.gap for rail in self.rails]
        if len(set(self.chip_gaps)) != len(self.chip_gaps):
            raise Refusal("SYSTEM/FIT", "two reader messages share one gap between readers; fold the answer into the inventory")

    def place(self):
        cargo = lambda e: text_width(e.carries or "", "cargo")
        reader_w = max(r.natural_width() for r in self.readers)
        hop_chip = max((chip_width(e.queue) for e in self.hops), default=0)
        self.hop_dx = HOP_INSET + hop_chip / 2
        for e in self.hops:
            reader_w = max(reader_w, even(self.hop_dx + chip_width(e.queue) / 2 + 6 + cargo(e) + 10))
        for rail in self.rails:
            carried = text_width(cargo_of(rail.edges) or "", "cargo")
            reader_w = max([reader_w, even(RAIL_INSET + chip_width(rail.queue) / 2 + 6 + carried + 10)]
                           + [r.natural_width() + RAIL_INSET + RAIL_CLEAR for r in rail.passed])
        reader_right = WIDTH - MARGIN - SPINE_GAP - 12
        self.spine_x, self.rail_x = reader_right + SPINE_GAP, reader_right - RAIL_INSET

        sources = [e.source for e in self.entries]
        if self.out:
            self.out.beside = self.out.ref.target not in sources
            sources += [self.out.ref.target] if self.out.beside else []
        for source in sources:
            source.w, source.h = source.natural_width(), source.natural_height()
        gutter = max([30] + [even(max(chip_width(e.queue), text_width(e.carries or "", "cargo"), text_width(f"← {e.back}" if e.back else "", "cargo")) + ENTRY_ROOM)
                             for e in self.entries if e.queue])
        entry_w = max((source.w for source in sources), default=-gutter) + gutter
        writer_w = max(w.natural_width() for w in self.writers)
        self.writer_hop_dx = HOP_INSET + max((chip_width(e.queue) for e in self.writer_hops), default=0) / 2
        for e in self.writer_hops:
            writer_w = max(writer_w, even(self.writer_hop_dx + chip_width(e.queue) / 2 + 6 + cargo(e) + 10))
        for w in self.writers:
            w.x, w.w = MARGIN + entry_w, writer_w
        writer_right = MARGIN + entry_w + writer_w
        ring_w = max(lane.ring.natural_width() for lane in self.lanes + ([self.out] if self.out else []))
        free = reader_right - reader_w - writer_right - ring_w
        if free < MIN_FREE:
            raise Refusal("SYSTEM/FIT", f"the lanes need {MIN_FREE - free:g} px more width; shorten a role, a row, a cargo or a name")
        ring_x = writer_right + even(free * 0.44)
        self.ref_spine_x = (ring_x + ring_w + reader_right - reader_w) / 2

        if self.sink:
            self.sink.w, self.sink.h, self.sink.y = self.sink.natural_width(), max(66, self.sink.natural_height()), MARGIN
            self.sink.x = self.spine_x - max(chip_width(self.reports[0].queue), text_width(cargo_of(self.reports) or "", "cargo")) - CHIP_ROOM - self.sink.w
            self.band_y, y = self.sink.cy, self.sink.bottom + 20
        else:
            self.band_y = MARGIN + 10
            y = self.band_y + CARGO_DROP + 20 if self.reply else self.band_y + OVER_RISE if self.over else MARGIN

        hop_between = lambda a, b: a is not None and a.writer is not b.writer and id(a.writer) in self.hop_below
        for i, r in enumerate(self.readers):
            r.x, r.y = reader_right - reader_w, y
            r.w = self.rail_x - RAIL_CLEAR - r.x if id(r) in self.narrow else reader_w
            mine = [lane for lane in self.lanes if lane.primary is r]
            for lane, above in zip(mine, [None] + mine[:-1]):
                lane.y = above.y + above.height + (CHIP_GAP if hop_between(above, lane) else PLAIN_GAP) if above else r.y
            r.h = max(mine[-1].y + mine[-1].height - r.y, r.natural_height()) if mine else r.natural_height()
            below = self.lanes[self.lanes.index(mine[-1]) + 1] if mine and mine[-1] is not self.lanes[-1] else None
            y = r.bottom + (CHIP_GAP if i in self.chip_gaps or (below and hop_between(mine[-1], below)) else PLAIN_GAP)
        self.hop_x = reader_right - reader_w + self.hop_dx
        for lane in self.lanes:
            lane.ring.x, lane.ring.y, lane.ring.w, lane.ring.h = ring_x, lane.y, ring_w, RING_H
        last_of_reader = {id(lane.primary): lane for lane in self.lanes}
        for w in self.writers:
            mine = [lane for lane in self.lanes if lane.writer is w]
            bottom = mine[-1].primary.bottom if last_of_reader[id(mine[-1].primary)] is mine[-1] else mine[-1].y + mine[-1].height
            w.y, w.h = mine[0].y, bottom - mine[0].y
        for e in self.entries:
            e.source.x, e.source.y = MARGIN, e.target.cy - e.source.h / 2
        bottom = self.readers[-1].bottom
        if self.out:
            ring = self.out.ring
            ring.x, ring.y, ring.w, ring.h = ring_x, bottom + OUT_GAP, ring_w, RING_H
            reader = self.out.ref.target
            if self.out.beside:
                reader.x, reader.y = MARGIN, ring.cy - reader.h / 2
            bottom = max(ring.bottom, reader.bottom)
        self.legend_y = bottom + 30
        self.height = self.legend_y + 28

    def chip(self, cx, cy, queue, carries, proposed, cargo_at="under", back=None):
        """A queue chip centred on its line, and what the queue carries: under the chip on a horizontal line, beside it on a vertical one.

        `LINK/PAIR`: the answer to the request follows as one more line, after `←`.
        """
        w = self.svg.chip(cx, cy, queue, proposed, centred=True)
        for k, text in enumerate(t for t in (carries, f"← {back}" if back else None) if t):
            if cargo_at == "under":
                self.svg.text("cargo", cx, cy + CARGO_DROP + BACK_PITCH * k, text, anchor="middle")
            elif cargo_at == "right":
                self.svg.text("cargo", cx + w / 2 + 6, cy + 3.5 + BACK_PITCH * k, text)
            else:
                self.svg.text("cargo", cx - w / 2 - 6, cy + 3.5 + BACK_PITCH * k, text, anchor="end")

    def draw_lane(self, lane):
        s, ring, reader, y = self.svg, lane.ring, lane.primary, lane.ring.cy
        s.path(lane.write.style("wr"), (lane.writer.right, y), (ring.x - 2, y))
        ref = lane.ref_to(reader)
        s.path(ref.style("ref"), (ring.right, y), (reader.x - 2, y))
        told = sorted(lane.second_hand, key=lambda r: r.y)
        for i, r in enumerate(told):
            ref, x = lane.ref_to(r), self.ref_spine_x
            s.path(ref.style("ref"), *([(x, y)] if i == 0 else []), (x, r.cy), (r.x - 2, r.cy))
            s.dot("dotP" if ref.proposed else "dotR", x, r.cy if i else y)
        for k, e in enumerate(([lane.trigger] if lane.trigger else []) + lane.extra):
            y = ring.y + TRIGGER_DROP + EXTRA_PITCH * k
            s.path(e.style("msg"), (lane.writer.right + e.gap, y), (reader.x - 2, y))
            self.chip(ring.cx, y, e.queue, e.carries, e.proposed, back=e.back)
        if lane.over:
            s.path(lane.over.style("wr"), (reader.cx, reader.y), (reader.cx, self.band_y), (ring.cx, self.band_y), (ring.cx, ring.y - 2))

    def draw_hop(self, e, x=None):
        x, up = x or self.hop_x, e.target.y < e.source.y
        a, b = (e.source.y - e.gap, e.target.bottom + 2) if up else (e.source.bottom + e.gap, e.target.y - 2)
        self.svg.path(e.style("msg"), (x, a), (x, b))
        self.chip(x, e.source.y - CHIP_OFFSET if up else e.source.bottom + CHIP_OFFSET, e.queue, e.carries, e.proposed, cargo_at="right", back=e.back)

    def draw_out(self):
        s, out, ring = self.svg, self.out, self.out.ring
        writer, reader = out.write.source, out.ref.target
        s.path(out.write.style("wr"), (writer.cx, writer.bottom), (writer.cx, ring.cy), (ring.right + 2, ring.cy))
        if out.beside:
            s.path(out.ref.style("ref"), (ring.x, ring.cy), (reader.right + 2, ring.cy))
        else:
            s.path(out.ref.style("ref"), (ring.x, ring.cy), (reader.cx, ring.cy), (reader.cx, reader.bottom + 2))

    def draw_rail(self, rail):
        s, x, far = self.svg, self.rail_x, rail.edges[-1]
        start, end = (rail.source.y, far.target.bottom + 2) if rail.up else (rail.source.bottom, far.target.y - 2)
        s.path(far.style("msg"), (x, start), (x, end))
        for e in rail.edges[:-1]:
            s.path(e.style("msg"), (x, e.target.cy), (e.target.right + 2, e.target.cy))
            s.dot("dotP" if e.proposed else "dot", x, e.target.cy)
        self.chip(x, rail.source.y - CHIP_OFFSET if rail.up else rail.source.bottom + CHIP_OFFSET, rail.queue, cargo_of(rail.edges),
                  any(e.proposed for e in rail.edges), cargo_at="left")

    def draw_band(self):
        s, sink, y = self.svg, self.sink, self.band_y
        if self.reply:
            e = self.reply
            s.path(e.style("msg"), (e.source.right + e.gap, e.source.cy), (self.spine_x, e.source.cy), (self.spine_x, y), (self.top_writer.cx, y),
                   (self.top_writer.cx, self.top_writer.y - 2))
            self.chip((self.spine_x + self.top_writer.cx) / 2, y, e.queue, e.carries, e.proposed)
        if not sink:
            return
        s.path(self.command.style("msg"), (sink.x - self.command.gap, y), (self.top_writer.cx, y), (self.top_writer.cx, self.top_writer.y - 2))
        self.chip((sink.x + self.top_writer.cx) / 2, y, self.command.queue, self.command.carries, self.command.proposed)
        reports = sorted(self.reports, key=lambda e: -e.source.cy)
        trunk_proposed = any(e.proposed for e in reports)
        trunk = "msgP" if trunk_proposed else "msg"
        first = reports[0]
        if first.proposed == trunk_proposed:
            s.path(trunk, (first.source.right, first.source.cy), (self.spine_x, first.source.cy), (self.spine_x, y), (sink.right + 2, y))
            reports = reports[1:]
        else:
            s.path(trunk, (self.spine_x, first.source.cy), (self.spine_x, y), (sink.right + 2, y))
        for e in reports:
            s.path(e.style("join"), (e.source.right, e.source.cy), (self.spine_x, e.source.cy))
            s.dot("dotP" if e.proposed else "dot", self.spine_x, e.source.cy)
        self.chip((sink.right + self.spine_x) / 2, y, first.queue, cargo_of(self.reports), trunk_proposed)

    def draw(self):
        s = self.svg
        for n in self.nodes:
            n.draw(s)
        for e in self.entries:
            s.path(e.style("msg"), (e.source.right + e.gap, e.source.cy), (e.target.x - 2, e.source.cy))
            if e.queue:
                self.chip((e.source.right + e.target.x) / 2, e.source.cy, e.queue, e.carries, e.proposed, back=e.back)
        for lane in self.lanes:
            self.draw_lane(lane)
        for e in self.hops:
            self.draw_hop(e)
        for e in self.writer_hops:
            self.draw_hop(e, self.top_writer.x + self.writer_hop_dx)
        for rail in self.rails:
            self.draw_rail(rail)
        if self.out:
            self.draw_out()
        self.draw_band()
        words = self.legend_labels
        entries = [("chip", words.get("chip", "queue, with what it carries")), ("msg", "message"), ("wr", words.get("write", "writes")), ("ref", words.get("ref", "ring reference"))]
        any_proposed = any(n.proposed or any(p for _, p, _ in n.rows) for n in self.nodes) or any(e.proposed for e in self.edges)
        s.draw_legend(MARGIN, WIDTH - MARGIN, self.legend_y, entries, any_proposed)
        return s.document(WIDTH, self.height, self.spec["aria"], f"{self.spec['view']}.view.yaml")

    def audit(self):
        """`SHAPE/ROLE` and `LINK/CARRIES`: every box with its role, every queue chip with its cargo."""
        for n in self.nodes:
            yield "role", n.name, n.role
        bundles = [[e] for lane in self.lanes for e in ([lane.trigger] if lane.trigger else []) + lane.extra]
        bundles += [[e] for e in self.hops + self.writer_hops] + [rail.edges for rail in self.rails]
        bundles += [b for b in ([self.command] if self.command else [], self.reports, [self.reply] if self.reply else []) if b]
        for edges in bundles:
            yield "cargo", f"{edges[0].queue} into {edges[0].target.name}", cargo_of(edges)

    def trace(self):
        """`READ/TRACE`: the main path per lane, names only."""
        for lane in self.lanes:
            entry = "".join(f"{e.source.name} → " for e in self.entries if e.target is lane.writer)
            told = "".join(f"; {r.name} told second-hand" for r in lane.second_hand)
            back = ""
            if self.sink:
                back = f" → {self.sink.name} ({self.reports[0].queue}) → {self.top_writer.name} ({self.command.queue})"
            elif self.reply:
                back = f" → {self.top_writer.name} ({self.reply.queue})"
            queues = ", ".join(e.queue for e in ([lane.trigger] if lane.trigger else []) + lane.extra)
            yield f"{entry}{lane.writer.name} → {lane.ring.name} → {lane.primary.name}{f' ({queues})' if queues else ''}{back}{told}"
        for e in self.writer_hops + self.hops:
            yield f"{e.source.name} → {e.target.name} ({e.queue})"
        if self.out:
            yield f"{self.out.write.source.name} → {self.out.ring.name} → {self.out.ref.target.name}"
        for rail in self.rails:
            yield f"{rail.source.name} → {', '.join(e.target.name for e in rail.edges)} ({rail.queue})"
