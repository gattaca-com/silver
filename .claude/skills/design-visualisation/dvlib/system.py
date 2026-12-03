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
MIN_FREE = 80                       # the two gaps of a lane: writer to tcache, tcache to reader


def one(items, what):
    items = list(items)
    if len(items) != 1:
        raise Refusal("SYSTEM/FIT", f"{what}: found {len(items)}; fold the extra relation into a row or the inventory")
    return items[0]


class Node:
    def __init__(self, spec, design):
        self.name, self.kind, self.proposed = spec["name"], spec["kind"], design.proposed(spec)
        self.role = design.role(spec)
        self.rows = [(row["text"], design.proposed(row, "")) for row in spec.get("rows", [])]
        self.size, self.fill = spec.get("size", ""), spec.get("fill", 5)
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
        return f"TCACHE · {self.size}" if self.size else self.kind.upper()

    def natural_width(self):
        role = text_width(self.role or "", "role")
        if self.kind == "external":
            return even(max(72, text_width(self.name, "name") + 20, role + 20))
        if self.kind == "tcache":
            return max(160, even(max(text_width(self.name, "name"), text_width(self.kind_label, "kind"), role) + 24))
        header = text_width(self.name, "name") + text_width("TILE", "kind") + 44
        return even(max([header, role + 28] + [text_width(text, "row") + 37 for text, _ in self.rows]))

    def natural_height(self):
        if self.kind == "external":
            return 62
        return 44 + (18 * len(self.rows) + 4 if self.rows else 0)

    def draw(self, s):
        if self.kind == "external":
            s.rect("extP" if self.proposed else "ext", self.x, self.y, self.w, self.h, 8)
            s.text("name", self.cx, self.y + 21, self.name, anchor="middle")
            s.text("kind", self.cx, self.y + 35, "EXTERNAL", anchor="middle")
            if self.role:
                s.text("role", self.cx, self.y + 50, self.role, anchor="middle")
        elif self.kind == "tcache":
            colour = "var(--warning)" if self.proposed else "var(--chart-1)"
            s.rect("ringP" if self.proposed else "ring", self.x, self.y, self.w, self.h, 2)
            cell = (self.w - 16) / 10
            for k in range(10):
                s.boxes.append(f'<rect x="{num(round(self.x + 8 + k * cell, 1))}" y="{num(self.y + 7)}" width="{num(round(cell - 2, 1))}" height="10" rx="1.5" '
                               f'fill="{colour}" fill-opacity="{".55" if k < self.fill else "0"}" stroke="{colour}" stroke-width=".8"/>')
            s.text("name", self.x + 10, self.y + 37, self.name)
            s.text("kind", self.x + 10, self.y + 52, self.kind_label)
            if self.role:
                s.text("role", self.x + 10, self.y + 67, self.role)
        else:
            s.rect("tileP" if self.proposed else "tile", self.x, self.y, self.w, self.h, 9)
            s.text("name", self.x + 14, self.y + 20, self.name)
            s.text("kind", self.right - 14, self.y + 20, "TILE", anchor="end")
            if self.role:
                s.text("role", self.x + 14, self.y + 34, self.role)
            for k, (text, proposed) in enumerate(self.rows):
                top = self.y + 43 + 18 * k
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

    def style(self, base):
        return base + "P" if self.proposed else base


def cargo_of(edges):
    """One chip shows one cargo: the first that an edge of the bundle gives."""
    return next((e.carries for e in edges if e.carries), None)


class Lane:
    """One tcache: its write, the reader its writer triggers, and the readers told second-hand."""

    def __init__(self, ring, edges):
        self.ring = ring
        self.write = one((e for e in edges if e.link == "write" and e.target is ring), f"one write line into {ring.name} (SHAPE/OWNER)")
        self.refs = [e for e in edges if e.link == "ref" and e.source is ring]
        readers = [e.target for e in self.refs]
        told = [e for e in edges if e.queue and e.source is self.write.source and e.target in readers]
        self.primary = one({id(e.target): e.target for e in told}.values(), f"one reader of {ring.name} is triggered by its writer")
        self.trigger, self.extra = told[0], told[1:]
        self.second_hand = [r for r in readers if r is not self.primary]

    @property
    def height(self):
        return max(LANE_H + EXTRA_PITCH * len(self.extra), self.primary.natural_height())

    def ref_to(self, reader):
        return next(e for e in self.refs if e.target is reader)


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
        self.svg = Svg(skeleton)
        nodes = {n["name"]: Node(n, design) for n in p["nodes"]}
        self.nodes = list(nodes.values())
        self.edges = [Edge(e, nodes, design) for e in p["edges"]]
        self.legend_labels = p.get("legend", {})
        self.assign_roles()
        self.order_readers()
        self.plan_reader_messages()
        self.place()

    def assign_roles(self):
        self.lanes = [Lane(n, self.edges) for n in self.nodes if n.kind == "tcache"]
        if not self.lanes:
            raise Refusal("SYSTEM/FIT", "a system view needs at least one tcache; without one, draw a focus view")
        self.writer = one({lane.write.source.name: lane.write.source for lane in self.lanes}.values(), "one writer tile for all tcaches")
        lane_readers = [r for lane in self.lanes for r in [lane.primary] + lane.second_hand]
        if len(set(map(id, lane_readers))) != len(lane_readers):
            raise Refusal("SYSTEM/FIT", "each reader reads one tcache; draw its second tcache as a row or in the inventory")
        others = [n for n in self.nodes if n.kind == "tile" and n is not self.writer and n not in lane_readers]
        commanders = [n for n in others if any(e.queue and e.source is n and e.target is self.writer for e in self.edges)]
        if len(commanders) > 1:
            raise Refusal("SYSTEM/FIT", f"one band tile sends commands to the writer: found {len(commanders)}; fold one into a row or the inventory")
        self.sink = commanders[0] if commanders else None
        self.peers = [n for n in others if n is not self.sink]
        column = lane_readers + self.peers
        self.entries = [e for e in self.edges if e.source.kind == "external" and e.target is self.writer]
        self.command, self.reports, self.reply = None, [], None
        back = [e for e in self.edges if e.queue and e.source in column and e.target is self.writer]
        if self.sink:
            self.command = one((e for e in self.edges if e.queue and e.source is self.sink and e.target is self.writer),
                               "one command queue from the band tile to the writer")
            self.reports = [e for e in self.edges if e.queue and e.source in column and e.target is self.sink]
            one({e.queue for e in self.reports}, "one report queue into the band tile")
            if back:
                raise Refusal("SYSTEM/FIT", f"{back[0].queue} answers the writer past the band tile; the way back runs through {self.sink.name}")
        elif back:
            self.reply = one(back, "one queue on the way back to the writer")
        self.reader_messages = [e for e in self.edges if e.queue and e.source in column and e.target in column]
        placed = self.entries + self.reports + self.reader_messages + [e for e in (self.command, self.reply) if e]
        placed += [e for lane in self.lanes for e in [lane.write, lane.trigger] + lane.extra + lane.refs]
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
            told_from_above = lambda r: any(e.target is r and e.source in primaries for e in self.reader_messages)
            mine = [p for p in homeless if talks(p, lane.primary)]
            homeless = [p for p in homeless if p not in mine]
            above = [p for p in mine if declared(p) < declared(lane.primary)]
            self.readers += sorted(lane.second_hand, key=lambda r: (not told_from_above(r), declared(r))) + above + [lane.primary]
            self.readers += [p for p in mine if p not in above]
            primaries.append(lane.primary)
        if homeless:
            raise Refusal("SYSTEM/FIT", f"{homeless[0].name} exchanges no message with a tcache reader; fold it into a row or the inventory")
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

        for e in self.entries:
            e.source.w, e.source.h = e.source.natural_width(), e.source.natural_height()
        entry_w = max((e.source.w for e in self.entries), default=-30) + 30
        self.writer.x, self.writer.w = MARGIN + entry_w, self.writer.natural_width()
        ring_w = max(lane.ring.natural_width() for lane in self.lanes)
        free = reader_right - reader_w - self.writer.right - ring_w
        if free < MIN_FREE:
            raise Refusal("SYSTEM/FIT", f"the lanes need {MIN_FREE - free:g} px more width; shorten a role, a row, a cargo or a name")
        ring_x = self.writer.right + even(free * 0.44)
        self.ref_spine_x = (ring_x + ring_w + reader_right - reader_w) / 2

        if self.sink:
            self.sink.w, self.sink.h, self.sink.y = self.sink.natural_width(), max(66, self.sink.natural_height()), MARGIN
            self.sink.x = self.spine_x - max(chip_width(self.reports[0].queue), text_width(cargo_of(self.reports) or "", "cargo")) - CHIP_ROOM - self.sink.w
            self.band_y, y = self.sink.cy, self.sink.bottom + 20
        else:
            self.band_y = MARGIN + 10
            y = self.band_y + CARGO_DROP + 20 if self.reply else MARGIN

        heights = {id(lane.primary): lane.height for lane in self.lanes}
        for i, r in enumerate(self.readers):
            r.x, r.y = reader_right - reader_w, y
            r.w = self.rail_x - RAIL_CLEAR - r.x if id(r) in self.narrow else reader_w
            r.h = heights.get(id(r), r.natural_height())
            y = r.bottom + (CHIP_GAP if i in self.chip_gaps else PLAIN_GAP)
        self.hop_x = reader_right - reader_w + self.hop_dx
        for lane in self.lanes:
            lane.ring.x, lane.ring.y, lane.ring.w, lane.ring.h = ring_x, lane.primary.y, ring_w, RING_H
        self.writer.y = self.lanes[0].primary.y
        self.writer.h = self.lanes[-1].primary.bottom - self.writer.y
        for e in self.entries:
            e.source.x, e.source.y = MARGIN, self.writer.cy - e.source.h / 2
        self.legend_y = self.readers[-1].bottom + 30
        self.height = self.legend_y + 28

    def chip(self, cx, cy, queue, carries, proposed, cargo_at="under"):
        """A queue chip centred on its line, and what the queue carries: under the chip on a horizontal line, beside it on a vertical one."""
        w = self.svg.chip(cx, cy, queue, proposed, centred=True)
        if not carries:
            return
        if cargo_at == "under":
            self.svg.text("cargo", cx, cy + CARGO_DROP, carries, anchor="middle")
        elif cargo_at == "right":
            self.svg.text("cargo", cx + w / 2 + 6, cy + 3.5, carries)
        else:
            self.svg.text("cargo", cx - w / 2 - 6, cy + 3.5, carries, anchor="end")

    def draw_lane(self, lane):
        s, ring, reader, y = self.svg, lane.ring, lane.primary, lane.ring.cy
        s.path(lane.write.style("wr"), (self.writer.right, y), (ring.x - 2, y))
        ref = lane.ref_to(reader)
        s.path(ref.style("ref"), (ring.right, y), (reader.x - 2, y))
        told = sorted(lane.second_hand, key=lambda r: r.y)
        for i, r in enumerate(told):
            ref, x = lane.ref_to(r), self.ref_spine_x
            s.path(ref.style("ref"), *([(x, y)] if i == 0 else []), (x, r.cy), (r.x - 2, r.cy))
            s.dot("dotP" if ref.proposed else "dotR", x, r.cy if i else y)
        for k, e in enumerate([lane.trigger] + lane.extra):
            y = ring.y + TRIGGER_DROP + EXTRA_PITCH * k
            s.path(e.style("msg"), (self.writer.right, y), (reader.x - 2, y))
            self.chip(ring.cx, y, e.queue, e.carries, e.proposed)

    def draw_hop(self, e):
        x, up = self.hop_x, e.target.y < e.source.y
        a, b = (e.source.y, e.target.bottom + 2) if up else (e.source.bottom, e.target.y - 2)
        self.svg.path(e.style("msg"), (x, a), (x, b))
        self.chip(x, e.source.y - CHIP_OFFSET if up else e.source.bottom + CHIP_OFFSET, e.queue, e.carries, e.proposed, cargo_at="right")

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
            s.path(e.style("msg"), (e.source.right, e.source.cy), (self.spine_x, e.source.cy), (self.spine_x, y), (self.writer.cx, y),
                   (self.writer.cx, self.writer.y - 2))
            self.chip((self.spine_x + self.writer.cx) / 2, y, e.queue, e.carries, e.proposed)
        if not sink:
            return
        s.path(self.command.style("msg"), (sink.x, y), (self.writer.cx, y), (self.writer.cx, self.writer.y - 2))
        self.chip((sink.x + self.writer.cx) / 2, y, self.command.queue, self.command.carries, self.command.proposed)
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
            s.path(e.style("msg"), (e.source.right, e.source.cy), (self.writer.x - 2, e.source.cy))
        for lane in self.lanes:
            self.draw_lane(lane)
        for e in self.hops:
            self.draw_hop(e)
        for rail in self.rails:
            self.draw_rail(rail)
        self.draw_band()
        entries = [("chip", "queue, with what it carries"), ("msg", "message"), ("wr", "writes"), ("ref", self.legend_labels.get("ref", "ring reference"))]
        any_proposed = any(n.proposed or any(p for _, p in n.rows) for n in self.nodes) or any(e.proposed for e in self.edges)
        s.draw_legend(MARGIN, WIDTH - MARGIN, self.legend_y, entries, any_proposed)
        return s.document(WIDTH, self.height, self.spec["aria"], f"{self.spec['view']}.view.yaml")

    def audit(self):
        """`SHAPE/ROLE` and `LINK/CARRIES`: every box with its role, every queue chip with its cargo."""
        for n in self.nodes:
            yield "role", n.name, n.role
        bundles = [[e] for lane in self.lanes for e in [lane.trigger] + lane.extra] + [[e] for e in self.hops] + [rail.edges for rail in self.rails]
        bundles += [b for b in ([self.command] if self.command else [], self.reports, [self.reply] if self.reply else []) if b]
        for edges in bundles:
            yield "cargo", f"{edges[0].queue} into {edges[0].target.name}", cargo_of(edges)

    def trace(self):
        """`READ/CHECK` step 1: the main path per lane, names only."""
        for lane in self.lanes:
            entry = "".join(f"{e.source.name} → " for e in self.entries)
            told = "".join(f"; {r.name} told second-hand" for r in lane.second_hand)
            back = ""
            if self.sink:
                back = f" → {self.sink.name} ({self.reports[0].queue}) → {self.writer.name} ({self.command.queue})"
            elif self.reply:
                back = f" → {self.writer.name} ({self.reply.queue})"
            extra = "".join(f", {e.queue}" for e in lane.extra)
            yield f"{entry}{self.writer.name} → {lane.ring.name} → {lane.primary.name} ({lane.trigger.queue}{extra}){back}{told}"
        for e in self.hops:
            yield f"{e.source.name} → {e.target.name} ({e.queue})"
        for rail in self.rails:
            yield f"{rail.source.name} → {', '.join(e.target.name for e in rail.edges)} ({rail.queue})"
