"""The `focus` kind (L1): one tile as the canvas. Areas hold wait chains (lanes), or sit in a grid joined by flows."""
import math
from collections import Counter

from .design import KIND_OF
from .svg import MAX_WIDTH, PAUSE_W, SIDES, WIDTH, Refusal, Svg, chip_width, even, text_width

MARGIN = 14
ROLE_H = 14        # a role line under a name
# `GEOM/NEAR`: a stub's text starts after its chip and hugs its line, and the text of two stubs keeps three times that gap.
TEXT_GAP = 2.5
ASCENT, DESCENT = 7.8, 2.2          # of a 10 px far line, as `check.py` boxes it
OVER = TEXT_GAP + DESCENT           # `LINK/PAIR`: baseline of the sent line over its arrow
UNDER = TEXT_GAP + ASCENT           # and of the line that comes back, under it
CHIP_UNDER = 8 + UNDER              # an input's text, under its chip on the left edge
AFTER_CHIP = 6
ARROWHEAD = 8                       # a stub's text ends before its line's head
LINE_H = 12
STUB_GAP = 3 * TEXT_GAP


def two_way(item):
    """`LINK/ANSWERED`: a line whose answer comes back on it, given as `answered` or as the `answer` words of a stub."""
    return bool(item.get("answered") or item.get("answer"))


def focus_view(spec, design, skeleton=False):
    if spec["picture"].get("layout") == "steps":
        from .steps import StepsFocusView
        return StepsFocusView(spec, design, skeleton)
    chained = [bool(a.get("waits")) for a in spec["picture"]["areas"]]
    if any(chained) and not all(chained):
        raise Refusal("FOCUS/FIT", "areas either all hold `waits` (chains) or all sit in a grid by `col` and `row`")
    return (ChainFocusView if all(chained) else GridFocusView)(spec, design, skeleton)


class Focus:
    """What both layouts share: the tile, the queue chips on the left edge, the stubs on the right, the legend."""

    def __init__(self, spec, design, skeleton):
        self.spec, self.p, self.design = spec, spec["picture"], design
        self.svg = Svg(skeleton, design.orange, design.kind_meanings)
        self.tile = self.p["tile"]
        self.tile_proposed = design.proposed({}, self.tile)
        self.tile_role = design.role(self.p, self.tile)
        self.head = ROLE_H if self.tile_role else 0
        # `from` names areas; a producer given as {area, label} also labels its line, kept in `out_labels` by (port, area).
        self.outs, self.out_labels = [], {}
        for out in self.p.get("out", []):
            producers = [{"area": p} if isinstance(p, str) else p for p in out.get("from", [])]
            self.out_labels |= {(self.port(out), p["area"]): p["label"] for p in producers if "label" in p}
            self.outs.append({**out, "from": [p["area"] for p in producers]} if "from" in out else out)
        self.flows = self.p.get("flow", [])
        self.externals = [i for i in self.p["in"] if "external" in i]

    @staticmethod
    def port(out):
        """The queue or tcache an output leaves on."""
        return out.get("queue") or out["tcache"]

    def out_proposed(self, out):
        if "tcache" in out:
            return self.design.link_proposed(out, self.tile, out["tcache"], "write")
        return self.design.link_proposed(out, self.tile, None, out["queue"])

    def out_cargo(self, out):
        return self.design.cargo(out, self.tile, None, out["queue"]) if "queue" in out else out.get("carries")

    def in_cargo(self, item):
        """What an input brings: the labels of a fork's `to` map, else `carries` or the inventory's word for the first queue."""
        if isinstance(item.get("to"), dict):
            return ", ".join(item["to"].values())
        return self.design.cargo(item, None, self.tile, (item.get("queues") or [item.get("queue")])[0])

    def end_lines(self, out):
        """`LEVEL/STUBS`: what leaves, then where it goes. One line, or two when one would widen the canvas."""
        parts = list(filter(None, [self.out_cargo(out), out.get("far")]))
        return parts if self.split_far else [" ".join(parts)] if parts else []

    def sent_lines(self, out):
        """`LINK/PAIR`: above the stub's line goes what leaves; a read leaves nothing."""
        return [] if out.get("read") else self.end_lines(out)

    def back_lines(self, out):
        """`LINK/PAIR`: below the stub's line goes what comes in: a call's answer after `←`, or the files a read brings."""
        return self.end_lines(out) if out.get("read") else [f"← {out['answer']}"] if out.get("answer") else []

    def far_lines(self, out):
        return self.sent_lines(out) + self.back_lines(out)

    @staticmethod
    def chip_of(out):
        return out.get("tcache") or out.get("queue")

    def reach(self, out, lines):
        """How far a stub reaches off its line on one side: its chip, or its text lines."""
        text = TEXT_GAP + ASCENT + DESCENT + LINE_H * (len(lines) - 1) if lines else 0
        return max(8 if self.chip_of(out) else 0, text)

    def above(self, out):
        return self.reach(out, self.sent_lines(out))

    def below(self, out):
        return self.reach(out, self.back_lines(out))

    def stub_pitch(self, upper, lower):
        """`GEOM/NEAR`: the text of two stubs, 2.5 px off its own line, keeps three times that from the other's text, chip and line."""
        return self.below(upper) + STUB_GAP + self.above(lower)

    def text_x(self, out):
        return self.stub_x + (chip_width(self.chip_of(out)) + AFTER_CHIP if self.chip_of(out) else 0)

    def stub_width(self, out):
        sent = [text_width(line, "far") for line in self.sent_lines(out)]
        if out.get("far_label") and sent:
            sent[-1] += 6 + text_width(out["far_label"], "kind")
        text = max(sent + [text_width(line, "far") for line in self.back_lines(out)], default=0)
        return self.text_x(out) - self.stub_x + text + ARROWHEAD if text else chip_width(self.chip_of(out))

    def place_edges(self, area_right):
        self.area_right = area_right
        self.tile_right = area_right + 16
        self.join_x, self.stub_x = self.tile_right + 12, self.tile_right + 24
        for self.split_far in (False, True):      # `LEVEL/STUBS`: a longer stub before a wrapped one
            needed = math.ceil(self.stub_x + max(map(self.stub_width, self.outs), default=0) + MARGIN)
            if needed <= MAX_WIDTH:
                break
        self.width = max(WIDTH, needed)
        self.right = self.width - MARGIN

    def external_width(self, item):
        label = text_width(item["label"], "kind") + 12 if item.get("label") else 0
        return even(max(72, text_width(item["external"], "name") + 20 + label, text_width(self.design.role(item, item["external"]) or "", "role") + 20))

    def left_columns(self, widths):
        """x of the input chips, of the bus they join, of the tile and of its first area."""
        chip_x = MARGIN + 8
        bus_x = chip_x + math.ceil(max(widths, default=0)) + 8
        return chip_x, bus_x, bus_x + 16, bus_x + 32

    def draw_tile(self):
        s = self.svg
        s.rect("tileP" if self.tile_proposed else "tile", self.tile_x, self.tile_y, self.tile_right - self.tile_x, self.tile_bottom - self.tile_y, 12)
        s.text("name", self.tile_x + 16, self.tile_y + 20, self.tile)
        s.text("kind", self.tile_right - 16, self.tile_y + 20, self.p.get("label", "TILE"), anchor="end")
        if self.tile_role:
            s.text("role", self.tile_x + 16, self.tile_y + 20 + ROLE_H, self.tile_role)
        if self.p.get("folded"):           # `CURRENT/FOLD`: "not drawn: N", inside the tile's bottom edge
            s.text("note", self.tile_x + 16, self.tile_bottom - 10, self.p["folded"])

    def draw_stub(self, out, y):
        s, proposed = self.svg, self.out_proposed(out)
        if "tcache" in out:
            w = chip_width(out["tcache"])
            s.rect("ringP" if proposed else "ring", self.stub_x, y - 8, w, 16, 2, layer=s.top)
            s.text("chipt", self.stub_x + 8, y + 3.5, out["tcache"])
        elif "queue" in out:
            s.chip(self.stub_x, y, out["queue"], proposed)
        x, sent, back = self.text_x(out), self.sent_lines(out), self.back_lines(out)
        for row, line in enumerate(sent):
            s.text("far", x, y - OVER - LINE_H * (len(sent) - 1 - row), line)
        for row, line in enumerate(back):
            s.text("far", x, y + UNDER + LINE_H * row, line)
        if out.get("far_label") and sent:          # the far end's kind label, after its name
            s.text("kind", x + text_width(sent[-1], "far") + 6, y - OVER, out["far_label"])

    def draw_external(self, item, cy, to_x):
        """An input that is no queue: a file or another process, as a dashed box on the left edge."""
        s, name, proposed = self.svg, item["external"], self.design.proposed(item, item["external"])
        role, w = self.design.role(item, name), self.external_width(item)
        answered = item.get("answered")
        s.rect("extP" if proposed else "ext", MARGIN, cy - 24, w, 48, 8)
        s.text("name", MARGIN + 10, cy - 4, name)
        if item.get("label"):
            s.text("kind", MARGIN + w - 10, cy - 4, item["label"], anchor="end")
        if role:
            s.text("role", MARGIN + 10, cy + 12, role)
        s.path(("duo" if answered else "msg") + ("P" if proposed else ""), (MARGIN + w + (2 if answered else 0), cy), (to_x - 2, cy))

    def draw_legend(self, any_skip):
        """`TEXT/LEGEND`: every swatch is neutral, so orange stays with "proposed" alone."""
        labels = self.p.get("legend", {})
        entries = []
        if "area" in labels:
            entries.append(("area", labels["area"]))
        if "holder" in labels:
            entries.append(("area", labels["holder"]))
        if "wait" in labels:
            entries.append(("wait", labels["wait"]))
        if self.externals and not all(e.get("label") for e in self.externals):
            entries.append(("ext", labels.get("external", "outside the process")))
        chips = any("queues" in i or "queue" in i for i in self.p["in"]) or any("queue" in o for o in self.outs)
        if chips:
            entries.append(("chip", labels.get("chip", "queue")))
        lines = [i for i in self.p["in"] if "queues" in i or "queue" in i] + [o for o in self.outs if "queue" in o] + self.flows + self.externals
        if any(self.back_lines(o) for o in self.outs):        # `LINK/PAIR`: once something comes back, the key says which side is which
            entries.append(("msg", SIDES))
        elif any(not two_way(line) for line in lines):        # `LINK/ANSWERED`: each kind of line has its entry only when drawn
            entries.append(("msg", labels.get("message", "message")))
        if any(two_way(line) for line in lines):
            entries.append(("duo", labels.get("answered", "asks and gets an answer")))
        if any("tcache" in o for o in self.outs):
            entries.append(("wr", labels.get("write", "writes to a tcache")))
        if any(f.get("feedback") for f in self.flows):
            entries.append(("fb", labels.get("feedback", "updates an earlier part")))
        if "skip" in labels and any_skip:
            entries.append(("tr", labels["skip"]))
        any_proposed = self.tile_proposed or any(a.proposed or getattr(a, "changed", False) for a in self.areas) or any(map(self.out_proposed, self.outs))
        any_proposed |= any(w.proposed for a in self.areas for w in getattr(a, "waits", []))
        any_proposed |= any(self.design.proposed(f, f["from"]) for f in self.flows if "from" in f)
        self.svg.draw_legend(MARGIN, self.right, self.legend_y, entries, any_proposed)

    def audit(self):
        """`SHAPE/ROLE` and `LINK/CARRIES`: the tile and its areas with their roles, every queue stub with its cargo."""
        yield "role", self.tile, self.tile_role
        for area in self.areas:
            yield "role", area.name, area.role
        for item in self.p["in"]:
            if "external" in item:
                yield "role", item["external"], self.design.role(item, item["external"])
            elif "releases" not in item:
                yield "cargo", "|".join(item.get("queues") or [item["queue"]]) + " into " + self.tile, self.in_cargo(item)
        for out in self.outs:
            yield from self.stub_audit(out)

    def stub_audit(self, out):
        """`LINK/CARRIES`, `LINK/PAIR`: a stub says what it sends, or for a call that sends nothing worth a word, what it returns."""
        name = f"{self.port(out)} out of {self.tile}"
        if self.out_cargo(out) or not out.get("answer"):
            yield "cargo", name, self.out_cargo(out)
        if out.get("answer"):
            yield "cargo", f"the reply of {name}", out["answer"]

    def document(self):
        return self.svg.document(self.width, self.height, self.spec["aria"], f"{self.spec['view']}.view.yaml")


def kind_label(spec, design):
    """`GUARD/KIND`: the kind label of a step, and its tag: the one given (`DOC/CLOSED`), else for a `checked` step the command checking it."""
    guard = design.guard(spec)
    tag = (f"checked by `{spec['gate']}`" if spec.get("gate") else "checked") if guard == "checked" else None
    return spec.get("label") or KIND_OF.get(guard), spec.get("tag") or tag


class Wait:
    def __init__(self, spec, area):
        spec = {"name": spec} if isinstance(spec, str) else spec
        self.name, self.skip, self.side, self.area = spec["name"], spec.get("skip"), spec.get("side"), area
        self.proposed = spec["status"] == "proposed" if "status" in spec else area.proposed
        self.w = even(text_width(self.name, "stn") + 20 + PAUSE_W)
        self.x = self.gap_before = 0

    @property
    def right(self):
        return self.x + self.w

    @property
    def cx(self):
        return self.x + self.w / 2


class ChainArea:
    def __init__(self, spec, design):
        self.name, self.note, self.proposed = spec["name"], spec.get("note"), design.proposed(spec)
        self.role = design.role(spec)
        self.waits = [Wait(w, self) for w in spec["waits"]]
        self.y = self.cy = self.bottom = self.tap_y = self.skip_y = 0

    @property
    def chain_end(self):
        return self.waits[-1].right


class ChainFocusView(Focus):
    """Lanes, top to bottom inside an area: header, tap, skip-above, waits, skip-below."""

    WAIT_H, HEADER_H, TAP_H, SKIP_H = 28, 32, 22, 18

    def __init__(self, spec, design, skeleton=False):
        super().__init__(spec, design, skeleton)
        self.areas = [ChainArea(a, design) for a in self.p["areas"]]
        self.by_area = {a.name: a for a in self.areas}
        self.by_wait = {w.name: w for a in self.areas for w in a.waits}
        self.forks = [i for i in self.p["in"] if "queues" in i]
        self.releases = [i for i in self.p["in"] if "releases" in i]
        for item in self.p["in"]:
            if "queues" not in item and "releases" not in item:
                raise Refusal("FOCUS/FIT", f"in a chain view the input {item.get('queue') or item['external']} joins a fork (`queues`) or names the wait it `releases`")
        for flow in self.flows:
            if "releases" not in flow:
                raise Refusal("FOCUS/FIT", "in a chain view a flow names the wait it `releases`")
        if self.out_labels:
            raise Refusal("FOCUS/FIT", "in a chain view an output's `from` names areas, with no label")
        self.place_columns()
        self.place_rows()

    def flow_proposed(self, flow):
        return self.design.proposed(flow, flow["from"])

    def place_columns(self):
        in_names = [q for f in self.forks for q in f["queues"]] + [r["queue"] for r in self.releases]
        self.chip_x, self.bus_x, self.tile_x, self.area_x = self.left_columns(map(chip_width, in_names))
        entry = max((text_width(label, "lbl") for f in self.forks for label in self.entry_labels(f).values() if label), default=0)
        self.entry_x = self.area_x + 20
        chain_x = 4 * math.ceil((self.entry_x + entry + 34) / 4)

        taps = {o["after"] for o in self.outs if "after" in o}
        for area in self.areas:
            x, previous = chain_x, None
            for wait in area.waits:
                if previous:
                    tapped = previous.name in taps
                    wait.gap_before = 44 if tapped and wait.skip else 34 if tapped else 22 if wait.skip else 26
                    x = previous.right + wait.gap_before
                wait.x, previous = x, wait

        area_right = max(a.chain_end for a in self.areas) + 20
        for area in self.areas:
            header = text_width(area.name, "name") + (text_width(area.note, "note") if area.note else 0) + 44
            area_right = max(area_right, self.area_x + math.ceil(max(header, text_width(area.role or "", "role") + 24)))
        self.place_edges(area_right)

    def entry_labels(self, fork):
        """Area → the label where a fork's arrow enters it: the `to` map's own words, else the fork's cargo."""
        if isinstance(fork["to"], dict):
            return fork["to"]
        return {fork["to"]: self.in_cargo(fork)}

    def skip_span(self, wait):
        """x of the dot a skip path leaves from, and x where it rejoins the chain."""
        index = wait.area.waits.index(wait)
        start = wait.x - (12 if wait.gap_before == 44 else wait.gap_before - 12 if wait.gap_before > 22 else 12)
        last = index == len(wait.area.waits) - 1
        end = wait.right + (self.exit_dx(wait.area) if last else wait.area.waits[index + 1].gap_before / 2)
        return start, end

    def exit_dx(self, area):
        return 16 if any(f["from"] == area.name for f in self.flows) else 10

    def skip_side(self, wait):
        if wait.side:
            return wait.side
        start, end = self.skip_span(wait)
        from_below = [self.by_wait[r["releases"]] for r in self.releases]
        blocked = any(w.area is wait.area and start <= w.cx <= end for w in from_below)
        return "above" if blocked else "below"

    def place_rows(self):
        tap_areas = {self.by_wait[o["after"]].area.name for o in self.outs if "after" in o}
        self.tile_y = MARGIN
        y = self.tile_y + 30 + self.head
        for index, area in enumerate(self.areas):
            sides = {self.skip_side(w) for w in area.waits if w.skip}
            area.y, cursor = y, y + self.HEADER_H + (ROLE_H if area.role else 0)
            if area.name in tap_areas:
                area.tap_y, cursor = cursor, cursor + self.TAP_H
            if "above" in sides:
                cursor += 0 if area.name in tap_areas else 4
                area.skip_y, cursor = cursor, cursor + self.SKIP_H
            tap = next((o for o in self.outs if "after" in o and self.by_wait[o["after"]].area is area), None)
            end = next((o for o in self.outs if o.get("end") == area.name), None)
            if tap and end:
                cursor = max(cursor, area.tap_y + self.stub_pitch(tap, end) - self.WAIT_H / 2)
            area.cy = cursor + self.WAIT_H / 2
            cursor += self.WAIT_H
            if "below" in sides:
                area.skip_y, cursor = cursor + self.SKIP_H, cursor + 2 * self.SKIP_H
            else:
                cursor += 16
            area.bottom = cursor
            crossing = any(self.areas.index(self.by_area[f["from"]]) <= index < self.areas.index(self.by_wait[f["releases"]].area)
                           for f in self.flows)
            y = cursor + (36 if crossing else 16)

        last = self.areas[-1]
        for release in self.releases:
            if self.by_wait[release["releases"]].area is not last:
                raise Refusal("FOCUS/FIT", f"{release['queue']} releases a wait outside the bottom area; reorder the areas")
        for flow in self.flows:
            wait = self.by_wait[flow["releases"]]
            room = wait.cx - 4 - (self.area_x + 12)
            if text_width(wait.area.role or "", "role") > room:
                raise Refusal("FOCUS/FIT", f"the release into {wait.name} comes down through the role of {wait.area.name}; "
                                           f"shorten that role to {room:g} px, about {int(room / 5.2)} characters")
        self.releases.sort(key=lambda r: self.by_wait[r["releases"]].cx)
        self.release_y = [last.bottom + 26 + 22 * i for i in range(len(self.releases))]
        self.tile_bottom = (self.release_y[-1] + 18) if self.releases else last.bottom + 16
        self.legend_y = self.tile_bottom + 19
        self.height = self.legend_y + 23

    def draw(self):
        s = self.svg
        self.draw_tile()
        for area in self.areas:
            self.draw_area(area)
        for fork in self.forks:
            self.draw_fork(fork)
        for release, y in zip(self.releases, self.release_y):
            wait = self.by_wait[release["releases"]]
            s.path("msg", (MARGIN, y), (wait.cx, y), (wait.cx, wait.area.cy + self.WAIT_H / 2 + 2))
            s.chip(self.chip_x, y, release["queue"], self.design.proposed(release, ""))
        for flow in self.flows:
            self.draw_flow(flow)
        for out in self.outs:
            self.draw_out(out)
        self.draw_legend(any(w.skip for a in self.areas for w in a.waits))
        return self.document()

    def draw_area(self, area):
        s, tint = self.svg, "onArea" if area.proposed else "onCard"
        s.rect("areaP" if area.proposed else "area", self.area_x, area.y, self.area_right - self.area_x, area.bottom - area.y, 8)
        s.text("name", self.area_x + 12, area.y + 19, area.name)
        if area.role:
            s.text("role", self.area_x + 12, area.y + 19 + ROLE_H, area.role)
        if area.note:
            s.text("note", self.area_right - 10, area.y + 19, area.note, anchor="end")
        previous = None
        for wait in area.waits:
            s.wait(wait.x, area.cy, wait.w, self.WAIT_H, wait.name, wait.proposed)
            if previous:
                s.path("msgP" if wait.proposed else "msg", (previous.right, area.cy), (wait.x - 2, area.cy))
            if wait.skip:
                start, end = self.skip_span(wait)
                last, below = wait is area.waits[-1], self.skip_side(wait) == "below"
                into_exit = last and below and self.exit_dx(area) == 16
                tail = [(end - 1, area.skip_y)] if into_exit else [(end, area.skip_y), (end, area.cy + (1 if below else -1))]
                s.path("tr", (start, area.cy), (start, area.skip_y), *tail)
                s.dot("dotM", start, area.cy, 2.5)
                s.text(f"lbl {tint}", (start + end) / 2, area.skip_y + 3.5, wait.skip, anchor="middle")
            previous = wait

    def draw_fork(self, fork):
        s = self.svg
        targets = [(self.by_area[name], label) for name, label in self.entry_labels(fork).items()]
        centre = sum(a.cy for a, _ in targets) / len(targets)
        for i, queue in enumerate(fork["queues"]):
            y = centre + (i - (len(fork["queues"]) - 1) / 2) * 22
            s.path("join", (MARGIN, y), (self.bus_x, y))
            if abs(y - centre) > 0.1 and len(targets) == 1:
                s.path("join", (self.bus_x, y), (self.bus_x, centre))
            s.dot("dot", self.bus_x, y)
            s.chip(self.chip_x, y, queue, self.design.input_proposed(fork, self.tile, queue))
        for area, label in targets:
            s.path("msg", (self.bus_x, centre), (self.bus_x, area.cy), (area.waits[0].x - 2, area.cy))
            if label:
                s.text("lbl onArea" if area.proposed else "lbl onCard", self.entry_x, area.cy + 3.5, label)

    def draw_flow(self, flow):
        s, source, wait = self.svg, self.by_area[flow["from"]], self.by_wait[flow["releases"]]
        exit_x, corridor = source.chain_end + 16, source.bottom + 18
        s.path("msgP" if self.flow_proposed(flow) else "msg", (source.chain_end, source.cy), (exit_x, source.cy), (exit_x, corridor),
               (wait.cx, corridor), (wait.cx, wait.area.cy - self.WAIT_H / 2 - 2))
        s.text("lbl onCard", (wait.cx + exit_x) / 2, corridor + 3.5, flow["label"], anchor="middle")

    def draw_out(self, out):
        s, p = self.svg, self.out_proposed(out)
        msg, join, dot = ("msgP", "joinP", "dotP") if p else ("msg", "join", "dot")
        if "from" in out:
            ys = [self.by_area[name].y + 15 for name in out["from"]]
            y = sum(ys) / len(ys)
            for source_y in ys:
                if source_y != y:
                    s.path(join, (self.area_right, source_y), (self.join_x, source_y), (self.join_x, y))
            if len(ys) > 1:
                s.dot(dot, self.join_x, y)
                s.path(msg, (self.join_x, y), (self.right, y))
            else:
                s.path(msg, (self.area_right, y), (self.right, y))
        elif "after" in out:
            wait = self.by_wait[out["after"]]
            y, x = wait.area.tap_y, wait.right + 16
            s.path(msg, (x, wait.area.cy), (x, y), (self.right, y))
            s.dot(dot, x, wait.area.cy, 2.5)
        else:
            area = self.by_area[out["end"]]
            y = area.cy
            s.path(msg, (area.chain_end, y), (self.right, y))
        self.draw_stub(out, y)

    def trace(self):
        """`READ/TRACE`: each chain from its entry queues to the queues it leaves on."""
        entries = {name: "|".join(f["queues"]) for f in self.forks for name in (f["to"] if isinstance(f["to"], dict) else [f["to"]])}
        for area in self.areas:
            fed = [f["from"] for f in self.flows if self.by_wait[f["releases"]].area is area]
            steps = [entries.get(area.name) or " + ".join(fed) or "?", area.name] + [f"{w.name}{' (skippable)' if w.skip else ''}" for w in area.waits]
            leaves = [self.port(o) for o in self.outs if o.get("end") == area.name or area.name in o.get("from", [])
                      or ("after" in o and self.by_wait[o["after"]].area is area)]
            released = [f"{f['releases']} in {self.by_wait[f['releases']].area.name}" for f in self.flows if f["from"] == area.name]
            yield " → ".join(steps) + (f"; releases {', '.join(released)}" if released else "") + f"; out: {', '.join(leaves) or 'none'}"


def overlap(p, q):
    """Two corridor runs under one row whose spans share more than a point; a straight drop has no run."""
    return p is not q and p["row"] == q["row"] and p["span"][1] > p["span"][0] and q["span"][1] > q["span"][0] \
        and p["span"][0] < q["span"][1] and q["span"][0] < p["span"][1]


class GridArea:
    HEAD = 60      # first port on a top or bottom side; the next ones follow every 60 px

    def __init__(self, spec, design):
        if "col" not in spec or "row" not in spec:
            raise Refusal("FOCUS/FIT", f"area {spec['name']} needs `col` and `row` (or `waits`)")
        self.name, self.note, self.proposed = spec["name"], spec.get("note"), design.proposed(spec)
        self.changed = spec.get("changed", False)        # "changed inside": a part under it is proposed or removed
        self.role = design.role(spec)
        self.label, self.tag = kind_label(spec, design)
        self.col, self.row = spec["col"] - 1, spec["row"] - 1
        self.x = self.y = self.w = self.h = 0
        self.top_ports, self.bottom_ports, self.right_ports = [], [], []
        self.right_pitch = 18      # 36 once two stubs start here: each needs room for its chip and far line, and 12 more per further far line

    @property
    def natural_width(self):
        name = text_width(self.name, "name") + (text_width(self.label, "kind") + 12 if self.label else 0)
        role = text_width(self.role or "", "role") + (text_width(self.tag, "role") + 12 if self.tag else 0)
        return max(150, even(max(name, role, text_width(self.note or "", "note")) + 22))

    @property
    def right(self):
        return self.x + self.w

    @property
    def bottom(self):
        return self.y + self.h

    @property
    def cy(self):
        return self.y + self.h / 2

    def port_x(self, ports, key):
        """x of one top or bottom port: a lone queue input enters at the centre, the rest step along from the left."""
        if len(ports) == 1 and key[0] == "queue":
            return self.x + self.w / 2
        return self.x + min(self.HEAD * (ports.index(key) + 1), self.w - 20)

    def right_y(self, key):
        n, i = len(self.right_ports), self.right_ports.index(key)
        return self.cy + (i - (n - 1) / 2) * self.right_pitch


class GridFocusView(Focus):
    """Areas in a grid, read left to right, then down. A flow goes to the right neighbour, straight down, or down and across.

    A feedback flow goes anywhere: it leaves the writer's bottom, runs in its own lane under the last row, and rises into the target's bottom.
    A second producer of an output joins it from the last column, from under the last row, or, when neither is free, from just above its own row.
    """

    COL_GAP, ROW_GAP, ANSWERED_GAP = 22, 62, 48
    ABOVE = 14     # a producer's run above its row: under the corridor of a flow coming down and across (20 px up), over the arrowheads

    def __init__(self, spec, design, skeleton=False):
        super().__init__(spec, design, skeleton)
        self.areas = [GridArea(a, design) for a in self.p["areas"]]
        self.by_area = {a.name: a for a in self.areas}
        self.forks = [i for i in self.p["in"] if "queues" in i]
        self.tops = [i for i in self.p["in"] if "queue" in i]
        self.lefts = self.forks + self.externals
        self.cols, self.rows = 1 + max(a.col for a in self.areas), 1 + max(a.row for a in self.areas)
        # Narrowest first: it takes the top lane and the inner ports, so nested feedback lines do not cross.
        span = lambda f: abs(self.by_area[f["from"]].col - self.by_area[f["to"]].col)
        self.feedbacks = sorted((f for f in self.flows if f.get("feedback")), key=span)
        # `LEVEL/CARRY`: a queue output with no `from` is a line every area shares; it leaves the canvas's own edge, under the last row.
        self.edge_outs = [o for o in self.outs if "queue" in o and not o.get("from")]
        self.grid_outs = [o for o in self.outs if o not in self.edge_outs]
        for item in self.tops:
            if "to" not in item:
                raise Refusal("FOCUS/FIT", f"in a grid view the queue {item['queue']} names the area it goes `to`")
        for item in self.forks + self.tops:
            if item.get("answered"):
                raise Refusal("FOCUS/FIT", "a two-way line is an external, a flow or an output; an input chip's answer leaves as an output")
        self.assign_ports()
        self.drawn_trees = set()
        self.place()

    def flow_kind(self, flow):
        if flow.get("feedback"):
            return "feedback"
        a, b = self.by_area[flow["from"]], self.by_area[flow["to"]]
        if a.row == b.row and b.col == a.col + 1:
            return "right"
        if b.row == a.row + 1:
            return "down" if a.col == b.col else "across"
        raise Refusal("FOCUS/FIT", f"the flow {a.name} → {b.name} goes neither right nor down; change `col` and `row`")

    def flow_class(self, flow):
        line = "tr" if flow.get("skip") else "duo" if flow.get("answered") else "msg"
        return line + "P" if line != "tr" and self.design.proposed(flow, flow["from"]) else line

    def downward(self):
        return [f for f in self.flows if self.flow_kind(f) not in ("right", "feedback")]

    def bottom_key(self, flow):
        """`ROUTE/ENDS`: the flows of one source and class into the next row leave from one port, as one tree."""
        cls = self.flow_class(flow)
        return ("tree", flow["from"], cls) if self.trees[flow["from"], cls] > 1 else ("flow", flow["from"], flow["to"])

    def assign_ports(self):
        order = sorted(self.flows, key=lambda f: self.flow_kind(f) != "down")
        self.trees = Counter((f["from"], self.flow_class(f)) for f in self.downward())
        for flow in order:
            if self.flow_kind(flow) not in ("right", "feedback"):
                source, key = self.by_area[flow["from"]], self.bottom_key(flow)
                if key not in source.bottom_ports:
                    source.bottom_ports.append(key)
                self.by_area[flow["to"]].top_ports.append(("flow", flow["from"], flow["to"]))
        for item in self.tops:
            self.by_area[item["to"]].top_ports.append(("queue", item["queue"]))
        for out in self.grid_outs:
            names, port = out.get("from", []), self.port(out)
            if not names or self.by_area[names[0]].col != self.cols - 1:
                raise Refusal("FOCUS/FIT", f"{port} leaves from `from`, whose first area sits in the last column")
            for name in names:
                area = self.by_area[name]
                if area.col == self.cols - 1:
                    if (port, name) in self.out_labels:
                        raise Refusal("FOCUS/FIT", f"{name} joins {port} from the last column, where its line has no room for a label")
                    area.right_ports.append(port)
                elif area.row == self.rows - 1:
                    area.bottom_ports.append(("out", port))
                else:
                    area.top_ports.append(("out", port))
        # Leftmost on both ends: a writer's outputs and a target's flows leave to the right, so the feedback line crosses neither.
        # An area whose flow goes down to the left takes them rightmost instead. Ordered by the far end's column, the lines nest.
        for area in self.areas:
            ends = [(self.by_area[f["to"] if f["from"] == area.name else f["from"]].col, ("flow", f["from"], f["to"]))
                    for f in self.feedbacks if area.name in (f["from"], f["to"])]
            keys = [key for _, key in sorted(ends, key=lambda end: end[0])]
            if any(f["from"] == area.name and self.by_area[f["to"]].col < area.col for f in self.downward()):
                area.bottom_ports += keys
            else:
                area.bottom_ports[0:0] = keys
        declared = [self.port(o) for o in self.grid_outs]
        for area in self.areas:
            if sum(1 for o in self.grid_outs if o["from"][0] == area.name) > 1:
                area.right_pitch = 36
            first = lambda port: (self.by_area[self.grid_outs[declared.index(port)]["from"][0]].row, declared.index(port))
            area.right_ports.sort(key=first)

    def place(self):
        in_names = [q for f in self.forks for q in f["queues"]] + [t["queue"] for t in self.tops]
        left = [chip_width(name) for name in in_names] + [text_width(self.in_cargo(f) or "", "far") - 8 for f in self.forks]
        left += [self.external_width(e) - 16 for e in self.externals]
        self.chip_x, self.bus_x, self.tile_x, self.area_x = self.left_columns(left)
        widths = [max(a.natural_width for a in self.areas if a.col == c) for c in range(self.cols)]
        gaps = [self.COL_GAP] * self.cols         # a flow to the right neighbour widens its gap: a two-headed one for both heads, a labelled one to the label
        for flow in self.flows:
            if self.flow_kind(flow) == "right":
                col = self.by_area[flow["from"]].col
                gaps[col] = max(gaps[col], self.ANSWERED_GAP if flow.get("answered") else 0, even(text_width(flow.get("label", ""), "lbl") + 16) if flow.get("label") else 0)
        self.tile_y = MARGIN
        self.top_y = [self.tile_y + self.head + 38 + 22 * i for i in range(len(self.tops))]
        first_row = self.tile_y + self.head + (64 + 22 * (len(self.tops) - 1) if self.tops else 42)
        height = 26 + (ROLE_H + 2 if any(a.role for a in self.areas) else 0) + (ROLE_H + 2 if any(a.note for a in self.areas) else 0) + 8
        gap = self.ROW_GAP if any(self.flow_kind(f) not in ("right", "feedback") for f in self.flows) else 20
        for area in self.areas:
            area.x = self.area_x + sum(widths[:area.col]) + sum(gaps[:area.col])
            area.y, area.w, area.h = first_row + (height + gap) * area.row, widths[area.col], height
        self.route_around_feedback()
        for item in self.lefts:
            target = self.by_area[item["to"]]
            if any(a.row == target.row and a.col < target.col for a in self.areas):
                raise Refusal("FOCUS/FIT", f"{target.name} takes an input from the left edge, so no area sits left of it in its row")
        self.place_edges(self.area_x + sum(widths) + sum(gaps[:self.cols - 1]))
        by_port = {self.port(o): o for o in self.grid_outs}
        for area in (a for a in self.areas if a.right_pitch > 18):
            ports = [by_port[port] for port in area.right_ports]
            area.right_pitch = max(36, *(self.stub_pitch(a, b) for a, b in zip(ports, ports[1:])))
        self.place_corridors()
        last_bottom = first_row + (height + gap) * (self.rows - 1) + height
        self.under_y = last_bottom + 12
        under = any(key[0] == "out" for a in self.areas for key in a.bottom_ports)
        self.tile_bottom = last_bottom + (26 if under else 16)
        self.place_feedback_lanes(last_bottom + (34 if under else 22))
        if self.p.get("folded"):           # `LEVEL/WHOLE`: the fold row, inside the tile's bottom edge
            self.tile_bottom += 16
        self.legend_y = self.tile_bottom + 14
        self.place_edge_outs()
        self.height = self.legend_y + 22
        # The queue with the farthest port runs on top, so the lines nest without crossing.
        self.tops.sort(key=lambda t: -self.top_port(t))

    def place_edge_outs(self):
        """Each edge output leaves the tile's right side below the far lines of the last column's stubs; the tile grows to hold it."""
        self.edge_y = []
        if not self.edge_outs:
            return
        y = max([self.tile_bottom + 10] + [self.by_area[o["from"][0]].right_y(self.port(o)) + self.stub_pitch(o, self.edge_outs[0]) for o in self.grid_outs])
        for k, out in enumerate(self.edge_outs):
            self.edge_y.append(y)
            self.tile_bottom = y + 12
            self.legend_y = max(self.tile_bottom + 14, y + self.below(out) + 9)
            if k + 1 < len(self.edge_outs):
                y += self.stub_pitch(out, self.edge_outs[k + 1])
        self.height = self.legend_y + 22

    def place_corridors(self):
        """`ROUTE/ENDS`: a tree or flow that runs across the gap under its row takes the lower lane; one that overlaps it runs 12 px higher."""
        self.corridor, runs = {}, []
        for flow in self.downward():
            key = self.bottom_key(flow)
            if any(run["key"] == key for run in runs):
                continue
            a = self.by_area[flow["from"]]
            xs = [a.port_x(a.bottom_ports, key)] + [self.by_area[f["to"]].port_x(self.by_area[f["to"]].top_ports, ("flow", f["from"], f["to"]))
                                                    for f in self.downward() if self.bottom_key(f) == key]
            span = (min(xs), max(xs))
            run = {"row": a.row, "span": span, "port": xs[0], "drops": xs[1:], "key": key}
            taken = [other["lane"] for other in runs if overlap(other, run)]
            run["lane"] = next((k for k in (0, 1) if k not in taken), None)
            if run["lane"] is None:
                raise Refusal("FOCUS/FIT", f"three flows run across the gap under {a.name}'s row; change `col` and `row`")
            runs.append(run)
        # A run dropping where another's port comes down shares that stretch, unless the port's run takes the upper lane.
        clashes = lambda: [(p, q) for p in runs for q in runs if overlap(p, q) and p["port"] in q["drops"] and p["lane"] < q["lane"]]
        if clashes():
            rows = {p["row"] for p, _ in clashes()}
            for run in runs:
                if run["row"] in rows and any(overlap(run, other) for other in runs):
                    run["lane"] = 1 - run["lane"]
            if clashes():
                p, q = clashes()[0]
                raise Refusal("FOCUS/FIT", f"a flow from {q['key'][1]} drops along the port of {p['key'][1]}; change `col` and `row`")
        for run in runs:
            self.corridor[run["key"]] = self.by_area[run["key"][1]].bottom + 42 - 12 * run["lane"]

    def feedback_ends(self, flow):
        """The writer, the target and the x of the feedback line's port on each."""
        a, b, key = self.by_area[flow["from"]], self.by_area[flow["to"]], ("flow", flow["from"], flow["to"])
        return a, b, a.port_x(a.bottom_ports, key), b.port_x(b.bottom_ports, key)

    def route_around_feedback(self):
        """Every feedback line comes down to the lanes under the last row: a producer's run there from left of one would cut it, so it runs above its row."""
        for area in self.areas:
            for key in [k for k in area.bottom_ports if k[0] == "out"]:
                if self.cuts_feedback(area.port_x(area.bottom_ports, key), self.rows):
                    area.bottom_ports.remove(key)
                    area.top_ports.append(key)
            for key in [k for k in area.top_ports if k[0] == "out"]:
                if self.cuts_feedback(area.port_x(area.top_ports, key), area.row):
                    raise Refusal("FOCUS/FIT", f"{area.name} cannot reach {key[1]} without cutting a feedback line; change `col` and `row`")

    def cuts_feedback(self, x, row):
        """Whether a run from `x` to the right edge, just above `row`, cuts a feedback line coming down from a row above it."""
        ends = [((a, x0), (b, x1)) for a, b, x0, x1 in map(self.feedback_ends, self.feedbacks)]
        return any(end.row < row and x < end_x for pair in ends for end, end_x in pair)

    def place_feedback_lanes(self, first_y):
        self.lane_y = {}
        for lane, flow in enumerate(self.feedbacks):
            a, b, x0, x1 = self.feedback_ends(flow)
            for end, x in ((a, x0), (b, x1)):
                below = next((o for o in self.areas if o is not end and o.row > end.row and o.x <= x <= o.right), None)
                if below:
                    raise Refusal("FOCUS/FIT", f"the feedback {a.name} ⇢ {b.name} would run through {below.name}; change `col` and `row`")
            self.lane_y[flow["from"], flow["to"]] = first_y + 20 * lane
        if self.lane_y:
            self.tile_bottom = max(self.lane_y.values()) + 16

    def top_port(self, item):
        area = self.by_area[item["to"]]
        return area.port_x(area.top_ports, ("queue", item["queue"]))

    def draw(self):
        s = self.svg
        self.draw_tile()
        for area in self.areas:
            s.rect("areaP" if area.proposed else "areaC" if area.changed else "area", area.x, area.y, area.w, area.h, 8)
            s.text("name", area.x + 12, area.y + 19, area.name)
            if area.label:
                s.text("kind", area.right - 12, area.y + 19, area.label, anchor="end")
            if area.role:
                s.text("role", area.x + 12, area.y + 19 + ROLE_H + 2, area.role)
            if area.tag:
                s.text("role tag", area.right - 12, area.y + 19 + ROLE_H + 2, area.tag, anchor="end")
            if area.note:
                s.text("note", area.x + 12, area.y + area.h - 9, area.note)
        for fork in self.forks:
            self.draw_fork(fork)
        for item in self.externals:
            target = self.by_area[item["to"]]
            self.draw_external(item, target.cy, target.x)
        for item, y in zip(self.tops, self.top_y):
            area, x = self.by_area[item["to"]], self.top_port(item)
            s.path("msg", (MARGIN, y), (x, y), (x, area.y - 2))
            s.chip(self.chip_x, y, item["queue"], self.design.proposed(item, ""))
            if self.in_cargo(item):
                s.text("lbl onCard", x - 16, y + 3.5, self.in_cargo(item), anchor="end")
        for flow in self.flows:
            self.draw_flow(flow)
        for index, out in enumerate(self.grid_outs):
            self.draw_out(out, self.join_x + 4 * index)
        for out, y in zip(self.edge_outs, self.edge_y):
            answered = two_way(out)
            line = ("duo" if answered else "msg") + ("P" if self.out_proposed(out) else "")
            s.path(line, (self.tile_right + (2 if answered else 0), y), (self.right, y))
            self.draw_stub(out, y)
        self.draw_legend(any(f.get("skip") for f in self.flows))
        return self.document()

    def draw_fork(self, fork):
        s, area = self.svg, self.by_area[fork["to"]]
        for i, queue in enumerate(fork["queues"]):
            y = area.cy + (i - (len(fork["queues"]) - 1) / 2) * 22
            s.path("join", (MARGIN, y), (self.bus_x, y))
            if len(fork["queues"]) > 1:
                s.path("join", (self.bus_x, y), (self.bus_x, area.cy))
                s.dot("dot", self.bus_x, y)
            s.chip(self.chip_x, y, queue, self.design.input_proposed(fork, self.tile, queue))
        s.path("msg", (self.bus_x, area.cy), (area.x - 2, area.cy))
        if self.in_cargo(fork):
            s.text("far", self.chip_x, y + CHIP_UNDER, self.in_cargo(fork))

    def draw_flow(self, flow):
        s, a, b = self.svg, self.by_area[flow["from"]], self.by_area[flow["to"]]
        kind, key, proposed = self.flow_kind(flow), ("flow", flow["from"], flow["to"]), self.design.proposed(flow, a.name)
        cls, gap = self.flow_class(flow), 2 if flow.get("answered") else 0       # a two-way line keeps its start head off the box
        if kind == "feedback":
            _, _, x0, x1 = self.feedback_ends(flow)
            lane = self.lane_y[flow["from"], flow["to"]]
            s.path("fbP" if proposed else "fb", (x0, a.bottom), (x0, lane), (x1, lane), (x1, b.bottom + 2))
            if flow.get("label"):
                s.text("lbl onCard", (x0 + x1) / 2, lane + 3.5, flow["label"], anchor="middle")
            return
        if kind == "right":
            s.path(cls, (a.right + gap, a.cy), (b.x - 2, a.cy))
            if flow.get("label"):
                s.text("lbl onCard", (a.right + b.x) / 2, a.cy - 6, flow["label"], anchor="middle")
            return
        if self.bottom_key(flow)[0] == "tree":
            self.draw_tree(flow)
            return
        x0, x1 = a.port_x(a.bottom_ports, key), b.port_x(b.top_ports, key)
        if kind == "down" and x0 == x1:
            s.path(cls, (x0, a.bottom + gap), (x0, b.y - 2))
            label_at = (x0 + 8, (a.bottom + b.y) / 2 + 3.5 - 6, None)
        else:
            corridor = self.corridor[key]
            s.path(cls, (x0, a.bottom + gap), (x0, corridor), (x1, corridor), (x1, b.y - 2))
            label_at = ((x0 + x1) / 2, corridor + 3.5, "middle")
        if flow.get("label"):
            s.text("lbl onCard", label_at[0], label_at[1], flow["label"], anchor=label_at[2])

    def draw_tree(self, flow):
        """One port, one trunk to the farthest target, and a branch at a dot to each other target, in the trunk's class.

        A two-way trunk has its second head at the port; its branches have one, at their target.
        """
        key = self.bottom_key(flow)
        if key in self.drawn_trees:
            return
        self.drawn_trees.add(key)
        s, a, cls = self.svg, self.by_area[key[1]], key[2]
        x0, y = a.port_x(a.bottom_ports, key), self.corridor[key]
        ends = []
        for f in (f for f in self.downward() if self.bottom_key(f) == key):
            b = self.by_area[f["to"]]
            ends.append((b.port_x(b.top_ports, ("flow", f["from"], f["to"])), b, f))
        far = max(ends, key=lambda end: abs(end[0] - x0))
        two_way = cls in ("duo", "duoP")
        s.path(cls, (x0, a.bottom + (2 if two_way else 0)), (x0, y), (far[0], y), (far[0], far[1].y - 2))
        dot = {"msg": "dot", "msgP": "dotP", "tr": "dotM", "duo": "dot", "duoP": "dotP"}[cls]
        branch = cls.replace("duo", "msg")
        for end in ends:
            x, b, f = end
            if end is not far:
                start = (x, y) if min(x0, far[0]) <= x <= max(x0, far[0]) else (x0, y)
                s.path(branch, start, *([(x, y)] if start[0] != x else []), (x, b.y - 2))
                s.dot(dot, *start)
            if f.get("label"):
                s.text("lbl onCard", x + 8, (y + b.y) / 2 + 3.5, f["label"])

    def draw_out(self, out, join_x):
        s, trunk = self.svg, self.out_proposed(out)
        first, *others = [self.by_area[name] for name in out["from"]]
        y, line = first.right_y(self.port(out)), "wr" if "tcache" in out else "duo" if two_way(out) else "msg"
        s.path(line + "P" if trunk else line, (first.right + (2 if line == "duo" else 0), y), (self.right, y))
        for area in others:
            branch = trunk and area.proposed        # `ROUTE/ENDS`: a branch takes its trunk's class, so a write joins a write
            join, dot = ("wrJP" if "tcache" in out else "joinP", "dotP") if branch else ("wrJ", "dotW") if "tcache" in out else ("join", "dot")
            if area.col == self.cols - 1:
                port = area.right_y(self.port(out))
                s.path(join, (area.right, port), (join_x, port), (join_x, y))
            else:
                key = ("out", self.port(out))
                if key in area.bottom_ports:
                    x, edge, lane = area.port_x(area.bottom_ports, key), area.bottom, self.under_y
                else:
                    x, edge, lane = area.port_x(area.top_ports, key), area.y, area.y - self.ABOVE
                s.path(join, (x, edge), (x, lane), (join_x, lane), (join_x, y))
                if (self.port(out), area.name) in self.out_labels:
                    s.text("lbl onCard", (x + area.right) / 2, lane + 3.5, self.out_labels[self.port(out), area.name], anchor="middle")
            s.dot(dot, join_x, y)
        self.draw_stub(out, y)

    def trace(self):
        """`READ/TRACE`: the entry, then every flow, then where each queue leaves."""
        arrow = lambda item: "↔" if two_way(item) else "→"
        for item in self.externals:
            yield f"{item['external']} {arrow(item)} {item['to']}"
        for fork in self.forks:
            yield f"{'|'.join(fork['queues'])} → {fork['to']}" + (f" ({self.in_cargo(fork)})" if self.in_cargo(fork) else "")
        for item in self.tops:
            yield f"{item['queue']} → {item['to']}" + (f" ({self.in_cargo(item)})" if self.in_cargo(item) else "")
        for flow in self.flows:
            notes = [note for note in (flow.get("label"), "feedback" if flow.get("feedback") else None) if note]
            yield f"{flow['from']} {'⇢' if flow.get('feedback') else arrow(flow)} {flow['to']}" + (f" ({', '.join(notes)})" if notes else "")
        for out in self.outs:
            labelled = lambda name: f"{name} ({self.out_labels[self.port(out), name]})" if (self.port(out), name) in self.out_labels else name
            yield f"{' + '.join(map(labelled, out.get('from') or [self.tile]))} {arrow(out)} {self.port(out)} {out.get('far', '')}".rstrip()
