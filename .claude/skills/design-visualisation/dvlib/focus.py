"""The `focus` kind (L1): one tile as the canvas. Areas hold wait chains (lanes), or sit in a grid joined by flows."""
import math

from .svg import PAUSE_W, WIDTH, Refusal, Svg, chip_width, even, text_width

MARGIN = 14
ROLE_H = 14        # a role line under a name


def focus_view(spec, design, skeleton=False):
    chained = [bool(a.get("waits")) for a in spec["picture"]["areas"]]
    if any(chained) and not all(chained):
        raise Refusal("FOCUS/FIT", "areas either all hold `waits` (chains) or all sit in a grid by `col` and `row`")
    return (ChainFocusView if all(chained) else GridFocusView)(spec, design, skeleton)


class Focus:
    """What both layouts share: the tile, the queue chips on the left edge, the stubs on the right, the legend."""

    def __init__(self, spec, design, skeleton):
        self.spec, self.p, self.design = spec, spec["picture"], design
        self.svg = Svg(skeleton)
        self.tile = self.p["tile"]
        self.tile_proposed = design.proposed({}, self.tile)
        self.tile_role = design.role(self.p, self.tile)
        self.head = ROLE_H if self.tile_role else 0
        self.outs = self.p.get("out", [])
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

    def far_lines(self, out):
        """`LEVEL/STUBS`: what leaves, then where it goes. One line under the chip, or two when one would widen the canvas."""
        parts = list(filter(None, [self.out_cargo(out), out.get("far")]))
        return parts if self.split_far else [" ".join(parts)] if parts else []

    def stub_width(self, out):
        return max([chip_width(self.port(out))] + [text_width(line, "far") for line in self.far_lines(out)])

    def place_edges(self, area_right):
        self.area_right = area_right
        self.tile_right = area_right + 16
        self.join_x, self.stub_x = self.tile_right + 12, self.tile_right + 24
        for self.split_far in (False, True):
            needed = math.ceil(self.stub_x + max(map(self.stub_width, self.outs), default=0) + MARGIN)
            if needed <= WIDTH:
                break
        self.width = max(WIDTH, needed)
        self.right = self.width - MARGIN

    def external_width(self, item):
        return even(max(72, text_width(item["external"], "name") + 20, text_width(self.design.role(item, item["external"]) or "", "role") + 20))

    def left_columns(self, widths):
        """x of the input chips, of the bus they join, of the tile and of its first area."""
        chip_x = MARGIN + 8
        bus_x = chip_x + math.ceil(max(widths)) + 8
        return chip_x, bus_x, bus_x + 16, bus_x + 32

    def draw_tile(self):
        s = self.svg
        s.rect("tileP" if self.tile_proposed else "tile", self.tile_x, self.tile_y, self.tile_right - self.tile_x, self.tile_bottom - self.tile_y, 12)
        s.text("name", self.tile_x + 16, self.tile_y + 20, self.tile)
        s.text("kind", self.tile_right - 16, self.tile_y + 20, "TILE", anchor="end")
        if self.tile_role:
            s.text("role", self.tile_x + 16, self.tile_y + 20 + ROLE_H, self.tile_role)

    def draw_stub(self, out, y):
        s, proposed = self.svg, self.out_proposed(out)
        if "tcache" in out:
            w = chip_width(out["tcache"])
            s.rect("ringP" if proposed else "ring", self.stub_x, y - 8, w, 16, 2, layer=s.top)
            s.text("chipt", self.stub_x + 8, y + 3.5, out["tcache"])
        else:
            s.chip(self.stub_x, y, out["queue"], proposed)
        for row, line in enumerate(self.far_lines(out)):
            s.text("far", self.stub_x, y + 21 + 12 * row, line)

    def draw_external(self, item, cy, to_x):
        """An input that is no queue: a file or another process, as a dashed box on the left edge."""
        s, name, proposed = self.svg, item["external"], self.design.proposed(item, item["external"])
        role, w = self.design.role(item, name), self.external_width(item)
        s.rect("extP" if proposed else "ext", MARGIN, cy - 24, w, 48, 8)
        s.text("name", MARGIN + 10, cy - 4, name)
        if role:
            s.text("role", MARGIN + 10, cy + 12, role)
        s.path("msgP" if proposed else "msg", (MARGIN + w, cy), (to_x - 2, cy))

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
        if self.externals:
            entries.append(("ext", labels.get("external", "outside the process")))
        entries += [("chip", "queue"), ("msg", "message")]
        if any("tcache" in o for o in self.outs):
            entries.append(("wr", "writes to a tcache"))
        if "skip" in labels and any_skip:
            entries.append(("tr", labels["skip"]))
        any_proposed = self.tile_proposed or any(a.proposed for a in self.areas) or any(map(self.out_proposed, self.outs))
        any_proposed |= any(w.proposed for a in self.areas for w in getattr(a, "waits", []))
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
            yield "cargo", f"{self.port(out)} out of {self.tile}", self.out_cargo(out)

    def document(self):
        return self.svg.document(self.width, self.height, self.spec["aria"], f"{self.spec['view']}.view.yaml")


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
        """`READ/CHECK` step 1: each chain from its entry queues to the queues it leaves on."""
        entries = {name: "|".join(f["queues"]) for f in self.forks for name in (f["to"] if isinstance(f["to"], dict) else [f["to"]])}
        for area in self.areas:
            fed = [f["from"] for f in self.flows if self.by_wait[f["releases"]].area is area]
            steps = [entries.get(area.name) or " + ".join(fed) or "?", area.name] + [f"{w.name}{' (skippable)' if w.skip else ''}" for w in area.waits]
            leaves = [self.port(o) for o in self.outs if o.get("end") == area.name or area.name in o.get("from", [])
                      or ("after" in o and self.by_wait[o["after"]].area is area)]
            released = [f"{f['releases']} in {self.by_wait[f['releases']].area.name}" for f in self.flows if f["from"] == area.name]
            yield " → ".join(steps) + (f"; releases {', '.join(released)}" if released else "") + f"; out: {', '.join(leaves) or 'none'}"


class GridArea:
    HEAD = 60      # first port on a top or bottom side; the next ones follow every 60 px

    def __init__(self, spec, design):
        if "col" not in spec or "row" not in spec:
            raise Refusal("FOCUS/FIT", f"area {spec['name']} needs `col` and `row` (or `waits`)")
        self.name, self.note, self.proposed = spec["name"], spec.get("note"), design.proposed(spec)
        self.role = design.role(spec)
        self.col, self.row = spec["col"] - 1, spec["row"] - 1
        self.x = self.y = self.w = self.h = 0
        self.top_ports, self.bottom_ports, self.right_ports = [], [], []
        self.right_pitch = 18      # 36 once two stubs start here: each needs room for its chip and far line

    @property
    def natural_width(self):
        return max(150, even(max(text_width(self.name, "name"), text_width(self.role or "", "role"), text_width(self.note or "", "note")) + 22))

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
    """Areas in a grid, read left to right, then down. A flow goes to the right neighbour, straight down, or down and across."""

    COL_GAP, ROW_GAP = 22, 62

    def __init__(self, spec, design, skeleton=False):
        super().__init__(spec, design, skeleton)
        self.areas = [GridArea(a, design) for a in self.p["areas"]]
        self.by_area = {a.name: a for a in self.areas}
        self.forks = [i for i in self.p["in"] if "queues" in i]
        self.tops = [i for i in self.p["in"] if "queue" in i]
        self.lefts = self.forks + self.externals
        self.cols, self.rows = 1 + max(a.col for a in self.areas), 1 + max(a.row for a in self.areas)
        for item in self.tops:
            if "to" not in item:
                raise Refusal("FOCUS/FIT", f"in a grid view the queue {item['queue']} names the area it goes `to`")
        self.assign_ports()
        self.place()

    def flow_kind(self, flow):
        a, b = self.by_area[flow["from"]], self.by_area[flow["to"]]
        if a.row == b.row and b.col == a.col + 1:
            return "right"
        if b.row == a.row + 1:
            return "down" if a.col == b.col else "across"
        raise Refusal("FOCUS/FIT", f"the flow {a.name} → {b.name} goes neither right nor down; change `col` and `row`")

    def assign_ports(self):
        order = sorted(self.flows, key=lambda f: self.flow_kind(f) != "down")
        for flow in order:
            if self.flow_kind(flow) != "right":
                self.by_area[flow["from"]].bottom_ports.append(("flow", flow["from"], flow["to"]))
                self.by_area[flow["to"]].top_ports.append(("flow", flow["from"], flow["to"]))
        for item in self.tops:
            self.by_area[item["to"]].top_ports.append(("queue", item["queue"]))
        for out in self.outs:
            names, port = out.get("from", []), self.port(out)
            if not names or self.by_area[names[0]].col != self.cols - 1:
                raise Refusal("FOCUS/FIT", f"{port} leaves from `from`, whose first area sits in the last column")
            for name in names:
                area = self.by_area[name]
                if area.col == self.cols - 1:
                    area.right_ports.append(port)
                elif area.row == self.rows - 1:
                    area.bottom_ports.append(("out", port))
                else:
                    raise Refusal("FOCUS/FIT", f"{name} cannot reach {port}: it is neither in the last column nor in the bottom row")
        declared = [self.port(o) for o in self.outs]
        for area in self.areas:
            if sum(1 for o in self.outs if o["from"][0] == area.name) > 1:
                area.right_pitch = 36
            first = lambda port: (self.by_area[self.outs[declared.index(port)]["from"][0]].row, declared.index(port))
            area.right_ports.sort(key=first)

    def place(self):
        in_names = [q for f in self.forks for q in f["queues"]] + [t["queue"] for t in self.tops]
        left = [chip_width(name) for name in in_names] + [text_width(self.in_cargo(f) or "", "far") - 8 for f in self.forks]
        left += [self.external_width(e) - 16 for e in self.externals]
        self.chip_x, self.bus_x, self.tile_x, self.area_x = self.left_columns(left)
        widths = [max(a.natural_width for a in self.areas if a.col == c) for c in range(self.cols)]
        self.tile_y = MARGIN
        self.top_y = [self.tile_y + self.head + 38 + 22 * i for i in range(len(self.tops))]
        first_row = self.tile_y + self.head + (64 + 22 * (len(self.tops) - 1) if self.tops else 42)
        height = 26 + (ROLE_H + 2 if any(a.role for a in self.areas) else 0) + (ROLE_H + 2 if any(a.note for a in self.areas) else 0) + 8
        gap = self.ROW_GAP if any(self.flow_kind(f) != "right" for f in self.flows) else 20
        for area in self.areas:
            area.x = self.area_x + sum(widths[:area.col]) + self.COL_GAP * area.col
            area.y, area.w, area.h = first_row + (height + gap) * area.row, widths[area.col], height
        for item in self.lefts:
            target = self.by_area[item["to"]]
            if any(a.row == target.row and a.col < target.col for a in self.areas):
                raise Refusal("FOCUS/FIT", f"{target.name} takes an input from the left edge, so no area sits left of it in its row")
        self.place_edges(self.area_x + sum(widths) + self.COL_GAP * (self.cols - 1))
        last_bottom = first_row + (height + gap) * (self.rows - 1) + height
        self.under_y = last_bottom + 12
        under = any(key[0] == "out" for a in self.areas for key in a.bottom_ports)
        self.tile_bottom = last_bottom + (26 if under else 16)
        self.legend_y = self.tile_bottom + 14
        self.height = self.legend_y + 22
        # The queue with the farthest port runs on top, so the lines nest without crossing.
        self.tops.sort(key=lambda t: -self.top_port(t))

    def top_port(self, item):
        area = self.by_area[item["to"]]
        return area.port_x(area.top_ports, ("queue", item["queue"]))

    def draw(self):
        s = self.svg
        self.draw_tile()
        for area in self.areas:
            s.rect("areaP" if area.proposed else "area", area.x, area.y, area.w, area.h, 8)
            s.text("name", area.x + 12, area.y + 19, area.name)
            if area.role:
                s.text("role", area.x + 12, area.y + 19 + ROLE_H + 2, area.role)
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
        for index, out in enumerate(self.outs):
            self.draw_out(out, self.join_x + 4 * index)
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
            s.text("far", self.chip_x, y + 21, self.in_cargo(fork))

    def draw_flow(self, flow):
        s, a, b = self.svg, self.by_area[flow["from"]], self.by_area[flow["to"]]
        kind, key = self.flow_kind(flow), ("flow", flow["from"], flow["to"])
        cls = "tr" if flow.get("skip") else "msgP" if self.design.proposed(flow, a.name) else "msg"
        if kind == "right":
            s.path(cls, (a.right, a.cy), (b.x - 2, a.cy))
            if flow.get("label"):
                s.text("lbl onCard", (a.right + b.x) / 2, a.cy - 6, flow["label"], anchor="middle")
            return
        x0, x1 = a.port_x(a.bottom_ports, key), b.port_x(b.top_ports, key)
        if kind == "down" and x0 == x1:
            s.path(cls, (x0, a.bottom), (x0, b.y - 2))
            label_at = (x0 + 8, (a.bottom + b.y) / 2 + 3.5 - 6, None)
        else:
            corridor = a.bottom + 42
            s.path(cls, (x0, a.bottom), (x0, corridor), (x1, corridor), (x1, b.y - 2))
            label_at = ((x0 + x1) / 2, corridor + 3.5, "middle")
        if flow.get("label"):
            s.text("lbl onCard", label_at[0], label_at[1], flow["label"], anchor=label_at[2])

    def draw_out(self, out, join_x):
        s, trunk = self.svg, self.out_proposed(out)
        first, *others = [self.by_area[name] for name in out["from"]]
        y, line = first.right_y(self.port(out)), "wr" if "tcache" in out else "msg"
        s.path(line + "P" if trunk else line, (first.right, y), (self.right, y))
        for area in others:
            branch = trunk and area.proposed
            join, dot = ("joinP", "dotP") if branch else ("join", "dot")
            if area.col == self.cols - 1:
                port = area.right_y(self.port(out))
                s.path(join, (area.right, port), (join_x, port), (join_x, y))
            else:
                x = area.port_x(area.bottom_ports, ("out", self.port(out)))
                s.path(join, (x, area.bottom), (x, self.under_y), (join_x, self.under_y), (join_x, y))
            s.dot(dot, join_x, y)
        self.draw_stub(out, y)

    def trace(self):
        """`READ/CHECK` step 1: the entry, then every flow, then where each queue leaves."""
        for item in self.externals:
            yield f"{item['external']} → {item['to']}"
        for fork in self.forks:
            yield f"{'|'.join(fork['queues'])} → {fork['to']}" + (f" ({self.in_cargo(fork)})" if self.in_cargo(fork) else "")
        for item in self.tops:
            yield f"{item['queue']} → {item['to']}" + (f" ({self.in_cargo(item)})" if self.in_cargo(item) else "")
        for flow in self.flows:
            yield f"{flow['from']} → {flow['to']}" + (f" ({flow['label']})" if flow.get("label") else "")
        for out in self.outs:
            yield f"{' + '.join(out['from'])} → {self.port(out)} {out.get('far', '')}".rstrip()
