"""The `pipeline` kind: a program's mode, its steps left to right in the order the program runs them.

A file a step reads sits above it, and what a step prints leaves up. A component a step asks and waits for sits below:
under its step when one step asks it, as one wide box in the bottom row when several do, and its line has a head at each end.
A second shared component whose steps interleave with the first sits as a wide box above the steps instead.
A box the opened component does not own carries the level it lives at after its kind label: `PROGRAM · L0`.
"""
import math
from collections import defaultdict

from .focus import MARGIN, ROLE_H
from .svg import WIDTH, Refusal, Svg, even, text_width

STEP_H, BOX_H = 48, 44
COPY = 6                  # each copy behind a stacked box sits this far down and right
TITLE_H = 34              # the frame's title row, above the steps
BAND = 40                 # under the frame, the two lines of an ask's words, above the boxes asked
LEGEND = {"then": "then, passing", "asks": "asks and waits for the answer", "copies": "one copy per item, several at once", "exit": "exit by flag",
          "home": "· {home}: lives at {home}, not owned here"}


class Box:
    def __init__(self, name, role, proposed, label=None, copies=None):
        self.name, self.role, self.proposed, self.label, self.copies = name, role, proposed, label, copies
        self.x = self.y = self.w = 0
        self.h = BOX_H
        self.passes = self.exit = None          # a step's: what it hands on, and the flag that ends the run after it
        self.top, self.under = [], []          # the ports on the top and bottom sides, in order

    @property
    def natural_width(self):
        label = text_width(self.label, "kind") + 12 if self.label else 0
        return max(96, even(max(text_width(self.name, "name") + label, text_width(self.role or "", "role")) + 24))

    @property
    def right(self):
        return self.x + self.w

    @property
    def bottom(self):
        return self.y + self.h

    def port(self, side, key):
        """x of one port: the ports of a side share its width evenly."""
        return self.x + self.w * (side.index(key) + 1) / (len(side) + 1)


class PipelineView:
    def __init__(self, spec, design, skeleton=False):
        self.spec, self.p, self.design = spec, spec["picture"], design
        self.svg = Svg(skeleton, design.orange, design.kind_meanings)
        p = self.p
        self.title = f"{p['program']} · {p['mode']}"
        self.steps = [Box(s["name"], design.role(s), design.proposed(s)) for s in p["steps"]]
        self.by_step = {b.name: b for b in self.steps}
        for step, item in zip(self.steps, p["steps"]):
            step.passes, step.exit = item.get("passes"), item.get("exit")
        label = lambda n: " · ".join(x for x in (n.get("label"), n.get("home")) if x) or None
        self.nodes = {n["name"]: Box(n["name"], n.get("copies") or design.role(n), design.proposed(n), label(n), n.get("copies")) for n in p["nodes"]}
        ends = [(r["to"], self.by_step) for r in p["reads"]] + [(r["from"], self.nodes) for r in p["reads"]] + [(o["from"], self.by_step) for o in p["outs"]]
        for name, known in ends + [(a["from"], self.by_step) for a in p["asks"]] + [(a["to"], self.nodes) for a in p["asks"]]:
            if name not in known:
                raise Refusal("PIPELINE/FIT", f"{name} is no {'step' if known is self.by_step else 'box'} of {self.title}")
        for item in p["reads"]:
            self.by_step[item["to"]].top.append(id(item))
        for item in p["outs"]:
            self.by_step[item["from"]].top.append(id(item))
        self.askers = defaultdict(list)
        for item in p["asks"]:
            self.askers[item["to"]].append(item)
        self.over = self.overlapping()
        for item in p["asks"]:
            self.side(item).append(id(item))
        for step in (s for s in self.steps if s.exit):
            step.under.append("exit")           # rightmost, so its label runs right of every ask line
        files = {r["from"] for r in p["reads"]}
        if files & set(self.askers) or set(self.nodes) - files - set(self.askers):
            raise Refusal("PIPELINE/FIT", "each box is a file a step reads, drawn above, or a component steps ask, drawn below; never both or neither")
        self.middle = [self.nodes[name] for name, items in self.askers.items() if len(items) == 1]
        self.bottom = [self.nodes[name] for name, items in self.askers.items() if len(items) > 1 and name not in self.over]
        self.place()

    def overlapping(self):
        """The shared components drawn above: each one whose span of asking steps interleaves with one kept below."""
        order = {b.name: k for k, b in enumerate(self.steps)}
        span = lambda name: (min(order[i["from"]] for i in self.askers[name]), max(order[i["from"]] for i in self.askers[name]))
        below, over = [], []
        for name in sorted((n for n, items in self.askers.items() if len(items) > 1), key=span):
            (over if any(span(name)[0] <= span(kept)[1] for kept in below) else below).append(name)
        if len(over) > 1 or over and (self.p["reads"] or self.p["outs"]):
            raise Refusal("PIPELINE/FIT", f"{', '.join(over)}: only one shared component fits above the steps, and only with no file or printout there")
        return set(over)

    def side(self, item):
        return self.by_step[item["from"]].top if item["to"] in self.over else self.by_step[item["from"]].under

    def ask_x(self, item):
        return self.by_step[item["from"]].port(self.side(item), id(item))

    def place(self):
        p = self.p
        above = bool(p["reads"] or p["outs"])
        width = max(b.natural_width for b in self.steps)
        self.frame_y = MARGIN + (BOX_H + BAND if self.over else BOX_H + 24 if above else 0)
        x = MARGIN + 16
        for step in self.steps:
            step.x, step.y, step.w, step.h = x, self.frame_y + TITLE_H, width, STEP_H
            x = step.right + max(40, even(text_width(step.passes or "", "lbl") + 12))
        steps_bottom = self.steps[0].bottom
        self.top_lines = [s.port(s.top, id(i)) for s, i in [(self.by_step[r["to"]], r) for r in p["reads"]] + [(self.by_step[o["from"]], o) for o in p["outs"]]]
        self.top_lines += [self.ask_x(i) for name in self.over for i in self.askers[name]]
        for name in self.over:
            box, steps = self.nodes[name], [self.by_step[i["from"]] for i in self.askers[name]]
            box.x, box.y = min(s.x for s in steps), MARGIN
            box.w = max(max(s.right for s in steps) - box.x, box.natural_width)
        name_w, label_w = text_width(self.title, "name"), text_width(p.get("label", ""), "kind")
        self.frame_right = max(self.steps[-1].right + 16, MARGIN + 32 + name_w + 24 + label_w)
        self.title_x = self.free_x(MARGIN + 16, name_w, 4)
        self.label_x = self.free_x(self.frame_right - 16 - label_w, label_w, -4)
        if self.label_x < self.title_x + name_w + 16:      # a line pushed the title right and the label left onto it
            self.label_x = self.free_x(self.title_x + name_w + 16, label_w, 4)
            self.frame_right = max(self.frame_right, self.label_x + label_w + 16)
        self.frame_bottom = steps_bottom + (32 if any(s.exit for s in self.steps) else 16)
        for item in p["reads"]:
            box, step = self.nodes[item["from"]], self.by_step[item["to"]]
            box.w = box.natural_width
            box.x, box.y = max(MARGIN, step.port(step.top, id(item)) - box.w / 2), MARGIN
        rows_bottom = self.frame_bottom + BAND - 24
        shared = [self.ask_x(i) for b in self.bottom for i in self.askers[b.name]]
        previous = MARGIN - 16
        for box in sorted(self.middle, key=lambda b: self.ask_x(self.askers[b.name][0])):
            port, box.w = self.ask_x(self.askers[box.name][0]), box.natural_width
            box.x, box.y = max(MARGIN, port - box.w / 2, previous + 16), self.frame_bottom + BAND
            previous = box.right + (2 * COPY if box.copies else 0)
            if not box.x + 8 <= port <= box.right - 8 or any(box.x - 8 <= x <= previous + 8 for x in shared):
                raise Refusal("PIPELINE/FIT", f"{box.name} cannot sit under the step that asks it without covering another line; reorder the steps")
            rows_bottom = max(rows_bottom, box.bottom + (2 * COPY if box.copies else 0))
        y, previous = rows_bottom + 24, MARGIN - 16
        for box in sorted(self.bottom, key=lambda b: min(map(self.ask_x, self.askers[b.name]))):
            steps = [self.by_step[i["from"]] for i in self.askers[box.name]]
            box.x, box.y = min(s.x for s in steps), y
            box.w = max(max(s.right for s in steps) - box.x, box.natural_width)
            if box.x < previous + 16:
                raise Refusal("PIPELINE/FIT", f"{box.name} and another shared component span the same steps; their lines would cross")
            previous = box.right + (2 * COPY if box.copies else 0)
            rows_bottom = max(rows_bottom, box.bottom + (2 * COPY if box.copies else 0))
        rights = [self.frame_right] + [b.right + (2 * COPY if b.copies else 0) for b in self.nodes.values()]
        self.width = max(WIDTH, math.ceil(max(rights) + MARGIN))
        self.right = self.width - MARGIN
        self.legend_y = rows_bottom + 20
        self.height = self.legend_y + 22

    def free_x(self, start, w, step):
        """The first x from `start`, moving by `step`, where text `w` wide crosses no line coming in through the frame's top."""
        x = start
        while any(x - 8 < lx < x + w + 8 for lx in self.top_lines):
            x += step
        return x

    def draw(self):
        s, p = self.svg, self.p
        proposed = self.design.proposed(p, p["mode"])
        s.rect("tileP" if proposed else "tile", MARGIN, self.frame_y, self.frame_right - MARGIN, self.frame_bottom - self.frame_y, 12)
        s.text("name", self.title_x, self.frame_y + 20, self.title)
        if p.get("label"):
            s.text("kind", self.label_x, self.frame_y + 20, p["label"])
        for step in self.steps:
            self.draw_box(step, "areaP" if step.proposed else "area")
        for box in self.nodes.values():
            self.draw_box(box, "tileP" if box.proposed else "tile")
        for a, b in zip(self.steps, self.steps[1:]):
            y = a.y + STEP_H / 2
            s.path("msgP" if a.proposed or b.proposed else "msg", (a.right, y), (b.x - 2, y))
            if a.passes:
                s.text("lbl onCard", (a.right + b.x) / 2, y - 6, a.passes, anchor="middle")
        for item in p["reads"]:
            step, box = self.by_step[item["to"]], self.nodes[item["from"]]
            x = step.port(step.top, id(item))
            s.path("msgP" if self.design.proposed(item, "") else "msg", (x, box.bottom), (x, step.y - 2))
        for item in p["outs"]:
            step = self.by_step[item["from"]]
            x, tip = step.port(step.top, id(item)), MARGIN + 8
            s.path("msgP" if self.design.proposed(item, "") else "msg", (x, step.y), (x, tip))
            far = x + 8 + text_width(item["carries"], "far") > self.frame_right
            s.text("far", x - 8 if far else x + 8, tip + 8, item["carries"], anchor="end" if far else None)
        for item in p["asks"]:
            step, box = self.by_step[item["from"]], self.nodes[item["to"]]
            x, up = self.ask_x(item), item["to"] in self.over
            ends = ((x, step.y - 2), (x, box.bottom + 2)) if up else ((x, step.bottom + 2), (x, box.y - 2))
            s.path("duoP" if self.design.proposed(item, "") else "duo", *ends)
            words = ([f"{item['carries']} →"] if item.get("carries") else []) + ([f"← {item['answer']}"] if item.get("answer") else [])
            self.width = max([self.width] + [even(x + 6 + text_width(text, "lbl") + MARGIN) for text in words])     # the last step's labels widen the canvas
            for row, text in enumerate(words):
                s.text("lbl onBg", x + 6, (box.bottom + 15 if up else self.frame_bottom + 17) + 12 * row, text)
        for step in (s for s in self.steps if s.exit):
            x = step.port(step.under, "exit")
            s.path("exitP" if step.proposed else "exit", (x, step.bottom), (x, step.bottom + 14))
            s.text("lbl onCard", x + 6, step.bottom + 18, f"{step.exit} ends")
        self.draw_legend()
        return self.svg.document(self.width, self.height, self.spec["aria"], f"{self.spec['view']}.view.yaml")

    def draw_box(self, box, cls):
        s = self.svg
        for k in (2, 1) if box.copies else ():          # the copies behind it first, so the front box covers them
            s.rect(f"{cls} copy", box.x + COPY * k, box.y + COPY * k, box.w, box.h, 8)
        s.rect(cls, box.x, box.y, box.w, box.h, 8)
        s.text("name", box.x + 12, box.y + 19, box.name)
        if box.label:
            s.text("kind", box.right - 12, box.y + 19, box.label, anchor="end")
        if box.role:
            s.text("role", box.x + 12, box.y + 19 + ROLE_H + 2, box.role)

    def draw_legend(self):
        p, entries = self.p, [("msg", LEGEND["then"])]
        entries += [("duo", LEGEND["asks"])] if p["asks"] else []
        entries += [("stack", LEGEND["copies"])] if any(b.copies for b in self.nodes.values()) else []
        entries += [("exit", LEGEND["exit"])] if any(s.exit for s in self.steps) else []
        entries += [(None, LEGEND["home"].format(home=home)) for home in sorted({n["home"] for n in p["nodes"] if n.get("home")})]
        boxes = self.steps + list(self.nodes.values())
        lines = p["reads"] + p["outs"] + p["asks"]
        any_proposed = self.design.proposed(p, p["mode"]) or any(b.proposed for b in boxes) or any(self.design.proposed(i, "") for i in lines)
        self.svg.draw_legend(MARGIN, self.right, self.legend_y, entries, any_proposed)

    def audit(self):
        """`SHAPE/ROLE`, `LINK/CARRIES`: every box with its second line, every printout and ask with what it carries."""
        for box in self.steps + list(self.nodes.values()):
            yield "role", box.name, box.role
        for item in self.p["outs"]:
            yield "cargo", f"the printout of {item['from']}", item["carries"]
        for item in self.p["asks"]:
            yield "cargo", f"{item['from']} → {item['to']}", item.get("carries")
            if item.get("answer"):
                yield "cargo", f"the answer of {item['to']} to {item['from']}", item["answer"]
        for a, b in zip(self.steps, self.steps[1:]):
            if a.passes:
                yield "cargo", f"{a.name} → {b.name}", a.passes

    def trace(self):
        """`READ/TRACE`: what each step reads, the steps in order with what they pass, what each prints, asks and ends on."""
        p = self.p
        for item in p["reads"]:
            yield f"{item['from']} → {item['to']}"
        for a, b in zip(self.steps, self.steps[1:]):
            yield f"{a.name} → {b.name}" + (f" ({a.passes})" if a.passes else "")
        for item in p["outs"]:
            yield f"{item['from']} ↑ {item['carries']}"
        for item in p["asks"]:
            copies = self.nodes[item["to"]].copies
            yield f"{item['from']} ↔ {item['to']}" + (f" ({copies})" if copies else "")
        for step in (s for s in self.steps if s.exit):
            yield f"{step.exit} ends after {step.name}"
