"""The `steps` layout of a focus view: a skill's steps in one column, in order.

Ways back run up lanes left of the column. What starts a step enters on the left; what a step does to the outside
leaves on the right, and a file it reads enters from the right (`GUARD/RETRY`). A hand-over out of the last step leaves
through the bottom of the canvas.
A step has no kind label: the owner of the canvas does every step, and the key says so once (`GUARD/KIND`).
"""
import math

from .focus import ASCENT, CHIP_UNDER, DESCENT, MARGIN, ROLE_H, STUB_GAP, TEXT_GAP, UNDER, Focus, two_way
from .svg import SIDES, Refusal, chip_width, even, text_width

ROW_GAP, MIN_H = 30, 50
LANE_PITCH = 14
FIRST_PORT = 16          # a side's first port below the step's top
FAR_PITCH = 12           # per far line of an input
BACK_PITCH = 10          # between two ways back on one side
HANGS = 18               # a last stub's far lines may hang this far into the gap under its step


class Step:
    def __init__(self, spec, design, index):
        self.name, self.index, self.proposed = spec["name"], index, design.proposed(spec)
        self.role = design.role(spec)
        self.ins, self.outs, self.backs_in, self.backs_out = [], [], [], []
        self.x = self.y = self.w = self.h = 0

    @property
    def natural_width(self):
        return max(150, even(max(text_width(self.name, "name"), text_width(self.role or "", "role")) + 24))

    @property
    def right(self):
        return self.x + self.w

    @property
    def bottom(self):
        return self.y + self.h

    @property
    def cx(self):
        return self.x + self.w / 2


class StepsFocusView(Focus):
    """One column of steps. A forward flow runs down the centre; a way back leaves the writer's left side and enters the target's, below its entries."""

    def __init__(self, spec, design, skeleton=False):
        super().__init__(spec, design, skeleton)
        self.areas = [Step(a, design, k) for k, a in enumerate(self.p["areas"])]
        self.by_area = {a.name: a for a in self.areas}
        if self.externals:
            raise Refusal("FOCUS/FIT", "a step view draws no box outside the skill; name the person as the far end of a chip (`LEVEL/BOX`)")
        self.inputs = self.p["in"]
        for item in self.inputs:
            self.by_area[item["to"]].ins.append(item)
        self.forward, self.backs = [], []
        for flow in self.flows:
            a, b = self.by_area[flow["from"]], self.by_area[flow["to"]]
            if flow.get("feedback"):
                if b.index > a.index:
                    raise Refusal("FOCUS/FIT", f"the way back {a.name} ⇢ {b.name} goes forward; drop `feedback`")
                self.backs.append(flow)
            elif b.index != a.index + 1:
                raise Refusal("FOCUS/FIT", f"the flow {a.name} → {b.name} skips a step; a forward flow goes to the next step")
            else:
                self.forward.append(flow)
        last = self.areas[-1]
        self.exit = None
        for out in self.outs:
            if len(out.get("from", [])) != 1:
                raise Refusal("FOCUS/FIT", f"{self.port(out)} leaves {len(out.get('from', []))} steps; in a step view each step has its own stub (`LINK/OWN`)")
            source = self.by_area[out["from"][0]]
            if "hand" in out and source is last and not self.exit:         # one hand-over leaves through the bottom; a second is a stub
                self.exit = out
            else:
                source.outs.append(out)
        self.place_lanes()
        self.place()

    @staticmethod
    def port(out):
        return out.get("queue") or out.get("tcache") or f"→ {out['hand']}"

    def out_proposed(self, out):
        if "hand" in out:
            return self.design.proposed(out, "")
        return super().out_proposed(out)

    def out_cargo(self, out):
        return out.get("carries") if "hand" in out else super().out_cargo(out)

    def end_lines(self, out):
        end = f"→ {out['hand']}" if "hand" in out else out.get("far")
        parts = list(filter(None, [self.out_cargo(out), end]))
        return parts if self.split_far else [" ".join(parts)] if parts else []

    def back_lines(self, out):
        """`LINK/PAIR`, `GUARD/KIND`: what comes back, then how often the step calls."""
        return super().back_lines(out) + ([out["repeat"]] if out.get("repeat") else [])

    def stub_offsets(self, outs, above=None):
        """y offsets of a step's stubs from its top: each clears the one above, and the first clears `above`, the step above's last stub and its offset."""
        offsets = [max(FIRST_PORT, self.above(outs[0]) - ROW_GAP + HANGS + STUB_GAP,
                       above[1] + self.stub_pitch(above[0], outs[0]) if above else 0)] if outs else []
        for upper, lower in zip(outs, outs[1:]):
            offsets.append(offsets[-1] + self.stub_pitch(upper, lower))
        return offsets

    @staticmethod
    def in_lines(item):
        """The text under an input: what it brings and who sends it."""
        end = f"← {item['hand']}" if "hand" in item else item.get("far")
        return [" ".join(filter(None, [item.get("carries"), end]))] if item.get("carries") or end else []

    def place_lanes(self):
        """`FOCUS/FEEDBACK`: the narrower way back takes the inner lane. Two that overlap without nesting would cross."""
        span = lambda f: (self.by_area[f["to"]].index, self.by_area[f["from"]].index)
        self.backs.sort(key=lambda f: span(f)[1] - span(f)[0])
        self.lane, placed = {}, []
        for flow in self.backs:
            t, w = span(flow)
            inside = []
            for other in placed:
                t2, w2 = span(other)
                if (t2, w2) == (t, w):
                    raise Refusal("FOCUS/FIT", f"two ways back {flow['from']} ⇢ {flow['to']}; fold the second (`FLOW/LOOP`)")
                if t <= t2 and w2 <= w or w2 == t or w == t2:     # nested, or meeting at one step: a lane further out
                    inside.append(self.lane[id(other)])
                elif t2 < w and t < w2:
                    raise Refusal("FOCUS/FIT", f"the ways back {flow['from']} ⇢ {flow['to']} and {other['from']} ⇢ {other['to']} overlap and would cross")
            self.lane[id(flow)] = 1 + max(inside, default=-1)
            placed.append(flow)
        for flow in self.backs:
            self.by_area[flow["to"]].backs_in.append(flow)
            self.by_area[flow["from"]].backs_out.append(flow)
        for step in self.areas:
            step.backs_in.sort(key=lambda f: -self.lane[id(f)])         # the outer lane enters higher, so it clears the inner one
            step.backs_out.sort(key=lambda f: self.lane[id(f)])         # and leaves lower
            for item in step.ins:
                crossed = next((f for f in self.backs if self.by_area[f["to"]].index < step.index <= self.by_area[f["from"]].index), None)
                if crossed:
                    raise Refusal("FOCUS/FIT", f"the entry of {step.name} would cross the way back {crossed['from']} ⇢ {crossed['to']}; fold it (`FLOW/ENTRY`)")

    def in_pitch(self, item):
        """`GEOM/NEAR`: an input's text lines hang under its line, three times nearer it than the next input's line."""
        n = len(self.in_lines(item))
        if not n:
            return 24
        own = 8 + TEXT_GAP if "queues" in item else TEXT_GAP
        bottom = own + ASCENT + FAR_PITCH * (n - 1) + DESCENT
        return max(24 + FAR_PITCH * n, bottom + 3 * own, bottom + STUB_GAP + 8)

    def stack(self, items):
        """y offsets of stacked inputs from a step's top."""
        offsets, y = [], FIRST_PORT
        for item in items:
            offsets.append(y)
            y += self.in_pitch(item)
        return offsets

    def place(self):
        left = [chip_width(i["queues"][0]) for i in self.inputs if "queues" in i]
        left += [text_width(line, "far") - 8 for i in self.inputs for line in self.in_lines(i)]
        self.chip_x, self.bus_x, self.tile_x, _ = self.left_columns(left)
        lanes = 1 + max(self.lane.values(), default=-1)
        self.area_x = self.tile_x + 16 + LANE_PITCH * lanes
        self.lane_x = {key: self.area_x - 10 - LANE_PITCH * k for key, k in self.lane.items()}
        width = max(a.natural_width for a in self.areas)
        for flow in (f for f in self.forward + self.backs if f.get("label")):      # a label sits in half the column, so the column grows to hold it
            inset = 16 if flow in self.forward else 14 + self.area_x - self.lane_x[id(flow)]
            width = max(width, even(2 * (text_width(flow["label"], "lbl") + inset)))
        self.split_far = False
        self.place_edges(self.area_x + width)
        self.tile_y = MARGIN
        y = self.tile_y + self.head + 42
        last = None
        for step in self.areas:
            step.x, step.y, step.w = self.area_x, y, width
            step.in_y = [y + d for d in self.stack(step.ins)]
            back = (step.in_y[-1] + 12 if step.in_y else y + FIRST_PORT) - y
            # A way back leaves up and comes in from below, so a step's ways out sit above its ways in, and two on one lane never meet.
            step.back_out_y = [y + back + BACK_PITCH * k for k in range(len(step.backs_out))]
            back += BACK_PITCH * len(step.backs_out)
            step.back_in_y = [y + back + BACK_PITCH * k for k in range(len(step.backs_in))]
            left_need = back + BACK_PITCH * len(step.backs_in) + (12 - BACK_PITCH if step.backs_out else 0)
            step.out_y = [y + d for d in self.stub_offsets(step.outs, (last[0], last[1] - y) if last else None)]
            last = (step.outs[-1], step.out_y[-1]) if step.outs else None
            right_need = step.out_y[-1] - y + max(12, self.below(step.outs[-1]) - HANGS) if step.outs else 0
            step.h = max(MIN_H, left_need, right_need)
            y = step.bottom + ROW_GAP
        self.tile_bottom = self.areas[-1].bottom + (32 if self.p.get("folded") else 16)
        exit_lines = self.far_lines(self.exit) if self.exit else []
        self.legend_y = self.tile_bottom + (14 + 20 + FAR_PITCH * len(exit_lines) if self.exit else 14)
        self.height = self.legend_y + 22
        self.check_labels()

    def check_labels(self):
        """A label that does not fit its gap is refused, never drawn over a line (`FOCUS/FIT`)."""
        for flow in self.forward:
            a = self.by_area[flow["from"]]
            if flow.get("label") and text_width(flow["label"], "lbl") > a.right - a.cx - 16:
                raise Refusal("FOCUS/FIT", f"the label {flow['label']!r} under {a.name} is wider than half the column; shorten it")
        for flow in self.backs:
            a = self.by_area[flow["from"]]
            room = a.cx - 8 - (self.lane_x[id(flow)] + 6)
            if flow.get("label") and text_width(flow["label"], "lbl") > room:
                raise Refusal("FOCUS/FIT", f"the label {flow['label']!r} of the way back from {a.name} needs {room:g} px or less; shorten it")

    def draw(self):
        s = self.svg
        self.draw_tile()
        for step in self.areas:
            self.draw_step(step)
        for flow in self.forward:
            a, b = self.by_area[flow["from"]], self.by_area[flow["to"]]
            s.path("msgP" if self.design.proposed(flow, a.name) else "msg", (a.cx, a.bottom), (a.cx, b.y - 2))
            if flow.get("label"):
                s.text("lbl onCard", a.cx + 8, (a.bottom + b.y) / 2 + 3.5, flow["label"])
        for flow in self.backs:
            a, b = self.by_area[flow["from"]], self.by_area[flow["to"]]
            x, y0, y1 = self.lane_x[id(flow)], a.back_out_y[a.backs_out.index(flow)], b.back_in_y[b.backs_in.index(flow)]
            s.path("fbP" if self.design.proposed(flow, a.name) else "fb", (a.x, y0), (x, y0), (x, y1), (b.x - 2, y1))
            if flow.get("label"):
                s.text("lbl onCard", x + 6, a.y - 11, flow["label"])
        for step in self.areas:
            for item, y in zip(step.ins, step.in_y):
                self.draw_input(item, step, y)
            for out, y in zip(step.outs, step.out_y):
                proposed = self.out_proposed(out)
                line = ("wr" if "tcache" in out else "duo" if two_way(out) else "msg") + ("P" if proposed else "")
                if out.get("read"):
                    s.path(line, (self.right, y), (step.right + 2, y))
                else:
                    s.path(line, (step.right + (2 if two_way(out) else 0), y), (self.right, y))
                self.draw_stub(out, y)
        if self.exit:
            last = self.areas[-1]
            s.path("msgP" if self.out_proposed(self.exit) else "msg", (last.cx, last.bottom), (last.cx, self.tile_bottom + 20))
            for row, text in enumerate(self.far_lines(self.exit)):
                s.text("far", last.cx + 8, self.tile_bottom + 14 + FAR_PITCH * row, text)
        self.draw_legend()
        return self.document()

    def draw_step(self, step):
        s = self.svg
        s.rect("areaP" if step.proposed else "area", step.x, step.y, step.w, step.h, 8)
        s.text("name", step.x + 12, step.y + 19, step.name)
        if step.role:
            s.text("role", step.x + 12, step.y + 19 + ROLE_H + 2, step.role)

    def draw_input(self, item, step, y):
        s = self.svg
        s.path("msg", (MARGIN, y), (step.x - 2, y))
        if "queues" in item:
            s.chip(self.chip_x, y, item["queues"][0], self.design.proposed(item, ""))
            first = y + CHIP_UNDER
        else:
            first = y + UNDER
        for row, text in enumerate(self.in_lines(item)):
            s.text("far", self.chip_x, first + FAR_PITCH * row, text)

    def draw_legend(self):
        """`TEXT/LEGEND`: only the codes this view holds, then who does every step, in words."""
        labels, entries = self.p.get("legend", {}), []
        if any("queue" in o for o in self.outs) or any("queues" in i for i in self.inputs):
            entries.append(("chip", labels.get("chip", "command or prompt")))
        if any(self.back_lines(o) for o in self.outs):         # `LINK/PAIR`: once something comes back, the key says which side is which
            entries.append(("msg", SIDES))
        if any(two_way(o) for o in self.outs):         # `LINK/ANSWERED`
            entries.append(("duo", labels.get("answered", "asks and gets an answer")))
        if any("tcache" in o for o in self.outs):
            entries.append(("wr", labels.get("write", "writes files")))
        if self.backs:
            entries.append(("fb", labels.get("feedback", "goes back")))
        verdicts = [f.get("label", "") for f in self.forward] + [o.get("carries") or "" for o in self.outs + [self.exit or {}] if "hand" in o]
        if "verdict" in labels and any(text.startswith("[") for text in verdicts):
            entries.append((None, labels["verdict"]))
        any_proposed = self.tile_proposed or any(a.proposed for a in self.areas) or any(map(self.out_proposed, self.outs))
        self.svg.draw_legend(MARGIN, self.right, self.legend_y, entries, any_proposed, owner=labels.get("steps"))

    def audit(self):
        """`SHAPE/ROLE`, `LINK/CARRIES`: every step with its role, every command stub with its cargo. A user's request is its own name."""
        yield "role", self.tile, self.tile_role
        for step in self.areas:
            yield "role", step.name, step.role
        for out in self.outs:
            if "hand" not in out:
                yield from self.stub_audit(out)

    def trace(self):
        """`READ/TRACE`: what starts each step, the steps in order with their ways back, and what each step sends out."""
        for item in self.inputs:
            source = f"← {item['hand']}" if "hand" in item else f"{item['queues'][0]} {item.get('far', '')}".rstrip()
            yield f"{source} → {item['to']}"
        for flow in self.forward + self.backs:
            arrow = "⇢" if flow.get("feedback") else "→"
            yield f"{flow['from']} {arrow} {flow['to']}" + (f" ({flow['label']})" if flow.get("label") else "")
        for out in self.outs:
            what = " ".join(self.far_lines(out)) if "hand" in out else f"{'←' if out.get('read') else '→'} {self.port(out)} {' '.join(self.far_lines(out))}"
            yield f"{out['from'][0]} {what}".rstrip()
