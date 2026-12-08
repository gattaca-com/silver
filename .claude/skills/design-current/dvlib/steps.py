"""The `steps` layout of a focus view: a mode's steps in one column, in order.

Ways back run up lanes left of the column. What starts a step enters on the left; what a step does to the outside
leaves on the right. A hand-over out of the last step leaves through the bottom of the canvas.
"""
import math

from .focus import MARGIN, ROLE_H, Focus, kind_label
from .svg import FAR_SWATCH, Refusal, chip_width, even, text_width

ROW_GAP, MIN_H = 30, 50
LANE_PITCH = 14
FIRST_PORT = 16          # a side's first port below the step's top
STUB_PITCH, FAR_PITCH = 24, 12      # a stub needs 16 px, 8 px to the next, and 12 px per far line
BACK_PITCH = 10          # between two ways back on one side
HANGS = 18               # a last stub's far lines may hang this far into the gap under its step


class Step:
    def __init__(self, spec, design, index):
        self.name, self.index, self.proposed = spec["name"], index, design.proposed(spec)
        self.role = design.role(spec)
        self.label, self.tag = kind_label(spec, design)
        self.ins, self.outs, self.backs_in, self.backs_out = [], [], [], []
        self.x = self.y = self.w = self.h = 0

    @property
    def natural_width(self):
        name = text_width(self.name, "name") + (text_width(self.label, "kind") + 12 if self.label else 0)
        role = text_width(self.role or "", "role") + (text_width(self.tag, "role") + 12 if self.tag else 0)
        return max(150, even(max(name, role) + 24))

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
            raise Refusal("FOCUS/FIT", "a step view draws no box outside the mode; name the person as the far end of a chip (`LEVEL/BOX`)")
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

    def far_lines(self, out):
        """`LEVEL/STUBS`, `LINK/PAIR`: what leaves and where it goes, then what comes back."""
        end = f"→ {out['hand']}" if "hand" in out else out.get("far")
        parts = list(filter(None, [self.out_cargo(out), end]))
        lines = parts if self.split_far else [" ".join(parts)] if parts else []
        return lines + ([f"← {out['answer']}"] if out.get("answer") else [])

    def stub_width(self, out):
        lines = [text_width(line, "far") for line in self.far_lines(out)]
        return max(lines + ([] if "hand" in out else [chip_width(self.port(out))]))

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
                if t <= t2 and w2 <= w:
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

    def stack(self, items, lines):
        """y offsets of stacked ports from a step's top, each item followed by its text lines."""
        offsets, y = [], FIRST_PORT
        for item in items:
            offsets.append(y)
            y += STUB_PITCH + FAR_PITCH * len(lines(item))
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
        for step in self.areas:
            step.x, step.y, step.w = self.area_x, y, width
            step.in_y = [y + d for d in self.stack(step.ins, self.in_lines)]
            back = (step.in_y[-1] + 12 if step.in_y else y + FIRST_PORT) - y
            step.back_in_y = [y + back + BACK_PITCH * k for k in range(len(step.backs_in))]
            back += BACK_PITCH * len(step.backs_in)
            step.back_out_y = [y + back + BACK_PITCH * k for k in range(len(step.backs_out))]
            left_need = back + BACK_PITCH * len(step.backs_out) + (12 - BACK_PITCH if step.backs_out else 0)
            step.out_y = [y + d for d in self.stack(step.outs, self.far_lines)]
            right_need = max([0] + [step.out_y[-1] - y + 12, step.out_y[-1] - y + 21 + FAR_PITCH * (len(self.far_lines(step.outs[-1])) - 1) + 3 - HANGS]
                             if step.outs else [0])
            step.h = max(MIN_H, left_need, right_need)
            y = step.bottom + ROW_GAP
        self.tile_bottom = self.areas[-1].bottom + 16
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
                line = "wr" if "tcache" in out else "msg"
                s.path(line + "P" if proposed else line, (step.right, y), (self.right, y))
                if "hand" in out:
                    for row, text in enumerate(self.far_lines(out)):
                        s.text("far", self.stub_x, y + 14 + FAR_PITCH * row, text)
                else:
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
        if step.label:
            s.text("kind", step.right - 12, step.y + 19, step.label, anchor="end")
        if step.role:
            s.text("role", step.x + 12, step.y + 19 + ROLE_H + 2, step.role)
        if step.tag:
            s.text("role tag", step.right - 12, step.y + 19 + ROLE_H + 2, step.tag, anchor="end")

    def draw_input(self, item, step, y):
        s = self.svg
        s.path("msg", (MARGIN, y), (step.x - 2, y))
        if "queues" in item:
            s.chip(self.chip_x, y, item["queues"][0], self.design.proposed(item, ""))
            first = y + 21
        else:
            first = y + 14
        for row, text in enumerate(self.in_lines(item)):
            s.text("far", self.chip_x, first + FAR_PITCH * row, text)

    def draw_legend(self):
        """`TEXT/LEGEND`: only the codes this view holds. Who does a step is its kind label, defined in the doc."""
        labels, entries = self.p.get("legend", {}), []
        if any("queue" in o for o in self.outs) or any("queues" in i for i in self.inputs):
            entries.append(("chip", labels.get("chip", "command or prompt")))
        if any("tcache" in o for o in self.outs):
            entries.append(("wr", labels.get("write", "writes files")))
        if self.backs:
            entries.append(("fb", labels.get("feedback", "goes back")))
        ends = [line for o in self.outs for line in self.far_lines(o)]
        ends += [line for i in self.inputs for line in self.in_lines(i)]
        if any(arrow in line for line in ends for arrow in FAR_SWATCH.split()):
            entries.append(("far", labels.get("far", "name the other end")))
        any_proposed = self.tile_proposed or any(a.proposed for a in self.areas) or any(map(self.out_proposed, self.outs))
        self.svg.draw_legend(MARGIN, self.right, self.legend_y, entries, any_proposed)

    def audit(self):
        """`SHAPE/ROLE`, `LINK/CARRIES`: every step with its role, every command stub with its cargo. A user's request is its own name."""
        yield "role", self.tile, self.tile_role
        for step in self.areas:
            yield "role", step.name, step.role
        for out in self.outs:
            if "hand" not in out:
                yield "cargo", f"{self.port(out)} out of {self.tile}", self.out_cargo(out)

    def trace(self):
        """`READ/TRACE`: what starts each step, the steps in order with their ways back, and what each step sends out."""
        for item in self.inputs:
            source = f"← {item['hand']}" if "hand" in item else f"{item['queues'][0]} {item.get('far', '')}".rstrip()
            yield f"{source} → {item['to']}"
        for flow in self.forward + self.backs:
            arrow = "⇢" if flow.get("feedback") else "→"
            yield f"{flow['from']} {arrow} {flow['to']}" + (f" ({flow['label']})" if flow.get("label") else "")
        for out in self.outs:
            what = " ".join(self.far_lines(out)) if "hand" in out else f"→ {self.port(out)} {' '.join(self.far_lines(out))}"
            yield f"{out['from'][0]} {what}".rstrip()
