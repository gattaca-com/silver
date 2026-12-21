"""`design-drafter check`: every rule tagged C in rules.md, as findings on the specs, the inventory and the finished SVGs."""
import json
import math
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

from .design import (CARGO_WORDS, GRAPH, GUARDS, KIND_OF, PURPOSE_WORDS, ROLE_WORDS, STATUSES, Inventory, Zoom, box_names, component_boxes, is_drift, is_current, lines_text,
                     doc_errors, spec_errors, view_label)
from .kinds import make_view
from .svg import FONT, MARKS, MAX_CHIPS, MAX_RUNS, MAX_WIDTH, MAX_WORDS, WIDTH, Refusal, num, plain, text_width, words

NS = "{http://www.w3.org/2000/svg}"
MAX_NOTES, NOTE_WORDS, LABEL_WORDS, MAX_BOXES = 3, 10, 4, 12
# `LEVEL/SPAN`: 9 is the densest module graph a newcomer read without a complaint (L1 of `design-drafter`).
SPAN_BOXES, SPAN_STUBS = 9, 2
STORE_KINDS = ("store", "file", "files", "tree")       # an inventory row of a store: its Owner is its writer, not its parent
MAX_SENTENCES, MAX_LINE_WORDS, MAX_AREA_WAITS = 3, 45, 5
MIN_PAIRS, MAX_PAIRS, MAX_PAIR_WORDS = 2, 4, 140
SENTENCE_WORDS = 25
GOAL_SENTENCES = {"problem": (1, 3), "decision": (1, 2)}   # `GOAL/FLOW`: the Problem tells one case, the Decision the change and its gain
PAIR_SENTENCES = {"problem": 2, "decision": 1}           # `LEVEL/DECISION`: a pair's Problem may need a second step
# `GOAL/WHY`: a goal's `source` holds an issue ID, such as CL-294 or #557, or the complaint verbatim in quotes.
SOURCE = r"\b[A-Z][A-Z0-9]*-\d+\b|#\d+|\"[^\"]+\"|“[^”]+”"
# `GOAL/GAIN`: words that promise a gain without saying how much.
VAGUE = r"\b(little|faster|slower|quicker|better|worse|improved?|efficient|scalable|at scale|significant(ly)?)\b"
# `GOAL/DISTINCT`: an effect that only says what the design does not add.
NOTHING_NEW = r"\b(no|without|nothing|zero)( an?| any)? (new|added|extra|additional)\b|\badds? (no|nothing)\b"
# `GOAL/FIRST_USE`: acronyms the reader is expected to know, from the Ethereum specs and general engineering. Any other one is defined where it first appears.
KNOWN_ACRONYMS = {"EL", "CL", "SSZ", "KZG", "BLS", "XMSS", "PQ", "DA", "DAS", "PTC", "FFG", "LMD", "GHOST", "RANDAO", "ENR", "EIP", "MEV", "PBS", "VC",
                  "RPC", "HTTP", "API", "CPU", "P2P", "ID", "UTC", "OK", "TCP", "UDP", "QUIC", "TLS", "VM", "PR", "AI", "SVG", "PNG", "YAML"}
# `TEXT/TERMS`: the kind labels the renderers draw unasked. Their reader knows silver's vocabulary (`READ/NEWCOMER`).
KNOWN_TAGS = ("TILE", "TCACHE", "EXTERNAL", "SYSTEM")
OVERVIEW_SENTENCES = (2, 5)
# `DOC/PARTS`: a line under a current design's L0 says why a component is apart; beside the box that opens, at most two do.
COMPONENT_PURPOSE_WORDS, APART_ROWS = 16, 2
# `DOC/BUDGET`, measured on the self-design at 728 px with 16 px text: a head word costs 3.3 px, the head's gaps 30 px, one screen 1000 px.
# 120 words is the text of a view with four boxes that open.
PX_PER_WORD, HEAD_GAP, SCREEN_WIDTH, SCREEN_PX, VIEW_WORDS = 3.3, 30, 728, 1000, 120
SCREEN = 730          # `LAYOUT/SCREEN`: one screen at 728 px wide, with its caption and three lines of parts
# `TEXT/NO_RULE_ID`: a rule ID as a mode file cites it, in a code span.
RULE_ID = r"(?:`|<code>)([A-Z]+/[A-Z_*]+)(?:`|</code>)"
SIZES = {13.0, 11.0, 10.0, 9.0}
DIRECTED = ("msg", "msgP", "wr", "wrP", "ref", "refP", "tr", "trP", "trD", "fb", "fbP", "duo", "duoP")
NEAR = 3
ATTACH = 4.5         # `GEOM/NEAR`: text this close to a line, chip or text belongs to it
AFTER_CHIP = 6       # and a stub's text starts this far after its chip


# Fit warns and never refuses: a crowded picture is drawn anyway and says what it left out.
FIT = re.compile(r"(SYSTEM/(FIT|CALM)|FOCUS/FIT|TYPE/FIT|LAYOUT/|BUDGET/(TEXT|BOXES|NOTES)|TEXT/(LEGEND|SIZES)|DOC/BUDGET|CURRENT/(CUT|FOLD)|LEVEL/APART)\b"
                 r"|(SHAPE/ROLE|LINK/CARRIES) .* words, at most")
# What the cut meets by construction: on a generated design a finding is the drafter's fault, never the Agent's to fix.
BUILT = re.compile(r"(INV/(HOME|COVERAGE)|LEVEL/(CARRY|ORDER|CAPTION|BOX|STUBS|WHOLE|SPAN)|LINK/(OWN|PAIR|ANSWERED|PROPOSED|TRIGGER)|ROUTE/|GEOM/"
                   r"|SYSTEM/(LANE|STACK|LOOP|BOX|BOUNDARY|GUARD)|FOCUS/(COUNT|FEEDBACK|WAITS)|FLOW/(HANDOVER|ENTRY|FOLD)|DOC/(ZOOM|PARTS|SECTION|OPEN|ESCAPE)|GUARD/KIND)\b")


def stems(text):
    return {w.lower()[:5] for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", text)}


def contains(outer, inner):
    return outer is not inner and outer[0] <= inner[0] and outer[1] <= inner[1] and inner[0] + inner[2] <= outer[0] + outer[2] \
        and inner[1] + inner[3] <= outer[1] + outer[3]


class Run:
    """One text run: its words, its classes, its anchor and its box by the width table."""

    def __init__(self, element):
        self.classes = element.get("class", "").split()
        self.text = " ".join("".join(element.itertext()).split())
        self.x, self.y = float(element.get("x", 0)), float(element.get("y", 0))
        cls = next((c for c in self.classes if c in FONT), "note")
        marked = (element.text or "") + "".join(
            (f"`{''.join(c.itertext())}`" if "mono" in c.get("class", "") else "".join(c.itertext())) + (c.tail or "") for c in element)
        if "mono" in self.classes:
            marked = f"`{marked.replace('`', '')}`"
        w, px = text_width(marked, cls), FONT[cls][1]
        x0 = self.x - {"end": w, "middle": w / 2}.get(element.get("text-anchor"), 0)
        self.box = (x0, self.y - 0.78 * px, x0 + w, self.y + 0.22 * px)
        self.mixed = "lbl" in self.classes and "mono" not in self.classes and any(True for _ in element) and bool((element.text or "").strip() or any((c.tail or "").strip() for c in element))


class Picture:
    """One SVG read back from the file, so hand-drawn and generated views get the same checks."""

    def __init__(self, path):
        self.path = Path(path)
        root = ET.parse(path).getroot()
        legend = {id(e) for g in root.iter(NS + "g") if g.get("class") == "legend" for e in g.iter()}
        live = lambda tag: [e for e in root.iter(NS + tag) if id(e) not in legend]
        self.width, self.height = (float(v) for v in root.get("viewBox").split()[2:])
        style = root.find(NS + "style")
        self.px = {}
        for selectors, body in re.findall(r"([^{}]+)\{([^{}]*)\}", style.text if style is not None else ""):
            size = re.search(r"font-size:\s*([\d.]+)px", body)
            for selector in selectors.split(",") if size else []:
                classes = re.findall(r"\.([\w-]+)", selector)
                if classes:
                    self.px[classes[-1]] = float(size.group(1))
        rects = [(float(r.get("x", 0)), float(r.get("y", 0)), float(r.get("width", 0)), float(r.get("height", 0)), r.get("class", ""))
                 for r in live("rect") if r.get("class")]
        self.copies = [r for r in rects if "copy" in r[4].split()]          # a copy behind a stacked box is no box of its own
        self.rects = [r for r in rects if "copy" not in r[4].split()]
        self.runs = [Run(t) for t in live("text")]
        self.paths, self.curved = [], []
        for p in (p for p in live("path") if p.get("class")):
            segments = self.segments(p.get("d", ""))
            if segments is None:
                self.curved.append(p.get("d"))
            elif segments:
                self.paths.append((p.get("class", "").split()[0], segments))
        self.dots = [(float(d.get("cx", 0)), float(d.get("cy", 0))) for d in live("circle")]
        self.chips = [r for r in self.rects if "chip" in r[4]]
        self.boxes = [r for r in self.rects if "chip" not in r[4] and "lane" not in r[4] and r[2] > 30 and r[3] > 18]
        self.leaves = [b for b in self.boxes if not any(contains(b, o) for o in self.boxes)]
        self.is_system = any(r[4].split()[0] in ("ring", "ringP") and r[3] > 30 for r in self.rects)     # a full tcache, not a stub's chip

    @staticmethod
    def segments(d):
        out, x, y = [], 0.0, 0.0
        for cmd, args in re.findall(r"([A-Za-z])([^A-Za-z]*)", d):
            v = [float(n) for n in re.findall(r"-?[\d.]+", args)]
            if cmd == "M":
                x, y = v[0], v[1]
            elif cmd == "H":
                out.append((x, y, v[0], y))
                x = v[0]
            elif cmd == "V":
                out.append((x, y, x, v[0]))
                y = v[0]
            else:
                return None
        return out

    # ── text budget ──────────────────────────────────────────────────────────────────────────────
    def summary(self):
        notes = [r for r in self.runs if "note" in r.classes or "sts" in r.classes]
        used = sorted({self.px[c] for r in self.runs for c in r.classes if c in self.px})
        count = lambda *classes: sum(len(words(r.text)) for r in self.runs if not classes or set(classes) & set(r.classes))
        return (f"{len(self.runs)} runs, {count()} words (roles {count('role')}, cargo and far ends {count('cargo', 'far')}), "
                f"{len(self.boxes)} boxes, {len(self.chips)} chips, {len(notes)} notes, sizes {used}")

    def budget_fails(self):
        fails, runs = [], self.runs

        def cap(what, n, limit):
            if n > limit:
                fails.append(f"{what}: {n} > {limit}")
        cap("BUDGET/TEXT runs", len(runs), MAX_RUNS)
        cap("BUDGET/TEXT words", sum(len(words(r.text)) for r in runs if not MARKS & set(r.classes)), MAX_WORDS)
        cap("BUDGET/BOXES boxes", len(self.boxes), MAX_BOXES)
        cap("BUDGET/BOXES queue chips", len(self.chips), MAX_CHIPS)
        notes = [r.text for r in runs if "note" in r.classes or "sts" in r.classes]
        cap("BUDGET/NOTES notes", len(notes), MAX_NOTES)
        fails += [f"BUDGET/NOTES over {NOTE_WORDS} words: {s!r}" for s in notes if len(words(s)) > NOTE_WORDS]
        fails += [f"LINK/LABEL over {LABEL_WORDS} words: {r.text!r}" for r in runs if "lbl" in r.classes and len(words(r.text)) > LABEL_WORDS]
        fails += [f"LINK/LABEL {r.text!r} mixes mono and plain text, and the halo of one clips the other; write it all in backticks or all plain" for r in runs if r.mixed]
        used = {self.px[c] for r in runs for c in r.classes if c in self.px}
        if used - SIZES:
            fails.append(f"TEXT/SIZES off-scale sizes: {sorted(used - SIZES)}")
        fails += [f"TEXT/SIZES orange text: {r.text!r}" for r in runs if "warn" in r.classes]
        fails += [f"TEXT/NO_FOOTNOTE asterisk: {r.text!r}" for r in runs if "*" in r.text]
        for b in self.leaves:
            inside = [r.text for r in runs if b[0] <= r.x <= b[0] + b[2] and b[1] <= r.y <= b[1] + b[3] and "kind" not in r.classes]
            fails += [f"TEXT/NO_ECHO {later!r} restates {inside[0]!r}" for later in inside[1:] if stems(later) <= stems(inside[0])]
            if len(inside) > 4:
                fails.append(f"BUDGET/TEXT box {inside[0]!r} has {len(inside)} runs beside its kind label (name, role, two rows)")
        for area in (r for r in self.rects if r[4].split()[0] in ("area", "areaP")):
            waits = [r for r in self.rects if r[4].split()[0] in ("st", "stP") and contains(area, r)]
            if len(waits) > MAX_AREA_WAITS:
                fails.append(f"FOCUS/COUNT an area has {len(waits)} waits; over {MAX_AREA_WAITS} means the chain should be split")
        return fails

    # ── geometry ─────────────────────────────────────────────────────────────────────────────────
    def crossings(self):
        """Points where a horizontal segment of one line passes through a vertical segment of another."""
        found = []
        for i, (_, a) in enumerate(self.paths):
            for _, b in self.paths[i + 1:]:
                for h, v in [(h, v) for h in a for v in b] + [(h, v) for h in b for v in a]:
                    if h[1] != h[3] or v[0] != v[2]:
                        continue
                    hx0, hx1, vy0, vy1 = min(h[0], h[2]), max(h[0], h[2]), min(v[1], v[3]), max(v[1], v[3])
                    if hx0 + 1 < v[0] < hx1 - 1 and vy0 + 1 < h[1] < vy1 - 1:
                        found.append((v[0], h[1]))
        return sorted(set(found))

    def geometry_fails(self):
        fails = [f"ROUTE/ORTHOGONAL path is not M/H/V only: {d[:40]}" for d in self.curved]
        fails += [f"ROUTE/NO_CROSS lines cross at ({num(x)},{num(y)})" for x, y in self.crossings()]
        if self.width > MAX_WIDTH:
            fails.append(f"LAYOUT/VIEWBOX the canvas is {num(self.width)} wide, over {MAX_WIDTH}; shorten a name, a note or a label")
        if self.height > SCREEN:
            fails.append(f"LAYOUT/SCREEN the picture is {num(self.height)} px tall, over {SCREEN}; fold a stub, shorten a role, or split the view")
        fails += self.route_ends_fails()
        fails += self.near_fails()
        for x, y, w, h, cls in self.rects + self.copies:
            if x < 0 or y < 0 or x + w > self.width or y + h > self.height:
                fails.append(f"GEOM/CLIP a {cls.split()[0]} box at ({num(x)},{num(y)}) leaves the canvas")
        for i, a in enumerate(self.leaves):
            for b in self.leaves[i + 1:]:
                if a[0] < b[0] + b[2] and b[0] < a[0] + a[2] and a[1] < b[1] + b[3] and b[1] < a[1] + a[3]:
                    fails.append(f"GEOM/OVERLAP boxes overlap at ({num(max(a[0], b[0]))},{num(max(a[1], b[1]))})")
        for x, y, w, h, cls in self.leaves:
            for _, segments in self.paths:
                for x0, y0, x1, y1 in segments:
                    lo_x, hi_x, lo_y, hi_y = min(x0, x1), max(x0, x1), min(y0, y1), max(y0, y1)
                    through = (lo_x <= x + 2 and hi_x >= x + w - 2 and y + 2 < y0 < y + h - 2) if y0 == y1 else \
                              (lo_y <= y + 2 and hi_y >= y + h - 2 and x + 2 < x0 < x + w - 2)
                    if through:
                        fails.append(f"ROUTE/CORRIDOR a line runs through the box at ({num(x)},{num(y)})")
        for i, run in enumerate(self.runs):
            a = run.box
            if a[0] < 0 or a[2] > self.width or a[3] > self.height:
                fails.append(f"GEOM/CLIP text leaves the canvas: {run.text!r}")
            centre = ((a[0] + a[2]) / 2, (a[1] + a[3]) / 2)
            home = min((r for r in self.rects if r[0] <= centre[0] <= r[0] + r[2] and r[1] <= centre[1] <= r[1] + r[3]),
                       key=lambda r: r[2] * r[3], default=None)
            if home and (a[0] < home[0] + 1 or a[2] > home[0] + home[2] - 1):
                fails.append(f"GEOM/CLIP text wider than its box: {run.text!r}")
            for other in self.runs[i + 1:]:
                b = other.box
                if a[0] < b[2] and b[0] < a[2] and a[1] < b[3] and b[1] < a[3]:
                    fails.append(f"GEOM/OVERLAP text on text: {run.text!r} and {other.text!r}")
            if "lbl" in run.classes or "chipt" in run.classes:
                continue
            for _, segments in self.paths:
                for x0, y0, x1, y1 in segments:
                    if min(x0, x1) < a[2] and a[0] < max(x0, x1) and min(y0, y1) < a[3] and a[1] < max(y0, y1):
                        fails.append(f"GEOM/OVERLAP a line runs through text: {run.text!r}")
        return sorted(set(fails))

    def near_fails(self):
        """`GEOM/NEAR`: a block of stub text is three times nearer its own line than any other line, and its own line or chip than
        any other chip or stub text.

        A text owns the line it touches, within `ATTACH`, or else the line through the chip it starts after or hugs. Touching texts on one side of
        one line make a block. A text that owns no line, such as cargo beside a vertical line, is not checked.
        """
        chips = [(r[0], r[1], r[0] + r[2], r[1] + r[3]) for r in self.rects if r[4].split()[0] in ("chip", "ring", "ringP") and r[3] == 16]
        texts = [r for r in self.runs if {"far", "cargo"} & set(r.classes)]
        rules = [(min(s[0], s[2]), s[1], max(s[0], s[2])) for _, segments in self.paths for s in segments if s[1] == s[3] and s[0] != s[2]]
        gap = lambda a, b: math.hypot(max(b[0] - a[2], a[0] - b[2], 0), max(b[1] - a[3], a[1] - b[3], 0))
        shares = lambda box, rule: min(box[2], rule[2]) - max(box[0], rule[0]) > 1
        rule_gap = lambda box, rule: max(rule[1] - box[3], box[1] - rule[1], 0)
        through = lambda chip: [k for k, rule in enumerate(rules) if chip[1] <= rule[1] <= chip[3] and shares(chip, rule)]

        def owner(box):
            touched = [(rule_gap(box, rule), k) for k, rule in enumerate(rules) if shares(box, rule) and rule_gap(box, rule) <= ATTACH]
            if touched:
                return min(touched)[1]
            after = lambda chip: abs(box[0] - chip[2] - AFTER_CHIP) < 1 and box[1] - ATTACH <= chip[3] and box[3] + ATTACH >= chip[1]
            mine = sorted((gap(box, chip), n) for n, chip in enumerate(chips) if (gap(box, chip) <= ATTACH or after(chip)) and through(chip))
            return through(chips[mine[0][1]])[0] if mine else None

        owners = [owner(r.box) for r in texts]
        group = list(range(len(texts)))
        root = lambda i: i if group[i] == i else root(group[i])
        for i in range(len(texts)):
            for j in range(i + 1, len(texts)):
                same_side = owners[i] is None or owners[j] is None or \
                    (owners[i] == owners[j] and (texts[i].box[1] < rules[owners[i]][1]) == (texts[j].box[1] < rules[owners[i]][1]))
                if same_side and gap(texts[i].box, texts[j].box) <= ATTACH:
                    group[root(i)] = root(j)
        blocks = {}
        for i in range(len(texts)):
            blocks.setdefault(root(i), []).append(i)
        fails = []
        for members in blocks.values():
            own = next((owners[i] for i in members if owners[i] is not None), None)
            if own is None:
                continue
            box = (min(texts[i].box[0] for i in members), min(texts[i].box[1] for i in members),
                   max(texts[i].box[2] for i in members), max(texts[i].box[3] for i in members))
            near = rule_gap(box, rules[own])
            hug = min([near] + [gap(box, chip) for chip in chips if own in through(chip)])
            line = min((rule_gap(box, rule) for k, rule in enumerate(rules) if k != own and shares(box, rule)), default=math.inf)
            stub = min([gap(box, chip) for chip in chips if own not in through(chip)] +
                       [gap(box, texts[j].box) for j in range(len(texts)) if j not in members and owners[j] != own], default=math.inf)
            first = texts[min(members, key=lambda i: rule_gap(texts[i].box, rules[own]))].text
            if line < 3 * near - 0.01:
                fails.append(f"GEOM/NEAR {first!r} sits {num(line)} px from another line and {num(near)} px from its own; keep three times its own gap")
            if stub < 3 * hug - 0.01:
                fails.append(f"GEOM/NEAR {first!r} sits {num(stub)} px from another stub and {num(hug)} px from its own chip or line; "
                             "keep three times its own gap")
        return fails

    def route_ends_fails(self):
        """`ROUTE/ENDS`: two lines share no run, and a line that ends inside another is a branch at a dot, of its trunk's kind.

        An end that meets another line's end continues it, so only an end inside a line is a branch. A tap (`tr`) watches the line
        it leaves, so it keeps its own kind; an instance bracket (`inst`) is no route.
        """
        family = lambda cls: {"join": "msg", "wrJ": "wr", "duo": "msg"}.get(cls.rstrip("PD"), cls.rstrip("PD"))
        paths = [(cls, segments) for cls, segments in self.paths if cls != "inst"]
        inside = lambda p, s: (s[1] == s[3] and abs(p[1] - s[1]) < .5 and min(s[0], s[2]) - .5 <= p[0] <= max(s[0], s[2]) + .5) or \
                              (s[0] == s[2] and abs(p[0] - s[0]) < .5 and min(s[1], s[3]) - .5 <= p[1] <= max(s[1], s[3]) + .5)
        near = lambda p, q: abs(p[0] - q[0]) <= NEAR and abs(p[1] - q[1]) <= NEAR
        fails = []
        for i, (_, a) in enumerate(paths):
            for _, b in paths[i + 1:]:
                for s in a:
                    for u in b:
                        if s[1] == s[3] == u[1] == u[3]:
                            lo, hi, at = max(min(s[0], s[2]), min(u[0], u[2])), min(max(s[0], s[2]), max(u[0], u[2])), lambda x: (x, s[1])
                        elif s[0] == s[2] == u[0] == u[2]:
                            lo, hi, at = max(min(s[1], s[3]), min(u[1], u[3])), min(max(s[1], s[3]), max(u[1], u[3])), lambda y: (s[0], y)
                        else:
                            continue
                        if hi - lo > NEAR:
                            x, y = at(lo)
                            fails.append(f"ROUTE/ENDS two lines run along each other from ({num(x)},{num(y)}); draw one tree with a dot, or move one")
        for k, (cls, segments) in enumerate(paths):
            ends = [segments[0][:2], segments[-1][2:]]
            for end in ends:
                for cls_t, trunk in (p for j, p in enumerate(paths) if j != k):
                    if not any(inside(end, s) for s in trunk) or near(end, trunk[0][:2]) or near(end, trunk[-1][2:]):
                        continue
                    if not any(near(end, dot) for dot in self.dots):
                        fails.append(f"ROUTE/ENDS a line ends inside another at ({num(end[0])},{num(end[1])}) with no dot; a reader cannot tell where it goes")
                    elif family(cls) != family(cls_t) and not (family(cls) == "tr" and end == ends[0]):
                        fails.append(f"ROUTE/ENDS a {cls} branch joins a {cls_t} line at ({num(end[0])},{num(end[1])}); a branch keeps its trunk's kind")
        return fails

    # ── SYSTEM/CALM ──────────────────────────────────────────────────────────────────────────────
    def calm(self):
        """The counts that say whether a system view is calm, and the findings when it is not."""
        lines = [Line(cls, segments) for cls, segments in self.paths]
        tiles = [b for b in self.leaves if b[4].split()[0] == "tile"]
        band = min(tiles, key=lambda b: b[1], default=None)
        # `SYSTEM/LOOP`: the way out lies under every tile and reads right to left, so its lines travel left freely.
        out = next((b for b in self.leaves if b[4].split()[0] in ("ring", "ringP") and tiles and all(b[1] >= t[1] + t[3] for t in tiles)), None)
        ends = {i: [] for i in range(len(self.leaves))}
        for line in lines:
            for point, way in ((line.start, "out"), (line.end, "in" if line.directed else "out")):
                for i, box in enumerate(self.leaves):
                    side = side_of(box, point)
                    if side:
                        ends[i].append((side, way))
                        line.touches_band |= box is band or box is out
                        line.sides[point is line.end] = side
        mixed = sum(1 for sides in ends.values() for side in {s for s, _ in sides} if {w for s, w in sides if s == side} == {"in", "out"})
        parallel = parallel_runs(lines)
        bent = sum(1 for line in lines if line.bends >= 2)
        # The way back leaves a reader on the right and comes down into the writer's top: its loop over the picture is no detour.
        # A reader's write into its own lane runs over the top from its top to the store's: no detour either.
        way_back = lambda line: line.bends == 3 and line.sides == ["right", "top"] or line.bends == 2 and line.sides == ["top", "top"]
        detour = sum(line.excess for line in lines if line.excess > 20 and not way_back(line))
        leftward = max((line.leftward for line in lines if line.directed and not line.touches_band and not way_back(line)), default=0)
        rings = sum(1 for r in self.rects if r[4].split()[0] in ("ring", "ringP"))
        names = Counter(r.text for r in self.runs if "chipt" in r.classes)
        repeats = [name for name, n in names.items() if n > 1 and n != rings]
        crossings = len(self.crossings())
        counts = (f"{crossings} crossings, {mixed} mixed sides, {len(parallel)} parallel runs, {bent} lines with 2+ bends, "
                  f"{num(detour)} px detour, {num(leftward)} px leftward outside the band, {len(repeats)} repeated chips")
        fails = []
        for found, limit, what in ((crossings, 0, "crossings"), (mixed, 0, "sides with both an entry and an exit"), (len(parallel), 0, "parallel runs"),
                                   (bent, 1, "lines with two or more bends"), (detour, 50, "px of detour"), (leftward, 24, "px of leftward travel on one line")):
            if found > limit:
                fails.append(f"SYSTEM/CALM {num(found)} {what}, at most {limit}")
        fails += [f"SYSTEM/CALM the chip {name} repeats; only a lane trigger repeats, once per lane" for name in repeats]
        return counts, fails


class Line:
    def __init__(self, cls, segments):
        self.segments = segments
        self.start, self.end = segments[0][:2], segments[-1][2:]
        self.length = sum(abs(x1 - x0) + abs(y1 - y0) for x0, y0, x1, y1 in segments)
        self.bends = len(segments) - 1
        self.excess = self.length - abs(self.end[0] - self.start[0]) - abs(self.end[1] - self.start[1])
        self.leftward = sum(x0 - x1 for x0, _, x1, _ in segments if x1 < x0)
        self.directed, self.touches_band = cls in DIRECTED, False
        self.sides = [None, None]      # the box side its start and its end sit on


def side_of(box, point):
    x, y, w, h, _ = box
    px, py = point
    if not (x - NEAR <= px <= x + w + NEAR and y - NEAR <= py <= y + h + NEAR):
        return None
    distances = {"left": abs(px - x), "right": abs(px - x - w), "top": abs(py - y), "bottom": abs(py - y - h)}
    side = min(distances, key=distances.get)
    return side if distances[side] <= NEAR else None


def parallel_runs(lines):
    """Pairs of segments of different lines, 24 px apart or less, side by side for 60 px or more."""
    found = []
    for i, a in enumerate(lines):
        for b in lines[i + 1:]:
            for ax0, ay0, ax1, ay1 in a.segments:
                for bx0, by0, bx1, by1 in b.segments:
                    if ay0 == ay1 and by0 == by1 and 0 < abs(ay0 - by0) <= 24:
                        shared = min(max(ax0, ax1), max(bx0, bx1)) - max(min(ax0, ax1), min(bx0, bx1))
                    elif ax0 == ax1 and bx0 == bx1 and 0 < abs(ax0 - bx0) <= 24:
                        shared = min(max(ay0, ay1), max(by0, by1)) - max(min(ay0, ay1), min(by0, by1))
                    else:
                        continue
                    if shared >= 60:
                        found.append(shared)
    return found


# ── Chrome: previews and real text widths ────────────────────────────────────────────────────────
def chrome():
    return next((path for name in ("google-chrome", "chromium", "chromium-browser") if (path := shutil.which(name))), None)


def run_chrome(args, page):
    with tempfile.TemporaryDirectory(prefix="design-drafter-chrome-") as profile:
        return subprocess.run([chrome(), "--headless=new", "--disable-gpu", "--hide-scrollbars", f"--user-data-dir={profile}", *args, f"file://{page}"],
                              capture_output=True, text=True, timeout=60).stdout


def inline_page(svg_text, width, dark, script=""):
    svg = re.sub(r' width="[\d.]+" height="[\d.]+"', "", svg_text, count=1)
    if dark:
        svg = re.sub(r"@media \(prefers-color-scheme: dark\) \{ (svg \{[^}]*\}) \}", r"\1", svg)
    return f"<!doctype html><body style='margin:0;background:{'#0d1117' if dark else '#ffffff'}'><div style='width:{width}px'>{svg}</div>{script}</body>"


def screenshot(svg_path, out, width, dark):
    picture_w, picture_h = (float(v) for v in re.search(r'viewBox="0 0 ([\d.]+) ([\d.]+)"', Path(svg_path).read_text()).groups())
    width = width or math.ceil(picture_w)
    with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False) as page:
        page.write(inline_page(Path(svg_path).read_text(), width, dark))
    run_chrome([f"--screenshot={out}", f"--window-size={width},{math.ceil(picture_h * width / picture_w)}"], page.name)
    Path(page.name).unlink()
    return out


MEASURE = """<script>
const out = [...document.querySelectorAll('svg text')].filter(t => !t.closest('.legend')).map(t => +t.getBBox().width.toFixed(1));
document.body.innerHTML = '<pre id="m">' + JSON.stringify(out) + '</pre>';
</script>"""


def measured_widths(svg_path):
    """Width of each text run as Chrome lays it out, in document order."""
    text = Path(svg_path).read_text()
    width = math.ceil(float(re.search(r'viewBox="0 0 ([\d.]+)', text).group(1)))
    with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False) as page:
        page.write(inline_page(text, width, False, MEASURE))
    dom = run_chrome(["--virtual-time-budget=2000", "--dump-dom"], page.name)
    Path(page.name).unlink()
    found = re.search(r'<pre id="m">(.*?)</pre>', dom, re.S)
    return json.loads(found.group(1)) if found else None


def previews(svgs, out_dir):
    """PNGs in light, dark and at 430 px (`READ/HALF`) for each (name, svg); returns {name: findings}."""
    out_dir.mkdir(exist_ok=True)
    jobs = [(name, svg, mode) for name, svg in svgs for mode in ("light", "dark", "430")]
    with ThreadPoolExecutor(max_workers=8) as pool:
        shots = [pool.submit(screenshot, svg, out_dir / f"{name}.{mode}.png", 430 if mode == "430" else None, mode == "dark") for name, svg, mode in jobs]
        widths = {name: pool.submit(measured_widths, svg) for name, svg in svgs}
        for shot in shots:
            shot.result()
        fails = {}
        for name, svg in svgs:
            fails[name] = [f"READ/HALF no {name}.{mode}.png was written" for mode in ("light", "dark", "430") if not (out_dir / f"{name}.{mode}.png").exists()]
            real, runs = widths[name].result(), Picture(svg).runs
            if real is None or len(real) != len(runs):
                continue
            for run, measured in zip(runs, real):
                table = run.box[2] - run.box[0]
                if measured - table > 3:
                    fails[name].append(f"GEOM/METRICS Chrome draws {run.text!r} {measured - table:.1f} px wider than the width table says; the fonts differ")
    return fails


# ── report ───────────────────────────────────────────────────────────────────────────────────────
class Report:
    def __init__(self):
        self.findings, self.warnings, self.asserts, self.unread, self.generated = 0, 0, 0, False, False

    def line(self, text):
        print(text)

    def fail(self, text):
        """A finding; a fit rule only warns, and on a generated design a rule the cut meets is the drafter's assert."""
        if FIT.match(text):
            self.warnings += 1
            print("  WARN", text)
        elif self.generated and BUILT.match(text):
            self.asserts += 1
            print("  ASSERT", text)
        else:
            self.findings += 1
            print("  FAIL", text)

    def close(self):
        """Exit 0 means the mechanical rules hold. `READER NOT RUN` rides on the last line: the doc is not ready to show."""
        verdict = f"{self.findings} findings" if self.findings else "ok"
        extra = (f", {self.warnings} fit warnings" if self.warnings else "") + (f", {self.asserts} drafter asserts: report them, edit nothing" if self.asserts else "")
        print(f"design-drafter check: {verdict}{extra}{', READER NOT RUN' if self.unread else ''}")
        return 0 if not self.findings else 1


def check_picture(report, path, label=None):
    picture = Picture(path)
    report.line(f"{label or Path(path).name}: {picture.summary()}")
    fails = picture.budget_fails() + picture.geometry_fails()
    if picture.is_system:
        counts, calm = picture.calm()
        report.line(f"  calm: {counts}")
        fails += calm
    for fail in fails:
        report.fail(fail)
    return picture


def sentences(text):
    return max(1, len(re.findall(r"[.!?](?=\s|$)", text)))


def split_sentences(text):
    return [part for part in re.split(r"(?<=[.!?])\s+", text.strip()) if part]


def long_sentences(text):
    """`TEXT/SENTENCE`: the sentences of over 25 words, each with its count."""
    return [(len(words(plain(part))), part) for part in split_sentences(text) if len(words(plain(part))) > SENTENCE_WORDS]


def naming(text, names):
    """The names `text` uses as whole words, in code spans or bare, case kept."""
    return [name for name in names if re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", plain(text))]




def identifiers(text):
    return set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text))


def unexplained(text, known):
    """`GOAL/FIRST_USE`: code names in `text` that no picture or inventory row holds, and acronyms outside the expected set with no gloss.

    A gloss is a parenthesis right after the acronym, or the acronym in parentheses after its long form.
    """
    spans = text.split("`")
    names = [m.group(0) for span in spans[1::2] if (m := re.match(r"[A-Za-z_][A-Za-z0-9_]*", span))]
    prose = " ".join(spans[::2])
    glossed = lambda a: re.search(rf"\b{a} \(|\({a}\)", prose)
    acronyms = [a for a in re.findall(r"\b[A-Z][A-Z0-9]+\b", prose) if a not in KNOWN_ACRONYMS and not glossed(a)]
    return sorted({name for name in names + acronyms if name not in known})


def walk(node):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from walk(value)


def check_inventory(report, design, specs, pictures):
    inventory = design.inventory
    report.line(f"{inventory.path.name}: {len(inventory.parts)} parts, {len(inventory.by_id)} with an Id, {len(inventory.interfaces)} interfaces, v{inventory.version}")
    if inventory.parts and "Id" not in inventory.parts[0]:
        report.fail("INV/HOME the Parts table has no `Id` column: the name as drawn, or — for a part kept on record only")
    for part in inventory.parts:
        name = plain(part.get("Id", "")) if part.get("Id", "—") not in ("", "—") else part.get("Part", "?")[:40]
        if part.get("Status") not in STATUSES:
            report.fail(f"INV/STATUS {name}: Status is {part.get('Status')!r}; write existing, proposed or removed, and move the rest to the Part cell")
        source = part.get("Source", "").strip()
        if part.get("Status") == "existing" and part.get("Kind") != "external" and not re.search(r"[\w/]+\.\w+:\d+", source):
            report.fail(f"INV/SOURCE {name}: an existing part has a file:line")
        if part.get("Status") == "proposed" and source in ("", "—", "-"):
            report.fail(f"INV/SOURCE {name}: a proposed part names the decision that introduced it")
    for row in inventory.interfaces:
        if row.get("Status") not in STATUSES:
            report.fail(f"INV/STATUS interface {row.get('From')} → {row.get('To')} via {row.get('Via')}: Status is {row.get('Status')!r}")
    views = set(design.doc.get("views", []))
    for pr in inventory.prs if not report.generated else []:
        shown = [v.strip() for v in next((cell for key, cell in pr.items() if key.lower().startswith("views")), "").split(",") if v.strip()]
        if not shown or set(shown) - views:
            report.fail(f"INV/COVERAGE PR {next(iter(pr.values()))} lists {shown or 'no view'}; it needs at least one of {sorted(views)}")

    drawn = {view: [plain(r.text) for r in picture.runs] for view, picture in pictures.items()}
    boxes = {view: [plain(r.text) for r in picture.runs if "name" in r.classes] for view, picture in pictures.items()}
    written = {spec["view"]: plain(lines_text(spec["lines"]) + " " + spec.get("code", ""))
               for spec in specs}
    homes = Counter()
    for name, part in inventory.by_id.items() if not report.generated else []:
        in_picture = [view for view, runs in drawn.items() if any(name in run for run in runs)]
        in_text = [view for view, text in written.items() if name in text]
        homes["picture" if in_picture else "lines" if in_text else "nowhere"] += 1
        if not in_picture and not in_text and not is_drift(design.doc):        # `DRIFT/VIEWS`: a drift doc keeps only the views that differ
            report.fail(f"INV/HOME {name} has an Id but appears in no view; draw it, name it in a line, or set its Id to —")
        if part.get("Status") == "removed" and any(name in boxes[view] for view in boxes):
            report.fail(f"INV/STATUS {name} is removed, so it is not drawn as a box; name it in the Problem or Decision line")
    record = len(inventory.parts) - len(inventory.by_id)
    if not report.generated:
        report.line(f"  homes: {homes['picture']} in a picture, {homes['lines']} in lines, {record} on record only")
    recorded = plain(inventory.text)
    for view, picture in pictures.items():
        for run in picture.runs:
            if {"name", "chipt"} & set(run.classes) and any(name not in recorded for name in plain(run.text).split(" · ")):     # a title may join two names
                report.fail(f"INV/HOME {run.text!r} is drawn in {view}, but the inventory does not record it")
    for spec in specs:
        for item in walk(spec["picture"]):
            status = inventory.part_status(item["name"]) if isinstance(item.get("name"), str) else None
            if status and "status" in item and item["status"] != status:
                report.fail(f"INV/STATUS {spec['view']}: {item['name']} is drawn {item['status']}, the inventory says {status}")
    for row in inventory.versions:
        if "TODO" in " ".join(row.values()):
            report.fail(f"DOC/VERSION the Versions row v{row.get('v')} is a stub: say what changed and why")
    if not design.design_path.exists():        # a design file's version follows `DESIGN/BUMP`
        check_version_bump(report, design)
    check_guards(report, design, specs)


CHECKERS = {"reader", "reviewer", "user"}


def check_guards(report, design, specs):
    """`GUARD/KIND`, `GUARD/BARE`: for an inventory whose table has a `Guard` column."""
    inventory = design.inventory
    rows = [(plain(part.get("Id", "")) if part.get("Id", "—") not in ("", "—") else part.get("Part", "?"), part) for part in inventory.parts]
    rows += [(f"{row.get('From')} → {row.get('To')} via {row.get('Via')}", row) for row in inventory.interfaces]
    for name, row in rows:
        if "Guard" not in row:
            continue
        cell = row["Guard"].strip()
        kind, *rest = [segment.strip() for segment in cell.split(" · ")]
        if kind not in GUARDS | {"—"}:
            report.fail(f"GUARD/KIND {name}: the Guard cell {cell!r} starts with {kind!r}; write deterministic, checked, agent-only or —")
        elif kind == "agent-only":
            ruled = any(re.search(r"[A-Z]+/[A-Z_*]+", segment) for segment in rest)
            checked = any(segment and set(segment.split(", ")) <= CHECKERS for segment in rest)
            if not ruled or not checked:
                report.fail(f"GUARD/BARE {name}: an agent-only guard names {'no rule ID' if not ruled else 'no checker'}; cite the rule and who checks it (`GUARD/NAMED`)")
    for spec in specs:
        for area in spec["picture"].get("areas", []) if spec["kind"] == "focus" else []:
            cell = inventory.by_id.get(plain(area.get("part") or area["name"]), {}).get("Guard", "")
            if "guard" in area and cell and cell.split(" ")[0] != area["guard"]:
                report.fail(f"GUARD/KIND {spec['view']}: {area['name']} is drawn {area['guard']}, the inventory says {cell.split(' ')[0]}")


def what_it_does(inventory):
    """The named parts and the links a version has, without status, source or wording.

    A part on record as removed is left out, so recolouring against another
    base, which marks parts proposed or removed, changes nothing here.
    """
    parts = {(name, part.get("Kind", ""), part.get("Level", ""), plain(part.get("Owner", "")))
             for name, part in inventory.by_id.items() if part.get("Status") != "removed"}
    links = {tuple(plain(row.get(column, "")) for column in ("From", "To", "Via"))
             for row in inventory.interfaces if row.get("Status") != "removed"}
    return parts, links


def check_version_bump(report, design):
    """DOC/VERSION: only a change to what the design does starts a version."""
    inventory = design.inventory
    version = inventory.version
    previous = design.dir / f"{design.name}-history" / f"v{version - 1}" / inventory.path.name
    if version < 2 or not previous.exists():
        return
    if what_it_does(Inventory(previous)) == what_it_does(inventory):
        report.fail(f"DOC/VERSION v{version} adds, removes or changes no part, interface, state or event "
                    f"against v{version - 1}: a recolour, rename, wording or layout fix rebuilds "
                    f"v{version - 1} in place, without `design-drafter bump`")


def check_doc(report, design, specs, pictures):
    doc = design.doc
    known = identifiers(" ".join(plain(r.text) for picture in pictures.values() for r in picture.runs))
    known |= identifiers(plain(doc["title"]))
    if design.inventory:
        known |= identifiers(" ".join(list(design.inventory.by_id) + [row.get("Via", "") for row in design.inventory.interfaces]))

    def prose(where, text):
        for count, sentence in long_sentences(text):
            report.fail(f"TEXT/SENTENCE {where}: a sentence has {count} words, at most {SENTENCE_WORDS}: {sentence[:60]!r}…")
        for name in unexplained(text, known):
            report.fail(f"GOAL/FIRST_USE {where}: {name} is no spec term, no silver term and in no picture; say what it is where it first appears, or replace it")


    for spec in specs:
        for row in spec["lines"].get("parts", []):
            prose(f"{spec['view']} purpose of {row['name']}", row["purpose"])
    if is_current(doc) or is_drift(doc):
        check_current_doc(report, design, specs, pictures, prose)
        return
    proposed = [name for name, part in design.inventory.by_id.items() if part.get("Status") == "proposed"] if design.inventory else []
    titles = Counter(goal["title"].strip().lower() for goal in doc["goals"])
    for title, n in titles.items():
        if n > 1:
            report.fail(f"GOAL/DISTINCT {n} goals are titled {title!r}; each goal names an outcome no other goal names, so merge them or drop one")
    for number, goal in enumerate(doc["goals"], 1):
        if len(goal["title"].split()) > 2:
            report.fail(f"GOAL/TITLE {goal['title']!r}: a goal's title is its direction in one or two words")
        for key in ("problem", "decision"):
            parts = split_sentences(goal[key])
            low, high = GOAL_SENTENCES[key]
            if not low <= len(parts) <= high:
                report.fail(f"GOAL/FLOW Goal {number}: the {key} has {len(parts)} sentences; write {low} to {high}, one per step")
            if ";" in "".join(goal[key].split("`")[::2]):
                report.fail(f"GOAL/FLOW Goal {number}: the {key} joins two steps with ';'; write one sentence per step")
            prose(f"Goal {number} {key}", goal[key])
        for name in naming(goal["problem"], proposed):
            report.fail(f"GOAL/WHY Goal {number}: the problem names the proposed part {name}; open with what the reviewer saw, "
                        f"and say how the code produces it in a layer's Problem line")
        if "source" in goal and not re.search(SOURCE, goal["source"]):
            report.fail(f"GOAL/WHY Goal {number}: source is {goal['source']!r}; give an issue ID, such as CL-294 or #557, or the complaint verbatim in quotes")
        last = plain((split_sentences(goal["decision"]) or [""])[-1])
        vague = re.search(VAGUE, last, re.I)
        if vague and not re.search(r"\d", last):
            report.fail(f"GOAL/GAIN Goal {number} ends on {vague.group(0)!r} with no number; say how much, or what someone can observe")
        elif not re.search(r"\d", last) and goal.get("gain") != "effect":
            report.fail(f"GOAL/GAIN Goal {number}: its last sentence has no number; give one with its unit, or mark the goal `gain: effect` when it ends on something a person can observe")
        nothing_new = re.search(NOTHING_NEW, last, re.I)
        if nothing_new and goal.get("gain") == "effect":
            report.fail(f"GOAL/DISTINCT Goal {number} ends on what the design does not add ({nothing_new.group(0)!r}); "
                        f"name an outcome someone gets, or drop the goal and put the fact in a view's Decision line")
    served = {goal for spec in specs for goal in spec["lines"]["goals"]}
    for number in range(1, len(doc["goals"]) + 1):
        if number not in served:
            report.fail(f"BUDGET/FULL_DESIGN Goal {number} is named by no view's Expected line; a goal with no view means a view is missing")
    levels = [int(m.group(1)) for spec in specs if (m := re.match(r"L(\d)", spec["caption"]))]
    if levels != sorted(levels):
        report.fail(f"LEVEL/ORDER the views run L{', L'.join(map(str, levels))}; order them top-down by level")
    decided = {}
    for spec in specs:
        view, lines = spec["view"], spec["lines"]
        if not re.match(r"L\d · .+ · .+", spec["caption"]):
            report.fail(f"LEVEL/CAPTION {view}: the caption is `level · node · parent`, got {spec['caption']!r}")
        single = "problem" in lines or "decision" in lines
        if single == ("pairs" in lines) or (single and not ("problem" in lines and "decision" in lines)):
            report.fail(f"LEVEL/DECISION {view}: write one decision as problem/decision strings, or two to four as pairs")
        for key in ("problem", "decision", "expected"):
            if key not in lines:
                continue
            text = lines[key]
            count, length = sentences(text), len(words(plain(text)))
            if count > MAX_SENTENCES or length > MAX_LINE_WORDS:
                report.fail(f"LEVEL/DECISION {view}: {key} has {count} sentences and {length} words; at most {MAX_SENTENCES} and {MAX_LINE_WORDS}")
            if key == "decision" and count > 1:
                report.fail(f"LEVEL/DECISION {view}: the decision has {count} sentences; one decision is one sentence, several are pairs")
            prose(f"{view} {key}", text)
        pairs = lines.get("pairs") or []
        if "pairs" in lines and not MIN_PAIRS <= len(pairs) <= MAX_PAIRS:
            report.fail(f"LEVEL/DECISION {view}: {len(pairs)} pairs; two to four, a fifth means a second view")
        total = 0
        for i, pair in enumerate(pairs, 1):
            for key in ("problem", "decision"):
                text = pair[key]
                total += len(words(plain(text)))
                if sentences(text) > PAIR_SENTENCES[key]:
                    report.fail(f"LEVEL/DECISION {view}: pair {i}: the {key} holds {sentences(text)} sentences, at most {PAIR_SENTENCES[key]}; split the pair")
                if ";" in "".join(text.split("`")[::2]):
                    report.fail(f"LEVEL/DECISION {view}: pair {i}: the {key} joins two things with ';'; split the pair")
                prose(f"{view} pair {i} {key}", text)
            other = decided.get(plain(pair["decision"]))
            if other and other != view:
                report.fail(f"LEVEL/DECISION {view}: pair {i} repeats {other}; a decision belongs to one layer")
            decided.setdefault(plain(pair["decision"]), view)
        if total > MAX_PAIR_WORDS:
            report.fail(f"LEVEL/DECISION {view}: the pairs hold {total} words, at most {MAX_PAIR_WORDS}")
        for goal in lines["goals"]:
            if not 1 <= goal <= len(doc["goals"]):
                report.fail(f"LEVEL/DECISION {view}: Expected names Goal {goal}, and the doc has {len(doc['goals'])}")


def check_bump(report, design):
    """`DESIGN/BUMP`: a design whose parts or links differ from the version the reader last read needs a bump; name what left."""
    read, now = design.lock().get(GRAPH), design.graph()
    if not read or not now:
        return
    removed = sorted(set(read["graph"]) - set(now))
    if removed:
        report.line(f"removed since v{read['v']} was read: {', '.join(removed)}; the reply opens with this line")
    if read["v"] == design.version and set(read["graph"]) != set(now):
        report.fail(f"DESIGN/BUMP v{design.version} differs from what the reader read (removed {len(removed)}, added {len(set(now) - set(read['graph']))}); "
                    f"run `design-drafter bump {design.name}`")


def check_layers(report, design):
    """`DESIGN/LAYER`: a `layers` key names a drawn view, so text left by a Problem that moved home is not lost silently."""
    layers = (yaml.safe_load(design.design_path.read_text()) or {}).get("layers") or {}
    for view in layers:
        if view not in design.doc.get("views", []):
            report.fail(f"DESIGN/LAYER layers.{view} names no drawn view; move its text to a drawn view, or delete it")


def design_file_errors(dfile):
    """`DESIGN/CLAIM`, `DESIGN/SHARE`, `DESIGN/GOAL`, `DESIGN/ONCE` on a merged design file: what it must hold before anything is drawn."""
    errors, claims, facts = [], defaultdict(list), dfile.facts
    key = lambda item: item if isinstance(item, str) else id(item)
    for problem in dfile.problems:
        for change in problem.get("changes") or []:
            name = str(change["id"] if isinstance(change, dict) else change)
            if dfile.items.get(name) is None:
                errors.append(f"DESIGN/CLAIM {problem.get('id')} claims {name}, which no add, change, remove or link names")
            else:
                claims[key(dfile.items[name])].append((problem.get("id"), name, change))
        for goal in problem.get("goal") or []:
            if goal not in dfile.goals:
                errors.append(f"DESIGN/GOAL {problem.get('id')} cites {goal}; the goals are {', '.join(dfile.goals) or 'none'}")
    named = {key(item): name for name, item in reversed(list(dfile.items.items())) if item is not None}
    errors += [f"DESIGN/CLAIM {name} is claimed by no Problem; claim it, or drop it" for k, name in named.items() if k not in claims]
    for found in claims.values():
        if len(found) > 1 and not all(isinstance(change, dict) and change.get("what") for _, _, change in found):
            errors.append(f"DESIGN/SHARE {found[0][1]} is claimed by {', '.join(p for p, _, _ in found)}; write each claim as {{id, what}}, saying what it changes there")
    cited = {goal for problem in dfile.problems for goal in problem.get("goal") or []}
    errors += [f"DESIGN/GOAL {goal} has no Problem; give it one, or drop the goal" for goal in dfile.goals if goal not in cited]
    top = lambda id: facts.nodes[id].get("owner") and top(facts.nodes[id]["owner"]) or id
    for entry, edge in dfile.links:
        ends = (edge["from"], edge["to"])
        if edge["kind"] == "send" and not any(facts.nodes[end].get("owner") for end in ends):
            lift = next((e for e in facts.edges if e is not edge and e["kind"] == "send" and (top(e["from"]), top(e["to"])) == ends and (e["from"], e["to"]) != ends), None)
            if lift:
                errors.append(f"DESIGN/ONCE {dfile.name(entry)} equals the lift of {facts.nodes[lift['from']]['name']} > {facts.nodes[lift['to']]['name']}; drop it, L0 draws the lift")
    return errors


def agree_errors(dfile):
    """`DESIGN/SIG`: at `agree`, each new link between components has its signature."""
    return [f"DESIGN/SIG {dfile.name(entry)} joins two components with no `signature`; write the exact message, command or format"
            for entry, edge in dfile.links if edge["kind"] != "next" and dfile.components(edge) and not entry.get("signature")]


def check_overview(report, design, specs, pictures, prose):
    """`DOC/OVERVIEW`, `DOC/ZOOM`, `TEXT/TERMS`: a current design opens with what the system is for, every view is reached by zooming, and no code is left unsaid."""
    head = design.doc["current"]
    overview = head.get("overview", "")
    count = len(split_sentences(overview))
    if not overview:
        report.fail("DOC/OVERVIEW the current design has no overview; write `overview:` in the notes: what the system is for and its main parts, in plain words")
    elif not OVERVIEW_SENTENCES[0] <= count <= OVERVIEW_SENTENCES[1]:
        report.fail(f"DOC/OVERVIEW the overview has {count} sentences; write {OVERVIEW_SENTENCES[0]} to {OVERVIEW_SENTENCES[1]}")
    prose("the overview", overview)
    zoom = Zoom(specs)
    for spec in specs[1:]:
        if spec["view"] not in zoom.up:
            report.fail(f"DOC/ZOOM {spec['view']}: no higher view draws the box {spec['caption'].split(' · ')[1]} that its caption names, so a reader cannot zoom into it")
    for part in design.inventory.parts if design.inventory else []:        # `DOC/PARTS`: also the purposes no view shows
        purpose, name = part.get("Purpose", "").strip(), plain(part.get("Part", ""))
        count, said = len(words(plain(purpose))), len(split_sentences(purpose))
        if purpose not in ("", "—") and (count > PURPOSE_WORDS or said > 1):
            report.fail(f"DOC/PARTS the purpose of {name} has {count} words in {said} sentences; one sentence of at most {PURPOSE_WORDS} words")
    tags = head.get("tags") or {}
    drawn = {run.text.split(" · ")[0] for picture in pictures.values() for run in picture.runs if "kind" in run.classes}
    for tag in sorted(drawn - set(tags) - set(KNOWN_TAGS)) if overview else []:
        report.fail(f"TEXT/TERMS the kind label {tag} is drawn and its picture's key does not say what it means; give it a meaning in `current.tags`")
    text = " ".join([overview, design.doc["title"]] + [lines_text(spec["lines"]) + " " + " ".join(row["purpose"] for row in spec["lines"].get("parts", [])) for spec in specs])
    text += " " + " ".join(run.text for picture in pictures.values() for run in picture.runs)
    terms = head.get("terms") or {}
    for term, meaning in terms.items():
        others = " ".join(other for name, other in terms.items() if name != term)
        if not re.search(rf"\b{re.escape(term)}", plain(text + " " + others), re.I):
            report.fail(f"TEXT/TERMS the term {term!r} is defined and never used; drop it")
        if len(split_sentences(meaning)) > 1:
            report.fail(f"TEXT/TERMS the term {term!r} is defined in {len(split_sentences(meaning))} sentences; one sentence defines a term")
        prose(f"term {term}", meaning)


def check_parts(report, design, spec, drawing, zoom):
    """`DOC/PARTS`: a row says what a box is for, in one plain sentence that adds to the role. A current design has one for each box that opens, and for no other box."""
    view, rows = spec["view"], spec["lines"].get("parts", [])
    top = is_current(design.doc) and spec["caption"].startswith("L0")
    lanes = top and spec["kind"] == "system"
    components = ({plain(n["name"]) for n in spec["picture"].get("nodes", []) if n["kind"] == "tile"} if lanes
                  else {plain(a["name"]) for a in spec["picture"].get("areas", [])} if top else set())
    roles = {plain(name): value for kind, name, value in drawing.audit() if kind == "role"}
    boxes = [plain(name) for name in box_names(spec)]
    named = [plain(row["name"]) for row in rows]
    ends = {plain(text.split(arrow)[-1]).strip() for item in walk(spec["picture"]) for key in ("far", "carries") for arrow in ("→", "←")
            if isinstance(text := item.get(key), str) and arrow in text}
    for name, n in Counter(named).items():
        if n > 1:
            report.fail(f"DOC/PARTS {view}: {name} has {n} rows; a box has one purpose")
    for row in rows:
        name, purpose = plain(row["name"]), row["purpose"]
        count = len(words(plain(purpose)))
        if name not in boxes and name not in ends:
            report.fail(f"DOC/PARTS {view}: {name} has a row and is neither a box of this view nor the far end of an arrow; a row explains what the picture draws")
        cap = COMPONENT_PURPOSE_WORDS if name in components else PURPOSE_WORDS
        if count > cap or len(split_sentences(purpose)) > 1:
            report.fail(f"DOC/PARTS {view}: the purpose of {name} has {count} words in {len(split_sentences(purpose))} sentences; one sentence of at most {cap} words")
        elif stems(plain(purpose)) <= stems(name) | stems(plain(roles.get(name) or "")):
            report.fail(f"TEXT/NO_ECHO {view}: the purpose of {name} only restates its name and role; say what it is for")
    if is_current(design.doc) and (rows or design.doc["current"].get("overview")):
        opens = {plain(name): view_label(deeper) for name, deeper in zoom.down[view].items()}
        for name in opens:
            if name not in named:
                report.fail(f"DOC/PARTS {view}: the box {name} opens in {opens[name]} and no row says what it is for; write its `purpose` in the notes, or a `parts` row in the spec")
        for name in components - set(named) if lanes else []:
            report.fail(f"DOC/PARTS {view}: the component {name} has no row; its `purpose` says why it is apart")
        apart = [name for name in named if name in components and name not in opens]
        if top and not lanes and len(apart) > APART_ROWS:
            report.fail(f"DOC/PARTS {view}: {len(apart)} rows for boxes that do not open; keep at most {APART_ROWS}, each a reason the role lacks")
        for name in named:
            if name in boxes and name not in opens and name not in components:
                report.fail(f"DOC/PARTS {view}: {name} has a row and no deeper view opens it; its role says what it does, so drop the row")
    if is_current(design.doc) and not is_drift(design.doc):
        closed = {plain(name) for group in spec["lines"].get("closed", []) for name in group["names"]}
        for name in sorted(set(map(plain, component_boxes(spec) - set(zoom.down[view]))) - closed):
            report.fail(f"DOC/CLOSED {view}: the box {name} opens no deeper view and has no reason; write its `closed` reason in the notes, or draw the view it opens")


def check_current_doc(report, design, specs, pictures, prose):
    """`CURRENT/*`: a current design shows what exists. Each view says what it shows; nothing in it is proposed.

    A drift doc is checked as a current design, except that it may hold one view and its orange marks what is built and not agreed (`DRIFT/*`).
    """
    drift = is_drift(design.doc)
    if len(specs) < 2 and not drift:
        report.fail("CURRENT/CUT a current design has at least two views: the system, then one inside view")
    levels = [int(m.group(1)) for spec in specs if (m := re.match(r"L(\d)", spec["caption"]))]
    if levels != sorted(levels):
        report.fail(f"LEVEL/ORDER the views run L{', L'.join(map(str, levels))}; order them top-down by level")
    for spec in specs:
        view, lines = spec["view"], spec["lines"]
        if not re.match(r"L\d · .+ · .+", spec["caption"]):
            report.fail(f"LEVEL/CAPTION {view}: the caption is `level · node · parent`, got {spec['caption']!r}")
        if "shows" not in lines:
            report.fail(f"CURRENT/LINES {view}: a current-design view says what it shows, not a problem and a decision; those belong to a diff doc")
            continue
        prose(f"{view} shows", lines["shows"])
        if len(split_sentences(lines["shows"])) > 2:
            report.fail(f"CURRENT/LINES {view}: `shows` has {len(split_sentences(lines['shows']))} sentences; a closed view shows it as its summary, so write at most two")
        opener = next((name for name in box_names(spec) if re.match(re.escape(plain(name)) + r"\b", plain(lines["shows"]))), None)
        if opener:
            report.fail(f"CURRENT/LINES {view}: `shows` opens with the box {opener}; open with what someone gets, never a retelling of the boxes")
    if is_current(design.doc):
        check_overview(report, design, specs, pictures, prose)
        check_budget(report, design, specs, pictures)
    if design.inventory and not drift:
        for part in design.inventory.parts:
            if part.get("Status") != "existing":
                report.fail(f"CURRENT/EXISTING {part.get('Id')}: a current design draws only what exists; a change is a diff doc forked from this current design")


def reader_words(markdown):
    """The words a doc shows its reader: no tag, no image link, no generator comment."""
    return words(re.sub(r"<!--.*?-->|!\[[^\]]*\]\([^)]*\)|<[^>]+>", " ", markdown, flags=re.S))


def check_budget(report, design, specs, pictures):
    """`DOC/BUDGET`: the head and the first picture fit one screen at 728 px, and no view holds more text than `VIEW_WORDS`."""
    if not design.doc_path.exists():
        return
    head, *blocks = design.doc_path.read_text().split("<details")
    counts = {spec["view"]: len(reader_words("<" + block)) for spec, block in zip(specs, blocks)}
    first = pictures.get(specs[0]["view"]) if specs else None
    head_words, height = len(reader_words(head)), first.height if first else 0
    screen = PX_PER_WORD * head_words + HEAD_GAP + height * SCREEN_WIDTH / WIDTH
    report.line(f"  first screen: {PX_PER_WORD} × {head_words} head words + {HEAD_GAP} + {num(height)} px × {SCREEN_WIDTH}/{WIDTH} = {num(round(screen))} px, "
                f"at most {SCREEN_PX}; words per view {', '.join(f'{view} {n}' for view, n in counts.items())}, at most {VIEW_WORDS}")
    for view, count in counts.items():
        if count > VIEW_WORDS:
            report.fail(f"DOC/BUDGET {view}: its text holds {count} words, at most {VIEW_WORDS}; shorten `shows` or a purpose, or define fewer terms")
    if screen > SCREEN_PX:
        report.fail(f"DOC/BUDGET the head and the first picture take {num(round(screen))} px, at most {SCREEN_PX}; shorten the overview, "
                    f"or fold a line of the first picture")


def flow_events(design):
    """A current design's `Flow` events by name. A user's request is a chip that names itself (`LINK/CARRIES`)."""
    if not (design.inventory and is_current(design.doc)):
        return {}
    return {m.group(1): row for row in design.inventory.table("Flow") if (m := re.match(r"`([^`]+)`", row.get("Event", "")))}


def check_kinds(report, spec, design):
    """`GUARD/KIND`: a view whose boxes mix agents and programs gives each box its kind label; a current design labels every box.

    A step carries no kind label: the owner of the canvas does every step.
    """
    steps = spec["picture"].get("layout") == "steps"
    areas = spec["picture"].get("areas", []) if spec["kind"] == "focus" and not steps else []
    labels = {a["name"]: a.get("label") or KIND_OF.get(design.guard(a)) for a in areas}
    mixed = sorted(set(labels.values()) - {None})
    every = is_current(design.doc) and not is_drift(design.doc)
    for name, label in labels.items() if every or len(mixed) > 1 else []:
        if not label:
            why = "a current design labels every box" if every else f"the view mixes {', '.join(mixed)}"
            report.fail(f"GUARD/KIND {spec['view']}: {name} has no kind label, and {why}; give it a `label` or a `guard`")


def parts_of(spec):
    """The parts a view draws inside its canvas: a focus view's areas, a pipeline's steps."""
    return spec["picture"].get({"focus": "areas", "pipeline": "steps"}.get(spec["kind"]), [])


def check_apart(report, spec, design):
    """`LEVEL/APART`: two boxes of one view whose roles share their stems are too thin to tell apart."""
    seen = {}
    for area in parts_of(spec):
        role = design.role(area)
        key = frozenset(stems(plain(role))) if role else None
        if key and key in seen:
            report.fail(f"LEVEL/APART {spec['view']}: {seen[key]} and {area['name']} have roles with the same words; say what sets each apart")
        seen.setdefault(key, area["name"])


def check_stub_roles(report, spec, design):
    """`SHAPE/ROLE`: a role says what its box adds; the far end of the box's own stub already says who works."""
    p = spec["picture"]
    for area in parts_of(spec):
        own = [o for o in p.get("out", []) if area["name"] in o.get("from", [])] + [i for i in p.get("in", []) if i.get("to") == area["name"]]
        asked = {plain(a["to"]) for a in p.get("asks", []) if a["from"] == area["name"]}
        role = stems(plain(design.role(area) or ""))
        for end in sorted(named_ends({"out": own}) | asked):
            if stems(end) and stems(end) <= role:
                report.fail(f"SHAPE/ROLE {spec['view']}: the role of {area['name']} names {end}, the far end of its own stub; say what the box adds")


def check_levels(report, design, specs, pictures, zoom):
    """`LEVEL/*`, `FLOW/*`, `LINK/PAIR`: a current design's view below L0 draws the children of the box it opens, and each child is reached."""
    parts, events = design.inventory.parts, flow_events(design)
    facts, notes = (design.dir / f"{design.name}.{kind}.yaml" for kind in ("facts", "notes"))
    nodes = yaml.safe_load(facts.read_text())["nodes"] if facts.exists() else []
    answers = {n["name"] for n in nodes if n.get("form") == "answer"}
    calls = {n["name"]: n["id"] for n in nodes if n.get("call")}
    cargo = ((yaml.safe_load(notes.read_text()) or {}).get("cargo") or {}) if notes.exists() else {}
    worded = lambda e: (lambda v: v.get("text") if isinstance(v, dict) else v)(cargo.get(f"channel:{e}")) or e
    said = " ".join(design.inventory.sections.get("Not drawn", []))
    chips, labels = set(), set()
    for spec in (s for s in specs if s["kind"] == "focus"):
        view, p = spec["view"], spec["picture"]
        tile, here = plain(p["tile"]).strip(), view.replace("-", " ", 1)
        caption = spec["caption"].split(" · ")
        top = caption[0] == "L0"        # L0 opens no box: its canvas is the system, and an external enters it
        if len(caption) > 1 and not top and tile.casefold() != plain(caption[1]).strip().casefold():
            report.fail(f"LEVEL/BOX {view}: the canvas is {tile}, the caption opens {plain(caption[1]).strip()}; a view's canvas is the box it opens")
        for item in p["in"] if not top else []:
            if "external" in item:
                report.fail(f"LEVEL/BOX {view}: {item['external']} is a box below L0; name it as the far end of a chip")
        names = {a["name"] for a in p["areas"]}
        for name in names:
            rows = [r for r in parts if plain(r.get("Part", "")).strip() == name]
            if rows and not any(plain(r.get("Owner", "")).strip() in ((tile,) if not top else ("", "—")) or r.get("Level", "").strip() == here for r in rows):
                report.fail(f"LEVEL/BOX {view}: {name} belongs to {plain(rows[0].get('Owner', ''))}, not to the canvas {tile}; draw it in its owner's view")
        for row in parts:
            name = plain(row.get("Part", "")).strip()
            if plain(row.get("Owner", "")).strip() == tile and row.get("Kind", "").strip() not in STORE_KINDS and name not in names \
                    and name not in plain(p.get("folded", "")) \
                    and row.get("Level", "").strip() in ("L0", here):
                report.fail(f"LEVEL/WHOLE {view}: {name} is a child of {tile}, and the view neither draws it nor names it in its fold row")
        stubs = Counter(name for o in p["out"] for name in o.get("from", []) if not o.get("read") and not ("hand" in o and p.get("layout") == "steps" and name == p["areas"][-1]["name"]))
        picture = pictures.get(view)
        for what, n, cap in (("boxes", len(names), SPAN_BOXES), ("chips", len(picture.chips) if picture else 0, MAX_CHIPS),
                             *((f"stubs on {name}", k, SPAN_STUBS) for name, k in stubs.items())):
            if n > cap:
                report.fail(f"LEVEL/SPAN {view}: {n} {what}, at most {cap}; fold a subtree into its own view, a shared base into the fold row, or a re-entry into the view above")
        module = any(plain(r.get("Part", "")).strip() == tile and r.get("Kind", "").strip() == "module" for r in parts)
        if (p["flow"] or p["out"]) and not module:          # a module view's canvas imports each of its boxes
            reached = {f["to"] for f in p["flow"] if not f.get("feedback")} | {a["name"] for a in p["areas"] if a.get("note")}
            reached |= {name for i in p["in"] for name in ([i["to"]] if isinstance(i.get("to"), str) else list(i.get("to", {})))}
            for name in sorted(names - reached):
                report.fail(f"FLOW/ENTRY {view}: nothing starts {name}; draw the flow or the entry into it, or name its caller in its note")
        parent = zoom.up.get(view, (None, None))[1]
        siblings = {a["name"] for a in parent["picture"].get("areas", [])} if parent else set()
        for item in p["in"] + p["out"]:
            for name in item.get("hand", "").split(", ") if "hand" in item else []:
                if name not in siblings:
                    report.fail(f"FLOW/HANDOVER {view}: the hand-over names {name}, which {parent['view'] if parent else 'no parent view'} does not draw as a box")
        for item in p["in"]:
            for chip in item.get("queues", []) + ([item["queue"]] if "queue" in item else []):
                chips.add(chip)
                if chip in answers:
                    report.fail(f"LINK/PAIR {view}: {chip} is an answer, drawn as an input; draw it as the `answer` of its request's stub")
        for out in (o for o in p["out"] if "queue" in o and nodes):
            if out["queue"] in calls and not out.get("answer"):
                report.fail(f"LINK/PAIR {view}: {out['queue']} is a call and draws no reply; word cargo.reply:{calls[out['queue']]} in the notes")
            elif out["queue"] not in calls and out.get("answer"):
                report.fail(f"LINK/PAIR {view}: {out['queue']} is a one-way send and draws a reply; drop its `answer`")
        labels |= {f["label"] for f in p["flow"] if f.get("label")} | {o["carries"] for o in p["out"] if "hand" in o and o.get("carries")}
    for spec in specs:
        check_carry(report, spec, zoom)
    for event in events:
        if event not in chips and worded(event) not in labels and not any(event in label.split(", ") for label in labels) and f"`{event}`" not in said:
            report.fail(f"FLOW/LOOP the event {event} is no chip, no label and not under `Not drawn`; a reader cannot see what it moves")


def named_ends(picture):
    """The names a view gives as the far end of a line: after an arrow in a far line or a cargo, a hand-over, an external."""
    ends = {plain(text.split(arrow)[-1]).strip() for item in walk(picture) for key in ("far", "carries", "answer")
            for arrow in ("→", "←") if isinstance(text := item.get(key), str) and arrow in text}
    ends |= {plain(name).strip() for item in walk(picture) if isinstance(item.get("hand"), str) for name in item["hand"].split(", ")}
    return ends | {plain(item["external"]).strip() for item in walk(picture) if isinstance(item.get("external"), str)}


def check_carry(report, spec, zoom):
    """`LEVEL/CARRY`: every L0 line of the box a view opens has its other end named in that view."""
    if spec["view"] not in zoom.up:
        return
    box, parent = zoom.up[spec["view"]]
    if not parent["caption"].startswith("L0"):
        return
    p = parent["picture"]
    if parent["kind"] == "system":
        pairs = [(e["from"], e["to"]) for e in p["edges"]]
    else:
        pairs = [(f["from"], f["to"]) for f in p.get("flow", []) if "to" in f] + [(i["external"], i["to"]) for i in p["in"] if "external" in i]
    named = named_ends(spec["picture"])
    if spec["kind"] == "pipeline" or spec.get("folders"):          # a pipeline, or any view of a folder component, never draws who runs it
        pairs = [(a, b) for a, b in pairs if plain(a).strip() == plain(box).strip()]
        named |= {plain(n["name"]).strip() for n in spec["picture"].get("nodes", [])}
    others = {plain(b if plain(a).strip() == plain(box).strip() else a).strip() for a, b in pairs if plain(box).strip() in (plain(a).strip(), plain(b).strip())}
    for name in sorted(others - named):
        report.fail(f"LEVEL/CARRY {spec['view']}: L0 joins {plain(box).strip()} and {name}, and this view names {name} at no line's end; "
                    f"draw the line, from the canvas's edge when every box shares it")


def check_labels(report, design, spec, drawing):
    """`SHAPE/ROLE` and `LINK/CARRIES`: every box says what it does, every queue says what it carries."""
    view, requests = spec["view"], flow_events(design)
    for kind, name, value in drawing.audit():
        count = len(words(plain(value or "")))
        if kind == "cargo" and not value and name.split(" into ")[0] in requests:
            continue
        if kind == "role" and not value:
            report.fail(f"SHAPE/ROLE {view}: {name} has no role; write the `Role` of its Parts row, or `role:` in the spec when it has no row")
        elif kind == "role" and count > ROLE_WORDS:
            report.fail(f"SHAPE/ROLE {view}: the role of {name} has {count} words, at most {ROLE_WORDS}: {value!r}")
        elif kind == "role" and stems(plain(value)) <= stems(plain(name)):
            report.fail(f"TEXT/NO_ECHO {view}: the role {value!r} only restates the name {name}")
        elif kind == "cargo" and not value:
            report.fail(f"LINK/CARRIES {view}: {name} says nothing about what moves; write `carries:` on the edge, or `Carries` in its Interfaces row")
        elif kind == "cargo" and count > CARGO_WORDS:
            report.fail(f"LINK/CARRIES {view}: {name} carries {count} words, at most {CARGO_WORDS}: {value!r}")
    for item in walk(spec["picture"]):
        recorded = design.inventory.part_role(item["name"]) if design.inventory and isinstance(item.get("name"), str) else None
        if recorded and item.get("role") and item["role"] != recorded:
            report.fail(f"TEXT/ONCE {view}: {item['name']} has the role {recorded!r} in the inventory and {item['role']!r} in the spec; a part has one role")


def check_view(report, design, spec, picture):
    """What needs both the spec and its finished picture."""
    view = spec["view"]
    drawn = [plain(r.text) for r in picture.runs]
    lines = stems(plain(lines_text(spec["lines"])))
    for run in picture.runs:
        if "note" in run.classes and len(words(run.text)) >= 4 and stems(run.text) <= lines:
            report.fail(f"TEXT/NO_ECHO {view}: the note {run.text!r} restates the layer's lines")
    if spec["kind"] == "system":
        edges = spec["picture"]["edges"]
        pairs = Counter((e["from"], e["to"], e.get("queue") or e.get("link", "msg")) for e in edges)
        for (source, target, via), n in pairs.items():
            if n > 1:
                report.fail(f"ROUTE/ONE_PER_PAIR {view}: {n} lines {source} → {target} over {via}")
        told = {e["to"] for e in edges if e.get("queue")}
        externals = {n["name"] for n in spec["picture"]["nodes"] if n["kind"] == "external"}
        for e in edges:
            if e.get("link") == "ref" and e["to"] not in told and e["to"] not in externals:
                report.fail(f"LINK/TRIGGER {view}: {e['to']} reads {e['from']}, and no queue message delivers the reference")
        check_system(report, design, spec)


def check_system(report, design, spec):
    """`SYSTEM/BOX`, `SYSTEM/GUARD`; in a current design also `SYSTEM/BOUNDARY` and `LINK/PAIR`."""
    view, nodes, edges = spec["view"], spec["picture"]["nodes"], spec["picture"]["edges"]
    inventory = design.inventory
    rows = {name: inventory.by_id.get(plain(name)) for name in (n["name"] for n in nodes)} if inventory else {}
    components = [n for n in nodes if n["kind"] != "tcache"]
    stores = [n for n in nodes if n["kind"] == "tcache"]
    kind = lambda n: plain(rows[n["name"]].get("Kind", "")).strip() if rows.get(n["name"]) else None
    tiles = [n for n in components if n["kind"] == "tile"]
    labels = {n.get("label") for n in tiles} - {None}
    for n in tiles if len(labels) > 1 else []:
        if not n.get("label"):
            report.fail(f"SYSTEM/GUARD {view}: {n['name']} has no kind label, and the system mixes {', '.join(sorted(labels))}; who runs it must read from its box")
    by_kind = {}
    for n in tiles:
        by_kind.setdefault(kind(n), set()).add(n.get("label"))
    for k, found in by_kind.items():
        if k and len(found) > 1:
            report.fail(f"SYSTEM/GUARD {view}: the components of kind {k} carry the labels {', '.join(sorted(map(str, found)))}; one kind, one label")
    if not is_current(design.doc):
        return
    ends = {s["name"]: (tuple(e["from"] for e in edges if e["to"] == s["name"] and e.get("link") == "write"),
                        frozenset(e["to"] for e in edges if e["from"] == s["name"] and e.get("link") == "ref")) for s in stores}
    for key, n in Counter(ends.values()).items():
        if n > 1:
            report.fail(f"SYSTEM/BOUNDARY {view}: {n} stores have the writer {', '.join(key[0])} and the same readers; one box holds them")
    for pair, n in Counter(frozenset((e["from"], e["to"])) for e in edges if e.get("link", "msg") == "msg").items():
        if n > 1:
            report.fail(f"LINK/PAIR {view}: {n} lines join {' and '.join(sorted(pair))}; draw one line, with the answer as `back`")


def check_design(report, design, png=True):
    if not design.doc:
        report.fail(f"DOC/SECTION no {design.doc_spec_path.name}: it holds the title, the goals and the view order")
        return
    report.generated = is_current(design.doc) or design.design_path.exists()
    errors = doc_errors(design.doc, design.doc_spec_path.name)
    specs = []
    for view in design.doc.get("views", []) if not errors else []:
        path = design.spec_path(view)
        if not path.exists():
            errors.append(f"{path.name}: missing; {design.doc_spec_path.name} lists the view {view}")
            continue
        spec = yaml.safe_load(path.read_text())
        errors += [f"{path.name}: {e}" for e in spec_errors(spec)]
        if spec.get("view") != view:
            errors.append(f"{path.name}: `view` is {spec.get('view')!r}, the file name says {view!r}")
        specs.append(spec)
    for error in errors:
        report.fail(f"SCHEMA {error}")
    if errors:
        return

    pictures, svgs, zoom = {}, [], Zoom(specs)
    for spec in specs:
        view, path = spec["view"], design.image(spec["view"])
        if not path.exists():
            report.fail(f"DOC/STANDALONE_SVG {path.name} is missing; run `design-drafter build`")
            continue
        try:
            drawing = make_view(spec, design)
            if drawing.draw() != path.read_text():
                report.fail(f"DOC/STANDALONE_SVG {path.name} differs from its spec; it is generated, so edit the spec and run `design-drafter build`")
            pictures[view] = check_picture(report, path)
            for line in drawing.trace():
                report.line(f"  trace: {line}")
            check_view(report, design, spec, pictures[view])
            check_kinds(report, spec, design)
            check_apart(report, spec, design)
            check_stub_roles(report, spec, design)
            check_labels(report, design, spec, drawing)
            check_parts(report, design, spec, drawing, zoom)
            svgs.append((view, path))
        except Refusal as refusal:
            report.fail(str(refusal))
    seen = {}
    for view, picture in pictures.items():
        for run in picture.runs:
            if {"note", "lbl"} & set(run.classes) and len(words(run.text)) >= 3 and not run.text.startswith("not drawn: "):
                if run.text in seen and seen[run.text] != view:
                    report.fail(f"TEXT/ONCE {run.text!r} is drawn in {seen[run.text]} and in {view}; explain it once")
                seen.setdefault(run.text, view)
    check_doc(report, design, specs, pictures)
    if design.design_path.exists():
        check_layers(report, design)
    if design.inventory and is_current(design.doc) and not is_drift(design.doc):
        check_levels(report, design, specs, pictures, zoom)
    if design.inventory:
        check_inventory(report, design, specs, pictures)
        check_bump(report, design)
    else:
        report.fail(f"INV/SOURCE no {design.name}.design.md: every view is drawn from the inventory")
    if not design.doc_path.exists():
        report.fail(f"DOC/VERSION {design.doc_path.name} is missing; run `design-drafter build`")
    else:
        for cited in dict.fromkeys(re.findall(RULE_ID, design.doc_path.read_text())):
            report.fail(f"TEXT/NO_RULE_ID the doc cites {cited}; a rule ID tells its reader nothing, so say what the rule does in plain words")

    read, now = design.lock(), design.reader_hashes()
    stale = ["the doc head" if key == "_doc" else key for key in now if read.get(key) != now[key]]
    if is_drift(design.doc):
        report.line("reader: none; a drift doc's views are the current design's (`DRIFT/VIEWS`)")
    elif stale:
        report.unread = True
        report.line(f"READER NOT RUN for {', '.join(stale)}: start the newcomer reader (`READ/NEWCOMER`), fix what it gets wrong, then `design-drafter explained {design.name}`")
    else:
        report.line("reader: the newcomer read is recorded, and nothing a reader sees has changed since")
    if png and svgs:
        check_previews(report, svgs, design.png_dir)


def check_previews(report, svgs, out_dir):
    if not chrome():
        report.line("png: no Chrome found; preview each view with html_preview in light, dark and at width 430")
        return
    for name, fails in previews(svgs, out_dir).items():
        for fail in fails:
            report.fail(fail)
    report.line(f"png: {out_dir}/<view>.{{light,dark,430}}.png for {', '.join(name for name, _ in svgs)}")
