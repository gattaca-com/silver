"""`dv check`: every rule tagged C in rules.md, as findings on the specs, the inventory and the finished SVGs."""
import json
import math
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

from .design import CARGO_WORDS, DOC_SCHEMA, ROLE_WORDS, STATUSES, lines_text, spec_errors, validate
from .kinds import make_view
from .svg import FONT, WIDTH, Refusal, num, plain, text_width

NS = "{http://www.w3.org/2000/svg}"
MAX_RUNS, MAX_WORDS, MAX_NOTES, NOTE_WORDS, LABEL_WORDS, MAX_BOXES, MAX_CHIPS = 50, 100, 3, 10, 4, 12, 10
MAX_SENTENCES, MAX_LINE_WORDS, MAX_AREA_WAITS = 3, 45, 5
MIN_PAIRS, MAX_PAIRS, MAX_PAIR_WORDS = 2, 4, 100
SENTENCE_WORDS, GOAL_SENTENCES = 25, (2, 4)
# `GOAL/GAIN`: words that promise a gain without saying how much.
VAGUE = r"\b(little|faster|slower|quicker|better|worse|improved?|efficient|scalable|at scale|significant(ly)?)\b"
# `GOAL/FIRST_USE`: acronyms the reader is expected to know, from the Ethereum specs and general engineering. Any other one is defined where it first appears.
KNOWN_ACRONYMS = {"EL", "CL", "SSZ", "KZG", "BLS", "XMSS", "PQ", "DA", "DAS", "PTC", "FFG", "LMD", "GHOST", "RANDAO", "ENR", "EIP", "MEV", "PBS", "VC",
                  "RPC", "HTTP", "API", "CPU", "P2P", "ID", "UTC", "OK", "TCP", "UDP", "QUIC", "TLS", "VM", "PR"}
SIZES = {13.0, 11.0, 10.0, 9.0}
DIRECTED = ("msg", "msgP", "wr", "wrP", "ref", "refP", "tr", "trP", "trD")
NEAR = 3


def words(text):
    return re.findall(r"[A-Za-z0-9_<>{}&']+", text)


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
        self.rects = [(float(r.get("x", 0)), float(r.get("y", 0)), float(r.get("width", 0)), float(r.get("height", 0)), r.get("class", ""))
                      for r in live("rect") if r.get("class")]
        self.runs = [Run(t) for t in live("text")]
        self.paths, self.curved = [], []
        for p in (p for p in live("path") if p.get("class")):
            segments = self.segments(p.get("d", ""))
            if segments is None:
                self.curved.append(p.get("d"))
            elif segments:
                self.paths.append((p.get("class", "").split()[0], segments))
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
        cap("BUDGET/TEXT words", sum(len(words(r.text)) for r in runs), MAX_WORDS)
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
        if self.width > WIDTH:
            fails.append(f"LAYOUT/VIEWBOX the canvas is {num(self.width)} wide, over {WIDTH}; shorten a name, a note or a label")
        for x, y, w, h, cls in self.rects:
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

    # ── SYSTEM/CALM ──────────────────────────────────────────────────────────────────────────────
    def calm(self):
        """The counts that say whether a system view is calm, and the findings when it is not."""
        lines = [Line(cls, segments) for cls, segments in self.paths]
        tiles = [b for b in self.leaves if b[4].split()[0] == "tile"]
        band = min(tiles, key=lambda b: b[1], default=None)
        ends = {i: [] for i in range(len(self.leaves))}
        for line in lines:
            for point, way in ((line.start, "out"), (line.end, "in" if line.directed else "out")):
                for i, box in enumerate(self.leaves):
                    side = side_of(box, point)
                    if side:
                        ends[i].append((side, way))
                        line.touches_band |= box is band
                        line.sides[point is line.end] = side
        mixed = sum(1 for sides in ends.values() for side in {s for s, _ in sides} if {w for s, w in sides if s == side} == {"in", "out"})
        parallel = parallel_runs(lines)
        bent = sum(1 for line in lines if line.bends >= 2)
        # The way back leaves a reader on the right and comes down into the writer's top: its loop over the picture is no detour.
        way_back = lambda line: line.bends == 3 and line.sides == ["right", "top"]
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
    with tempfile.TemporaryDirectory(prefix="dv-chrome-") as profile:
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
        self.findings, self.unread = 0, False

    def line(self, text):
        print(text)

    def fail(self, text):
        self.findings += 1
        print("  FAIL", text)

    def close(self):
        """Exit 0 means the mechanical rules hold. `READER NOT RUN` rides on the last line: the doc is not ready to show."""
        verdict = f"{self.findings} findings" if self.findings else "ok"
        print(f"dv check: {verdict}{', READER NOT RUN' if self.unread else ''}")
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
    for pr in inventory.prs:
        shown = [v.strip() for v in next((cell for key, cell in pr.items() if key.lower().startswith("views")), "").split(",") if v.strip()]
        if not shown or set(shown) - views:
            report.fail(f"INV/COVERAGE PR {next(iter(pr.values()))} lists {shown or 'no view'}; it needs at least one of {sorted(views)}")

    drawn = {view: [plain(r.text) for r in picture.runs] for view, picture in pictures.items()}
    boxes = {view: [plain(r.text) for r in picture.runs if "name" in r.classes] for view, picture in pictures.items()}
    written = {spec["view"]: plain(lines_text(spec["lines"]) + " " + spec.get("code", ""))
               for spec in specs}
    homes = Counter()
    for name, part in inventory.by_id.items():
        in_picture = [view for view, runs in drawn.items() if any(name in run for run in runs)]
        in_text = [view for view, text in written.items() if name in text]
        homes["picture" if in_picture else "lines" if in_text else "nowhere"] += 1
        if not in_picture and not in_text:
            report.fail(f"INV/HOME {name} has an Id but appears in no view; draw it, name it in a line, or set its Id to —")
        if part.get("Status") == "removed" and any(name in boxes[view] for view in boxes):
            report.fail(f"INV/STATUS {name} is removed, so it is not drawn as a box; name it in the Problem or Decision line")
    record = len(inventory.parts) - len(inventory.by_id)
    report.line(f"  homes: {homes['picture']} in a picture, {homes['lines']} in lines, {record} on record only")
    recorded = plain(inventory.text)
    for view, picture in pictures.items():
        for run in picture.runs:
            if {"name", "chipt"} & set(run.classes) and plain(run.text) not in recorded:
                report.fail(f"INV/HOME {run.text!r} is drawn in {view}, but the inventory does not record it")
    for spec in specs:
        for item in walk(spec["picture"]):
            status = inventory.part_status(item["name"]) if isinstance(item.get("name"), str) else None
            if status and "status" in item and item["status"] != status:
                report.fail(f"INV/STATUS {spec['view']}: {item['name']} is drawn {item['status']}, the inventory says {status}")
    kinds = {part.get("Kind") for part in inventory.parts if part.get("Status") == "proposed"}
    if kinds & {"state", "event"} and not any(spec["kind"] == "focus" for spec in specs):
        report.fail("BUDGET/TWO_VIEWS a proposed state or event needs an L1 focus view of the tile that owns it")
    for row in inventory.versions:
        if "TODO" in " ".join(row.values()):
            report.fail(f"DOC/VERSION the Versions row v{row.get('v')} is a stub: say what changed and why")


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

    for number, goal in enumerate(doc["goals"], 1):
        if len(goal["title"].split()) > 2:
            report.fail(f"GOAL/TITLE {goal['title']!r}: a goal's title is its direction in one or two words")
        parts = split_sentences(goal["text"])
        if not GOAL_SENTENCES[0] <= len(parts) <= GOAL_SENTENCES[1]:
            report.fail(f"GOAL/FLOW Goal {number} has {len(parts)} sentences; write {GOAL_SENTENCES[0]} to {GOAL_SENTENCES[1]}, one per step")
        prose(f"Goal {number}", goal["text"])
        last = plain(parts[-1])
        vague = re.search(VAGUE, last, re.I)
        if vague and not re.search(r"\d", last):
            report.fail(f"GOAL/GAIN Goal {number} ends on {vague.group(0)!r} with no number; say how much, or what someone can observe")
        elif not re.search(r"\d", last) and goal.get("gain") != "effect":
            report.fail(f"GOAL/GAIN Goal {number}: its last sentence has no number; give one with its unit, or mark the goal `gain: effect` when it ends on something a person can observe")
    if len(specs) < 2:
        report.fail("BUDGET/TWO_VIEWS a full design has at least two views")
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
                if sentences(text) > 1:
                    report.fail(f"LEVEL/DECISION {view}: pair {i}: the {key} holds {sentences(text)} sentences; split the pair")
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


def check_labels(report, design, spec, drawing):
    """`SHAPE/ROLE` and `LINK/CARRIES`: every box says what it does, every queue says what it carries."""
    view = spec["view"]
    for kind, name, value in drawing.audit():
        count = len(words(plain(value or "")))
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
        for e in edges:
            if e.get("link") == "ref" and e["to"] not in told:
                report.fail(f"LINK/TRIGGER {view}: {e['to']} reads {e['from']}, and no queue message delivers the reference")


def check_design(report, design, png=True):
    errors = []
    if not design.doc:
        report.fail(f"DOC/SECTION no {design.doc_spec_path.name}: it holds the title, the goals and the view order")
        return
    validate(design.doc, DOC_SCHEMA, design.doc_spec_path.name, errors)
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

    pictures, svgs = {}, []
    for spec in specs:
        view, path = spec["view"], design.image(spec["view"])
        if not path.exists():
            report.fail(f"DOC/STANDALONE_SVG {path.name} is missing; run `dv build`")
            continue
        try:
            drawing = make_view(spec, design)
            if drawing.draw() != path.read_text():
                report.fail(f"DOC/STANDALONE_SVG {path.name} differs from its spec; it is generated, so edit the spec and run `dv build`")
            pictures[view] = check_picture(report, path)
            for line in drawing.trace():
                report.line(f"  trace: {line}")
            check_view(report, design, spec, pictures[view])
            check_labels(report, design, spec, drawing)
            svgs.append((view, path))
        except Refusal as refusal:
            report.fail(str(refusal))
    seen = {}
    for view, picture in pictures.items():
        for run in picture.runs:
            if {"note", "lbl"} & set(run.classes) and len(words(run.text)) >= 3:
                if run.text in seen and seen[run.text] != view:
                    report.fail(f"TEXT/ONCE {run.text!r} is drawn in {seen[run.text]} and in {view}; explain it once")
                seen.setdefault(run.text, view)
    check_doc(report, design, specs, pictures)
    if design.inventory:
        check_inventory(report, design, specs, pictures)
    else:
        report.fail(f"INV/SOURCE no {design.name}.design.md: every view is drawn from the inventory")
    if not design.doc_path.exists():
        report.fail(f"DOC/VERSION {design.doc_path.name} is missing; run `dv build`")

    read, now = yaml.safe_load(design.lock_path.read_text()) if design.lock_path.exists() else {}, design.reader_hashes()
    stale = ["the doc head" if key == "_doc" else key for key in now if read.get(key) != now[key]]
    if stale:
        report.unread = True
        report.line(f"READER NOT RUN for {', '.join(stale)}: start the newcomer reader (`READ/NEWCOMER`), fix what it gets wrong, then `dv explained {design.name}`")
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
