"""Shared drawing core: one stylesheet, one set of markers, text metrics, and the three z-layers of a view."""
import json
import math
import os
import re
import tempfile
from html import escape
from pathlib import Path

WIDTH = 830
MAX_WIDTH = 920           # `LAYOUT/VIEWBOX`: a focus view grows to this for its stubs' text
MAX_RUNS, MAX_WORDS, MAX_CHIPS = 50, 100, 10       # `BUDGET/TEXT`, `BUDGET/BOXES`
MARKS = {"kind", "tag"}         # `GUARD/KIND`: a kind label or a "checked by" tag is a mark read at a glance, so no word of `BUDGET/TEXT`
# Advance widths per 1000 em, taken once from Noto Sans, Noto Sans Bold and DejaVu Sans Mono.
METRICS = json.loads((Path(__file__).with_name("metrics.json")).read_text())

LIGHT = ("--background: #ffffff; --foreground: #1f2328; --card: #f6f8fa; --border: #d0d7de; --muted-foreground: #656d76; "
         "--secondary: #eaeef2; --secondary-foreground: #1f2328; --chart-1: #0969da; --chart-2: #1a7f37; --warning: #bc4c00; --destructive: #cf222e;")
DARK = ("--background: #0d1117; --foreground: #e6edf3; --card: #161b22; --border: #30363d; --muted-foreground: #8d96a0; "
        "--secondary: #21262d; --secondary-foreground: #e6edf3; --chart-1: #4493f8; --chart-2: #3fb950; --warning: #f0883e; --destructive: #f85149;")
HEAD = (f"svg {{ --font-sans: ui-sans-serif, system-ui, sans-serif; --font-mono: ui-monospace, SFMono-Regular, Menlo, monospace; "
        f"--radius: 6px; {LIGHT} background: var(--background); }}\n"
        f"@media (prefers-color-scheme: dark) {{ svg {{ {DARK} }} }}\n"
        "svg.design-drafter { width: 100%; height: auto; display: block; font-family: var(--font-sans); }")

# Feedback lines keep a rule of their own, so a view without one keeps its stylesheet byte for byte.
FEEDBACK = ("fb", "fbP")
WRITE_JOIN = ("wrJ", "wrJP")      # a second writer's line into a write trunk (`ROUTE/ENDS`); its own rule for the same reason
ANSWERED = ("duo", "duoP")       # `LINK/ANSWERED`: the answer comes back on the request's line, so it has a head at each end; own rules too
EXIT = ("exit", "exitP")         # a flag that ends a program's run after a step: a dashed tick with no head; own rules too
LINES = ("msg", "msgP", "join", "joinP", "wr", "wrP", "ref", "refP", "tr", "trP", "trD", "joinD", "inst")
RULES = [
    (("tile",), "fill: var(--card); stroke: var(--muted-foreground); stroke-width: 1.4;"),
    (("tileP",), "fill: var(--card); stroke: var(--warning); stroke-width: 1.4;"),
    (("ext",), "fill: none; stroke: var(--muted-foreground); stroke-dasharray: 3 3;"),
    (("extP",), "fill: none; stroke: var(--warning); stroke-dasharray: 3 3;"),
    (("ring",), "fill: color-mix(in srgb, var(--chart-1) 15%, var(--card)); stroke: var(--chart-1); stroke-width: 1.3;"),
    (("ringP",), "fill: color-mix(in srgb, var(--warning) 13%, var(--card)); stroke: var(--warning); stroke-width: 1.3;"),
    (("area",), "fill: none; stroke: var(--muted-foreground); stroke-width: 1; stroke-opacity: .55;"),
    (("areaP",), "fill: color-mix(in srgb, var(--warning) 7%, transparent); stroke: var(--warning); stroke-width: 1.2;"),
    (("areaC",), "fill: none; stroke: var(--warning); stroke-width: 1.2; stroke-dasharray: 5 3;"),
    (("st",), "fill: var(--secondary); stroke: var(--muted-foreground); stroke-width: 1;"),
    (("stP",), "fill: var(--secondary); stroke: var(--warning); stroke-width: 1.2;"),
    (("pause",), "fill: var(--muted-foreground);"),
    (("swP",), "fill: none; stroke: var(--warning); stroke-width: 1.2;"),
    (("bar",), "fill: var(--muted-foreground);"),
    (("barP",), "fill: var(--warning);"),
    (("name",), "fill: var(--foreground); font-size: 13px; font-weight: 600;"),
    (("kind",), "fill: var(--muted-foreground); font-size: 9px; font-weight: 600; letter-spacing: .08em;"),
    (("stn",), "fill: var(--foreground); font-size: 11px; font-weight: 600;"),
    (("row", "note", "far", "role", "cargo"), "fill: var(--muted-foreground); font-size: 10px;"),
    (("tag",), "font-style: italic;"),
    (("lbl",), "fill: var(--muted-foreground); font-size: 10px; paint-order: stroke; stroke-width: 5px; stroke-linejoin: round;"),
    (("onCard",), "stroke: var(--card);"),
    (("onArea",), "stroke: color-mix(in srgb, var(--warning) 7%, var(--card));"),
    (("onBg",), "stroke: var(--background);"),
    (("chip",), "fill: var(--background); stroke: var(--muted-foreground); stroke-width: 1;"),
    (("chipP",), "stroke: var(--warning);"),
    (("chipt",), "fill: var(--foreground); font-family: var(--font-mono); font-size: 10px;"),
    (LINES, "fill: none; stroke-linejoin: round;"),
    (("msg",), "stroke: var(--foreground); stroke-width: 1.3; marker-end: url(#m);"),
    (("msgP",), "stroke: var(--warning); stroke-width: 1.3; marker-end: url(#p);"),
    (("join",), "stroke: var(--foreground); stroke-width: 1.3;"),
    (("joinP",), "stroke: var(--warning); stroke-width: 1.3;"),
    (("wr",), "stroke: var(--chart-2); stroke-width: 2.2; marker-end: url(#w);"),
    (("wrP",), "stroke: var(--warning); stroke-width: 2.2; marker-end: url(#p);"),
    (WRITE_JOIN, "fill: none; stroke-linejoin: round; stroke-width: 2.2;"),
    (("wrJ",), "stroke: var(--chart-2);"),
    (("wrJP",), "stroke: var(--warning);"),
    (("ref",), "stroke: var(--chart-1); stroke-width: 1.6; stroke-dasharray: 2 3; marker-end: url(#r);"),
    (("refP",), "stroke: var(--warning); stroke-width: 1.6; stroke-dasharray: 2 3; marker-end: url(#p);"),
    (("tr",), "stroke: var(--muted-foreground); stroke-width: 1; marker-end: url(#g);"),
    (("trP",), "stroke: var(--warning); stroke-width: 1.3; marker-end: url(#p);"),
    (("trD",), "stroke: var(--destructive); stroke-width: 1.2; stroke-dasharray: 4 3; marker-end: url(#d);"),
    (("joinD",), "stroke: var(--destructive); stroke-width: 1.2; stroke-dasharray: 4 3;"),
    (("inst",), "stroke: var(--muted-foreground); stroke-width: 1.2; stroke-dasharray: 2 3;"),
    (FEEDBACK, "fill: none; stroke-linejoin: round; stroke-width: 1.3; stroke-dasharray: 6 4;"),
    (("fb",), "stroke: var(--foreground); marker-end: url(#m);"),
    (("fbP",), "stroke: var(--warning); marker-end: url(#p);"),
    (ANSWERED, "fill: none; stroke-linejoin: round; stroke-width: 1.3;"),
    (("duo",), "stroke: var(--foreground); marker-start: url(#b); marker-end: url(#b);"),
    (("duoP",), "stroke: var(--warning); marker-start: url(#q); marker-end: url(#q);"),
    (("dot",), "fill: var(--foreground);"),
    (("dotP",), "fill: var(--warning);"),
    (("dotM",), "fill: var(--muted-foreground);"),
    (("dotR",), "fill: var(--chart-1);"),
    (("dotW",), "fill: var(--chart-2);"),
    (("dotD",), "fill: var(--destructive);"),
    (("mono",), "font-family: var(--font-mono);"),
    (("end",), "fill: var(--foreground);"),
    (EXIT, "fill: none; stroke-width: 1.2; stroke-dasharray: 4 3;"),
    (("exit",), "stroke: var(--muted-foreground);"),
    (("exitP",), "stroke: var(--warning);"),
]
SWATCH_LINES = LINES + FEEDBACK + ANSWERED + EXIT
# marker id -> (size, colour token, the line classes that end in it)
MARKERS = {
    "m": (7, "foreground", ("msg", "fb")), "g": (6, "muted-foreground", ("tr",)), "p": (6, "warning", ("msgP", "wrP", "refP", "trP", "fbP")),
    "w": (6, "chart-2", ("wr",)), "r": (6, "chart-1", ("ref",)), "d": (6, "destructive", ("trD",)),
    "b": (7, "foreground", ("duo",)), "q": (6, "warning", ("duoP",)),
}
# text class -> (metrics face, px, letter-spacing em)
FONT = {
    "name": ("bold", 13, 0), "stn": ("bold", 11, 0), "kind": ("bold", 9, 0.08), "chipt": ("mono", 10, 0),
    "note": ("sans", 10, 0), "far": ("sans", 10, 0), "lbl": ("sans", 10, 0), "row": ("sans", 10, 0),
    "role": ("sans", 10, 0), "cargo": ("sans", 10, 0),
}
WORDING = ("note", "lbl", "far", "role", "cargo")     # what a skeleton leaves out, the legend excepted
PROPOSED = "orange = proposed"       # the legend's last entry: colour is the one code for "proposed", on any shape or line
NOT_AGREED = "orange = not agreed"   # in a drift doc orange marks what is built and not agreed (`DRIFT/ORANGE`)
PAUSE_W = 11                         # room the pause mark takes at the left of a wait chip
FAR_SWATCH = "→ ←"                   # `LEVEL/STUBS`: the arrows that start a far end
SIDES = "→ above: sent, ← below: received"      # `LINK/PAIR`: the key's words for a stub's two sides
LEGEND_ROW = 20                      # the pitch of the legend's rows


class Refusal(Exception):
    """A spec the renderer will not draw, named by the rule it breaks."""

    def __init__(self, rule, message):
        super().__init__(f"{rule}: {message}")
        self.rule = rule


def text_width(text, cls):
    """Width in px of `text` drawn in class `cls`; backticks switch to mono."""
    face, px, spacing = FONT[cls]
    units = 0
    for i, part in enumerate(text.split("`")):
        table = METRICS["mono" if i % 2 else face]
        units += sum(table.get(ch, 600) + spacing * 1000 for ch in part)
    return units * px / 1000


def even(x):
    return 2 * math.ceil(x / 2)


def num(v):
    return f"{round(v, 2):g}"


def markup(text, cls=""):
    """Backticks make mono spans; `cls` wraps every piece in one more class."""
    span = lambda part, classes: f'<tspan class="{classes}">{escape(part)}</tspan>' if classes else escape(part)
    return "".join(span(p, f"mono {cls}".strip() if i % 2 else cls) for i, p in enumerate(text.split("`")) if p or not cls)


def far_markup(text):
    """`LEVEL/STUBS`: from its arrow on, a far line names a box, so that part takes the foreground colour and stands out from the cargo."""
    at = min((i for i in (text.find("→"), text.find("←")) if i >= 0), default=-1)
    if at < 0 or text[:at].count("`") % 2:
        return markup(text)
    return (markup(text[:at]) if text[:at] else "") + markup(text[at:], "end")


def plain(text):
    return text.replace("`", "")


def chip_width(name):
    return even(text_width(name, "chipt") + 16 - 1)


def write_atomic(path, content):
    if not content.strip():
        raise Refusal("WRITE", f"refusing to write an empty {path}")
    fd, tmp = tempfile.mkstemp(dir=Path(path).parent, prefix=".design-drafter-")
    with os.fdopen(fd, "w") as f:
        f.write(content)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def words(text):
    return re.findall(r"[A-Za-z0-9_<>{}&']+", text)


class Svg:
    """Three z-layers: boxes, then lines, then chips and text, so label halos cover lines."""

    def __init__(self, skeleton=False, orange=PROPOSED, meanings=None):
        self.skeleton, self.orange, self.meanings = skeleton, orange, meanings or {}
        self.boxes, self.lines, self.top, self.legend = [], [], [], []
        self.runs = []          # the text outside the legend, as `BUDGET/TEXT` counts it
        self.kinds = set()      # the kind labels drawn, which the legend defines (`TEXT/LEGEND`)
        self.legend_extra = 0   # the height of the legend's rows below its first

    def rect(self, cls, x, y, w, h, rx, layer=None):
        (self.boxes if layer is None else layer).append(
            f'<rect class="{cls}" x="{num(x)}" y="{num(y)}" width="{num(w)}" height="{num(h)}" rx="{num(rx)}"/>')

    def text(self, cls, x, y, text, anchor=None, layer=None, structural=False):
        """`structural` text names a part, like a queue on a message, so a skeleton keeps it."""
        if self.skeleton and cls.split()[0] in WORDING and not structural:
            return
        if layer is not self.legend and not MARKS & set(cls.split()):
            self.runs.append(text)
        if layer is not self.legend and "kind" in cls.split():
            self.kinds.add(text.split(" · ")[0])
        a = f' text-anchor="{anchor}"' if anchor else ""
        content = far_markup(text) if cls.split()[0] == "far" else markup(text)
        (self.top if layer is None else layer).append(f'<text class="{cls}" x="{num(x)}" y="{num(y)}"{a}>{content}</text>')

    def path(self, cls, *points, layer=None):
        """Orthogonal polyline through `points`; emits only M, H and V."""
        (x, y), d = points[0], f"M{num(points[0][0])},{num(points[0][1])}"
        for nx, ny in points[1:]:
            assert nx == x or ny == y, f"diagonal segment {(x, y)} -> {(nx, ny)}"
            if nx != x:
                d += f" H{num(nx)}"
            if ny != y:
                d += f" V{num(ny)}"
            x, y = nx, ny
        (self.lines if layer is None else layer).append(f'<path class="{cls}" d="{d}"/>')

    def dot(self, cls, x, y, r=3, layer=None):
        (self.top if layer is None else layer).append(f'<circle class="{cls}" cx="{num(x)}" cy="{num(y)}" r="{num(r)}"/>')

    def chip(self, x, cy, name, proposed, centred=False):
        w = chip_width(name)
        x = x - w / 2 if centred else x
        self.rect("chip chipP" if proposed else "chip", x, cy - 8, w, 16, 8, layer=self.top)
        self.text("chipt", x + 8, cy + 3.5, name)
        return w

    def pause(self, x, cy, layer=None):
        """The mark of a wait (`FOCUS/WAITS`): two bars, never orange, so a wait reads as one without colour."""
        layer = self.top if layer is None else layer
        self.rect("pause", x, cy - 4.5, 2, 9, 0, layer=layer)
        self.rect("pause", x + 4, cy - 4.5, 2, 9, 0, layer=layer)

    def wait(self, x, cy, w, h, name, proposed):
        self.rect("stP" if proposed else "st", x, cy - h / 2, w, h, 8)
        self.pause(x + 9, cy)
        self.text("stn", x + 10 + PAUSE_W, cy + 4, name)

    def draw_legend(self, left, right, y, entries, any_proposed, owner=None):
        """`TEXT/LEGEND`: `entries` are (swatch, label), never orange; each kind label drawn follows with its meaning, on a new row when the row is full.

        The orange outline and line labelled "proposed" close the first row.

        A skeleton keeps it: the legend holds the codes, and a reader cannot explain a picture back without them.
        `owner` says who does every step in place of a kind label (`GUARD/KIND`), so like one it follows the codes and is not counted.
        """
        entries = entries + ([(None, owner)] if owner else [])
        mid, layer, x, top = y + 6.5, self.legend, left, y
        swatches = {
            "pair": lambda x: (self.rect("st", x, y, 14, 13, 4, layer=layer), self.rect("st", x + 17, y, 14, 13, 4, layer=layer)),
            "wait": lambda x: (self.rect("st", x, y, 22, 13, 5, layer=layer), self.pause(x + 8, mid, layer=layer)),
            "tcache": lambda x: self.rect("ring", x, y, 22, 13, 1.5, layer=layer),
            "stack": lambda x: (self.rect("tile", x + 6, y + 3, 16, 10, 3, layer=layer), self.rect("tile", x, y, 16, 10, 3, layer=layer)),
            "far": lambda x: self.text("note", x, y + 10.5, FAR_SWATCH, layer=layer, structural=True),
        }
        widths = {"pair": 31, "far": math.ceil(text_width(FAR_SWATCH, "note"))}
        for swatch, label in entries:
            need = (0 if swatch is None else widths.get(swatch, 26 if swatch in SWATCH_LINES else 22) + 6) + text_width(label, "note")
            if x > left and x + need > right:       # an entry that does not fit starts a new row
                x, y, mid = left, y + LEGEND_ROW, mid + LEGEND_ROW
                self.legend_extra += LEGEND_ROW
            if swatch is None:          # words alone, such as who does every step
                self.text("note", x, y + 10.5, label, layer=layer, structural=True)
                x += math.ceil(text_width(label, "note")) + 18
                continue
            if swatch in swatches:
                swatches[swatch](x)
            elif swatch in SWATCH_LINES:
                self.path(swatch, (x, mid), (x + 26, mid), layer=layer)
            else:
                assert not swatch.endswith("P"), f"a legend swatch is never orange: {swatch}"
                rx = {"chip": 6.5, "st": 5}.get(swatch.split()[0], 3)
                self.rect(swatch, x, y, 22, 13, rx, layer=layer)
            gap = widths.get(swatch, 26 if swatch in SWATCH_LINES else 22) + 6
            self.text("note", x + gap, y + 10.5, label, layer=layer, structural=True)
            x += gap + math.ceil(text_width(label, "note")) + 18
        self.draw_kind_meanings(left, right, y, x, layer)
        if any_proposed:
            tail_x = right - math.ceil(text_width(self.orange, "note"))
            if x - 18 > tail_x - 66:        # `TEXT/LEGEND` warns, never refuses: "proposed" takes a row of its own
                y = top + self.legend_extra + LEGEND_ROW
                mid, self.legend_extra = y + 6.5, self.legend_extra + LEGEND_ROW
            self.rect("swP", tail_x - 56, y, 16, 13, 4, layer=layer)
            self.path("msgP", (tail_x - 34, mid), (tail_x - 8, mid), layer=layer)
            self.text("note", right, y + 10.5, self.orange, anchor="end", layer=layer, structural=True)

    def draw_kind_meanings(self, left, right, y, x, layer):
        """`TEXT/LEGEND`: each kind label drawn, with its meaning, after the codes. They take a row of their own when they do not fit beside them."""
        entries = [(kind, f": {meaning}") for kind, meaning in self.meanings.items() if kind in self.kinds]
        widths = [math.ceil(text_width(kind, "kind") + text_width(text, "note")) for kind, text in entries]
        if entries and x + sum(widths) + 18 * (len(widths) - 1) > right:
            x = right + 1
        for (kind, text), width in zip(entries, widths):
            if x + width > right:
                x, y = left, y + LEGEND_ROW
                self.legend_extra += LEGEND_ROW
            self.text("kind", x, y + 10.5, kind, layer=layer)
            self.text("note", x + width - math.ceil(text_width(text, "note")), y + 10.5, text, layer=layer, structural=True)
            x += width + 18

    def document(self, width, height, aria, source):
        body = "\n  ".join(self.boxes + self.lines + self.top)
        legend = ("\n  <g class=\"legend\">\n    " + "\n    ".join(self.legend) + "\n  </g>") if self.legend else ""
        used = set(re.findall(r"[\w-]+", " ".join(re.findall(r'class="([^"]*)"', body + legend))))
        rules = "\n".join(f"{', '.join('.design-drafter .' + c for c in classes)} {{ {css} }}" for classes, css in RULES if used & set(classes))
        markers = "".join(
            f'<marker id="{name}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="{size}" markerHeight="{size}" '
            f'orient="{"auto-start-reverse" if set(classes) <= set(ANSWERED) else "auto"}">'
            f'<path d="M0,0L10,5L0,10z" fill="var(--{colour})"/></marker>'
            for name, (size, colour, classes) in MARKERS.items() if used & set(classes))
        height += self.legend_extra
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{num(width)}" height="{num(height)}" class="design-drafter" '
            f'viewBox="0 0 {num(width)} {num(height)}" role="img" aria-label="{escape(aria)}">'
            f"<style>{HEAD}\n{rules}</style><defs>{markers}</defs>\n"
            f"  <!-- generated by design-drafter from {source}; edit the spec, not this file -->\n"
            f"  {body}{legend}\n</svg>\n")
