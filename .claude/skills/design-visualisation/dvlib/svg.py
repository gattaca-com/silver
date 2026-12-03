"""Shared drawing core: one stylesheet, one set of markers, text metrics, and the three z-layers of a view."""
import json
import math
import os
import re
import tempfile
from html import escape
from pathlib import Path

WIDTH = 830
# Advance widths per 1000 em, taken once from Noto Sans, Noto Sans Bold and DejaVu Sans Mono.
METRICS = json.loads((Path(__file__).with_name("metrics.json")).read_text())

LIGHT = ("--background: #ffffff; --foreground: #1f2328; --card: #f6f8fa; --border: #d0d7de; --muted-foreground: #656d76; "
         "--secondary: #eaeef2; --secondary-foreground: #1f2328; --chart-1: #0969da; --chart-2: #1a7f37; --warning: #bc4c00; --destructive: #cf222e;")
DARK = ("--background: #0d1117; --foreground: #e6edf3; --card: #161b22; --border: #30363d; --muted-foreground: #8d96a0; "
        "--secondary: #21262d; --secondary-foreground: #e6edf3; --chart-1: #4493f8; --chart-2: #3fb950; --warning: #f0883e; --destructive: #f85149;")
HEAD = (f"svg {{ --font-sans: ui-sans-serif, system-ui, sans-serif; --font-mono: ui-monospace, SFMono-Regular, Menlo, monospace; "
        f"--radius: 6px; {LIGHT} background: var(--background); }}\n"
        f"@media (prefers-color-scheme: dark) {{ svg {{ {DARK} }} }}\n"
        "svg.dv { width: 100%; height: auto; display: block; font-family: var(--font-sans); }")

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
    (("ref",), "stroke: var(--chart-1); stroke-width: 1.6; stroke-dasharray: 2 3; marker-end: url(#r);"),
    (("refP",), "stroke: var(--warning); stroke-width: 1.6; stroke-dasharray: 2 3; marker-end: url(#p);"),
    (("tr",), "stroke: var(--muted-foreground); stroke-width: 1; marker-end: url(#g);"),
    (("trP",), "stroke: var(--warning); stroke-width: 1.3; marker-end: url(#p);"),
    (("trD",), "stroke: var(--destructive); stroke-width: 1.2; stroke-dasharray: 4 3; marker-end: url(#d);"),
    (("joinD",), "stroke: var(--destructive); stroke-width: 1.2; stroke-dasharray: 4 3;"),
    (("inst",), "stroke: var(--muted-foreground); stroke-width: 1.2; stroke-dasharray: 2 3;"),
    (("dot",), "fill: var(--foreground);"),
    (("dotP",), "fill: var(--warning);"),
    (("dotM",), "fill: var(--muted-foreground);"),
    (("dotR",), "fill: var(--chart-1);"),
    (("dotD",), "fill: var(--destructive);"),
    (("mono",), "font-family: var(--font-mono);"),
]
# marker id -> (size, colour token, the line classes that end in it)
MARKERS = {
    "m": (7, "foreground", ("msg",)), "g": (6, "muted-foreground", ("tr",)), "p": (6, "warning", ("msgP", "wrP", "refP", "trP")),
    "w": (6, "chart-2", ("wr",)), "r": (6, "chart-1", ("ref",)), "d": (6, "destructive", ("trD",)),
}
# text class -> (metrics face, px, letter-spacing em)
FONT = {
    "name": ("bold", 13, 0), "stn": ("bold", 11, 0), "kind": ("bold", 9, 0.08), "chipt": ("mono", 10, 0),
    "note": ("sans", 10, 0), "far": ("sans", 10, 0), "lbl": ("sans", 10, 0), "row": ("sans", 10, 0),
    "role": ("sans", 10, 0), "cargo": ("sans", 10, 0),
}
WORDING = ("note", "lbl", "far", "role", "cargo")     # what a skeleton leaves out, the legend excepted
PROPOSED = "orange = proposed"       # the legend's last entry: colour is the one code for "proposed", on any shape or line
PAUSE_W = 11                         # room the pause mark takes at the left of a wait chip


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


def markup(text):
    return "".join(f'<tspan class="mono">{escape(p)}</tspan>' if i % 2 else escape(p) for i, p in enumerate(text.split("`")))


def plain(text):
    return text.replace("`", "")


def chip_width(name):
    return even(text_width(name, "chipt") + 16 - 1)


def write_atomic(path, content):
    if not content.strip():
        raise Refusal("WRITE", f"refusing to write an empty {path}")
    fd, tmp = tempfile.mkstemp(dir=Path(path).parent, prefix=".dv-")
    with os.fdopen(fd, "w") as f:
        f.write(content)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


class Svg:
    """Three z-layers: boxes, then lines, then chips and text, so label halos cover lines."""

    def __init__(self, skeleton=False):
        self.skeleton = skeleton
        self.boxes, self.lines, self.top, self.legend = [], [], [], []

    def rect(self, cls, x, y, w, h, rx, layer=None):
        (self.boxes if layer is None else layer).append(
            f'<rect class="{cls}" x="{num(x)}" y="{num(y)}" width="{num(w)}" height="{num(h)}" rx="{num(rx)}"/>')

    def text(self, cls, x, y, text, anchor=None, layer=None, structural=False):
        """`structural` text names a part, like a queue on a message, so a skeleton keeps it."""
        if self.skeleton and cls.split()[0] in WORDING and not structural:
            return
        a = f' text-anchor="{anchor}"' if anchor else ""
        (self.top if layer is None else layer).append(f'<text class="{cls}" x="{num(x)}" y="{num(y)}"{a}>{markup(text)}</text>')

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

    def draw_legend(self, left, right, y, entries, any_proposed):
        """One row (`TEXT/LEGEND`): `entries` are (swatch, label), never orange; the orange outline and line labelled "proposed" close it.

        A skeleton keeps it: the legend holds the codes, and a reader cannot explain a picture back without them.
        """
        if len(entries) > 5:
            raise Refusal("TEXT/LEGEND", f"{len(entries)} entries plus \"proposed\"; at most six in all")
        mid, layer, x = y + 6.5, self.legend, left
        swatches = {
            "pair": lambda x: (self.rect("st", x, y, 14, 13, 4, layer=layer), self.rect("st", x + 17, y, 14, 13, 4, layer=layer)),
            "wait": lambda x: (self.rect("st", x, y, 22, 13, 5, layer=layer), self.pause(x + 8, mid, layer=layer)),
            "tcache": lambda x: self.rect("ring", x, y, 22, 13, 1.5, layer=layer),
        }
        widths = {"pair": 31}
        for swatch, label in entries:
            if swatch in swatches:
                swatches[swatch](x)
            elif swatch in LINES:
                self.path(swatch, (x, mid), (x + 26, mid), layer=layer)
            else:
                assert not swatch.endswith("P"), f"a legend swatch is never orange: {swatch}"
                rx = {"chip": 6.5, "st": 5}.get(swatch.split()[0], 3)
                self.rect(swatch, x, y, 22, 13, rx, layer=layer)
            gap = widths.get(swatch, 26 if swatch in LINES else 22) + 6
            self.text("note", x + gap, y + 10.5, label, layer=layer, structural=True)
            x += gap + math.ceil(text_width(label, "note")) + 18
        if any_proposed:
            tail_x = right - math.ceil(text_width(PROPOSED, "note"))
            if x - 18 > tail_x - 66:
                raise Refusal("TEXT/LEGEND", "the legend does not fit one row; shorten an entry")
            self.rect("swP", tail_x - 56, y, 16, 13, 4, layer=layer)
            self.path("msgP", (tail_x - 34, mid), (tail_x - 8, mid), layer=layer)
            self.text("note", right, y + 10.5, PROPOSED, anchor="end", layer=layer, structural=True)

    def document(self, width, height, aria, source):
        body = "\n  ".join(self.boxes + self.lines + self.top)
        legend = ("\n  <g class=\"legend\">\n    " + "\n    ".join(self.legend) + "\n  </g>") if self.legend else ""
        used = set(re.findall(r"[\w-]+", " ".join(re.findall(r'class="([^"]*)"', body + legend))))
        rules = "\n".join(f"{', '.join('.dv .' + c for c in classes)} {{ {css} }}" for classes, css in RULES if used & set(classes))
        markers = "".join(
            f'<marker id="{name}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="{size}" markerHeight="{size}" orient="auto">'
            f'<path d="M0,0L10,5L0,10z" fill="var(--{colour})"/></marker>'
            for name, (size, colour, classes) in MARKERS.items() if used & set(classes))
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{num(width)}" height="{num(height)}" class="dv" '
            f'viewBox="0 0 {num(width)} {num(height)}" role="img" aria-label="{escape(aria)}">'
            f"<style>{HEAD}\n{rules}</style><defs>{markers}</defs>\n"
            f"  <!-- generated by dv from {source}; edit the spec, not this file -->\n"
            f"  {body}{legend}\n</svg>\n")
