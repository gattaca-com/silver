"""The design doc: `<design>.doc.yaml` plus the view specs become `<design>.v<N>.md` (`DOC/*`)."""
import re
from collections import defaultdict
from html import escape

from .design import Zoom, is_current, lines_text, view_label
from .svg import plain

OPEN_LEVEL = 0      # `DOC/OPEN`: a current design opens its views down to this level


def escape_md(text):
    """`DOC/ESCAPE`: outside code spans a bare `<W>` would parse as a tag and vanish."""
    parts = text.split("`")
    parts[::2] = [part.replace("<", "&lt;").replace(">", "&gt;") for part in parts[::2]]
    return "`".join(parts)


def summary_html(text):
    """Markdown is not parsed inside `<summary>`, so code spans become `<code>`."""
    return "".join(f"<code>{escape(p, quote=False)}</code>" if i % 2 else escape(p, quote=False) for i, p in enumerate(text.split("`")))


def cell(text):
    """`DOC/ESCAPE`: a bare `|` would end the table cell."""
    return escape_md(text).replace("|", "\\|")


def problem_decision_md(lines):
    """`LEVEL/DECISION`: one decision is two labelled lines; several are table rows, each decision beside its problem.

    A diff cut from a design file adds each Problem's net, and one line naming each Problem homed deeper.
    """
    below = f"**From below:** {escape_md('; '.join(lines['below']))}  \n" if lines.get("below") else ""
    if "pairs" not in lines:
        net = f"**Net:** {escape_md(lines['net'])}  \n" if lines.get("net") else ""
        said = f"**Problem:** {escape_md(lines['problem'])}  \n**Decision:** {escape_md(lines['decision'])}  \n" if "problem" in lines else ""
        return said + net + below
    netted = any(pair.get("net") for pair in lines["pairs"])
    rows = "\n".join(f"| {cell(pair['problem'])} | {cell(pair['decision'])} |" + (f" {cell(pair.get('net', ''))} |" if netted else "") for pair in lines["pairs"])
    head = "| Problem | Decision | Net |\n| --- | --- | --- |" if netted else "| Problem | Decision |\n| --- | --- |"
    return f"{head}\n{rows}\n\n" + below


def inside_md(spec, zoom):
    """`DOC/ZOOM`, the way up: the box this view opens, and the view that draws it."""
    if spec["view"] not in zoom.up:
        return ""
    box, parent = zoom.up[spec["view"]]
    return f"**Inside:** the box **{escape_md(box)}** of {escape_md(view_label(parent))}.  \n"


def sentence(text):
    return text if text.endswith((".", "!", "?")) else f"{text}."


def parts_md(spec, zoom, zoom_lines=True):
    """`DOC/PARTS`: one line per row, saying what the box is for and, with `zoom_lines`, which view opens it (`DOC/ZOOM`).

    With `zoom_lines`, a box that opens and has no row keeps a `Zoom in` line. A current design nests the view a box opens, so it has neither.
    """
    rows, down = spec["lines"].get("parts", []), zoom.down[spec["view"]] if zoom_lines else {}
    opens = lambda name: escape_md(view_label(down[name]))
    text = "".join(f"- **{escape_md(row['name'])}**: {sentence(escape_md(row['purpose']))}"
                   + (f" Opens in {opens(row['name'])}." if row["name"] in down else "") + "\n" for row in rows) + ("\n" if rows else "")
    rest = [name for name in down if name not in {row["name"] for row in rows}]
    if rest:
        text += "**Zoom in:** " + "; ".join(f"**{escape_md(name)}** opens in {opens(name)}" for name in rest) + ".  \n\n"
    return text


def closed_md(lines):
    """`DOC/CLOSED`: the boxes that open no deeper view, grouped by why."""
    if not lines.get("closed"):
        return ""
    def line(group):
        label, _, why = group["reason"].partition(". ")
        return f"- **{escape_md(label.rstrip('.'))}:** {', '.join(escape_md(n) for n in group['names'])}." + (f" {sentence(escape_md(why))}" if why else "") + "\n"
    return f"**Boxes without a deeper picture:**\n\n{''.join(line(group) for group in lines['closed'])}\n"


def decisions_md(lines):
    """`DRIFT/DECISIONS`: under a drift view's picture, the decisions that touch it."""
    if not lines.get("decisions"):
        return ""
    rows = "\n".join(f"| {d['id']} | {cell(d['decided'])} | {cell(d['why'])} | {cell(d['instead'])} | `{d['at']}` |" for d in lines["decisions"])
    return f"| Id | Decided | Why | Instead | At |\n| --- | --- | --- | --- | --- |\n{rows}\n\n"


def view_block(spec, image, zoom, is_open=True, legend="", zoom_lines=True, nested=""):
    """One view. A current-design view's summary carries what it shows (`CURRENT/LINES`), so a closed view is one line that says what opening it gives.

    A current design leaves out the zoom lines: its caption names the box it opens, and it sits inside the view that draws that box.
    """
    lines = spec["lines"]
    code = f"```rust\n{spec['code'].rstrip()}\n```\n\n" if spec.get("code") else ""
    picture = f"![{spec['view']}]({image})\n\n"
    summary = f"<strong>{summary_html(spec['caption'])}</strong>"
    inside = inside_md(spec, zoom) if zoom_lines else ""
    if "shows" in lines:
        summary += f"<br><br>{summary_html(lines['shows'])}" if lines["shows"] else ""
        above = (f"**Drift:** {escape_md(lines['drift'])}  \n" if lines.get("drift") else "") + inside
        body = above + ("\n" if above else "") + picture + parts_md(spec, zoom, zoom_lines) + closed_md(lines) + legend + decisions_md(lines)
    else:
        goals = ", ".join(f"Goal {g}" for g in lines["goals"])
        expected = f"**Expected:** {escape_md(lines['expected'])} *({goals})*  \n" if lines.get("expected") else f"*({goals})*  \n" if goals else ""
        body = (f"{problem_decision_md(lines)}{expected}\n"
                + picture + inside + ("\n" if inside else "") + parts_md(spec, zoom))
    return f"<details{' open' if is_open else ''}>\n<summary>{summary}</summary>\n\n{body}{code}{nested}</details>\n"


def tree_md(specs, zoom, role):
    """`DOC/OVERVIEW`: the views as a nested list, each under the view that draws the box it opens, with what that box does."""
    children, roots = defaultdict(list), []
    for spec in specs:
        (children[zoom.up[spec["view"]][1]["view"]] if spec["view"] in zoom.up else roots).append(spec)

    def listed(spec, depth):
        does = "the whole system" if spec["kind"] == "system" else role(zoom.up[spec["view"]][0]) if spec["view"] in zoom.up else None
        yield f"{'  ' * depth}- {escape_md(view_label(spec))}" + (f": {escape_md(does)}" if does else "")
        for child in children[spec["view"]]:
            yield from listed(child, depth + 1)

    return "\n".join(line for root in roots for line in listed(root, 0))


def levels_md(levels):
    """`DOC/OVERVIEW`: one line per level: what this system holds there, from the views' `shows`; else what the level adds."""
    def line(level):
        text = f"- **{level['level']} · {escape_md(level['name'])}**: {escape_md(level['adds'])}."
        text += f" {escape_md(', '.join(level['views']))}" if level.get("views") else ""
        return text + "".join(f"\n  - {escape_md(item)}" for item in level.get("detail", []))
    return "\n".join(line(level) for level in levels)


def used(head, text):
    """`TEXT/TERMS`: the terms that `text` uses, in the doc spec's order, in any case and form.

    A term matches only as a word: `facts.py` names a file and does not use the term `facts`.
    """
    text = plain(text)
    return {term: meaning for term, meaning in (head.get("terms") or {}).items() if re.search(rf"\b{re.escape(term)}\w*\b(?!\.[A-Za-z])", text, re.I)}


def definitions_md(entries):
    return "".join(f"- **{escape_md(name)}**: {sentence(escape_md(meaning))}\n" for name, meaning in entries.items())


def legend_md(entries):
    return f"**Legend:**\n\n{definitions_md(entries)}\n" if entries else ""


def terms_md(head):
    """`TEXT/TERMS`: the terms no picture or line defines where it uses them, collapsed at the end of the doc."""
    terms = head.get("terms") or {}
    return f"\n<details>\n<summary>Terms</summary>\n\n{definitions_md(terms)}\n</details>\n" if terms else ""


def view_text(design, spec):
    """Every word a reader meets in one view: its caption, its lines, its rows, and its picture read back from the SVG."""
    svg = design.image(spec["view"])
    drawn = re.sub(r"<style>.*?</style>|<[^>]+>", " ", svg.read_text(), flags=re.S) if svg.exists() else ""
    return " ".join([spec["caption"], lines_text(spec["lines"]), drawn] + [row["purpose"] for row in spec["lines"].get("parts", [])])


def current_blocks(design, specs, images, zoom):
    """`DOC/OVERVIEW`, `DOC/OPEN`: the head and the view blocks of a current design.

    The head says only what the system is for. Each view sits inside the view whose box it opens, so opening a box zooms in.
    Each picture's key defines its kind labels. A closed view defines the terms that only it uses.
    """
    head = design.doc["current"]
    opened = [spec for spec in specs if not (level := re.match(r"L(\d)", spec["caption"])) or int(level.group(1)) <= OPEN_LEVEL]
    if "overview" not in head:
        intro, said = f"**Scope:** {escape_md(head.get('scope', ''))}  \n**Source:** {escape_md(head['source'])}", {}
    else:
        said = used(head, " ".join([design.doc["title"], head["overview"]] + [view_text(design, spec) for spec in opened]))
        intro = escape_md(head["overview"])
    own = lambda spec: {name: meaning for name, meaning in used(head, view_text(design, spec)).items() if name not in said}
    children = defaultdict(list)
    for spec in specs:
        if spec["view"] in zoom.up:
            children[zoom.up[spec["view"]][1]["view"]].append(spec)

    def block(spec):
        nested = "".join("\n" + block(child) for child in children[spec["view"]])
        return view_block(spec, images[spec["view"]], zoom, spec in opened, legend_md(own(spec)), zoom_lines=False, nested=nested)

    return intro, "\n".join(block(spec) for spec in specs if spec["view"] not in zoom.up) + terms_md(head)


def render_doc(design, specs, images):
    """`images` maps a view to the SVG file its section links (`DOC/REUSE` may point at an earlier version)."""
    doc, zoom = design.doc, Zoom(specs)
    if is_current(doc):
        sources = f"{design.name}.facts.yaml and {design.name}.notes.yaml by `design-drafter draw-from-code`"
        intro, blocks = current_blocks(design, specs, images, zoom)
        return f"# {doc['title']}\n\n{intro}\n\n{blocks}\n<!-- generated from {sources}; {doc['current']['source']}; edit the notes, not this file -->\n"
    blocks = "\n".join(view_block(spec, images[spec["view"]], zoom) for spec in specs)
    if "drift" in doc:
        head = f"**Agreed:** {escape_md(doc['drift']['agreed'])}  \n**Built:** {escape_md(doc['drift']['built'])}"
        return f"# {doc['title']}\n\n{head}\n\n{blocks}\n<!-- generated by `design-drafter drift`; fix the code or the design, then rerun it -->\n"
    # `GOAL/FLOW`: a goal is a row, like a layer's pairs, so the complaint stands apart from what the design does.
    rows = "\n".join(f"| **{i} · {cell(goal['title'])}** | {cell(goal['problem'])} | {cell(goal['decision'])} |" for i, goal in enumerate(doc["goals"], 1))
    goals = f"| Goal | Problem | Decision |\n| --- | --- | --- |\n{rows}"
    sources = f"{design.name}.design.yaml; edit it" if design.design_path.exists() else f"{design.name}.doc.yaml and {design.name}.*.view.yaml; edit the specs"
    return f"# {doc['title']}\n\n## Goals\n\n{goals}\n\n{blocks}\n<!-- generated by design-drafter from {sources}, not this file -->\n"
