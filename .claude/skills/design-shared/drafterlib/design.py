"""One design on disk: the inventory, the doc spec and the view specs, plus the spec schema."""
import hashlib
import json
import re
from pathlib import Path

import yaml

from .svg import NOT_AGREED, PROPOSED, Refusal, plain, write_atomic

STATUSES = ("existing", "proposed", "removed")
DRAWN = {"existing", "proposed"}
ROLE_WORDS, CARGO_WORDS, PURPOSE_WORDS = 6, 3, 20
EMPTY = ("", "—", "-")
# The receipts in `<design>.drafter.lock` beside the reader hashes (`FLOW/STATE`); `_drift` holds {agreed, unlogged, decisions},
# `_graph` the parts and links of the version the reader last read, {v, graph} (`DESIGN/BUMP`).
AGREED, AGREED_V, BRIEF, DRIFT, GRAPH = "_agreed", "_agreed_v", "_brief", "_drift", "_graph"

# `role` (`SHAPE/ROLE`) and `carries` (`LINK/CARRIES`) are optional in a spec: the inventory's `Role` and `Carries` columns answer first.
ROW = {"text": str, "status?": DRAWN, "part?": str, "kind?": {"helper"}}
GUARDS = {"deterministic", "checked", "agent-only"}       # `GUARD/KIND`; the first two are gated
# `GUARD/KIND`: who does a step, as its kind label. A spec's `label` overrides it, so a system names its own kinds.
KIND_OF = {"deterministic": "PROGRAM", "checked": "AGENT", "agent-only": "AGENT"}
PRODUCER = (str, {"area": str, "label?": str})       # an area a focus output leaves from; `label` sits on its line
SCHEMAS = {
    "system": {
        "nodes": [{"name": str, "kind": {"tile", "tcache", "external"}, "label?": str, "cells?": bool, "role?": str, "rows?": [ROW], "size?": str, "fill?": int,
                   "status?": DRAWN}],
        # `LINK/PAIR`: `back` is what the request returns, drawn on the same line after `←`, with a head at each end.
        "edges": [{"from": str, "to": str, "link?": {"msg", "write", "ref"}, "queue?": str, "carries?": str, "back?": str, "status?": DRAWN}],
        "legend?": {"ref?": str, "chip?": str, "write?": str},
    },
    "focus": {
        "tile": str, "label?": str, "role?": str, "layout?": {"steps"}, "folded?": str,
        # `GUARD/KIND`: `label` is a step's kind label, else its guard's; `gate` names the command that checks a `checked` step.
        "areas": [{"name": str, "role?": str, "note?": str, "guard?": GUARDS, "label?": str, "gate?": str, "tag?": str,
                   "waits?": [(str, {"name": str, "skip?": str, "side?": {"above", "below"}, "status?": DRAWN})],
                   "col?": int, "row?": int, "status?": DRAWN, "changed?": bool}],
        # `FLOW/HANDOVER`: a `hand` input enters from a sibling, a `hand` output leaves for one; neither has a chip.
        "in": [({"queues": [str], "to": (str, {"*": str}), "carries?": str, "far?": str, "status?": DRAWN},
                {"hand": str, "to": str, "carries?": str, "status?": DRAWN},
                {"queue": str, "releases": str, "status?": DRAWN},
                {"queue": str, "to": str, "carries?": str, "status?": DRAWN},
                {"external": str, "to": str, "role?": str, "label?": str, "answered?": bool, "status?": DRAWN})],
        "flow?": [({"from": str, "releases": str, "label": str, "status?": DRAWN},
                   {"from": str, "to": str, "label?": str, "skip?": bool, "feedback?": bool, "answered?": bool, "status?": DRAWN})],
        # `LINK/PAIR`: `answer` is what the caller gets back, drawn below the arrow after `←`; what is sent goes above.
        # `LINK/ANSWERED`: `answered` or `answer` draws a line whose answer comes back on it with a head at each end.
        # `LEVEL/CARRY`: in a grid, a queue output with no `from` leaves the canvas's edge; `far_label` is its far end's kind label.
        # `GUARD/KIND`: in a step view, `repeat` says how often a step calls, such as "until it passes", as the last line below the arrow.
        "out": [({"queue": str, "from?": [PRODUCER], "after?": str, "end?": str, "carries?": str, "far?": str, "far_label?": str, "answer?": str, "answered?": bool,
                  "repeat?": str, "status?": DRAWN},
                 {"hand": str, "from": [PRODUCER], "carries?": str, "status?": DRAWN},
                 # `GUARD/RETRY`: in a step view, `read` turns a file stub into a read into the step.
                 {"tcache": str, "from": [PRODUCER], "carries?": str, "far?": str, "read?": bool, "status?": DRAWN})],
        "legend?": {"area?": str, "holder?": str, "wait?": str, "skip?": str, "external?": str, "chip?": str, "write?": str,
                    "message?": str, "answered?": str, "feedback?": str, "far?": str, "steps?": str, "verdict?": str},
    },
    "type": {
        "type": str, "role?": str, "item": str, "in": str,
        "rows": [{"key": str, "items": int}],
        "out": {"method": str, "cases": [{"name": str, "then": [{"label": str, "back?": bool, "queue?": str, "far?": str, "status?": DRAWN}]}]},
        "owners": [{"name": str, "text": str, "role?": str}],
        "legend?": {"pair?": str, "move?": str, "inst?": str},
        "status?": DRAWN,
    },
    "raw": {"svg": str},
    # A program's mode: its steps left to right, each handing on `passes`. A file a step reads sits above it, a printout leaves up,
    # and a component a step asks sits below. `copies` stacks a component's box; `exit` is a flag that ends the run after a step.
    "pipeline": {
        "program": str, "mode": str, "label?": str, "status?": DRAWN,
        "steps": [{"name": str, "passes?": str, "exit?": str, "status?": DRAWN}],
        # `LEVEL/OWNER`: `home` is the level a component lives at, on a box the opened component does not own.
        "nodes": [{"name": str, "label?": str, "role?": str, "copies?": str, "home?": str, "status?": DRAWN}],
        "reads": [{"from": str, "to": str, "status?": DRAWN}],
        "outs": [{"from": str, "carries": str, "status?": DRAWN}],
        "asks": [{"from": str, "to": str, "carries?": str, "answer?": str, "status?": DRAWN}],
    },
}
PART = {"name": str, "purpose": str}
VIEW_SCHEMA = {
    "view": str, "kind": set(SCHEMAS), "caption": str, "aria": str, "folders?": [str],
    # A diff doc's view carries its decisions (`LEVEL/DECISION`); a current-design doc's view says what it shows (`CURRENT/LINES`).
    # A drift doc's view adds what differs from the agreed design (`DRIFT/*`), and the decisions that touch it (`IMPL/DECISIONS`).
    # `parts` is the list under the picture: what a box is for (`DOC/PARTS`).
    "lines": ({"problem?": str, "decision?": str, "pairs?": [{"problem": str, "decision": str}], "expected": str, "goals": [int], "parts?": [PART]},
              {"shows": str, "drift?": str, "parts?": [PART], "closed?": [{"reason": str, "names": [str]}],
               "decisions?": [{"id": str, "decided": str, "why": str, "instead": str, "at": str}]}),
    "picture": dict, "code?": str,
}
DOC_SCHEMA = (
    # A goal is a table row (`GOAL/FLOW`); `source` is the complaint it answers, verbatim or as an issue ID (`GOAL/WHY`).
    {"title": str, "goals": [{"title": str, "problem": str, "decision": str, "gain?": {"number", "effect"}, "source?": str}], "views": [str], "stem?": str},
    # `overview`, `tags` and `terms` make the head of a current-design doc (`DOC/OVERVIEW`); `scope` is the head it had before.
    {"title": str, "current": {"overview?": str, "scope?": str, "source": str, "levels?": [{"level": str, "name": str, "adds": str, "views?": [str], "detail?": [str]}],
                               "tags?": {"*": str}, "terms?": {"*": str}}, "views": [str], "stem?": str},
    {"title": str, "drift": {"agreed": str, "built": str}, "views": [str], "stem?": str},
)


def doc_errors(doc, name):
    """The doc spec against `DOC_SCHEMA`. A goal in the old one-paragraph `text` form gets its fix, not the errors of the closest form."""
    if any(isinstance(goal, dict) and "text" in goal for goal in doc.get("goals") or []):
        return [f"{name}: a goal's `text` is now `problem`, what the reviewer saw, and `decision`, what the design does and what someone gets (GOAL/FLOW)"]
    errors = []
    validate(doc, DOC_SCHEMA, name, errors)
    return errors


def is_current(doc):
    """A current-design doc draws what exists, from extracted facts (`CURRENT/*`): no goals, no decisions, nothing orange."""
    return "current" in doc


def is_drift(doc):
    """A drift doc draws the built views that differ from the agreed design; orange is what is built and not agreed (`DRIFT/*`)."""
    return "drift" in doc


def lines_text(lines):
    """Every sentence of a layer's text: its problem/decision pairs (or single pair) and the Expected line."""
    if "shows" in lines:
        return " ".join(lines.get(key, "") for key in ("drift", "shows"))
    pairs = lines.get("pairs") or [{"problem": lines.get("problem", ""), "decision": lines.get("decision", "")}]
    return " ".join([text for pair in pairs for text in (pair["problem"], pair["decision"])] + [lines.get("expected", "")])


def view_label(spec):
    """How a zoom pointer names a view: the level and the node of its caption, such as ``L2 · `diff` `` (`DOC/ZOOM`)."""
    return " · ".join(spec["caption"].split(" · ")[:2])


def box_names(spec):
    """The names a view draws as boxes, in reading order. Chips and far ends are not boxes."""
    p = spec["picture"]
    inputs = p["in"] if isinstance(p.get("in"), list) else []
    names = [i["external"] for i in inputs if "external" in i] + [n["name"] for n in p.get("nodes", [])]
    names += [a["name"] for a in sorted(p.get("areas", []), key=lambda a: (a.get("row", 0), a.get("col", 0)))] + [s["name"] for s in p.get("steps", [])]
    return list(dict.fromkeys(names + [o["name"] for o in p.get("owners", [])]))


def far_ends(spec):
    """The names a view gives at the far end of its outgoing lines; a step view draws a component its steps ask no other way."""
    return [plain(o["far"].split("→")[-1]).strip() for o in spec["picture"].get("out", []) if "→" in o.get("far", "")]


def component_boxes(spec):
    """`DOC/CLOSED`: the components and parts a view draws as boxes. A step or a state is a leaf: below it is code."""
    p = spec["picture"]
    if p.get("layout") == "steps" or spec["kind"] not in ("focus", "system"):
        return set()
    return {a["name"] for a in p.get("areas", [])} | {n["name"] for n in p.get("nodes", []) if n["kind"] == "tile"}


class Zoom:
    """`DOC/ZOOM`: which view opens which box. A view opens the box its caption names, drawn in a view of a higher level,
    or named at a line's far end when no view draws it as a box."""

    def __init__(self, specs):
        self.up, self.down = {}, {spec["view"]: {} for spec in specs}
        fold = lambda text: plain(text).casefold()
        segments = {spec["view"]: spec["caption"].split(" · ") for spec in specs}
        level = lambda spec: int(m.group(1)) if (m := re.match(r"L(\d)", spec["caption"])) else 0
        for spec in specs:
            parts = segments[spec["view"]]
            if len(parts) < 2:
                continue
            hint = fold(parts[2]).removeprefix("in ") if len(parts) > 2 else ""
            holders = [(other, name) for other in specs if level(other) < level(spec) for name in box_names(other) if fold(name) == fold(parts[1])]
            holders = holders or [(other, name) for other in specs if level(other) < level(spec) for name in far_ends(other) if fold(name) == fold(parts[1])]
            named = [h for h in holders if len(segments[h[0]["view"]]) > 1 and fold(segments[h[0]["view"]][1]) == hint]
            if holders:
                parent, box = (named or holders)[-1]
                self.up[spec["view"]] = (box, parent)
                self.down[parent["view"]][box] = spec


def validate(value, schema, path, errors):
    """Append to `errors` every place where `value` leaves `schema`; each names the key and the fix."""
    if isinstance(schema, tuple):
        trials = []
        for alternative in schema:
            found = []
            validate(value, alternative, path, found)
            if not found:
                return
            trials.append(found)
        errors.extend(min(trials, key=len))
    elif isinstance(schema, set):
        if value not in schema:
            errors.append(f"{path}: {value!r} is not one of {', '.join(sorted(schema))}")
    elif isinstance(schema, dict):
        if not isinstance(value, dict):
            errors.append(f"{path}: expected a mapping, got {value!r}")
        elif "*" in schema:
            for key, item in value.items():
                validate(item, schema["*"], f"{path}.{key}", errors)
        else:
            allowed = {key.rstrip("?"): (key, sub) for key, sub in schema.items()}
            for key in value:
                if key not in allowed:
                    errors.append(f"{path}: unknown key {key!r}; allowed: {', '.join(allowed)}")
            for name, (key, sub) in allowed.items():
                if name in value:
                    validate(value[name], sub, f"{path}.{name}", errors)
                elif not key.endswith("?"):
                    errors.append(f"{path}: missing key {name!r}")
    elif isinstance(schema, list):
        if not isinstance(value, list):
            errors.append(f"{path}: expected a list, got {value!r}")
        else:
            for i, item in enumerate(value):
                validate(item, schema[0], f"{path}[{i}]", errors)
    elif not isinstance(value, schema):
        errors.append(f"{path}: expected {schema.__name__}, got {value!r}")


def spec_errors(spec):
    errors = []
    validate(spec, VIEW_SCHEMA, "spec", errors)
    kind = spec.get("kind") if isinstance(spec, dict) else None
    if kind in SCHEMAS and isinstance(spec.get("picture"), dict):
        validate(spec["picture"], SCHEMAS[kind], "picture", errors)
    if isinstance(spec, dict) and "details" in spec:
        errors.append("details: removed (DOC/PR); put the fact in the picture, the layer's pairs or Expected line, or the inventory")
    return errors


def digest(*parts):
    payload = json.dumps(parts, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(payload.encode()).hexdigest()[:12]


def part_key(part):
    """`(Kind, Owner, name)`: the name is the first code span of `Part`, else the `Id`, else the `Part` text up to its first stop."""
    span = re.search(r"`([^`]+)`", part.get("Part", ""))
    name = span.group(1) if span else part.get("Id", "").strip() if part.get("Id", "").strip() not in EMPTY else re.split(r"[:;,]", part.get("Part", ""))[0]
    owner = plain(part.get("Owner", "")).strip()
    return part.get("Kind", "").strip(), "" if owner in EMPTY else owner, plain(name).strip()


def interface_keys(row):
    """`(From, To, Via)` in plain text, one key per name in a comma-separated `To`."""
    source, via = plain(row.get("From", "")).strip(), plain(row.get("Via", "")).strip()
    return [(source, plain(to).strip(), via) for to in row.get("To", "").split(",")]


def split_row(line):
    """Cells of one markdown table row; a `|` inside a code span does not split."""
    cells, cell, in_code = [], "", False
    for ch in line.strip().strip("|"):
        if ch == "`":
            in_code = not in_code
        if ch == "|" and not in_code:
            cells.append(cell.strip())
            cell = ""
        else:
            cell += ch
    return cells + [cell.strip()]


class Inventory:
    def __init__(self, path):
        self.path, self.text = Path(path), Path(path).read_text()
        self.sections, name = {}, None
        for line in self.text.splitlines():
            if line.startswith("## "):
                name = line[3:].strip()
                self.sections[name] = []
            elif name:
                self.sections[name].append(line)
        self.parts = self.table("Parts")
        self.interfaces = self.table("Interfaces")
        self.prs = self.table("PRs")
        self.versions = self.table("Versions")
        self.by_id = {plain(p["Id"]): p for p in self.parts if p.get("Id", "—") not in ("", "—", "-")}

    def table(self, section):
        rows = [split_row(line) for line in self.sections.get(section, []) if line.startswith("|")]
        if len(rows) < 2:
            return []
        return [dict(zip(rows[0], cells)) for cells in rows[2:]]

    @property
    def version(self):
        numbers = [int(row["v"]) for row in self.versions if row.get("v", "").isdigit()]
        return max(numbers, default=1)

    def agreed_hash(self):
        """`IMPL/FROZEN`: every part and interface key with its status. Roles, cargo, sources and the Lifecycle are left out."""
        parts = sorted([*part_key(part), part.get("Status", "")] for part in self.parts)
        links = sorted([*key, row.get("Status", "")] for row in self.interfaces for key in interface_keys(row))
        return digest(parts, links)

    def part_status(self, name):
        part = self.by_id.get(plain(name))
        return part["Status"] if part else None

    def part_purpose(self, name):
        purpose = self.by_id.get(plain(name), {}).get("Purpose", "").strip()
        return purpose if purpose not in EMPTY else None

    def part_role(self, name):
        role = self.by_id.get(plain(name), {}).get("Role", "").strip()
        return role if role not in ("", "—", "-") else None

    def links(self, source, target, via):
        """The interface rows `source → target` over `via`; `None` matches any producer or any consumer."""
        for row in self.interfaces:
            targets = [plain(t.strip()) for t in row.get("To", "").split(",")]
            if plain(row.get("Via", "")) == via and source in (None, plain(row.get("From", ""))) and (target is None or target in targets):
                yield row

    def link_status(self, source, target, via):
        found = {row.get("Status") for row in self.links(source, target, via)}
        return found.pop() if len(found) == 1 else None

    def link_cargo(self, source, target, via):
        """What the rows send; a cell `returns …` words a call's reply (`LINK/PAIR`), never its cargo."""
        found = [cargo for row in self.links(source, target, via) if (cargo := row.get("Carries", "").strip()) not in ("", "—", "-")
                 and not cargo.startswith("returns ")]
        return found[0] if found else None


class Unaliased(yaml.SafeDumper):
    """Writes a shared object out in full each time, so a copy edited by hand stays apart from its original."""

    def ignore_aliases(self, data):
        return True


class GoalTexts:
    """`<design>.goals.yaml`: the goal and Problem texts design-goals writes, apart from the design file, and the grades of the goals.

    Each grade keeps the text it graded, so a goal edited since is ungraded (`GOAL/GRADED`).
    A run saves after each of its stages; `stage` names the last one done, and only `save` ends a run.
    """
    FIELDS = {"goals": ("title", "problem", "decision", "gain"), "problems": ("problem", "decision")}
    GRADED = ("title", "problem", "decision")
    DONE = "save"

    def __init__(self, path, read=True):
        self.path = Path(path)
        self.data = self.load() if read and self.path.exists() else None

    @classmethod
    def beside(cls, design_path, read=True):
        return cls(Path(design_path).with_name(Path(design_path).name.replace(".design.yaml", ".goals.yaml")), read)

    def load(self):
        try:
            data = yaml.safe_load(self.path.read_text()) or {}
        except yaml.YAMLError as error:
            raise Refusal("GOAL/GRADED", f"{self.path} is no YAML ({' '.join(str(error).split())}); run design-goals write again, which moves it aside")
        shapes = [data] + [data.get(key) or {} for key in ("goals", "problems", "grades", "rewrites", "inputs", "written")] if isinstance(data, dict) else [data]
        shapes += [entry for shape in shapes[1:] if isinstance(shape, dict) for entry in shape.values()]
        if not all(isinstance(shape, dict) for shape in shapes):
            raise Refusal("GOAL/GRADED", f"{self.path} is no goals file: each section and entry is a mapping; run design-goals write again, which moves it aside")
        return data

    def merged_goals(self, goals):
        """The design file's goals, each with its texts laid over it."""
        texts = (self.data or {}).get("goals") or {}
        return {key: {**goal, **{f: texts[key][f] for f in self.FIELDS["goals"] if (texts.get(key) or {}).get(f)}} for key, goal in goals.items()}

    def merged_problems(self, problems):
        texts = (self.data or {}).get("problems") or {}
        return [{**p, **{f: texts[p.get("id")][f] for f in self.FIELDS["problems"] if (texts.get(p.get("id")) or {}).get(f)}} for p in problems]

    def ungraded(self, goals):
        """The numbers of the goals whose title, problem and decision no grade holds; none when design-goals never ran, all while a run is unfinished."""
        if self.data is None:
            return []
        if self.data.get("stage", self.DONE) != self.DONE:
            return list(range(1, len(goals) + 1))
        graded = [{f: g.get("graded", {}).get(f) for f in self.GRADED} for g in (self.data.get("grades") or {}).values()]
        return [n for n, goal in enumerate(goals, 1) if {f: goal.get(f) for f in self.GRADED} not in graded]

    def save(self, stage, design, goals, problems, grades, questions, **extra):
        """Write the texts after `stage`; each grade gets the text of its goal, which is the text it graded. Each non-empty `extra` is kept as given."""
        self.data = {"stage": stage, "design": design, "goals": goals, "problems": problems,
                     "grades": {key: {**grade, "graded": {f: goals[key].get(f, "") for f in self.GRADED}} for key, grade in grades.items()},
                     "questions": questions} | {key: value for key, value in extra.items() if value}
        write_atomic(self.path, yaml.dump(self.data, Dumper=Unaliased, sort_keys=False, allow_unicode=True, width=200))


class Design:
    def __init__(self, directory, name):
        self.dir, self.name = Path(directory).resolve(), name
        inventory, doc = self.dir / f"{name}.design.md", self.dir / f"{name}.doc.yaml"
        self.inventory = Inventory(inventory) if name and inventory.exists() else None
        self.doc_spec_path = doc
        self.doc = yaml.safe_load(doc.read_text()) if name and doc.exists() else {}

    @classmethod
    def at(cls, prefix):
        """The design named by a path prefix such as `dir/bprime`, or by one of its source files."""
        prefix = Path(prefix)
        if prefix.name.endswith(".view.yaml"):
            return cls.of_view(prefix)
        return cls(prefix.parent, re.sub(r"\.(design\.md|design\.yaml|doc\.yaml)$", "", prefix.name))

    @classmethod
    def of_view(cls, spec_path):
        """The design a `<design>.<view>.view.yaml` file belongs to."""
        spec_path = Path(spec_path)
        view = yaml.safe_load(spec_path.read_text()).get("view", "")
        stem = spec_path.name.removesuffix(".view.yaml")
        return cls(spec_path.parent, stem.removesuffix(view).rstrip("."))

    @property
    def version(self):
        return self.inventory.version if self.inventory else 1

    @property
    def design_path(self):
        """`<design>.design.yaml`: when it exists, every other source is generated from it."""
        return self.dir / f"{self.name}.design.yaml"

    def graph(self):
        """`DESIGN/BUMP`: each part and link the inventory holds, without status or words."""
        if not self.inventory:
            return []
        parts = [name + (f" in {owner}" if owner else "") for p in self.inventory.parts if p.get("Status") != "removed" for _, owner, name in [part_key(p)]]
        links = [f"{a} > {b} via {via}" for row in self.inventory.interfaces if row.get("Status") != "removed" for a, b, via in interface_keys(row)]
        return sorted(set(parts + links))

    @property
    def orange(self):
        """The legend's orange entry (`TEXT/LEGEND`, `DRIFT/ORANGE`)."""
        return NOT_AGREED if is_drift(self.doc) else PROPOSED

    @property
    def kind_meanings(self):
        """`TEXT/LEGEND`: what each kind label means, from a current design's vocabulary."""
        return (self.doc.get("current") or {}).get("tags") or {}

    @property
    def stem(self):
        return self.doc.get("stem") or (f"{self.name}.v{self.version}" if self.inventory else self.name)

    def spec_path(self, view):
        return self.dir / ".".join(filter(None, [self.name, view, "view.yaml"]))

    def svg_path(self, view, skeleton=False):
        return self.dir / ".".join(filter(None, [self.stem, view, "skeleton" if skeleton else None, "svg"]))

    def earlier_svg(self, view):
        """The same view's SVG in the latest earlier version, if this design has one."""
        if self.doc.get("stem") or not self.inventory:
            return None
        paths = (self.dir / f"{self.name}.v{k}.{view}.svg" for k in range(self.version - 1, 0, -1))
        return next((p for p in paths if p.exists()), None)

    def image(self, view):
        """The SVG a view's section links: this version's, or an unchanged earlier one (`DOC/REUSE`)."""
        own = self.svg_path(view)
        return own if own.exists() else self.earlier_svg(view) or own

    @property
    def doc_path(self):
        return self.dir / f"{self.stem}.md"

    @property
    def png_dir(self):
        return self.dir / f"{self.name}-png"

    @property
    def lock_path(self):
        return self.dir / f"{self.name}.drafter.lock"

    def lock(self):
        """What `design-drafter explained` recorded, reader hashes per view, and the receipts of `design-drafter agree`, `design-drafter brief` and `design-drafter drift`."""
        return (yaml.safe_load(self.lock_path.read_text()) or {}) if self.lock_path.exists() else {}

    def record(self, receipts):
        """Add receipts to the lock and keep every other key."""
        lock = self.lock()
        lock.update(receipts)
        write_atomic(self.lock_path, yaml.safe_dump(lock, sort_keys=True))

    def ungraded_goals(self):
        """`GOAL/GRADED`: the goals of the doc whose current texts design-goals has not graded."""
        return GoalTexts.beside(self.design_path).ungraded(self.doc.get("goals") or [])

    def read_stale(self):
        """The views, and `_doc` for the head, whose newcomer read is not recorded in their current form (`READ/NEWCOMER`)."""
        read, now = self.lock(), self.reader_hashes()
        return [key for key in now if read.get(key) != now[key]]

    def calls(self):
        """The entries of `<design>.decisions.yaml` that still wait for the user (`IMPL/SHOW`)."""
        path = self.dir / f"{self.name}.decisions.yaml"
        return (yaml.safe_load(path.read_text()) or []) if path.exists() else []

    def state(self):
        """`FLOW/STATE`: where the design stands and what moves it next, from its files and receipts. The first match wins."""
        if is_drift(self.doc) or not self.doc:
            return None
        unread = "drawn, unread → the newcomer read, then design-drafter explained"
        if is_current(self.doc):
            return "Worded → the newcomer read (show.md), then design-drafter explained" if self.read_stale() else "Drawn"
        if self.read_stale():
            return unread
        if not self.inventory:
            return None
        lock, now = self.lock(), self.inventory.agreed_hash()
        version = lock.get(AGREED_V, self.version)
        if AGREED not in lock and self.ungraded_goals():
            return f"Shown, goals ungraded → design-goals write {self.name}"
        if AGREED not in lock:
            return "Shown → ask the user whether it is agreed; design-drafter agree on a yes, or a change"
        if lock[AGREED] != now:
            return f"Shown; differs from agreed v{version} → ask the user; design-drafter agree on a yes"
        if lock.get(BRIEF) != now:
            return f"Agreed v{version} {now} → design-drafter brief"
        drift = lock.get(DRIFT) or {}
        if drift.get("agreed") != now:
            return f"Agreed v{version} {now}, briefed → design-drafter drift"
        unlogged, calls = drift.get("unlogged", 0), len(self.calls())
        if unlogged or calls:
            return f"Built: {unlogged} unlogged, {calls} calls wait → the user reviews"
        return "Built, reviewed → design-drafter pr on the user's go"

    def sources(self):
        paths = [self.design_path, GoalTexts.beside(self.design_path, read=False).path, self.dir / f"{self.name}.design.md", self.doc_spec_path] \
            + [self.spec_path(v) for v in self.doc.get("views", [])]
        return [p for p in paths if p.exists()]

    def specs(self):
        if not self.doc:
            raise Refusal("DOC/SECTION", f"no {self.doc_spec_path.name}: it lists the views in order")
        return [yaml.safe_load(self.spec_path(view).read_text()) for view in self.doc["views"]]

    def proposed(self, item, name=None):
        """Orange or not: an explicit `status` wins, then the inventory row named by `part` or by the item's name."""
        if isinstance(item, dict) and "status" in item:
            return item["status"] == "proposed"
        name = (item.get("part") if isinstance(item, dict) else None) or name or (item if isinstance(item, str) else item.get("name"))
        return bool(self.inventory and name and self.inventory.part_status(name) == "proposed")

    def guard(self, item):
        """`GUARD/KIND`: an explicit `guard` wins, then the first word of the `Guard` cell of the inventory row named by the item."""
        if "guard" in item:
            return item["guard"]
        cell = self.inventory.by_id.get(plain(item.get("part") or item["name"]), {}).get("Guard", "") if self.inventory else ""
        word = cell.split(" ")[0] if cell else None
        return word if word in GUARDS else None

    def link_proposed(self, item, source, target, via):
        if "status" in item:
            return item["status"] == "proposed"
        return bool(self.inventory and self.inventory.link_status(source, target, via) == "proposed")

    def input_proposed(self, item, target, via):
        """`LINK/PROPOSED`: an input queue is orange when the design adds any of its producers into `target`."""
        if "status" in item:
            return item["status"] == "proposed"
        return bool(self.inventory) and any(row.get("Status") == "proposed" for row in self.inventory.links(None, target, via))

    def role(self, item, name=None):
        """What a box does, for the line under its name: the inventory's `Role` for its Id, else the spec's `role`."""
        name = name or (item.get("name") if isinstance(item, dict) else item)
        recorded = self.inventory.part_role(name) if self.inventory and name else None
        return recorded or (item.get("role") if isinstance(item, dict) else None)

    def cargo(self, item, source, target, via):
        """What moves over a queue: the spec's `carries`, else the `Carries` cell of the matching Interfaces row."""
        return item.get("carries") or (self.inventory.link_cargo(source, target, via) if self.inventory else None)

    def reader_hashes(self):
        """What a reader sees, per view and for the doc head; a changed hash means the newcomer read is stale (`READ/NEWCOMER`)."""
        doc = self.doc
        hashes = {"_doc": digest(doc.get("title"), doc.get("goals") or doc.get("current") or doc.get("drift"))}
        for spec in self.specs():
            svg = self.image(spec["view"])
            hashes[spec["view"]] = digest(spec.get("caption"), spec.get("lines"), svg.read_text() if svg.exists() else None)
        return hashes
