"""One design on disk: the inventory, the doc spec and the view specs, plus the spec schema."""
import hashlib
import json
import re
from pathlib import Path

import yaml

from .svg import Refusal, plain

STATUSES = ("existing", "proposed", "removed")
DRAWN = {"existing", "proposed"}
ROLE_WORDS, CARGO_WORDS = 6, 3

# `role` (`SHAPE/ROLE`) and `carries` (`LINK/CARRIES`) are optional in a spec: the inventory's `Role` and `Carries` columns answer first.
ROW = {"text": str, "status?": DRAWN, "part?": str}
SCHEMAS = {
    "system": {
        "nodes": [{"name": str, "kind": {"tile", "tcache", "external"}, "role?": str, "rows?": [ROW], "size?": str, "fill?": int, "status?": DRAWN}],
        "edges": [{"from": str, "to": str, "link?": {"msg", "write", "ref"}, "queue?": str, "carries?": str, "status?": DRAWN}],
        "legend?": {"ref?": str},
    },
    "focus": {
        "tile": str, "role?": str,
        "areas": [{"name": str, "role?": str, "note?": str,
                   "waits?": [(str, {"name": str, "skip?": str, "side?": {"above", "below"}, "status?": DRAWN})],
                   "col?": int, "row?": int, "status?": DRAWN}],
        "in": [({"queues": [str], "to": (str, {"*": str}), "carries?": str, "status?": DRAWN},
                {"queue": str, "releases": str, "status?": DRAWN},
                {"queue": str, "to": str, "carries?": str, "status?": DRAWN},
                {"external": str, "to": str, "role?": str, "status?": DRAWN})],
        "flow?": [({"from": str, "releases": str, "label": str, "status?": DRAWN},
                   {"from": str, "to": str, "label?": str, "skip?": bool, "status?": DRAWN})],
        "out": [({"queue": str, "from?": [str], "after?": str, "end?": str, "carries?": str, "far?": str, "status?": DRAWN},
                 {"tcache": str, "from": [str], "carries?": str, "far?": str, "status?": DRAWN})],
        "legend?": {"area?": str, "holder?": str, "wait?": str, "skip?": str, "external?": str},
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
}
VIEW_SCHEMA = {
    "view": str, "kind": set(SCHEMAS), "caption": str, "aria": str,
    "lines": {"problem?": str, "decision?": str, "pairs?": [{"problem": str, "decision": str}], "expected": str, "goals": [int]},
    "picture": dict, "code?": str,
}
DOC_SCHEMA = {
    "title": str,
    "goals": [{"title": str, "text": str, "gain?": {"number", "effect"}}],
    "views": [str], "stem?": str,
}


def lines_text(lines):
    """Every sentence of a layer's text: its problem/decision pairs (or single pair) and the Expected line."""
    pairs = lines.get("pairs") or [{"problem": lines.get("problem", ""), "decision": lines.get("decision", "")}]
    return " ".join([text for pair in pairs for text in (pair["problem"], pair["decision"])] + [lines.get("expected", "")])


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

    def part_status(self, name):
        part = self.by_id.get(plain(name))
        return part["Status"] if part else None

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
        found = [cargo for row in self.links(source, target, via) if (cargo := row.get("Carries", "").strip()) not in ("", "—", "-")]
        return found[0] if found else None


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
        return cls(prefix.parent, re.sub(r"\.(design\.md|doc\.yaml)$", "", prefix.name))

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
        return self.dir / f"{self.name}.dv.lock"

    def sources(self):
        paths = [self.dir / f"{self.name}.design.md", self.doc_spec_path] + [self.spec_path(v) for v in self.doc.get("views", [])]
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
        hashes = {"_doc": digest(doc.get("title"), doc.get("goals"))}
        for spec in self.specs():
            svg = self.image(spec["view"])
            hashes[spec["view"]] = digest(spec.get("caption"), spec.get("lines"), svg.read_text() if svg.exists() else None)
        return hashes
