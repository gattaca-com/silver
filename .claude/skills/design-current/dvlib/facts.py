"""What a system is made of, as read from its code (`CURRENT/*`), and the wording an agent adds to it.

Facts are nodes and edges with a `file:line` each. An extractor writes them; nobody edits them.
Notes hold what code cannot say: what the system is for, what each box does and is for, what
each connection carries, the question each view answers, the few terms a newcomer needs, and
the few facts only prose states. Each worded entry keeps a `seen` hash of the fact it
describes, so a code change marks its wording stale instead of silently keeping it.
"""
from pathlib import Path

import yaml

from .design import digest

KINDS = {"process", "part", "store", "channel", "external"}
EDGES = {"send", "write", "read", "call", "next"}


class Facts:
    def __init__(self, system, source, vocabulary):
        self.system, self.source, self.vocabulary = system, source, vocabulary
        self.nodes, self.edges, self.flow, self.problems = {}, [], [], []

    def node(self, id, kind, name, source, text="", **extra):
        assert kind in KINDS, kind
        self.nodes[id] = {"id": id, "kind": kind, "name": name, "source": source, "seen": digest(text or name), **extra}
        return id

    def edge(self, source_id, target_id, kind, source, via=None, **extra):
        assert kind in EDGES, kind
        edge = {"from": source_id, "to": target_id, "kind": kind, "source": source, **extra}
        if via:
            edge["via"] = via
        key = lambda e: (e["from"], e["to"], e["kind"], e.get("via"))
        if all(key(e) != key(edge) for e in self.edges):        # one relation, at its first source
            self.edges.append(edge)

    def children(self, owner):
        return [n for n in self.nodes.values() if n.get("owner") == owner]

    def name(self, id):
        return self.nodes[id]["name"]

    def dump(self):
        return {"system": self.system, "source": self.source,
                "nodes": sorted(self.nodes.values(), key=lambda n: n["id"]),
                "edges": sorted(self.edges, key=lambda e: (e["from"], e["to"], e["kind"], e.get("via", ""))), "flow": self.flow}

    def write(self, path):
        Path(path).write_text(yaml.safe_dump(self.dump(), sort_keys=False, allow_unicode=True, width=200))


class Notes:
    """`<design>.notes.yaml`: the agent's words, keyed by fact id. `dv current` only appends empty entries and reports."""

    # `overview` is one paragraph; `terms` maps a word to its definition; a `roles` entry holds `text` and `purpose`.
    SECTIONS = ("overview", "terms", "roles", "cargo", "shows", "names", "facts")
    EMPTY = {"overview": "", "facts": {"edges": []}}

    def __init__(self, path):
        self.path = Path(path)
        data = yaml.safe_load(self.path.read_text()) if self.path.exists() else None
        self.data = {key: (data or {}).get(key) or self.EMPTY.get(key, {}) for key in self.SECTIONS}
        self.missing, self.stale = [], []

    def worded(self, section, id, seen=None, field="text"):
        """The `field` of the entry for `id`, or None; a missing one is added empty so the agent fills it in place."""
        entry = self.data[section].get(id)
        if isinstance(entry, str) and field != "text":
            entry = self.data[section][id] = {"text": entry}
        if entry is None or (isinstance(entry, dict) and not entry.get(field)):
            if entry is None:
                entry = self.data[section][id] = {"text": "", "seen": seen} if seen else {"text": ""}
            if field != "text":
                entry.setdefault(field, "")
            self.missing.append(f"{section} {id}" + (f" {field}" if field != "text" else ""))
            return None
        if isinstance(entry, str):
            return entry
        if seen and entry.get("seen") != seen:
            self.stale.append(f"{section} {id} (seen {entry.get('seen')}, now {seen})")
        return entry[field]

    def overview(self):
        """`DOC/OVERVIEW`: what the system is for, in a few plain sentences; None until it is written."""
        text = " ".join(self.data["overview"].split())
        if not text:
            self.missing.append("overview")
        return text or None

    def accept(self, facts):
        """Mark every stale wording as reviewed: its `seen` becomes the fact's current hash."""
        for section in ("roles", "cargo"):
            for id, entry in self.data[section].items():
                node = id.split(":", 1)[1] if id.startswith(("back:", "write:")) else id      # a step's way back or write, keyed by the step
                if isinstance(entry, dict) and node in facts.nodes:
                    entry["seen"] = facts.nodes[node]["seen"]

    def write(self):
        self.path.write_text(yaml.safe_dump(self.data, sort_keys=False, allow_unicode=True, width=200))
