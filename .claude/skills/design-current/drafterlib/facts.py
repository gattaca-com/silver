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
                "edges": sorted(self.edges, key=lambda e: (e["from"], e["to"], e["kind"], e.get("via", ""))), "flow": self.flow, "problems": self.problems}

    def write(self, path):
        Path(path).write_text(yaml.safe_dump(self.dump(), sort_keys=False, allow_unicode=True, width=200))


class Notes:
    """`<design>.notes.yaml`: the agent's words, keyed by fact id. `design-drafter draw-from-code` only appends empty entries and reports (`GUARD/FORMAT`)."""

    # `overview` is one paragraph; `terms` maps a word to its definition; a `roles` entry holds `text` and `purpose`.
    SECTIONS = ("overview", "terms", "roles", "cargo", "shows", "names", "facts")
    EMPTY = {"overview": "", "facts": {"edges": []}}
    KEYED = ("roles", "cargo", "shows", "names")        # `NOTES/KEY`: sections keyed by a fact id or a view
    PREFIXES = ("back:", "write:", "fail:", "pass:", "reply:")        # a cargo keyed by a fact id with a prefix
    # `GUARD/FORMAT`: what a gap asks for, by section, field and key prefix; each `MISSING` line prints it.
    FORMATS = {
        ("overview", "text", ""): "two to five sentences (`DOC/OVERVIEW`)",
        ("roles", "text", ""): "verb first, at most six words (`SHAPE/ROLE`)",
        ("roles", "purpose", ""): "one sentence, at most 20 words (`DOC/PARTS`)",
        ("roles", "closed", ""): "a label, then one sentence (`DOC/CLOSED`)",
        ("cargo", "text", ""): "at most three words (`LINK/CARRIES`)",
        ("cargo", "text", "back:"): "at most four words, naming who (`FLOW/LOOP`)",
        ("cargo", "text", "write:"): "the files, at most three words (`LINK/CARRIES`)",
        ("cargo", "text", "fail:"): "the program's verdict, at most three words, such as \"gaps\" (`GUARD/RETRY`)",
        ("cargo", "text", "pass:"): "the program's verdict, at most three words, such as \"no gaps\" (`GUARD/RETRY`)",
        ("cargo", "text", "reply:"): "what the caller gets back, at most three words, such as \"doc, failed checks\" (`LINK/PAIR`)",
        ("shows", "text", ""): "at most two sentences; open with what you get (`CURRENT/LINES`)",
        ("names", "text", ""): "a name for these files (`SYSTEM/BOUNDARY`)",
    }

    def __init__(self, path):
        self.path = Path(path)
        data = yaml.safe_load(self.path.read_text()) if self.path.exists() else None
        self.data = {key: (data or {}).get(key) or self.EMPTY.get(key, {}) for key in self.SECTIONS}
        self.unknown = {key: value for key, value in (data or {}).items() if key not in self.SECTIONS}       # kept, never deleted (`NOTES/KEY`)
        self.missing, self.stale, self.read = [], [], set()

    def format(self, section, id, field="text"):
        prefix = next((p for p in self.PREFIXES if id.startswith(p)), "")
        return self.FORMATS.get((section, field, prefix)) or self.FORMATS[section, field, ""]

    def entry(self, section, id):
        """The raw entry for `id`, recorded as read so it is no orphan (`NOTES/KEY`)."""
        self.read.add((section, id))
        return self.data[section].get(id)

    def worded(self, section, id, seen=None, field="text"):
        """The `field` of the entry for `id`, or None; a missing one is added empty so the agent fills it in place."""
        entry = self.entry(section, id)
        if isinstance(entry, str) and field != "text":
            entry = self.data[section][id] = {"text": entry}
        if entry is None or (isinstance(entry, dict) and not entry.get(field)):
            if entry is None:
                entry = self.data[section][id] = {"text": "", "seen": seen} if seen else {"text": ""}
            if field != "text":
                entry.setdefault(field, "")
            self.missing.append(f"{section} {id}" + (f" {field}" if field != "text" else "") + f": {self.format(section, id, field)}")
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
            self.missing.append(f"overview: {self.FORMATS['overview', 'text', '']}")
        return text or None

    def unknown_keys(self, facts):
        """`NOTES/KEY`: a section the notes do not have, and an id that no view read and no fact has, such as a mistyped key."""
        names = {n["name"] for n in facts.nodes.values()}
        boxes = {name for name in self.data["names"].values() if isinstance(name, str)}

        def known(section, id):
            if (section, id) in self.read:
                return True
            if section == "cargo" and facts.nodes.get(id, {}).get("form") == "command":
                return False        # `LINK/CARRIES`: a command is worded by what it returns, under `reply:`
            if section == "cargo" and id.startswith("reply:"):
                return bool(facts.nodes.get(id[len("reply:"):], {}).get("call"))        # `LINK/PAIR`: a one-way send returns nothing
            if section in ("roles", "cargo"):
                base = id.split(":", 1)[1] if id.startswith(self.PREFIXES) else id
                return base in facts.nodes or id == "system" or (id.startswith("box:") and id[4:] in boxes)
            return section == "names" and id.startswith(("own:", "in:")) and id.split(":", 1)[1] in names

        found = [f"UNKNOWN SECTION {key}: the notes have {', '.join(self.SECTIONS)}; move its entries or delete it (`NOTES/KEY`)" for key in self.unknown]
        found += [f"ORPHAN {section} {id}: no fact or view has this id; fix the id or delete the entry (`NOTES/KEY`)"
                  for section in self.KEYED for id in self.data[section] if not known(section, id)]
        return found

    def accept(self, facts):
        """Mark every stale wording as reviewed: its `seen` becomes the fact's current hash."""
        for section in ("roles", "cargo"):
            for id, entry in self.data[section].items():
                node = id.split(":", 1)[1] if id.startswith(self.PREFIXES) else id      # a step's way back, write or verdict, or a call's reply
                if isinstance(entry, dict) and node in facts.nodes:
                    entry["seen"] = facts.nodes[node]["seen"]

    def write(self):
        self.path.write_text(yaml.safe_dump(self.data | self.unknown, sort_keys=False, allow_unicode=True, width=200))
