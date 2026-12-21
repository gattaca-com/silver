"""What a system is made of, as read from its code (`CURRENT/*`), and the wording an agent adds to it.

Facts are nodes and edges with a `file:line` each. An extractor writes them; nobody edits them.
Notes hold what code cannot say: what the system is for, what each box does and is for, what
each connection carries, the question each view answers, the few terms a newcomer needs, and
the few facts only prose states. Each worded entry keeps a `seen` hash of the fact it
describes, so a code change marks its wording stale instead of silently keeping it.
"""
import re
from pathlib import Path

import yaml

from .design import GoalTexts, digest

KINDS = {"process", "part", "store", "channel", "external"}
EDGES = {"send", "write", "read", "call", "next"}
SYSTEM_KINDS = {"process", "external", "store"}         # `DESIGN/KIND`: drawn at L0 by kind; any other part sits under an owner
FORMS = {"process": {"agent", "program"}, "external": {None}, "store": {"file", "tree"}, "part": {"mode", "step", "module"}}
CHECKERS = {"reader", "reviewer", "user"}
FOLDER_KEYS = ("folder", "brief")       # `DESIGN/FOLDER`: where a component sits, from the skills directory; a leaf agent's one file there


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

    @classmethod
    def load(cls, path, vocabulary):
        data = yaml.safe_load(Path(path).read_text())
        facts = cls(data["system"], data["source"], vocabulary)
        facts.nodes, facts.edges, facts.flow = {n["id"]: n for n in data["nodes"]}, data["edges"], data.get("flow") or []
        return facts

    def children(self, owner):
        return [n for n in self.nodes.values() if n.get("owner") == owner]

    def name(self, id):
        return self.nodes[id]["name"]

    def owned_folder(self, id):
        """`DESIGN/FOLDER`: the folder a component owns; one with a `brief`, or at a root, owns none."""
        node = self.nodes[id]
        folder = node.get("folder", "")
        return folder if node["kind"] == "process" and "/" in folder and not node.get("brief") else None

    def parent_folder(self, id):
        """The folder a component sits in: its folder when it has a `brief`, else the one above it; None at a root."""
        node = self.nodes[id]
        folder = node.get("folder", "")
        return (folder if node.get("brief") else folder.rpartition("/")[0]) or None

    def nearest_owned(self, id, owned):
        """The nearest folder up from a component's own that is in `owned`; a folder no component owns only groups others."""
        folder = self.parent_folder(id)
        while folder and folder not in owned:
            folder = folder.rpartition("/")[0]
        return folder or None

    def roots(self, ids=None):
        return sorted({self.nodes[id]["folder"].split("/")[0] for id in (self.nodes if ids is None else ids) if self.nodes[id].get("folder")})

    def is_answer(self, edge):
        """`LINK/PAIR`: a send that answers a call, by its `answers` key or its answer or output channel."""
        return bool(edge.get("answers")) or self.nodes.get(edge.get("via"), {}).get("form") in ("answer", "output")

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


def parse_guard(cell):
    """A `Guard` cell, `kind · design-drafter <command> · RULE/IDS · checkers`, as the guard fields of a step fact."""
    kind, *rest = [segment.strip() for segment in cell.split(" · ")]
    gate = [c for segment in rest for c in re.findall(r"design-drafter ([\w-]+)", segment)]
    cites = [r for segment in rest for r in re.findall(r"[A-Z]+/[A-Z_*]+", segment)]
    checkers = [c for segment in rest if set(segment.split(", ")) <= CHECKERS for c in segment.split(", ")]
    return {"guard": kind, "gate": gate, "cites": cites, "checkers": checkers}


class DesignFile:
    """`<design>.design.yaml`: the only file the Agent edits in a diff. Its delta sits under `system` or an owner path.

    `merge` lays it over the base facts, each added, changed or removed node and edge with a status, and its words over
    the base notes. Each word it lacks becomes an empty slot in the file, printed as `MISSING` with its format.
    """
    # `MISSING`: what each empty word slot asks for, by field.
    FORMATS = {
        "title": "`<system>: <the change, in a few words> · layered design`",
        "source": "the complaint verbatim in quotes, or an issue ID (`GOAL/WHY`)",
        "problem": "what goes wrong today, one or two sentences (`LEVEL/DECISION`)",
        "decision": "what changes and who gains, one sentence (`LEVEL/DECISION`)",
        "goal": "the goal ids this Problem serves, such as [G1] (`DESIGN/GOAL`)",
        "expected": "what improves at this view, one sentence (`DESIGN/LAYER`)",
        "pairs": "one to four {problem, decision} in this view's terms, as no Problem is homed here (`DESIGN/LAYER`)",
        "signature": "the exact message, command or file format this link carries (`DESIGN/SIG`)",
        "purpose": Notes.FORMATS["roles", "purpose", ""],
        "role": Notes.FORMATS["roles", "text", ""],
        "carries": Notes.FORMATS["cargo", "text", ""],
        "answer": Notes.FORMATS["cargo", "text", "reply:"],
        "back": Notes.FORMATS["cargo", "text", "back:"],
    }
    WORDS = {("roles", "text"): "role", ("roles", "purpose"): "purpose", ("cargo", "text"): "carries", ("reply", "text"): "answer", ("back", "text"): "back"}

    def __init__(self, path):
        self.path = Path(path)
        self.data = yaml.safe_load(self.path.read_text()) or {} if self.path.exists() else {}
        self.missing, self.errors, self.items, self.removed, self.slots, self.links = [], [], {}, [], {}, []
        self.texts = GoalTexts.beside(self.path)
        self.unwritten = []         # goal and Problem texts `<design>.goals.yaml` lacks, which design-goals writes
        self.placed = set()         # the components whose `folder` or `brief` the delta writes

    @property
    def version(self):
        return max((v.get("v", 1) for v in self.data.get("versions") or []), default=1)

    @property
    def goals(self):
        goals = self.data.get("goals") or {}
        return goals if self.texts.data is None else self.texts.merged_goals(goals)

    @property
    def problems(self):
        problems = self.data.get("problems") or []
        return problems if self.texts.data is None else self.texts.merged_problems(problems)

    @property
    def layers(self):
        return self.data.get("layers") or {}

    def sections(self):
        """(owner path or None, delta), `system` first, then owner paths from the shallowest."""
        inside = sorted((self.data.get("inside") or {}).items(), key=lambda item: item[0].count("/"))
        return [(None, self.data.get("system") or {})] + [(path, delta or {}) for path, delta in inside]

    @staticmethod
    def template(base, digest_of_base):
        """`design-drafter template`: the empty design file, with the owner paths and kinds its delta may use."""
        paths = sorted("/".join(DesignFile.path_of(base, n["id"])) for n in base.nodes.values() if n["kind"] == "process" or n.get("form") == "mode")
        kinds = "; ".join(f"{kind} ({', '.join(sorted(f for f in FORMS[kind] if f))})" if FORMS[kind] != {None} else kind for kind in sorted(SYSTEM_KINDS))
        folders = sorted({base.owned_folder(id) for id in base.nodes if base.owned_folder(id)} | set(base.roots()))
        head = ["# The only file you edit in a diff. Fill the delta first, then each empty word; `design-drafter build` lists what is MISSING.",
                f"# system: {kinds}",
                f"# inside: part ({', '.join(sorted(FORMS['part']))}) under one of: {', '.join(paths)}",
                f"# folder: a new component's folder sits in one of: {', '.join(folders) or 'no folder yet; a root is one folder name'}",
                "# Each add, change, remove and link is claimed by a Problem; a link between two components carries a `signature`."]
        body = {"title": "", "base": f"base.facts.yaml @ {digest_of_base}",
                "goals": {"G1": {"source": ""}},
                "system": {"add": [], "change": [], "remove": [], "links": []}, "inside": {},
                "problems": [{"id": "P1", "goal": ["G1"], "changes": []}],
                "prs": [{"id": 1, "problems": ["P1"], "purpose": ""}], "decisions": [], "open": [], "versions": [{"v": 1, "why": ""}]}
        return "\n".join(head) + "\n" + yaml.safe_dump(body, sort_keys=False, allow_unicode=True, width=200)

    @staticmethod
    def path_of(facts, id):
        names = []
        while id:
            names.insert(0, facts.nodes[id]["name"])
            id = facts.nodes[id].get("owner")
        return names

    def over_base(self):
        """Merge over `base.facts.yaml` and `base.notes.yaml` beside the file; their vocabulary is the skill folders'."""
        from .extract_skill import VOCABULARY
        return self.merge(Facts.load(self.path.parent / "base.facts.yaml", VOCABULARY), Notes(self.path.parent / "base.notes.yaml"))

    def resolve(self, name, near=None):
        """The node a name or an owner path names: a child of `near` first, then a top node, then a path down from one."""
        f = self.facts
        named = lambda pool, word: next((n["id"] for n in pool if word in (n["name"], n.get("box"))), None)
        tops = [n for n in f.nodes.values() if not n.get("owner") and n["kind"] != "channel"]
        found = (named(f.children(near), name) if near else None) or named(tops, name)
        if found or "/" not in name:
            return found
        node = None
        for word in name.split("/"):
            node = named(f.children(node) if node else tops, word)
            if not node:
                return None
        return node

    def fail(self, rule, text):
        self.errors.append(f"{rule} {text}")

    def merge(self, facts, notes):
        """Apply the delta: adds, then changes, links and removes, so a link may name a part any section adds."""
        self.facts, self.notes = facts, notes
        folders = {facts.owned_folder(id) for id in facts.nodes}
        roots, base_parents, owners = facts.roots(), {id: facts.nearest_owned(id, folders) for id, n in facts.nodes.items() if n["kind"] == "process"}, {}
        for path, delta in self.sections():
            owner = self.resolve(path) if path else None
            if path and not owner:
                self.fail("DESIGN/OWNER", f"{path}: names no part of the base facts or the delta")
                continue
            if owner and facts.nodes[owner]["kind"] not in ("process", "part"):
                self.fail("DESIGN/KIND", f"{path}: a {facts.nodes[owner]['kind']} owns nothing; an owner is a component or a part")
                continue
            owners[path] = owner
            for entry in delta.get("add") or []:
                self.add(entry, owner)
        for path, delta in self.sections():
            if path in owners:
                for entry in delta.get("change") or []:
                    self.change(entry, owners[path])
                for entry in delta.get("links") or []:
                    self.link(entry, owners[path])
        for path, delta in self.sections():
            if path in owners:
                for entry in delta.get("remove") or []:
                    self.remove(entry, owners[path])
        self.resolve_unders()
        self.check_folders(roots, base_parents)
        return self

    def resolve_unders(self):
        """`LEVEL/OWNER`: each `under` the delta wrote, as the id of a component still there once the removals are done."""
        for node in (n for n in self.facts.nodes.values() if "under" in n):
            path, node["under"] = node["under"], self.resolve(node["under"])
            if not node["under"] or self.facts.nodes[node["under"]]["kind"] != "process":
                node.pop("under")
                self.fail("DESIGN/OWNER", f"under {path}: names no component of the base facts or the delta; `under` names a component, never a skill")

    def check_folders(self, roots, base_parents):
        """`DESIGN/FOLDER`: one component owns each folder below a root. A folder the delta writes sits in a known root,
        and a base component's nearest owned folder (`base_parents`) keeps its owner. A folder no component owns only groups others, in the base and in the delta."""
        f, owner_of = self.facts, {}
        processes = [id for id, n in f.nodes.items() if n["kind"] == "process"]
        for id, folder in ((id, f.owned_folder(id)) for id in processes):
            if folder in owner_of:
                self.fail("DESIGN/FOLDER", f"{f.name(id)}: {owner_of[folder]} owns {folder} already; give one of them a `brief` or its own folder")
            elif folder:
                owner_of[folder] = f.name(id)
        for id in processes:
            node, parent = f.nodes[id], None if id in self.placed else base_parents.get(id)
            if node.get("brief") and not node.get("folder"):
                self.fail("DESIGN/FOLDER", f"{node['name']}: a `brief` needs the `folder` it sits in")
            elif node.get("folder") and roots and f.roots([id])[0] not in roots:
                self.fail("DESIGN/FOLDER", f"{node['name']}: {f.roots([id])[0]} is no known root ({', '.join(roots)}); fix the folder")
            elif parent and "/" in parent and parent not in owner_of:
                self.fail("DESIGN/FOLDER", f"{node['name']}: {parent} is no root and no component's folder; add the component that owns it, or move the folder")

    def add(self, entry, owner):
        kind, form, name = entry.get("kind"), entry.get("form"), str(entry.get("id", ""))
        if (kind in SYSTEM_KINDS) == bool(owner) or form not in FORMS.get(kind, ()):
            where = f"under {'/'.join(self.path_of(self.facts, owner))}" if owner else "under `system`"
            return self.fail("DESIGN/KIND", f"{name}: a {kind} of form {form} cannot sit {where}; `system` takes {', '.join(sorted(SYSTEM_KINDS))}, an owner path takes a part")
        id = f"store:{entry.get('path', name)}" if kind == "store" else f"part:{owner.split(':', 1)[1]}.{name}" if owner else f"{kind}:{name}"
        node = {"id": id, "kind": kind, "name": entry.get("path", name), "source": self.path.name, "seen": digest(name), "status": "proposed",
                **({"owner": owner} if owner else {}), **({"form": form} if form else {}), **({"box": name} if kind == "store" else {})}
        self.place(node, entry)
        if form == "step":
            node.update(parse_guard(entry.get("guard") or "agent-only"), order=self.order(owner, entry.get("after"), id))
            node.update({key: entry[key] for key in ("passes", "exit") if entry.get(key)})
        elif form == "mode":
            node["order"] = max((n.get("order", -1) for n in self.facts.children(owner) if n.get("form") == "mode"), default=-1) + 1
        self.facts.nodes[id] = node
        self.claimable(name, owner, id)
        self.word(entry, id)

    def place(self, node, fields):
        """A component's folder keys, and its `under` as written, which `resolve_unders` turns into an id."""
        if node["kind"] == "process":
            node.update({key: str(fields[key]).strip("/") for key in FOLDER_KEYS + ("under",) if fields.get(key)})
            self.placed |= {node["id"]} if any(fields.get(key) for key in FOLDER_KEYS) else set()

    def order(self, owner, after, id):
        """A new step's place: right after `after`, which hands over to it instead of its old next step; else last."""
        f, siblings = self.facts, [n for n in self.facts.children(owner) if n.get("form") == "step"]
        previous = self.resolve(after, owner) if after else None
        if not previous:
            return max((n["order"] for n in siblings), default=-1) + 1
        for e in f.edges:
            if e["kind"] == "next" and e["from"] == previous and not e.get("back") and f.nodes.get(e["to"], {}).get("owner") == owner:
                f.edges.append({"from": id, "to": e["to"], "kind": "next", "source": self.path.name, "status": "proposed"})
                e["to"] = id
                break
        else:
            f.edges.append({"from": previous, "to": id, "kind": "next", "source": self.path.name, "status": "proposed"})
        return f.nodes[previous]["order"] + 0.5

    def claimable(self, name, owner, item):
        self.items[name] = item
        if owner:
            self.items["/".join(self.path_of(self.facts, owner) + [name])] = item

    def change(self, entry, owner):
        name = str(entry.get("id", ""))
        id = self.resolve(name, owner)
        if not id:
            return self.fail("DESIGN/OWNER", f"change {name}: names no part of the base facts or the delta")
        fields = {key: value for key, value in entry.items() if key != "id"}
        if not fields:
            return self.fail("DESIGN/PRECISE", f"change {name}: changes no field of its own; \"changed inside\" is drawn for it, so drop the entry")
        node = self.facts.nodes[id]
        node["status"] = "proposed"
        node.update(parse_guard(fields["guard"]) if "guard" in fields else {})
        node.update({key: fields[key] for key in ("passes", "exit") if fields.get(key)})
        self.place(node, fields)
        self.claimable(name, owner, id)
        self.word(entry, id)

    def word(self, entry, id):
        """The entry's role and purpose over the notes, keyed by its fact id; an empty one comes back as a slot."""
        words = {key: entry[field] for key, field in (("text", "role"), ("purpose", "purpose")) if entry.get(field)}
        if words:
            old = self.notes.data["roles"].get(id)
            old = old if isinstance(old, dict) else {"text": old} if old else {}
            self.notes.data["roles"][id] = {**old, **words, "seen": self.facts.nodes[id]["seen"]}
        self.slots[id] = entry

    def end(self, name, owner):
        id = self.resolve(str(name), owner)
        if not id:
            self.fail("DESIGN/OWNER", f"{name}: names no part of the base facts or the delta")
        return id

    def link(self, entry, owner):
        a, b = self.end(entry.get("from"), owner), self.end(entry.get("to"), owner)
        if not a or not b:
            return
        f, via = self.facts, entry.get("via")
        stores = [f.nodes[x]["kind"] == "store" for x in (a, b)]
        kind = entry.get("kind") or ("send" if via or f.nodes[b]["kind"] == "external" else "read" if stores[0] else "write")
        if kind == "read" and stores[0]:
            a, b = b, a
        key = (a, b, kind, f"channel:{via}" if via else None)
        edge = next((e for e in f.edges if (e["from"], e["to"], e["kind"], e.get("via")) == key), None) or {"from": a, "to": b, "kind": kind, "source": self.path.name}
        edge.update(status="proposed", **({"back": True} if entry.get("back") is not None else {}), **({"signature": entry["signature"]} if "signature" in entry else {}))
        # A send with no channel, such as a program's printout to the User, keeps its words on the edge.
        edge.update({key: entry[key] for key in ("copies",) + (() if via else ("carries",)) if entry.get(key)})
        if via:
            command = f.nodes[b].get("form") == "program"
            channel = f.nodes.setdefault(f"channel:{via}", {"id": f"channel:{via}", "kind": "channel", "name": via, "source": self.path.name, "seen": digest(via),
                                                           "form": "command" if command else "message", **({"call": True} if command or "answer" in entry else {})})
            edge["via"] = channel["id"]
            self.cargo(entry, "carries", channel["id"])
            self.cargo(entry, "answer", f"reply:{channel['id']}")
        if kind == "write":
            f.nodes[b].setdefault("writer", a)
        if edge.get("back"):
            self.cargo(entry, "back", f"back:{a}")
        if edge not in f.edges:
            f.edges.append(edge)
        self.items[self.name(entry)] = edge
        self.links.append((entry, edge))

    def cargo(self, entry, field, key):
        if entry.get(field):
            self.notes.data["cargo"][key] = {"text": entry[field]}
        self.slots[key] = entry

    def remove(self, entry, owner):
        name = str(entry.get("id", ""))
        if " > " in name:
            a, b = (self.end(end, owner) for end in name.split(" > ", 1))
            gone = [e for e in self.facts.edges if {e["from"], e["to"]} == {a, b}]
            if not gone and a and b:
                self.fail("DESIGN/OWNER", f"remove {name}: the base facts hold no link between them")
        else:
            id = self.end(name, owner)
            if not id:
                return
            ids = {id}
            while grown := {n["id"] for n in self.facts.nodes.values() if n.get("owner") in ids} - ids:
                ids |= grown
            nodes = [dict(self.facts.nodes.pop(x), status="removed") for x in sorted(ids)]
            self.removed += nodes
            self.items[name] = next(n for n in nodes if n["id"] == id)
            gone = [e for e in self.facts.edges if e["from"] in ids or e["to"] in ids]
        self.facts.edges = [e for e in self.facts.edges if e not in gone]
        self.removed += [dict(e, status="removed") for e in gone]
        self.items.setdefault(name, self.removed[-1] if gone else None)

    def ask(self, notes, views, homed):
        """After the cut: each word the notes asked for that belongs to the delta, and each empty field of the file, becomes a slot."""
        for section in ("roles", "cargo"):
            for key, value in notes.data[section].items():
                entry = self.slots.get(key)
                if entry is None or not isinstance(value, dict):
                    continue
                fields = (("text", "role"), ("purpose", "purpose")) if section == "roles" else \
                    (("text", "answer" if key.startswith("reply:") else "back" if key.startswith("back:") else "carries"),)
                for note_field, field in fields:
                    if note_field in value and not value[note_field] and not entry.get(field):
                        self.slot(entry, field, self.name(entry))
        for entry, edge in self.links:
            if edge["kind"] != "next" and self.components(edge) and not entry.get("signature"):
                self.slot(entry, "signature", self.name(entry))
        if not self.data.get("title"):
            self.slot(self.data, "title", "the doc")
        texts = GoalTexts.FIELDS
        for (key, goal), merged in zip((self.data.get("goals") or {}).items(), self.goals.values()):
            for field in ("title", "source", "problem", "decision"):
                if self.texts.data is not None and field in texts["goals"]:
                    self.unwritten += [f"goal {key} {field}"] if not merged.get(field) else []
                elif not goal.get(field):
                    self.slot(goal, field, f"goal {key}", "one or two words" if field == "title" else None)
        for problem, merged in zip(self.data.get("problems") or [], self.problems):
            for field in ("goal", "problem", "decision"):
                if self.texts.data is not None and field in texts["problems"]:
                    self.unwritten += [f"problem {problem.get('id')} {field}"] if not merged.get(field) else []
                elif not problem.get(field):
                    self.slot(problem, field, f"problem {problem.get('id')}")
        layers = self.data["layers"] = self.layers
        for view in views:
            layer = layers[view] = layers.get(view) or {}
            if not layer.get("expected"):
                self.slot(layer, "expected", f"layers.{view}")
            if view not in homed and not layer.get("pairs"):
                self.slot(layer, "pairs", f"layers.{view}")
        return self.missing

    @staticmethod
    def name(entry):
        return str(entry.get("id") or f"{entry.get('from')} > {entry.get('to')}")

    def components(self, edge):
        """`DESIGN/SIG`: an edge between two components, so the implementer needs its exact signature."""
        top = lambda id: self.facts.nodes[id].get("owner") and top(self.facts.nodes[id]["owner"]) or id
        return top(edge["from"]) != top(edge["to"])

    def slot(self, entry, field, where, format=None):
        entry.setdefault(field, "")
        self.missing.append(f"{where} {field}: {format or self.FORMATS[field]}")

    def write(self):
        text = self.path.read_text()
        head = "".join(line + "\n" for line in text.splitlines() if line.startswith("#") and text.startswith("#"))
        self.path.write_text(head + yaml.safe_dump(self.data, sort_keys=False, allow_unicode=True, width=200))
