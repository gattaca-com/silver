"""Facts to a current-design doc (`CURRENT/*`): the inventory, the doc spec and view specs in the existing kinds.

The hand-tuned renderers stay the only drawing code. This module only cuts: it picks what each
view holds, places areas on the grid, and folds what a renderer refuses. Every fold is named in
the inventory's `Not drawn` section, so the cut never drops a fact silently.
"""
import re
from collections import defaultdict
from os.path import commonprefix
from pathlib import Path
from types import SimpleNamespace

import yaml

from .design import Zoom, component_boxes, digest, far_ends, view_label
from .kinds import make_view
from .svg import MAX_CHIPS, MAX_RUNS, MAX_WORDS, Refusal, words

MAX_OUTS = 2       # stubs per grid area before the rest are folded (`LEVEL/SPAN`)
SCREEN = 730      # `LAYOUT/SCREEN`
FLOW_COLUMNS = {"state": "State", "on_disk": "On disk", "event": "Event", "runs": "Runs", "next": "Next", "guard": "Guard", "source": "Source"}


def quote(name):
    return f"`{name}`"


def counted(n, noun):
    return f"{n} {noun}{'' if n == 1 else 's'}"


def suffix(pattern):
    return pattern.removeprefix("<design>").removeprefix(".<view>")


class StoreBox:
    """`SYSTEM/BOUNDARY`: file types with the same writers and readers, plus the groups of its lane writer that the notes give its name."""

    def __init__(self, name, writer):
        self.name, self.writer = name, writer
        self.groups, self.stores, self.writers, self.readers = [], [], [], []
        self.out = False

    @property
    def id(self):
        return f"box:{self.name}"

    def add(self, group, stores, writers, readers):
        self.groups.append(group)
        self.stores += stores
        self.writers = list(dict.fromkeys(self.writers + writers))
        self.readers = list(dict.fromkeys(self.readers + readers))


class Owners:
    """`LEVEL/OWNER`: a component starts at its `under`, else at the component of its folder, else at the system.
    While a caller sits outside its owner, the owner goes up one. Only sends between components count, answers do not.
    The first mode of the owner, in the modes' order, whose steps ask it draws it, as a box in a pipeline and as a line's far end in a step view.
    A component no step of its owner asks is an orphan: no view of its owner draws its box, so none of its own views is drawn.

    An `under` never lifts: a caller outside it is a refusal. A lift, a component every caller sits below,
    and an orphan get a warning; a refused state gets none.
    """

    def __init__(self, facts, sends, modal):
        self.f = f = facts
        self.modal = modal
        processes = sorted(id for id, n in f.nodes.items() if n["kind"] == "process")
        folders = {f.owned_folder(id): id for id in processes if f.owned_folder(id)}
        self.warnings, self.refusals = [], []
        self.start = {id: f.nodes[id].get("under") or folders.get(f.nearest_owned(id, folders)) for id in processes}
        for id in processes:
            if self.start[id] and id in self.chain(self.start[id], self.start):
                self.refuse_loop(id)
        self.of = dict(self.start)
        self.first_asking_mode = defaultdict(dict)
        callers = defaultdict(set)
        self.orphans = {}
        for e in sends:
            a, b = self.component(e["from"]), self.component(e["to"])
            if b in self.start and a != b and not f.is_answer(e):
                callers[b].add(a)
                asking = self.first_asking_mode[a]
                if f.nodes.get(mode := f.nodes[e["from"]].get("owner"), {}).get("form") == "mode" and f.nodes[asking.get(b, mode)]["order"] >= f.nodes[mode]["order"]:
                    asking[b] = mode
        self.lift([id for id in processes if not f.nodes[id].get("under")], callers)
        for id in processes:
            self.judge(id, {c for c in callers[id] if id not in self.chain(c)})
        if self.refusals:
            self.warnings = []

    def refuse_loop(self, id):
        """An `under` that puts a component inside itself; folders alone never make a loop."""
        start = self.start
        loop, x = [id], start[id]
        while x != id:
            loop.append(x)
            x = start[x]
        culprit = next((x for x in sorted(loop, key=self.f.name) if self.f.nodes[x].get("under")), id)
        self.refusals.append(f"LEVEL/OWNER {self.f.name(culprit)}: `under: {self.f.name(start[culprit])}` puts it inside itself; drop the `under`")
        start[culprit] = None

    def component(self, id):
        """The process or external a part sits in, by the facts alone."""
        while self.f.nodes[id].get("owner"):
            id = self.f.nodes[id]["owner"]
        return id

    def asks(self, owner, id):
        return owner is None or id in self.first_asking_mode[owner]

    def lift(self, ids, callers):
        """Each owner goes up until it holds every caller. Lifting one can leave another's caller outside, so repeat until nothing moves."""
        moved = True
        while moved:
            moved = False
            for id in ids:
                while any(not self.holds(self.of[id], c) for c in callers[id]):
                    self.of[id], moved = self.of[self.of[id]], True

    def judge(self, id, callers):
        name, owner = self.f.name, self.start[id]
        outside = sorted(name(c) for c in callers if not self.holds(self.of[id], c))
        if self.f.nodes[id].get("under"):
            if outside:
                self.refusals.append(f"LEVEL/OWNER {name(id)}: `under: {name(owner)}`, but {', '.join(outside)} calls it from outside; drop the `under` or move the caller")
            elif not self.asks(owner, id):
                self.refusals.append(f"LEVEL/OWNER {name(id)}: `under: {name(owner)}`, but no step of {name(owner)} asks it, so no view draws it; drop the `under`")
            return
        lifted = sorted(name(c) for c in callers if not self.holds(owner, c))
        only = self.only_callers(id, callers)
        if not self.asks(self.of[id], id):
            self.orphan(id, self.orphan_reason(id, lifted, only))
        elif lifted:
            self.warnings.append(f"LEVEL/OWNER {name(id)}: drawn at L{self.level(id)}, its folder says L{self.level(id, self.start)}, "
                                 f"because {', '.join(lifted)} calls it. Move its folder up.")
        elif only and all(self.level(c) > self.level(id) for c in callers):
            self.warnings.append(f"LEVEL/OWNER {name(id)}: at L{self.level(id)}, but {only}")

    def only_callers(self, id, callers):
        """The advice for a component every caller sits below: who calls it, and where its folder belongs. None when a caller sits beside it."""
        name, holder = self.f.name, self.common(callers)
        if not (callers and holder and self.of[id] in [None] + self.chain(holder)[:-1]):
            return None
        named = ", ".join(f"{name(c)} (L{self.level(c)})" for c in sorted(callers, key=name))
        under = f", or write `under: {name(holder)}`" if self.asks(holder, id) else ""
        return f"only {named} call{'s' if len(callers) == 1 else ''} it. Move its folder there{under}."

    def orphan_reason(self, id, lifted, only):
        name, owner = self.f.name, self.f.name(self.of[id])
        if lifted:
            return f"{', '.join(lifted)} calls it from outside {name(self.start[id])}, so it rises to {owner}, where no step asks it. Move its folder up."
        return f"no step of {owner} asks it, and {only}" if only else f"no step of {owner} asks it. Have a step of {owner} ask it."

    def orphan(self, id, why):
        self.orphans[id] = why
        line = f"LEVEL/OWNER {self.f.name(id)}: no view of {self.f.name(self.of[id])} draws its box, so none of its views is drawn: {why}"
        self.warnings.append(line)
        return line

    def hidden(self, id):
        """A component that is an orphan, or sits inside one: no view above draws its box."""
        return any(x in self.orphans for x in self.chain(id))

    def chain(self, id, owners=None):
        """The components that own `id`, from the top down, then `id` itself."""
        owners, ids = owners or self.of, []
        while id and id not in ids:
            ids.insert(0, id)
            id = owners.get(id)
        return ids

    def holds(self, owner, id):
        return owner is None or owner in self.chain(id)

    def common(self, ids):
        """The deepest component that is, or holds, each of `ids`; None for the system."""
        return (commonprefix([self.chain(id) for id in ids]) or [None])[-1]

    def level(self, id, owners=None):
        """The level of the view that draws a component as a box: an owner with a modes view adds two, since its mode views draw the box;
        any other owner adds one."""
        return sum(2 if owner in self.modal else 1 for owner in self.chain(id, owners)[:-1])

    def holder(self, id):
        """The part whose view draws a component: its owner, or the owner's first mode that asks it when the owner has a modes view."""
        owner = self.of.get(id)
        return self.first_asking_mode[owner].get(id, owner) if owner in self.modal else owner

    def name_of(self, id):
        return self.f.name(holder) if (holder := self.holder(id)) else "system"


class CurrentDesign:
    def __init__(self, facts, notes, prefix):
        self.f, self.notes, self.prefix = facts, notes, Path(prefix)
        self.name = self.prefix.name
        self.vocab = facts.vocabulary
        self.sends = [e for e in facts.edges if e["kind"] == "send"]
        for e in notes.data["facts"].get("edges", []):
            noted = dict(e, kind="send")
            if e["from"] not in facts.nodes or e["to"] not in facts.nodes:
                facts.problems.append(f"STALE edge {e['from']} → {e['to']}: delete it from the notes' facts.edges")
            elif not any((x["from"], x["to"], x.get("via")) == (e["from"], e["to"], e.get("via")) for x in self.sends):
                self.sends.append(noted)
        self.specs, self.left, self.folds, self.folded = {}, {}, [], []
        self.gone = {}          # a diff's removed nodes, by id
        self.life = self.lifecycle_edges()
        processes = sorted(n["id"] for n in facts.nodes.values() if n["kind"] == "process")
        self.modes = {process: sorted((c for c in facts.children(process) if c.get("form") == "mode" and facts.children(c["id"])), key=lambda c: c["order"])
                      for process in processes}
        self.piped = {m["id"] for process, ms in self.modes.items() for m in ms if facts.nodes[process].get("form") == "program" or self.single_calls(m["id"])}
        self.straight = {process for process, ms in self.modes.items() if len(ms) == 1 and ms[0]["id"] in self.piped}
        self.owners = Owners(facts, self.sends, {process for process, ms in self.modes.items() if ms and process not in self.straight})
        self.clashing = set()
        self.clashing = self.clashing_modes()

    # ---- status, from a diff's merge; a current design has none
    @staticmethod
    def proposed(*items):
        return any(item and item.get("status") == "proposed" for item in items)

    def status(self, *items):
        return {"status": "proposed"} if self.proposed(*items) else {}

    def node(self, id):
        return self.f.nodes.get(id) or self.gone[id]

    def up(self, id):
        return self.node(id).get("owner") or self.owners.holder(id)

    def chain(self, id):
        """The ids from the top owner down to `id`."""
        ids = []
        while id:
            ids.insert(0, id)
            id = self.up(id)
        return ids

    def changed(self, id):
        """"changed inside": a box drawn as it was, with a proposed or removed part under it."""
        if self.f.nodes[id].get("status") == "proposed":
            return {}
        under = [n for n in self.f.nodes.values() if n.get("status") == "proposed"] + list(self.gone.values())
        return {"changed": True, "note": "changed inside"} if any(id in self.chain(n["id"])[:-1] for n in under) else {}

    # ---- wording, from the notes
    def role(self, id):
        return self.notes.worded("roles", id, self.node(id)["seen"])

    def purpose(self, id):
        """What a box is for, in one plain sentence, from the same notes entry as its role: the inventory's `Purpose`, and a row of `DOC/PARTS`."""
        return self.notes.worded("roles", id, self.f.nodes[id]["seen"] if id in self.f.nodes else None, field="purpose")

    def parts(self, spec, ids, order=None):
        """Each box drawn, in reading order, with its purpose. `build` keeps the rows `DOC/PARTS` asks for."""
        from .design import box_names
        rows = [{"name": name, "purpose": self.purpose(ids[name])} for name in order or box_names(spec) if name in ids]
        rows = [row for row in rows if row["purpose"]]
        if rows:
            spec["lines"]["parts"] = rows

    def ids(self, owner=None):
        """Drawn name → fact id, for the children of `owner`, or for the processes and externals."""
        nodes = self.f.children(owner) if owner else [n for n in self.f.nodes.values() if n["kind"] in ("process", "external")]
        return {n["name"]: n["id"] for n in nodes}

    def cargo(self, channel):
        """What a channel carries; an event is its own name and a command its own request, so the notes are never asked to word either."""
        node = self.f.nodes.get(channel)
        if node and node.get("form") in ("event", "command"):
            return None
        return self.notes.worded("cargo", channel, node["seen"] if node else None)

    def reply_of(self, send):
        """`LINK/PAIR`: what the sender of a call gets back, from its answer channel's cargo or the notes' `reply:` words; None for a one-way send."""
        answer = next((a for a in self.sends if a.get("answers") == send.get("via") and a["to"] == send["from"]), None)
        if answer:
            return self.cargo(answer["via"])
        node = self.f.nodes.get(send.get("via"), {})
        return self.notes.worded("cargo", f"reply:{node['id']}", node["seen"]) if node.get("call") else None

    def event_words(self, event):
        """`FLOW/LOOP`: an event as a label, in the notes' plain words, else its own name."""
        entry = self.notes.entry("cargo", f"channel:{event}")
        return (entry.get("text") if isinstance(entry, dict) else entry) or event

    def back_words(self, step):
        """The label of a "repeat step" way back, worded in the notes under `back:<step id>`."""
        return self.notes.worded("cargo", f"back:{step}", self.f.nodes[step]["seen"])

    def group_stores(self):
        """`SYSTEM/BOUNDARY`: each store by its writers and readers, lifted to their top owners.

        A store only its writer reads is owned state, a row of that writer. The others group by writers and readers, and
        groups of one lane writer that the notes give one name are one box.
        """
        f, grouped = self.f, self.vocab.get("grouped", [])
        ends = defaultdict(lambda: ({}, {}))
        for e in f.edges:
            if e["kind"] in ("write", "read") and f.nodes[e["to"]]["kind"] == "store":
                ends[e["to"]][e["kind"] == "read"][self.top(e["from"])] = True
        self.owned, self.inputs, groups = defaultdict(list), defaultdict(list), {}
        for store in sorted(ends):
            writers, readers = (sorted(ids, key=f.name) for ids in ends[store])
            if not writers:         # `SYSTEM/BOUNDARY`: nothing in the system writes it, so it is an input of its first reader
                self.inputs[readers[0]].append(store)
                continue
            if len(writers) == 1 and set(readers) <= set(writers):
                self.owned[writers[0]].append(store)
                continue
            id = (f"group:{'+'.join(map(f.name, writers))}>{'+'.join(map(f.name, readers))}" if f.nodes[store].get("form") in grouped
                  else f"group:{f.name(store)}")
            groups.setdefault(id, (writers, readers, []))[2].append(store)
        boxes = {}
        for k, (id, (writers, readers, stores)) in enumerate(sorted(groups.items()), 1):
            writer = next((w for w in writers if w not in readers), writers[0])
            name = next((f.nodes[s]["box"] for s in stores if f.nodes[s].get("box")), None) or self.notes.worded("names", id) or f"files {k}"
            boxes.setdefault((writer, name), StoreBox(name, writer)).add(id, stores, writers, readers)
        self.store_boxes = list(boxes.values())

    def box_role(self, box):
        """A box's role in the notes, or the role a design file gave its only file."""
        return self.notes.worded("roles", box.id) or (self.notes.worded("roles", box.stores[0]) if len(box.stores) == 1 else None)

    def own_name(self, component):
        """The owned-state row of a component's private files; a name the notes leave empty gives no row."""
        worded = self.notes.worded("names", f"own:{self.f.name(component)}")
        return "files" if worded is None else worded

    def box_of(self, store):
        box = next((box for box in self.store_boxes if store in box.stores), None)
        return box.name if box else self.own_name(self.f.nodes[store]["writer"])

    def shared(self, name):
        """A name two parts carry, such as a `Show` step in two modes: no single inventory row can hold its role."""
        return sum(1 for n in self.f.nodes.values() if n["name"] == name and n["kind"] != "channel") > 1

    def channel_name(self, id):
        return self.f.nodes[id]["name"] if id in self.f.nodes else id.split(":", 1)[1]

    def top(self, id):
        """The component of L0 a part belongs to: hand-offs between steps lift to the system view this way."""
        while id in self.f.nodes and self.up(id):
            id = self.up(id)
        return id

    def label(self, node):
        table = self.vocab.get(node["kind"])
        return table.get(node.get("form")) if isinstance(table, dict) else table

    # ---- views
    def lifted_sends(self):
        """Every send between two components, lifted from parts to their top owners; a step's send yields to a direct one."""
        f, lifted, direct = self.f, {}, {(e["from"], e["to"]) for e in self.sends}
        for e in self.sends:
            a, b = f.nodes.get(self.top(e["from"])), f.nodes.get(self.top(e["to"]))
            if not a or not b or a["id"] == b["id"]:
                continue
            if (e["from"], e["to"]) != (a["id"], b["id"]) and (a["id"], b["id"]) in direct:
                continue
            lifted.setdefault((a["id"], b["id"], e.get("via")), e)
        return [(a, b, e) for (a, b, _), e in lifted.items()]

    def paired_sends(self):
        """`LINK/PAIR`: the sends between one pair of components, as one line the way of the request, with the answer as `back`.

        An answer goes to an external, or travels on an answer or output channel. A pair that is not one request and one answer stays apart.
        """
        f, pairs = self.f, defaultdict(list)
        for a, b, e in self.lifted_sends():
            pairs[frozenset((a, b))].append((a, b, e))
        is_answer = lambda a, b, e: f.nodes[b]["kind"] == "external" or f.is_answer(e)
        paired = []
        for sends in pairs.values():
            requests, answers = [s for s in sends if not is_answer(*s)], [s for s in sends if is_answer(*s)]
            if len(requests) == 1 and len(answers) == 1 and answers[0][0] == requests[0][1]:
                paired.append((*requests[0], answers[0][2]))
            else:
                paired += [(*s, None) for s in sends]
        return paired

    def call_rank(self, id):
        """Where a part sits in its owner's written order, from the top owner down: a component asked first ranks first."""
        rank = []
        while id in self.f.nodes:
            rank.insert(0, self.f.nodes[id].get("order", 0))
            id = self.f.nodes[id].get("owner")
        return rank

    def who_view(self):
        """`CURRENT/CUT`: L0 as who runs and who asks whom, a grid on the system's canvas. No store, chip or cargo is drawn.

        The component an external enters sits first, with one part it asks to its right: one that asks what the entered
        one asks, else its first program. The rest fill the rows under them, in the order they are first asked. A pair that talks both ways is one two-way line from the side that asks.
        """
        f, name = self.f, self.f.name
        processes = {n["id"] for n in f.nodes.values() if n["kind"] == "process" and not self.owners.of.get(n["id"])}
        is_answer = lambda b, e: f.nodes[b]["kind"] == "external" or f.is_answer(e)
        ways, asks, first_asked, orange, calls = defaultdict(set), set(), {}, set(), set()
        for a, b, e in self.lifted_sends():
            ways[frozenset((a, b))].add((a, b))
            orange |= {frozenset((a, b))} if self.proposed(e) else set()
            calls |= {frozenset((a, b))} if f.nodes.get(e.get("via"), {}).get("call") else set()
            if not is_answer(b, e):
                asks.add((a, b))
            if b in processes:
                first_asked[b] = min(first_asked.get(b, [999]), self.call_rank(e["from"]))
        lines = []
        for pair, directions in ways.items():
            asked = [d for d in directions if d in asks] or sorted(directions)
            if len(asked) > 1:
                raise Refusal("CURRENT/CUT", f"{' and '.join(sorted(map(name, pair)))} ask each other")
            lines.append((*asked[0], len(directions) == 2 or pair in calls))
            if asked[0][0] in processes and asked[0][1] not in processes:
                raise Refusal("CURRENT/CUT", f"{name(asked[0][0])} asks the external {name(asked[0][1])}, which the grid cannot draw")
        entries = [(a, b, both) for a, b, both in lines if f.nodes[a]["kind"] == "external"]
        if not entries:
            raise Refusal("CURRENT/CUT", "no external enters the system")
        entered = entries[0][1]
        asked = {b for a, b, _ in lines if a == entered and b in processes}
        # a part that asks what the entered one also asks sits beside it, so both reach down into one row; else the first program
        owners = sorted((b for b in asked if any(a == b and c in asked for a, c, _ in lines)), key=name)
        top = [entered] + (owners or sorted((b for b in asked if f.nodes[b].get("form") == "program"), key=name))[:1]
        orange_ends = {id for pair in orange for id in pair}      # a part an orange line joins sits after the rest of its row, so the trees nest
        row = dict.fromkeys(top, 1)
        while grown := {b: max(2, row[a] + 1) for a, b, _ in lines if a in row and b in processes and b not in row}:
            row |= grown        # a part sits one row under the part that first asks it; the top row's parts ask into row 2
        rows = defaultdict(list)
        for id in sorted(processes - set(top), key=lambda id: (id in orange_ends, first_asked.get(id, [999]), name(id))):
            rows[row.get(id, 2)].append(id)
        place = {id: (k + 1, 1) for k, id in enumerate(top)} | {id: (k + 1, r) for r, ids in rows.items() for k, id in enumerate(ids)}
        areas = [{"name": name(id), **({"label": self.label(f.nodes[id])} if self.label(f.nodes[id]) else {}), "col": col, "row": row,
                  **self.status(f.nodes[id]), **self.changed(id)} for id, (col, row) in place.items()]
        ins = [{"external": name(a), **({"label": self.label(f.nodes[a])} if self.label(f.nodes[a]) else {}), "to": name(b), **({"answered": True} if both else {})}
               for a, b, both in entries]
        flows = [{"from": name(a), "to": name(b), **({"answered": True} if both else {}), **({"status": "proposed"} if frozenset((a, b)) in orange else {})}
                 for a, b, both in sorted(lines, key=lambda line: (place.get(line[1], (0, 0))[::-1])) if a in processes]
        handed = [box for box in self.store_boxes if box.writer not in processes and self.proposed(*[f.nodes[s] for s in box.stores])
                  and any(r in processes for r in box.readers)]      # a new file a person hands in: a box of its own, read by its readers
        for k, box in enumerate(handed):
            areas.append({"name": box.name, "label": self.label(f.nodes[box.stores[0]]), "col": len(rows[2]) + k + 1, "row": 2, "status": "proposed",
                          **({"role": self.box_role(box)} if self.box_role(box) else {})})
            flows += [{"from": name(r), "to": box.name, "label": "reads", "status": "proposed"} for r in box.readers if r in processes]
        legend = {key: self.vocab["legend"][key] for key in ("send", "answered")}
        picture = {"tile": f.system, "label": "SYSTEM", **({"role": self.role_of_system()} if self.role_of_system() else {}),
                   "areas": areas, "in": ins, "flow": flows, "out": [], "legend": {"message": legend["send"], "answered": legend["answered"]}}
        spec = self.spec("L0", "focus", f"L0 · SYSTEM · {f.system}", picture)
        make_view(spec, self.design_stub()).draw()
        left = self.store_flows(spec, processes)
        self.parts(spec, self.ids())
        self.absent = [n for n in f.nodes.values() if n["kind"] == "external" and n["id"] not in {a for a, _, _ in entries}]
        return spec, left

    def store_flows(self, spec, processes):
        """A proposed store at L0, as a line from its writer to each reader that names it (`SYSTEM/BOUNDARY`); one the grid refuses is not drawn."""
        f, left = self.f, []
        for box in self.store_boxes:
            edges = [e for e in f.edges if e["kind"] in ("write", "read") and e["to"] in box.stores]
            if not self.proposed(*[f.nodes[s] for s in box.stores], *edges) or box.writer not in processes:
                continue
            for reader in (r for r in box.readers if r in processes and r != box.writer):
                flow = {"from": f.name(box.writer), "to": f.name(reader), "label": box.name, "status": "proposed"}
                if any({fl["from"], fl["to"]} == {flow["from"], flow["to"]} for fl in spec["picture"]["flow"]):
                    left.append(f"{quote(box.name)} from {quote(flow['from'])} to {quote(flow['to'])}: the two already share a line")
                    continue
                spec["picture"]["flow"].append(flow)
                try:
                    make_view(spec, self.design_stub()).draw()
                except Refusal as refusal:
                    spec["picture"]["flow"].remove(flow)
                    left.append(f"{quote(box.name)} from {quote(flow['from'])} to {quote(flow['to'])}: {refusal}")
        return left

    def role_of_system(self):
        return self.notes.worded("roles", "system")

    def system_view(self):
        """`CURRENT/CUT`: components and the stores between them (`SYSTEM/BOX`, `SYSTEM/BOUNDARY`).

        `CURRENT/FOLD`: only a helper with its lines, and a further reader of the way out, fold. A message or a write between
        two drawn boxes that the lanes refuse fails the current design with `SYSTEM/FIT`.
        """
        f, vocab = self.f, self.vocab
        components = [n for n in f.nodes.values() if n["kind"] in ("process", "external")]
        name = f.name
        sends = self.paired_sends()
        talks = defaultdict(set)
        for a, b, _, _ in sends:
            talks[a].add(b)
            talks[b].add(a)
        writing = {w for box in self.store_boxes for w in box.writers}
        helpers = {n["id"] for n in components if n["kind"] == "process" and len(talks[n["id"]]) == 1 and n["id"] not in writing}
        entered = {b for a, b, _, _ in sends if f.nodes[a]["kind"] == "external"}
        for box in self.store_boxes:        # `SYSTEM/LOOP`: the way out; a reader writes it, and nobody enters that reader from outside
            box.out = box.writer not in entered and any(box.writer in other.readers for other in self.store_boxes if other is not box)
        lanes = sorted((box for box in self.store_boxes if not box.out), key=lambda box: (box.writer not in entered, name(box.writer), [name(r) for r in box.readers]))
        external = lambda box: any(f.nodes[r]["kind"] == "external" for r in box.readers)
        outs = sorted((box for box in self.store_boxes if box.out), key=lambda box: (not external(box), -len(box.readers), box.name))
        writers = list(dict.fromkeys(box.writer for box in lanes))
        order = [n for n in components if n["kind"] == "external"] + [f.nodes[w] for w in writers]
        order += [n for n in components if n not in order]

        nodes = {}
        for n in order:
            node = {"name": n["name"], "kind": "external" if n["kind"] == "external" else "tile"}
            if self.label(n):
                node["label"] = self.label(n)
            if self.role(n["id"]):
                node["role"] = self.role(n["id"])
            if n["id"] in self.owned and self.own_name(n["id"]):
                node["rows"] = [{"text": self.own_name(n["id"])}]
            for store in self.inputs.get(n["id"], []):
                node.setdefault("rows", []).append({"text": self.notes.worded("names", f"in:{f.name(store)}") or f"reads {f.name(store)}"})
            nodes[n["name"]] = node
        for box in lanes + outs:
            nodes[box.name] = {"name": box.name, "kind": "tcache", "label": vocab["store"], "cells": False}
            if self.box_role(box):
                nodes[box.name]["role"] = self.box_role(box)

        required, foldable = [], defaultdict(list)      # foldable: a helper with its lines, then each further read, in fold order
        for box in lanes + outs:
            required += [{"from": name(w), "to": box.name, "link": "write"} for w in box.writers]
            first = next((r for r in box.readers if f.nodes[r]["kind"] == "external"), None) if box.out else None
            for r in box.readers:
                ref = {"from": box.name, "to": name(r), "link": "ref"}
                if r in helpers:
                    foldable[r].append(ref)
                elif box.out and r != first:
                    foldable[box.name, r].append(ref)
                else:
                    required.append(ref)
        for a, b, e, answer in sends:
            edge = {"from": name(a), "to": name(b), "queue": self.channel_name(e["via"])}
            if self.cargo(e["via"]):
                edge["carries"] = self.cargo(e["via"])
            if answer:
                edge["back"] = self.cargo(answer["via"]) or self.channel_name(answer["via"])
            helper = next(iter({a, b} & helpers), None)
            (foldable[helper] if helper else required).append(edge)
        units = sorted(foldable, key=lambda unit: (isinstance(unit, tuple), str(unit)))
        legend = {k: v for k, v in vocab["legend"].items() if k in ("ref", "chip", "write")}

        reasons = []

        def attempt(edges):
            names = {e["from"] for e in edges} | {e["to"] for e in edges}
            spec = self.spec("L0", "system", f"L0 · SYSTEM · {f.system}", {"nodes": [n for key, n in nodes.items() if key in names], "edges": edges, "legend": legend})
            try:
                make_view(spec, self.design_stub()).draw()
                return spec
            except Refusal as refusal:
                reasons.append(str(refusal))
                return None

        folded = []
        while not (spec := attempt(required + [e for unit in units for e in foldable[unit]])):
            if not units:
                raise Refusal("SYSTEM/FIT", f"L0 cannot draw a message or a write between two drawn boxes (`CURRENT/FOLD`): {reasons[-1]}")
            folded.append(units.pop(0))
            what = name(folded[-1]) if isinstance(folded[-1], str) else f"{folded[-1][0]} → {name(folded[-1][1])}"
            self.folds.append(f"L0 folds {what}: {reasons[-1]}")
        kept = [e for unit in units for e in foldable[unit]]

        drawn = {n["name"] for n in spec["picture"]["nodes"]}
        hosts = defaultdict(list)       # `CURRENT/FOLD`: a folded helper is named in one row of the component it talks to
        for helper in sorted(helpers, key=name):
            if name(helper) not in drawn:
                hosts[next(iter(talks[helper]))].append(name(helper))
        for host, names in hosts.items():
            nodes[name(host)].setdefault("rows", []).append({"text": f"{vocab['helper']} {', '.join(names)}", "kind": "helper"})
        if hosts and not (spec := attempt(required + kept)):
            raise Refusal("SYSTEM/FIT", f"the helper rows do not fit; shorten the wording in the notes: {reasons[-1]}")

        ids = self.ids() | {box.name: box.id for box in lanes + outs}
        self.parts(spec, ids, [name for name in dict.fromkeys([n["name"] for n in order] + [box.name for box in lanes + outs]) if name in drawn])
        self.absent = [n for n in components if n["name"] not in drawn]
        left = [f"{quote(e['from'])} → {quote(e['to'])}" + (f" over {quote(e['queue'])}" if e.get("queue") else "") + ("" if e.get("link") else self.home(e.get("queue") or e["to"]))
                for unit in folded for e in foldable[unit]]
        hosted = {helper: host for host, names in hosts.items() for helper in names}
        left += [quote(n["name"]) + (f", named in the row of {quote(name(hosted[n['name']]))}" if n["name"] in hosted else self.home(n["name"])) for n in self.absent]
        left += [f"the input {quote(name(s))}, which nothing in the system writes, named in the row of {quote(name(reader))}"
                 for reader, stores in self.inputs.items() for s in stores]
        for owner, stores in sorted(self.owned.items(), key=lambda item: (-len(item[1]), name(item[0]))):
            kinds = sorted(name(s) for s in stores)
            row = f", kept in its row {quote(self.own_name(owner))}" if self.own_name(owner) else ""
            left.append(f"the {counted(len(kinds), 'file type')} only {name(owner)} uses{row}: {', '.join(quote(k) for k in kinds)}")
        return spec, left

    def lifecycle_edges(self):
        """`FLOW/LOOP`, `FLOW/HANDOVER`: the `Flow` rows and each "repeat step" as flows between steps and modes. Adds no fact.

        A state rests at the exit step of each segment that only tail modes follow. An event out of a resting state is a
        label or a way back inside the resting mode, else a hand-over to the mode it starts; a state with no rest is initial.
        """
        f = self.f
        modes = {n["id"]: n for n in f.nodes.values() if n.get("form") == "mode" and f.children(n["id"])}       # a mode with no step left runs nothing
        steps = {m: [s["id"] for s in sorted(f.children(m), key=lambda s: s["order"])] for m in modes}
        mode_of = {s: m for m, ids in steps.items() for s in ids}
        # a Flow row's step that the design removed: its mode is entered at its first step left
        step = lambda m, name: next((s for s in steps[m] if f.name(s) == name), steps[m][0]) if name else steps[m][0]
        life = SimpleNamespace(tops=[], chips=[], hands=[], labels=defaultdict(list), backs=[], left=defaultdict(list), modes=modes, mode_of=mode_of)
        after, gives = defaultdict(list), {}
        for e in f.edges:
            if e["kind"] != "next" or e["from"] not in mode_of:
                continue
            if e.get("back"):
                life.backs.append((e["from"], e["to"], self.back_words(e["from"])))
            elif f.nodes[e["to"]].get("form") == "mode":
                if e["to"] in modes:
                    gives[e["from"]] = e["to"]
                    life.hands.append({"giver": e["from"], "to": steps[e["to"]][0], "event": None, "user": False, "entry": True})
            else:
                after[e["from"]].append(e["to"])
        # a mode the design removed, or left with no step, leaves every Flow row it sits in
        kept = [dict(r, segments=[seg for seg in r.get("segments", []) if seg["mode"] in modes]) for r in f.flow]
        rows = [dict(r, name=m.group(1)) for r in kept if r["segments"] and (m := re.search(r"`([^`]+)`", r["event"]))]
        single = {step(r["segments"][0]["mode"], r["segments"][0]["first"]) for r in rows if r["segments"][0]["single"]}

        def exit_of(seg):
            s = step(seg["mode"], seg["through"] or seg["first"])
            while not seg["single"] and not seg["through"] and s not in gives and not set(after[s]) & single and after[s]:
                s = after[s][0]
            return s

        tails = {m for m in modes if not modes[m].get("asked")}
        state = lambda text: text.split(",")[-1].strip()
        rest = defaultdict(dict)
        for r in rows:
            segs = r["segments"]
            for k, seg in enumerate(segs):
                if all(s["mode"] in tails for s in segs[k + 1:]):
                    x, held = exit_of(seg), rest[state(r["next"])].get(seg["mode"])
                    if not held or f.nodes[x]["order"] > f.nodes[held]["order"]:
                        rest[state(r["next"])][seg["mode"]] = x
        backs = {(t, label) for _, t, label in life.backs}
        for r in rows:
            segs, event = r["segments"], r["name"]
            m, t = segs[0]["mode"], step(segs[0]["mode"], segs[0]["first"])
            rests = rest.get(r["state"], {})
            if not rests:
                life.tops.append((m, event))
                life.chips.append((t, event, "← User"))
            if m in rests:
                x = rests[m]
                if t == x:              # the step the state rests at starts again: an entry, not a loop onto itself
                    life.chips.append((t, event, f"← {self.event_words(event)}"))
                elif t in after[x]:
                    life.labels[x, t].append(event)
                elif steps[m].index(t) > steps[m].index(x):
                    life.left[m].append(f"{quote(f.name(x))} → {quote(f.name(t))} on {quote(event)}, a skip forward")
                elif (t, self.event_words(event)) in backs:
                    life.left[m].append(f"{quote(f.name(x))} ⇢ {quote(f.name(t))} on {quote(event)}, the same way back as a drawn one")
                else:
                    backs.add((t, self.event_words(event)))
                    life.backs.append((x, t, self.event_words(event)))
            for x in (x for gm, x in rests.items() if gm != m):
                life.hands.append({"giver": x, "to": t, "event": event, "user": r.get("by") == "User", "entry": m not in rests})
            for a, b in zip(segs, segs[1:]):
                life.hands.append({"giver": exit_of(a), "to": step(b["mode"], b["first"]), "event": None, "user": False, "entry": True, "row": event})
        pairs = {(mode_of[h["giver"]], mode_of[h["to"]]) for h in life.hands}
        for h in life.hands:            # a user's event after a tail mode leaves from the mode that tail ended, when that mode gives it too
            t = mode_of[h["giver"]]
            served = next((o for o in life.hands if h["user"] and t in tails and o is not h and o["event"] == h["event"]
                           and o["to"] == h["to"] and (mode_of[o["giver"]], t) in pairs), None)
            if served:
                h["implied"], h["served"], served["after"] = mode_of[served["giver"]], True, t
        pairs = {(mode_of[h["giver"]], mode_of[h["to"]]) for h in life.hands if not h.get("implied")}
        for h in life.hands:            # rule 8: a hand-over that a chain through a tail mode already draws
            a, c = mode_of[h["giver"]], mode_of[h["to"]]
            through = next((t for t in tails if t not in (a, c) and (a, t) in pairs and (t, c) in pairs), None)
            if through and not h.get("implied"):
                h["implied"] = through
        life.tails = tails
        return life

    def view_id(self, id):
        """`L<level>-<the box it opens>`: a component's view, or a mode's; a component whose one mode is a pipeline opens straight into it.
        A mode whose id another view also takes names its owner too: `L2-PLANNER-RUN`."""
        node = self.node(id)
        if node.get("form") != "mode":
            level, name = self.owners.level(id) + 1, node["name"]
        elif node["owner"] in self.straight:
            return self.view_id(node["owner"])
        else:
            level, name = self.owners.level(node["owner"]) + 2, f"{self.node(node['owner'])['name']} {node['name']}" if id in self.clashing else node["name"]
        return f"L{level}-{name.upper().replace(' ', '-')}"

    def clashing_modes(self):
        """The modes whose plain view id another view takes, such as the `run` modes of two folder components."""
        ids = defaultdict(list)
        for process, modes in self.modes.items():
            for id in ([process] if modes else []) + [m["id"] for m in modes]:
                ids[self.view_id(id)].append(id)
        return {id for same in ids.values() if len(same) > 1 for id in same if self.node(id).get("form") == "mode"}

    def caption(self, view, box, owner):
        return f"{view.split('-')[0]} · {quote(box)} · in {owner}"

    def label_of(self, events):
        """One event in the notes' words; several by their names, so the label stays short (`LINK/LABEL`)."""
        events = list(dict.fromkeys(events))
        return self.event_words(events[0]) if len(events) == 1 else ", ".join(events)

    def modes_view(self, process, view):
        """An agent's modes as the path of one request: each user's request enters its mode on the left, and replies and
        prompts to other components leave on the right. Flows from `lifecycle_edges()` are hand-overs with no user's word.

        A mode that replies or prompts sits in the last column, in the row of its last giver; one the user asks sits in no row with an area left of it (`FOCUS/FIT`);
        a mode that only hands over sits in column 1.
        """
        f, life, name = self.f, self.life, self.f.name
        modes = sorted((c for c in f.children(process) if c.get("form") == "mode"), key=lambda c: c["order"])
        if not any(life.mode_of.get(h["giver"]) in {m["id"] for m in modes} for h in life.hands):
            return self.modes_by_skill(process, view, modes)
        user = next((n["name"] for n in f.nodes.values() if n["kind"] == "external"), "User")
        asks, events, rows, handed, left = defaultdict(list), defaultdict(list), defaultdict(list), set(), []
        for m, event in life.tops:
            asks[name(m)].append(event)
        for h in life.hands:
            a, b = name(life.mode_of[h["giver"]]), name(life.mode_of[h["to"]])
            if a == b:
                continue
            if h["event"] and h["user"]:            # `FLOW/HANDOVER`: the user's word enters the receiver as a request
                if not h.get("implied"):
                    handed.add((a, b))
                asks[b].append(h["event"])
                continue
            if h.get("implied"):
                why = (f", drawn from {quote(name(h['implied']))}, the mode {quote(a)} ends" if h.get("served")
                       else f", which {quote(a)} → {quote(name(h['implied']))} → {quote(b)} implies")
                left.append(f"{quote(a)} → {quote(b)}" + (f" on {quote(h['event'])}" if h["event"] else "") + why)
                continue
            events[a, b] += [h["event"]] if h["event"] else []
            rows[a, b].append(None if h["event"] else h.get("row"))
        flows = []
        for (a, b), names in events.items():
            flow = {"from": a, "to": b}
            only_on = [] if names or not all(rows[a, b]) else rows[a, b]     # a hand-over only some request's chain makes says which
            if names or only_on:           # `TEXT/ONCE`: words a way back of a step view already says stay there; this label is the bare event
                flow["label"] = self.label_of(names or only_on)
                if any(label == flow["label"] for _, _, label in life.backs):
                    flow["label"] = ", ".join(dict.fromkeys(names or only_on))
            flows.append(flow)

        ranked, programs = {}, {}
        for m in modes:
            stubs = {}
            for s in sorted(f.children(m["id"]), key=lambda s: s["order"]):
                for e in (e for e in self.sends if e["from"] == s["id"] and e.get("via")):
                    target = f.nodes[e["to"]]
                    if target.get("form") == "program":
                        programs.setdefault(target["name"], None)
                        continue
                    item = {"queue": self.channel_name(e["via"]), "from": [m["name"]], "far": f"→ {target['name']}", **self.status(e)}
                    if self.cargo(e["via"]):
                        item["carries"] = self.cargo(e["via"])
                    if self.reply_of(e):
                        item["answer"] = self.reply_of(e)
                    stubs.setdefault(item["queue"], (target["kind"] != "external", s["order"], item))
            ranked[m["name"]] = [item for _, _, item in sorted(stubs.values(), key=lambda stub: stub[:2])]

        givers = [m["name"] for m in modes if any(fl["from"] == m["name"] for fl in flows) and not ranked[m["name"]]]
        place = {g: (k + 1, 1) for k, g in enumerate(givers)}          # (row, col)
        last = 2 if givers else 1
        for m in (m["name"] for m in modes if m["name"] not in place):
            row = max((place[fl["from"]][0] for fl in flows if fl["to"] == m and fl["from"] in place), default=max((r for r, _ in place.values()), default=0) + 1)
            while (row, last) in place.values() or asks[m] and any(r == row and c < last for r, c in place.values()):
                row += 1
            place[m] = (row, last)
        areas = [{"name": m["name"], "label": self.label(m), "col": place[m["name"]][1], "row": place[m["name"]][0], **self.status(m), **self.changed(m["id"])} for m in modes]
        for flow in flows:
            if place[flow["to"]] < place[flow["from"]]:
                flow["feedback"] = True

        outs, ins = self.edge_outs(process), []
        named = {o["far"][2:] for o in outs} | ({user} if asks else set())
        for m in modes:         # `LEVEL/CARRY`: a stub whose far end no other line names keeps its place first
            keep = MAX_OUTS if place[m["name"]][1] == last else 0         # a stub leaves from the last column
            kept = sorted(ranked[m["name"]], key=lambda item: item["far"][2:] in named)[:keep]
            named |= {item["far"][2:] for item in kept}
            outs += [item for item in ranked[m["name"]] if item in kept]
            left += [f"{quote(m['name'])} → {quote(item['queue'])} {item['far']}" + f" (drawn in L2 · {quote(m['name'])})"
                     for item in ranked[m["name"]] if item not in kept]
        for m in modes:
            for k, event in enumerate(dict.fromkeys(asks[m["name"]])):
                if k:
                    left.append(f"{quote(event)} from {quote(user)} into {quote(m['name'])}, a second request into one mode")
                else:
                    ins.append({"queues": [event], "to": m["name"], "carries": f"← {user}"})
        left += [f"the commands to {quote(program)} (drawn in the L2 views)" for program in programs if program not in named]

        kinds = [kind for kind, drawn in (("request", ins), ("prompt", [o for o in outs if not o.get("far", "").endswith(user)]),
                                          ("reply", [o for o in outs if o.get("far", "").endswith(user)])) if drawn]
        legend = {"chip": ", ".join(kinds[:-1]) + " or " + kinds[-1] if len(kinds) > 1 else "".join(kinds),
                  "message": self.vocab["legend"]["send"], "answered": self.vocab["legend"]["answered"], "feedback": self.vocab["legend"]["back"]}
        while True:
            picture = {"tile": f.name(process), "label": self.label(f.nodes[process]), "areas": areas, "in": ins, "flow": flows, "out": outs, "legend": legend}
            spec = self.spec(view, "focus", self.caption(view, f.name(process), self.owners.name_of(process)), picture)
            try:
                make_view(spec, self.design_stub()).draw()
                break
            except Refusal as refusal:
                if not flows:
                    raise
                flow = self.foldable(spec, flows)
                flows.remove(flow)
                arrow = "⇢" if flow.get("feedback") else "→"
                left.append(f"{quote(flow['from'])} {arrow} {quote(flow['to'])}" + (f" on {flow['label']}" if flow.get("label") else "")
                            + self.home_of(flow))
                self.folds.append(f"{view} folds {flow['from']} {arrow} {flow['to']}: {refusal}")
        self.handed = handed | {(flow["from"], flow["to"]) for flow in flows}
        self.parts(spec, self.ids(process))
        return spec, left

    def edge_outs(self, process):
        """`LEVEL/CARRY`: a program the agent itself calls, or one a step calls that the agent does not own, is one line from the canvas's edge,
        named by the first command; the step views draw the rest."""
        f, outs, called = self.f, [], set()
        steps = {s["id"] for m in self.modes[process] for s in f.children(m["id"])}
        sends = [e for e in self.sends if e["from"] == process] + [e for e in self.sends if e["from"] in steps and self.owners.of.get(e["to"]) != process]
        for e in (e for e in sends if e.get("via") and f.nodes[e["to"]].get("form") == "program"):
            if e["from"] in steps and e["to"] in called:
                continue
            called.add(e["to"])
            target = f.nodes[e["to"]]
            item = {"queue": self.channel_name(e["via"]), "far": f"→ {target['name']}", "far_label": self.label(target), **self.status(e)}
            if self.cargo(e["via"]):
                item["carries"] = self.cargo(e["via"])
            if self.reply_of(e):
                item["answer"] = self.reply_of(e)
            outs.append(item)
        return outs

    def foldable(self, spec, flows):
        """The flow whose fold lets the view draw: a way back first, the latest first; else the last one."""
        for flow in sorted(flows, key=lambda fl: not fl.get("feedback")):
            trial = dict(spec, picture=dict(spec["picture"], flow=[x for x in flows if x is not flow]))
            try:
                make_view(trial, self.design_stub()).draw()
                return flow
            except Refusal:
                continue
        return flows[-1]

    def home_of(self, flow):
        """`CURRENT/FOLD`: where a hand-over the modes view folds still shows: the receiver's way back on the same words, else the giver's stub."""
        f, life = self.f, self.life
        if any(label == flow.get("label") and f.name(life.mode_of[t]) == flow["to"] for _, t, label in life.backs):
            return f" (drawn in L2 · {quote(flow['to'])} as a way back)"
        giver = next(m for m in life.modes if f.name(m) == flow["from"])
        return "" if giver in life.tails else f" (drawn in L2 · {quote(flow['from'])})"

    def top_mode(self, id):
        """The mode a step belongs to, or the id itself."""
        node = self.f.nodes.get(id, {})
        return node["owner"] if node.get("form") == "step" else id

    def modes_by_skill(self, process, view, modes):
        """With no hand-over in the facts: one row per skill that defines modes; the first mode of a row names its skill."""
        f = self.f
        skills = list(dict.fromkeys(m.get("skill", "") for m in modes))
        areas, seen = [], set()
        for m in modes:
            row = skills.index(m.get("skill", "")) + 1
            area = {"name": m["name"], "label": self.label(m), "col": 1 + sum(1 for a in areas if a["row"] == row), "row": row}
            if m.get("skill") and m["skill"] not in seen:
                area["note"] = f"this row: `{m['skill']}`"
                seen.add(m["skill"])
            areas.append(area)
        request = [e for e in self.sends if e["to"] == process and f.nodes[e["from"]]["kind"] == "external"]
        left = [f"the request from {quote(f.name(request[0]['from']))}, which starts the first step of each mode (L2 views)"] if request else []
        picture = {"tile": f.name(process), "label": self.label(f.nodes[process]), "areas": areas, "in": [], "flow": [], "out": self.edge_outs(process),
                   "legend": {"external": "person"}}
        spec = self.spec(view, "focus", self.caption(view, f.name(process), self.owners.name_of(process)), picture)
        self.handed = set()
        self.parts(spec, self.ids(process))
        return spec, left

    def mode_view(self, mode, view):
        """`LEVEL/BOX`: the steps of one mode in one column. Users' requests and hand-overs enter on the left; what a step does leaves on the right."""
        f, life = self.f, self.life
        owner = f.nodes[mode]["owner"]
        steps = sorted(f.children(mode), key=lambda n: n["order"])
        ids = [s["id"] for s in steps]
        name = f.name
        left = list(life.left.get(mode, []))
        areas = []
        for s in steps:
            area = {"name": s["name"], **self.status(s)}
            if self.shared(s["name"]) and self.role(s["id"]):
                area["role"] = self.role(s["id"])
            if s.get("guard"):
                area["guard"] = s["guard"]
            areas.append(area)
        # `GUARD/RETRY`: a step a later gate reruns carries the program's verdicts, and reads what the checked step writes
        retries = {f.nodes[x]["retry"]: x for x in ids if f.nodes[x].get("retry")}
        verdict = lambda step, kind: f"[{self.notes.worded('cargo', f'{kind}:{step}', f.nodes[step]['seen'])}]"
        flows = []
        for e in f.edges:
            if e["kind"] == "next" and e["from"] in ids and e["to"] in ids and not e.get("back"):
                flow = {"from": name(e["from"]), "to": name(e["to"]), **self.status(e)}
                labels = ([verdict(e["from"], "fail")] if e["from"] in retries else []) + ([self.label_of(life.labels[e["from"], e["to"]])] if life.labels.get((e["from"], e["to"])) else [])
                if labels:
                    flow["label"] = ", ".join(labels)
                flows.append(flow)
        for x, t, label in life.backs:
            if x in ids:
                flows.append({"from": name(x), "to": name(t), **({"label": label} if label else {}), "feedback": True})

        ins = []          # (fold rank, item): rank 1 a re-entry from a sibling, 2 a second entry of the first step
        hands_in = defaultdict(list)
        for t, event, far in life.chips:
            if t in ids:
                ins.append({"queues": [event], "to": name(t), "far": far})
        for h in life.hands:
            giver = name(life.mode_of[h["giver"]])
            if h["to"] not in ids or not h["entry"] or h.get("implied") or giver == name(mode):
                continue
            if h["user"] and h["event"]:        # the user's word, as L1 draws it: a request from the User
                ins.append({"queues": [h["event"]], "to": name(h["to"]), "far": "← User"})
            elif (giver, name(mode)) not in self.handed:
                left.append(f"{quote(giver)} → {quote(name(h['to']))}, which L1 does not draw")
            else:
                hands_in[h["to"]].append(giver)
        for t, givers in hands_in.items():
            ins.append({"hand": ", ".join(dict.fromkeys(givers)), "to": name(t)})
        if not ins and len(self.modes[owner]) == 1:          # `FLOW/ENTRY`: a component with one mode starts it on each call from another component
            ins += [{"queues": [self.channel_name(e["via"])], "to": name(ids[0]), "far": f"← {name(self.owners.component(e['from']))}"}
                    for e in self.sends if e["to"] == owner and e.get("via") and self.owners.component(e["from"]) != owner and not f.is_answer(e)][:1]
        unique = {}
        for item in ins:
            unique.setdefault((item["to"], tuple(item.get("queues", [])), item.get("hand")), item)
        ins = sorted(unique.values(), key=lambda i: [s["name"] for s in steps].index(i["to"]))

        moves = []        # (priority, step, item): a call to a part the owner holds, a hand-over, a request to someone, a write, a command (`FLOW/LOOP` fold order)
        hands_out = {}
        for h in life.hands:
            receiver = life.mode_of[h["to"]]
            if h["giver"] not in ids or mode in life.tails or receiver == mode or h.get("implied"):
                continue
            if (name(mode), name(receiver)) not in self.handed:
                left.append(f"{quote(name(h['giver']))} → {quote(name(receiver))}, which L1 does not draw")
                continue
            key = (h["giver"], receiver)
            hands_out.setdefault(key, ([], []))
            if h["event"] and h["user"]:
                hands_out[key][0].append(h["event"])
            if h.get("after"):          # the user's word comes only after a tail mode, such as `show`, has run
                hands_out[key][1].append(name(h["after"]))
        for (giver, receiver), (events, after) in hands_out.items():
            item = {"hand": name(receiver), "from": [name(giver)]}
            if events:
                item["carries"] = (f"after {after[0]}, " if after else "") + self.label_of(events)
            elif giver in retries:
                item["carries"] = verdict(giver, "pass")
            moves.append((0, giver, item))
        for e in self.sends:
            if e["from"] in ids and e.get("via"):
                target = f.nodes[e["to"]]
                item = {"queue": self.channel_name(e["via"]), "from": [name(e["from"])], "far": f"→ {target['name']}", **self.status(e)}
                gate = f.nodes[e["from"]].get("gate", []) if f.nodes[e["from"]].get("guard") == "checked" else []
                if f.nodes[e["from"]].get("retry") and item["queue"] in (f"{target['name']} {command}" for command in gate):
                    continue            # `GUARD/RETRY`: drawn as the way back
                goes_back = any(x == e["from"] for x, _, _ in life.backs)
                if item["queue"] in (f"{target['name']} {command}" for command in gate) and not goes_back:      # `GUARD/KIND`: the step calls it again until it passes
                    item["repeat"] = self.vocab["legend"]["repeat"]
                if self.cargo(e["via"]):
                    item["carries"] = self.cargo(e["via"])
                if self.reply_of(e):
                    item["answer"] = self.reply_of(e)
                rank = -1 if self.owners.of.get(target["id"]) == owner else 1 if target["kind"] != "process" or target.get("form") == "agent" else 3
                moves.append((rank, e["from"], item))
        writes = defaultdict(list)
        for e in f.edges:
            if e["kind"] == "write" and e["from"] in ids:
                writes[e["from"], self.box_of(e["to"])].append(e)
        for (step, box), edges in writes.items():
            files = [f.name(e["to"]) for e in edges]
            carries = f"`{suffix(files[0])}`" if len(files) == 1 else self.notes.worded("cargo", f"write:{step}", f.nodes[step]["seen"])
            moves.append((2, step, {"tcache": box, "from": [name(step)], **({"carries": carries} if carries else {}), **self.status(*edges)}))
        outs, per_step, exit = [], defaultdict(int), None
        for _, step, item in sorted(moves, key=lambda m: (ids.index(m[1]), m[0])):
            if "hand" in item and step == ids[-1] and not exit:        # the last step's first hand-over leaves through the bottom
                exit = item
                outs.append(item)
                continue
            if per_step[step] >= MAX_OUTS:
                left.append(f"{quote(name(step))} → {quote(item.get('queue') or item.get('tcache') or item.get('hand'))}")
                continue
            per_step[step] += 1
            outs.append(item)

        programs = {e["to"] for e in self.sends if e["from"] in retries}
        read = {e["to"] for e in f.edges if e["kind"] == "read" and e["from"] in programs}
        reads = defaultdict(list)
        for e in f.edges:
            if e["kind"] == "write" and e["from"] in retries.values() and e["to"] in read:
                reads[next(r for r, x in retries.items() if x == e["from"]), self.box_of(e["to"])].append(f.name(e["to"]))
        for (step, box), files in reads.items():
            outs.append({"tcache": box, "from": [name(step)], "read": True, "carries": f"`{suffix(files[0])}`" if len(files) == 1 else ", ".join(f"`{suffix(x)}`" for x in files)})
        chip = self.vocab["legend"]["chip"] + (" or request" if any("queues" in i for i in ins) else "")
        legend = {"chip": chip.replace(" or prompt or", ", prompt or"), "write": self.vocab["legend"]["read" if reads else "write"],
                  "feedback": self.vocab["legend"]["back"], "steps": self.vocab["legend"]["steps"].format(owner=name(owner))}
        if retries:
            legend["verdict"] = self.vocab["legend"]["verdict"]
        candidates = self.step_folds(ins, flows, outs, areas)
        while True:
            picture = {"tile": name(mode), "label": self.label(f.nodes[mode]), "layout": "steps", "areas": areas, "in": ins, "flow": flows, "out": outs, "legend": legend}
            spec = self.spec(view, "focus", self.caption(view, name(mode), name(owner)), picture)
            reason = self.step_fails(spec, {s["name"]: self.role(s["id"]) for s in steps + [f.nodes[mode]]})
            if not reason:
                break
            fold = next((c for c in candidates if c[1] in ins + flows + outs), None)
            if not fold:
                if reason.startswith(("BUDGET", "LAYOUT")):
                    self.folds.append(f"{view} keeps over budget, nothing left to fold: {reason}")
                    break
                raise Refusal("FOCUS/FIT", f"{view}: {reason}")
            text, item = fold[0], fold[1]
            for group in (ins, flows, outs):
                if item in group:
                    group.remove(item)
            left.append(text)
            self.folds.append(f"{view} folds {text}: {reason}")
        self.parts(spec, self.ids() | self.ids(mode))
        return spec, left

    def single_calls(self, mode):
        """A mode no user enters, whose every step makes at most one call: drawn as a pipeline, whoever runs it."""
        f = self.f
        steps = {s["id"] for s in f.children(mode)}
        entered = f.nodes[mode].get("asked") or any(self.life.mode_of.get(m, m) == mode for m, _ in self.life.tops) or any(
            e["to"] in steps and f.nodes[e["from"]]["kind"] == "external" for e in self.sends)
        asks = defaultdict(int)
        for e in self.sends:
            if e["from"] in steps and f.nodes[e["to"]]["kind"] == "process":
                asks[e["from"]] += 1
        return bool(steps) and not entered and max(asks.values(), default=0) <= 1

    def pipeline_view(self, mode, view):
        """A program's mode, or a mode of single calls, as a pipeline: steps in a row, the files they read and what they print above, whom they ask below."""
        f, name = self.f, self.f.name
        owner, steps = f.nodes[mode]["owner"], sorted(f.children(mode), key=lambda n: n["order"])
        ids, nodes, left = [s["id"] for s in steps], {}, []
        picture = {"program": name(owner), "mode": name(mode), "label": self.label(f.nodes[owner]), **self.status(f.nodes[mode]),
                   "steps": [{"name": s["name"], **{k: s[k] for k in ("passes", "exit") if s.get(k)}, **self.status(s)} for s in steps],
                   "nodes": [], "reads": [], "outs": [], "asks": []}
        for e in (e for e in f.edges if e["from"] in ids and e["kind"] == "read"):
            store = self.box_of(e["to"]) if f.nodes[e["to"]].get("writer") else f.nodes[e["to"]].get("box") or name(e["to"])
            nodes.setdefault(store, {"name": store, "label": self.label(f.nodes[e["to"]]), "role": self.role(e["to"]), **self.status(f.nodes[e["to"]])})
            picture["reads"].append({"from": store, "to": name(e["from"]), **self.status(e)})
        for e in (e for e in self.sends if e["from"] in ids):
            command = f.nodes.get(e.get("via"), {}).get("form") == "command"       # a command is its own request, named without the box it runs
            target = f.nodes[e["to"]]
            cargo = name(e["via"]).removeprefix(f"{target['name']} ") if command else self.cargo(e["via"]) if e.get("via") else e.get("carries")
            if target["kind"] == "external":
                picture["outs"].append({"from": name(e["from"]), "carries": cargo or f"→ {target['name']}", **self.status(e)})
            elif target["kind"] == "process":
                home = {"home": f"L{self.owners.level(target['id'])}"} if self.owners.of.get(target["id"]) != owner else {}
                node = nodes.setdefault(target["name"], {"name": target["name"], "label": self.label(target), **home, **self.status(target)})
                node.update({"copies": e["copies"]} if e.get("copies") else {})
                ask = {"from": name(e["from"]), "to": target["name"], "carries": cargo, "answer": self.reply_of(e), **self.status(e)}
                picture["asks"].append({k: v for k, v in ask.items() if v})
            else:
                left.append(f"{quote(name(e['from']))} → {quote(target['name'])}")
        picture["nodes"] = list(nodes.values())
        opened = (name(owner), self.owners.name_of(owner)) if owner in self.straight else (name(mode), name(owner))
        spec = self.spec(view, "pipeline", self.caption(view, *opened), picture)
        self.parts(spec, self.ids() | self.ids(mode))
        return spec, left

    @staticmethod
    def step_folds(ins, flows, outs, areas):
        """The fold order of a step view (`FLOW/FOLD`): a re-entry into a middle step, a second entry of the first step,
        then a second way back into one step with the same label."""
        first = areas[0]["name"]
        found = [(f"`{i['hand']}` → {quote(i['to'])}, a re-entry the L1 view draws", i) for i in ins if "hand" in i and i["to"] != first]
        found += [(f"{quote(i['queues'][0])} into {quote(first)}, a second entry", i) for k, i in enumerate(x for x in ins if x["to"] == first) if k and "queues" in i]
        found += [(f"`{i['hand']}` → {quote(first)}, a second entry", i) for k, i in enumerate(x for x in ins if x["to"] == first) if k and "hand" in i]
        seen = set()
        for flow in (fl for fl in flows if fl.get("feedback")):
            if (flow["to"], flow.get("label")) in seen:
                found.append((f"{quote(flow['from'])} ⇢ {quote(flow['to'])}, a second way back on {flow.get('label')}", flow))
            seen.add((flow["to"], flow.get("label")))
        return found

    def step_fails(self, spec, roles):
        """Why a step view cannot be shown as is: a refusal, the text budget, the span or the screen (`LEVEL/SPAN`, `LAYOUT/SCREEN`).

        The roles come from the inventory at build time, so the trial carries them in the spec to count their words.
        """
        p = spec["picture"]
        areas = [dict(a, role=a.get("role") or roles.get(a["name"]) or "") for a in p["areas"]]
        try:
            view = make_view(dict(spec, picture=dict(p, areas=areas, role=p.get("role") or roles.get(p["tile"]) or "")), self.design_stub())
            view.draw()
        except Refusal as refusal:
            return str(refusal)
        runs = view.svg.runs
        chips = sum(len(i.get("queues", [])) for i in p["in"]) + sum(1 for o in p["out"] if "queue" in o)
        fails = [f"BUDGET/TEXT runs: {len(runs)} > {MAX_RUNS}"] if len(runs) > MAX_RUNS else []
        fails += [f"BUDGET/TEXT words: {n} > {MAX_WORDS}"] if (n := sum(len(words(r)) for r in runs)) > MAX_WORDS else []
        fails += [f"LAYOUT/SCREEN {view.height:g} px > {SCREEN}"] if view.height > SCREEN else []
        fails += [f"LEVEL/SPAN {chips} chips > {MAX_CHIPS}"] if chips > MAX_CHIPS else []
        return fails[0] if fails else None

    def homes(self, name):
        """`CURRENT/FOLD`: the views that draw a folded fact, named as a zoom pointer names them."""
        return [view_label(spec) for spec in self.specs.values() if name in self.boxes(spec)]

    def home(self, name):
        views = self.homes(name)
        return f" (drawn in {', '.join(views)})" if views else ""

    @staticmethod
    def boxes(spec):
        """The names drawn as boxes or chips in a view: a far line that names a box elsewhere does not count."""
        p = spec["picture"]
        names = {p.get("tile")} | {a["name"] for a in p.get("areas", [])} | {n["name"] for n in p.get("nodes", [])}
        names |= {i.get("external") for i in p.get("in", [])} | {q for i in p.get("in", []) for q in i.get("queues", [])}
        names |= {o.get("queue") or o.get("tcache") for o in p.get("out", [])} | {e.get("queue") for e in p.get("edges", [])}
        return names - {None}

    def spec(self, view, kind, caption, picture):
        shows = self.notes.worded("shows", view) or ""
        return {"view": view, "kind": kind, "caption": caption, "aria": shows or caption, "lines": {"shows": shows}, "picture": picture}

    def design_stub(self):
        from .design import Design
        return Design(self.prefix.parent, "")

    # ---- the whole current design
    def build(self):
        f = self.f
        opens = {}          # view → the component whose box it opens or whose mode it draws
        self.group_stores()
        for process, modes in self.modes.items():
            if self.owners.hidden(process):         # `NOTES/KEY`: no slot asks for a word in a view that is never drawn
                continue
            if modes and process not in self.straight:
                view = self.view_id(process)
                self.specs[view], self.left[view] = self.modes_view(process, view)
                self.place_folders(view, [f.owned_folder(process)])
                opens[view] = process
            for mode in modes:
                view = self.view_id(mode["id"])
                cut = self.pipeline_view if mode["id"] in self.piped else self.mode_view
                self.specs[view], self.left[view] = cut(mode["id"], view)
                self.left[view] = list(dict.fromkeys(self.left[view]))
                self.place_folders(view, [f.owned_folder(process)])
                opens[view] = process
        self.orphan_folded()
        views = [view for view, process in opens.items() if not self.owners.hidden(process)]
        for view in set(opens) - set(views):
            del self.specs[view], self.left[view]
        try:
            self.specs["L0"], self.left["L0"] = self.who_view()
        except Refusal as refusal:          # `CURRENT/CUT`: a graph the who-view grid refuses keeps the lanes
            self.folds.append(f"L0 draws the lanes view: {refusal}")
            try:
                self.specs["L0"], self.left["L0"] = self.system_view()
            except Refusal as lanes:
                raise Refusal(lanes.rule, f"{str(lanes).removeprefix(lanes.rule + ': ')}; the who grid refused first: {refusal}") from lanes
        self.place_folders("L0", f.roots(id for id in self.modes if not self.owners.of.get(id)))
        views.insert(0, "L0")
        views.sort(key=lambda v: v[:2])         # `LEVEL/ORDER`: top-down by level, the cut order within one
        for view in views:          # `CURRENT/FOLD`: a crowded picture is drawn anyway, and says how much it left out
            if self.left[view] and self.specs[view]["kind"] == "focus":
                self.specs[view]["picture"]["folded"] = f"not drawn: {len(self.left[view])}"
        zoom = Zoom([self.specs[view] for view in views])
        components = {n["name"] for n in f.nodes.values() if n["kind"] == "process"}
        lanes = self.specs["L0"]["kind"] == "system"
        apart = lambda name: name in components and (lanes or (self.notes.data["roles"].get(self.ids().get(name)) or {}).get("apart"))
        for view in views:          # `DOC/PARTS`: a row for a box that a deeper view opens, for a component of L0 that is apart, and for a name an arrow ends on that no view draws
            lines = self.specs[view]["lines"]
            ends = {text.split(arrow)[-1].strip() for item in self.walk(self.specs[view]["picture"]) for key in ("far", "carries")
                    for arrow in ("→", "←") if isinstance(text := item.get(key), str) and arrow in text}
            rows = [row for row in lines.pop("parts", []) if row["name"] in zoom.down[view] or (view == "L0" and apart(row["name"]))]
            rows += [{"name": name, "purpose": purpose} for name in zoom.down[view] if name not in {row["name"] for row in rows}      # a far end that opens a view
                     and (id := self.ids().get(name)) and (purpose := self.purpose(id))]
            rows += [{"name": n["name"], "purpose": purpose} for n in self.absent if n["name"] in ends and (purpose := self.purpose(n["id"]))]
            if rows:
                lines["parts"] = rows
            closed = defaultdict(list)          # `DOC/CLOSED`: a box drawn here that opens no view says why, grouped by reason
            ids = self.ids() | self.ids(self.ids().get(self.specs[view]["picture"].get("tile")))
            for name in sorted(component_boxes(self.specs[view]) - set(zoom.down[view])):
                if (id := ids.get(name)) and (reason := self.notes.worded("roles", id, field="closed")):
                    closed[reason].append(name)
            if closed:
                lines["closed"] = [{"reason": reason, "names": names} for reason, names in closed.items()]
        return views

    def orphan_folded(self):
        """`LEVEL/OWNER`: a component whose step view folds the one call that draws it is an orphan too."""
        for id, owner in self.owners.of.items():
            mode = self.owners.holder(id)
            if mode != owner and mode not in self.piped and not self.owners.hidden(id) and self.f.name(id) not in far_ends(self.specs[self.view_id(mode)]):
                self.folded.append(self.owners.orphan(id, f"{self.view_id(mode)} folds the call that draws it. Split the step that asks it."))

    def place_folders(self, view, folders):
        if folders := [folder for folder in folders if folder]:
            self.specs[view]["folders"] = folders

    def write(self):
        views = self.build()
        for view in views:
            path = self.prefix.parent / f"{self.name}.{view}.view.yaml"
            path.write_text(yaml.safe_dump(self.specs[view], sort_keys=False, allow_unicode=True, width=200))
        drawn = {label for view in views for item in self.walk(self.specs[view]["picture"]) if isinstance(label := item.get("label"), str)}
        head = {"overview": self.notes.overview() or "", "source": f"facts {digest(self.f.dump())}, extracted from `{self.f.source}`", "levels": self.levels(views),
                "tags": {tag: meaning for tag, meaning in self.vocab.get("meaning", {}).items() if tag in drawn},
                "terms": dict(self.notes.data["terms"])}
        doc = {"title": f"{self.f.system} · current design", "current": {key: value for key, value in head.items() if value or key == "overview"}, "views": views}
        (self.prefix.parent / f"{self.name}.doc.yaml").write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=200))
        (self.prefix.parent / f"{self.name}.design.md").write_text(self.inventory(views))
        return views

    def levels(self, views):
        """`DOC/OVERVIEW`: per level, what it adds in the extractor's words, and the boxes its views open."""
        held = defaultdict(list)
        for view in views:
            held[view[:2]].append(view)
        lines = []
        for level, level_views in held.items():
            key = "L0 lanes" if level == "L0" and self.specs["L0"]["kind"] == "system" else level
            if key not in self.vocab.get("levels", {}):
                continue
            name, adds = self.vocab["levels"][key]
            shown = [(self.specs[view]["caption"].split(" · ")[1] if level != "L0" else None, self.specs[view]["lines"].get("shows"))
                     for view in level_views]
            if all(text for _, text in shown) and len(shown) == 1:
                lines.append({"level": level, "name": name, "adds": shown[0][1].rstrip(".")})
                continue
            if all(text for _, text in shown):
                lines.append({"level": level, "name": name, "adds": adds, "detail": [f"{box}: {text}" for box, text in shown]})
                continue
            opened = [box for box, _ in shown if box]
            lines.append({"level": level, "name": name, "adds": adds, **({"views": opened} if opened else {})})
        return lines

    @classmethod
    def walk(cls, node):
        if isinstance(node, dict):
            yield node
        for value in node.values() if isinstance(node, dict) else node if isinstance(node, list) else []:
            yield from cls.walk(value)

    def not_drawn(self, views):
        """`## Not drawn`: every fact a view folds, in full, under its view (`CURRENT/FOLD`). The doc does not repeat them."""
        held = [view for view in views if self.left[view]]
        if not held:
            return ""
        return "## Not drawn\n" + "\n".join(f"- {view}: {item}" for view in held for item in self.left[view]) + "\n\n"

    def lifecycle(self):
        """`## Lifecycle`: one line per flow-table row, `<State> --<event>--> <Next>`."""
        if not self.f.flow:
            return ""
        lines = []
        for row in self.f.flow:
            if row["next"] in ("", "—"):
                continue
            event = row["event"].split("`")[1] if "`" in row["event"] else row["event"]
            lines.append(f"- `{row['state']} --{event}--> {row['next']}`")
        return "## Lifecycle\n" + "\n".join(lines) + "\n\n"

    def flow_table(self):
        """`## Flow`: the flow table as the skill writes it, one row per event, with its source. The doc leaves it out (`DOC/BUDGET`)."""
        if not self.f.flow:
            return ""
        rows = ["| " + " | ".join(row.get(key, "").replace("|", "\\|") or "—" for key in FLOW_COLUMNS) + " |" for row in self.f.flow]
        return f"## Flow\n| {' | '.join(FLOW_COLUMNS.values())} |\n|{' --- |' * len(FLOW_COLUMNS)}\n" + "\n".join(rows) + "\n\n"

    def guard_cell(self, node):
        """`GUARD/KIND`, as a `Guard` cell: the kind, then the gate commands, the rules cited and their checkers; `—` off a step."""
        if "guard" not in node:
            return "—"
        gate = ", ".join(f"design-drafter {command}" for command in node["gate"])
        if node["guard"] == "deterministic":
            return " · ".join(part for part in ("deterministic", gate) if part)
        parts = [node["guard"], gate, ", ".join(node["cites"]), ", ".join(node["checkers"])]
        return " · ".join(part for part in parts if part)

    def link_guard(self, edge):
        """A command edge is deterministic; a user's event takes its flow row's guard; any other send takes its step's cell."""
        f = self.f
        start, end = f.nodes.get(edge["from"], {}), f.nodes.get(edge["to"], {})
        if end.get("form") == "program" and start.get("form") == "step":
            return f"deterministic · {f.name(edge['via'])}" if edge.get("via") in f.nodes else "—"
        text = next((e["guard"] for e in end.get("events", []) if f"channel:{e['event']}" == edge.get("via")), None)
        if f.nodes.get(edge.get("via"), {}).get("form") == "event" and text is not None:      # a proposed step has no flow row: its own cell
            commands = list(dict.fromkeys(re.findall(r"`(design-drafter [\w-]+)", text)))
            if commands:
                return f"checked · {', '.join(commands)}"
            return " · ".join(["agent-only", ", ".join(re.findall(r"`([A-Z]+/[A-Z_*]+)`", text)), "user"])
        step = start if "guard" in start else end if "guard" in end else None
        return self.guard_cell(step) if step else "—"

    def inventory(self, views):
        f = self.f
        guarded = (lambda cell: f" {cell} |") if any("guard" in n for n in f.nodes.values()) else (lambda cell: "")
        drawn = " ".join(yaml.safe_dump(dict(self.specs[v], lines={k: line for k, line in self.specs[v]["lines"].items() if k != "parts"})) for v in views)
        rows = []
        if self.specs["L0"]["picture"].get("tile") == f.system:        # the who-view's canvas is the system itself
            source = f.nodes[self.ids()[self.specs["L0"]["picture"]["areas"][0]["name"]]]["source"]
            status = "proposed" if all(self.proposed(n) for n in f.nodes.values() if n["kind"] in ("process", "external")) else "existing"
            rows.append(f"| {f.system} | {self.role_of_system() or '—'} | `{f.system}` | system | {status} | — | {source} |{guarded('—')} — |")
        for n in sorted([*f.nodes.values(), *self.gone.values()], key=lambda n: n["id"]):
            if n["kind"] == "channel":
                continue
            shown = n["kind"] != "store" and n["name"] in drawn and not self.shared(n["name"])
            worded = shown or n.get("form") == "module"       # a module is drawn nowhere; its row still says what it does
            role = self.role(n["id"]) if worded else None
            shown = shown and n["id"] in f.nodes
            owner = n.get("owner") or self.owners.of.get(n["id"])
            kind = n.get("form") or n["kind"]
            purpose = self.purpose(n["id"]) if role else None
            source = (f"{n['folder']}/{n.get('brief', '')}" if n["kind"] == "process" and n.get("status") == "proposed" and n.get("folder") else n["source"])
            rows.append(f"| {n['name'] if shown else '—'} | {role or '—'} | `{n['name']}` | {kind} | {n.get('status', 'existing')} | {self.node(owner)['name'] if owner else '—'} | {source} |{guarded(self.guard_cell(n))}"
                        f" {purpose or '—'} |")
        for box in self.store_boxes:
            stores = [f.nodes[s] for s in box.stores]
            if box.name in drawn or self.proposed(*stores):
                kinds = ", ".join(quote(store["name"]) for store in stores)
                rows.append(f"| {box.name} | {self.box_role(box) or '—'} | {kinds} | files | {'proposed' if self.proposed(*stores) else 'existing'} | {f.name(box.writer)} |"
                            f" {stores[0]['source']} |{guarded('—')} {self.purpose(box.id) or '—'} |")
        links = []
        for e in self.sends + [e for e in self.gone_edges if e["kind"] == "send"]:
            via = self.channel_name(e["via"]) if e.get("via") else "message"
            variants = ", ".join(f.nodes[e["via"]].get("variants", [])) if e.get("via") in f.nodes else "—"
            carries = (self.cargo(e["via"]) or (f"returns {self.reply_of(e)}" if self.reply_of(e) else None)) if e.get("via") else e.get("carries")
            ends = [self.node(e["from"])["name"], self.node(e["to"])["name"]]
            links.append(f"| {ends[0]} | {ends[1]} | `{via}` | {carries or '—'} | {variants or '—'} | {e.get('status', 'existing')} |{guarded(self.link_guard(e))}")
        for box in self.store_boxes:
            status = lambda kind, ends: next((e["status"] for e in f.edges if e["kind"] == kind and e.get("status") and {e["from"], e["to"]} & set(box.stores)
                                              and self.top(e["from"]) in ends), "existing")
            links += [f"| {f.name(w)} | {box.name} | write | — | — | {status('write', [w])} |{guarded('—')}" for w in box.writers]
            links += [f"| {box.name} | {f.name(r)} | ref | — | — | {status('read', [r])} |{guarded('—')}" for r in box.readers]
        column, rule = (" Guard |", " --- |") if any("guard" in n for n in f.nodes.values()) else ("", "")
        return (self.record_head() + f"## Parts\n| Id | Role | Part | Kind | Status | Owner | Source |{column} Purpose |\n| --- | --- | --- | --- | --- | --- | --- |{rule} --- |\n"
                + "\n".join(rows) + f"\n\n## Interfaces\n| From | To | Via | Carries | Variants | Status |{column}\n| --- | --- | --- | --- | --- | --- |{rule}\n"
                + "\n".join(links) + "\n\n" + self.lifecycle() + self.flow_table() + self.not_drawn(views) + self.record_tail())

    gone_edges = ()

    def record_head(self):
        return f"# {self.name} — generated by `design-drafter draw-from-code`; edit `{self.name}.notes.yaml`, not this file\n\n"

    def record_tail(self):
        return "## Versions\n| v | Change | Why |\n| --- | --- | --- |\n| 1 | generated | `design-drafter draw-from-code` |\n"


class DiffDesign(CurrentDesign):
    """A diff cut from base facts merged with `<design>.design.yaml` (`DESIGN/*`).

    Orange comes from the merge's status. Each Problem sits at its home, the lowest common owner of its changes;
    a view is drawn for each home, and L0 for an orange link between two components. Nothing here is written by hand.
    """

    def __init__(self, facts, notes, prefix, design_file):
        super().__init__(facts, notes, prefix)
        self.d = design_file
        self.gone = {n["id"]: n for n in design_file.removed if "id" in n}
        self.gone_edges = [e for e in design_file.removed if "from" in e]

    def spec(self, view, kind, caption, picture):
        return {"view": view, "kind": kind, "caption": caption, "aria": caption, "lines": {}, "picture": picture}

    def status(self, *items):
        """Explicit on every drawn item, so no line takes orange from the box it leaves."""
        return {"status": "proposed" if self.proposed(*items) else "existing"}

    def item_home(self, item):
        """A part's home is its owner; a link's, the home of the step it leaves, since that step's view draws every send,
        else the home of its deeper end, or both ends' lowest common owner."""
        if isinstance(item, str):
            return self.chain(item)[:-1]
        if "from" not in item:
            return self.chain(item["id"])[:-1]
        a, b = (self.chain(end)[:-1] for end in (item["from"], item["to"]))
        if self.node(item["from"]).get("form") == "step":
            return a
        return a if len(a) > len(b) else b if len(b) > len(a) else commonprefix([a, b])

    def home(self, problem):
        items = [self.d.items.get(change["id"] if isinstance(change, dict) else change) for change in problem.get("changes") or []]
        return commonprefix([self.item_home(item) for item in items if item])

    def view_of(self, chain):
        """The view that opens the deepest owner of `chain` with a view of its own; L0 for the system."""
        for id in reversed(chain):
            node = self.node(id)
            view = self.view_id(id) if node.get("form") == "mode" or node["kind"] == "process" else None
            if view in self.specs:
                return view
        return "L0"

    def goal_numbers(self, problems):
        keys = list(self.d.goals)
        return sorted({keys.index(g) + 1 for p in problems for g in p.get("goal") or [] if g in keys})

    def build(self):
        views = super().build()
        homes = {p["id"]: self.home(p) for p in self.d.problems}
        at = {id: self.view_of(chain) for id, chain in homes.items()}
        lifted = any(isinstance(e, dict) and "from" in e and self.top(e["from"]) != self.top(e["to"]) for e in self.d.items.values())
        ancestors = lambda p: {self.view_of(homes[p["id"]][:k]) for k in range(len(homes[p["id"]]))}
        between = {view for p in self.d.problems for view in ancestors(p)} - {"L0"}
        views = [v for v in views if v in at.values() or v in between or (v == "L0" and lifted)]
        self.homes = {id: (chain, at[id]) for id, chain in homes.items()}
        for view in views:
            own = [p for p in self.d.problems if at[p["id"]] == view]
            below = [p for p in self.d.problems if at[p["id"]] != view and view in ancestors(p) and at[p["id"]] in views]
            layer = self.d.layers.get(view) or {}
            lines = {key: value for key, value in self.specs[view]["lines"].items() if key == "parts"}
            pairs = [{"problem": p.get("problem", ""), "decision": p.get("decision", "")} for p in own] or list(layer.get("pairs") or [])
            lines.update(pairs[0] if len(pairs) == 1 else {"pairs": pairs} if pairs else {})
            lines["expected"] = layer.get("expected") or ""
            lines["goals"] = self.goal_numbers(own + below)
            self.specs[view]["lines"] = lines
        return views

    def write(self):
        views = self.build()
        for view in views:
            path = self.prefix.parent / f"{self.name}.{view}.view.yaml"
            path.write_text(yaml.safe_dump(self.specs[view], sort_keys=False, allow_unicode=True, width=200))
        goals = [{key: goal[key] for key in ("title", "source", "problem", "decision", "gain") if key in goal} for goal in self.d.goals.values()]
        doc = {"title": self.d.data.get("title") or "", "goals": goals, "views": views}
        (self.prefix.parent / f"{self.name}.doc.yaml").write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=200))
        (self.prefix.parent / f"{self.name}.design.md").write_text(self.inventory(views))
        return views

    def record_head(self):
        return f"# {self.name} — generated by `design-drafter build` from `{self.d.path.name}` over `base.facts.yaml`; edit the design file, not this file\n\n"

    def record_tail(self):
        cell = lambda text: str(text).replace("|", "\\|").replace("\n", " ")
        claims = lambda p: ", ".join(c["id"] if isinstance(c, dict) else str(c) for c in p.get("changes") or [])
        rows = [f"| {p['id']} | {self.homes[p['id']][1]} | {', '.join(p.get('goal') or [])} | {cell(claims(p))} |" for p in self.d.problems]
        prs = []
        for pr in self.d.data.get("prs") or []:
            shown = ", ".join(dict.fromkeys(self.homes[id][1] for id in pr.get("problems") or [] if id in self.homes))
            prs.append(f"| {pr.get('id')} | {cell(pr.get('purpose', ''))} | {shown} |")
        listed = lambda title, items: f"## {title}\n" + "".join(f"- {cell(item)}\n" for item in items) + "\n" if items else ""
        versions = [f"| {v.get('v')} | — | {cell(v.get('why', ''))} |" for v in self.d.data.get("versions") or [{"v": 1, "why": ""}]]
        return ("## Problems\n| Problem | Home | Goal | Changes |\n| --- | --- | --- | --- |\n" + "\n".join(rows) + "\n\n"
                + "## PRs\n| PR | Purpose (one line) | Views |\n| --- | --- | --- |\n" + "\n".join(prs) + "\n\n"
                + listed("Decisions", self.d.data.get("decisions")) + listed("Open questions", self.d.data.get("open"))
                + "## Versions\n| v | Change | Why |\n| --- | --- | --- |\n" + "\n".join(versions) + "\n")

