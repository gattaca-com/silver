"""Facts of a silver checkout's L0: tiles, spine queues, tcaches and the edges between them (`CURRENT/SILVER`).

One ast-grep scan finds the call sites. Each site goes to the tile that runs its code, and to the queue its text names.
A site that the text does not settle is listed as `UNRESOLVED`, never guessed. Nothing is written inside the checkout.
"""
import json
import re
import shutil
import subprocess
from collections import namedtuple
from pathlib import Path

from .facts import Facts
from .implement import test_start
from .svg import Refusal, write_atomic

SPINE, IDS, MAIN, LAYOUT = "crates/common/src/spine.rs", "crates/common/src/spine/tcache/id.rs", "crates/bin/src/main.rs", "crates/bin/src/layout.rs"
HARNESS, SHARED = "crates/e2e/", "crates/common/"
NOT_PRODUCTION = re.compile(r"(^|/)tests?(/|\.rs$)|_tests?\.rs$|/benches/|/examples/")
VOCABULARY = {"process": "TILE", "store": "TCACHE", "channel": "QUEUE"}
INSTALL = "reading a silver checkout needs ast-grep; install it with `cargo install ast-grep --locked`"
PATTERNS = {"tile": ["impl Tile<SilverSpine> for $T { $$$ }"], "produce": ["$R.produce($$$A)"],
            "consume": ["$R.consume($$$A)", "$R.consume_one($$$A)", "$R.consume_internal_message($$$A)"],
            "open": ["$R.open(TCacheId::$ID, $$$A)", "$R.open_forwarder($T, TCacheId::$ID, $$$A)"]}
NAMED = {"kind": "identifier", "inside": {"kind": "function_item", "field": "name"}}
# What a bare identifier's binding leads to: a `fn` that returns a message or takes `impl FnMut`, and an enum variant that carries a message.
INDEX = {"fn": {**NAMED, "any": [{"inside": {"kind": "function_item", "all": [{"has": {"field": "return_type", "pattern": "$RET", "regex": "{MESSAGE}"}}, {"has": {"field": "parameters", "pattern": "$PARAMS"}}]}},
                                 {"inside": {"kind": "function_item", "has": {"field": "parameters", "pattern": "$PARAMS", "regex": "impl\\s+FnMut"}}}]},
         "variant": {"kind": "enum_variant", "all": [{"has": {"field": "name", "pattern": "$V"}}, {"has": {"field": "body", "pattern": "$P", "regex": "{MESSAGE}"}},
                                                     {"inside": {"stopBy": "end", "kind": "enum_item", "has": {"field": "name", "pattern": "$E"}}}]}}
Site = namedtuple("Site", "rule path line offset receiver args name")
Tile = namedtuple("Tile", "name path line")


def ast_grep():
    found = shutil.which("ast-grep") or next((str(p) for p in [Path.home() / ".cargo/bin/ast-grep"] if p.exists()), None)
    if not found:
        raise Refusal("CURRENT/EXTRACTOR", INSTALL)
    return found


def closure_slot(before):
    """The callee and the closure position of a closure that `before` ends inside the argument list of."""
    depth, i = 0, len(before) - 1
    while i >= 0 and not (before[i] == "(" and depth == 0):
        depth += {")": 1, "]": 1, "}": 1, "(": -1, "[": -1, "{": -1}.get(before[i], 0)
        i -= 1
    callee = re.search(r"(\w+)\s*$", before[:max(i, 0)])
    starts, depth = [i + 1], 0
    for j in range(i + 1, len(before)):
        depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(before[j], 0)
        if before[j] == "," and depth == 0:
            starts.append(j + 1)
    closures = [s for s in starts[:-1] if re.match(r"\s*(?:&mut\s+|move\s+)*\|", before[s:])]
    return (callee.group(1), len(closures)) if i >= 0 and callee else (None, 0)


class Checkout:
    """One silver tree, read-only: its spine, its crates and the production text of its Rust files."""

    def __init__(self, root):
        self.root, self.texts = Path(root), {}
        self.queues, size = {}, ""
        for n, line in enumerate(self.text(SPINE).split("\n"), 1):
            if (m := re.search(r"#\[queue\(size\((.*)\)\)\]", line)):
                size = m.group(1)
            if (m := re.match(r"\s*pub (\w+): SpineQueue<(\w+)>", line)):
                self.queues[m.group(1)], size = (m.group(2), size, n), ""
        self.message = {msg: field for field, (msg, _, _) in reversed(self.queues.items())}
        ids = self.text(IDS)
        body = re.search(r"pub enum TCacheId\s*\{([^}]*)\}", ids)
        first = ids[:body.start(1)].count("\n") + 1
        self.tcaches = {m.group(1): first + body.group(1)[:m.start(1)].count("\n") for m in re.finditer(r"^\s*(\w+),", body.group(1), re.M)}
        members = re.findall(r'(\w+)\s*=\s*\{[^}]*path\s*=\s*"([^"]+)"', (self.root / "Cargo.toml").read_text())
        self.package = {path.rstrip("/"): name for name, path in members}
        self.crate_dir = {name: path for path, name in self.package.items()}
        self.fns, self.enums, self.crates, self.hosted = {}, {}, {}, {}

    def text(self, path):
        """A file's lines above its inline test module."""
        if path not in self.texts:
            lines = (self.root / path).read_text(errors="replace").split("\n")
            self.texts[path] = "\n".join(lines[:min(len(lines), test_start(lines) - 1)])
        return self.texts[path]

    def production(self, path, line=1):
        return not NOT_PRODUCTION.search(path) and not path.startswith(HARNESS) and line <= self.text(path).count("\n") + 1

    def scan(self):
        """The production call sites; the same run fills `fns` and `enums` for the sites a bare identifier leaves open."""
        rules = [{"id": id, "rule": {"any": [{"pattern": p} for p in ps]}} for id, ps in PATTERNS.items()] + [{"id": id, "rule": rule} for id, rule in INDEX.items()]
        text = "\n---\n".join(json.dumps({**rule, "language": "rust"}) for rule in rules).replace("{MESSAGE}", rf"\\b({'|'.join(self.message)})\\b")
        out = subprocess.run([ast_grep(), "scan", "--inline-rules", text, "--json=compact", "crates"], cwd=self.root, capture_output=True, text=True)
        if out.returncode:
            raise Refusal("CURRENT/EXTRACTOR", f"ast-grep failed: {out.stderr.strip()[:300]}")
        sites = []
        for hit in json.loads(out.stdout or "[]"):
            single, multi, start = hit["metaVariables"]["single"], hit["metaVariables"]["multi"], hit["range"]["start"]
            if hit["ruleId"] in INDEX:
                if self.production(hit["file"], start["line"] + 1):
                    held = {key: value["text"] for key, value in single.items()}
                    if hit["ruleId"] == "fn":
                        self.fns.setdefault(hit["text"], []).append((held["PARAMS"], held.get("RET", "")))
                    else:
                        self.enums.setdefault((held["E"], held["V"]), []).append(held["P"])
                continue
            args = " ".join(" ".join(a["text"].split()) for a in multi.get("A", []) if a["text"] != ",")
            name = (single.get("T") if hit["ruleId"] == "tile" else single.get("ID")) or {}
            sites.append(Site(hit["ruleId"], hit["file"], start["line"] + 1, hit["range"]["byteOffset"]["start"],
                              " ".join(single.get("R", {}).get("text", "").split()), args, name.get("text")))
        return sorted((s for s in sites if self.production(s.path, s.line)), key=lambda s: (s.path, s.line))

    def crate_of(self, path):
        folder = Path(path).parent
        if folder not in self.crates:
            parts = folder.parts
            self.crates[folder] = next(("/".join(parts[:i]) for i in range(len(parts), 1, -1) if (self.root / Path(*parts[:i]) / "Cargo.toml").exists()), None)
        return self.crates[folder]

    def dependencies(self, crate):
        section = re.search(r"^\[dependencies\]\n(.*?)(?=^\[|\Z)", (self.root / crate / "Cargo.toml").read_text(), re.S | re.M)
        return [m.group(1) for m in re.finditer(r"^([\w-]+)(?:\.workspace)?\s*=(.*)$", section.group(1) if section else "", re.M) if "optional = true" not in m.group(2)]

    def hosts(self, crate, tiles):
        """The tiles that drive a tile-less crate: theirs lists it, directly or through tile-less crates, and their tile file names it."""
        if crate in self.hosted:
            return self.hosted[crate]
        package, held = self.package.get(crate), {self.crate_of(t.path) for t in tiles}
        found = self.hosted[crate] = []
        for tile in tiles:
            seen, todo = set(), self.dependencies(self.crate_of(tile.path))
            while todo:
                dep = todo.pop()
                if dep not in seen and dep in self.crate_dir:
                    seen.add(dep)
                    todo += self.dependencies(self.crate_dir[dep]) if self.crate_dir[dep] not in held else []
            if package in seen and re.search(rf"\b{package}\b", self.text(tile.path)):
                found.append(tile)
        return found

    def owners(self, path, tiles):
        """The tiles that run the code of `path`: [] for shared code, None when no tile does."""
        if path.startswith(SHARED):
            return []
        if (here := [t for t in tiles if t.path == path]):
            return here[:1]
        crate = self.crate_of(path)
        mine = [t for t in tiles if self.crate_of(t.path) == crate]
        if len(mine) == 1:
            return mine
        if mine:
            best = max((t for t in mine if path.startswith(str(Path(t.path).parent) + "/")), key=lambda t: len(Path(t.path).parent.parts), default=None)
            return [best] if best else None
        return self.hosts(crate, tiles) or None

    def queue(self, site):
        if (m := re.search(r"\.\s*(\w+)$", site.receiver)) and m.group(1) in self.queues:
            return m.group(1)
        if site.rule == "consume":
            typed = re.match(r"\|\s*\w+\s*:\s*&?(?:mut\s+)?(?:InternalMessage<)?(\w+)", site.args) or re.search(r"::<(\w+)>", site.args)
            if typed:
                return self.message.get(typed.group(1))
        else:
            named = next((w for w in re.findall(r"\b[A-Z]\w*", site.args) if w in self.message), None)
            if named:
                return self.message[named]
        if (call := re.fullmatch(r"&?(?:[\w.]+\.)?([a-z_]\w*)\(.*\)", site.args)):
            return self.returned(call.group(1))
        return self.bound(site) if re.fullmatch(r"\w+", site.args) else None

    def bound(self, site):
        """The queue of a bare identifier, from its nearest binding in the enclosing function."""
        before, x = (self.root / site.path).read_bytes()[:site.offset].decode(errors="replace"), re.escape(site.args)
        if re.search(rf"\|\s*{x}\s*\|\s*\{{?\s*$", before):
            return self.closure_queue(*closure_slot(before[:before.rindex("|", 0, before.rindex("|"))]))
        fns = list(re.finditer(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+|async\s+|unsafe\s+)*fn\s+\w+", before, re.M))
        scope = before[fns[-1].start() if fns else 0:]
        binders = [(rf"\b{x}\s*:\s*&?(?:mut\s+)?([A-Z]\w*)", "type"), (rf"\blet\s+(?:mut\s+)?{x}\s*=\s*&?([A-Z]\w*)", "type"),
                   (rf"\b([A-Z]\w*)::([A-Z]\w*)\s*\(\s*{x}\s*\)", "variant"), (rf"\bSome\(\s*{x}\s*\)\s*=\s*[^;{{]*?\b(\w+)\s*\(", "call"),
                   (rf"\bfor\s+{x}\s+in\b|\|\s*{x}\s*[|,]|,\s*{x}\s*\||\b(?:Ok|Err|Some)\(\s*{x}\s*\)|\blet\s+(?:mut\s+)?{x}\b", "other")]
        found = [(m.start(), -rank, how, m) for rank, (pattern, how) in enumerate(binders) for m in re.finditer(pattern, scope)]
        if not found:
            return None
        _, _, how, m = max(found)
        if how == "variant":
            return self.payload(m.group(1), m.group(2))
        if how == "call":
            return self.returned(m.group(1))
        return self.message.get(m.group(1)) if how == "type" else None

    def only(self, types):
        """The queue of the one message type among `types`, or None when there is none or several."""
        types = set(types) & self.message.keys()
        return self.message[types.pop()] if len(types) == 1 else None

    def returned(self, name):
        """What the production `fn <name>`s return, alone or in an `Option`."""
        return self.only(m.group(1) for _, returns in self.fns.get(name, []) if (m := re.match(r"(?:Option<)?(\w+)", returns)))

    def closure_queue(self, callee, position):
        """The `impl FnMut(<Message>)` parameter at `position` among a callee's closure parameters."""
        params = [re.findall(r"impl\s+FnMut\(\s*&?(?:mut\s+)?(\w+)\s*\)|impl\s+FnMut\([^)]*\)", parameters) for parameters, _ in self.fns.get(callee, [])]
        return self.only(found[position] for found in params if position < len(found))

    def payload(self, enum, variant):
        return self.only(m.group(1) for body in self.enums.get((enum, variant), []) if (m := re.fullmatch(r"\(\s*(?:\w+::)*([A-Z]\w*)\s*\)", body)))

    def writers(self, tiles):
        """`(variant, tile, line)` per `TCache::producer` in main.rs, followed to the tile it is handed to, at most two hops."""
        text = re.sub(r"//[^\n]*|#\[[^\]]*\]", lambda m: " " * len(m.group(0)), self.text(MAIN))
        names = {t.name for t in tiles}
        made = {m.group(1): (m.group(2), text[:m.start()].count("\n") + 1) for m in re.finditer(r"let\s+(?:mut\s+)?(\w+)\s*=\s*TCache::producer\(\s*TCacheId::(\w+)", text)}
        statements, start, depth = [], 0, 0
        for i, ch in enumerate(text):
            depth += {"(": 1, "[": 1, ")": -1, "]": -1}.get(ch, 0)
            if ch == ";" and depth == 0:
                statements.append((start, text[start:i]))
                start = i + 1
        bound, held = {}, []
        for at, statement in statements:
            body = statement.lstrip("{} \n\t")
            binder = re.match(r"(?:let\s+(?:mut\s+)?)?(\w+)\s*=(?![=>])", body)
            tile = next((m.group(1) for m in re.finditer(r"\b(\w+)::new\(", statement) if m.group(1) in names), None)
            tile = tile or next((bound[m.group(1)] for m in re.finditer(r"\b(\w+)\s*\.", statement) if m.group(1) in bound), None)
            if binder and tile:
                bound[binder.group(1)] = tile
            handed = {m.group(1): at + m.start(1) for m in re.finditer(r"\b(\w+)\b(?!\s*[.:(!=])", statement)}
            held.append((binder.group(1) if binder else None, tile, handed))
        found = []
        for var, (variant, made_at) in made.items():
            frontier, line = [var], None
            for _ in range(3):
                hits = [(b, t, h[v]) for v in frontier for b, t, h in held if v in h and b != v]
                line = line or (text[:hits[0][2]].count("\n") + 1 if hits else None)
                found += [(variant, t, line) for _, t, _ in hits if t]
                frontier = [b for b, t, _ in hits if b and not t]
            if not any(f[0] == variant for f in found):
                found.append((variant, None, line or made_at))
        return found


def extract(root):
    checkout, problems = Checkout(root), []
    sites = checkout.scan()
    tiles = [Tile(s.name, s.path, s.line) for s in sites if s.rule == "tile"]
    node_tiles = set(re.findall(r"^\s*pub \w+: (\w+),", (re.search(r"pub struct Tiles\s*\{[^}]*\}", checkout.text(LAYOUT)) or [""])[0], re.M))
    facts = Facts("silver", Path(root).name, VOCABULARY)
    for tile in tiles:
        facts.node(f"process:{tile.name}", "process", tile.name, f"{tile.path}:{tile.line}", form="tile", scope="node" if tile.name in node_tiles else "tool")
    for field, (msg, size, line) in checkout.queues.items():
        facts.node(f"channel:{field}", "channel", field, f"{SPINE}:{line}", text=f"{field} {msg}", form="queue", message=msg, size=size)
    for variant, line in checkout.tcaches.items():
        facts.node(f"store:{variant}", "store", variant, f"{IDS}:{line}", form="tcache")
    for site in (s for s in sites if s.rule != "tile"):
        where = f"{site.path}:{site.line}"
        owners = checkout.owners(site.path, tiles)
        if owners == []:
            continue
        target = (site.name if site.name in checkout.tcaches else None) if site.rule == "open" else checkout.queue(site)
        if owners is None or target is None:
            problems.append(f"UNRESOLVED {site.rule} {where}: " + (site.args[:80] if owners else "no tile runs this code"))
            continue
        far = f"store:{target}" if site.rule == "open" else f"channel:{target}"
        for tile in (f"process:{t.name}" for t in owners):
            facts.edge(*((tile, far, "send") if site.rule == "produce" else (far, tile, "read")), where)
    for variant, tile, line in checkout.writers(tiles):
        if tile:
            facts.edge(f"process:{tile}", f"store:{variant}", "write", f"{MAIN}:{line}")
        else:
            problems.append(f"UNRESOLVED write {MAIN}:{line}: no tile holds the {variant} producer")
    facts.problems = problems
    return facts


def inventory(facts, name, at):
    """The L0 inventory, every row `existing`, from the facts alone (`CURRENT/SILVER`)."""
    nodes, code = facts.nodes, lambda id: f"`{facts.name(id)}`"
    lines = [f"# {name} — silver's L0, written by `design-drafter draw-from-code`", "", "## Parts",
             "| Id | Role | Level | Part | Kind | Status | Owner | Source | Purpose |", "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    lines += [f"| {n['name']} | — | L0 | `{n['name']}` | {n['form']} | existing | spine | {n['source']} | — |" for n in nodes.values() if n["form"] in ("tile", "tcache")]
    lines += ["", "## Interfaces", "| From | To | Via | Carries | Variants | Status |", "| --- | --- | --- | --- | --- | --- |"]
    unpaired = []
    for id, queue in ((i, n) for i, n in nodes.items() if n["form"] == "queue"):
        writers = sorted(facts.name(e["from"]) for e in facts.edges if e["to"] == id)
        readers = ", ".join(sorted(facts.name(e["to"]) for e in facts.edges if e["from"] == id))
        lines += [f"| {w} | {readers} | {code(id)} | — | `{queue['message']}` | existing |" for w in writers if readers]
        unpaired += [f"- {code(id)}: no {'writer' if not writers else 'reader'}"] * (not writers or not readers)
    for id in (i for i, n in nodes.items() if n["form"] == "tcache"):
        lines += [f"| {facts.name(e['from'])} | {facts.name(id)} | write | — | — | existing |" for e in facts.edges if e["to"] == id]
        readers = ", ".join(sorted(facts.name(e["to"]) for e in facts.edges if e["from"] == id))
        lines += [f"| {facts.name(id)} | {readers} | ref | — | — | existing |"] * bool(readers)
    forms = [n["form"] for n in nodes.values()]
    lines += ["", "## Not drawn", *unpaired, "", "## Facts",
              f"- {forms.count('tile')} tiles, {forms.count('queue')} spine queues, {forms.count('tcache')} tcaches, {len(facts.edges)} edges; at {at}",
              *(f"- {line}" for line in facts.problems), "", "## Versions", "| v | Change | Why |", "| --- | --- | --- |", f"| 1 | extracted from {at} | — |", ""]
    return "\n".join(lines)


def draw(root, prefix, also, accept):
    """`draw-from-code` on a silver checkout: the facts and the L0 inventory, and no view yet."""
    if also or accept:
        raise Refusal("CURRENT/EXTRACTOR", "--with and --accept read skill folders and notes; a silver checkout takes neither")
    facts = extract(root)
    head = subprocess.run(["git", "-C", str(root), "rev-parse", "--short", "HEAD"], capture_output=True, text=True)
    prefix.parent.mkdir(parents=True, exist_ok=True)
    facts.write(prefix.parent / f"{prefix.name}.facts.yaml")
    write_atomic(prefix.parent / f"{prefix.name}.design.md", inventory(facts, prefix.name, head.stdout.strip() if head.returncode == 0 else "no git"))
    print(f"current {len(facts.nodes)} nodes, {len(facts.edges)} edges → {prefix.name}.facts.yaml, {prefix.name}.design.md")
    for line in facts.problems:
        print(f"  {line}")
    print("state: Facts → write the doc spec and the views by hand (CURRENT/HAND), then design-drafter build")
    return 0
