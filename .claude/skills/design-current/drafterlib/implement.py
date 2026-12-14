"""From design to code: the agreement, the allowed surface for the implementer, the drift of the built code, the decisions log, and the PR body."""
import copy
import math
import re
import subprocess
import tempfile
from collections import namedtuple
from pathlib import Path

import yaml

from .check import agree_errors, chrome, inline_page, run_chrome
from .design import AGREED, AGREED_V, BRIEF, DRIFT as DRIFT_RECEIPT, EMPTY, GUARDS, Design, interface_keys, is_drift, is_current, part_key, split_row, validate
from .facts import DesignFile
from .svg import Refusal, plain, write_atomic

CHANGED = {"proposed", "removed"}
# Agreed status, present in the built current design → label; the order is the output order (`IMPL/DRIFT`).
DRIFT = {("proposed", False): "NOT BUILT", ("removed", True): "NOT REMOVED", (None, True): "NOT IN DESIGN", ("existing", False): "REMOVED UNPLANNED"}
GUARD_DIFFERS = "GUARD DIFFERS"       # `GUARD/KIND`: a part both sides hold, guarded another way
LABELS = list(DRIFT.values()) + [GUARD_DIFFERS]
DECISION = [{"decided": str, "why": str, "instead": str, "at": str, "parts?": [str], "views?": [str]}]
Decision = namedtuple("Decision", "id decided why instead at parts views")
Finding = namedtuple("Finding", "label kind owner name where")
PUB_ITEM = re.compile(r"^\+\s*(pub(?:\([^)]*\))?)\s+(?:async\s+|const\s+|unsafe\s+)*(fn|struct|enum|trait|type|const|static|mod)\s+([A-Za-z_]\w*)")
PUB_FIELD = re.compile(r"^\+\s*(pub(?:\([^)]*\))?)\s+([a-z_]\w*)\s*:")
VARIANT = re.compile(r"^\+\s{4,}([A-Z]\w*)\s*(?:[{(,]|$)")
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)")


def agreed_line(design):
    return f"{design.name}.design.md v{design.inventory.version} {design.inventory.agreed_hash()}"


def frozen(design):
    """`IMPL/FROZEN`: the inventory still holds the design `design-drafter agree` recorded."""
    if not design.inventory:
        raise Refusal("IMPL/FROZEN", f"no {design.name}.design.md: the agreed design is its inventory")
    agreed = design.lock().get(AGREED)
    if not agreed:
        raise Refusal("IMPL/FROZEN", "the design is not agreed; show it to the user, and run `design-drafter agree` on their yes")
    if agreed != design.inventory.agreed_hash():
        raise Refusal("IMPL/FROZEN", "the inventory changed since `design-drafter agree`; show the change to the user, then run `design-drafter agree` on their yes")


def agree(design):
    """`FLOW/STATE`: record the agreed design, only for a diff the user has seen drawn and the newcomer has read."""
    if is_current(design.doc) or is_drift(design.doc):
        raise Refusal("FLOW/STATE", f"{design.name} is a {'current design' if is_current(design.doc) else 'drift doc'}; only a diff is agreed")
    if not design.inventory:
        raise Refusal("FLOW/STATE", f"no {design.name}.design.md: the agreed design is its inventory")
    if not design.doc_path.exists():
        raise Refusal("FLOW/STATE", f"{design.doc_path.name} is not drawn; draw and show it, then ask the user again")
    stale = design.read_stale()
    if stale:
        names = ", ".join("the doc head" if key == "_doc" else key for key in stale)
        raise Refusal("FLOW/STATE", f"the newcomer read of {names} is not recorded; run it and `design-drafter explained`, show the user, then ask again")
    errors = agree_errors(DesignFile(design.design_path).over_base()) if design.design_path.exists() else []
    if errors:
        raise Refusal("DESIGN", "; ".join(errors) + "; back to Change, then show the user again")
    version, hashed = design.inventory.version, design.inventory.agreed_hash()
    design.record({AGREED: hashed, AGREED_V: version})
    return f"agreed: {design.name}.design.md v{version} {hashed}"


def brief(design, specs):
    """`IMPL/CONTRACT`: what the implementer may add or change, straight from the agreed inventory (`IMPL/FROZEN`)."""
    frozen(design)
    inv = design.inventory
    design.record({BRIEF: inv.agreed_hash()})
    parts = [p for p in inv.parts if p.get("Status") in CHANGED]
    links = [row for row in inv.interfaces if row.get("Status") == "proposed"]
    lines = [f"agreed: {agreed_line(design)}", "", f"# Allowed surface: {design.name} v{inv.version}", "",
             "Add or widen only what is listed here. Never stop to ask: make each call the design left open,",
             f"and log it in `{design.name}.decisions.yaml` (`IMPL/DECISIONS`). That covers anything else that is `pub`,",
             "crosses a tile or adds a spine variant. Make one commit per `PRs` unit, each compiling on its own.", "",
             "## Parts", "", "| Id | Part | Kind | Status | Owner |", "| --- | --- | --- | --- | --- |"]
    lines += [f"| {p.get('Id', '—')} | {p.get('Part', '')} | {p.get('Kind', '')} | {p['Status']} | {p.get('Owner', '')} |" for p in parts]
    lines += ["", "## Interfaces", "", "| From | To | Via | Variants |", "| --- | --- | --- | --- |"]
    lines += [f"| {r.get('From', '')} | {r.get('To', '')} | {r.get('Via', '')} | {r.get('Variants', '')} |" for r in links]
    signed = DesignFile(design.design_path).over_base().links if design.design_path.exists() else []
    lines += ["", "## Signatures", ""] + [f"- {entry['from']} > {entry['to']}: `{entry['signature']}`" for entry, _ in signed if entry.get("signature")] if signed else []
    for spec in (s for s in specs if s.get("code")):
        lines += ["", f"## {spec['view']} signatures", "", "```rust", spec["code"].rstrip(), "```"]
    # A hand-off is one brief out and a few lines back: facts go to files, and the report only points at them.
    lines += ["", "## Files", "", f"- inventory: {inv.path.resolve()}", f"- doc: {design.doc_path.resolve()}",
              f"- decisions log: {(design.dir / f'{design.name}.decisions.yaml').resolve()}",
              "", "## Log entry", "", "```yaml", "- decided: what you chose", "  why: the reason", "  instead: the option not taken",
              "  at: file:line", "  parts: [the parts it touches]      # optional", "  views: [the views it touches]      # optional", "```",
              "", "## Report", "", "Reply with these lines only. Your calls go to the log, never here.", "",
              "```", "built: <base>..<head>, <n> commits", "checks: <command> ok | failed | not run, why      (one line per command)",
              "fixed: F1 applied, F2 logged as D4                (a redo only)", "```"]
    return "\n".join(lines) + "\n"


def diff_items(repo, revisions):
    """Every `pub` item, `pub` field and enum variant the diff adds outside tests, with its place."""
    out = subprocess.run(["git", "-C", repo, "diff", "-U0", revisions, "--", "*.rs"], capture_output=True, text=True)
    if out.returncode:
        raise Refusal("IMPL/DRIFT", out.stderr.strip())
    items, path, line = [], None, 0
    for raw in out.stdout.splitlines():
        if raw.startswith("+++ "):
            path = raw[6:] if raw.startswith("+++ b/") else None
            continue
        if (hunk := HUNK.match(raw)):
            line = int(hunk.group(1))
            continue
        if not raw.startswith("+") or path is None or re.search(r"(^|/)tests?(/|\.rs$)|_tests?\.rs$|/benches/|/examples/", path):
            if not raw.startswith("-"):
                line += 1
            continue
        if (m := PUB_ITEM.match(raw)):
            items.append((m.group(3), f"{m.group(1)} {m.group(2)}", f"{path}:{line}"))
        elif (m := PUB_FIELD.match(raw)):
            items.append((m.group(2), f"{m.group(1)} field", f"{path}:{line}"))
        elif "/spine/" in path and (m := VARIANT.match(raw)):
            items.append((m.group(1), "variant", f"{path}:{line}"))
        line += 1
    added = subprocess.run(["git", "-C", repo, "diff", "--name-only", "--diff-filter=A", revisions, "--", "*.rs"], capture_output=True, text=True)
    items += [(Path(f).stem, "new file", f) for f in added.stdout.split() if not re.search(r"(^|/)tests?(/|\.rs$)", f)]
    return items


def git_lines(repo, *args):
    out = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)
    return out.stdout.splitlines() if out.returncode == 0 else []


def test_start(lines):
    """First line of a file's inline `#[cfg(test)] mod`, or none."""
    for i, line in enumerate(lines[:-1]):
        if line.startswith("#[cfg(test)]") and re.match(r"(pub(\(\w+\))? )?mod \w+ *\{", lines[i + 1]):
            return i + 1
    return math.inf


def size(repo, revisions):
    """Gross and net lines of production and test code; inline test modules count as tests."""
    base, head = revisions.split("..")
    totals = {"prod": [0, 0], "test": [0, 0]}
    for entry in git_lines(repo, "diff", "--name-status", "-M", base, head, "--", "*.rs"):
        status, old, new = entry.split("\t")[0], entry.split("\t")[1], entry.split("\t")[-1]
        test_file = bool(re.search(r"/tests/|/tests\.rs$|/benches/|/examples/", new))
        base_tests = test_start(git_lines(repo, "show", f"{base}:{old}")) if status != "A" else math.inf
        head_tests = test_start(git_lines(repo, "show", f"{head}:{new}")) if status != "D" else math.inf
        old_line = new_line = 0
        for line in git_lines(repo, "diff", "-M", "-U0", base, head, "--", old, new):
            if (hunk := re.match(r"@@ -(\d+)(?:,\d+)? \+(\d+)", line)):
                old_line, new_line = int(hunk.group(1)), int(hunk.group(2))
            elif line.startswith(("+++", "---")):
                continue
            elif line.startswith("+"):
                totals["test" if test_file or new_line >= head_tests else "prod"][0] += 1
                new_line += 1
            elif line.startswith("-"):
                totals["test" if test_file or old_line >= base_tests else "prod"][1] += 1
                old_line += 1
    return totals


def budget(design):
    """Production net lines the `PRs` table allows: each `Size` cell's `net +N`."""
    return sum(int(m.group(1)) for row in design.inventory.prs if (m := re.search(r"net \+?(-?\d+)", row.get("Size", ""))))


def norm(name):
    return " ".join(plain(name).replace("->", "→").split())


def load_decisions(design):
    """`IMPL/DECISIONS`: the implementer's calls in `<design>.decisions.yaml`, `D<n>` by position; none when the file is absent."""
    path = design.dir / f"{design.name}.decisions.yaml"
    if not path.exists():
        return path, []
    data, errors = yaml.safe_load(path.read_text()) or [], []
    validate(data, DECISION, path.name, errors)
    for i, entry in enumerate(data if not errors else [], 1):
        if not entry.get("parts") and not entry.get("views"):
            errors.append(f"D{i}: name the parts or the views it touches")
        if not re.search(r"[\w/.-]+\.\w+:\d+", entry["at"]):
            errors.append(f"D{i}: `at` is {entry['at']!r}; give the file:line of the code that carries the call")
    if errors:
        raise Refusal("IMPL/DECISIONS", "; ".join(errors))
    return path, [Decision(f"D{i}", e["decided"], e["why"], e["instead"], e["at"], [norm(n) for n in e.get("parts", [])], e.get("views", []))
                  for i, e in enumerate(data, 1)]


def covering(decisions, *names):
    """The decision whose `parts` names one of `names`, or None: an unlogged finding (`IMPL/DECISIONS`)."""
    wanted = {norm(name) for name in names if name}
    return next((d.id for d in decisions if wanted & set(d.parts)), None)


def decision_lines(decisions, path, placed):
    """The log as `design-drafter drift` prints it, with or without `--git`: each call with the views it touches, its place, reason and alternative."""
    if not decisions:
        return []
    lines = [f"decisions: {len(decisions)} in {path.name}"]
    for d in decisions:
        lines += [f"  {d.id}  {', '.join(placed[d.id]) or '—'}  {d.decided}  {d.at}", f"      why: {d.why}", f"      instead: {d.instead}"]
    return lines


def drawn_names(spec):
    p = spec["picture"]
    names = {p.get("tile"), p.get("type")} | {a["name"] for a in p.get("areas", [])} | {n["name"] for n in p.get("nodes", [])}
    return {plain(name) for name in names | {o["name"] for o in p.get("owners", [])} if name}


def decision_views(decisions, specs, aliases=None):
    """Each decision's views: the ones it names, then each view that draws a part it names, by code name or `Id`, in doc order."""
    placed, aliases = {}, aliases or {}
    for d in decisions:
        names = set(d.parts) | {alias for name in d.parts for alias in aliases.get(name, ())}
        drawing = [spec["view"] for spec in specs if names & drawn_names(spec)]
        placed[d.id] = list(dict.fromkeys(d.views + drawing))
    return placed


def guard_word(part):
    """The first word of a `Guard` cell, when it names a guard (`GUARD/KIND`)."""
    word = part.get("Guard", "").strip().split(" ")[0]
    return word if word in GUARDS else None


def compare(agreed, built):
    """`IMPL/DRIFT` for one table: `agreed` maps a key to its status, `built` maps a key to its source."""
    for key in set(agreed) | set(built):
        label = DRIFT.get((agreed.get(key), key in built))
        if label:
            yield label, key, built.get(key, "")


class Drift:
    """`IMPL/DRIFT`: the agreed inventory against the current design of the built code, by kind, owner and name.

    It reads the two inventories, their doc specs and the decisions log; no code, no git state, no clock.
    Step names repeat across modes, so two interfaces between steps of different modes can share one key.
    """

    def __init__(self, design, built):
        frozen(design)
        if not built.inventory or "current" not in built.doc:
            raise Refusal("IMPL/DRIFT", f"{built.name} is no current design; run `design-drafter draw-from-code` on the built code first")
        self.design, self.built = design, built
        checkable = {part.get("Kind", "").strip() for part in built.inventory.parts}
        agreed, self.unchecked, skipped = {}, [], set()
        for part in design.inventory.parts:
            key = part_key(part)
            if key[0] in checkable:
                agreed[key] = part.get("Status")
            else:
                self.unchecked.append(key[0])
                skipped |= {key[2], plain(part.get("Id", "")).strip()}
        built_parts = {part_key(part): part.get("Source", "") for part in built.inventory.parts}
        ids = {part_key(part): plain(part.get("Id", "")).strip() for inv in (built.inventory, design.inventory) for part in inv.parts}
        links = {key: row.get("Status") for row in design.inventory.interfaces for key in interface_keys(row) if not {key[0], key[1]} & skipped}
        built_links = {key: "" for row in built.inventory.interfaces for key in interface_keys(row)}
        self.matched = (len(agreed), len(links))
        self.findings = [Finding(label, key[0], key[1], key[2], where) for label, key, where in compare(agreed, built_parts)]
        self.findings += [Finding(label, "interface", "", f"{key[0]} → {key[1]} via {key[2]}", where) for label, key, where in compare(links, built_links)]
        guards = {part_key(part): guard_word(part) for part in design.inventory.parts}
        for part in built.inventory.parts:
            key, word = part_key(part), guard_word(part)
            if agreed.get(key) in ("existing", "proposed") and guards.get(key) and word and guards[key] != word:
                self.findings.append(Finding(GUARD_DIFFERS, key[0], key[1], key[2], f"{guards[key]} → {word}"))
        self.findings.sort(key=lambda f: (LABELS.index(f.label), f.kind, f.owner, f.name))
        self.log, self.decisions = load_decisions(design)
        self.specs = built.specs()
        self.ids, aliases = ids, {}
        for key, id in ids.items():
            if id not in EMPTY:
                aliases.setdefault(key[2], set()).add(id)
                aliases.setdefault(id, set()).add(key[2])
        self.placed = decision_views(self.decisions, self.specs, aliases)
        self.cover = {f: covering(self.decisions, f.name, ids.get((f.kind, f.owner, f.name))) for f in self.findings}
        known = {name for key in set(agreed) | set(built_parts) for name in (key[2], ids.get(key))} | {f.name for f in self.findings}
        known |= {norm(f"{a} → {b} via {via}") for a, b, via in set(links) | set(built_links)}
        views = set(design.doc.get("views", [])) | set(built.doc.get("views", []))
        self.unknown = [f"{d.id} names `{name}`, which neither inventory holds" for d in self.decisions for name in d.parts if name not in known]
        self.unknown += [f"{d.id} names the view {view}, which neither doc has" for d in self.decisions for view in d.views if view not in views]

    @property
    def unlogged(self):
        return [f for f in self.findings if not self.cover[f]]

    def report(self):
        design, built, inv = self.design, self.built, self.design.inventory
        lines = [f"drift: {design.name} v{inv.version} {inv.agreed_hash()} against {built.name} ({built.doc['current']['source']})"]
        for f in self.findings:
            owner, where = f" ({f.owner})" if f.owner else "", f"   {f.where}" if f.where else ""
            lines.append(f"  {f.label:<18} {f.kind} {f.name}{owner}{where}   {self.cover[f] or 'UNLOGGED'}")
        if self.unchecked:
            lines.append(f"  {'UNCHECKED':<18} {len(self.unchecked)} rows of kinds the current design does not read: {', '.join(sorted(set(self.unchecked)))}")
        lines += [f"  IMPL/DECISIONS {problem}" for problem in self.unknown]
        lines += decision_lines(self.decisions, self.log, self.placed)
        count = lambda n, word: f"{n} {word}{'' if n == 1 else 's'}"
        tail = (f", {count(len(self.unlogged), 'unlogged finding')}" if self.unlogged else "") + (f", {count(len(self.decisions), 'decision')}" if self.decisions else "")
        if self.findings:
            lines.append(f"drift: {count(len(self.findings), 'finding')}, {len(self.unchecked)} unchecked{tail}; not compared: roles, cargo, Lifecycle")
        else:
            lines.append(f"drift: no drift; {self.matched[0]} parts and {self.matched[1]} interfaces match, {len(self.unchecked)} unchecked{tail}")
        return lines

    @property
    def code(self):
        """0 when every finding is logged, 1 when one is not or the log names what neither side holds."""
        return 1 if self.unlogged or self.unknown else 0

    @property
    def receipt(self):
        """`FLOW/STATE`: what `design-drafter pr` and the `state:` line read of this run."""
        return {"agreed": self.design.inventory.agreed_hash(), "unlogged": len(self.unlogged) + len(self.unknown), "decisions": len(self.decisions)}

    def home(self, finding):
        """The built view that names a finding in its Drift line (`DRIFT/VIEWS`): where its box is, else where its owner is drawn."""
        specs = self.specs
        if finding.kind == "interface":
            ends = [plain(end) for end in finding.name.split(" via ")[0].split(" → ")]
            return next((s["view"] for end in ends for s in specs if end in drawn_names(s)), specs[0]["view"])
        if finding.owner:
            return next((s["view"] for s in specs if s["picture"].get("tile") == finding.owner),
                        next((s["view"] for s in specs if finding.owner in drawn_names(s)), specs[0]["view"]))
        return next((s["view"] for s in specs if s["kind"] == "system"), specs[0]["view"])

    def mark(self, spec, finding):
        """`DRIFT/ORANGE`: the box of a built part the agreed design lacks turns orange, in the view of its owner."""
        picture, found = spec["picture"], False
        if spec["kind"] == "system" and not finding.owner:
            items = picture["nodes"]
        elif spec["kind"] == "focus" and finding.owner in ("", picture["tile"]):
            items = picture["areas"]
        else:
            items = []
        names = {finding.name, self.ids.get((finding.kind, finding.owner, finding.name))}
        for item in items:
            if item["name"] in names:
                item["status"], found = "proposed", True
        return found

    def doc(self):
        """`DRIFT/*`: the built views that differ from the agreed design, or that a decision touches, written beside the agreed design.

        Returns the drift design's path prefix, or None when nothing differs and nothing was decided. The files are rewritten on every run.
        """
        design, built = self.design, self.built
        prefix = design.dir / f"{design.name}-drift"
        specs = {s["view"]: copy.deepcopy(s) for s in self.specs}
        notes, marked = {view: {} for view in specs}, set()
        for f in self.findings:
            in_built = f.label in ("NOT IN DESIGN", "NOT REMOVED") and f.kind != "interface"
            held = [view for view, spec in specs.items() if in_built and self.mark(spec, f)]
            marked |= {(f.kind, f.owner, f.name)} if held else set()
            for view in held or [self.home(f)]:
                notes[view].setdefault(f.label, []).append(f)
        decided = {view: [d for d in self.decisions if view in self.placed[d.id]] for view in specs}
        for d in self.decisions:
            if not set(self.placed[d.id]) & set(specs):
                decided[self.specs[0]["view"]].append(d)
        views = [view for view in specs if notes[view] or decided[view]]
        clear(prefix, views)
        if not views:
            return None
        for view in views:
            sentences = [f"{label.capitalize()}: " + ", ".join(self.named(f) for f in found) + "." for label, found in sorted(notes[view].items(), key=lambda kv: LABELS.index(kv[0]))]
            lines = {key: specs[view]["lines"][key] for key in ("shows", "parts") if key in specs[view]["lines"]}
            if sentences:
                lines["drift"] = " ".join(sentences)
            if decided[view]:
                lines["decisions"] = [{"id": d.id, "decided": d.decided, "why": d.why, "instead": d.instead, "at": d.at} for d in decided[view]]
            specs[view]["lines"] = lines
            write_atomic(Path(f"{prefix}.{view}.view.yaml"), yaml.safe_dump(specs[view], sort_keys=False, allow_unicode=True, width=200))
        doc = {"title": f"{built.doc['title']} · drift from {design.name} v{design.inventory.version}",
               "drift": {"agreed": agreed_line(design), "built": built.doc["current"]["source"]}, "views": views}
        write_atomic(Path(f"{prefix}.doc.yaml"), yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=200))
        write_atomic(Path(f"{prefix}.design.md"), self.inventory(prefix.name, marked))
        return prefix

    def named(self, finding):
        if finding.kind == "interface":
            ends, via = finding.name.split(" via ")
            name = " → ".join(f"`{end}`" for end in ends.split(" → ")) + f" over `{via}`"
        else:
            name = f"`{finding.name}`"
        if finding.label == GUARD_DIFFERS:
            name += f" {finding.where}"
        return f"{name} ({self.cover[finding] or 'unlogged'})"

    def inventory(self, name, marked):
        """The built inventory, its marked parts `proposed` and the agreed parts it lacks on record as `removed` (`INV/STATUS`)."""
        lines = self.built.inventory.text.split("\n")
        lines[0] = f"# {name} — generated by `design-drafter drift`; fix the code or the design, then rerun it"
        parts = lines.index("## Parts")
        header = split_row(lines[parts + 1])
        end = next(i for i in range(parts + 3, len(lines)) if not lines[i].startswith("|"))
        for i in range(parts + 3, end):
            row = dict(zip(header, split_row(lines[i])))
            if part_key(row) in marked:
                row["Status"] = "proposed"
                lines[i] = "| " + " | ".join(row[column] for column in header) + " |"
        version = self.design.inventory.version
        levels = {part_key(part): part.get("Level", "L0") for part in self.design.inventory.parts}
        absent = [f for f in self.findings if f.label in ("NOT BUILT", "REMOVED UNPLANNED") and f.kind != "interface"]
        lines[end:end] = [f"| — | — | {levels[(f.kind, f.owner, f.name)]} | `{f.name}` | {f.kind} | removed | {f.owner or '—'} | agreed v{version} |" for f in absent]
        return "\n".join(lines)


def clear(prefix, keep):
    """Remove what an earlier `design-drafter drift` wrote and this run does not: views no longer kept, or the whole doc."""
    stale = [p for p in prefix.parent.glob(f"{prefix.name}.*.view.yaml") if p.name.removeprefix(f"{prefix.name}.").removesuffix(".view.yaml") not in keep]
    stale += [p for p in prefix.parent.glob(f"{prefix.name}.v*.*.svg") if p.name.split(".")[-2] not in keep]
    if not keep:
        stale += [p for p in (Path(f"{prefix}.doc.yaml"), Path(f"{prefix}.design.md"), *prefix.parent.glob(f"{prefix.name}.v*.md")) if p.exists()]
    for path in sorted(stale):
        path.unlink()
        print(f"removed {path.name}: no longer part of the drift doc")


def code_name(part):
    """The last identifier of the `Part` cell's leading path: `Needs.column_ceiling` → `column_ceiling`, `Waiting<B, M> {…}` → `Waiting`."""
    span = re.match(r"\s*`([^`]+)`", part.get("Part", ""))
    path = re.match(r"[A-Za-z_]\w*(?:(?:\.|::)[A-Za-z_]\w*)*", span.group(1)) if span else None
    return re.split(r"\.|::", path.group(0))[-1] if path else None


def planned_names(design, repo, revisions):
    """`IMPL/DRIFT` with `--git`, the reverse direction, by name: a proposed name nowhere at `<head>`, a removed name still there.

    It is name-level: a proposed name that already existed passes as built.
    """
    head = revisions.split("..")[-1]
    findings, unnamed = [], 0
    for part in design.inventory.parts:
        if part.get("Status") not in CHANGED:
            continue
        name = code_name(part)
        if not name:
            unnamed += 1
            continue
        hits = git_lines(repo, "grep", "-n", "-w", "-F", name, head, "--", "*.rs")
        where = ":".join(hits[0].split(":")[1:3]) if hits else ""
        if part["Status"] == "proposed" and not hits:
            findings.append(("NOT BUILT", part.get("Kind", ""), name, ""))
        elif part["Status"] == "removed" and hits:
            findings.append(("NOT REMOVED", part.get("Kind", ""), name, where))
    return sorted(findings), unnamed


def conform(design, repo, revisions):
    """`IMPL/DRIFT` with `--git`: the diff's added surface that the inventory never names, and the changed names the code does not show."""
    frozen(design)
    log, decisions = load_decisions(design)
    text = design.inventory.text
    known = set(re.findall(r"[A-Za-z_]\w*", plain(text)))
    camel = lambda name: "".join(word.capitalize() for word in name.split("_"))
    rows = [(name, kind, where, name in known or camel(name) in known) for name, kind, where in diff_items(repo, revisions)]
    missing = [r for r in rows if not r[3]]
    module = [r for r in missing if r[1].startswith(("pub(super)", "pub(self)", "pub(in"))]
    crate = [r for r in missing if r not in module]
    unlogged = [r for r in crate if not covering(decisions, r[0])]
    print(f"conform: {len(rows)} added items, {len(rows) - len(missing)} named in the inventory, "
          f"{len(crate)} crate-visible and {len(module)} module-internal not in design")
    for name, kind, where, _ in crate:
        print(f"  NOT IN DESIGN {kind} {name}  {where}  {covering(decisions, name) or 'UNLOGGED'}")
    changed, unnamed = planned_names(design, repo, revisions)
    for label, kind, name, where in changed:
        cover = covering(decisions, name)
        unlogged += [name] * (not cover)
        print(f"  {label} {kind} {name}{f'  {where}' if where else ''}  {cover or 'UNLOGGED'}")
    if unnamed:
        print(f"  UNCHECKED {unnamed} rows with no code name")
    if (Path(repo) / "crates/common/src/spine.rs").exists():
        from .edges import edge_drift
        unlogged += edge_drift(design, repo, revisions, decisions)
    by_file = {}
    for name, _, where, _ in module:
        by_file.setdefault(where.rsplit(":", 1)[0], []).append(name)
    for path, names in sorted(by_file.items()):
        print(f"  module-internal {path}: {', '.join(names)}")
    lines, planned = size(repo, revisions), budget(design)
    (added, removed), (test_added, test_removed) = lines["prod"], lines["test"]
    print(f"size: production +{added} -{removed} (net {added - removed:+d}), tests +{test_added} -{test_removed} (net {test_added - test_removed:+d})")
    net = added - removed
    over = planned and net > planned * 1.15
    if planned:
        print(f"  {'OVER BUDGET' if over else 'budget'}: production net {net:+d} against {planned:+d} in the PRs table (15% slack)")
    placed = {d.id: d.views for d in decisions}
    print("\n".join(decision_lines(decisions, log, placed) + [f"decisions: none in {log.name}"] * (not decisions)))
    print(f"conform: {len(unlogged)} unlogged finding{'' if len(unlogged) == 1 else 's'}, {len(decisions)} logged decision{'' if len(decisions) == 1 else 's'}")
    design.record({DRIFT_RECEIPT: {"agreed": design.inventory.agreed_hash(), "unlogged": len(unlogged), "decisions": len(decisions)}})
    return 1 if unlogged or over else 0


def pr_gate(design):
    """`FLOW/STATE`: a diff's PR waits for the read and the agreement, and once briefed for a clean drift with no call waiting."""
    if is_current(design.doc) or is_drift(design.doc) or not design.inventory:
        return
    lock, now, missing = design.lock(), design.inventory.agreed_hash(), []
    if design.read_stale():
        missing.append("the newcomer read of the current doc (`design-drafter explained`)")
    if lock.get(AGREED) != now:
        missing.append("the user's agreement of this inventory (`design-drafter agree`)")
    elif BRIEF in lock:
        drift = lock.get(DRIFT_RECEIPT) or {}
        if drift.get("agreed") != now:
            missing.append("a drift receipt for the agreed design (`design-drafter drift`)")
        elif drift.get("unlogged"):
            missing.append(f"{drift['unlogged']} unlogged drift findings: log or remove each, then `design-drafter drift`")
        if design.calls():
            missing.append(f"{len(design.calls())} calls in {design.name}.decisions.yaml: the user accepts or redoes each")
    if missing:
        raise Refusal("FLOW/STATE", "`design-drafter pr` waits for " + "; ".join(missing))


def pr_body(design, specs, scale=2):
    """`IMPL/PR`: the doc as a PR description, with each picture as an attachment placeholder, plus 2x PNGs to upload."""
    pr_gate(design)
    if not chrome():
        raise Refusal("IMPL/PR", "needs Chrome to render the PNGs")
    out_dir = design.dir / f"{design.name}-pr"
    out_dir.mkdir(exist_ok=True)
    body = design.doc_path.read_text()
    body = body[body.index("\n") + 1:].lstrip("\n")
    files = []
    for spec in specs:
        view, svg_path = spec["view"], design.image(spec["view"])
        svg = svg_path.read_text()
        width, height = (float(v) for v in re.search(r'viewBox="0 0 ([\d.]+) ([\d.]+)"', svg).groups())
        png = out_dir / f"{design.name}-{view}.png"
        with tempfile.NamedTemporaryFile("w", suffix=".html", delete=False) as page:
            page.write(inline_page(svg, math.ceil(width), False))
        run_chrome([f"--screenshot={png}", f"--force-device-scale-factor={scale}", f"--window-size={math.ceil(width)},{math.ceil(height)}"], page.name)
        Path(page.name).unlink()
        body = body.replace(f"]({svg_path.name})", f"](ATTACH:{view})")
        files.append(png)
    path = design.dir / f"{design.name}.pr.md"
    write_atomic(path, body)
    return path, files


def attach(design, urls):
    """Swap each `ATTACH:<view>` placeholder for the URL GitHub gave its uploaded PNG."""
    path = design.dir / f"{design.name}.pr.md"
    body = path.read_text()
    for view, url in urls.items():
        if f"(ATTACH:{view})" not in body:
            raise Refusal("IMPL/PR", f"no placeholder for {view}")
        body = body.replace(f"(ATTACH:{view})", f"({url})")
    left = re.findall(r"\(ATTACH:([^)]+)\)", body)
    write_atomic(path, body)
    return path, left
