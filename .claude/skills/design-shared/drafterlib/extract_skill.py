"""Facts of a skill folder: its agents, its program and modules, its modes and their steps, its files, its flow table.

Read from `SKILL.md` tables, the numbered steps of each mode file, the rule IDs of `rules.md` and `inventory.md`,
`argparse` subcommands and `import` statements. A sub-folder that holds `<folder>.md` is one component with its folder (`LEVEL/OWNER`). A step's guard, its hand-offs to other agents and its hand-over to
another mode come from fixed phrases in its text (`GUARD/KIND`, `CURRENT/NOTES`). A file that lacks them reads as before.
"""
import ast
import os
import re
from collections import defaultdict
from pathlib import Path

from .design import split_row
from .facts import Facts

VOCABULARY = {
    "process": {"agent": "AGENT", "program": "PROGRAM"},
    "external": "PERSON",
    "store": "FILES",
    "part": {"mode": "SKILL", "module": "MODULE"},
    "legend": {"chip": "command or prompt", "write": "writes files", "ref": "reads the files", "back": "goes back",
               "event": "the user's request", "send": "sends", "answered": "asks and gets an answer",
               # `GUARD/KIND`: a step has no kind label; its view's key names who does every step, and a gate's call how often it runs.
               "steps": "the {owner} does every step", "repeat": "until it passes",
               # `GUARD/RETRY`: a step that reads what a later step writes, and a program's verdict in brackets.
               "read": "reads or writes files", "verdict": "[ ] a program checked this"},
    # `CURRENT/FOLD`: the verb of a helper row.
    "helper": "starts",
    # `DOC/OVERVIEW`: what each level of a current design adds, as the head's **Pictures** lines; `L0 lanes` when L0 falls back to the lanes view.
    "levels": {
        "L0": ["who", "who takes part, what each answers for, and who asks whom"],
        "L0 lanes": ["the system", "who takes part, and the files and messages between them"],
        "L1": ["inside one participant", "its kinds of request, and what it sends to whom"],
        "L2": ["one kind of request", "its steps in order, with each command and file"],
    },
    # `SYSTEM/BOUNDARY`: the store forms whose file types group by writers and readers.
    "grouped": ["file"],
    # `TEXT/LEGEND`: what each kind label means, in the key of each picture that draws it.
    "meaning": {
        "AGENT": "an AI model following instructions",
        "PROGRAM": "same input, same output",
        "PERSON": "a human, outside the system",
        "FILES": "files on disk",
        "SKILL": "instructions an agent follows; a request in, a result out",      # `SYSTEM/BOX`: a skill is part of the agent that follows it
        "MODULE": "one source file of the program",
    },
}
STEP = re.compile(r"^\d+\. \*\*(.+?)\*\*")
COMMAND = r"`({programs}) ([\w-]+)([^`]*)`(?! (?:prints|exits|passes|says))"      # a command of a program found that the step runs, not one it quotes
GATE = re.compile(r"^\s+- \*\*Gate:\*\* ")
RUNS_FIRST = r"^\d+\. \*\*.+?\*\*\s*Run `(?:{programs}) [\w-]+"       # a step whose first sentence runs a program found
CITED = re.compile(r"`([A-Z]+/[A-Z_*]+)`")
RULE = re.compile(r"\*\*\[([RCL+]+)(?:·(\w+))?\] ([A-Z]+/[A-Z_]+)")
HAND_OFF = r"(?i)\bstart (?:one|a second)\b[^.\n]*?\b{agent} agent\b"       # an agent's name may hold several words
REPLY = re.compile(r"(?i)\breply to the user\b")
HAND_OVER = re.compile(r"Then run \[(\w+)\.md\]\(([^)]*)\)")
REPEAT = re.compile(r"(?i)\brepeat step (\d+)\b")
MODE_LINK = re.compile(r"\[(\w+)\.md\]\(([^)]*)\)")
FLOW_COLUMNS = ["State", "On disk", "Event", "Runs", "Next", "Guard"]
FLOW_KEYS = ["state", "on_disk", "event", "runs", "next", "guard"]
# `SYSTEM/BOUNDARY`: a store is whatever one component writes and another reads, inside the design's folder or not.
STORE_TABLES = {"Files of one design": "file", "Outside the design's folder": "tree"}


def tables(path):
    """Every markdown table of a file, under the `##` heading it sits in: {heading: (first line, rows)}."""
    found, heading, lines = {}, None, Path(path).read_text().splitlines()
    for number, line in enumerate(lines, 1):
        if line.startswith("## "):
            heading = line[3:].strip()
        elif line.startswith("|") and heading and heading not in found:
            rows = []
            for k in range(number - 1, len(lines)):
                if not lines[k].startswith("|"):
                    break
                rows.append((k + 1, split_row(lines[k])))
            header, body = rows[0][1], rows[2:]
            found[heading] = [(n, dict(zip(header, cells))) for n, cells in body]
    return found


def unlink(cell):
    """`[diff.md](diff.md)` → `diff.md`; `` `<design>.doc.yaml` `` → `<design>.doc.yaml`."""
    return delink(cell).strip("`")


def delink(cell):
    """A table cell with its links as plain text, so a doc elsewhere carries no broken relative link."""
    return re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", cell).strip()


def named(cell, agents, caller, programs):
    """The ids a `Written by` or `Read by` cell names: `you`, `the user`, an agent's name, or a program found, such as `design-drafter …`; None for a name it does not know."""
    found = []
    for item in (unlink(part) for part in cell.split(",")):
        name = item.removeprefix("the ").strip().lower()
        if item in ("", "—"):
            continue
        found.append(caller if item == "you" else "external:User" if name == "user" else programs.get(item.split()[0])
                     or next((id for agent, id in agents.items() if agent.lower() == name), None))
    return found


def program_command(path):
    """A Python program's one `add_parser` command, which names its mode; None for another program, or one with several commands."""
    try:
        tree = ast.parse(path.read_text()) if path.is_file() else None
    except (SyntaxError, UnicodeDecodeError):
        return None
    found = [call.args[0].value for call in ast.walk(tree) if isinstance(call, ast.Call) and getattr(call.func, "attr", "") == "add_parser"
             and call.args and isinstance(call.args[0], ast.Constant)] if tree else []
    return found[0] if len(found) == 1 else None


def step_name(bold):
    return re.split(r"[,(]", bold.rstrip("."))[0].strip().rstrip(".")


class Rules:
    """Every rule ID the skill folders define, with its tags and the checker its `L` tag names (`GUARD/NAMED`)."""

    def __init__(self, roots):
        self.tags = {}
        for root in roots:
            for name in ("rules.md", "inventory.md"):
                path = root / name
                if path.exists():
                    for tags, checker, id in RULE.findall(path.read_text()):
                        self.tags.setdefault(id, (tags, checker))

    def matching(self, cited):
        """The defined IDs a citation names: itself, or every ID of its group for `GROUP/*`."""
        if cited.endswith("/*"):
            return [id for id in self.tags if id.startswith(cited[:-1])]
        return [cited] if cited in self.tags else []

    def checkers(self, cited):
        """Who checks the judgment of the `L` rules cited, in citation order."""
        found = [self.tags[id][1] for c in cited for id in self.matching(c) if "L" in self.tags[id][0] and self.tags[id][1]]
        return list(dict.fromkeys(found))

    def judged(self, cited):
        return any("L" in self.tags[id][0] for c in cited for id in self.matching(c))


def guard_of(body, commands, runs_first):
    """`GUARD/KIND`: a `Gate:` line and a first sentence that runs a program make a step deterministic; a `Gate:` line naming a design-drafter command, checked."""
    lines = body.split("\n")
    gate = list(dict.fromkeys(name for line in lines if GATE.match(line) for name in re.findall(r"`design-drafter ([\w-]+)", line)))
    unknown = [name for name in gate if name not in commands]
    if any(GATE.match(line) for line in lines) and runs_first.match(lines[0]):
        return "deterministic", gate, unknown
    return ("checked" if gate else "agent-only"), gate, unknown


def runs_segments(runs, root, mode_files):
    """A Flow row's `Runs` cell as segments: the mode, its first step, its last step, and whether it runs one step alone.

    "from **X**" starts at X; "through **Y**" stops at Y; a bare "**X**" runs X alone; no bold starts at the mode's first step.
    """
    links, found = list(MODE_LINK.finditer(runs)), []
    for i, link in enumerate(links):
        mode = mode_files.get((root / link.group(2)).resolve())
        if not mode:
            continue
        tail = runs[link.end():links[i + 1].start() if i + 1 < len(links) else len(runs)]
        first, through = re.search(r"\bfrom \*\*(.+?)\*\*", tail), re.search(r"\bthrough \*\*(.+?)\*\*", tail)
        alone = None if first else re.search(r"\*\*(.+?)\*\*", tail)
        found.append({"mode": mode, "first": (first or alone).group(1) if first or alone else None,
                      "through": through.group(1) if through else None, "single": bool(alone)})
    return found


def extract(roots):
    """One system from one or more folders: agents with one name merge, file patterns merge, `drafterlib/` comes from the folder that has it.

    A folder with no `SKILL.md` is shared by the skills: it gives rules, mode files and `drafterlib/`, and no tables.
    """
    roots = [Path(r) for r in roots]
    many = len(roots) > 1
    where = lambda root, rel: f"{root.name}/{rel}" if many else rel
    skills = [(root, tables(root / "SKILL.md")) for root in roots if (root / "SKILL.md").exists()]
    facts = Facts(" + ".join(r.name for r, _ in skills), ", ".join(r.name for r, _ in skills), VOCABULARY)
    rules = Rules(roots)

    agents, channels = {}, {}

    def read_agents(rows, source_of, folder, sub=None):
        """Each agents-table row with a count, as an agent and the channel it gets and returns on.
        In a sub-folder, an agent whose brief file is there sits in that folder; one with no brief file there gets no folder."""
        for line, row in (r for r in rows if r[1]["Count"].strip() != "0"):
            if row["Agent"] not in agents:
                agents[row["Agent"]] = facts.node(f"process:{row['Agent']}", "process", row["Agent"], source_of(line), text=" ".join(row.values()), form="agent",
                                                  **({} if sub else {"folder": folder}))
            linked = [m for cell in row.values() for m in re.findall(r"\]\(([^)/]+\.md)\)", cell)] + [f"{row['Agent'].lower()}.md"]
            if sub and (brief := next((m for m in linked if (sub / m).exists()), None)):
                facts.nodes[agents[row["Agent"]]].update(folder=folder, brief=brief)
            gets, returns = unlink(row.get("Gets", "")), unlink(row.get("Returns", ""))
            if gets not in ("", "—") and returns not in ("", "—"):
                channels.setdefault(row["Agent"].lower(), (agents[row["Agent"]], f"channel:{gets}", f"channel:{returns}"))

    for root, skill in skills:
        read_agents(skill.get("Where agents remain", []), lambda line, root=root: where(root, f"SKILL.md:{line}"), root.name)
    caller = next(iter(agents.values()))

    home = next(root for root in roots if (root / "drafterlib" / "cli.py").exists())
    at = lambda rel: where(home, rel)
    cli = home / "drafterlib" / "cli.py"
    tree = ast.parse(cli.read_text())
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    drafter = facts.node("process:design-drafter", "process", "design-drafter", at(f"drafterlib/cli.py:{main.lineno}"), text=ast.unparse(main), form="program", folder=home.name)
    commands = [(call.lineno, call.args[0].value) for call in ast.walk(main)
                if isinstance(call, ast.Call) and getattr(call.func, "attr", "") == "add_parser"]
    bundle = facts.node("channel:design-drafter <command>", "channel", "design-drafter <command>", at(f"drafterlib/cli.py:{commands[0][0]}"),
                        text=" ".join(name for _, name in commands), form="command", variants=[name for _, name in commands], call=True)
    facts.edge(caller, drafter, "send", at(f"drafterlib/cli.py:{commands[0][0]}"), via=bundle)
    for line, name in commands:
        facts.node(f"channel:design-drafter {name}", "channel", f"design-drafter {name}", at(f"drafterlib/cli.py:{line}"), form="command", call=True)
    if "print(" in cli.read_text():
        line = next(n for n, text in enumerate(cli.read_text().splitlines(), 1) if "print(" in text)
        stdout = facts.node("channel:stdout", "channel", "stdout", at(f"drafterlib/cli.py:{line}"), form="output")
        facts.edge(drafter, caller, "send", at(f"drafterlib/cli.py:{line}"), via=stdout)

    modules = sorted(p for p in (home / "drafterlib").glob("*.py") if p.name != "__init__.py")
    for path in modules:
        facts.node(f"part:design-drafter.{path.name}", "part", path.name, at(f"drafterlib/{path.name}:1"), text=path.read_text(), owner=drafter, form="module")
    for path in modules:
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module and (home / "drafterlib" / f"{node.module}.py").exists():
                facts.edge(f"part:design-drafter.{path.name}", f"part:design-drafter.{node.module}.py", "call", at(f"drafterlib/{path.name}:{node.lineno}"))

    def read_folders():
        """`LEVEL/OWNER`: each sub-folder that holds `<folder>.md`, as one component with its folder; an executable there makes it a program."""
        found = []
        for root in roots:
            for sub in sorted((d for d in root.rglob("*") if d.is_dir() and (d / f"{d.name}.md").exists()), key=lambda d: len(d.parts)):
                entry, rel = sub / f"{sub.name}.md", sub.relative_to(root.parent).as_posix()
                title = next((line[2:].strip() for line in entry.read_text().splitlines() if line.startswith("# ")), sub.name)
                program = next((p.name for p in sorted(sub.iterdir()) if p.is_file() and not p.suffix and os.access(p, os.X_OK)), None)
                name = program or title
                if f"process:{name}" not in facts.nodes:
                    facts.node(f"process:{name}", "process", name, f"{rel}/{entry.name}:1", text=entry.read_text(), form="program" if program else "agent")
                facts.nodes[f"process:{name}"]["folder"] = rel
                if program:
                    programs[name] = f"process:{name}"
                read_agents(tables(entry).get("Where agents remain", []), lambda line, at=f"{rel}/{entry.name}": f"{at}:{line}", rel, sub)
                found.append((f"process:{name}", sub, entry, rel))
        return found

    programs = {"design-drafter": drafter}
    folders = read_folders()
    command = re.compile(COMMAND.format(programs="|".join(map(re.escape, programs))))
    runs_first = re.compile(RUNS_FIRST.format(programs="|".join(map(re.escape, programs))))

    writers, reads, problems = {}, [], []
    for root, skill in skills:
        for table, form in STORE_TABLES.items():
            for line, row in skill.get(table, []):
                pattern, source = unlink(row.get("File") or row["Store"]), where(root, f"SKILL.md:{line}")
                owners = named(row["Written by"], agents, caller, programs)
                problems += [f"UNKNOWN WRITER {row['Written by']} at {source}" for owner in owners if owner is None]
                owner = owners[0] if owners else None
                id = f"store:{pattern}"
                if id not in facts.nodes:
                    facts.node(id, "store", pattern, source, text=" ".join(row.values()), writer=owner, form=form)
                elif owner and (facts.nodes[id]["writer"] is None or owner == caller):
                    facts.nodes[id]["writer"] = owner
                if owner:
                    facts.edge(owner, id, "write", source)
                if "Read by" in row:
                    readers = named(row["Read by"], agents, caller, programs)
                    problems += [f"UNKNOWN READER {row['Read by']} at {source}" for reader in readers if reader is None]
                    reads += [(reader, id, source) for reader in readers if reader]
    for id, node in facts.nodes.items():
        if node["kind"] == "store":
            writers.setdefault(node["writer"], []).append(id)
    by_dv = {} if reads else dict.fromkeys(writers.get(caller, []))
    for reader, store, source in reads:
        if reader == drafter:
            by_dv.setdefault(store, source)
    for store, source in by_dv.items():
        suffix = facts.name(store).removeprefix("<design>").removeprefix(".<view>")
        hit = next(((path, n) for path in modules for n, text in enumerate(path.read_text().splitlines(), 1) if f'{suffix}"' in text), None)
        if hit or source:
            facts.edge(drafter, store, "read", at(f"drafterlib/{hit[0].name}:{hit[1]}") if hit else source)

    names = {name for _, name in commands}
    user, order, mode_files, hand_overs = None, 0, {}, []

    def channel(id, source, form):
        if id not in facts.nodes:
            facts.node(id, "channel", id.removeprefix("channel:"), source, form=form)
        return id

    def calls(text, source):
        """The program and command of each call a step makes. A flag makes its own call, since it changes what comes back,
        unless the step also runs the command bare, or says to run it "without" the flag. design-drafter's commands are its subcommands."""
        forms = defaultdict(dict)
        for program, sub, rest in command.findall(text):
            if program != "design-drafter" or sub in names:
                flags = tuple(re.findall(r"--[\w-]+", rest))
                forms[program, sub][flags] = None
                if any(f"without `{flag}`" in text for flag in flags):
                    forms[program, sub][()] = None
        for (program, sub), flagged in forms.items():
            for flags in [()] if () in flagged else flagged:
                id = "channel:" + " ".join((program, sub) + flags)
                if id not in facts.nodes:
                    facts.node(id, "channel", id.removeprefix("channel:"), source, form="command", call=True)
                yield programs[program], id

    def the_user(source, text):
        nonlocal user
        if not user:
            user = facts.node("external:User", "external", "User", source, text=text)
            request = facts.node("channel:request", "channel", "request", source, form="message")
            facts.edge(user, caller, "send", source, via=request)
        return user

    def read_steps(mode, path, at_line, who):
        """The numbered steps of one skill file as steps of `mode`, with their guards, calls, writes, hand-offs, replies and ways back.
        A program does each of its own steps, so they are deterministic (`GUARD/KIND`)."""
        lines = path.read_text().splitlines()
        for n, text in enumerate(lines, 1):
            problems.extend(f"UNKNOWN RULE {cited} at {at_line(n)}" for cited in CITED.findall(text) if not rules.matching(cited))
        starts = [(n, m) for n, text in enumerate(lines, 1) if (m := STEP.match(text))]
        previous, steps = None, []
        for k, (n, match) in enumerate(starts):
            end = starts[k + 1][0] - 1 if k + 1 < len(starts) else len(lines)
            for m in range(n, end):        # a step ends at the first unindented paragraph after it
                if lines[m - 1] == "" and m < len(lines) and lines[m] and not lines[m].startswith((" ", "\t", "-", "|")):
                    end = m
                    break
            body = "\n".join(lines[n - 1:end])
            source = at_line(n)
            guard, gate, unknown = ("deterministic", [], []) if who in programs.values() else guard_of(body, names, runs_first)
            cites = list(dict.fromkeys(CITED.findall(body)))
            name = step_name(match.group(1))
            step = facts.node(f"{mode}.{name}", "part", name, source, text=body, owner=mode, form="step", order=k,
                              guard=guard, gate=gate, cites=cites, checkers=rules.checkers(cites))
            problems.extend(f"UNKNOWN GATE {name}: design-drafter {command}" for command in unknown)
            if guard == "agent-only" and not rules.judged(cites):
                problems.append(f"BARE {name}")
            if previous:
                facts.edge(previous, step, "next", source)
            previous = step
            steps.append((step, body, source))
            ran = "\n".join(text for text in body.split("\n") if not GATE.match(text))
            for program, via in calls(ran, source):
                facts.edge(step, program, "send", source, via=via)
            for store in writers.get(who, []):
                if f"`{facts.name(store)}`" in body:
                    facts.edge(step, store, "write", source)
            for agent, gets, returns in (channels[key] for key in channels if re.search(HAND_OFF.format(agent=re.escape(key)), body)):
                facts.edge(step, agent, "send", source, via=channel(gets, source, "message"))
                facts.nodes[gets]["call"] = True        # `LINK/PAIR`: the step waits for the agent's answer
                facts.edge(agent, step, "send", source, via=channel(returns, source, "answer"), answers=gets)
            if REPLY.search(body):
                facts.edge(step, the_user(source, "the user"), "send", source, via=channel("channel:reply", source, "message"))
            for _, target in HAND_OVER.findall(body):
                hand_overs.append((step, (path.parent / target).resolve(), source))
        for step, body, source in steps:        # `FLOW/LOOP`: "repeat step N" is a way back
            for number in REPEAT.findall(body):
                if 1 <= int(number) <= len(steps):
                    facts.edge(step, steps[int(number) - 1][0], "next", source, back=True)
        for k, (step, body, source) in enumerate(steps):        # `GUARD/RETRY`: a gate that is an earlier command step reruns that step
            gates = {f"channel:design-drafter {name}" for name in facts.nodes[step]["gate"]} if facts.nodes[step]["guard"] == "checked" else set()
            earlier = next((e for e, _, _ in steps[:k] if facts.nodes[e]["guard"] == "deterministic"
                            for edge in facts.edges if edge["from"] == e and edge.get("via") in gates), None)
            if earlier:
                facts.nodes[step]["retry"] = earlier
                facts.edge(step, earlier, "next", source, back=True)

    for root, skill in skills:
        for n, text in enumerate((root / "SKILL.md").read_text().splitlines(), 1):
            problems += [f"UNKNOWN RULE {cited} at {where(root, f'SKILL.md:{n}')}" for cited in CITED.findall(text) if not rules.matching(cited)]
        for line, row in skill.get("Modes", []):
            path = (root / MODE_LINK.search(row["Mode"]).group(2)).resolve()
            file, at_line = path.name, lambda n: where(path.parent, f"{path.name}:{n}")
            mode = facts.node(f"part:{facts.name(caller)}.{Path(file).stem}", "part", Path(file).stem, at_line(1),
                              text=" ".join(row.values()), owner=caller, form="mode", skill=root.name, order=order,
                              asked="the user" in row["When"])
            mode_files[path] = mode
            order += 1
            if "the user" in row["When"]:
                the_user(where(root, f"SKILL.md:{line}"), row["When"])
            read_steps(mode, path, at_line, caller)
    for component, sub, entry, rel in folders:
        if any(STEP.match(line) for line in entry.read_text().splitlines()):
            name = program_command(sub / facts.name(component)) or "run"
            mode = facts.node(f"part:{facts.name(component)}.{name}", "part", name, f"{rel}/{entry.name}:1", text=entry.read_text(), owner=component,
                              form="mode", skill=sub.name, order=0, asked=False)
            mode_files[entry.resolve()] = mode
            read_steps(mode, entry, lambda n, at=f"{rel}/{entry.name}": f"{at}:{n}", component)
    for step, target, source in hand_overs:
        if target in mode_files:
            facts.edge(step, mode_files[target], "next", source)
    for reader, store, source in reads:
        if reader != drafter:
            facts.edge(the_user(source, "the user") if reader == "external:User" else reader, store, "read", source)

    for root, skill in skills:
        rows = skill.get("Flow", [])
        if not rows or list(rows[0][1]) != FLOW_COLUMNS:
            continue
        for line, row in rows:
            source = where(root, f"SKILL.md:{line}")
            event = re.search(r"`([^`]+)`", row["Event"])
            segments = runs_segments(row["Runs"], root, mode_files)
            problems += [f"UNKNOWN STEP {s['first']} at {source}" for s in segments if s["first"] and f"{s['mode']}.{s['first']}" not in facts.nodes]
            by = "User" if "the user" in row["Event"] else None
            facts.flow.append({key: delink(row[column]) for key, column in zip(FLOW_KEYS, FLOW_COLUMNS)} | {"source": source, "by": by, "segments": segments})
            if not event or not segments or not segments[0]["first"]:
                continue
            via = channel(f"channel:{event.group(1)}", source, "event")
            if by:
                step = f"{segments[0]['mode']}.{segments[0]['first']}"
                facts.edge(the_user(source, "the user"), step, "send", source, via=via)
                facts.nodes[step].setdefault("events", []).append({"event": event.group(1), "guard": row["Guard"]})
    facts.problems = problems
    return facts
