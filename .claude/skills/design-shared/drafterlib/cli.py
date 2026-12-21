"""The `design-drafter` commands. Specs are the sources; the SVGs, the doc and the PNGs are outputs."""
import argparse
import re
import shutil
import sys
import time
from pathlib import Path

import yaml

from .check import Report, check_design, check_picture, check_previews, design_file_errors
from .design import DRIFT, GRAPH, Design, digest, doc_errors, is_drift, is_current, spec_errors
from .doc import render_doc
from .implement import Drift, agree, attach, brief, conform, frozen, pr_body
from .kinds import make_view
from .svg import Refusal, write_atomic

USAGE = """design-drafter: specs in, pictures, doc and checks out.

  design-drafter template <design>                 write an empty <design>.design.yaml over base.facts.yaml: the only file a diff edits
  design-drafter build <design> [--skeleton]       with a design file, merge it over base.facts.yaml and base.notes.yaml, refuse what it cannot hold,
                                                   cut each Problem's view, the doc spec and the inventory, and list each MISSING word with its format;
                                                   then every view, the doc, every check and the state line;
                                                   --skeleton draws each view without roles, cargo, notes, labels and far ends, and stops
  design-drafter check <design|view.yaml|svg>...   schema, inventory, a version bump, roles and cargo, goals and sentences, a current design's overview, purposes, terms,
                                                   zoom and word budget, text budget, geometry, PNG previews
  design-drafter rename OLD NEW [<design>]         whole-name replace in the sources, then build; --dry-run prints the counts
  design-drafter bump <design>                     copy the sources to <design>-history/v<N>/ and add a Versions row stub
  design-drafter explained <design> [view...]      record that the newcomer reader read the doc (default: every view); until then check prints READER NOT RUN
  design-drafter draw-from-code <dir> <design> [--with <dir>] [--accept]
                                                   draw the current design from the code of skill folders and the notes; list every gap
                                                   in the notes with its format; --accept marks reworded entries as fresh;
                                                   on a silver checkout, write its L0 facts and inventory, and draw no view
  design-drafter agree <design>                    on the user's yes after a recorded read: record the agreed design in <design>.drafter.lock;
                                                   refuses a Problem with no price, and a new link between components with no signature
  design-drafter brief <design>                    the allowed surface for the implementer: changed Parts, proposed Interfaces, L2 signatures;
                                                   refuses a design that is not agreed, or that changed since
  design-drafter drift <design> <folder|built>     where the built code differs from the agreed inventory, with the decisions log, and the drift doc;
                                                   a skill folder's current design is drawn into <dir of design>/built with the baseline's wording first
  design-drafter drift <design> --git <repo> <a..b>  the diff's added pub items, fields, spine variants and files the inventory never names;
                                                   on silver also each tile, queue and tcache edge it adds or removes that the design does not name
  design-drafter pr <design> [VIEW=URL...]         the doc as a PR body with ATTACH:<view> placeholders and 2x PNGs to upload; with
                                                   VIEW=URL pairs, swap the placeholders for the uploaded attachments' URLs

<design> is the path prefix of its files: `dir/bprime` for `dir/bprime.design.md`, `dir/bprime.doc.yaml`
and `dir/bprime.<view>.view.yaml`."""


def load_spec(path):
    spec = yaml.safe_load(Path(path).read_text())
    errors = spec_errors(spec)
    if errors:
        raise Refusal("SCHEMA", f"{Path(path).name}: " + "; ".join(errors))
    return spec


def render_view(design, spec, skeleton=False):
    """Draw one view and write its SVG, unless an earlier version already holds the same bytes."""
    content = make_view(spec, design, skeleton).draw()
    out = design.svg_path(spec["view"], skeleton)
    earlier = None if skeleton else design.earlier_svg(spec["view"])
    if earlier and not out.exists() and earlier.read_text() == content:
        return earlier
    write_atomic(out, content)
    return out


def write_doc(design, specs):
    errors = doc_errors(design.doc, design.doc_spec_path.name)
    if errors:
        raise Refusal("SCHEMA", "; ".join(errors))
    images = {spec["view"]: design.image(spec["view"]).name for spec in specs}
    write_atomic(design.doc_path, render_doc(design, specs, images))
    return design.doc_path


def print_state(design, gaps=None):
    """`FLOW/STATE`: the state line, just before the `design-drafter check:` line. `gaps` counts the notes gaps `draw-from-code` found."""
    fill = f"{design.name}.design.yaml, then design-drafter build" if design.design_path.exists() else f"{design.name}.notes.yaml, then design-drafter draw-from-code"
    state = f"Gaps {gaps} → fill them in {fill}" if gaps else design.state()
    if state:
        print(f"state: {state}")


def template(args):
    from .extract_skill import VOCABULARY
    from .facts import DesignFile, Facts
    design = Design.at(args.design)
    base = design.dir / "base.facts.yaml"
    if design.design_path.exists():
        raise Refusal("DESIGN/TEMPLATE", f"{design.design_path.name} exists; edit it")
    write_atomic(design.design_path, DesignFile.template(Facts.load(base, VOCABULARY), digest(base.read_text())))
    print(f"wrote {design.design_path}; fill the delta, then each word, then `design-drafter build {design.name}`")
    return 0


def cut(design):
    """`DESIGN/*`: merge the design file over the base, cut views, doc spec and inventory from it, and list each word still missing.
    Returns the words still missing, and the goal and Problem texts that wait for the first `design-goals write`."""
    from .facts import DesignFile
    from .mapgen import DiffDesign
    dfile = DesignFile(design.design_path).over_base()
    errors = dfile.errors or design_file_errors(dfile)
    if errors:
        print("\n".join(f"  REFUSED {error}" for error in errors))
        raise Refusal("DESIGN", f"{len(errors)} refusals above; fix {dfile.path.name}, then build")
    drawn = DiffDesign(dfile.facts, dfile.notes, design.dir / design.name, dfile)
    views = write_views(drawn, f"fix {dfile.path.name}, then build")
    print(f"design {dfile.path.name}: {len(dfile.items)} changes, {len(dfile.problems)} Problems → {', '.join(views)}")
    for id, (chain, view) in drawn.homes.items():
        print(f"  {id} home: {'/'.join(drawn.node(x)['name'] for x in chain) or 'system'} → {view}")
    for line in drawn.folds:
        print(f"  FOLD {line}")
    missing = dfile.ask(dfile.notes, views, {view for _, view in drawn.homes.values()})
    if missing:
        dfile.write()
    for line in dict.fromkeys(missing):
        print(f"  MISSING {line}; write it in {dfile.path.name}")
    if dfile.unwritten and dfile.texts.data is None:
        return len(set(missing)), len(dfile.unwritten)
    for line in dfile.unwritten:
        print(f"  MISSING {line}; run `design-goals write {design.name}`, which writes it in {dfile.texts.path.name}")
    return len(set(missing)) + len(dfile.unwritten), 0


def write_views(cut, fix):
    """`LEVEL/OWNER`: each warning prints before anything is drawn, so a build the drawing stops still says why a box moved.
    A refusal stops the build. An orphan only the drawing finds prints after it."""
    for line in cut.owners.warnings:
        print(f"  WARN {line}")
    if cut.owners.refusals:
        print("\n".join(f"  REFUSED {line}" for line in cut.owners.refusals))
        raise Refusal("LEVEL/OWNER", f"{len(cut.owners.refusals)} refusals above; {fix}")
    views = cut.write()
    print("".join(f"  WARN {line}\n" for line in cut.folded), end="")
    return views


def build(args):
    design, started = Design.at(args.design), time.perf_counter()
    if design.design_path.exists():
        args.gaps, waiting = cut(design)
        if waiting:
            print(f"GOALS NOT RUN: {waiting} goal and Problem texts wait for `design-goals write {design.name}`; the build draws and checks after it")
            return 2
        design = Design.at(args.design)
    specs = [load_spec(design.spec_path(view)) for view in design.doc.get("views", [])]
    if not specs:
        raise Refusal("DOC/SECTION", f"{design.doc_spec_path.name} is missing or lists no views")
    if args.skeleton:
        for spec in specs:
            view = make_view(spec, design, True)
            out = design.svg_path(spec["view"], True)
            write_atomic(out, view.draw())
            print(out)
            for line in view.trace():
                print("  trace:", line)
        return 0
    for spec in specs:
        t = time.perf_counter()
        out = render_view(design, spec)
        print(f"render {out.name}  ({spec['kind']}, {(time.perf_counter() - t) * 1000:.0f} ms)")
    print(f"doc    {write_doc(design, specs).name}")
    rendered = time.perf_counter()
    report = Report()
    check_design(report, design, png=not args.no_png)
    gaps = getattr(args, "gaps", None)
    print_state(design, None if gaps is None else gaps + report.findings)
    code = report.close()
    done = time.perf_counter()
    print(f"time: render and doc {(rendered - started) * 1000:.0f} ms, check {(done - rendered) * 1000:.0f} ms")
    return code


def check(args):
    report, loose, designs = Report(), [], []
    for target in args.targets:
        path = Path(target)
        if path.suffix == ".svg":
            check_picture(report, path)
            loose.append((path.stem, path))
        elif path.name.endswith(".view.yaml"):
            design, spec = Design.of_view(path), yaml.safe_load(path.read_text())
            errors = spec_errors(spec)
            for error in errors:
                report.fail(f"SCHEMA {path.name}: {error}")
            svg = design.image(spec.get("view", ""))
            if not errors and svg.exists():
                check_picture(report, svg)
                loose.append((spec["view"], svg))
            elif not errors:
                report.fail(f"DOC/STANDALONE_SVG {svg.name} is missing; run `design-drafter build {design.name}`")
        else:
            designs.append(Design.at(path))
            check_design(report, designs[-1], png=not args.no_png)
    if loose and not args.no_png:
        check_previews(report, loose, loose[0][1].parent / "design-drafter-png")
    for design in designs:
        print_state(design)
    return report.close()


def rename(args):
    if args.targets:
        first = Path(args.targets[0])
        design = None if first.exists() and first.is_file() else Design.at(first)
    else:
        docs = sorted(Path.cwd().glob("*.doc.yaml"))
        if len(docs) != 1:
            raise Refusal("RENAME", f"name the design: {len(docs)} *.doc.yaml files here")
        design = Design.at(docs[0])
    files = design.sources() if design else [Path(t) for t in args.targets]
    pattern = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(args.old)}(?![A-Za-z0-9_])")
    results = [(path, *pattern.subn(args.new, path.read_text())) for path in files]
    for path, after, count in results:
        if count and not after.strip():
            raise Refusal("RENAME", f"{path.name} would become empty; nothing was written")
    if not sum(count for _, _, count in results):
        raise Refusal("RENAME", f"{args.old!r} is in none of the {len(files)} sources; nothing was written")
    for path, after, count in results:
        if count and not args.dry_run:
            write_atomic(path, after)
        print(f"{count:4d}  {path.name}")
    if args.dry_run:
        print("dry run: nothing was written")
        return 0
    if design and design.doc:
        return build(argparse.Namespace(design=str(design.dir / design.name), no_png=args.no_png, skeleton=False))
    return 0


def bump(args):
    design = Design.at(args.design)
    if design.design_path.exists():
        from .facts import DesignFile
        dfile, target = DesignFile(design.design_path), design.dir / f"{design.name}-history" / f"v{design.version}"
        if any(not v.get("why") for v in dfile.data.get("versions") or []):
            raise Refusal("DOC/VERSION", "a `versions` entry has no `why`; say why before the next bump")
        target.mkdir(parents=True, exist_ok=True)
        for source in design.sources():
            shutil.copy2(source, target / source.name)
        dfile.data.setdefault("versions", []).append({"v": dfile.version + 1, "why": ""})
        dfile.write()
        print(f"copied {len(design.sources())} sources to {target}; fill `why` of v{dfile.version} in {dfile.path.name}, then build")
        return 0
    if not design.inventory:
        raise Refusal("DOC/VERSION", f"no {design.name}.design.md: its Versions table holds the version")
    if any("TODO" in " ".join(row.values()) for row in design.inventory.versions):
        raise Refusal("DOC/VERSION", "the last Versions row is still a stub; say what changed and why before the next bump")
    version, target = design.version, design.dir / f"{design.name}-history" / f"v{design.version}"
    if target.exists() and any(target.iterdir()):
        raise Refusal("DOC/VERSION", f"{target} already holds v{version}; fill the Versions row it left, then build")
    target.mkdir(parents=True, exist_ok=True)
    for source in design.sources():
        shutil.copy2(source, target / source.name)
    lines = design.inventory.text.split("\n")
    start = lines.index("## Versions")
    last = max(i for i in range(start, len(lines)) if lines[i].startswith("|") and not any(l.startswith("## ") for l in lines[start + 1:i]))
    lines.insert(last + 1, f"| {version + 1} | TODO: what changed | TODO: why |")
    write_atomic(design.inventory.path, "\n".join(lines))
    print(f"copied {len(design.sources())} sources to {target}")
    print(f"{design.inventory.path.name}: added the Versions row v{version + 1}; fill it, then `design-drafter build` writes {design.name}.v{version + 1}.md")
    return 0


def explained(args):
    design = Design.at(args.design)
    lock = design.lock()
    now, views = design.reader_hashes(), design.doc.get("views", [])
    unknown = [view for view in args.views if view not in views]
    if unknown:
        raise Refusal("READ/NEWCOMER", f"{', '.join(unknown)}: not a view of {design.name}; it has {', '.join(views)}")
    for key in ["_doc"] + (args.views or views):
        lock[key] = now[key]
        print(f"{'title and goals' if key == '_doc' else key}: read recorded ({now[key]})")
    lock[GRAPH] = {"v": design.version, "graph": design.graph()}
    kept = {key: value for key, value in lock.items() if key in now or key.startswith("_")}
    write_atomic(design.lock_path, yaml.safe_dump(kept, sort_keys=True))
    return 0


def design_specs(design):
    return [load_spec(design.spec_path(view)) for view in design.doc.get("views", [])]


def agree_cmd(args):
    print(agree(Design.at(args.design)))
    return 0


def brief_cmd(args):
    design = Design.at(args.design)
    print(brief(design, design_specs(design)), end="")
    return 0


def drift_cmd(args):
    """`IMPL/DRIFT`: draw the current design of a built skill folder with the baseline's wording, or read a built current design, and compare it with the agreed design."""
    design = Design.at(args.design)
    frozen(design)
    if args.git:
        return conform(design, *args.git)
    if not args.built:
        raise Refusal("IMPL/DRIFT", "name the built folder or its current design, or give `--git <repo> <a..b>`")
    built = Path(args.built)
    if (built / "SKILL.md").exists():
        seed, notes = design.dir / "base.notes.yaml", design.dir / "built.notes.yaml"
        if seed.exists() and not notes.exists():
            shutil.copy2(seed, notes)
        code, open_items = build_current(built, design.dir / "built", args.also, accept=False, no_png=args.no_png, strict=False)
        if open_items:
            return 1
        if code:
            return code
        built = design.dir / "built"
    found = Drift(design, Design.at(built))
    print("\n".join(found.report()))
    design.record({DRIFT: found.receipt})
    prefix = found.doc()
    if not prefix:
        print("drift doc: none; nothing differs and nothing was decided (`DRIFT/VIEWS`)")
        return found.code
    return build(argparse.Namespace(design=str(prefix), no_png=args.no_png, skeleton=False)) or found.code


def pr_cmd(args):
    design = Design.at(args.design)
    if args.urls:
        path, left = attach(design, dict(pair.split("=", 1) for pair in args.urls))
        print(f"body   {path}" + (f"  (still to attach: {', '.join(left)})" if left else ""))
        return 1 if left else 0
    path, files = pr_body(design, design_specs(design))
    print(f"body   {path}")
    for png in files:
        print(f"attach {png}")
    return 0


def build_current(root, prefix, also, accept, no_png, strict=True):
    """`CURRENT/*`: extract the facts of a folder, cut them into views in the existing kinds, then build and check.

    Returns the build's exit code and what is still open: each `MISSING` entry, and each `BARE`, `UNKNOWN RULE` or `UNKNOWN GATE` (`GUARD/BARE`).
    `strict` also counts each `STALE` entry and each key no fact reads (`NOTES/KEY`) as open.
    """
    from .extract_skill import extract
    from .facts import Notes
    from .mapgen import CurrentDesign
    root, prefix = Path(root).resolve(), Path(prefix).resolve()
    if not (root / "SKILL.md").exists():
        if not (root / "crates/common/src/spine.rs").exists():
            raise Refusal("CURRENT/EXTRACTOR", f"{root} is neither a skill folder (SKILL.md) nor a silver checkout (crates/common/src/spine.rs)")
        from .extract_silver import draw
        return draw(root, prefix, also, accept), []
    prefix.parent.mkdir(parents=True, exist_ok=True)
    facts = extract([root] + [Path(r).resolve() for r in also])
    facts.write(prefix.parent / f"{prefix.name}.facts.yaml")
    notes = Notes(prefix.parent / f"{prefix.name}.notes.yaml")
    if accept:
        notes.accept(facts)
    cut = CurrentDesign(facts, notes, prefix)
    views = write_views(cut, "move the folders, then draw again")
    notes.write()
    print(f"current {len(facts.nodes)} nodes, {len(facts.edges)} edges → {', '.join(views)}")
    for line in cut.folds:
        print(f"  FOLD {line}")
    for line in facts.problems:
        print(f"  {line}")
    for line in dict.fromkeys(notes.missing):
        print(f"  MISSING {line}; write it in {notes.path.name}")
    for line in dict.fromkeys(notes.stale):
        print(f"  STALE {line}: reword it, then `design-drafter draw-from-code --accept`")
    for line in notes.unknown_keys(facts):
        print(f"  {line}")
    blocking = [line for line in facts.problems if line.startswith(("BARE", "UNKNOWN RULE", "UNKNOWN GATE"))]
    open_items = list(dict.fromkeys(notes.missing)) + blocking
    if strict:
        open_items += list(dict.fromkeys(notes.stale)) + notes.unknown_keys(facts)
    build_args = argparse.Namespace(design=str(prefix), no_png=no_png, skeleton=False, gaps=len(open_items) if strict else None)
    return build(build_args), open_items


def draw_from_code(args):
    code, open_items = build_current(args.root, args.design, args.also, args.accept, args.no_png)
    return code or (1 if open_items else 0)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="design-drafter", description=USAGE, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("template")
    p.add_argument("design")
    p.set_defaults(run=template)
    p = commands.add_parser("build")
    p.add_argument("design")
    p.add_argument("--skeleton", action="store_true")
    p.add_argument("--no-png", action="store_true")
    p.set_defaults(run=build)
    p = commands.add_parser("check")
    p.add_argument("targets", nargs="+")
    p.add_argument("--no-png", action="store_true")
    p.set_defaults(run=check)
    p = commands.add_parser("rename")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("targets", nargs="*")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--no-png", action="store_true")
    p.set_defaults(run=rename)
    p = commands.add_parser("bump")
    p.add_argument("design")
    p.set_defaults(run=bump)
    p = commands.add_parser("explained")
    p.add_argument("design")
    p.add_argument("views", nargs="*")
    p.set_defaults(run=explained)
    p = commands.add_parser("draw-from-code")
    p.add_argument("root")
    p.add_argument("design")
    p.add_argument("--with", dest="also", action="append", default=[], metavar="FOLDER", help="another skill folder of the same system")
    p.add_argument("--accept", action="store_true")
    p.add_argument("--no-png", action="store_true")
    p.set_defaults(run=draw_from_code)
    p = commands.add_parser("agree")
    p.add_argument("design")
    p.set_defaults(run=agree_cmd)
    p = commands.add_parser("brief")
    p.add_argument("design")
    p.set_defaults(run=brief_cmd)
    p = commands.add_parser("drift")
    p.add_argument("design")
    p.add_argument("built", nargs="?", help="the built skill folder, or the path prefix of a current design of the built code")
    p.add_argument("--with", dest="also", action="append", default=[], metavar="FOLDER", help="another skill folder of the same system")
    p.add_argument("--git", nargs=2, metavar=("REPO", "A..B"), help="the name check of a git diff, and on silver its edge check")
    p.add_argument("--no-png", action="store_true")
    p.set_defaults(run=drift_cmd)
    p = commands.add_parser("pr")
    p.add_argument("design")
    p.add_argument("urls", nargs="*")
    p.set_defaults(run=pr_cmd)
    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except Refusal as refusal:
        print(f"design-drafter {args.command}: {refusal}", file=sys.stderr)
        return 2
    except FileNotFoundError as missing:
        print(f"design-drafter {args.command}: {missing.filename} is missing", file=sys.stderr)
        return 2
