"""The `dv` commands. Specs are the sources; the SVGs, the doc and the PNGs are outputs."""
import argparse
import re
import shutil
import sys
import time
from pathlib import Path

import yaml

from .check import Report, check_design, check_picture, check_previews
from .design import DOC_SCHEMA, Design, spec_errors, validate
from .doc import render_doc
from .implement import attach, conform, contract, pr_body
from .kinds import make_view
from .svg import Refusal, write_atomic

USAGE = """dv: specs in, pictures, doc and checks out.

  dv build <design>                    render every view, write the doc, run every check
  dv render <view.yaml> [--skeleton]   one spec -> its SVG; the skeleton drops notes, arrow labels and far ends
  dv doc <design>                      doc.yaml plus the specs -> <design>.v<N>.md
  dv check <design|view.yaml|svg>...   schema, inventory, roles and cargo, goals and sentences, text budget, geometry, PNG previews
  dv rename OLD NEW [<design>]         whole-name replace in the sources, then build; --dry-run prints the counts
  dv bump <design>                     copy the sources to <design>-history/v<N>/ and add a Versions row stub
  dv explained <design> [view...]      record that the newcomer reader read the doc (default: every view); until then check prints READER NOT RUN
  dv contract <design>                 the allowed surface for the implementer: changed Parts, proposed Interfaces, L2 signatures
  dv conform <design> <repo> <a..b>    the diff's added pub items, fields, spine variants and files the inventory never names
  dv pr <design> [VIEW=URL...]         the doc as a PR body with ATTACH:<view> placeholders and 2x PNGs to upload; with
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
    errors = []
    validate(design.doc, DOC_SCHEMA, design.doc_spec_path.name, errors)
    if errors:
        raise Refusal("SCHEMA", "; ".join(errors))
    images = {spec["view"]: design.image(spec["view"]).name for spec in specs}
    write_atomic(design.doc_path, render_doc(design, specs, images))
    return design.doc_path


def build(args):
    design, started = Design.at(args.design), time.perf_counter()
    specs = [load_spec(design.spec_path(view)) for view in design.doc.get("views", [])]
    if not specs:
        raise Refusal("DOC/SECTION", f"{design.doc_spec_path.name} is missing or lists no views")
    for spec in specs:
        t = time.perf_counter()
        out = render_view(design, spec)
        print(f"render {out.name}  ({spec['kind']}, {(time.perf_counter() - t) * 1000:.0f} ms)")
    print(f"doc    {write_doc(design, specs).name}")
    rendered = time.perf_counter()
    report = Report()
    check_design(report, design, png=not args.no_png)
    code = report.close()
    done = time.perf_counter()
    print(f"time: render and doc {(rendered - started) * 1000:.0f} ms, check {(done - rendered) * 1000:.0f} ms")
    return code


def render(args):
    design, spec = Design.of_view(args.spec), load_spec(args.spec)
    view = make_view(spec, design, args.skeleton)
    out = Path(args.out) if args.out else design.svg_path(spec["view"], args.skeleton)
    write_atomic(out, view.draw())
    print(out)
    for line in view.trace():
        print("  trace:", line)
    return 0


def doc(args):
    design = Design.at(args.design)
    print(write_doc(design, [load_spec(design.spec_path(view)) for view in design.doc.get("views", [])]))
    return 0


def check(args):
    report, loose = Report(), []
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
                report.fail(f"DOC/STANDALONE_SVG {svg.name} is missing; run `dv render {path.name}`")
        else:
            check_design(report, Design.at(path), png=not args.no_png)
    if loose and not args.no_png:
        check_previews(report, loose, loose[0][1].parent / "dv-png")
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
        return build(argparse.Namespace(design=str(design.dir / design.name), no_png=args.no_png))
    return 0


def bump(args):
    design = Design.at(args.design)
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
    print(f"{design.inventory.path.name}: added the Versions row v{version + 1}; fill it, then `dv build` writes {design.name}.v{version + 1}.md")
    return 0


def explained(args):
    design = Design.at(args.design)
    lock = yaml.safe_load(design.lock_path.read_text()) if design.lock_path.exists() else {}
    now, views = design.reader_hashes(), design.doc.get("views", [])
    unknown = [view for view in args.views if view not in views]
    if unknown:
        raise Refusal("READ/NEWCOMER", f"{', '.join(unknown)}: not a view of {design.name}; it has {', '.join(views)}")
    for key in ["_doc"] + (args.views or views):
        lock[key] = now[key]
        print(f"{'title and goals' if key == '_doc' else key}: read recorded ({now[key]})")
    write_atomic(design.lock_path, yaml.safe_dump({key: lock[key] for key in now if key in lock}, sort_keys=True))
    return 0


def design_specs(design):
    return [load_spec(design.spec_path(view)) for view in design.doc.get("views", [])]


def contract_cmd(args):
    design = Design.at(args.design)
    print(contract(design, design_specs(design)), end="")
    return 0


def conform_cmd(args):
    return conform(Design.at(args.design), args.repo, args.revisions)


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


def main(argv=None):
    parser = argparse.ArgumentParser(prog="dv", description=USAGE, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("build")
    p.add_argument("design")
    p.add_argument("--no-png", action="store_true")
    p.set_defaults(run=build)
    p = commands.add_parser("render")
    p.add_argument("spec")
    p.add_argument("--skeleton", action="store_true")
    p.add_argument("-o", "--out")
    p.set_defaults(run=render)
    p = commands.add_parser("doc")
    p.add_argument("design")
    p.set_defaults(run=doc)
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
    p = commands.add_parser("contract")
    p.add_argument("design")
    p.set_defaults(run=contract_cmd)
    p = commands.add_parser("conform")
    p.add_argument("design")
    p.add_argument("repo")
    p.add_argument("revisions")
    p.set_defaults(run=conform_cmd)
    p = commands.add_parser("pr")
    p.add_argument("design")
    p.add_argument("urls", nargs="*")
    p.set_defaults(run=pr_cmd)
    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except Refusal as refusal:
        print(f"dv {args.command}: {refusal}", file=sys.stderr)
        return 2
    except FileNotFoundError as missing:
        print(f"dv {args.command}: {missing.filename} is missing", file=sys.stderr)
        return 2
