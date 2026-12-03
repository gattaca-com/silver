"""From design to code: the allowed surface for the implementer, the conformance gate on its diff, and the PR body."""
import math
import re
import subprocess
import tempfile
from pathlib import Path

from .check import chrome, inline_page, run_chrome
from .svg import Refusal, plain, write_atomic

CHANGED = {"proposed", "removed"}
PUB_ITEM = re.compile(r"^\+\s*(pub(?:\([^)]*\))?)\s+(?:async\s+|const\s+|unsafe\s+)*(fn|struct|enum|trait|type|const|static|mod)\s+([A-Za-z_]\w*)")
PUB_FIELD = re.compile(r"^\+\s*(pub(?:\([^)]*\))?)\s+([a-z_]\w*)\s*:")
VARIANT = re.compile(r"^\+\s{4,}([A-Z]\w*)\s*(?:[{(,]|$)")
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)")


def contract(design, specs):
    """`IMPL/CONTRACT`: what the implementer may add or change, straight from the inventory."""
    inv = design.inventory
    parts = [p for p in inv.parts if p.get("Status") in CHANGED]
    links = [row for row in inv.interfaces if row.get("Status") == "proposed"]
    lines = [f"# Allowed surface: {design.name} v{inv.version}", "",
             "Add or widen only what is listed here. Anything else that is `pub`, crosses a tile or adds a spine variant",
             "is a design question: ask before coding, and record the answer in the inventory.", "",
             "## Parts", "", "| Id | Level | Part | Kind | Status | Owner |", "| --- | --- | --- | --- | --- | --- |"]
    lines += [f"| {p.get('Id', '—')} | {p.get('Level', '')} | {p.get('Part', '')} | {p.get('Kind', '')} | {p['Status']} | {p.get('Owner', '')} |" for p in parts]
    lines += ["", "## Interfaces", "", "| From | To | Via | Variants |", "| --- | --- | --- | --- |"]
    lines += [f"| {r.get('From', '')} | {r.get('To', '')} | {r.get('Via', '')} | {r.get('Variants', '')} |" for r in links]
    for spec in (s for s in specs if s.get("code")):
        lines += ["", f"## {spec['view']} signatures", "", "```rust", spec["code"].rstrip(), "```"]
    return "\n".join(lines) + "\n"


def diff_items(repo, revisions):
    """Every `pub` item, `pub` field and enum variant the diff adds outside tests, with its place."""
    out = subprocess.run(["git", "-C", repo, "diff", "-U0", revisions, "--", "*.rs"], capture_output=True, text=True)
    if out.returncode:
        raise Refusal("IMPL/CONFORM", out.stderr.strip())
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


def conform(design, repo, revisions):
    """`IMPL/CONFORM`: the diff's added surface that the inventory never names."""
    text = design.inventory.text
    known = set(re.findall(r"[A-Za-z_]\w*", plain(text)))
    camel = lambda name: "".join(word.capitalize() for word in name.split("_"))
    rows = [(name, kind, where, name in known or camel(name) in known) for name, kind, where in diff_items(repo, revisions)]
    missing = [r for r in rows if not r[3]]
    module = [r for r in missing if r[1].startswith(("pub(super)", "pub(self)", "pub(in"))]
    crate = [r for r in missing if r not in module]
    print(f"conform: {len(rows)} added items, {len(rows) - len(missing)} named in the inventory, "
          f"{len(crate)} crate-visible and {len(module)} module-internal not in design")
    for name, kind, where, _ in crate:
        print(f"  NOT IN DESIGN {kind} {name}  {where}")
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
    return 1 if crate or over else 0


def pr_body(design, specs, scale=2):
    """`IMPL/PR`: the doc as a PR description, with each picture as an attachment placeholder, plus 2x PNGs to upload."""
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
