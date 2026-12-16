"""`IMPL/DRIFT` with `--git` on silver: each tile, spine queue and tcache edge a diff adds or removes, against the agreed inventory.

An Interfaces row covers edges as `draw-from-code` writes them. A queue row covers `From` writing `Via` and each `To`
reading it; a `write` row covers the tile's tcache write; a `ref` row covers each reader of the tcache in `From`.
"""
import subprocess
import tempfile

from .extract_silver import extract
from .implement import code_name, covering
from .svg import Refusal, plain

ORDER = ("NOT IN DESIGN", "REMOVED UNPLANNED", "NOT BUILT", "NOT REMOVED")


def graph_at(repo, rev):
    """The nodes `(form, name)` and edges `(tile, verb, target)` of silver at `rev`, each with its first `file:line`."""
    with tempfile.TemporaryDirectory(prefix="drafter-edges-") as folder:
        archive = subprocess.Popen(["git", "-C", str(repo), "archive", rev, "--", ":(glob)crates/**/*.rs", ":(glob)crates/**/Cargo.toml", "Cargo.toml"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        untar = subprocess.run(["tar", "-x", "-C", folder], stdin=archive.stdout, capture_output=True)
        if archive.wait() or untar.returncode:
            raise Refusal("IMPL/DRIFT", f"git archive {rev} failed: {archive.stderr.read().decode().strip()[:200]}")
        facts = extract(folder)
    nodes = {(n["form"], n["name"]): n["source"] for n in facts.nodes.values()}
    edges = {}
    for e in facts.edges:
        a, b = facts.nodes[e["from"]], facts.nodes[e["to"]]
        edges.setdefault((a["name"], "writes", b["name"]) if a["form"] == "tile" else (b["name"], "reads", a["name"]), e["source"])
    return nodes, edges


def covered(inventory):
    """The edges the Interfaces rows of each status cover, and the names a proposed Parts row or a proposed `Via` gives."""
    name = lambda id: (code_name(inventory.by_id[id]) if id in inventory.by_id else None) or id
    rows = {}
    for row in inventory.interfaces:
        source, via = name(plain(row.get("From", "")).strip()), plain(row.get("Via", "")).strip()
        targets = [name(plain(to).strip()) for to in row.get("To", "").split(",")]
        if via == "write":
            edges = {(source, "writes", to) for to in targets}
        elif via == "ref":
            edges = {(to, "reads", source) for to in targets}
        else:
            edges = {(source, "writes", via)} | {(to, "reads", via) for to in targets}
        rows.setdefault(row.get("Status", "").strip(), set()).update(edges)
    proposed = {code_name(part) for part in inventory.parts if part.get("Status") == "proposed"}
    proposed |= {plain(row.get("Via", "")).strip() for row in inventory.interfaces if row.get("Status") == "proposed"}
    return rows, proposed


def edge_drift(design, repo, revisions, decisions):
    """Print one line per edge finding and the `edges:` line; return the unlogged findings."""
    base, head = revisions.split("..")
    (old_nodes, old), (new_nodes, new) = graph_at(repo, base), graph_at(repo, head)
    rows, proposed = covered(design.inventory)
    planned, dropped = rows.get("proposed", set()), rows.get("removed", set())
    added_nodes = {node: source for node, source in new_nodes.items() if node not in old_nodes}
    added = {edge: source for edge, source in new.items() if edge not in old}
    removed = {edge: source for edge, source in old.items() if edge not in new}
    findings = [("NOT IN DESIGN", f"{form} {name}", source, (name,)) for (form, name), source in added_nodes.items() if name not in proposed]
    findings += [("NOT IN DESIGN", edge, source, edge) for edge, source in added.items() if edge not in planned]
    findings += [("REMOVED UNPLANNED", edge, source, edge) for edge, source in removed.items() if edge not in dropped]
    findings += [("NOT BUILT", edge, "", edge) for edge in planned if edge not in new]
    findings += [("NOT REMOVED", edge, new[edge], edge) for edge in dropped if edge in new]
    unlogged = []
    for label, what, source, names in sorted(findings, key=lambda f: (ORDER.index(f[0]), isinstance(f[1], tuple), str(f[1]))):
        cover = covering(decisions, *names[::2])
        unlogged += [what] * (not cover)
        text = what if isinstance(what, str) else "edge " + " ".join(what)
        print(f"  {label} {text}{f'  {source}' if source else ''}  {cover or 'UNLOGGED'}")
    print(f"edges: {len(added) + len(added_nodes)} added, {len(removed)} removed, {len(findings)} findings, {len(unlogged)} unlogged")
    return unlogged
