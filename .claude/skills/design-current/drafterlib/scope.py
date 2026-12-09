"""`SCOPE/*`: the levels where a diff's change is visible, from the inventory alone."""
import re
from collections import Counter, namedtuple

from .svg import plain

CHANGED = ("proposed", "removed")
# A system view draws these as boxes and chips. Any other kind at L0 is owned state of its tile, drawn in that tile's L1 view.
SYSTEM_KINDS = {"tile", "tcache", "queue", "external"}
LEVEL = re.compile(r"L(\d)")

# `key` is the `Level` cell as a view id (`L1-BS`). `node` is set only for owned state moved from L0 to its tile's L1.
Change = namedtuple("Change", "level key node status kind label")


def view_key(level_cell):
    return "-".join(level_cell.split())


def part_label(part):
    if part.get("Id", "—") not in ("", "—", "-"):
        return part["Id"]
    text = part.get("Part", "?")
    span = re.match(r"`[^`]+`", text)
    return span.group(0) if span else re.split(r"[:;,]", text)[0][:40].strip()


def view_level(spec):
    found = LEVEL.match(spec.get("caption", "")) or LEVEL.match(spec["view"])
    return int(found.group(1)) if found else None


class Scope:
    def __init__(self, inventory):
        self.inventory = inventory
        self.changes, self.owned_state, self.unplaced = [], [], []
        for part in inventory.parts:
            if part.get("Status") in CHANGED:
                self.place(part)
        for row in inventory.interfaces:
            if row.get("Status") in CHANGED:
                ends = [row.get("From", "")] + row.get("To", "").split(",")
                homes = [inventory.by_id.get(plain(end).strip(), {}).get("Level", "L0").strip() for end in ends]
                home = max(homes, key=lambda cell: int(m.group(1)) if (m := LEVEL.match(cell)) else 0)
                level = LEVEL.match(home)
                label = f"{row.get('From')} → {row.get('To')} via {row.get('Via')}"
                self.changes.append(Change(int(level.group(1)) if level else 0, view_key(home), None, row["Status"], "interface", label))

    def place(self, part):
        cell, kind = part.get("Level", "").strip(), part.get("Kind", "")
        level = LEVEL.match(cell)
        if not level:
            self.unplaced.append((part_label(part), cell))
            return
        change = Change(int(level.group(1)), view_key(cell), None, part["Status"], kind, part_label(part))
        if change.level > 0 or kind in SYSTEM_KINDS:
            self.changes.append(change)
            return
        owner = plain(part.get("Owner", "")).strip()
        tile = owner if self.inventory.by_id.get(owner, {}).get("Kind") == "tile" else None
        self.owned_state.append((change, tile))
        if tile:
            self.changes.append(change._replace(level=1, key=self.focus_key(tile), node=tile))

    def focus_key(self, tile):
        """The `Level` most L1 parts of `tile` carry, or None when the inventory records none."""
        keys = Counter(view_key(part["Level"]) for part in self.inventory.parts
                       if LEVEL.match(part.get("Level", "").strip()) and part["Level"].strip()[1] == "1" and plain(part.get("Owner", "")).strip() == tile)
        return keys.most_common(1)[0][0] if keys else None

    @property
    def top(self):
        return min((change.level for change in self.changes), default=None)

    def groups(self):
        """The changes per view, top level first: {view id or `L1 · tile`: changes}."""
        found = {}
        for change in sorted(self.changes, key=lambda c: c.level):
            found.setdefault(change.key or f"L{change.level} · {change.node}", []).append(change)
        return found

    def top_views(self):
        return [name for name, changes in self.groups().items() if changes[0].level == self.top]

    def in_view(self, spec, views):
        """The changes a view holds. A change whose `Level` names no view of the doc counts for every view of its level."""
        view, level = spec["view"], view_level(spec)
        tile = plain(spec["picture"].get("tile", "")) if spec["kind"] == "focus" else None
        bare = f"L{level}"

        def held(change):
            if change.level != level:
                return False
            if change.node:
                return change.key == view or change.node == tile or (change.key is None and tile is None)
            return change.key in (view, bare) or view == bare or change.key not in views
        return [change for change in self.changes if held(change)]

    def report(self):
        """The scope report `design-drafter build` prints first: the changed parts and interfaces per level, then the view the doc starts at."""
        inventory, groups = self.inventory, {"L0": [], **self.groups()}
        lines = [f"{inventory.path.name} v{inventory.version}: {len(self.changes)} changed parts and interfaces"]
        for name, changes in groups.items():
            lines.append(f"{name}: {len(changes)} changed" if changes else f"{name}: no box, edge or queue chip changes")
            width = max((len(change.kind) for change in changes), default=0)
            lines += [f"  {change.status:<8} {change.kind:<{width}}  {change.label}{'  (recorded at L0)' if change.node else ''}" for change in changes]
            if name == "L0":
                lines += [f"  not drawn at L0: {change.status} {change.kind} {change.label}, " + (f"owned state of {tile}" if tile else "on record only")
                          for change, tile in self.owned_state]
        lines += [f"  UNPLACED {label}: its Level is {cell!r}; write L0, L1 or L2" for label, cell in self.unplaced]
        if self.top is None:
            return lines + ["top: none. The inventory holds no proposed or removed part or interface; a doc of what exists is a current design (`design-drafter draw-from-code`)."]
        if self.top == 0:
            return lines + ["top: L0. Start the doc at the system view (`SCOPE/TOP`)."]
        return lines + [f"top: {', '.join(self.top_views())}. Start the doc there; state 'no system change' in its lines (`SCOPE/TOP`)."]
