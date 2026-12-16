"""The `type` kind (L2): one container type. What parks in it, how it is stored, what a release hands back, and who holds one."""
from .svg import WIDTH, Refusal, Svg, chip_width, even, plain, text_width

MARGIN = 14
CHIP_H, ROW_PITCH = 28, 44
ROLE_H = 14
CASE_OFFSETS = {1: [0], 2: [-44, 72], 3: [-44, 28, 100]}


def mono(name):
    return f"`{plain(name)}`"


class TypeView:
    def __init__(self, spec, design, skeleton=False):
        self.spec, self.p = spec, spec["picture"]
        self.svg = Svg(skeleton, design.orange, design.kind_meanings)
        p = self.p
        self.proposed = design.proposed(p, p["type"])
        self.role = design.role(p, p["type"])
        self.owner_roles = {owner["name"]: design.role(owner) for owner in p["owners"]}
        self.head = ROLE_H if self.role else 0
        self.owner_h = 44 + (ROLE_H if any(self.owner_roles.values()) else 0)
        self.cases = p["out"]["cases"]
        if len(self.cases) not in CASE_OFFSETS:
            raise Refusal("TYPE/FIT", f"a release has one to three outcomes, got {len(self.cases)}")
        self.place()

    def style(self, base):
        return base + "P" if self.proposed else base

    def place(self):
        p = self.p
        self.item_w = even(text_width(mono(p["item"]), "stn") + 20)
        self.key_w = max(even(text_width(row["key"], "stn") + 20) for row in p["rows"])
        self.loops = any(then.get("back") for case in self.cases for then in case["then"])
        self.area_x = MARGIN + self.item_w + text_width(p["in"], "lbl") + 14
        self.area_y = 40 if self.loops else MARGIN
        self.key_x = self.area_x + 44
        if self.loops:      # the way back into the first row comes down beside the type name and role, not through them
            header_w = max(text_width(mono(p["type"]), "name"), text_width(self.role or "", "role"))
            self.key_x = max(self.key_x, even(self.area_x + 12 + header_w + 6 - self.key_w - 10 - self.item_w / 2))
        widest = max(row["items"] for row in p["rows"])
        row_right = self.key_x + self.key_w + widest * (self.item_w + 10)
        header = self.area_x + max(text_width(mono(p["type"]), "name"), text_width(self.role or "", "role")) + 24
        self.area_right = even(max(row_right, header) + 14)
        self.area_bottom = self.area_y + self.head + ROW_PITCH * len(p["rows"]) + 44
        self.row_cy = [self.area_y + self.head + 54 + ROW_PITCH * i for i in range(len(p["rows"]))]
        self.out_y = self.row_cy[-1]

        self.dot_x = even(self.area_right + text_width(p["out"]["method"], "lbl") + 26)
        self.case_x = self.dot_x + 28
        self.case_w = max(even(text_width(mono(case["name"]), "stn") + 20) for case in self.cases)
        self.case_cy = [self.out_y + dy for dy in CASE_OFFSETS[len(self.cases)]]
        self.right = WIDTH - MARGIN

        far = any(then.get("far") for then in self.cases[-1]["then"])
        lowest = max(self.area_bottom, self.case_cy[-1] + CHIP_H / 2 + (10 if far else 0))
        self.owner_y = lowest + 28
        self.legend_y = self.owner_y + self.owner_h + 15
        self.height = self.legend_y + 23

    def item_x(self, row, index):
        return self.key_x + self.key_w + 10 + index * (self.item_w + 10)

    def draw(self):
        s, p = self.svg, self.p
        st, move = self.style("st"), self.style("tr")
        s.rect(self.style("area"), self.area_x, self.area_y, self.area_right - self.area_x, self.area_bottom - self.area_y, 8)
        s.text("name", self.area_x + 12, self.area_y + 22, mono(p["type"]))
        if self.role:
            s.text("role", self.area_x + 12, self.area_y + 22 + ROLE_H, self.role)
        for row, cy in zip(p["rows"], self.row_cy):
            s.rect(st, self.key_x, cy - CHIP_H / 2, self.key_w, CHIP_H, 8)
            s.text("stn", self.key_x + 10, cy + 4, row["key"])
            for i in range(row["items"]):
                s.rect(st, self.item_x(row, i), cy - CHIP_H / 2, self.item_w, CHIP_H, 8)
                s.text("stn", self.item_x(row, i) + 10, cy + 4, mono(p["item"]))

        entry_right = MARGIN + self.item_w
        s.rect(st, MARGIN, self.out_y - CHIP_H / 2, self.item_w, CHIP_H, 8)
        s.text("stn", MARGIN + 10, self.out_y + 4, mono(p["item"]))
        s.path(move, (entry_right, self.out_y), (self.key_x - 2, self.out_y))
        s.text("lbl onBg", (entry_right + self.area_x) / 2, self.out_y + 3.5, p["in"], anchor="middle")

        last_item_right = self.item_x(p["rows"][-1], p["rows"][-1]["items"] - 1) + self.item_w
        if len(self.cases) > 1:
            s.path(self.style("join"), (last_item_right, self.out_y), (self.dot_x, self.out_y))
            s.dot(self.style("dot"), self.dot_x, self.out_y)
        s.text("lbl onBg", (self.area_right + self.dot_x) / 2, self.out_y + 3.5, p["out"]["method"], anchor="middle")
        for case, cy in zip(self.cases, self.case_cy):
            start = (self.dot_x, self.out_y) if len(self.cases) > 1 else (last_item_right, self.out_y)
            s.path(move, start, (self.dot_x, cy), (self.case_x - 2, cy))
            s.rect(st, self.case_x, cy - CHIP_H / 2, self.case_w, CHIP_H, 8)
            s.text("stn", self.case_x + 10, cy + 4, mono(case["name"]))
            for then in case["then"]:
                self.draw_then(case, cy, then)
        self.draw_owners()

        entries = [("pair", self.p.get("legend", {}).get("pair", "a key and the items stored under it")),
                   ("tr", self.p.get("legend", {}).get("move", "an item moves"))]
        if any(then.get("queue") for case in self.cases for then in case["then"]):
            entries += [("chip", "queue"), ("msg", "message")]
        entries.append(("inst", self.p.get("legend", {}).get("inst", "holds one instance")))
        s.draw_legend(MARGIN, self.right, self.legend_y, entries, self.proposed)
        return s.document(WIDTH, self.height, self.spec["aria"], f"{self.spec['view']}.view.yaml")

    def draw_then(self, case, cy, then):
        s, case_right = self.svg, self.case_x + self.case_w
        if then.get("back"):
            if case is not self.cases[0]:
                raise Refusal("TYPE/FIT", f"only the first outcome can park again; move {case['name']} to the top of `cases`")
            x, target, loop_y = self.case_x + self.case_w / 2, self.item_x(self.p["rows"][0], 0) + self.item_w / 2, self.area_y - 16
            s.path(self.style("tr"), (x, cy - CHIP_H / 2), (x, loop_y), (target, loop_y), (target, self.row_cy[0] - CHIP_H / 2 - 2))
            s.text("lbl onBg", (x + target) / 2, loop_y + 3.5, then["label"], anchor="middle")
        elif then.get("queue"):
            proposed = then.get("status", "proposed" if self.proposed else "existing") == "proposed"
            chip_w = chip_width(then["queue"])
            chip_x = self.right - 6 - chip_w
            label_w = text_width(then["label"], "lbl")
            if case_right + 8 + label_w + 8 > chip_x:
                raise Refusal("TYPE/FIT", f"no room for the label {then['label']!r} before the {then['queue']} chip; shorten it")
            s.path("msgP" if proposed else "msg", (case_right, cy), (self.right, cy))
            s.text("lbl onBg", (case_right + chip_x) / 2, cy + 3.5, then["label"], anchor="middle")
            s.chip(chip_x, cy, then["queue"], proposed)
            if then.get("far"):
                s.text("far", chip_x + chip_w, cy + 21, then["far"], anchor="end")
        else:
            s.path(self.style("tr"), (case_right, cy), (self.right, cy))
            s.text("lbl onBg", (case_right + self.right) / 2, cy + 3.5, then["label"], anchor="middle")

    def draw_owners(self):
        s, owners = self.svg, self.p["owners"]
        gap = 17
        w = (WIDTH - 2 * MARGIN - gap * (len(owners) - 1)) / len(owners)
        centres, bus_y, trunk_x = [], self.owner_y - 18, (self.area_x + self.area_right) / 2
        for i, owner in enumerate(owners):
            x = MARGIN + i * (w + gap)
            centres.append(x + w / 2)
            role = self.owner_roles[owner["name"]]
            row = self.owner_y + (ROLE_H if role else 0)
            s.rect("area", x, self.owner_y, w, self.owner_h, 8)
            s.text("name", x + 12, self.owner_y + 18, owner["name"])
            if role:
                s.text("role", x + 12, self.owner_y + 18 + ROLE_H, role)
            s.rect(self.style("bar"), x + 12, row + 27, 3, 12, 0, layer=s.top)
            s.text("row", x + 20, row + 37, mono(owner["text"]))
        s.path("inst", (trunk_x, self.area_bottom), (trunk_x, bus_y))
        s.path("inst", (min(centres + [trunk_x]), bus_y), (max(centres + [trunk_x]), bus_y))
        for cx in centres:
            s.path("inst", (cx, bus_y), (cx, self.owner_y))

    def audit(self):
        """`SHAPE/ROLE`: the type and each owner has a role. Key, item and outcome chips are exempt."""
        yield "role", self.p["type"], self.role
        for name, role in self.owner_roles.items():
            yield "role", name, role

    def trace(self):
        """`READ/TRACE`: in, stored, out, and what follows each outcome."""
        p = self.p
        outcomes = " | ".join(case["name"] for case in self.cases)
        yield f"{p['item']} → {p['in']} → {p['type']} → {p['out']['method']} → {outcomes}"
        for case in self.cases:
            follows = ", ".join(then["label"] + (f" ({then['queue']})" if then.get("queue") else "") for then in case["then"])
            yield f"{case['name']} → {follows}"
        yield "held by " + ", ".join(owner["name"] for owner in p["owners"])
