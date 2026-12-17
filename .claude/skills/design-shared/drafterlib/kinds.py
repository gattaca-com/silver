"""The view kinds, and one way to draw any of them."""
from .focus import focus_view
from .svg import Refusal
from .system import SystemView


class RawView:
    """A hand-drawn SVG, embedded as it is. It gets every check a generated view gets."""

    def __init__(self, spec, design, skeleton=False):
        self.path = design.dir / spec["picture"]["svg"]
        if not self.path.exists():
            raise Refusal("RAW", f"{self.path.name} is missing next to the spec")

    def draw(self):
        return self.path.read_text()

    def trace(self):
        return []

    def audit(self):
        return []


def make_view(spec, design, skeleton=False):
    from .pipeline import PipelineView
    from .typeview import TypeView
    kinds = {"system": SystemView, "focus": focus_view, "type": TypeView, "raw": RawView, "pipeline": PipelineView}
    return kinds[spec["kind"]](spec, design, skeleton)
