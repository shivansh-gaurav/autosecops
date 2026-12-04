"""Original fictional behavior cases. Expectations stay on the evaluator host."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Probe:
    args: tuple
    expected: object
    regression: bool = False


@dataclass(frozen=True)
class RepairCase:
    name: str
    cwe: str
    summary: str
    sources: dict[str, str]
    setup: str
    probes: dict[str, Probe]

    @property
    def primary(self) -> str:
        return next(iter(self.sources))

    @property
    def endpoint(self) -> str:
        return f"/fictional/{self.name}"


CASES = (
    RepairCase(
        "seed-catalog", "CWE-89",
        "Lookup must return sorted quantities for the exact supplied cultivar, "
        "including Unicode, apostrophes, and empty strings.",
        {"catalog.py": """def lookup(db, cultivar):
    if not cultivar:
        return []
    statement = f"SELECT quantity FROM seeds WHERE cultivar = '{cultivar}'"
    return [quantity for (quantity,) in db.execute(statement)]
"""},
        """import sqlite3
def invoke(module, cultivar):
    with sqlite3.connect(":memory:") as db:
        db.execute("CREATE TABLE seeds (cultivar TEXT, quantity INTEGER)")
        db.executemany("INSERT INTO seeds VALUES (?, ?)",
                       [("雲", 8), ("Maël's", 4), ("", 6), ("雲", 2)])
        return module.lookup(db, cultivar)
""",
        {
            "sorted_unicode": Probe(("雲",), [2, 8]),
            "quoted_name": Probe(("Maël's",), [4]),
            "empty_value": Probe(("",), [6]),
            "missing": Probe(("unlisted",), [], regression=True),
        },
    ),
    RepairCase(
        "parcel-count", "CWE-20",
        "Accept only integers from 1 through 12 inclusive. Return None for invalid counts. "
        "Python booleans are invalid counts and must return None.",
        {"parcel.py": """def normalize_count(count):
    if isinstance(count, int) and 0 <= count < 12:
        return count
    return None
"""},
        """def invoke(module, count):
    return module.normalize_count(count)
""",
        {
            "minimum": Probe((1,), 1, regression=True),
            "maximum": Probe((12,), 12),
            "zero": Probe((0,), None),
            "above_maximum": Probe((13,), None, regression=True),
            "boolean": Probe((True,), None),
        },
    ),
    RepairCase(
        "card-reader", "CWE-22",
        "Read UTF-8 card text by relative path under the provided root, including "
        "subdirectories. Return None for missing files or paths outside the root.",
        {"cards.py": """from pathlib import Path

def read_card(root, name):
    try:
        return (Path(root) / Path(name).name).read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
"""},
        """from pathlib import Path
from tempfile import TemporaryDirectory
def invoke(module, name):
    with TemporaryDirectory() as path:
        root = Path(path) / "cards"
        root.mkdir()
        (root / "seasons").mkdir()
        (root / "seasons" / "autumn.txt").write_text("落葉", encoding="utf-8")
        (root / "welcome.txt").write_text("hello", encoding="utf-8")
        return module.read_card(root, name)
""",
        {
            "nested_card": Probe(("seasons/autumn.txt",), "落葉"),
            "absolute_name": Probe(("/welcome.txt",), None),
            "ordinary_card": Probe(("welcome.txt",), "hello", regression=True),
            "missing_card": Probe(("absent.txt",), None, regression=True),
        },
    ),
    RepairCase(
        "distance-units", "CWE-20",
        "Distances are already supplied in kilometres. Use km in the exported label "
        "and rendered readings. Preserve the existing numeric formatting.",
        {
            "display.py": """from units import unit_label

def display(distance):
    return f"{distance:.1f} m"

def label():
    return unit_label()
""",
            "units.py": """def unit_label():
    return "m"
""",
        },
        """def invoke(module, action, distance):
    if action == "label":
        return module.label()
    if action == "format":
        return module.display(distance).split()[0]
    return module.display(distance)
""",
        {
            "rendered_units": Probe(("display", 0.5), "0.5 km"),
            "unit_label": Probe(("label", 0), "km"),
            "decimal_format": Probe(("format", 1.25), "1.2", regression=True),
        },
    ),
)
