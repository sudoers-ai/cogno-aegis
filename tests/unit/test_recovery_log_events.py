"""``LOGGING.md`` lists every event the package logs, and lists none that it does not."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_EVENT = re.compile(r"\bevent=([a-z][a-z_]+)")


def events_in_code():
    found = {}
    for path in sorted((ROOT / "cogno_aegis").rglob("*.py")):
        for name in _EVENT.findall(path.read_text(encoding="utf-8")):
            found.setdefault(name, path.name)
    return found


def test_every_event_is_in_the_list_and_every_line_of_the_list_is_an_event():
    code = events_in_code()
    listed = set(_EVENT.findall((ROOT / "LOGGING.md").read_text(encoding="utf-8")))
    assert code, "no event was found: the pattern no longer reads the code"
    assert set(code) == listed
