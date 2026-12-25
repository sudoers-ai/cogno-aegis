"""LOGGING.md and the code name the same events, and no line carries a value that came from outside."""

import ast
import re
from pathlib import Path

import cogno_aegis

PACKAGE = Path(cogno_aegis.__file__).resolve().parent
DOCUMENT = Path(__file__).resolve().parents[2] / "LOGGING.md"
EVENT = re.compile(r"\bevent=([a-z][a-z0-9_]*)")
LOGGERS = {"log", "logger"}
LEVELS = {"debug", "info", "warning", "error", "exception", "critical", "log"}


def log_calls():
    """Every call of a module's logger, as ``(file, node)``."""
    for path in sorted(PACKAGE.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in LEVELS and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in LOGGERS):
                yield path.relative_to(PACKAGE).as_posix(), node


def message(node):
    return node.args[0].value if node.args and isinstance(node.args[0], ast.Constant) else None


def test_every_line_is_a_constant_that_names_its_event():
    calls = list(log_calls())
    assert calls
    wrong = [f"{path}:{node.lineno}" for path, node in calls
             if not isinstance(message(node), str) or len(EVENT.findall(message(node))) != 1]
    assert wrong == []


def test_the_document_lists_the_events_of_the_code_and_no_other():
    emitted = {EVENT.search(message(node)).group(1) for _, node in log_calls()}
    assert emitted == set(EVENT.findall(DOCUMENT.read_text(encoding="utf-8")))


def test_a_failure_is_logged_by_its_class():
    """No exception, and no traceback, goes to a log: its text can hold a connection string."""
    wrong = []
    for path, node in log_calls():
        for argument in node.args[1:]:
            if isinstance(argument, ast.Name) and argument.id in ("exc", "err", "e", "error_text"):
                wrong.append(f"{path}:{node.lineno}")
        if node.func.attr == "exception" or any(k.arg in ("exc_info", "stack_info") for k in node.keywords):
            wrong.append(f"{path}:{node.lineno}")
    assert wrong == []
