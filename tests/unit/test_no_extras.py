"""Every module imports with the standard library alone: an extra is needed when it is used."""

import subprocess
import sys

CHECK = """
import importlib, pkgutil, sys

class Refuse:
    def find_spec(self, name, path=None, target=None):
        if name.partition(".")[0] in {"cryptography", "httpx", "fastapi", "starlette", "bcrypt", "idna"}:
            raise ImportError(name)

sys.meta_path.insert(0, Refuse())
import cogno_aegis
names = [m.name for m in pkgutil.iter_modules(cogno_aegis.__path__, "cogno_aegis.")]
for name in names:
    importlib.import_module(name)
print(*sorted(names))
"""


def test_every_module_imports_without_an_extra():
    done = subprocess.run([sys.executable, "-c", CHECK], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert {"cogno_aegis.accounts", "cogno_aegis.asgi", "cogno_aegis.oauth"} <= set(done.stdout.split())
