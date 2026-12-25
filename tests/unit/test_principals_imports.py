"""The package needs no extra to be imported, and the subpackage names what it exports."""

import subprocess
import sys

import cogno_aegis.principals as principals

CHECK = """
import importlib, pkgutil, sys

class Refuse:
    def find_spec(self, name, path=None, target=None):
        if name.partition(".")[0] in {"jwt", "fastapi", "starlette", "cryptography"}:
            raise ImportError(name)

sys.meta_path.insert(0, Refuse())
import cogno_aegis.principals as package
names = [m.name for m in pkgutil.iter_modules(package.__path__, "cogno_aegis.principals.")]
for name in names:
    importlib.import_module(name)
print(len(names))
"""


def test_every_module_imports_without_an_extra():
    done = subprocess.run([sys.executable, "-c", CHECK], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert int(done.stdout) == 11


def test_everything_that_is_exported_is_there_once():
    assert len(principals.__all__) == len(set(principals.__all__))
    assert all(getattr(principals, name) is not None for name in principals.__all__)
