"""The security engine must stay usable without the web or database layers."""

import subprocess
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]

_SCRIPT = """
import importlib, pkgutil, sys
import security_engine

for module in pkgutil.iter_modules(security_engine.__path__):
    importlib.import_module(f"security_engine.{module.name}")

banned = {"app", "fastapi", "starlette", "pydantic", "psycopg", "psycopg_pool"}
leaked = sorted(banned & {name.split(".")[0] for name in sys.modules})
sys.exit(f"engine imported: {leaked}" if leaked else 0)
"""


def test_engine_imports_nothing_from_other_layers():
    # A fresh interpreter, because this process has already imported everything.
    result = subprocess.run(
        [sys.executable, "-c", _SCRIPT], cwd=BACKEND, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
