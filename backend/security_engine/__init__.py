"""Security logic for ForensicVault.

Plain functions and dataclasses only. Nothing in here may import FastAPI, a
database driver or the ``app`` package, so all of it can be tested on its own.
tests/test_engine_isolation.py fails if that stops being true.
"""

ENGINE_VERSION = "1.0.0"
