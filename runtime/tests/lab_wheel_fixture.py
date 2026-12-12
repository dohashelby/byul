"""Make the separate LAB wheel available only during tests that request it."""

import importlib
import os
from pathlib import Path
import sys

import pytest


@pytest.fixture
def lab_audit_fixture(monkeypatch):
    wheel = os.environ.get("BYUL_LAB_TEST_WHEEL")
    source = (Path(__file__).resolve().parents[1] / "labtools/lab-wheel/src") if wheel is None else Path(wheel)
    assert source.exists(), source
    package = "byul_runtime_lab"
    old = {key: value for key, value in sys.modules.copy().items()
           if key == package or key.startswith(package + ".")}
    for key in old:
        sys.modules.pop(key)
    monkeypatch.syspath_prepend(str(source))
    try:
        yield importlib.import_module(package + ".injection")
    finally:
        for key in tuple(sys.modules):
            if key == package or key.startswith(package + "."):
                sys.modules.pop(key, None)
        sys.modules.update(old)
