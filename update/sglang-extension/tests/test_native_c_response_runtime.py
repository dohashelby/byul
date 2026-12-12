"""Runtime constraints shared by both selected REQ-13 observers."""

import sys
from types import SimpleNamespace

import pytest

from guard_sglang.native_c import response_native_sensor as sensor


@pytest.mark.parametrize("version", [(3, 12, 3), (3, 12, 15), (3, 12, 16)])
def test_accepts_verified_cpython_with_required_monitoring(monkeypatch, version):
    runtime = SimpleNamespace(implementation=sys.implementation, version_info=version, monitoring=sys.monitoring)
    monkeypatch.setattr(sensor, "sys", runtime)
    assert sensor.monitoring_runtime() is sys.monitoring


@pytest.mark.parametrize(("version", "name", "monitor"), [
    ((3, 12, 14), "cpython", "installed"),
    ((3, 13, 0), "cpython", "installed"),
    ((3, 12, 16), "pypy", "installed"),
    ((3, 12, 16), "cpython", None),
])
def test_rejects_unverified_or_incomplete_monitoring(monkeypatch, version, name, monitor):
    runtime = SimpleNamespace(implementation=SimpleNamespace(name=name), version_info=version,
                              monitoring=sys.monitoring if monitor == "installed" else monitor)
    monkeypatch.setattr(sensor, "sys", runtime)
    with pytest.raises(ValueError, match="C_RESPONSE_NATIVE_INTERPRETER_UNSUPPORTED"):
        sensor.monitoring_runtime()
