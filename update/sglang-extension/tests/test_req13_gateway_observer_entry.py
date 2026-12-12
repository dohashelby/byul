"""Verify the selected Gateway's exclusive observer command/receipt ordering."""

import json
import os
from pathlib import Path
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from guard_sglang import req13_gateway_observer_entry as entry


pytestmark = pytest.mark.skipif(os.name != "posix", reason="requires a protected Linux observation directory")


def test_startup_failure_reports_phase_without_environment_values(monkeypatch, capsys):
    monkeypatch.setenv("REQ13_OBSERVER_POD_UID", "owned-gateway")
    monkeypatch.setenv("REQ13_OBSERVER_SELECTION", "invalid-private-input")
    with pytest.raises(ValueError):
        entry.main([])
    line = capsys.readouterr().err.strip()
    assert line.startswith(entry.STARTUP_LOG)
    assert "invalid-private-input" not in line
    assert json.loads(line.removeprefix(entry.STARTUP_LOG)) == {
        "phase": "environment", "error_type": "JSONDecodeError", "source_code": None,
    }


def test_reviewed_observer_error_codes_are_preserved_without_arguments(monkeypatch, capsys):
    code = "C_GATEWAY_AUTH_RUNTIME_SOURCE_CHANGED"
    monkeypatch.setenv("REQ13_OBSERVER_POD_UID", "owned-gateway")
    monkeypatch.setenv("REQ13_OBSERVER_SELECTION", json.dumps({
        "engine_version": "0.5.23", "environment_sha256": "a" * 64, "plan_sha256": "b" * 64,
        "policy_sha256": "c" * 64, "attempt_sha256": "d" * 64,
    }))

    def fail():
        raise ValueError(code, "private detail")

    monkeypatch.setattr(entry, "_runtime_gateway", fail)
    with pytest.raises(ValueError):
        entry.main([])
    line = capsys.readouterr().err.strip()
    assert "private detail" not in line
    assert json.loads(line.removeprefix(entry.STARTUP_LOG)) == {
        "phase": "runtime_import", "error_type": "ValueError", "source_code": code,
    }


def test_isolated_entry_loads_only_the_runtime_from_the_image_root(tmp_path):
    image_root = tmp_path / "image" / "opt" / "serving-runtime"
    outsider = tmp_path / "outside"
    for directory, marker in ((image_root, "owned"), (outsider, "untrusted")):
        package = directory / "serving_runtime"
        (package / "gateway").mkdir(parents=True)
        (package / "__init__.py").touch()
        (package / "gateway/__init__.py").touch()
        (package / "gateway/app.py").write_text(
            f"GatewayApp = {marker!r}\ndef load_policy():\n    pass\n", encoding="utf-8",
        )

    code = """
import importlib.util
from pathlib import Path
import sys
assert sys.flags.isolated and sys.flags.ignore_environment
assert sys.argv[3] not in sys.path
spec = importlib.util.spec_from_file_location('req13_observer_entry', sys.argv[1])
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)
entry.RUNTIME_ROOT = Path(sys.argv[2])
assert 'serving_runtime.gateway.app' not in sys.modules
assert entry._runtime_gateway()[0] == 'owned'
assert Path(sys.modules['serving_runtime.gateway.app'].__file__) == entry.RUNTIME_ROOT / 'serving_runtime/gateway/app.py'
"""
    result = subprocess.run([sys.executable, "-I", "-c", code, str(Path(entry.__file__)),
                             str(image_root), str(outsider)], env={**os.environ, "PYTHONPATH": str(outsider)},
                            capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr.decode()


@pytest.mark.parametrize("version", ["0.5.23", "0.5.22"])
@pytest.mark.parametrize("fault", [None, "other_pod", "other_attempt", "close_scope"])
def test_owner_observes_then_seals_only_the_exact_selected_gateway(tmp_path, monkeypatch, version, fault):
    root = tmp_path / "owned"
    root.mkdir(mode=0o700)
    monkeypatch.setattr(entry, "ROOT", root)
    pod = "owned-gateway"
    selected = {"engine_version": version, "attempt_sha256": "a" * 64}
    scope = {**selected, "context": {"pid": 72, "start_ticks": 18}}
    request = {"scope": {**selected}}
    if fault == "other_attempt":
        request["scope"]["attempt_sha256"] = "e" * 64
    launch = entry._canonical(request)
    identity = {"schema": entry.COMMAND, "pod_uid": pod, "request_sha256": entry._hash(launch)}
    command = {**identity, "request": request, "case_subjects": {"normal": "general"}}
    if fault == "other_pod":
        command["pod_uid"] = "replacement"
    close = {**identity, "request_sha256": "0" * 64} if fault == "close_scope" else identity
    session = "1" * 32
    d = root / "data" / session
    d.mkdir(parents=True, mode=0o700)
    native_raw = b"protected selected native record"
    calls = []
    monitor = SimpleNamespace(scope=scope, stopped=False)

    def close_writer(reason):
        calls.append(reason)
        monitor.stopped = True
        path = d / "pid-72-18.jsonl"
        path.write_bytes(native_raw)
        path.chmod(0o600)

    def seal_companion(raw):
        assert raw == native_raw and monitor.stopped
        calls.append("WRAPPER_SEALED")
        return entry._canonical({"native_original_sha256": entry._hash(raw)})

    def start(raw, **kwargs):
        assert raw == launch and kwargs["expected_sha256"] == entry._hash(raw)
        assert kwargs["wrapper_module"] is modules[entry.ENTRY]
        calls.append("BEGIN")
        return monitor, SimpleNamespace(close=close_writer), SimpleNamespace(seal=seal_companion), {"session": session}

    auth_state = object()

    def checkpoint(active, state, *, phase, case_subjects, case_routes):
        assert active is monitor and state is auth_state and not monitor.stopped
        assert case_subjects == {"normal": "general"} and case_routes == {"normal": entry.ROUTE}
        calls.append(phase)
        return {"phase": phase}

    modules = dict.fromkeys((entry.ENTRY, *entry.ASSETS), object())
    modules[entry.ASSETS[2]] = SimpleNamespace(begin_inference_launch=start)
    modules[entry.ASSETS[4]] = SimpleNamespace(checkpoint_loaded_auth=checkpoint)
    write = entry._write

    def publish(fd, name, raw):
        write(fd, name, raw)
        if name == entry.ARMED:
            assert calls[-1] == "BEFORE_REQUESTS"
            write(fd, entry.CLOSE, entry._canonical(close))

    monkeypatch.setattr(entry, "_write", publish)
    with entry._directory(root) as fd:
        write(fd, entry.ARM, entry._canonical(command))
        if fault:
            with pytest.raises(ValueError, match="REQ13_GATEWAY_OWNER_(ARM|CLOSE)"):
                entry._observe(fd, SimpleNamespace(auth_state=auth_state), modules, pod, selected, time.monotonic() + 2)
            assert not (root / entry.CLOSED).exists()
            assert calls == (["BEGIN", "BEFORE_REQUESTS", "CONTROL_UNAVAILABLE"] if fault == "close_scope" else [])
        else:
            entry._observe(fd, SimpleNamespace(auth_state=auth_state), modules, pod, selected, time.monotonic() + 2)
            assert calls == ["BEGIN", "BEFORE_REQUESTS", "AFTER_REQUESTS", "SEALED", "WRAPPER_SEALED"]
            closed = json.loads(entry._read(fd, entry.CLOSED, 4096))
            assert closed["native_sha256"] == entry._hash(native_raw)
            assert closed["companion_sha256"] == entry._hash(entry._read(fd, entry.COMPANION, 4096))
        with pytest.raises(FileExistsError):
            write(fd, entry.ARM, b"replacement")
        assert entry._read(fd, entry.ARM, 4096) == entry._canonical(command)
