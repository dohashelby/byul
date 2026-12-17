"""SGLang 0.5.23 plugin entry and request/batch audit scope without a GPU."""

import asyncio
from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import types
import tomllib

import pytest
from unittest.mock import patch
from zipfile import ZipFile

from serving_runtime.cli import main
from serving_runtime.observation.plugin_attribution import build_plugin_attribution_evidence
from serving_runtime.observation.request_attribution import attribute_incident_window, project_request_attribution
from serving_runtime.observation.store import JsonlStore
from serving_runtime.audit_plugin.sync_slots import read_sync_slots
from serving_runtime.gateway.auth import CHAT_ROUTE, COMPLETIONS_ROUTE
from test_sglang_response_rid import exchange


class _HookType(Enum):
    AROUND = "around"


class _HookRegistry:
    hooks = {}

    @classmethod
    def register(cls, target, hook, hook_type):
        assert hook_type is _HookType.AROUND
        cls.hooks[target] = hook


def _fake_registry(monkeypatch):
    _HookRegistry.hooks = {}
    for name in ("sglang", "sglang.srt", "sglang.srt.plugins"):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    registry = types.ModuleType("sglang.srt.plugins.hook_registry")
    registry.HookRegistry = _HookRegistry
    registry.HookType = _HookType
    monkeypatch.setitem(sys.modules, registry.__name__, registry)


def _event(pid, at):
    return {
        "event_type": "process_exec",
        "process": {"pid": pid + 1, "binary": "/usr/bin/id", "parent": {"pid": pid}},
        "identity": {"pod_uid": "pod-sglang"},
        "observed_at": at.isoformat(),
    }


def _candidates(marker, normal):
    return [
        {"request_id": "gw-marker", "upstream_request_id": "up-marker", "backend_kind": "sglang",
         "sglang_response_rid": marker,
         "delivery": {"attempted": True, "sglang_response_rid": marker}},
        {"request_id": "gw-normal", "upstream_request_id": "up-normal", "backend_kind": "sglang",
         "sglang_response_rid": normal,
         "delivery": {"attempted": True, "sglang_response_rid": normal}},
    ]


def test_product_wheel_declares_official_sglang_plugin_entry(tmp_path):
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    assert '[project.entry-points."sglang.srt.plugins"]' in pyproject.read_text()
    assert 'byul_audit = "serving_runtime.sglang_entry:register"' in pyproject.read_text()
    root = pyproject.parent
    subprocess.run([
        sys.executable, str(root / "deploy/gateway/build_wheel.py"),
        "--pyproject", str(pyproject), "--src", str(root / "src/serving_runtime"),
        "--dist-dir", str(tmp_path / "dist"), "--dist-info-dir", str(tmp_path / "info"),
    ], check=True, capture_output=True)
    wheel, = (tmp_path / "dist").glob("*.whl")
    with ZipFile(wheel) as archive:
        entries = archive.read(next(name for name in archive.namelist() if name.endswith("entry_points.txt"))).decode()
        assert "[sglang.srt.plugins]\nbyul_audit = serving_runtime.sglang_entry:register" in entries
        assert "serving_runtime/audit_plugin/sglang_plugin.py" in archive.namelist()


@pytest.mark.parametrize("selection", [None, "", "other_plugin"])
def test_sglang_entry_point_is_inert_unless_explicitly_selected(selection):
    root = Path(__file__).resolve().parents[1]
    entry = tomllib.loads((root / "pyproject.toml").read_text())["project"]["entry-points"]
    script = """
import hashlib
import importlib.metadata
import sys
plugin = importlib.metadata.EntryPoint("byul_audit", sys.argv[1], "sglang.srt.plugins")
plugin.load()()
assert "serving_runtime.audit_plugin.sglang_plugin" not in sys.modules
assert "serving_runtime.audit_plugin.plugin" not in sys.modules
"""
    env = {**os.environ, "PYTHONPATH": str(root / "src")}
    env.pop("BYUL_AUDIT_LOG_PATH", None)
    env.pop("SGLANG_PLUGINS", None)
    if selection is not None:
        env["SGLANG_PLUGINS"] = selection
    subprocess.run([sys.executable, "-c", script, entry["sglang.srt.plugins"]["byul_audit"]],
                   env=env, check=True, capture_output=True)
    assert entry["vllm.general_plugins"]["byul_audit"] == "serving_runtime.audit_plugin.plugin:register"


@pytest.mark.parametrize("route", [CHAT_ROUTE, COMPLETIONS_ROUTE])
@pytest.mark.parametrize("stream", [False, True])
def test_gateway_journal_rid_is_engine_scoped_and_never_uses_vllm_prefixes(tmp_path, route, stream):
    rid = "a0" * 16
    entry = exchange(tmp_path, route, stream, [rid])["gateway_records"][-1]
    gateway_id = entry["request_id"]
    assert entry["upstream_request_id"] == gateway_id
    assert entry["delivery"]["sglang_response_rid"] == rid
    candidate = {"request_id": gateway_id, "upstream_request_id": entry["upstream_request_id"],
                 "sglang_response_rid": entry["delivery"]["sglang_response_rid"]}
    now = datetime.now(timezone.utc)
    event = _event(100, now)
    audit = {"record_kind": "sys_audit", "scope": "request", "engine": "sglang",
             "audit_event": "subprocess.Popen", "detail": {"executable": "id"},
             "pod_uid": "pod-sglang", "pid": 100, "tid": 101, "wall": now.isoformat()}
    for engine, value, expected in [
        ("sglang", rid, gateway_id), ("sglang", gateway_id, None), ("sglang", rid.upper(), None),
        ("sglang", "cmpl-" + rid, None), ("sglang", "byul-cb-" + rid, None),
        ("sglang", rid + "-deadbeef", None), ("vllm", rid, None),
    ]:
        result = build_plugin_attribution_evidence(
            event, [candidate], [{**audit, "engine": engine, "request_id": value}],
            now - timedelta(seconds=1), now + timedelta(seconds=1),
        )
        assert (result["plugin_match"] or {}).get("request_id") == expected


def test_sglang_entry_point_registers_selected_plugin(monkeypatch):
    from serving_runtime import sglang_entry
    from serving_runtime.audit_plugin import sglang_plugin

    calls = []
    monkeypatch.setenv("SGLANG_PLUGINS", "other_plugin, byul_audit")
    monkeypatch.setattr(sglang_plugin, "register", lambda: calls.append("registered"))
    sglang_entry.register()
    assert calls == ["registered"]


def test_mock_request_scope_matches_marker_and_batch_never_singles(tmp_path, monkeypatch):
    _fake_registry(monkeypatch)
    module = importlib.import_module("serving_runtime.audit_plugin.sglang_plugin")
    path = tmp_path / "engine_audit.jsonl"
    env = {
        "BYUL_AUDIT_LOG_PATH": str(path), "BYUL_AUDIT_ASYNC_WRITE": "false",
        "BYUL_AUDIT_POD_UID": "pod-sglang", "BYUL_AUDIT_MEM_SAMPLE_INTERVAL_S": "0",
    }
    marker, normal = "a" * 32, "b" * 32
    try:
        module.register(environ=env)
        assert set(_HookRegistry.hooks) == {
            "sglang.srt.managers.tokenizer_manager.TokenizerManager._tokenize_one_request",
            "sglang.srt.managers.tokenizer_manager.TokenizerManager._batch_tokenize_and_process",
            "sglang.srt.managers.scheduler.Scheduler.handle_generate_request",
            "sglang.srt.managers.scheduler.Scheduler.run_batch",
        }

        async def tokenize(_self, obj):
            sys.audit("subprocess.Popen", "/usr/bin/id", ["id"], None, None)
            return obj.rid

        token_hook = _HookRegistry.hooks[
            "sglang.srt.managers.tokenizer_manager.TokenizerManager._tokenize_one_request"
        ]
        assert asyncio.run(token_hook(tokenize, object(), types.SimpleNamespace(rid=marker))) == marker
        records = [json.loads(line) for file in tmp_path.glob("*.jsonl") for line in file.read_text().splitlines()]
        marker_event = next(row for row in records if row.get("record_kind") == "sys_audit"
                            and row.get("scope") == "request")
        assert marker_event["engine"] == "sglang"
        assert marker_event["request_id"] == marker
        assert marker_event["gateway_request_id"] is None
        assert marker_event["detail"] == {"executable": "id"}
        slots = [row for file in tmp_path.glob("*.slots") for row in read_sync_slots(file)]
        assert any(row.get("request_id") == marker and row.get("gateway_request_id") is None for row in slots)

        accept_hook = _HookRegistry.hooks["sglang.srt.managers.scheduler.Scheduler.handle_generate_request"]
        def accept(_self, recv_req):
            sys.audit("open", "/etc/shadow", "r", 0)
            sys.audit("socket.connect", object(), ("example.invalid", 443))
            return recv_req.rid
        assert accept_hook(accept, object(), types.SimpleNamespace(rid=normal)) == normal
        records = [json.loads(line) for file in tmp_path.glob("*.jsonl") for line in file.read_text().splitlines()]
        assert any(row.get("audit_event") == "open" and row.get("request_id") == normal
                   and row.get("detail", {}).get("target_sha256") == hashlib.sha256(b"/etc/shadow").hexdigest()
                   and "/etc/shadow" not in json.dumps(row) for row in records)
        assert any(row.get("audit_event") == "socket.connect" and row.get("request_id") == normal
                   and row.get("detail", {}).get("port") == 443 for row in records)
        batch_token_hook = _HookRegistry.hooks[
            "sglang.srt.managers.tokenizer_manager.TokenizerManager._batch_tokenize_and_process"
        ]
        async def tokenize_batch(_self, _size, obj):
            sys.audit("subprocess.Popen", "/usr/bin/id", ["id"], None, None)
            return obj.rid
        assert asyncio.run(batch_token_hook(
            tokenize_batch, object(), 2, types.SimpleNamespace(rid=[marker, normal])
        )) == [marker, normal]
        at = datetime.fromisoformat(marker_event["wall"])
        candidates = _candidates(marker, normal)
        result = build_plugin_attribution_evidence(
            _event(os.getpid(), at), candidates, records,
            at - timedelta(seconds=1), at + timedelta(seconds=1),
        )
        assert result["tier"] == "plugin_matched"
        assert result["plugin_match"]["request_id"] == "gw-marker"

        batch_hook = _HookRegistry.hooks["sglang.srt.managers.scheduler.Scheduler.run_batch"]
        def run_batch(_self, _batch):
            sys.audit("subprocess.Popen", "/usr/bin/id", ["id"], None, None)
            return "done"
        batch = types.SimpleNamespace(reqs=[types.SimpleNamespace(rid=marker), types.SimpleNamespace(rid=normal)])
        assert batch_hook(run_batch, object(), batch) == "done"
        records = [json.loads(line) for file in tmp_path.glob("*.jsonl") for line in file.read_text().splitlines()]
        batch_event = next(row for row in records if row.get("record_kind") == "sys_audit"
                           and row.get("scope") == "batch")
        assert batch_event["batch_request_ids"] == [marker, normal]
        batch_at = datetime.fromisoformat(batch_event["wall"])
        batch_result = build_plugin_attribution_evidence(
            _event(os.getpid(), batch_at), candidates, [batch_event],
            batch_at - timedelta(seconds=1), batch_at + timedelta(seconds=1),
        )
        assert batch_result["tier"] == "plugin_candidates"
        assert batch_result["plugin_match"] is None
        assert {row["request_id"] for row in batch_result["plugin_matches"]} == {"gw-marker", "gw-normal"}
    finally:
        module.reset_registered_plugin()


def test_unrelated_operator_pid_does_not_match_audited_request():
    at = datetime.now(timezone.utc)
    marker = "a" * 32
    audit = [{
        "record_kind": "sys_audit", "scope": "request", "engine": "sglang", "audit_event": "subprocess.Popen",
        "detail": {"executable": "id"}, "request_id": marker, "pod_uid": "pod-sglang",
        "pid": 100, "tid": 101, "wall": at.isoformat(),
    }]
    result = build_plugin_attribution_evidence(
        _event(999, at), _candidates(marker, "b" * 32), audit,
        at - timedelta(seconds=1), at + timedelta(seconds=1),
    )
    assert result["plugin_match"] is None


def test_verified_sglang_response_rid_bridges_gateway_candidate():
    at = datetime.now(timezone.utc)
    marker = "a" * 32
    audit = [{
        "record_kind": "sys_audit", "scope": "request", "engine": "sglang", "audit_event": "subprocess.Popen",
        "detail": {"executable": "id"}, "request_id": marker, "pod_uid": "pod-sglang",
        "pid": 100, "tid": 101, "wall": at.isoformat(),
    }]
    result = build_plugin_attribution_evidence(
        _event(100, at), _candidates(marker, "b" * 32), audit,
        at - timedelta(seconds=1), at + timedelta(seconds=1),
    )
    assert result["tier"] == "plugin_matched"
    assert result["plugin_match"]["request_id"] == "gw-marker"


def test_unqualified_or_reused_sglang_rid_cannot_select_one_request():
    at = datetime.now(timezone.utc)
    marker = "a" * 32
    audit = [{
        "record_kind": "sys_audit", "scope": "request", "engine": "sglang", "audit_event": "subprocess.Popen",
        "detail": {"executable": "id"}, "request_id": marker, "pod_uid": "pod-sglang",
        "pid": 100, "tid": 101, "wall": at.isoformat(),
    }]
    candidates = _candidates(marker, "b" * 32)
    candidates[0]["sglang_response_rid"] = "unverified-rid"
    invalid = build_plugin_attribution_evidence(
        _event(100, at), candidates, audit, at - timedelta(seconds=1), at + timedelta(seconds=1),
    )
    assert invalid["plugin_match"] is None
    candidates[0]["sglang_response_rid"] = marker
    candidates[1]["sglang_response_rid"] = marker
    reused = build_plugin_attribution_evidence(
        _event(100, at), candidates, audit, at - timedelta(seconds=1), at + timedelta(seconds=1),
    )
    assert reused["tier"] == "plugin_candidates"
    assert reused["plugin_match"] is None
    candidates[1]["sglang_response_rid"] = "b" * 32
    candidates[1]["request_id"] = marker  # Collision with another request's engine-local RID.
    collision = build_plugin_attribution_evidence(
        _event(100, at), candidates, audit, at - timedelta(seconds=1), at + timedelta(seconds=1),
    )
    assert collision["tier"] == "plugin_candidates"
    assert collision["plugin_match"] is None


def test_gateway_and_cli_read_sglang_audit_rid_without_normal_false_match(tmp_path, capsys):
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=5)
    at = base + timedelta(seconds=2)
    marker, normal = "1" * 32, "2" * 32
    engine_marker, engine_normal = "a" * 32, "b" * 32
    session = "3" * 32
    pod = {"source": "direct_pod", "namespace": "serving-lab", "pod_name": "sglang-0",
           "pod_uid": "pod-sglang", "node": "gpu-1"}
    gateway = JsonlStore(tmp_path / "gateway_records.jsonl")
    for gateway_id, engine_id in ((marker, engine_marker), (normal, engine_normal)):
        common = {"schema_version": "runtime-mvp-record/1.0", "request_id": gateway_id,
                  "upstream_request_id": gateway_id, "backend_kind": "sglang",
                  "environment": "lab-a", "run_id": "run-sglang", "observation_session_id": session}
        gateway.append({**common, "phase": "started", "recorded_at": base.isoformat()})
        gateway.append({**common, "phase": "final", "recorded_at": (base + timedelta(seconds=4)).isoformat(),
                        "delivery": {"attempted": True, "backend_pod": pod,
                                     "sglang_response_rid": engine_id}})
    event = {
        "source": "tetragon", "data_origin": "real", "observation_purpose": "runtime",
        "event_type": "process_exec", "event_key": "e" * 64,
        "environment": "lab-a", "run_id": "run-sglang", "observed_at": at.isoformat(),
        "pod": {"namespace": "serving-lab", "pod": "sglang-0"},
        "process": {"pid": 101, "tid": 101, "binary": "/usr/bin/id", "parent": {"pid": 100}},
        "identity": {"state": "confirmed", "pod_uid": "pod-sglang", "node": "gpu-1",
                     "clock_sample": {"schema_version": "runtime-node-clock-sample/1.0", "node": "gpu-1",
                                      "gateway_observation_session_id": session, "evidence_sha256": "f" * 64,
                                      "valid_from": (at - timedelta(seconds=4)).isoformat(),
                                      "sampled_at": at.isoformat(),
                                      "valid_until": (at + timedelta(seconds=4)).isoformat(),
                                      "offset_lower_ms": -20, "offset_upper_ms": 20}},
    }
    JsonlStore(tmp_path / "observations.jsonl").append(event)
    audit_dir = tmp_path / "engine-audit"
    audit_dir.mkdir()
    (audit_dir / "engine_audit.scheduler.pid100.jsonl").write_text(json.dumps({
        "schema_version": "engine-audit-event/1.0", "record_kind": "sys_audit",
        "engine": "sglang", "plugin_version": "0.1.0", "plugin_sha256": "c" * 64,
        "audit_event": "subprocess.Popen", "detail": {"executable": "id"}, "scope": "request",
        "request_id": engine_marker, "gateway_request_id": None,
        "batch_request_ids": None, "pod_uid": "pod-sglang", "pid": 100, "tid": 99,
        "wall": at.isoformat(),
    }) + "\n")
    api, = project_request_attribution([event], gateway, engine_audit_path=audit_dir)
    cli = attribute_incident_window(
        gateway_records_path=tmp_path / "gateway_records.jsonl", engine_audit_path=audit_dir,
        observation_records_path=tmp_path / "observations.jsonl",
        start_at=(base - timedelta(seconds=1)).isoformat(),
        end_at=(base + timedelta(seconds=5)).isoformat(), pod="sglang-0",
    )
    cli_event, = [row for row in cli["events"] if row.get("event_key") == event["event_key"]]
    with patch("serving_runtime.cli.version", return_value="source-test"):
        assert main([
            "incident", "attribute", "--start", (base - timedelta(seconds=1)).isoformat(),
            "--end", (base + timedelta(seconds=5)).isoformat(), "--pod", "sglang-0",
            "--gateway-records", str(tmp_path / "gateway_records.jsonl"),
            "--observation-records", str(tmp_path / "observations.jsonl"),
            "--engine-audit-dir", str(audit_dir),
        ]) == 0
    cli_output = json.loads(capsys.readouterr().out)
    cli_printed, = [row for row in cli_output["events"] if row.get("event_key") == event["event_key"]]
    for row in (api, cli_event, cli_printed):
        request = row["request_attribution"]["request"]
        assert request["candidate_count"] == 2
        assert all("sglang_response_rid" not in candidate for candidate in request["candidates"])
        assert request["attribution_evidence"]["tier"] == "plugin_matched"
        assert request["attribution_evidence"]["plugin_match"]["request_id"] == marker
        assert all(hit["request_id"] != normal for hit in request["attribution_evidence"]["plugin_matches"])


@pytest.mark.parametrize("fail_closed", [False, True])
@pytest.mark.parametrize("operation", ["enter", "exit", "write"])
@pytest.mark.parametrize("batch", [False, True])
@pytest.mark.parametrize("async_hook", [False, True])
def test_stage_audit_fault_does_not_replace_engine_result(tmp_path, monkeypatch, fail_closed, operation, batch,
                                                        async_hook):
    from contextlib import contextmanager
    from serving_runtime.audit_plugin import sglang_plugin as module

    _fake_registry(monkeypatch)
    module.register(environ={
        "BYUL_AUDIT_LOG_PATH": str(tmp_path / "audit.jsonl"),
        "BYUL_AUDIT_ASYNC_WRITE": "false",
        "BYUL_AUDIT_RUNTIME_FAIL_CLOSED": str(fail_closed).lower(),
    })
    writer = module._REGISTERED_WRITER
    seen = []
    result = object()

    def fail(*args, **kwargs):
        raise LookupError("synthetic audit fault")

    @contextmanager
    def failed_batch_context(_ids):
        if operation == "enter":
            fail()
        try:
            yield
        finally:
            fail()

    try:
        if batch and operation == "write":
            monkeypatch.setattr(module.AuditSpanWriter, "write_event_deferred", fail)
        elif batch:
            monkeypatch.setattr(module, "active_batch_context", failed_batch_context)
        elif operation == "write":
            monkeypatch.setattr(writer, "write_record", fail)
        else:
            monkeypatch.setattr(writer.slot_table, operation, fail)

        def engine(*args):
            seen.append(args)
            if batch and operation == "write":
                sys.audit("socket.connect", object(), ("probe.invalid", 443))
            return result

        async def engine_async(*args):
            return engine(*args)

        def invoke():
            if batch and async_hook:
                hook = _HookRegistry.hooks[module._BATCH_TOKENIZE_TARGET]
                args = (object(), 2, types.SimpleNamespace(rid=["a" * 32, "b" * 32]))
            elif batch:
                hook = _HookRegistry.hooks[module._BATCH_TARGET]
                args = (object(), types.SimpleNamespace(reqs=[types.SimpleNamespace(rid="a" * 32)]))
            else:
                hook = _HookRegistry.hooks[module._TOKENIZE_TARGET if async_hook else module._ACCEPT_TARGET]
                args = (object(), types.SimpleNamespace(rid="a" * 32))
            return asyncio.run(hook(engine_async, *args)) if async_hook else hook(engine, *args)

        if fail_closed:
            with pytest.raises(LookupError, match="synthetic audit fault"):
                invoke()
            assert len(seen) == (operation != "enter")
        else:
            assert invoke() is result
            assert len(seen) == 1
            assert writer.health_status()["sglang_hook_errors"] == 1
    finally:
        module.reset_registered_plugin()


def test_sglang_heartbeat_exposes_hook_errors(tmp_path, monkeypatch):
    from serving_runtime.audit_plugin import sglang_plugin as module
    from serving_runtime.observation.audit_health import collect_audit_writer_health

    writer = module._SGLangAuditWriter(tmp_path / "audit.jsonl")
    try:
        def fail():
            raise RuntimeError("synthetic audit fault")

        module._audit_step(writer, fail)
        monkeypatch.setattr(writer._heartbeat_stop, "wait", lambda _interval: next(loop))
        loop = iter((False, True))
        writer._heartbeat_loop(1)
        assert collect_audit_writer_health(tmp_path)["sglang_hook_errors"] == 1
    finally:
        writer.close()
