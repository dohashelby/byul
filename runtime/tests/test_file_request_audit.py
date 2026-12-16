"""Real local Python file I/O with synthetic Tetragon and Gateway records only."""

from copy import deepcopy
from datetime import datetime, timedelta
import json
import os

import pytest

from serving_runtime.audit_plugin.plugin import AuditSpanWriter, WriterOptions, request_context
from serving_runtime.audit_plugin.sys_audit import (
    SysAuditCollector, audited_create_bytes, audited_read_bytes, install_sys_audit_hook, uninstall_sys_audit_hook,
)
from serving_runtime.enforcement.events import parse_tetragon
from serving_runtime.observation.plugin_attribution import build_plugin_attribution_evidence
from serving_runtime.observation.request_attribution import project_request_attribution
from serving_runtime.observation.store import JsonlStore
from test_plugin_attribution import _gateway_pair, _tetragon_event


@pytest.fixture
def local_io(tmp_path):
    target = tmp_path / "private-file-name.py"
    log = tmp_path / "engine_audit.jsonl"
    with AuditSpanWriter(log, options=WriterOptions(async_write=False)) as writer:
        collector = SysAuditCollector(writer, sensitive_path_prefixes=(str(target),), pod_uid="pod-uid-a")
        install_sys_audit_hook(collector)
        try:
            with request_context("chatcmpl-" + "a" * 32):
                assert audited_create_bytes(target, b"# harmless") == 10
                with pytest.raises(FileExistsError):
                    audited_create_bytes(target, b"other")
                with target.open("rb"):
                    pass
                assert audited_read_bytes(target) == b"# harmless"
                with pytest.raises(FileNotFoundError):
                    audited_read_bytes(tmp_path / "missing")
                assert audited_create_bytes(tmp_path / "empty", b"") == 0
                assert audited_read_bytes(tmp_path / "empty") == b""
        finally:
            uninstall_sys_audit_hook()
    raw = log.read_text()
    assert target.name not in raw and str(tmp_path) not in raw and "harmless" not in raw
    rows = [json.loads(line) for line in raw.splitlines()]
    ops = [r for r in rows if r["audit_event"].startswith("byul.file.")]
    assert [r["audit_event"] for r in ops] == ["byul.file.write", "byul.file.read"]
    return target, log, rows, ops


def observation(target, rec, rule, access):
    start = datetime.fromisoformat(rec["detail"]["started_at"])
    end = datetime.fromisoformat(rec["wall"])
    at = start + (end - start) / 2
    event = _tetragon_event(at, event_key="e" * 64, at_s=0, pid=999999, tid=999999)
    event.update(kind="file_access", rule_id=rule, access=access, action_mode="monitor",
                 container_pid=os.getpid(), path=str(target))
    event["identity"]["ns_pid"] = os.getpid()
    if rule == "TG-CODE-01":
        event["code_load_verdict"] = "detected"
    return event, at


@pytest.mark.parametrize(("rule", "access", "idx"), [
    ("TG-CODE-01", "open", 1), ("TG-SECRET-01", "read", 1),
    ("TG-ASSET-01", "write", 0), ("TG-ASSET-02", "write", 0),
])
def test_local_request_projection(local_io, tmp_path, rule, access, idx):
    target, log, rows, ops = local_io
    event, at = observation(target, ops[idx], rule, access)
    store = JsonlStore(tmp_path / "gateway.jsonl")
    for marker in ("a" * 32, "b" * 32):
        for row in _gateway_pair(at, request_id=marker, upstream_id="chatcmpl-" + marker, start_s=-2, end_s=2):
            store.append(row)
    projected, = project_request_attribution([event], store, engine_audit_path=log)
    request = projected["request_attribution"]["request"]
    assert request["candidate_count"] == 2
    evidence = request["attribution_evidence"]
    assert evidence["tier"] == "plugin_matched", evidence
    match = evidence["plugin_match"]
    assert match["request_id"] == "a" * 32 and match["audit_event"] == ops[idx]["audit_event"]
    assert target.name not in json.dumps(evidence)
    no_io = [r for r in rows if r["audit_event"] == "open"]
    assert no_io
    control, = project_request_attribution([event], store, audit_bundle=(no_io, {}))
    assert control["request_attribution"]["request"]["attribution_evidence"]["plugin_match"] is None


def test_file_requires_unambiguous_complete_evidence(local_io):
    target, _, _, ops = local_io
    rec = ops[1]
    event, at = observation(target, rec, "TG-SECRET-01", "read")
    candidates = [dict(request_id=m, upstream_request_id="chatcmpl-" + m) for m in ("a" * 32, "b" * 32)]

    def match(row=event, records=None, coverage=None):
        return build_plugin_attribution_evidence(row, candidates, records or [rec], at, at,
                                                 coverage=coverage)["plugin_match"]

    assert match()
    for fields in [dict(container_pid=None), dict(container_pid=True), dict(container_pid=999999),
                   dict(identity={"state": "unknown", "pod_uid": "pod-uid-a"}),
                   dict(access="write"), dict(rule_id="TG-CODE-01", access="open"),
                   dict(path=str(target.parent / "other" / target.name)), dict(observed_at=None),
                   dict(event_type="process_exec"), dict(action_mode="enforce")]:
        assert match(dict(event, **fields)) is None, fields.keys()
    for fields in [dict(pod_uid="other"), dict(pid=True), dict(scope="batch"), dict(scope="background"),
                   dict(wall=(at - timedelta(seconds=1)).isoformat()), dict(audit_event="open"),
                   dict(request_id="chatcmpl-" + "b"*32), dict(gateway_request_id="b"*32),
                   dict(detail={}), dict(detail=dict(rec["detail"], started_at=None)),
                   dict(detail=dict(rec["detail"], access="write"))]:
        assert match(records=[dict(rec, **fields)]) is None, fields.keys()
    for key in ("truncated", "relay_gap_overlap", "gateway_window_incomplete", "read_errors"):
        assert match(coverage={key: True}) is None
    second = deepcopy(rec)
    second.update(request_id="chatcmpl-"+"b"*32, gateway_request_id="b"*32)
    assert match(records=[rec, second]) is None
    assert match(records=[rec, dict(rec, scope="background")]) is None

@pytest.mark.parametrize(("state", "ns_pid", "expected"), [
    ("confirmed", 11, 11), ("confirmed", None, None),
    ("confirmed", True, None), ("unavailable", 11, None),
])
def test_normalize_only_confirmed_container_pid(monkeypatch, state, ns_pid, expected):
    document = {
        "time": "2026-12-01T00:00:00Z",
        "process_kprobe": {
            "process": {"pid": 8888, "pod": {"container": {"pid": 7777}}},
            "function_name": "security_file_permission", "policy_name": "runtime-tg-asset-01",
            "args": [{"file_arg": {"path": "/synthetic/target"}}, {"int_arg": 2}],
            "action": "KPROBE_ACTION_POST",
        },
    }
    identity = dict(state=state, pod_uid="pod-a", ns_pid=ns_pid)
    monkeypatch.setattr("serving_runtime.enforcement.attribution.bind_event", lambda doc, index: (doc, identity))
    row = parse_tetragon(document, data_origin="synthetic", identity_index={})
    assert row.get("container_pid") == expected
    assert row["rule_id"] == "TG-ASSET-01" and row["access"] == "write"
